import assert from 'assert'
import cp from 'node:child_process'
import { syncBuiltinESMExports } from 'node:module'
import { computeUpdateList, buildUpdateListMd } from '../src/updatelist.mjs'


//待更新清單之引入路徑取自 npm ls(於掃描目標, 經 shell)。以攔截 child_process.spawnSync 給定其輸出, 不真起 npm。
//R-UPDATELIST-01: 被掃描工具標注而追不出引入路徑之套件(npm ls 失敗、回空樹或只回部分樹、套件名不可查詢)一律列於
//「無法追出引入路徑之套件」, 原因為固定詞彙(不帶 npm 之輸出); 不得靜默少列, 亦不得寫「本次無需連鎖更新之項目」
describe('computeUpdateList: npm ls', function() {

    let calls = []
    let spawnSyncBak = null
    //respond(套件名) → npm ls 之結果
    let respond = null

    let tree = (deps) => ({ status: 0, stdout: JSON.stringify({ name: 'prj', version: '1.0.0', dependencies: deps }), stderr: '' })
    let semverTree = () => tree({ semver: { version: '7.0.0' } })

    before(function() {
        spawnSyncBak = cp.spawnSync
        cp.spawnSync = (cmd, opt) => {
            calls.push({ cmd, opt })
            return respond(/^npm ls (\S+) --json$/.exec(cmd)[1])
        }
        syncBuiltinESMExports()
    })

    beforeEach(function() {
        calls = []
        respond = semverTree
    })

    after(function() {
        cp.spawnSync = spawnSyncBak
        syncBuiltinESMExports()
    })

    let m = (name, version, id, fixedIn = '') => ({ name, version, id, fixedIn })
    let scanOf = (matches, o = {}) => ({ osv: { mdText: o.mdText || '', packages: o.packages || [] }, grype: { matches } })
    let target = './scan-target'
    let run = (scan, logs = []) => computeUpdateList(target, scan, null, (v) => logs.push(v))
    let mdOf = (updateList) => buildUpdateListMd({ target: 'prj/package.json', date: '2026-12-04', updateList })
    let noNeed = '本次無需連鎖更新之項目'
    let section = '無法追出引入路徑之套件'
    let R = {
        noOutput: 'npm ls 無有效輸出',
        error: 'npm ls 回報錯誤，其相依樹中查無此版本之引入路徑',
        noPath: '相依樹中查無此版本之引入路徑',
        name: '套件名含 npm 套件名以外之字元，未查詢',
    }
    let brief = (u) => u.untraced.map((v) => `${v.name}@${v.version} ${v.reason}`)

    it('起 npm ls 時帶 windowsHide: true(並照舊於掃描目標經 shell 執行)', function() {
        let r = run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2')]))
        assert.strict.equal(calls.length, 1)
        assert.strict.equal(calls[0].cmd, 'npm ls semver --json')
        assert.strict.equal(calls[0].opt.windowsHide, true)
        assert.strict.equal(calls[0].opt.shell, true)
        assert.strict.equal(calls[0].opt.cwd, target)
        //前提: 替身之輸出確被採用
        assert.strict.deepStrictEqual([...r.byOrigin.keys()], ['主系統 package.json（prj）'])
    })

    it('全部追得出者: untraced 為空, 清單不出現該節', function() {
        let r = run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2')]))
        assert.strict.deepStrictEqual(r.untraced, [])
        let md = mdOf(r)
        assert.strict.ok(!md.includes(section) && !md.includes(noNeed), md)
        assert.strict.ok(md.includes('## 一、待更新套件') && md.includes('## 二、連鎖更新鏈'), md)
    })

    for (let [label, out, reason] of [
        ['無輸出(重試後仍無)', { status: 1, stdout: '', stderr: 'SECRET-OUTPUT' }, R.noOutput],
        ['輸出不是 JSON', { status: 1, stdout: 'SECRET-OUTPUT <html>', stderr: '' }, R.noOutput],
        ['輸出為 JSON 之非物件', { status: 0, stdout: '"SECRET-OUTPUT"', stderr: '' }, R.noOutput],
        ['無法啟動', { status: null, stdout: null, stderr: null, error: new Error('SECRET-OUTPUT') }, R.noOutput],
        ['回空物件', { status: 0, stdout: '{}', stderr: '' }, R.noPath],
        ['回空樹(只有名稱與版本)', { status: 1, stdout: '{"name":"prj","version":"1.0.0"}', stderr: '' }, R.noPath],
        ['回錯誤物件而無相依樹', { status: 1, stdout: '{"error":{"code":"EJSONPARSE","summary":"SECRET-OUTPUT"}}', stderr: '' }, R.error],
        ['回部分樹(只有他套件)', tree({ lodash: { version: '4.0.0' } }), R.noPath],
        ['回部分樹(同套件之他版本)', tree({ semver: { version: '7.5.2' } }), R.noPath],
    ]) {
        it(`npm ls ${label}: 該套件列於無法追出之清單(固定原因), 不寫無需更新`, function() {
            respond = () => out
            let logs = []
            let r = run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2')]), logs)
            assert.strict.deepStrictEqual(r.untraced, [{ name: 'semver', version: '7.0.0', ids: ['GHSA-x'], cvss: '', fixed: '7.5.2', reason }])
            assert.strict.equal(r.byOrigin.size, 0)
            let md = mdOf(r)
            assert.strict.ok(!md.includes(noNeed), md)
            assert.strict.ok(md.includes(`## 一、${section}`) && md.includes('**semver@7.0.0**') && md.includes('GHSA-x') && md.includes('7.5.2') && md.includes(`原因：${reason}`), md)
            //原因為固定詞彙, 清單不帶 npm 之輸出
            assert.strict.ok(!md.includes('SECRET-OUTPUT'), md)
            assert.strict.ok(logs.some((v) => v.includes('semver@7.0.0') && v.includes(reason)), logs.join('\n'))
        })
    }

    it('部分追得出、部分追不出: 兩者各列於其節, 追得出者之內容不變', function() {
        respond = semverTree //lodash 之查詢也只回 semver 之樹(部分樹)
        let r = run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2'), m('lodash', '4.0.0', 'GHSA-y')]))
        assert.strict.deepStrictEqual(brief(r), [`lodash@4.0.0 ${R.noPath}`])
        assert.strict.deepStrictEqual(r.cascades, [{ leaf: 'semver@7.0.0', chainStr: '主系統' }])
        let md = mdOf(r)
        assert.strict.ok(md.includes('## 一、待更新套件') && md.includes('## 二、連鎖更新鏈') && md.includes(`## 三、${section}`), md)
        assert.strict.ok(md.indexOf('## 二、') < md.indexOf('## 三、'))
        assert.strict.ok(md.slice(md.indexOf('## 三、')).includes('**lodash@4.0.0**') && !md.slice(md.indexOf('## 三、')).includes('**semver@7.0.0**'), md)
        assert.strict.ok(md.includes('更新 **semver**：7.0.0 → 7.5.2'), md)
        assert.strict.ok(!md.includes(noNeed))
    })

    //npm ls 遇相依問題(如 peer 版本不符)會帶 error 與非 0 離開碼, 樹仍完整: 追得出者照常列, 不因 error 而改列
    it('npm ls 帶錯誤物件而樹中有引入路徑: 照常列於待更新, 不列為追不出', function() {
        respond = () => ({ status: 1, stdout: JSON.stringify({ name: 'prj', version: '1.0.0', problems: ['invalid: x'], error: { code: 'ELSPROBLEMS' }, dependencies: { semver: { version: '7.0.0' } } }), stderr: '' })
        let r = run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2')]))
        assert.strict.deepStrictEqual(r.untraced, [])
        assert.strict.equal(r.byOrigin.size, 1)
    })

    it('套件名含 npm 套件名以外之字元: 不起 npm, 列為追不出', function() {
        let r = run(scanOf([m('Some Binary & co', '1.0', 'CVE-1')]))
        assert.strict.equal(calls.length, 0)
        assert.strict.deepStrictEqual(brief(r), [`Some Binary & co@1.0 ${R.name}`])
        assert.strict.ok(!mdOf(r).includes(noNeed))
    })

    it('追不出者依套件名與版本排序(與掃描結果之順序無關)', function() {
        respond = () => ({ status: 0, stdout: '{}', stderr: '' })
        let ms = [m('zeta', '1.0.0', 'A'), m('alpha', '2.0.0', 'B'), m('alpha', '1.0.0', 'C')]
        let want = ['alpha@1.0.0', 'alpha@2.0.0', 'zeta@1.0.0']
        let names = (u) => u.untraced.map((v) => `${v.name}@${v.version}`)
        assert.strict.deepStrictEqual(names(run(scanOf(ms))), want)
        assert.strict.deepStrictEqual(names(run(scanOf([...ms].reverse()))), want)
    })

    it('已知案例(vue、xlsx)照舊不列入, 亦不列為追不出', function() {
        respond = () => ({ status: 0, stdout: '{}', stderr: '' })
        let r = run(scanOf([m('vue', '2.7.16', 'A'), m('xlsx', '0.18.5', 'B')]))
        assert.strict.equal(calls.length, 0)
        assert.strict.deepStrictEqual(r.untraced, [])
        assert.strict.ok(mdOf(r).includes(noNeed))
    })

    //待更新清單取自 osv 之 markdown 表格; markdown 少列(格式改版等)而 osv.json 有者不得因此漏列(報告之綜合清單取自 osv.json)
    describe('osv.json 有而 markdown 表格未列者', function() {
        let row = '| https://osv.dev/GHSA-md | 5.3 | npm | semver | 7.0.0 | 7.5.2 | test/package-lock.json |'
        let pkg = (name, version, ids) => ({ name, version, ecosystem: 'npm', vulns: ids.map((id) => ({ id })) })

        it('markdown 無表格: osv.json 之套件照樣追引入路徑並列入', function() {
            let r = run(scanOf([], { mdText: 'No issues found', packages: [pkg('semver', '7.0.0', ['GHSA-json', 'GHSA-json2'])] }))
            assert.strict.deepStrictEqual(calls.map((v) => v.cmd), ['npm ls semver --json'])
            let recs = [...r.byOrigin.values()].flatMap((v) => [...v.values()])
            assert.strict.deepStrictEqual(recs.map((v) => [v.leafName, v.leafVersion, v.ids, v.fixed, v.cvss]), [['semver', '7.0.0', ['GHSA-json', 'GHSA-json2'], '', '']])
        })

        it('markdown 與 osv.json 皆列: 不重複, 編號、修補版、CVSS 照舊取自 markdown', function() {
            let r = run(scanOf([], { mdText: row, packages: [pkg('semver', '7.0.0', ['GHSA-other'])] }))
            assert.strict.equal(calls.length, 1)
            let recs = [...r.byOrigin.values()].flatMap((v) => [...v.values()])
            assert.strict.deepStrictEqual(recs.map((v) => [v.ids, v.fixed, v.cvss]), [[['GHSA-md'], '7.5.2', '5.3']])
        })

        it('只在 osv.json 而追不出者列於無法追出之清單', function() {
            respond = () => ({ status: 0, stdout: '{}', stderr: '' })
            let r = run(scanOf([], { mdText: '', packages: [pkg('lodash', '4.0.0', ['GHSA-y'])] }))
            assert.strict.deepStrictEqual(r.untraced.map((v) => [v.name, v.ids]), [['lodash', ['GHSA-y']]])
        })
    })

    //舊形狀(無 untraced)之呼叫照常產出(深層匯入 buildUpdateListMd 者)
    it('buildUpdateListMd: updateList 無 untraced 時視為空', function() {
        let md = mdOf({ byOrigin: new Map(), cascades: [] })
        assert.strict.ok(md.includes(noNeed) && !md.includes(section), md)
    })

})
