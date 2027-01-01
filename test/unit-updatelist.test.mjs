import assert from 'assert'
import cp from 'node:child_process'
import { mock } from 'node:test'
import { syncBuiltinESMExports } from 'node:module'
import { computeUpdateList, buildUpdateListMd, npmLsTimeoutMs, NPM_LS_TIMEOUT_ENV, NPM_LS_MAX_BUFFER } from '../src/updatelist.mjs'
import { fakeLsChild, fakeLsHang } from './tools/wsdStubs.mjs'


//待更新清單之引入路徑取自 npm ls(於掃描目標, 經 shell, 非同步, 有單次時限)。以攔截 child_process.spawn 給定其輸出, 不真起 npm(真實行程之時限見 api-updatelistTimeout)。
//R-UPDATELIST-01: 被掃描工具標注而追不出引入路徑之套件(npm ls 失敗、逾時、回空樹或只回部分樹、套件名不可查詢)一律列於
//「無法追出引入路徑之套件」, 原因為固定詞彙(不帶 npm 之輸出); 不得靜默少列, 亦不得寫「本次無需連鎖更新之項目」
describe('computeUpdateList: npm ls', function() {

    let calls = []
    let spawnBak = null
    let children = []
    //respond(套件名) → npm ls 之結果({ status, stdout, stderr, error? }); 回傳 HANG 者為永不結束。
    //一次取回整棵樹之 npm ls --all --json 以套件名 '--all' 呼叫 respond
    let respond = null
    let HANG = Symbol('hang')

    let tree = (deps) => ({ status: 0, stdout: JSON.stringify({ name: 'prj', version: '1.0.0', dependencies: deps }), stderr: '' })
    let semverTree = () => tree({ semver: { version: '7.0.0' } })

    before(function() {
        spawnBak = cp.spawn
        cp.spawn = (cmd, args, opt) => {
            calls.push({ cmd, args, opt })
            let o = respond(/^npm ls (\S+) --json$/.exec(cmd)[1])
            let c = o === HANG ? fakeLsHang() : fakeLsChild(o)
            children.push(c)
            return c
        }
        syncBuiltinESMExports()
    })

    beforeEach(function() {
        calls = []
        children = []
        respond = semverTree
    })

    after(function() {
        cp.spawn = spawnBak
        syncBuiltinESMExports()
    })

    let m = (name, version, id, fixedIn = '') => ({ name, version, id, fixedIn })
    let scanOf = (matches, o = {}) => ({ osv: { mdText: o.mdText || '', packages: o.packages || [] }, grype: { matches } })
    let target = './scan-target'
    let run = (scan, logs = [], opt = undefined) => computeUpdateList(target, scan, null, (v) => logs.push(v), opt)
    let mdOf = (updateList) => buildUpdateListMd({ target: 'prj/package.json', date: '2026-12-04', updateList })
    let noNeed = '本次無需連鎖更新之項目'
    let section = '無法追出引入路徑之套件'
    let R = {
        noOutput: 'npm ls 無有效輸出',
        timeout: `npm ls 逾時未完成（可設環境變數 ${NPM_LS_TIMEOUT_ENV} 調整時限）`,
        error: 'npm ls 回報錯誤，其相依樹中查無此版本之引入路徑',
        noPath: '相依樹中查無此版本之引入路徑',
        name: '套件名含 npm 套件名以外之字元，未查詢',
    }
    let brief = (u) => u.untraced.map((v) => `${v.name}@${v.version} ${v.reason}`)

    it('起 npm ls 時帶 windowsHide: true(並照舊於掃描目標經 shell 執行)', async function() {
        let r = await run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2')]))
        assert.strict.equal(calls.length, 1)
        assert.strict.equal(calls[0].cmd, 'npm ls semver --json')
        assert.strict.deepStrictEqual(calls[0].args, [])
        assert.strict.equal(calls[0].opt.windowsHide, true)
        assert.strict.equal(calls[0].opt.shell, true)
        assert.strict.equal(calls[0].opt.cwd, target)
        //前提: 替身之輸出確被採用
        assert.strict.deepStrictEqual([...r.byOrigin.keys()], ['主系統 package.json（prj）'])
    })

    //已知案例(不列入清單者)只有預設說明所列之套件名(vue、xlsx); 套件名恰與物件原型之成員同名者照常列入
    it('名為 constructor、toString、__proto__ 等之套件照常列入; vue、xlsx 屬已知案例不列', async function() {
        let names = ['constructor', 'toString', 'hasOwnProperty', '__proto__', 'valueOf', 'isPrototypeOf']
        respond = () => tree({})
        let r = await run(scanOf([...names, 'vue', 'xlsx', 'semver'].map((n) => m(n, '1.0.0', 'GHSA-x'))))
        assert.strict.deepStrictEqual(r.untraced.map((v) => v.name).sort(), [...names, 'semver'].sort())
        respond = (name) => tree(JSON.parse(`{ "${name}": { "version": "1.0.0" } }`))
        let r2 = await run(scanOf(names.map((n) => m(n, '1.0.0', 'GHSA-x'))))
        assert.strict.deepStrictEqual(r2.untraced, [])
        let md = mdOf(r2)
        for (let n of names) assert.strict.ok(md.includes(`更新 **${n}**：1.0.0`), n)
    })

    it('npm ls 之環境變數取自呼叫端所給(未給為 process.env)', async function() {
        let env = { W_PROBE: '1' }
        await run(scanOf([m('semver', '7.0.0', 'GHSA-x')]), [], { env })
        assert.strict.equal(calls[0].opt.env, env)
        await run(scanOf([m('semver', '7.0.0', 'GHSA-x')]))
        assert.strict.equal(calls[1].opt.env, process.env)
    })

    it('全部追得出者: untraced 為空, 清單不出現該節', async function() {
        let r = await run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2')]))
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
        it(`npm ls ${label}: 該套件列於無法追出之清單(固定原因), 不寫無需更新`, async function() {
            respond = () => out
            let logs = []
            let r = await run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2')]), logs)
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

    it('部分追得出、部分追不出: 兩者各列於其節, 追得出者之內容不變', async function() {
        respond = semverTree //lodash 之查詢也只回 semver 之樹(部分樹)
        let r = await run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2'), m('lodash', '4.0.0', 'GHSA-y')]))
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
    it('npm ls 帶錯誤物件而樹中有引入路徑: 照常列於待更新, 不列為追不出', async function() {
        respond = () => ({ status: 1, stdout: JSON.stringify({ name: 'prj', version: '1.0.0', problems: ['invalid: x'], error: { code: 'ELSPROBLEMS' }, dependencies: { semver: { version: '7.0.0' } } }), stderr: '' })
        let r = await run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2')]))
        assert.strict.deepStrictEqual(r.untraced, [])
        assert.strict.equal(r.byOrigin.size, 1)
    })

    it('套件名含 npm 套件名以外之字元: 不起 npm, 列為追不出', async function() {
        let r = await run(scanOf([m('Some Binary & co', '1.0', 'CVE-1')]))
        assert.strict.equal(calls.length, 0)
        assert.strict.deepStrictEqual(brief(r), [`Some Binary & co@1.0 ${R.name}`])
        assert.strict.ok(!mdOf(r).includes(noNeed))
    })

    it('追不出者依套件名與版本排序(與掃描結果之順序無關)', async function() {
        respond = () => ({ status: 0, stdout: '{}', stderr: '' })
        let ms = [m('zeta', '1.0.0', 'A'), m('alpha', '2.0.0', 'B'), m('alpha', '1.0.0', 'C')]
        let want = ['alpha@1.0.0', 'alpha@2.0.0', 'zeta@1.0.0']
        let names = (u) => u.untraced.map((v) => `${v.name}@${v.version}`)
        assert.strict.deepStrictEqual(names(await run(scanOf(ms))), want)
        assert.strict.deepStrictEqual(names(await run(scanOf([...ms].reverse()))), want)
    })

    it('已知案例(vue、xlsx)照舊不列入, 亦不列為追不出', async function() {
        respond = () => ({ status: 0, stdout: '{}', stderr: '' })
        let r = await run(scanOf([m('vue', '2.7.16', 'A'), m('xlsx', '0.18.5', 'B')]))
        assert.strict.equal(calls.length, 0)
        assert.strict.deepStrictEqual(r.untraced, [])
        assert.strict.ok(mdOf(r).includes(noNeed))
    })

    //規格: R-UPDATELIST-02(2027-01-02)可查詢之風險套件二個以上時先以 npm ls --all 一次取回整棵樹、於記憶體追路徑;
    //取不到或樹中查無者才逐套件查詢, 故結果與原因同逐套件者
    describe('一次取回整棵樹(npm ls --all)', function() {

        let cmds = () => calls.map((v) => v.cmd)
        let both = () => [m('semver', '7.0.0', 'GHSA-x', '7.5.2'), m('lodash', '4.0.0', 'GHSA-y')]
        let bothDeps = { 'semver': { version: '7.0.0' }, 'w-mid': { version: '1.0.0', dependencies: { lodash: { version: '4.0.0' } } } }
        let chains = [{ leaf: 'semver@7.0.0', chainStr: '主系統' }, { leaf: 'lodash@4.0.0', chainStr: 'w-mid → 主系統' }]
        let fallbackLog = '[update-list] 一次取回相依樹未成，改逐套件查詢'

        it('樹中查得者只起一次 npm ls, 於掃描目標經 shell、隱藏視窗、帶呼叫端之環境變數', async function() {
            respond = () => tree(bothDeps)
            let logs = []
            let env = { W_PROBE: '1' }
            let r = await run(scanOf(both()), logs, { env })
            assert.strict.deepStrictEqual(cmds(), ['npm ls --all --json'])
            let o = calls[0].opt
            assert.strict.deepStrictEqual([o.cwd, o.shell, o.windowsHide, o.env], [target, true, true, env])
            assert.strict.deepStrictEqual(r.cascades, chains)
            assert.strict.deepStrictEqual(r.untraced, [])
            assert.strict.deepStrictEqual(logs, [])
        })

        it('樹中查無者逐套件查詢, 原因取自該查詢而非整棵樹', async function() {
            let withError = (deps) => ({ status: 1, stdout: JSON.stringify({ name: 'prj', error: { code: 'ELSPROBLEMS' }, dependencies: deps }), stderr: '' })
            //整棵樹無錯誤物件、該套件之查詢帶錯誤物件
            respond = (name) => (name === '--all' ? tree({ semver: { version: '7.0.0' } }) : withError({}))
            let r = await run(scanOf(both()))
            assert.strict.deepStrictEqual(cmds(), ['npm ls --all --json', 'npm ls lodash --json'])
            assert.strict.deepStrictEqual(brief(r), [`lodash@4.0.0 ${R.error}`])
            //整棵樹帶錯誤物件(他處之相依問題)、該套件之查詢無
            calls = []
            respond = (name) => (name === '--all' ? withError({ semver: { version: '7.0.0' } }) : tree({}))
            r = await run(scanOf(both()))
            assert.strict.deepStrictEqual(brief(r), [`lodash@4.0.0 ${R.noPath}`])
            assert.strict.deepStrictEqual(r.cascades, [{ leaf: 'semver@7.0.0', chainStr: '主系統' }])
        })

        it('整棵樹取不到(輸出不是 JSON、JSON 之 null、無法啟動)即逐套件查詢, 不列為追不出, 日誌記一行', async function() {
            for (let [label, bad] of [['text', { status: 1, stdout: 'not json', stderr: '' }], ['null', { status: 0, stdout: 'null', stderr: '' }], ['spawn', { error: new Error('spawn boom') }]]) {
                calls = []
                respond = (name) => (name === '--all' ? bad : tree(bothDeps))
                let logs = []
                let r = await run(scanOf(both()), logs)
                assert.strict.deepStrictEqual(cmds(), ['npm ls --all --json', 'npm ls semver --json', 'npm ls lodash --json'], label)
                assert.strict.deepStrictEqual(r.cascades, chains, label)
                assert.strict.deepStrictEqual(logs, [fallbackLog], label)
            }
        })

        it('只有一個可查詢之套件時不取整棵樹; 套件名不可查詢者即使樹中有亦列為追不出', async function() {
            let r = await run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2'), m('a b', '1.0', 'CVE-1')]))
            assert.strict.deepStrictEqual(cmds(), ['npm ls semver --json'])
            assert.strict.deepStrictEqual(brief(r), [`a b@1.0 ${R.name}`])
            calls = []
            respond = () => tree({ ...bothDeps, 'a b': { version: '1.0' } })
            r = await run(scanOf([...both(), m('a b', '1.0', 'CVE-1')]))
            assert.strict.deepStrictEqual(cmds(), ['npm ls --all --json'])
            assert.strict.deepStrictEqual(brief(r), [`a b@1.0 ${R.name}`])
        })

        it('整棵樹之輸出上限同逐套件查詢(70 MiB 不視為超量)', async function() {
            respond = () => ({ status: 0, stdout: tree(bothDeps).stdout + ' '.repeat(70 * 1024 * 1024), stderr: '' })
            let r = await run(scanOf(both()))
            assert.strict.deepStrictEqual(cmds(), ['npm ls --all --json'])
            assert.strict.deepStrictEqual(r.cascades, chains)
        })
    })

    //待更新清單取自 osv 之 markdown 表格; markdown 少列(格式改版等)而 osv.json 有者不得因此漏列(報告之綜合清單取自 osv.json)
    describe('osv.json 有而 markdown 表格未列者', function() {
        let row = '| https://osv.dev/GHSA-md | 5.3 | npm | semver | 7.0.0 | 7.5.2 | test/package-lock.json |'
        let pkg = (name, version, ids) => ({ name, version, ecosystem: 'npm', vulns: ids.map((id) => ({ id })) })

        it('markdown 無表格: osv.json 之套件照樣追引入路徑並列入', async function() {
            let r = await run(scanOf([], { mdText: 'No issues found', packages: [pkg('semver', '7.0.0', ['GHSA-json', 'GHSA-json2'])] }))
            assert.strict.deepStrictEqual(calls.map((v) => v.cmd), ['npm ls semver --json'])
            let recs = [...r.byOrigin.values()].flatMap((v) => [...v.values()])
            assert.strict.deepStrictEqual(recs.map((v) => [v.leafName, v.leafVersion, v.ids, v.fixed, v.cvss]), [['semver', '7.0.0', ['GHSA-json', 'GHSA-json2'], '', '']])
        })

        it('markdown 與 osv.json 皆列: 不重複, 編號、修補版、CVSS 照舊取自 markdown', async function() {
            let r = await run(scanOf([], { mdText: row, packages: [pkg('semver', '7.0.0', ['GHSA-other'])] }))
            assert.strict.equal(calls.length, 1)
            let recs = [...r.byOrigin.values()].flatMap((v) => [...v.values()])
            assert.strict.deepStrictEqual(recs.map((v) => [v.ids, v.fixed, v.cvss]), [[['GHSA-md'], '7.5.2', '5.3']])
        })

        it('只在 osv.json 而追不出者列於無法追出之清單', async function() {
            respond = () => ({ status: 0, stdout: '{}', stderr: '' })
            let r = await run(scanOf([], { mdText: '', packages: [pkg('lodash', '4.0.0', ['GHSA-y'])] }))
            assert.strict.deepStrictEqual(r.untraced.map((v) => [v.name, v.ids]), [['lodash', ['GHSA-y']]])
        })
    })

    //舊形狀(無 untraced)之呼叫照常產出(深層匯入 buildUpdateListMd 者)
    it('buildUpdateListMd: updateList 無 untraced 時視為空', function() {
        let md = mdOf({ byOrigin: new Map(), cascades: [] })
        assert.strict.ok(md.includes(noNeed) && !md.includes(section), md)
    })

    //2026-12-15: npm ls 改非同步並加單次時限(原 spawnSync 無時限、阻塞事件迴圈)
    describe('單次時限(timeoutMs; WScanDep 取自 W_NPM_LS_TIMEOUT)', function() {

        it('npm ls 逾時: 列於無法追出之清單(固定原因,含調整變數名), 不重試, 該子行程被結束, 其餘套件照常', async function() {
            respond = (name) => (name === 'lodash' || name === '--all' ? HANG : semverTree())
            let logs = []
            let r = await run(scanOf([m('lodash', '4.0.0', 'GHSA-y'), m('semver', '7.0.0', 'GHSA-x', '7.5.2')]), logs, { timeoutMs: 100 })
            //逾時者列為追不出; 其後之 semver 照常追得出
            assert.strict.deepStrictEqual(brief(r), [`lodash@4.0.0 ${R.timeout}`])
            assert.strict.deepStrictEqual(r.cascades, [{ leaf: 'semver@7.0.0', chainStr: '主系統' }])
            //逾時不重試: 整棵樹之查詢逾時後逐套件查詢, lodash 與 semver 各只起一次
            assert.strict.deepStrictEqual(calls.map((v) => v.cmd), ['npm ls --all --json', 'npm ls lodash --json', 'npm ls semver --json'])
            //逾時之子行程已被結束(殺樹之後援 child.kill(); 假子行程之 pid 為 0 屬無效 PID, wsemi 不殺任何行程)
            assert.strict.deepStrictEqual([children[0].kills, children[1].kills], [1, 1])
            assert.strict.ok(logs.includes('[update-list] npm ls --all 逾時(超過 0.1 秒未完成),結束 npm ls --all 子行程樹(PID 0)未確認成功(taskkill 離開碼 null);可設環境變數 W_NPM_LS_TIMEOUT(秒)調整時限'), logs.join('\n'))
            assert.strict.ok(logs.includes('[update-list] 一次取回相依樹未成，改逐套件查詢'), logs.join('\n'))
            //日誌之說明取自 runTool 之訊息(2026-12-15 mutcheck 後改: 原另寫一份,於殺樹未確認時仍稱「已結束」); 假子行程之 PID 為 0, 殺樹未確認, 故如實寫「未確認成功」
            assert.strict.ok(logs.includes('[update-list] npm ls lodash 逾時(超過 0.1 秒未完成),結束 npm ls lodash 子行程樹(PID 0)未確認成功(taskkill 離開碼 null);可設環境變數 W_NPM_LS_TIMEOUT(秒)調整時限'), logs.join('\n'))
            let md = mdOf(r)
            assert.strict.ok(md.includes(`## 三、${section}`) && md.includes(`原因：${R.timeout}`), md)
        })

        it('逾時之原因為固定詞彙, 不帶時限數值或 npm 之輸出', async function() {
            respond = () => HANG
            let r = await run(scanOf([m('lodash', '4.0.0', 'GHSA-y')]), [], { timeoutMs: 100 })
            assert.strict.equal(r.untraced[0].reason, R.timeout)
            assert.strict.equal(/\d/.test(r.untraced[0].reason), false, r.untraced[0].reason)
        })

        it('未給 timeoutMs 時用預設 60 秒(以未逾時之正常回應確認不誤用 0 或過小之值)', async function() {
            let r = await run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2')]))
            assert.strict.equal(r.untraced.length, 0)
            assert.strict.equal(r.byOrigin.size, 1)
        })

        it('npmLsTimeoutMs: 預設 60 秒、秒換算毫秒、不合法值拋錯並指明變數名', function() {
            assert.strict.equal(npmLsTimeoutMs({}), 60000)
            assert.strict.equal(npmLsTimeoutMs({ [NPM_LS_TIMEOUT_ENV]: '  ' }), 60000)
            assert.strict.equal(npmLsTimeoutMs({ [NPM_LS_TIMEOUT_ENV]: '5' }), 5000)
            assert.strict.equal(npmLsTimeoutMs({ [NPM_LS_TIMEOUT_ENV]: '0.5' }), 500)
            for (let bad of ['0', '-1', 'abc', '1e400', '2147484', '0x10']) {
                assert.strict.throws(() => npmLsTimeoutMs({ [NPM_LS_TIMEOUT_ENV]: bad }), /W_NPM_LS_TIMEOUT 須為正數/, bad)
            }
        })

        it('npm ls 無法啟動(error 事件): 重試一次後列為無有效輸出, 不當作逾時', async function() {
            respond = () => ({ error: new Error('spawn boom') })
            let logs = []
            let r = await run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2')]), logs, { timeoutMs: 100 })
            assert.strict.deepStrictEqual(brief(r), [`semver@7.0.0 ${R.noOutput}`])
            assert.strict.equal(calls.length, 2)
            //mutcheck 補案(sd1221 updatelist M014、M015、M038): 無法啟動之說明(稱呼含套件名、原因)併入日誌之 stderr 片段
            assert.strict.ok(logs.includes('[update-list] npm ls semver 無有效輸出（stdout 0 字元；stderr: npm ls semver 執行錯誤: spawn boom）'), logs.join('\n'))
        })

        //mutcheck 補案(sd1221 updatelist M059、M060): 預設 60 秒為時限之邊界值——假時鐘(只置換 setTimeout)推到差 1 毫秒時仍未逾時, 再 1 毫秒即逾時並結束子行程
        it('未給 timeoutMs 之預設時限恰為 60 秒(假時鐘: 差 1 毫秒不逾時, 到期即逾時)', async function() {
            let flush = async () => {
                for (let i = 0; i < 20; i++) await Promise.resolve()
            }
            respond = () => HANG
            mock.timers.enable({ apis: ['setTimeout'] })
            try {
                let logs = []
                let p = run(scanOf([m('lodash', '4.0.0', 'GHSA-y')]), logs)
                await flush()
                assert.strict.equal(calls.length, 1, '應已起 npm ls')
                mock.timers.tick(59999)
                await flush()
                assert.strict.equal(children[0].kills, 0, '差 1 毫秒不應逾時')
                mock.timers.tick(1)
                await flush()
                assert.strict.equal(children[0].kills, 1, '到期即逾時並結束子行程')
                let r = await p
                assert.strict.deepStrictEqual(brief(r), [`lodash@4.0.0 ${R.timeout}`])
                assert.strict.ok(logs.some((v) => v.startsWith('[update-list] npm ls lodash 逾時(超過 1 分鐘未完成)')), logs.join('\n'))
            }
            finally {
                mock.timers.reset()
            }
        })

        //mutcheck 補案(sd1221 updatelist M020~M026): 單次 npm ls 之輸出上限為 128 MiB(runTool 預設 64 MiB 不足以容納大型相依樹之完整 JSON); 70 MiB 之輸出不視為超量
        it('輸出上限 128 MiB: 常數值固定, 且 70 MiB 之輸出(超過 runTool 預設 64 MiB)不視為超量', async function() {
            assert.strict.equal(NPM_LS_MAX_BUFFER, 134217728)
            respond = () => ({ status: 0, stdout: ' '.repeat(70 * 1024 * 1024), stderr: '' })
            let logs = []
            let r = await run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2')]), logs)
            assert.strict.deepStrictEqual(brief(r), [`semver@7.0.0 ${R.noOutput}`])
            //非 JSON 之空白輸出: 無有效輸出(stdout 去空白後 0 字元), stderr 片段為空(不是「輸出超過」)
            assert.strict.ok(logs.includes('[update-list] npm ls semver 無有效輸出（stdout 0 字元；stderr: ）'), logs.join('\n').slice(0, 600))
        })
    })

    //stderr 片段寫入日誌前先經 wsemi maskDiagText(遮憑證、單行化、至多 120 字元)
    describe('日誌中之 stderr 片段(無有效輸出時)', function() {
        let logOf = async (stderr) => {
            respond = () => ({ status: 1, stdout: '', stderr })
            let logs = []
            await run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2')]), logs)
            let line = logs.find((v) => v.includes('npm ls semver 無有效輸出'))
            assert.strict.ok(line, logs.join('\n'))
            return line
        }

        it('憑證(權杖、網址帳密、Bearer)被遮, 不寫入日誌', async function() {
            let line = await logOf('npm error token=SECRETTOKEN123 registry http://usr:PASSWD99@host:4873/ Authorization: Bearer abcdef0123456789')
            assert.strict.ok(!line.includes('SECRETTOKEN123') && !line.includes('PASSWD99') && !line.includes('abcdef0123456789'), line)
            assert.strict.ok(line.includes('token=***'), line)
        })

        it('換行與雙向、零寬字元被單行化或換成 ?, 日誌行不被 stderr 拆行或改寫顯示', async function() {
            let line = await logOf('first\nsecond\r\nthird\u{202e}evil\u{200b}x')
            assert.strict.equal(/[\r\n\u{202e}\u{200b}]/u.test(line), false, JSON.stringify(line))
            assert.strict.ok(line.includes('first second third?evil?x'), line)
        })

        it('至多 120 字元(超過者截斷並接 ...)', async function() {
            let line = await logOf('x'.repeat(500))
            let frag = line.slice(line.indexOf('stderr: ') + 'stderr: '.length, line.lastIndexOf('）'))
            assert.strict.equal(frag, `${'x'.repeat(120)}...`)
        })

        it('stderr 為空: 片段為空, 不拋錯', async function() {
            let line = await logOf('')
            assert.strict.ok(line.includes('stderr: ）'), line)
        })

        //mutcheck 補案(sd1221 updatelist M042、M044、M046): 日誌行之 stdout 字元數為去前後空白後之長度(空輸出為 0)
        it('日誌行寫 stdout 去前後空白後之字元數(空輸出 0 字元; 非 JSON 之 "  not json  " 為 8 字元)', async function() {
            let line0 = await logOf('e')
            assert.strict.equal(line0, '[update-list] npm ls semver 無有效輸出（stdout 0 字元；stderr: e）')
            respond = () => ({ status: 0, stdout: '  not json  ', stderr: 'e' })
            let logs = []
            await run(scanOf([m('semver', '7.0.0', 'GHSA-x', '7.5.2')]), logs)
            assert.strict.ok(logs.includes('[update-list] npm ls semver 無有效輸出（stdout 8 字元；stderr: e）'), logs.join('\n'))
        })
    })

})
