import fs from 'fs'
import path from 'path'
import assert from 'assert'
import { spawn } from 'child_process'
import execProcessKillPid from 'wsemi/src/execProcessKillPid.mjs'
import { pidAlive, waitFor } from './tools/taskkillHijack.mjs'


//2026-12-15: 待更新清單之 npm ls 改非同步並加單次時限(改前為 spawnSync 且無時限: npm ls 卡住則整個掃描卡住、事件迴圈被擋、行程樹遺留)。
//規格: ①npm ls 卡住時, 時限一到即結束其整個行程樹(npm.cmd 之 shell 與其子行程), 該套件改列入「無法追出引入路徑」並寫固定詞彙之原因, 其餘照常;
//②等待期間事件迴圈照常運作(非同步); ③正常輸出時結果之順序同掃描結果之順序。
//以真實行程驗證(替身 npm 置於 PATH 前端, test/tools/fakeNpm/): 被測函數於獨立子行程(test/tools/npmLsChild.mjs)執行, 外層以牆鐘時間判懸置並結束整個樹(改前版本會懸置)
describe('computeUpdateList: single time limit of npm ls (real processes, fake npm)', function() {
    this.timeout(90000)

    let root = path.resolve('./test/_tmp/updatelistTimeout')
    let fakeNpmDir = path.resolve('./test/tools/fakeNpm')
    let childFile = path.resolve('./test/tools/npmLsChild.mjs')
    let target = path.join(root, 'prj')
    let seq = 0

    let scanOf = (...leaves) => ({ osv: { mdText: '' }, grype: { matches: leaves.map(([name, version]) => ({ name, version, id: `GHSA-${name}`, severity: 'High', fixedIn: '9.9.9' })) } })

    before(function() {
        fs.rmSync(root, { recursive: true, force: true })
        fs.mkdirSync(target, { recursive: true })
    })

    after(function() {
        fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
    })

    //runChild, 於子行程跑 computeUpdateList; wallMs 內未結束者視為懸置, 結束其整個行程樹(killedByWall 為 true)
    let runChild = (kase, extraEnv, wallMs) => new Promise((resolve, reject) => {
        let pathKey = Object.keys(process.env).find((k) => k.toLowerCase() === 'path') || 'PATH'
        let env = { ...process.env, ...extraEnv, NPM_LS_CASE: JSON.stringify(kase), [pathKey]: `${fakeNpmDir}${path.delimiter}${process.env[pathKey] || ''}` }
        delete env.W_NPM_LS_TIMEOUT
        let child = spawn(process.execPath, [childFile], { env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
        let out = ''
        let err = ''
        let killedByWall = false
        child.stdout.on('data', (d) => {
            out += d
        })
        child.stderr.on('data', (d) => {
            err += d
        })
        let wall = setTimeout(() => {
            killedByWall = true
            execProcessKillPid(child.pid, { timeout: 15000, returnDetail: true, useSync: true })
        }, wallMs)
        child.on('error', reject)
        child.on('close', (code) => {
            clearTimeout(wall)
            let m = /@@RESULT@@(.*)\r?\n/.exec(out)
            resolve({ code, killedByWall, result: m ? JSON.parse(m[1]) : null, out, err })
        })
    })

    it('should end a never-finishing npm ls at the time limit with the whole process tree, list the package as untraced with the fixed reason, and keep the event loop running meanwhile', async function() {
        let pidFile = path.join(root, `hang-${++seq}.pid`)
        let t0 = Date.now()
        let r = await runChild({ target, scan: scanOf(['semver', '7.0.0']), timeoutMs: 2000 }, { FAKE_NPM_LS_MODE: 'hang', FAKE_NPM_PIDFILE: pidFile }, 40000)
        let ms = Date.now() - t0
        assert.strict.equal(r.killedByWall, false, `卡住之 npm ls 未在時限內被結束(子行程懸置): ${r.err}`)
        assert.strict.equal(r.code, 0, r.err)
        assert.strict.ok(ms < 30000, `耗時 ${ms} 毫秒`)
        //規格①: 改列入追不出引入路徑者, 原因為固定詞彙(不帶 npm 之輸出), 並提示調整之環境變數
        assert.strict.deepStrictEqual(r.result.untraced.map((u) => `${u.name}@${u.version}|${u.reason}`), ['semver@7.0.0|npm ls 逾時未完成（可設環境變數 W_NPM_LS_TIMEOUT 調整時限）'])
        assert.strict.ok(r.result.logs.some((m) => /^\[update-list\] npm ls semver 逾時\(超過 .+未完成\),已結束 npm ls semver 子行程樹\(已脫離父子鏈之行程不在內\);可設環境變數 W_NPM_LS_TIMEOUT\(秒\)調整時限$/.test(m)), JSON.stringify(r.result.logs))
        assert.strict.equal(r.result.logs.filter((m) => m.includes('逾時(超過')).length, 1, '逾時不重試(同一指令卡住, 再等一輪只是加倍等待)')
        //規格②: 非同步等待, 事件迴圈之計時器(每 20 毫秒)於 2 秒之等待期間照常觸發(同步之 spawnSync 時為 0 或個位數)
        assert.strict.ok(r.result.ticks >= 20, `事件迴圈於等待期間之計時器觸發次數 ${r.result.ticks}`)
        //樹狀結束: 替身 npm 之行程(npm.cmd 之 shell 之下之 node)已不存在
        let pid = Number(fs.readFileSync(pidFile, 'utf8'))
        assert.strict.ok(Number.isInteger(pid) && pid > 0)
        assert.strict.equal(await waitFor(() => !pidAlive(pid), 10000), true, `替身 npm 之行程 ${pid} 於時限後仍存活`)
    })

    it('should limit each package separately: after a timeout the next package is still queried, in the order of the scan result', async function() {
        let pidFile = path.join(root, `hang-${++seq}.pid`)
        let r = await runChild({ target, scan: scanOf(['semver', '7.0.0'], ['dep-a', '1.0.0']), timeoutMs: 1500 }, { FAKE_NPM_LS_MODE: 'hang', FAKE_NPM_PIDFILE: pidFile }, 40000)
        assert.strict.equal(r.killedByWall, false, r.err)
        assert.strict.equal(r.code, 0, r.err)
        assert.strict.deepStrictEqual(r.result.untraced.map((u) => u.name), ['dep-a', 'semver']) //untraced 依套件名排序
        assert.strict.deepStrictEqual(r.result.logs.filter((m) => m.includes('逾時(超過')).map((m) => /^\[update-list\] npm ls (\S+) /.exec(m)[1]), ['--all', 'semver', 'dep-a'], '整棵樹之查詢逾時後, 依掃描結果之順序逐一查詢, 各自套用時限')
    })

    it('should trace the paths from a normal npm ls output, with the results in the order of the scan result', async function() {
        let tree = { name: 'prj', version: '1.0.0', dependencies: { 'dep-a': { version: '1.0.0', dependencies: { semver: { version: '7.0.0' } } } } }
        let r = await runChild({ target, scan: scanOf(['semver', '7.0.0'], ['dep-a', '1.0.0']), timeoutMs: 20000 }, { FAKE_NPM_LS_MODE: 'tree', FAKE_NPM_LS_OUT: JSON.stringify(tree) }, 40000)
        assert.strict.equal(r.killedByWall, false, r.err)
        assert.strict.equal(r.code, 0, r.err)
        assert.strict.deepStrictEqual(r.result.untraced, [])
        assert.strict.deepStrictEqual(r.result.cascades, [{ leaf: 'semver@7.0.0', chainStr: '主系統' }, { leaf: 'dep-a@1.0.0', chainStr: '主系統' }])
        assert.strict.deepStrictEqual(r.result.origins, ['主系統 package.json（prj）'])
        assert.strict.deepStrictEqual(r.result.logs, [])
    })

    //命令注入之防護: 套件名先驗字元, 含 shell 特殊字元者不啟動任何行程(不呼叫 npm)
    it('should not start npm for a package name with characters outside npm package names', async function() {
        let pidFile = path.join(root, `inject-${++seq}.pid`)
        let r = await runChild({ target, scan: scanOf(['a&b', '1.0.0'], ['x y', '1.0.0']), timeoutMs: 5000 }, { FAKE_NPM_LS_MODE: 'hang', FAKE_NPM_PIDFILE: pidFile }, 30000)
        assert.strict.equal(r.killedByWall, false, r.err)
        assert.strict.deepStrictEqual(r.result.untraced.map((u) => `${u.name}|${u.reason}`), ['a&b|套件名含 npm 套件名以外之字元，未查詢', 'x y|套件名含 npm 套件名以外之字元，未查詢'])
        assert.strict.equal(fs.existsSync(pidFile), false, '不得啟動 npm')
    })

})
