import assert from 'assert'
import fs from 'fs'
import path from 'path'
import cp from 'child_process'
import { syncBuiltinESMExports } from 'module'
import { listeningPorts, excludedPorts, startExSbom } from '../src/exsbom.mjs'


//2026-12-15(第 10 項⑤): 套件呼叫外部工具之每一處皆帶時限。exsbom 之系統工具(netstat、netsh、行程清單查詢)原以 spawnSync 呼叫而無時限(系統工具卡住則整個掃描卡住),
//現各帶單次時限 30 秒; 逾時(spawnSync 回 error.code 為 ETIMEDOUT)之處置依各站: netstat 失敗即拋錯(fail-closed, 查不到不可當成沒人占用)、netsh 略過該族、行程清單回空表(只影響提示訊息)。
//行程清單經 wsemi execProcessList(Windows 起 powershell.exe); 2027-01-02 前為 tasklist
describe('exsbom system tools: single time limit', function() {

    let root = path.resolve('./test/_tmp/sysToolTimeout')
    let bak = cp.spawnSync
    let calls = []

    //替身: 所有 spawnSync 皆回逾時之結果(error 為 ETIMEDOUT, status 為 null), 並記錄呼叫之檔名與選項
    let timedOut = () => ({ error: Object.assign(new Error('spawnSync ETIMEDOUT'), { code: 'ETIMEDOUT' }), status: null, signal: 'SIGTERM', stdout: null, stderr: null, pid: 0, output: null })

    before(function() {
        fs.rmSync(root, { recursive: true, force: true })
        fs.mkdirSync(root, { recursive: true })
    })

    beforeEach(function() {
        calls = []
        cp.spawnSync = (file, args, opt) => {
            calls.push({ name: path.basename(String(file)).toLowerCase(), args, opt })
            return timedOut()
        }
        syncBuiltinESMExports()
    })

    afterEach(function() {
        cp.spawnSync = bak
        syncBuiltinESMExports()
    })

    after(function() {
        fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
    })

    it('netstat 逾時: listeningPorts 拋錯(fail-closed, 不把查不到當成沒人占用), 並帶單次時限 30 秒', function() {
        assert.throws(() => listeningPorts(), /^Error: netstat 執行失敗:.*ETIMEDOUT/)
        assert.strict.deepStrictEqual(calls.map((c) => [c.name, c.opt.timeout]), [['netstat.exe', 30000]])
    })

    it('netsh 逾時: excludedPorts 略過該族(回空, 不拋錯), ipv4 與 ipv6 各一次並各帶單次時限 30 秒', function() {
        assert.strict.deepStrictEqual(excludedPorts(), [])
        assert.strict.deepStrictEqual(calls.map((c) => [c.name, c.opt.timeout]), [['netsh.exe', 30000], ['netsh.exe', 30000]])
    })

    it('行程清單查詢逾時: 回空表(只影響提示訊息), 候選埠全被占用時仍以「無可用之埠」拒絕, 訊息列 PID 而不帶映像名稱, 查詢帶單次時限 30 秒', async function() {
        let busy = new Map([[18080, new Set([4321])], [18081, new Set([4322])]])
        let err = await startExSbom(process.execPath, root, () => {}, { snapshot: () => busy, first: 18080, last: 18081 }).then(() => null, (e) => e)
        assert.strict.ok(err instanceof Error)
        assert.strict.match(err.message, /無可用之埠/)
        assert.strict.ok(err.message.includes('埠 18080:PID 4321\n埠 18081:PID 4322'), err.message)
        let ps = calls.filter((c) => c.name === 'powershell.exe')
        assert.strict.equal(ps.length, 1)
        assert.strict.equal(ps[0].opt.timeout, 30000)
    })

    //2026-12-16: 查詢逾時或非 0 離開碼即視為空表——其部分輸出不完整, 不得採用(文件〈系統工具時限〉「回空表」); 修前版採用逾時前已寫出之部分
    let psReturns = (res) => {
        cp.spawnSync = (file, args, opt) => {
            let name = path.basename(String(file)).toLowerCase()
            calls.push({ name, args, opt })
            return name === 'powershell.exe' ? { signal: null, stderr: Buffer.alloc(0), pid: 0, output: null, error: undefined, ...res } : timedOut()
        }
        syncBuiltinESMExports()
    }
    let occupants = async () => {
        let busy = new Map([[18080, new Set([4321])], [18081, new Set([4322])]])
        let err = await startExSbom(process.execPath, root, () => {}, { snapshot: () => busy, first: 18080, last: 18081 }).then(() => null, (e) => e)
        assert.strict.match(err.message, /無可用之埠/)
        return err.message
    }
    //wsemi execProcessList 之 powershell 輸出格式: 起始列、每行程一列「pid ppid 建立時刻 記憶體 CPU 名稱之字元碼」、結束列帶列數
    let code = (s) => [...s].map((c) => c.charCodeAt(0)).join(',')
    let rows = [`4321 4 0 0 0 ${code('ex-sbom.exe')}`, `4322 4 0 0 0 ${code('other.exe')}`]
    let full = Buffer.from(['WSEMI-PROCLIST-BEGIN api', ...rows, 'WSEMI-PROCLIST-END 2', ''].join('\r\n'))
    let partial = Buffer.from(['WSEMI-PROCLIST-BEGIN api', rows[0], ''].join('\r\n'))

    for (let [name, res] of [
        ['逾時且已寫出完整輸出', { error: Object.assign(new Error('spawnSync ETIMEDOUT'), { code: 'ETIMEDOUT' }), status: null, stdout: full }],
        ['非 0 離開碼且有輸出', { status: 1, stdout: full }],
        ['離開碼 0 但帶 error(輸出超過緩衝上限)', { error: Object.assign(new Error('spawnSync ENOBUFS'), { code: 'ENOBUFS' }), status: 0, stdout: full }],
        ['離開碼 0 而輸出不完整(缺結束列)', { status: 0, stdout: partial }],
    ]) {
        it(`行程清單查詢${name}: 視為空表, 訊息只列 PID`, async function() {
            psReturns(res)
            let msg = await occupants()
            assert.strict.ok(msg.includes('埠 18080:PID 4321\n埠 18081:PID 4322'), msg)
            assert.strict.ok(!msg.includes('ex-sbom.exe') && !msg.includes('other.exe') && !msg.includes('另一個 ex-sbom'), msg)
        })
    }

    it('行程清單查詢成功(離開碼 0): 訊息帶映像名稱, ex-sbom 之占用者另註明(上列各案之對照)', async function() {
        psReturns({ status: 0, stdout: full })
        let msg = await occupants()
        assert.strict.ok(msg.includes('埠 18080:PID 4321(ex-sbom.exe),為另一個 ex-sbom,可能是殘留或另一個進行中之掃描\n埠 18081:PID 4322(other.exe)'), msg)
    })

    //2026-12-15(mutcheck 補案, sd1221 exsbom M004~M006、M008、M009、M012、M013): 三個系統工具之其餘呼叫參數一併釘住——
    //引數(netstat -ano、netsh 兩族)、utf8 編碼(輸出解析依賴字串)、不開視窗、netstat 之輸出緩衝上限 16 MB(全表輸出可達數 MB)
    it('各系統工具之呼叫參數固定: 引數、utf8、不開視窗; netstat 之緩衝上限為 16 MB', async function() {
        assert.throws(() => listeningPorts(), /^Error: netstat 執行失敗/)
        //excludedPorts(netsh 兩族)與 processNames(行程清單)由 startExSbom 經選埠與「無可用之埠」之說明呼叫(snapshot 注入, 故不再呼叫 netstat)
        let busy = new Map([[18080, new Set([4321])]])
        await startExSbom(process.execPath, root, () => {}, { snapshot: () => busy, first: 18080, last: 18080 }).then(() => null, () => null)
        let by = (n) => calls.filter((c) => c.name === n)
        let MB16 = 16 * 1024 * 1024

        assert.strict.equal(by('netstat.exe').length, 1)
        assert.strict.deepStrictEqual(by('netstat.exe')[0].args, ['-ano'])
        assert.strict.deepStrictEqual({ encoding: by('netstat.exe')[0].opt.encoding, maxBuffer: by('netstat.exe')[0].opt.maxBuffer, windowsHide: by('netstat.exe')[0].opt.windowsHide }, { encoding: 'utf8', maxBuffer: MB16, windowsHide: true })

        assert.strict.deepStrictEqual(by('netsh.exe').map((c) => c.args), [
            ['int', 'ipv4', 'show', 'excludedportrange', 'protocol=tcp'],
            ['int', 'ipv6', 'show', 'excludedportrange', 'protocol=tcp'],
        ])
        for (let c of by('netsh.exe')) {
            assert.strict.deepStrictEqual({ encoding: c.opt.encoding, windowsHide: c.opt.windowsHide }, { encoding: 'utf8', windowsHide: true })
        }

        assert.strict.equal(by('powershell.exe').length, 1)
        assert.strict.equal(by('powershell.exe')[0].opt.windowsHide, true)
        assert.strict.equal(by('tasklist.exe').length, 0)
    })

})
