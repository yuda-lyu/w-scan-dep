import assert from 'assert'
import fs from 'fs'
import net from 'net'
import path from 'path'
import cp from 'child_process'
import { pathToFileURL } from 'url'
import { syncBuiltinESMExports } from 'module'
import { portListeners, ownsPort, startExSbom, captureExSbom } from '../src/exsbom.mjs'
import { injectPsFault } from './tools/psFault.mjs'
import { makeHijackDir, withHijackedPath, bareTaskkillStatus } from './tools/taskkillHijack.mjs'


//埠之監聽者之身分確認(2026-10-30, Gitea #24 之 TCP 表異常)之真實環境案: 真實之 netstat、Get-NetTCPConnection 與真實之監聽行程, 不以替身代替系統查詢
//(替身案見 unit-exsbom.test.mjs〈exsbom portListeners 與 ownsPort〉)。Windows 11 26300(KB5127936)之系統 TCP 狀態值錯誤,
//netstat 會整列漏列新起之監聽(本機實測新起之監聽約半數不在 netstat 輸出中), 修前以 netstat 全表判定之 ownsPort 因而隨機誤判。
//埠固定且 ≥ 8000(不隨機): 本檔 8991~8996、9001, 他檔之夾具伺服器皆改由作業系統配發(listen(0)), 另有 18080~18180(ex-sbom 之候選埠)。
//本檔之埠為被測之「埠之監聽者查詢」之對象(netstat 與 Get-NetTCPConnection 查指定埠, 且須與 ex-sbom 之候選埠規則並存), 故固定不改。
//只綁本機迴圈位址, 不觸發防火牆詢問
describe('exsbom 埠之監聽者之身分確認(真實環境)', function() {
    this.timeout(180000)

    let root = path.resolve('./test/_tmp/exsbomPort')
    let holdPort = path.resolve('./test/tools/holdPort.mjs')
    let fakeExSbom = path.resolve('./test/tools/fakeExSbom.mjs') //扮 ex-sbom: 讀 PORT, 只綁 127.0.0.1, 標題為 ex-sbom
    let procs = []
    let servers = []

    //起一個占用 port 之子程序, 待其印出 listening(事件)才回傳
    let hold = async (port, host = '127.0.0.1') => {
        let child = cp.spawn(process.execPath, [holdPort, String(port), host], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
        procs.push(child)
        let err = ''
        child.stderr.on('data', (d) => {
            err += d
        })
        await new Promise((resolve, reject) => {
            child.stdout.once('data', resolve)
            child.once('exit', (code) => reject(new Error(`holdPort exited ${code}: ${err}`)))
        })
        return child
    }
    let exited = (child) => (child.exitCode !== null || child.signalCode !== null ? Promise.resolve() : new Promise((resolve) => child.once('exit', resolve)))
    let stop = async (child) => {
        child.kill()
        await exited(child)
    }
    let refused = (port) => new Promise((resolve) => {
        let s = net.connect(port, '127.0.0.1')
        s.once('connect', () => {
            s.destroy()
            resolve(false)
        })
        s.once('error', () => resolve(true))
    })

    beforeEach(function() {
        fs.rmSync(root, { recursive: true, force: true })
        fs.mkdirSync(root, { recursive: true })
    })

    afterEach(async function() {
        for (let c of procs.splice(0)) {
            await stop(c)
        }
        for (let s of servers.splice(0)) {
            await new Promise((resolve) => s.close(resolve))
        }
    })

    after(function() {
        fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
    })

    //規格: 該埠之監聽 PID 集合恰為 {本次子程序} 才算身分確認; 結束後 → 查無(空集合, 非失敗)
    it('真實監聽之子程序:認得其 PID(集合恰為 {PID});其結束後查得空集合而不 ok', async function() {
        let child = await hold(8991)
        let r = ownsPort(8991, child.pid)
        assert.strict.strictEqual(r.ok, true, `set=${[...r.set]}`)
        assert.strict.deepEqual([...r.set], [child.pid])
        assert.strict.deepEqual(portListeners(8991), [child.pid])
        await stop(child)
        let g = ownsPort(8991, child.pid)
        assert.strict.strictEqual(g.ok, false)
        assert.strict.strictEqual(g.set.size, 0)
    })

    //規格: 同埠並存之他服務(各綁不同之本機迴圈位址)須被看見 → 不 ok(修前漏列任一者即誤判為「恰為本次」或「已非本次」)
    it('同埠並存之他監聽者(本行程綁 127.0.0.2,子程序綁 127.0.0.1):集合含兩者,不 ok', async function() {
        let child = await hold(8992, '127.0.0.1')
        let own = net.createServer((s) => s.destroy())
        servers.push(own)
        await new Promise((resolve, reject) => {
            own.once('error', reject)
            own.listen(8992, '127.0.0.2', resolve)
        })
        let r = ownsPort(8992, child.pid)
        assert.strict.strictEqual(r.ok, false)
        assert.strict.deepEqual([...r.set].sort((a, b) => a - b), [child.pid, process.pid].sort((a, b) => a - b))
        //以本行程為本次者同理不 ok(子程序亦為他監聽者)
        assert.strict.strictEqual(ownsPort(8992, process.pid).ok, false)
    })

    //規格: 「已確認無人」不是失敗: 空集合、不拋錯
    it('無人監聽之埠:空集合、不 ok、不拋錯', function() {
        assert.strict.deepEqual(portListeners(8993), [])
        let r = ownsPort(8993, process.pid)
        assert.strict.strictEqual(r.ok, false)
        assert.strict.strictEqual(r.set.size, 0)
    })

    //規格: startExSbom 以「該埠之監聽 PID 恰為本次子程序」為就緒條件。以 node 之 --import 預載 fakeExSbom 扮 ex-sbom 執行檔(自 process.env 之 NODE_OPTIONS 繼承)
    //startExSbom 啟動之子程序一律記入 procs(攔截 cp.spawn,須 syncBuiltinESMExports 才對以具名匯入取用 spawn 之 exsbom.mjs 生效),
    //缺陷時(例如不結束本次子程序)由 afterEach 結束之, 不留殘留而使 mocha 無法結束; 結束後還原並再同步一次
    let withFake = async (fn) => {
        let bakEnv = process.env.NODE_OPTIONS
        let bakSpawn = cp.spawn
        process.env.NODE_OPTIONS = `--import=${pathToFileURL(fakeExSbom).href}`
        cp.spawn = (...a) => {
            let c = bakSpawn(...a)
            procs.push(c)
            return c
        }
        syncBuiltinESMExports()
        try {
            return await fn()
        }
        finally {
            cp.spawn = bakSpawn
            syncBuiltinESMExports()
            if (bakEnv === undefined) delete process.env.NODE_OPTIONS
            else process.env.NODE_OPTIONS = bakEnv
        }
    }

    it('startExSbom:新起之監聽經真實查詢確認為本次子程序後就緒(修前隨系統 TCP 表之漏列而逾時換埠)', async function() {
        let ex = await withFake(() => startExSbom(process.execPath, root, () => {}, { snapshot: () => new Map(), first: 8994, last: 8994 }))
        assert.strict.strictEqual(ex.port, 8994)
        assert.strict.deepEqual([...ownsPort(8994, ex.child.pid).set], [ex.child.pid])
        assert.strict.strictEqual(ownsPort(8994, ex.child.pid).ok, true)
    })

    //規格(維持「查詢失敗即拋錯」): 查詢埠之監聽者失敗時 startExSbom 拋出、不當成「沒人占用」而繼續,且不留下本次子程序
    //在真實之 child_process 接縫注入失敗(wsemi 之預設執行函數經 cp.spawnSync): netstat.exe 與 powershell.exe 皆無法執行
    it('startExSbom:查詢埠之監聽者失敗即拋錯並結束本次子程序(不留下占埠之子程序)', async function() {
        let bak = cp.spawnSync
        let hits = []
        cp.spawnSync = (cmd, args, opt) => {
            if (/(netstat|powershell)\.exe$/i.test(String(cmd))) {
                hits.push(path.basename(String(cmd)).toLowerCase())
                let e = new Error(`spawnSync ${cmd} ENOENT`)
                e.code = 'ENOENT'
                return { status: null, stdout: '', stderr: '', error: e }
            }
            return bak(cmd, args, opt)
        }
        let ex = null
        let err = null
        try {
            ex = await withFake(() => startExSbom(process.execPath, root, () => {}, { snapshot: () => new Map(), first: 8995, last: 8995 }))
        }
        catch (e) {
            err = e
        }
        finally {
            cp.spawnSync = bak
            syncBuiltinESMExports() //exsbom.mjs 以具名匯入取用 spawnSync: 還原後須再同步, 免後續測試取得攔截版
        }
        assert.strict.ok(ex === null, 'startExSbom 不應回傳(查詢失敗須拋錯)')
        assert.strict.ok(err, 'startExSbom 應因查詢失敗而拋錯, 而非當成沒人占用繼續')
        assert.strict.match(err.message, /^查詢埠 8995 之監聽者失敗:.*netstat error\[ENOENT\].*powershell error\[ENOENT\]/)
        assert.strict.match(err.message, /共查詢 3 次皆失敗/) //sd777: 暫時性失敗有界重試,用盡才拋(此處為持續性失敗)
        assert.strict.deepEqual([...new Set(hits)].sort(), ['netstat.exe', 'powershell.exe']) //兩個資料來源皆被查過(useBoth)
        assert.strict.strictEqual(await refused(8995), true, '拋錯後 8995 不應仍有占埠之子程序')
    })

    //sd777: 就緒判定之身分確認遇 PowerShell 暫時逾時(注入前 2 次,不靠負載)時重試而就緒,不使整個啟動失敗(修前第 1 次逾時即拋錯)
    it('startExSbom:就緒時之身分確認遇 PowerShell 暫時逾時(注入前 2 次)→ 重試後就緒,為本次子程序', async function() {
        let fault = injectPsFault()
        fault.arm(9001, 2)
        let ex
        try {
            ex = await withFake(() => startExSbom(process.execPath, root, () => {}, { snapshot: () => new Map(), first: 9001, last: 9001 }))
        }
        finally {
            fault.restore()
        }
        assert.strict.strictEqual(fault.st.hits, 2, '注入之逾時應確實發生 2 次')
        assert.strict.strictEqual(ex.port, 9001)
        assert.strict.strictEqual(ownsPort(9001, ex.child.pid).ok, true) //真實查詢確認確為本次子程序(非靠注入)
    })

    //sd777: 起了 ex-sbom 之後任一步拋錯, 必樹狀收尾(本次子行程及其子孫)。以 fakeExSbom 另起一個孫行程(FAKE_EXSBOM_GRANDCHILD)模擬;
    //修前以 child.kill() 先終止本次子行程, 其再起之孫行程不被波及(Windows 不會連帶結束子孫)而殘留。
    //於就緒後以 opt.onReady 拋錯(截圖流程尚未開始), 經 captureExSbom 之 finally 收尾
    //hijackDir 有值時於 PATH 最前端置假 taskkill.exe(R-TREEKILL-PATH-01: stopChild 以 System32 絕對路徑呼叫 taskkill, 不經 PATH 尋找; 裸名者將被假檔取代而殺不掉孫行程)
    let sd777 = async (hijackDir) => {
        let gcFile = path.join(root, 'grandchild.pid')
        let spdx = path.resolve('./test/fixtures/clean.spdx.json')
        process.env.FAKE_EXSBOM_GRANDCHILD = gcFile
        let err = null
        let go = () => withFake(() => captureExSbom(process.execPath, spdx, path.join(root, 'pics'), () => {}, {
            workRoot: path.join(root, 'work'),
            snapshot: () => new Map(),
            first: 8996,
            last: 8996,
            onReady: () => {
                throw new Error('boom-after-ready')
            },
        }))
        try {
            await (hijackDir ? withHijackedPath(hijackDir, go) : go())
        }
        catch (e) {
            err = e
        }
        finally {
            delete process.env.FAKE_EXSBOM_GRANDCHILD
        }
        let gcPid = Number(fs.readFileSync(gcFile, 'utf8'))
        let alive = (pid) => {
            try {
                process.kill(pid, 0)
                return true
            }
            catch (e) {
                return e.code === 'EPERM'
            }
        }
        try {
            assert.strict.ok(err && /boom-after-ready/.test(err.message), String(err?.message))
            assert.strict.ok(Number.isInteger(gcPid) && gcPid > 0, `孫行程 PID 檔內容: ${gcPid}`)
            assert.strict.ok(procs.length >= 1 && procs.every((c) => c.exitCode !== null || c.signalCode !== null), '本次子程序應已結束')
            //孫行程之結束於 taskkill 回返時已完成; 以條件輪詢(非固定延時)容許作業系統回收行程之些微延遲
            let end = Date.now() + 5000
            while (alive(gcPid) && Date.now() < end) await new Promise((resolve) => setTimeout(resolve, 50))
            assert.strict.strictEqual(alive(gcPid), false, `孫行程 PID ${gcPid} 仍存活(未樹狀收尾)`)
            assert.strict.strictEqual(await refused(8996), true, '拋錯後 8996 不應仍有占埠之子程序')
        }
        finally {
            if (alive(gcPid)) process.kill(gcPid) //修前版殘留者由本測試結束之
        }
    }

    it('captureExSbom:就緒後拋錯 → 本次子程序及其再起之孫行程皆已結束(樹狀收尾),不留占埠者', async function() {
        await sd777(null)
    })

    it('同上,PATH 前端有同名之假 taskkill.exe 時亦然(stopChild 以 System32 絕對路徑呼叫 taskkill,不經 PATH 以裸名尋找)', async function() {
        let hijackDir = makeHijackDir(path.join(root, 'hijack'))
        assert.strict.strictEqual(await withHijackedPath(hijackDir, () => bareTaskkillStatus()), 1, '前提: 裸名 taskkill 於 PATH 置換後為假檔')
        await sd777(hijackDir)
    })

    //2026-12-15(mutcheck 補案, sd1221 exsbom M016~M018): stopChild 對殺樹指令之單次時限(15 秒)確實傳給 wsemi execProcessKillPidSync
    //(未給時 wsemi 預設 10 秒; 殺樹指令卡住時以此限定其阻塞事件迴圈之時間)。包一層記錄之 spawnSync 並轉交真實者, 不改變殺樹之行為(樹狀收尾照常完成)
    it('stopChild 對 taskkill 帶單次時限 15 秒(經真實之樹狀收尾記錄其呼叫選項)', async function() {
        let bak = cp.spawnSync
        let seen = []
        cp.spawnSync = (cmd, args, o) => {
            if (/taskkill\.exe$/i.test(String(cmd))) seen.push({ timeout: o && o.timeout, args })
            return bak(cmd, args, o)
        }
        syncBuiltinESMExports()
        try {
            await sd777(null)
        }
        finally {
            cp.spawnSync = bak
            syncBuiltinESMExports()
        }
        assert.strict.ok(seen.length >= 1, 'stopChild 應呼叫 taskkill')
        assert.strict.deepStrictEqual(seen.map((s) => s.timeout), seen.map(() => 15000))
        assert.strict.ok(seen.every((s) => s.args.includes('/T') && s.args.includes('/F')), '樹狀(/T)強制(/F)結束')
    })

})
