import assert from 'assert'
import fs from 'fs'
import path from 'path'
import { spawn, spawnSync } from 'child_process'
import { killTree, runTool } from '../src/proc.mjs'
import { SYS32, makeHijackDir, withHijackedPath, bareTaskkillStatus, deadPid, treeScript, pidAlive, waitFor } from './tools/taskkillHijack.mjs'


//R-TREEKILL-PATH-01(SD-B1/SD5): 逾時之樹狀結束(src/proc.mjs killTree、src/exsbom.mjs stopChild)以 System32 絕對路徑呼叫 taskkill.exe, 不經 PATH 以裸名尋找。
//2026-12-15 起兩處皆改經 wsemi execProcessKillPidSync(1.9.114 起以 <SystemRoot>\System32\taskkill.exe 絕對路徑起 taskkill, 每次呼叫當下讀 SystemRoot; 舊版以裸名起行程而被 PATH 前端之同名檔取代, 故先前自寫);
//本檔守門之行為不變: 改回裸名(或任何不經絕對路徑之寫法)即轉紅。
//本檔於 PATH 最前端放假 taskkill.exe(whoami.exe 之複本, 殺不了任何行程), 驗證本套件之結束動作不受影響: 孫行程(detached)仍被結束, 訊息為「已結束…子行程樹」(taskkill 離開碼 0)。
//孫行程須 detached: 非 detached 之後代會隨 node 父行程結束而結束, 測不出樹狀結束; 修前版(裸名)下此類案轉紅(以變異驗證, 見報告)
describe('樹狀結束不經 PATH 尋找 taskkill(PATH 前端有假 taskkill.exe)', function() {
    this.timeout(90000)

    let root = path.resolve('./test/_tmp/killTreePath')
    let hijack = path.join(root, 'hijack')
    //本檔自起且確認結束前仍須看管之 PID(確認已結束者即移出, 以免行程結束後 PID 被他行程重用而誤殺)
    let procs = new Set()

    before(function() {
        fs.rmSync(root, { recursive: true, force: true })
        makeHijackDir(hijack)
    })

    afterEach(function() {
        //本檔自起之行程若殘留(缺陷時)由本檔結束之: 只對本檔記下而未確認結束者
        for (let pid of procs) {
            if (pidAlive(pid)) {
                try {
                    process.kill(pid)
                }
                catch {
                    //已結束
                }
            }
        }
        procs.clear()
    })

    after(function() {
        fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
    })

    let readPid = async (file) => {
        assert.strict.ok(await waitFor(() => fs.existsSync(file) && fs.readFileSync(file, 'utf8') !== '', 30000), `孫行程 PID 檔未出現: ${file}`)
        let pid = Number(fs.readFileSync(file, 'utf8'))
        assert.strict.ok(Number.isInteger(pid) && pid > 0, `孫行程 PID: ${pid}`)
        if (pidAlive(pid)) procs.add(pid) //已結束者(逾時案於結束後才讀)不看管
        return pid
    }
    //確認 pid 已結束(條件輪詢)後移出看管
    let expectGone = async (pid, what) => {
        assert.strict.ok(await waitFor(() => !pidAlive(pid), 5000), `${what} PID ${pid} 仍存活(未樹狀結束)`)
        procs.delete(pid)
    }

    it('前提: PATH 前端之假檔使裸名 taskkill 對不存在之 PID 回 1(真者回 128); System32 之絕對路徑不受 PATH 影響而回 128', async function() {
        let real = spawnSync(path.join(SYS32, 'taskkill.exe'), ['/F', '/T', '/PID', String(deadPid())], { windowsHide: true }).status
        assert.strict.strictEqual(real, 128, '真 taskkill: 找不到行程')
        assert.strict.strictEqual(bareTaskkillStatus(), 128, '未置換 PATH 時裸名亦為真者')
        let hijacked = await withHijackedPath(hijack, () => bareTaskkillStatus())
        assert.strict.strictEqual(hijacked, 1, '置換後裸名即為假檔')
        let abs = await withHijackedPath(hijack, () => spawnSync(path.join(SYS32, 'taskkill.exe'), ['/F', '/T', '/PID', String(deadPid())], { windowsHide: true }).status)
        assert.strict.strictEqual(abs, 128, '絕對路徑不經 PATH')
    })

    it('killTree: PATH 前端有假 taskkill.exe 時仍結束根行程與其 detached 孫行程, 離開碼 0', async function() {
        let pidFile = path.join(root, 'kt.pid')
        let child = spawn(process.execPath, ['-e', treeScript(pidFile)], { stdio: 'ignore', windowsHide: true })
        procs.add(child.pid)
        let gc = await readPid(pidFile)
        assert.strict.ok(pidAlive(gc), '前提: 孫行程在')
        let exited = new Promise((resolve) => child.once('exit', resolve))
        let st = await withHijackedPath(hijack, () => killTree(child.pid, child))
        //killTree 回傳 wsemi execProcessKillPidSync 之明細(原回傳 taskkill 離開碼): 離開碼 0(假檔回 1)且 ok
        assert.strict.strictEqual(st.code, 0, 'taskkill 離開碼(假檔回 1)')
        assert.strict.strictEqual(st.ok, true)
        assert.strict.strictEqual(st.notFound, false)
        await exited
        procs.delete(child.pid)
        await expectGone(gc, '孫行程')
    })

    it('runTool 逾時: PATH 前端有假 taskkill.exe 時仍結束整個子行程樹(含 detached 孫行程), 訊息為「已結束…子行程樹」', async function() {
        let pidFile = path.join(root, 'rt.pid')
        let err = await withHijackedPath(hijack, () => runTool(process.execPath, ['-e', treeScript(pidFile)], { label: 'tree', timeoutMs: 6000, envName: 'W_TREE_TIMEOUT' })).then(() => null, (e) => e)
        let gc = await readPid(pidFile)
        assert.strict.ok(err instanceof Error, '應逾時拋錯')
        assert.strict.match(err.message, /^tree 逾時\(超過 6 秒未完成\)/)
        assert.strict.ok(err.message.includes('已結束 tree 子行程樹'), err.message) //killNote: gone 且 taskkill 離開碼 0 才寫此句
        assert.strict.ok(!err.message.includes('未確認成功'), err.message)
        await expectGone(gc, '孫行程')
    })

})
