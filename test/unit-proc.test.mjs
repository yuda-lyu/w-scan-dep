import assert from 'assert'
import { EventEmitter } from 'events'
import { PassThrough } from 'stream'
import cp, { spawn } from 'child_process'
import { syncBuiltinESMExports } from 'module'
import { runTool, timeoutMsFromEnv, fmtMs, within, waitChild, killNote, killTree } from '../src/proc.mjs'


//外部指令之時限執行(src/proc.mjs): runTool收集輸出並回傳離開碼, 不因非0離開碼拋錯(osv-scanner有漏洞時回1), 無法啟動與輸出超量拋「執行錯誤」;
//逾時(含樹狀結束)需要真實卡住之行程, 見api-scanTimeout.test.mjs
describe('proc', function() {
    this.timeout(60000)

    let node = process.execPath
    let opt = { label: 'tool', timeoutMs: 30000, envName: 'W_TOOL_TIMEOUT' }

    describe('timeoutMsFromEnv', function() {

        it('未設或空白為預設秒數(換算為毫秒), 正數(含小數、指數)換算為毫秒', function() {
            assert.strict.strictEqual(timeoutMsFromEnv('W_X', 600, {}), 600000)
            assert.strict.strictEqual(timeoutMsFromEnv('W_X', 600, { W_X: '' }), 600000)
            assert.strict.strictEqual(timeoutMsFromEnv('W_X', 600, { W_X: '  ' }), 600000)
            assert.strict.strictEqual(timeoutMsFromEnv('W_X', 600, { W_X: '90' }), 90000)
            assert.strict.strictEqual(timeoutMsFromEnv('W_X', 600, { W_X: '0.5' }), 500)
            assert.strict.strictEqual(timeoutMsFromEnv('W_X', 600, { W_X: '1e3' }), 1000000)
            //下限恰為 1 毫秒
            assert.strict.strictEqual(timeoutMsFromEnv('W_X', 600, { W_X: '0.001' }), 1)
            assert.strict.strictEqual(timeoutMsFromEnv('W_X', 600, { W_X: '2147483' }), 2147483000)
            //數字之認定同 wsemi isenum(十進位寫法, 可帶正號、前後空白)
            assert.strict.strictEqual(timeoutMsFromEnv('W_X', 600, { W_X: '+5' }), 5000)
            assert.strict.strictEqual(timeoutMsFromEnv('W_X', 600, { W_X: ' 5 ' }), 5000)
        })

        it('非正數、非十進位數字、不足 1 毫秒或超過計時器上限(2147483 秒)即拋錯, 訊息只帶變數名與範圍, 不回顯原值', function() {
            //超過 2^31-1 毫秒時 setTimeout 會改為 1 毫秒, 工具將立即被判逾時; 不足 1 毫秒者同樣被改為 1 毫秒; 0x10 等進位寫法 Number() 會收下(16 秒), 但非「正數秒」之本意
            //訊息不回顯輸入值(值可能含機密或控制字元): 固定訊息, 任何原值皆相同
            //上限為整秒之 2147483(訊息與文件所寫者), 其後不足 1 秒之小數亦不收
            for (let v of ['0', '-5', 'abc', '20m', 'Infinity', 'NaN', '2147484', '2147483.4', '2147483.647', '2147483.0001', '0x10', '0b11', '1e-7', '0.0009995', '1_0', 'SECRET-token\nline2']) {
                assert.strict.throws(() => timeoutMsFromEnv('W_X', 600, { W_X: v }), (err) => {
                    assert.strict.strictEqual(err.message, '環境變數 W_X 須為正數(秒,至多 2147483)')
                    return true
                })
            }
        })

    })

    describe('fmtMs, within', function() {

        it('整分鐘以「N 分鐘」, 其餘以「N 秒」表示', function() {
            assert.strict.strictEqual(fmtMs(600000), '10 分鐘')
            assert.strict.strictEqual(fmtMs(90000), '90 秒')
            assert.strict.strictEqual(fmtMs(6000), '6 秒')
            assert.strict.strictEqual(fmtMs(500), '0.5 秒')
        })

        it('within: 先解決者回 true, 到期回 false', async function() {
            assert.strict.strictEqual(await within(Promise.resolve(1), 60000), true)
            assert.strict.strictEqual(await within(new Promise(() => {}), 20), false)
        })

        //時限取自環境變數之秒數乘 1000, 可帶小數(如 1.001 秒 → 1000.9999999999999 毫秒), 不得因非整數而拋錯
        it('within: 毫秒為小數(含 timeoutMsFromEnv 之浮點結果)照常運作', async function() {
            let ms = timeoutMsFromEnv('W_X', 600, { W_X: '1.001' })
            assert.strict.ok(!Number.isInteger(ms), `前提: ${ms} 應為小數`)
            assert.strict.strictEqual(await within(Promise.resolve(1), ms), true)
            assert.strict.strictEqual(await within(new Promise(() => {}), 20.5), false)
        })

        //無效之毫秒同 setTimeout 視為 1 毫秒(到期回 false), 不拋錯: 拋錯會使 waitChild 不結束子行程即離開
        it('within: 超出計時器範圍或非數字之毫秒不拋錯, 到期回 false', async function() {
            for (let ms of [Infinity, NaN, undefined, -1, 2147483648]) {
                assert.strict.strictEqual(await within(new Promise(() => {}), ms), false, String(ms))
            }
        })

        it('within: p 自身之 rejection 原樣傳出(不當成逾時)', async function() {
            await assert.rejects(within(Promise.reject(new Error('mine')), 60000), /^Error: mine$/)
        })

        it('within 與 runTool 於先解決時清除計時器(不拖住呼叫端結束)', async function() {
            await null //mocha 於 async 案回傳 promise 後才建立其逾時計時器, 先讓出再取基準, 前後同一狀態
            let timers = () => process.getActiveResourcesInfo().filter((v) => v === 'Timeout').length
            let n0 = timers()
            await within(Promise.resolve(1), 600000)
            assert.strict.strictEqual(timers(), n0, 'within 之計時器未清除')
            await runTool(node, ['-e', ''], { ...opt, timeoutMs: 600000 })
            assert.strict.strictEqual(timers(), n0, 'runTool 之計時器未清除')
        })

    })

    describe('waitChild, killNote', function() {

        //不存在之 PID(taskkill 回 128「找不到行程」); 取一個目前沒有行程的值, 以免誤殺他人之行程
        let deadPid = () => {
            let pid = 4000000
            while ((() => {
                try {
                    process.kill(pid, 0)
                    return true
                }
                catch {
                    return false
                }
            })()) pid += 4
            return pid
        }

        it('時限邊界上子行程剛好自行結束(taskkill 找不到該行程, 其 exit 事件稍後才到)視為正常結束, 不報逾時', async function() {
            let c = new EventEmitter()
            c.pid = deadPid()
            c.kill = () => c.emit('exit', 7) //exit 事件於 taskkill 之後才被處理
            let r = await waitChild(c, 20, 'exit')
            assert.strict.deepStrictEqual(r, { timedOut: false, code: 7, error: null })
        })

        //2026-12-15 殺樹改經 wsemi execProcessKillPidSync(returnDetail): 離開碼 128 之判讀取明細之 notFound, 不再自行比對 128
        it('殺樹找不到該行程(離開碼 128): killTree 回 notFound 與 code 128, 並以 child.kill() 後援', function() {
            let killed = 0
            let c = new EventEmitter()
            c.kill = () => {
                killed++
            }
            let d = killTree(deadPid(), c)
            assert.strict.strictEqual(d.notFound, true)
            assert.strict.strictEqual(d.code, 128)
            assert.strict.strictEqual(d.ok, false)
            assert.strict.strictEqual(d.timedOut, false)
            assert.strict.strictEqual(killed, 1)
        })

        it('PID 無效(wsemi 不殺任何行程): killTree 回 ok 為 false 之明細(code 為 null), 並以 child.kill() 後援; 未給 child 時不拋錯', function() {
            let killed = 0
            let c = new EventEmitter()
            c.kill = () => {
                killed++
            }
            for (let pid of [0, -5, 1.5, 'abc', undefined, null]) {
                let d = killTree(pid, c)
                assert.strict.deepStrictEqual({ ok: d.ok, code: d.code, notFound: d.notFound, timedOut: d.timedOut }, { ok: false, code: null, notFound: false, timedOut: false }, String(pid))
            }
            assert.strict.strictEqual(killed, 6)
            assert.strict.strictEqual(killTree(0).ok, false)
        })

        //mutcheck 補案(sd1221 proc M009/M013): PID 無效時回傳之明細各欄(含 pid 為 null、說明為 invalid pid)逐一釘住, 呼叫端(waitChild、killNote)讀其欄位
        it('PID 無效: killTree 回傳明細各欄固定(pid 為 null、msg 為 invalid pid), 不缺欄', function() {
            let want = { ok: false, pid: null, code: null, notFound: false, timedOut: false, msg: 'invalid pid' }
            for (let pid of [0, -5, 1.5, 'abc', undefined, null]) {
                assert.strict.deepStrictEqual(killTree(pid), want, String(pid))
            }
        })

        //mutcheck 補案(sd1221 proc M003): 殺樹指令之單次時限(15 秒)確實傳給 wsemi(未給時 wsemi 預設為 10 秒); 替身 spawnSync 回逾時, 不殺任何行程
        it('killTree 對殺樹指令(taskkill 或 ps)帶單次時限 15 秒, 逾時回 timedOut 為 true 之明細並以 child.kill() 後援', function() {
            let bak = cp.spawnSync
            let calls = []
            let killed = 0
            cp.spawnSync = (file, args, o) => {
                calls.push({ name: String(file), timeout: o && o.timeout })
                return { error: Object.assign(new Error('spawnSync ETIMEDOUT'), { code: 'ETIMEDOUT' }), status: null, signal: 'SIGTERM', stdout: null, stderr: null, pid: 0, output: null }
            }
            syncBuiltinESMExports()
            try {
                let d = killTree(4321, { kill: () => killed++ })
                assert.strict.strictEqual(d.ok, false)
                assert.strict.strictEqual(d.timedOut, true)
                assert.strict.strictEqual(d.code, null)
                assert.strict.ok(calls.length >= 1, '殺樹應呼叫 spawnSync')
                assert.strict.deepStrictEqual(calls.map((c) => c.timeout), calls.map(() => 15000))
                assert.strict.strictEqual(killed, 1)
            }
            finally {
                cp.spawnSync = bak
                syncBuiltinESMExports()
            }
        })

        it('逾時後行程確實結束但殺樹並非「找不到行程」(PID 無效而改以 child.kill()): 仍報逾時, killStatus 為 null', async function() {
            let c = new EventEmitter()
            c.pid = 0
            c.kill = () => c.emit('exit', null)
            let r = await waitChild(c, 20, 'exit')
            assert.strict.deepStrictEqual(r, { timedOut: true, pid: 0, killStatus: null, gone: true })
            assert.strict.strictEqual(killNote(r, '安裝'), '結束安裝子行程樹(PID 0)未確認成功(taskkill 離開碼 null)')
        })

        //SD-B1: 真實行程於時限內自行結束 → 不報逾時(不依賴 taskkill 找不到行程之 128 判斷; 該分支見上案之替身)
        it('真實子行程於時限內自行結束: 回傳其離開碼, 不報逾時', async function() {
            let child = spawn(process.execPath, ['-e', 'setTimeout(() => process.exit(4), 200)'], { stdio: 'ignore', windowsHide: true })
            let r = await waitChild(child, 30000, 'exit')
            assert.strict.deepStrictEqual(r, { timedOut: false, code: 4, error: null })
        })

        //taskkill /T 依呼叫當下之父子關係追樹: 中間父行程已結束者, 其子孫不在內; 故「已結束」之說明須附此範圍(不得宣稱全部子孫皆已結束)
        it('killNote: 已確認結束時寫「已結束…子行程樹(已脫離父子鏈之行程不在內)」, 否則寫「未確認成功」與 taskkill 離開碼', function() {
            assert.strict.strictEqual(killNote({ gone: true, killStatus: 0, pid: 5 }, '安裝'), '已結束安裝子行程樹(已脫離父子鏈之行程不在內)')
            assert.strict.strictEqual(killNote({ gone: true, killStatus: 0, pid: 5 }, ' syft '), '已結束 syft 子行程樹(已脫離父子鏈之行程不在內)')
            assert.strict.strictEqual(killNote({ gone: false, killStatus: 0, pid: 5 }, ' syft '), '結束 syft 子行程樹(PID 5)未確認成功(taskkill 離開碼 0)')
            assert.strict.strictEqual(killNote({ gone: true, killStatus: 1, pid: 5 }, '安裝'), '結束安裝子行程樹(PID 5)未確認成功(taskkill 離開碼 1)')
        })

    })

    describe('runTool', function() {

        it('收集 stdout 與 stderr(utf8, 多位元組字元被切成兩段輸出亦完整)並回傳離開碼, 非 0 不拋錯', async function() {
            //「中」= e4 b8 ad; 逐位元組分 60 次寫出(間隔 3 毫秒, 僅為製造分段: 父行程每次讀到的塊落在字元中間的機會極高, 斷言與分段時機無關, 合併成一塊只會使本案較不嚴格、不會假紅)
            let code = [
                'let bytes = Buffer.from("中".repeat(20))',
                'let i = 0',
                'let tick = () => { if (i < bytes.length) { process.stdout.write(bytes.subarray(i, i + 1)); i++; setTimeout(tick, 3) } else { process.stderr.write("err 錯誤"); process.exitCode = 3 } }',
                'tick()',
            ].join(';')
            let r = await runTool(node, ['-e', code], opt)
            assert.strict.strictEqual(r.status, 3)
            assert.strict.strictEqual(r.stdout, '中'.repeat(20))
            assert.strict.strictEqual(r.stderr, 'err 錯誤')
        })

        it('離開碼 0 回傳 status 0', async function() {
            let r = await runTool(node, ['-e', ''], opt)
            assert.strict.strictEqual(r.status, 0)
            assert.strict.strictEqual(r.stdout, '')
        })

        it('傳入之 env 為子行程之環境(scan.mjs 以此傳 NO_COLOR 關閉 grype 之色碼)', async function() {
            assert.strict.strictEqual(process.env.W_FROM_TEST, undefined)
            let r = await runTool(node, ['-e', 'process.stdout.write(String(process.env.W_FROM_TEST))'], { ...opt, env: { ...process.env, W_FROM_TEST: 'yes' } })
            assert.strict.strictEqual(r.stdout, 'yes')
        })

        it('執行檔不存在時拋「<label> 執行錯誤」', async function() {
            let err = await runTool('C:\\w-scan-dep-not-exist\\tool.exe', [], opt).then(() => null, (e) => e)
            assert.strict.ok(err instanceof Error)
            assert.strict.match(err.message, /^tool 執行錯誤: /)
            assert.strict.strictEqual(err.timedOut, undefined, '非逾時之失敗不帶 timedOut 旗標')
        })

        //mutcheck 補案(sd1221 proc M046/M047): 逾時之錯誤物件帶 timedOut: true(呼叫端 npm ls 之時限處置以此區分逾時與其他失敗, 不靠訊息文字)
        it('逾時: 結束子行程樹後拋錯, 訊息含稱呼與環境變數名, 錯誤物件之 timedOut 為 true', async function() {
            let code = 'setInterval(() => {}, 1e9); setTimeout(() => process.exit(0), 60000).unref()'
            let err = await runTool(node, ['-e', code], { ...opt, timeoutMs: 400 }).then(() => null, (e) => e)
            assert.strict.ok(err instanceof Error)
            assert.strict.strictEqual(err.timedOut, true)
            assert.strict.match(err.message, /^tool 逾時\(超過 0\.4 秒未完成\),已結束 tool 子行程樹\(已脫離父子鏈之行程不在內\);可設環境變數 W_TOOL_TIMEOUT\(秒\)調整時限$/)
        })

        //SD-B2: runTool 維持自寫(不改 wsemi execCli): 輸出遠大於 1 MB 時須完整收集, 不截斷、不拋錯(execCli 預設 maxBuffer 為字元數, 超出時 ok 仍為 true 而只標 truncated)
        it('輸出遠大於 1 MB 仍完整收集(stdout 約 3 MB、stderr 約 1.5 MB, 含多位元組字元; 位元組數與內容皆相符), 離開碼照回', async function() {
            let unit = '中文abc0123456789\n'
            let n = (bytes) => Math.ceil(bytes / Buffer.byteLength(unit))
            let want = { out: unit.repeat(n(3000000)), err: unit.repeat(n(1500000)) }
            assert.strict.ok(Buffer.byteLength(want.out) > 1048576 * 2 && Buffer.byteLength(want.err) > 1048576, '前提: 輸出遠大於 1 MB')
            let code = [
                `const u = ${JSON.stringify(unit)}`,
                `process.stdout.write(u.repeat(${n(3000000)}))`,
                `process.stderr.write(u.repeat(${n(1500000)}))`,
                'process.exitCode = 7',
            ].join(';')
            let r = await runTool(node, ['-e', code], { ...opt, timeoutMs: 50000 })
            assert.strict.strictEqual(r.status, 7)
            assert.strict.strictEqual(Buffer.byteLength(r.stdout), Buffer.byteLength(want.out))
            assert.strict.strictEqual(Buffer.byteLength(r.stderr), Buffer.byteLength(want.err))
            assert.strict.ok(r.stdout === want.out, 'stdout 內容不符')
            assert.strict.ok(r.stderr === want.err, 'stderr 內容不符')
        })

        it('輸出超過 maxBuffer 即結束子行程並拋「執行錯誤」(子行程確已結束才拋)', async function() {
            //子行程輸出 10000 位元組後續跑(若未被結束, 防殘留 60 秒後自行結束); 拋錯時機為 close, 故拋錯即代表子行程已結束
            let code = 'process.stdout.write("x".repeat(10000)); setInterval(() => {}, 1e9); setTimeout(() => process.exit(0), 60000).unref()'
            let err = await runTool(node, ['-e', code], { ...opt, maxBuffer: 100 }).then(() => null, (e) => e)
            assert.strict.ok(err instanceof Error)
            assert.strict.match(err.message, /^tool 執行錯誤: 輸出超過 100 位元組$/)
        })

        //spec(runTool): 以 exit 判定結束, 其後最多再等 STREAM_GRACE_MS(2 秒)讓輸出串流收尾; 逾時之分支不等串流。
        //攔截 spawn 給定事件之先後(真實行程之串流多半早於 exit 讀完, 無法決定性地重現「exit 之後才到」)
        describe('輸出串流之收尾(攔截 spawn)', function() {
            let fakeChild = () => {
                let c = new EventEmitter()
                c.pid = 0 //無效之 PID: wsemi 不殺任何行程, killTree 改呼叫 child.kill()
                c.stdout = new PassThrough()
                c.stderr = new PassThrough()
                c.unref = () => {}
                c.kill = () => {}
                return c
            }
            let spawnWith = (c, fn) => {
                let bak = cp.spawn
                cp.spawn = () => c
                syncBuiltinESMExports()
                try {
                    return fn()
                }
                finally {
                    cp.spawn = bak
                    syncBuiltinESMExports()
                }
            }

            it('exit 之後、收尾時限內才到之輸出仍收得到', async function() {
                let c = fakeChild()
                let p = spawnWith(c, () => runTool('tool.exe', [], opt))
                c.emit('exit', 0)
                setTimeout(() => {
                    if (!c.stdout.destroyed) c.stdout.write('late')
                    setImmediate(() => c.emit('close', 0))
                }, 200)
                let r = await p
                assert.strict.strictEqual(r.stdout, 'late')
                assert.strict.strictEqual(c.stdout.destroyed, true)
                assert.strict.strictEqual(c.stderr.destroyed, true)
            })

            it('逾時之分支不等串流收尾: 子行程已結束而串流始終不關閉, 仍立即拋逾時並卸下串流', async function() {
                let c = fakeChild()
                //kill() 後 1 秒之見證計時器: 早於「再等 2 秒收尾」之計時器到期(依到期先後, 不受負載影響)
                let witness = new Promise((resolve) => {
                    c.kill = () => {
                        setTimeout(() => resolve('尚未拋出'), 1000)
                        setImmediate(() => c.emit('exit', null))
                    }
                })
                let p = spawnWith(c, () => runTool('tool.exe', [], { ...opt, timeoutMs: 20 })).then(() => 'resolved', (e) => e)
                let first = await Promise.race([p, witness])
                assert.strict.strictEqual(first && first.timedOut, true, String(first))
                assert.strict.strictEqual(c.stdout.destroyed, true)
                assert.strict.strictEqual(c.stderr.destroyed, true)
                await p
            })

        })

    })

})
