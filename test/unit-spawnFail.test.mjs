import fs from 'fs'
import fsp from 'node:fs/promises'
import path from 'path'
import assert from 'assert/strict'
import cp from 'node:child_process'
import { EventEmitter } from 'events'
import { PassThrough } from 'stream'
import { syncBuiltinESMExports } from 'node:module'
import { mock } from 'node:test'
import { runTool } from '../src/proc.mjs'
import { npmInstall } from '../src/install.mjs'
import { startExSbom } from '../src/exsbom.mjs'


//R-SPAWN-FAIL-01: 起子行程之三種失敗(spawn 同步拋錯、其後發出 error 事件、沒有輸出管道)一律以拒絕收場, 不成為未捕捉例外;
//開啟之檔案句柄於失敗時關閉; 子行程已啟動而其後任何步驟失敗者先結束它。
//以替身重現(句柄用盡時 Node 之行為: spawn 回傳之子行程沒有 stdout、stderr, 稍後才發出 error), 不真的用盡句柄, 不起任何真實子行程
describe('failure to start a child process', function() {
    this.timeout(60000)

    let fdt = path.resolve('./test/_tmp/spawnFail')
    let bak = { spawn: cp.spawn, spawnSync: cp.spawnSync, open: fsp.open, fetch: globalThis.fetch }
    let uncaught = []
    let onUncaught = (e) => uncaught.push(e.message)
    let hooks = []

    before(function() {
        fs.rmSync(fdt, { recursive: true, force: true })
        fs.mkdirSync(fdt, { recursive: true })
        //mocha 以監聽 uncaughtException 判案失敗: 本檔自行收集並斷言為空
        hooks = process.listeners('uncaughtException')
        process.removeAllListeners('uncaughtException')
        process.on('uncaughtException', onUncaught)
    })
    beforeEach(function() {
        uncaught = []
        //netsh、netstat、taskkill 皆不真的執行
        cp.spawnSync = () => ({ status: 0, stdout: '', stderr: '' })
        globalThis.fetch = async () => {
            throw new Error('no service')
        }
        syncBuiltinESMExports()
    })
    afterEach(function() {
        cp.spawn = bak.spawn
        cp.spawnSync = bak.spawnSync
        fsp.open = bak.open
        globalThis.fetch = bak.fetch
        syncBuiltinESMExports()
    })
    after(function() {
        process.removeListener('uncaughtException', onUncaught)
        for (let f of hooks) process.on('uncaughtException', f)
        fs.rmSync(fdt, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 })
    })

    let useSpawn = (f) => {
        cp.spawn = f
        syncBuiltinESMExports()
    }
    let failOf = (p) => p.then((v) => ({ resolved: v }), (e) => e.message)
    let settleEvents = () => new Promise((resolve) => setTimeout(resolve, 30))
    let emfile = () => Object.assign(new Error('spawn EMFILE'), { code: 'EMFILE' })
    let throwing = () => {
        throw Object.assign(new Error('spawn UNKNOWN'), { code: 'UNKNOWN' })
    }

    //childWithout, 缺管道之子行程: miss 為所缺者, lack 為其值(undefined 為 Node 之實況, null 為 stdio 非管道者), 之後依 after 發出事件
    let childWithout = (miss, lack, after) => {
        let c = new EventEmitter()
        c.pid = undefined
        c.kills = 0
        c.kill = () => {
            c.kills++
            return false
        }
        c.unref = () => {}
        c.stdout = miss.includes('stdout') ? lack : new PassThrough()
        c.stderr = miss.includes('stderr') ? lack : new PassThrough()
        after(c)
        return c
    }

    describe('runTool', function() {

        let run = (timeoutMs = 60000) => failOf(runTool('x', [], { label: 'tool', timeoutMs, envName: 'W_X' }))

        it('spawn 同步拋錯: 以「執行錯誤」拒絕', async function() {
            useSpawn(throwing)
            assert.equal(await run(), 'tool 執行錯誤: spawn UNKNOWN')
        })

        for (let miss of [['stdout', 'stderr'], ['stdout'], ['stderr']]) {
            for (let lack of [undefined, null]) {
                it(`${miss.join('、')} 為 ${lack} 而稍後發出 error: 以該原因拒絕, 無未捕捉例外`, async function() {
                    let kid = null
                    useSpawn(() => {
                        kid = childWithout(miss, lack, (c) => setTimeout(() => c.emit('error', emfile()), 5))
                        return kid
                    })
                    assert.equal(await run(), 'tool 執行錯誤: spawn EMFILE')
                    //有管道者亦已卸下
                    for (let k of ['stdout', 'stderr']) if (kid[k]) assert.equal(kid[k].destroyed, true)
                    await settleEvents()
                    assert.deepEqual(uncaught, [])
                })
            }
        }

        it('沒有管道而行程正常結束: 仍拒絕(讀不到輸出, 不當成無輸出)', async function() {
            useSpawn(() => childWithout(['stdout'], null, (c) => setImmediate(() => c.emit('exit', 0, null))))
            assert.equal(await run(), 'tool 執行錯誤: 取不到子行程之輸出')
        })

        it('沒有管道而行程一直不結束: 不等到時限, 結束該行程後拒絕', async function() {
            let kid = null
            useSpawn(() => {
                kid = childWithout(['stdout', 'stderr'], undefined, () => {})
                kid.kill = () => {
                    kid.kills++
                    kid.emit('exit', null, 'SIGTERM')
                    return true
                }
                return kid
            })
            let t = Date.now()
            assert.equal(await run(3600000), 'tool 執行錯誤: 取不到子行程之輸出')
            assert.equal(kid.kills, 1)
            assert.ok(Date.now() - t < 30000)
        })

        it('有管道者之 error 事件: 以該原因拒絕; 其後再發一次 error 亦不成為未捕捉例外', async function() {
            let kid = null
            useSpawn(() => {
                kid = childWithout([], null, (c) => setImmediate(() => c.emit('error', new Error('spawn ENOENT'))))
                return kid
            })
            assert.equal(await run(), 'tool 執行錯誤: spawn ENOENT')
            setImmediate(() => kid.emit('error', new Error('kill EPERM')))
            await settleEvents()
            assert.deepEqual(uncaught, [])
        })

    })

    describe('npmInstall', function() {

        it('spawn 同步拋錯與其後發出 error 事件: 皆以「npm install 無法啟動」與錯誤碼拒絕', async function() {
            useSpawn(throwing)
            assert.equal(await failOf(npmInstall(fdt)), 'npm install 無法啟動(UNKNOWN)')
            useSpawn(() => {
                throw new Error('no code')
            })
            assert.equal(await failOf(npmInstall(fdt)), 'npm install 無法啟動(no code)')
            useSpawn(() => childWithout(['stdout', 'stderr'], null, (c) => setTimeout(() => c.emit('error', emfile()), 5)))
            assert.equal(await failOf(npmInstall(fdt)), 'npm install 無法啟動(EMFILE)')
            await settleEvents()
            assert.deepEqual(uncaught, [])
        })

        it('於所給之資料夾經 shell 執行, 輸出直接顯示, 不開視窗; 環境變數取自所給者', async function() {
            let got = null
            useSpawn((...a) => {
                got = a
                throw new Error('stop')
            })
            await failOf(npmInstall(fdt, { env: { W_PROBE: 'given' } }))
            let [cmd, { env, ...opt }] = got
            assert.match(cmd, /^npm install --omit=dev/)
            assert.deepEqual({ ...env }, { W_PROBE: 'given' })
            assert.deepEqual(opt, { cwd: fdt, shell: true, stdio: 'inherit', windowsHide: true })
        })

        it('未給時限者恰為 20 分鐘(假時鐘: 差 1 毫秒不逾時, 到期即結束子行程並拒絕)', async function() {
            let flush = async () => {
                for (let i = 0; i < 20; i++) await Promise.resolve()
            }
            let kid = null
            useSpawn(() => {
                kid = childWithout(['stdout', 'stderr'], null, () => {})
                kid.kill = () => {
                    kid.kills++
                    kid.emit('exit', null, 'SIGTERM')
                    return true
                }
                return kid
            })
            mock.timers.enable({ apis: ['setTimeout'] })
            try {
                let p = failOf(npmInstall(fdt))
                await flush()
                mock.timers.tick(20 * 60 * 1000 - 1)
                await flush()
                assert.equal(kid.kills, 0)
                mock.timers.tick(1)
                await flush()
                assert.equal(kid.kills, 1)
                assert.match(await p, /^npm install 逾時\(超過 20 分鐘未完成\)/)
            }
            finally {
                mock.timers.reset()
            }
        })

    })

    describe('startExSbom', function() {

        //useOpen, 令 log 檔之句柄於 write 或 close 失敗; 回傳計數
        let useOpen = (fail) => {
            let st = { opened: 0, closed: 0 }
            fsp.open = async (...a) => {
                let fh = await bak.open(...a)
                st.opened++
                return {
                    fd: fh.fd,
                    write: async (...b) => {
                        if (fail === 'write') throw new Error('ENOSPC: write')
                        return fh.write(...b)
                    },
                    close: async () => {
                        await fh.close()
                        st.closed++
                        if (fail === 'close' || fail === 'write') throw new Error('EIO: close')
                    },
                }
            }
            syncBuiltinESMExports()
            return st
        }
        let start = (opt = {}) => failOf(startExSbom('x.exe', fdt, () => {}, { snapshot: () => new Map(), first: 18170, last: 18170, ...opt }))
        //running, 啟動成功之假子行程(PID 為不存在之行程); 被結束(taskkill 指名其 PID, 或 kill)時計次並發出 exit
        let running = (kids) => (cmd, args, opt) => {
            let c = new EventEmitter()
            c.pid = 2147483644
            c.opt = opt
            c.kills = 0
            c.unref = () => {}
            c.kill = () => {
                c.kills++
                c.emit('exit', null, 'SIGTERM')
                return true
            }
            cp.spawnSync = (exe, as) => {
                if (/taskkill/i.test(exe) && as.map(String).includes(String(c.pid))) c.kill()
                return { status: 0, stdout: '', stderr: '' }
            }
            syncBuiltinESMExports()
            kids.push(c)
            return c
        }

        it('寫 log 失敗: 以該原因拒絕(不被關閉失敗遮蔽), 句柄已關閉, 不啟動子行程', async function() {
            let st = useOpen('write')
            let kids = []
            useSpawn(running(kids))
            assert.equal(await start(), 'ENOSPC: write')
            assert.deepEqual([st, kids.length], [{ opened: 1, closed: 1 }, 0])
        })

        it('spawn 同步拋錯: 以該原因拒絕, 句柄已關閉', async function() {
            let st = useOpen('')
            useSpawn(throwing)
            assert.equal(await start(), 'spawn UNKNOWN')
            assert.deepEqual(st, { opened: 1, closed: 1 })
        })

        it('子行程已啟動而關閉 log 失敗: 先結束該子行程, 再以該原因拒絕', async function() {
            useOpen('close')
            let kids = []
            useSpawn(running(kids))
            assert.equal(await start(), 'EIO: close')
            assert.deepEqual([kids.length, kids[0].kills], [1, 1])
        })

        it('其後發出 error 事件: 換下一個埠, 全部失敗時拒絕並帶原因, 無未捕捉例外', async function() {
            useOpen('')
            useSpawn(() => childWithout([], null, (c) => setTimeout(() => c.emit('error', emfile()), 5)))
            let msg = await start({ first: 18170, last: 18171 })
            assert.match(msg, /無可用之埠/)
            await settleEvents()
            assert.deepEqual(uncaught, [])
        })

        it('子行程之環境變數取自 opt.env(未給為 process.env), 另加 PORT 等', async function() {
            useOpen('close')
            let kids = []
            useSpawn(running(kids))
            await start({ env: { W_PROBE: 'given', PORT: '1' } })
            assert.deepEqual(kids[0].opt.env, { W_PROBE: 'given', PORT: '18170', AUTO_OPEN_BROWSER: 'false', GIN_MODE: 'debug' })
            await start()
            assert.deepEqual(kids[1].opt.env, { ...process.env, PORT: '18170', AUTO_OPEN_BROWSER: 'false', GIN_MODE: 'debug' })
        })

    })

})
