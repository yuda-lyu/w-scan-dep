import fs from 'fs'
import fsp from 'node:fs/promises'
import path from 'path'
import assert from 'assert/strict'
import { syncBuiltinESMExports } from 'node:module'
import { setTimeout as sleep } from 'node:timers/promises'
import { withEnv, listFiles, serve } from './tools/fakeBins.mjs'
import { openWsd, envOf, mkPrj, gate } from './tools/wsdHarness.mjs'


//規格: 規則帳本 R-RERUN-01(重跑時上次結果之清除與三個結果檔之寫出次序)、R-ENTRY-SYNC-01(路徑與環境於呼叫當下即定)、R-OUT-QUEUE-01(同一輸出資料夾依序;
//輸入檢測先於排隊)、R-PKGJSON-SAME-01(隔離安裝之 package.json 不可為來源)、
//R-BIN-ENSURE-01 規則6(快取位置之檢查先於取得)、R-PKGJSON-NAME-01(package.json 之檔名)、R-READONLY-01(唯讀之來源檔與舊檔)
//整個流程以替身執行(tools/wsdHarness.mjs), 不連網、不起任何外部程式
describe(`WScanDep rerun, output order, path resolution and queueing (all external programs replaced)`, function() {
    this.timeout(60000)

    let fdt = path.resolve('./test/_tmp/wsdRerun')
    let OUTS = ['result.json', 'result.md', '待更新套件.md']
    let h = null
    let cwd0 = process.cwd()
    let n = 0

    let envBak = {}

    //run, 執行一次, 回傳null或錯誤; 鏡像與快取之環境變數由before設定(故可同時呼叫多次), 給env者另改環境變數執行(不可與他次同時)
    let run = (fpIn, out, env) => {
        let f = () => h.WScanDep(fpIn, out).then(() => null, (e) => e)
        return env ? withEnv(env, f) : f()
    }
    //fresh, 每案自己之專案與輸出資料夾
    let fresh = (tag) => {
        n++
        let fd = path.join(fdt, `c${n}-${tag}`)
        return { fd, fpIn: mkPrj(path.join(fd, 'prj'), `prj-${n}`), out: path.join(fd, 'out') }
    }
    //seed, 上次掃描之結果(內容可辨識), 與不是本套件產生之檔案、資料夾
    let seed = (out) => {
        fs.mkdirSync(path.join(out, 'pics'), { recursive: true })
        for (let f of OUTS) fs.writeFileSync(path.join(out, f), `old ${f}`)
        fs.writeFileSync(path.join(out, 'pics', 'vuln-old@1.0.0.png'), 'old')
        fs.mkdirSync(path.join(out, 'mine'))
        fs.writeFileSync(path.join(out, 'mine', 'a.txt'), 'mine')
        fs.writeFileSync(path.join(out, 'result.json.bak'), 'mine')
        fs.writeFileSync(path.join(out, 'notes.md'), 'mine')
    }
    let assertMineKept = (out) => {
        assert.equal(fs.readFileSync(path.join(out, 'mine', 'a.txt'), 'utf8'), 'mine')
        assert.equal(fs.readFileSync(path.join(out, 'result.json.bak'), 'utf8'), 'mine')
        assert.equal(fs.readFileSync(path.join(out, 'notes.md'), 'utf8'), 'mine')
    }
    let present = (out) => [...OUTS, 'pics'].filter((f) => fs.existsSync(path.join(out, f)))

    before(async function() {
        h = await openWsd(fdt)
        for (let [k, v] of Object.entries(envOf(h, path.join(fdt, 'cache')))) {
            envBak[k] = process.env[k]
            process.env[k] = v
        }
    })
    beforeEach(function() {
        h.reset()
    })
    afterEach(function() {
        process.chdir(cwd0)
    })
    after(function() {
        process.chdir(cwd0)
        for (let [k, v] of Object.entries(envBak)) {
            if (v === undefined) delete process.env[k]
            else process.env[k] = v
        }
        if (h) h.close()
        for (let fp of listFiles(fdt)) fs.chmodSync(fp, 0o666)
        fs.rmSync(fdt, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 })
    })

    describe(`results of the previous scan (R-RERUN-01)`, function() {

        it(`should have removed the previous results before npm install starts, keep the files that are not its own, and leave no result when the scan fails`, async function() {
            let c = fresh('fail')
            seed(c.out)
            let seen = null
            h.on.install = async () => {
                seen = present(c.out)
                throw new Error('install failed')
            }
            let err = await run(c.fpIn, c.out)
            assert.match(err && err.message, /npm install 失敗/)
            assert.deepEqual(seen, [])
            assert.deepEqual(present(c.out), [])
            assertMineKept(c.out)
        })

        it(`should pass the time limits read at call time on to the scan`, async function() {
            let c = fresh('limits')
            assert.equal(await run(c.fpIn, c.out, { W_NPM_CONFIG_TIMEOUT: '45', W_NPM_INSTALL_TIMEOUT: '123', W_NPM_LS_TIMEOUT: '7' }), null)
            let at = (name) => h.logs.find((m) => m.includes(`環境變數 ${name} 可調`))
            assert.match(at('W_NPM_CONFIG_TIMEOUT'), /時限 45 秒/)
            assert.match(at('W_NPM_INSTALL_TIMEOUT'), /時限 123 秒/)
            assert.match(at('W_NPM_LS_TIMEOUT'), /時限 7 秒/)
        })

        it(`should leave no result when a scanning tool fails after a successful scan`, async function() {
            let c = fresh('tool')
            assert.equal(await run(c.fpIn, c.out), null)
            assert.deepEqual(present(c.out), OUTS)
            //截圖失敗(替身拒絕啟動 ex-sbom)者: exsbom 之鍵齊全, 清單為空、incomplete 為 null
            let ex = JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8')).exsbom
            assert.deepEqual(Object.keys(ex), ['ok', 'error', 'overview', 'components', 'levelSummary', 'removedRelationships', 'incomplete'])
            assert.deepEqual([ex.ok, typeof ex.error, ex.overview, ex.components, ex.levelSummary, ex.incomplete], [false, 'string', null, [], [], null])
            //兩份 markdown 帶掃描目標與日期; 待更新清單註明截圖失敗而不註明爬取不完整
            let date = JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8')).date
            let md = fs.readFileSync(path.join(c.out, 'result.md'), 'utf8')
            let upd = fs.readFileSync(path.join(c.out, '待更新套件.md'), 'utf8')
            assert.ok(md.includes(c.fpIn) && upd.includes(c.fpIn), upd)
            assert.ok(md.includes(date) && upd.includes(`- 產生日期：${date}`), upd)
            assert.ok(upd.includes('本次 ex-sbom 截圖失敗') && !upd.includes('爬取不完整'), upd)
            h.on.tool = async (name) => {
                if (name === 'grype') throw new Error('grype failed')
            }
            let err = await run(c.fpIn, c.out)
            assert.match(err && err.message, /grype/)
            assert.deepEqual(present(c.out), [])
        })

        it(`should keep the previous results when the scan is refused before it starts: a tool can not be obtained, or the cache is at a refused place`, async function() {
            let c = fresh('refuse')
            seed(c.out)
            let e1 = await run(c.fpIn, c.out, { W_BIN_CACHE: path.join(c.fd, 'cache'), W_BIN_MIRROR: path.join(c.fd, 'no-mirror') })
            assert.equal(e1 && e1.code, 'E_OFFLINE_MISSING', e1 && e1.message)
            let e2 = await run(c.fpIn, c.out, { W_BIN_CACHE: path.join(c.out, 'test') })
            assert.match(e2 && e2.message, /掃描工具不可位於輸出資料夾之 test 內/)
            assert.deepEqual(present(c.out), [...OUTS, 'pics'])
            assert.equal(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8'), 'old result.json')
            assertMineKept(c.out)
            assert.deepEqual(h.calls, [])
        })

        //刪除失敗以「同名之資料夾」造出: 本套件只產生檔案, 不刪資料夾
        for (let f of OUTS) {
            it(`should stop before npm runs when the previous ${f} can not be removed`, async function() {
                let c = fresh('stuck')
                fs.mkdirSync(path.join(c.out, f), { recursive: true })
                fs.writeFileSync(path.join(c.out, f, 'x.txt'), 'mine')
                let err = await run(c.fpIn, c.out)
                assert.ok(err instanceof Error)
                assert.ok(err.message.includes('清除上次掃描結果失敗') && err.message.includes(f), err.message)
                assert.equal(fs.readFileSync(path.join(c.out, f, 'x.txt'), 'utf8'), 'mine')
                assert.deepEqual(h.calls, [])
                assert.equal(fs.existsSync(path.join(c.out, 'test')), false)
            })
        }

        it(`should not create the output folder just to remove the previous results`, async function() {
            let c = fresh('nodir')
            h.on.config = () => ({})
            let err = await run(c.fpIn, c.out)
            assert.match(err && err.message, /未列出 registry/)
            assert.equal(fs.existsSync(c.out), false)
        })

    })

    describe(`order in which the results are written (R-RERUN-01)`, function() {

        //寫入失敗以掃描期間於該檔名建立資料夾造出
        let blocked = async (f) => {
            let c = fresh('order')
            h.on.tool = async (name) => {
                if (name === 'syft') fs.mkdirSync(path.join(c.out, f), { recursive: true })
            }
            let err = await run(c.fpIn, c.out)
            assert.ok(err instanceof Error, `writing ${f} must fail`)
            assert.ok(err.message.includes(f), err.message)
            return OUTS.filter((v) => v !== f && fs.existsSync(path.join(c.out, v)))
        }

        it(`should write 待更新套件.md, then result.md, and result.json last`, async function() {
            assert.deepEqual(await blocked('待更新套件.md'), [])
            assert.deepEqual(await blocked('result.md'), ['待更新套件.md'])
            assert.deepEqual(await blocked('result.json'), ['result.md', '待更新套件.md'])
        })

        it(`should write result.json indented by two spaces, and list the three files once each at the end of the log`, async function() {
            let c = fresh('text')
            assert.equal(await run(c.fpIn, c.out), null)
            let text = fs.readFileSync(path.join(c.out, 'result.json'), 'utf8')
            assert.equal(text, JSON.stringify(JSON.parse(text), null, 2))
            let tail = h.logs.slice(h.logs.indexOf(' 完成!') + 1).map((v) => v.trim())
            assert.deepEqual(OUTS.map((f) => tail.filter((v) => v === path.join(c.out, f)).length), [1, 1, 1])
        })

        it(`should leave no temporary file beside the results`, async function() {
            let c = fresh('clean')
            assert.equal(await run(c.fpIn, c.out), null)
            assert.deepEqual(fs.readdirSync(c.out).sort(), ['result.json', 'result.md', 'scan', 'test', '待更新套件.md'].sort())
        })

    })

    describe(`place of the tool cache (R-BIN-ENSURE-01 rule 6)`, function() {

        for (let [name, sub] of [['test', 'test'], ['test', 'test/a/b'], ['pics', 'pics/c'], ['exsbom-work', 'exsbom-work']]) {
            it(`should refuse a cache at fdOut/${sub} before anything is written there`, async function() {
                let c = fresh('cache')
                let err = await run(c.fpIn, c.out, { W_BIN_CACHE: path.join(c.out, sub) })
                assert.ok(err instanceof Error)
                assert.ok(err.message.includes(`掃描工具不可位於輸出資料夾之 ${name} 內`) && err.message.includes('W_BIN_CACHE'), err.message)
                assert.equal(fs.existsSync(c.out), false)
                assert.deepEqual(h.calls, [])
            })
        }

        it(`should refuse the default cache of the package when the package itself lies in fdOut/test, before anything is written there`, async function() {
            let c = fresh('default')
            //輸出資料夾之test即本替身台之資料夾之上層: 把假套件根複製到 <out>/test/pkg
            let fdPkg = path.join(c.out, 'test', 'pkg')
            fs.cpSync(h.fdPkg, fdPkg, { recursive: true })
            fs.rmSync(path.join(fdPkg, 'bin-cache'), { recursive: true, force: true })
            let wsd = (await import(`file:///${fdPkg.replaceAll('\\', '/')}/src/WScanDep.mjs`)).default
            for (let v of [undefined, '', '  ']) {
                let err = await withEnv({ ...envOf(h, v) }, () => wsd(c.fpIn, c.out).then(() => null, (e) => e))
                assert.match(err && err.message, /掃描工具不可位於輸出資料夾之 test 內/)
                assert.equal(fs.existsSync(path.join(fdPkg, 'bin-cache')), false)
            }
            //快取指向他處者照常掃描: 輪到執行時之檢查亦依呼叫當下之快取位置, 不改依套件之預設位置
            let ok = await withEnv({ ...envOf(h, path.join(c.fd, 'elsewhere')) }, () => wsd(c.fpIn, c.out).then(() => null, (e) => e))
            assert.equal(ok, null, ok && ok.stack)
        })

        it(`should accept a cache at any other place inside fdOut`, async function() {
            let c = fresh('inside')
            assert.equal(await run(c.fpIn, c.out, { W_BIN_CACHE: path.join(c.out, 'tools') }), null)
            assert.equal(listFiles(path.join(c.out, 'tools')).filter((p) => p.endsWith('.exe')).length, 4)
        })

    })

    describe(`paths and environment are fixed when the function is called (R-ENTRY-SYNC-01)`, function() {

        it(`should resolve relative fpIn, fdOut, W_BIN_CACHE and W_BIN_MIRROR against the working directory of the call`, async function() {
            let c = fresh('rel')
            let other = path.join(c.fd, 'other')
            fs.mkdirSync(other)
            process.chdir(c.fd)
            let err = await withEnv({ W_BIN_CACHE: 'cache', W_BIN_MIRROR: path.relative(c.fd, h.mirror), W_BIN_OFFLINE: '1' }, () => {
                let p = h.WScanDep('prj/package.json', 'out').then(() => null, (e) => e)
                process.chdir(other)
                return p
            })
            process.chdir(cwd0)
            assert.equal(err, null, err && err.message)
            assert.deepEqual(fs.readdirSync(other), [])
            let j = JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8'))
            assert.equal(j.source, c.fpIn)
            assert.equal(j.outputDir, c.out)
            assert.equal(listFiles(path.join(c.fd, 'cache')).filter((p) => p.endsWith('.exe')).length, 4)
        })

        it(`should use the environment variables of the cache as they are at the call`, async function() {
            let c = fresh('env')
            let p = null
            await withEnv({ W_BIN_CACHE: path.join(c.fd, 'cache') }, async () => {
                p = run(c.fpIn, c.out)
            })
            //此處環境變數已還原為共用之快取
            assert.equal(await p, null)
            assert.equal(listFiles(path.join(c.fd, 'cache')).filter((v) => v.endsWith('.exe')).length, 4)
        })

        it(`should hand the environment of the call to every external program, whatever happens to process.env afterwards`, async function() {
            let c = fresh('envkid')
            let p = null
            await withEnv({ W_PROBE_CALL: 'at-call' }, async () => {
                p = run(c.fpIn, c.out)
            })
            assert.equal(await p, null)
            assert.deepEqual([...new Set(h.envs.map((v) => v.name))].sort(), ['ex-sbom', 'grype', 'npm config', 'npm install', 'npm ls', 'osv-scanner', 'syft'])
            assert.deepEqual(h.envs.filter((v) => v.env.W_PROBE_CALL !== 'at-call').map((v) => v.name), [])
        })

        it(`should take a mirror given as an address as it is, not as a folder`, async function() {
            let c = fresh('mir')
            let assets = {}
            for (let fp of listFiles(h.mirror)) assets[`/m/${path.relative(h.mirror, fp).replaceAll('\\', '/')}`] = fs.readFileSync(fp)
            let s = await serve(0, assets)
            try {
                let err = await run(c.fpIn, c.out, { W_BIN_CACHE: path.join(c.fd, 'cache'), W_BIN_MIRROR: `http://127.0.0.1:${s.port}/m` })
                assert.equal(err, null, err && err.message)
                assert.equal(s.hits.filter((u) => u.endsWith('.exe')).length, 4)
            }
            finally {
                await s.close()
            }
        })

    })

    describe(`calls on the same output folder run one after another (R-OUT-QUEUE-01)`, function() {

        it(`should start the second scan of the same folder only after the first one has ended, while another folder is not held up`, async function() {
            let c = fresh('same')
            let d = fresh('else')
            let g = gate()
            let first = true
            h.on.install = async (cwd) => {
                if (cwd === path.join(c.out, 'test') && first) {
                    first = false
                    g.arrive()
                    await g.wait
                }
            }
            let fdIn2 = path.join(c.fd, 'prj2')
            let fpIn2 = mkPrj(fdIn2, 'second')
            let done = []
            let p1 = run(c.fpIn, c.out).then((e) => {
                done.push('first')
                return e
            })
            await g.reached
            let p2 = run(fpIn2, c.out).then((e) => {
                done.push('second')
                return e
            })
            //屏障: 其後才呼叫之另一資料夾已全部跑完, 而同資料夾之第二次仍未開始
            assert.equal(await run(d.fpIn, d.out), null)
            assert.deepEqual(h.installs, [path.join(c.out, 'test'), path.join(d.out, 'test')])
            assert.equal(JSON.parse(fs.readFileSync(path.join(c.out, 'test', 'package.json'), 'utf8')).name, JSON.parse(fs.readFileSync(c.fpIn, 'utf8')).name)
            g.open()
            assert.deepEqual([await p1, await p2], [null, null])
            assert.deepEqual(done, ['first', 'second'])
            assert.deepEqual(h.installs, [path.join(c.out, 'test'), path.join(d.out, 'test'), path.join(c.out, 'test')])
            assert.equal(JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8')).source, fpIn2)
        })

        it(`should treat other spellings of the folder and a link to it as the same folder`, async function() {
            let c = fresh('alias')
            let d = fresh('barrier')
            fs.mkdirSync(c.out)
            let link = path.join(c.fd, 'link')
            fs.symlinkSync(c.out, link, 'junction')
            let g = gate()
            let first = true
            h.on.install = async () => {
                if (first) {
                    first = false
                    g.arrive()
                    await g.wait
                }
            }
            let ps = [run(c.fpIn, c.out)]
            await g.reached
            ps.push(run(c.fpIn, path.join(c.fd, 'OUT')), run(c.fpIn, link), run(c.fpIn, path.relative(cwd0, c.out)))
            assert.equal(await run(d.fpIn, d.out), null)
            let nStart = h.installs.length
            g.open()
            assert.deepEqual(await Promise.all(ps), [null, null, null, null])
            fs.rmdirSync(link)
            assert.equal(nStart, 2)
            assert.equal(h.installs.length, 5)
        })

        it(`should go on with the next scan when the one before it failed, and refuse invalid input without waiting`, async function() {
            let c = fresh('after')
            let g = gate()
            let k = 0
            h.on.install = async () => {
                k++
                if (k === 1) {
                    g.arrive()
                    await g.wait
                    throw new Error('first fails')
                }
            }
            let p1 = run(c.fpIn, c.out)
            await g.reached
            let p2 = run(c.fpIn, c.out)
            let bad = await run('', c.out)
            assert.match(bad && bad.message, /^invalid fpIn: /)
            assert.equal(k, 1)
            g.open()
            assert.match((await p1).message, /npm install 失敗/)
            assert.equal(await p2, null)
            assert.deepEqual(present(c.out), OUTS)
        })

        //holdFirst, 使第一次npm install停在閘門
        let holdFirst = () => {
            let g = gate()
            let first = true
            h.on.install = async () => {
                if (first) {
                    first = false
                    g.arrive()
                    await g.wait
                }
            }
            return g
        }
        //within, 限時內有結果者回該結果, 否則回'pending'(排在進行中之掃描之後而未結束者)
        let within = (pm, ms = 5000) => Promise.race([pm, sleep(ms).then(() => 'pending')])

        it(`should refuse an invalid input right away while a scan of the same folder is running, and do nothing for it when its turn comes`, async function() {
            let c = fresh('early')
            let g = holdFirst()
            let unhandled = []
            let onUnhandled = (e) => unhandled.push(e)
            process.on('unhandledRejection', onUnhandled)
            try {
                let p1 = run(c.fpIn, c.out)
                await g.reached
                let nCalls = h.calls.length
                let missing = await within(run(path.join(c.fd, 'none'), c.out))
                assert.equal(missing && missing.code, 'ENOENT')
                let other = path.join(path.dirname(c.fpIn), 'x.json')
                fs.writeFileSync(other, '{}')
                let wrong = await within(run(other, c.out))
                assert.match(String(wrong && wrong.message), /fpIn 需為 package\.json 檔或其所在資料夾/)
                let installed = await within(run(path.join(c.out, 'test'), c.out))
                assert.match(String(installed && installed.message), /fpIn 不可為輸出資料夾 test 內之 package\.json/)
                let cache = await within(withEnv({ W_BIN_CACHE: path.join(c.out, 'test', 'cache') }, () => h.WScanDep(c.fpIn, c.out).then(() => null, (e) => e)))
                assert.match(String(cache && cache.message), /掃描工具不可位於輸出資料夾之 test 內/)
                assert.equal(h.calls.length, nCalls)
                g.open()
                assert.equal(await p1, null)
                await sleep(50)
                assert.equal(h.installs.length, 1)
                assert.deepEqual(present(c.out), [...OUTS])
                assert.equal(JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8')).source, c.fpIn)
                assert.deepEqual(unhandled, [])
            }
            finally {
                g.open()
                process.off('unhandledRejection', onUnhandled)
            }
        })

        it(`should run the queued scans in the order of the calls even when the check of an earlier one takes longer`, async function() {
            let c = fresh('order')
            let fpIn2 = mkPrj(path.join(c.fd, 'prj2'), 'second')
            let g = gate()
            let statBak = fsp.stat
            fsp.stat = async (p, ...a) => {
                if (String(p) === c.fpIn) await g.wait
                return statBak(p, ...a)
            }
            syncBuiltinESMExports()
            try {
                let p1 = run(c.fpIn, c.out)
                let p2 = run(fpIn2, c.out)
                await sleep(500) //後者之檢測已完成, 前者仍在檢測
                assert.deepEqual(h.installs, [])
                g.open()
                assert.deepEqual([await p1, await p2], [null, null])
                assert.equal(h.installs.length, 2)
                assert.equal(JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8')).source, fpIn2)
            }
            finally {
                g.open()
                fsp.stat = statBak
                syncBuiltinESMExports()
            }
        })

        it(`should check the input again when its turn comes: a source removed while waiting is refused, and the results of the scan before it stay`, async function() {
            let c = fresh('gone')
            let fpIn2 = mkPrj(path.join(c.fd, 'prj2'), 'second')
            let g = holdFirst()
            let p1 = run(c.fpIn, c.out)
            await g.reached
            let p2 = run(fpIn2, c.out)
            await sleep(200) //後者呼叫當下之檢測已通過
            fs.rmSync(fpIn2)
            g.open()
            assert.equal(await p1, null)
            let err = await p2
            assert.equal(err && err.code, 'ENOENT')
            assert.deepEqual(present(c.out), [...OUTS])
            assert.equal(JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8')).source, c.fpIn)
        })

        //尚未建立之輸出資料夾取不到實體位置, 識別取自所給之寫法: 詞尾之Σ與σ於NTFS為同一資料夾
        it(`should treat two spellings of a folder that does not exist yet as one, a capital sigma at the end of a word included`, async function() {
            let c = fresh('sigma')
            let d = fresh('barrier')
            let g = holdFirst()
            let p1 = run(c.fpIn, path.join(c.fd, 'ΑΣ_x'))
            let p2 = run(c.fpIn, path.join(c.fd, 'ασ_x'))
            await g.reached
            assert.equal(await run(d.fpIn, d.out), null)
            let nStart = h.installs.length
            g.open()
            assert.deepEqual([await p1, await p2], [null, null])
            assert.equal(nStart, 2)
            assert.equal(h.installs.length, 3)
        })

    })

    describe(`the package.json of the isolated install is refused as fpIn (R-PKGJSON-SAME-01)`, function() {

        let SAME = /fpIn 不可為輸出資料夾 test 內之 package\.json/

        //installed, 上次掃描留下之輸出資料夾: test內之隔離安裝(node_modules、鎖定檔、.npmrc)與上次之結果
        let installed = (tag) => {
            let c = fresh(tag)
            seed(c.out)
            let test = path.join(c.out, 'test')
            fs.mkdirSync(path.join(test, 'node_modules', 'x'), { recursive: true })
            fs.writeFileSync(path.join(test, 'node_modules', 'x', 'index.js'), 'x')
            fs.writeFileSync(path.join(test, 'package.json'), '{"name":"kept","version":"1.0.0"}')
            fs.writeFileSync(path.join(test, 'package-lock.json'), '{"lock":1}')
            fs.writeFileSync(path.join(test, '.npmrc'), 'registry=https://kept.example.invalid/\n')
            return { ...c, test }
        }
        let snapshot = (c) => listFiles(c.out).sort().map((fp) => [path.relative(c.out, fp), fs.readFileSync(fp, 'utf8')])
        //refused, 拒絕且該資料夾之內容逐檔不變、未起任何外部程式
        let refused = async (c, fpIn, out = c.out) => {
            let before = snapshot(c)
            let err = await run(fpIn, out)
            assert.match(String(err && err.message), SAME, fpIn)
            assert.deepEqual(snapshot(c), before, fpIn)
            assert.deepEqual(h.calls, [], fpIn)
            return err
        }

        it(`should refuse the file itself, its folder, another letter case, a path with .. and a relative path, and leave everything as it was`, async function() {
            let c = installed('self')
            let e = await refused(c, path.join(c.test, 'package.json'))
            assert.ok(e.message.includes(path.join(c.test, 'package.json')), e.message)
            await refused(c, c.test)
            await refused(c, path.join(c.out, 'TEST', 'PACKAGE.JSON'))
            await refused(c, `${c.test}${path.sep}..${path.sep}test${path.sep}package.json`)
            await refused(c, path.relative(cwd0, path.join(c.test, 'package.json')))
        })

        it(`should refuse it when it is reached through a junction (of test or of fdOut) or a hard link`, async function() {
            let c = installed('link')
            let jTest = path.join(c.fd, 'jtest')
            let jOut = path.join(c.fd, 'jout')
            let hard = path.join(c.fd, 'hard')
            fs.symlinkSync(c.test, jTest, 'junction')
            fs.symlinkSync(c.out, jOut, 'junction')
            fs.mkdirSync(hard)
            fs.linkSync(path.join(c.test, 'package.json'), path.join(hard, 'package.json'))
            try {
                await refused(c, path.join(jTest, 'package.json'))
                await refused(c, path.join(c.test, 'package.json'), jOut)
                await refused(c, path.join(hard, 'package.json'))
            }
            finally {
                fs.rmdirSync(jTest)
                fs.rmdirSync(jOut)
            }
        })

        it(`should refuse the 8.3 short name of the file`, async function() {
            let c = installed('short83')
            let short = path.join(c.test, 'PACKAG~1.JSO')
            if (!fs.existsSync(short)) fs.linkSync(path.join(c.test, 'package.json'), short) //磁碟未啟用8.3短名者, 以同名之硬連結代替(同一檔之另一名稱)
            await refused(c, short)
        })

        it(`should refuse when it can not be told whether the source is that file`, async function() {
            let c = installed('unknown')
            let target = path.join(c.test, 'package.json')
            let statBak = fs.statSync
            fs.statSync = (p, ...a) => {
                if (path.resolve(String(p)) === target) throw Object.assign(new Error('denied'), { code: 'EPERM' })
                return statBak(p, ...a)
            }
            try {
                await refused(c, c.fpIn)
            }
            finally {
                fs.statSync = statBak
            }
        })

        it(`should still scan another file of the same content, and a package.json that only shares the name`, async function() {
            let c = installed('copy')
            let copy = path.join(c.fd, 'copy', 'package.json')
            fs.mkdirSync(path.dirname(copy))
            fs.copyFileSync(path.join(c.test, 'package.json'), copy)
            assert.equal(await run(copy, c.out), null)
            assert.equal(JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8')).source, copy)
        })

    })

    describe(`read-only files (R-READONLY-01)`, function() {

        it(`should scan twice when the package.json of the project is read-only, with a writable copy and the source left as it is`, async function() {
            let c = fresh('ro')
            fs.chmodSync(c.fpIn, 0o444)
            for (let i = 0; i < 2; i++) {
                assert.equal(await run(c.fpIn, c.out), null, `scan ${i + 1}`)
                let copy = path.join(c.out, 'test', 'package.json')
                assert.equal(fs.readFileSync(copy, 'utf8'), fs.readFileSync(c.fpIn, 'utf8'))
                assert.notEqual(fs.statSync(copy).mode & 0o222, 0)
                assert.equal(fs.statSync(c.fpIn).mode & 0o222, 0)
            }
        })

        it(`should replace read-only files left by a previous scan (package.json, .npmrc, the three results, a screenshot)`, async function() {
            let c = fresh('roold')
            seed(c.out)
            fs.mkdirSync(path.join(c.out, 'test'))
            fs.writeFileSync(path.join(c.out, 'test', 'package.json'), '{"name":"old"}')
            fs.writeFileSync(path.join(c.out, 'test', '.npmrc'), 'registry=https://old.example.invalid/\n')
            let ros = [...OUTS, 'pics/vuln-old@1.0.0.png', 'test/package.json', 'test/.npmrc'].map((f) => path.join(c.out, f))
            for (let fp of ros) fs.chmodSync(fp, 0o444)
            assert.equal(await run(c.fpIn, c.out), null)
            assert.equal(fs.readFileSync(path.join(c.out, 'test', 'package.json'), 'utf8'), fs.readFileSync(c.fpIn, 'utf8'))
            assert.match(fs.readFileSync(path.join(c.out, 'test', '.npmrc'), 'utf8'), /registry="https:\/\/registry\.example\.invalid\/"/)
            assert.equal(JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8')).source, c.fpIn)
            assertMineKept(c.out)
        })

    })

    describe(`name of the package.json given as fpIn (R-PKGJSON-NAME-01)`, function() {

        it(`should accept the file under any letter case, and report the path as given`, async function() {
            let c = fresh('case')
            let given = path.join(path.dirname(c.fpIn), 'PACKAGE.json')
            assert.equal(await run(given, c.out), null)
            assert.equal(JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8')).source, given)
        })

        //磁碟可能未啟用 8.3 短名: 以替身使該檔之實際檔名為 package.json, 其他路徑照實查詢
        it(`should accept the 8.3 short name of the file, and report the path as given`, async function() {
            let c = fresh('short')
            let given = path.join(path.dirname(c.fpIn), 'PKG~1.JSO')
            fs.copyFileSync(c.fpIn, given)
            let bak = fs.realpathSync.native
            let use = (f) => {
                fs.realpathSync.native = f
            }
            let refused = await run(given, c.out)
            use((p, ...a) => (path.resolve(String(p)) === given ? c.fpIn : bak(p, ...a)))
            try {
                assert.equal(await run(given, c.out), null)
            }
            finally {
                use(bak)
            }
            assert.equal(JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8')).source, given)
            //對照: 實際檔名即為 PKG~1.JSO 者不收
            assert.match(refused && refused.message, /fpIn 需為 package\.json 檔或其所在資料夾/)
        })

        it(`should refuse another file, and a missing file, before anything is written`, async function() {
            let c = fresh('name')
            let other = path.join(path.dirname(c.fpIn), 'package-lock.json')
            fs.writeFileSync(other, '{}')
            let e1 = await run(other, c.out)
            assert.match(e1 && e1.message, /fpIn 需為 package\.json 檔或其所在資料夾/)
            let e2 = await run(path.join(c.fd, 'none', 'PACKAGE.json'), c.out)
            assert.equal(e2 && e2.code, 'ENOENT')
            assert.equal(fs.existsSync(c.out), false)
            assert.deepEqual(h.calls, [])
        })

    })

})
