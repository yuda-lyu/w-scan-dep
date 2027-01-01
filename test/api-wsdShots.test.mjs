import fs from 'fs'
import fsp from 'node:fs/promises'
import path from 'path'
import assert from 'assert/strict'
import { syncBuiltinESMExports } from 'node:module'
import wpw from 'w-playwright'
import { withEnv, listFiles } from './tools/fakeBins.mjs'
import { openWsd, envOf, mkPrj, gate, fakeBrowserType } from './tools/wsdHarness.mjs'


//規格: R-SHOT-NAME-01(截圖檔與元件一一對應)、R-EXSBOM-FAIL-01 之前置條件(工作子夾之清除)、R-RERUN-01(三個結果檔之內容先全部組好)
//ex-sbom 與瀏覽器皆為替身(tools/wsdHarness.mjs): ex-sbom 由本行程內之伺服器扮演, 瀏覽器只有本流程所用之方法; 真實者見 WScanDep.test.mjs、api-exsbomPort.test.mjs
describe(`WScanDep screenshots and the working folder of ex-sbom (ex-sbom and the browser replaced)`, function() {
    this.timeout(60000)

    let fdt = path.resolve('./test/_tmp/wsdShots')
    let h = null
    let env = null
    let restore = null
    let n = 0
    let rmBak = fsp.rm

    let fresh = () => {
        n++
        let fd = path.join(fdt, `c${n}`)
        return { fd, fpIn: mkPrj(path.join(fd, 'prj'), `prj-${n}`), out: path.join(fd, 'out') }
    }
    let run = (c) => withEnv(env, () => h.WScanDep(c.fpIn, c.out).then(() => null, (e) => e))
    let useBrowser = (cards, summary, opt) => {
        if (restore) restore()
        restore = wpw.setBrowserTypeForTest(fakeBrowserType(cards, summary, opt))
    }
    let card = (name, version = '1.0.0') => ({ name, version, ids: ['CVE-2020-0001'] })
    let works = (out) => (fs.existsSync(path.join(out, 'exsbom-work')) ? fs.readdirSync(path.join(out, 'exsbom-work')) : [])

    before(async function() {
        h = await openWsd(fdt)
        env = envOf(h, path.join(fdt, 'cache'))
    })
    beforeEach(function() {
        h.reset()
        h.on.exsbom = 'serve'
    })
    afterEach(function() {
        if (restore) restore()
        restore = null
        fsp.rm = rmBak
        syncBuiltinESMExports()
    })
    after(function() {
        if (h) h.close()
        fs.rmSync(fdt, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 })
    })

    it(`should write one image for each component, with result.json and result.md naming the image of that very component (names that differ only by / and _, by letter case, or by non-ASCII characters)`, async function() {
        let c = fresh()
        let cards = [card('@a/b'), card('@a_b'), card('中文'), card('日本'), card('Foo'), card('foo'), card('plain')]
        useBrowser(cards)
        assert.equal(await run(c), null)
        let j = JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8'))
        assert.equal(j.exsbom.ok, true, j.exsbom.error)
        //依套件名之碼元次序, 不隨網頁卡片之次序
        assert.deepEqual(j.exsbom.components.map((v) => v.name), ['@a/b', '@a_b', 'Foo', 'foo', 'plain', '中文', '日本'])
        assert.deepEqual(j.exsbom.incomplete, [])
        //檔案之內容為截圖當下之元件(替身寫入), 據以核對 result.json 所指者即該元件
        for (let v of j.exsbom.components) assert.equal(fs.readFileSync(path.join(c.out, v.image), 'utf8'), `${v.name}@${v.version}`)
        let files = listFiles(path.join(c.out, 'pics')).map((p) => `./pics/${path.basename(p)}`)
        assert.deepEqual(files.sort(), ['./pics/topology-overview.png', ...j.exsbom.components.map((v) => v.image)].sort())
        assert.equal(new Set(files.map((v) => v.toLowerCase())).size, cards.length + 1)
        //result.md 之各圖同此對應
        let md = fs.readFileSync(path.join(c.out, 'result.md'), 'utf8')
        for (let v of j.exsbom.components) assert.ok(md.includes(`![${v.name} (${v.version})](${v.image})`), v.name)
        assert.deepEqual(works(c.out), [])
    })

    //規格: R-SHOT-ORDER-01(result.json 之元件次序: 名稱之碼元次序→版本; 含三段版本號者依數值在前, 同號者〔如預發布 9.0.0-beta〕依碼元次序)
    it(`should list the components by name and then by version, the same for the same cards in any order`, async function() {
        let cards = [card('b', '10.0.0'), card('b', 'abc'), card('b', '9.0.0'), card('B', '1.0.0'), card('b', '9.0.0-beta'), card('b', ''), card('a', '2.0.0'), card('b', '9.1.0')]
        let want = [['B', '1.0.0'], ['a', '2.0.0'], ['b', '9.0.0'], ['b', '9.0.0-beta'], ['b', '9.1.0'], ['b', '10.0.0'], ['b', ''], ['b', 'abc']]
        for (let list of [cards, [...cards].reverse()]) {
            let c = fresh()
            useBrowser(list)
            assert.equal(await run(c), null)
            let j = JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8'))
            assert.deepEqual(j.exsbom.components.map((v) => [v.name, v.version]), want)
        }
    })

    //規格: R-EXSBOM-FAIL-01(爬取不完整者標明, 已取得之截圖照用)
    it(`should mark the listing incomplete when a "show all" button stays after it is clicked, and keep the screenshots taken`, async function() {
        let c = fresh()
        useBrowser([card('plain')], undefined, { expand: { ok: 2, stuck: 3 } })
        assert.equal(await run(c), null)
        let j = JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8'))
        assert.deepEqual([j.exsbom.ok, j.exsbom.components.map((v) => v.name), j.exsbom.incomplete], [true, ['plain'], [{ reason: 'expand-failed', count: 3 }]])
        assert.deepEqual(Object.keys(j.exsbom), ['ok', 'error', 'overview', 'components', 'levelSummary', 'removedRelationships', 'incomplete'])
        assert.ok(h.logs.includes('[ex-sbom] 警告:仍有 3 個「顯示所有」未展開,漏洞套件清單可能不全'), h.logs.join('\n'))
        assert.match(fs.readFileSync(path.join(c.out, 'result.md'), 'utf8'), /網頁爬取不完整（3 個「顯示所有」未能展開）/)
        assert.match(fs.readFileSync(path.join(c.out, '待更新套件.md'), 'utf8'), /網頁爬取不完整/)
    })

    it(`should mark the listing incomplete for each flagged card whose package name can not be read, and say nothing when every button expands`, async function() {
        let c = fresh()
        useBrowser([card(''), card('plain'), card('', '2.0.0')], undefined, { expand: { ok: 3 } })
        assert.equal(await run(c), null)
        let j = JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8'))
        assert.deepEqual([j.exsbom.components.map((v) => v.name), j.exsbom.incomplete], [['plain'], [{ reason: 'unnamed-card', count: 2 }]])
        assert.match(fs.readFileSync(path.join(c.out, 'result.md'), 'utf8'), /網頁爬取不完整（2 張漏洞卡片讀不到套件名）/)
        for (let i of [1, 3]) assert.ok(h.logs.includes(`[ex-sbom] 警告:第 ${i} 張漏洞卡片讀不到套件名,未截圖,漏洞套件清單可能不全`), h.logs.join('\n'))
        let d = fresh()
        useBrowser([card('plain'), card('plain')], undefined, { expand: { ok: 3 } })
        let nBefore = h.logs.length
        assert.equal(await run(d), null)
        assert.deepEqual(h.logs.slice(nBefore).filter((m) => m.includes('可能不全')), [])
        let k = JSON.parse(fs.readFileSync(path.join(d.out, 'result.json'), 'utf8'))
        //同名同版之卡片只截一次
        assert.deepEqual([k.exsbom.components.map((v) => v.name), k.exsbom.incomplete], [['plain'], []])
        assert.doesNotMatch(fs.readFileSync(path.join(d.out, 'result.md'), 'utf8'), /爬取不完整/)
        assert.doesNotMatch(fs.readFileSync(path.join(d.out, '待更新套件.md'), 'utf8'), /爬取不完整/)
    })

    it(`should give incomplete as null when the screenshots failed`, async function() {
        let c = fresh()
        h.on.exsbom = 'throw'
        assert.equal(await run(c), null)
        let j = JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8'))
        assert.deepEqual([j.exsbom.ok, j.exsbom.incomplete], [false, null])
        assert.deepEqual(Object.keys(j.exsbom), ['ok', 'error', 'overview', 'components', 'levelSummary', 'removedRelationships', 'incomplete'])
    })

    it(`should write none of the three results when one of them can not be composed`, async function() {
        let c = fresh()
        useBrowser([card('plain')], [{ title: null, badge: '1' }]) //層級摘要之標題非字串: 組 result.md 時拋錯
        let err = await run(c)
        assert.ok(err instanceof Error)
        assert.deepEqual(['result.json', 'result.md', '待更新套件.md'].filter((f) => fs.existsSync(path.join(c.out, f))), [])
    })

    it(`should remove at the next scan the working folder that the previous scan of this process could not delete`, async function() {
        let c = fresh()
        h.on.exsbom = 'throw'
        let nFail = 0
        fsp.rm = async (p, o) => {
            if (nFail === 0 && /[\\/]exsbom-work[\\/]\d+-/.test(String(p))) {
                nFail++
                throw Object.assign(new Error('busy'), { code: 'EBUSY' })
            }
            return rmBak(p, o)
        }
        syncBuiltinESMExports()
        assert.equal(await run(c), null)
        assert.equal(nFail, 1)
        let left = works(c.out)
        assert.equal(left.length, 1)
        assert.ok(left[0].startsWith(`${process.pid}-`), left[0])
        assert.ok(h.logs.some((m) => m.includes('無法刪除工作子夾') && m.includes(left[0])))
        assert.equal(await run(c), null)
        assert.deepEqual(works(c.out), [])
    })

    it(`should not touch the working folder of another capture that is still running in this process`, async function() {
        let c = fresh()
        let { captureExSbom } = await h.importSrc('exsbom.mjs')
        let spdx = path.resolve('./test/fixtures/cycle.spdx.json')
        let root = path.join(c.fd, 'exsbom-work')
        useBrowser([card('plain')])
        let g = gate()
        let p1 = captureExSbom('ex-sbom.exe', spdx, path.join(c.fd, 'pics1'), () => {}, {
            workRoot: root,
            onReady: async () => {
                g.arrive()
                await g.wait
            },
        })
        p1.catch(() => {})
        await g.reached
        let [w1] = fs.readdirSync(root)
        let files = listFiles(path.join(root, w1)).length
        assert.ok(files > 0)
        h.on.exsbom = 'throw'
        await assert.rejects(captureExSbom('ex-sbom.exe', spdx, path.join(c.fd, 'pics2'), () => {}, { workRoot: root }), /intercepted spawn: ex-sbom/)
        assert.deepEqual(fs.readdirSync(root), [w1])
        assert.equal(listFiles(path.join(root, w1)).length, files)
        g.open()
        assert.equal((await p1).componentShots.length, 1)
        assert.equal(fs.existsSync(root), false)
    })

    it(`should finish the scan and keep the screenshots when the browser does not close (R-EXSBOM-CLOSE-01)`, async function() {
        let c = fresh()
        let n = 0
        let over = {
            close: () => {
                n++
                return new Promise(() => {})
            },
        }
        useBrowser([card('plain')], undefined, { over })
        assert.equal(await run(c), null)
        assert.equal(n, 1)
        let j = JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8'))
        assert.deepEqual([j.exsbom.ok, j.exsbom.components.length], [true, 1])
        //替身沒有主行程識別碼, 故不結束任何行程, 只提示
        assert.equal(h.logs.filter((m) => m.includes('瀏覽器未於時限內正常關閉(no-pid)')).length, 1)
        assert.deepEqual(works(c.out), [])
    })

    it(`should let two scans on different output folders run at the same time, each with its own service and images`, async function() {
        let cs = [fresh(), fresh()]
        useBrowser([card('plain')])
        let rs = await withEnv(env, () => Promise.all(cs.map((c) => h.WScanDep(c.fpIn, c.out).then(() => null, (e) => e))))
        assert.deepEqual(rs, [null, null])
        for (let c of cs) {
            let j = JSON.parse(fs.readFileSync(path.join(c.out, 'result.json'), 'utf8'))
            assert.deepEqual([j.source, j.exsbom.ok, j.exsbom.error], [c.fpIn, true, null])
            assert.equal(fs.readFileSync(path.join(c.out, j.exsbom.components[0].image), 'utf8'), 'plain@1.0.0')
            assert.deepEqual(works(c.out), [])
        }
        assert.equal(new Set(h.servers.slice(-2).map((s) => s.child.pid)).size, 2)
    })

})
