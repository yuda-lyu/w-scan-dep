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
    let useBrowser = (cards, summary) => {
        if (restore) restore()
        restore = wpw.setBrowserTypeForTest(fakeBrowserType(cards, summary))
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
        assert.deepEqual(j.exsbom.components.map((v) => v.name), cards.map((v) => v.name))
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
