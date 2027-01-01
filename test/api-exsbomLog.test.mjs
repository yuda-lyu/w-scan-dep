import fs from 'fs'
import path from 'path'
import assert from 'assert'
import { pathToFileURL } from 'url'
import { captureExSbom } from '../src/exsbom.mjs'


//ex-sbom分析失敗仍回200且畫面呈「無漏洞」, 唯一之偵測依其紀錄(ex-sbom.log); 紀錄讀不到即無從確認, 不得當成分析成功(R-EXSBOM-FAIL-01)。
//以test/tools/fakeExSbomUi.mjs扮演ex-sbom, 經真實之captureExSbom與w-playwright之headless shell(只連本機迴圈位址)
describe('captureExSbom: ex-sbom.log 之讀取', function() {
    this.timeout(180000)

    let root = path.resolve('./test/_tmp/exsbomLog')
    let pics = path.join(root, 'pics')
    let work = path.join(root, 'work')
    let fake = path.resolve('./test/tools/fakeExSbomUi.mjs')
    let spdx = path.resolve('./test/fixtures/clean.spdx.json')
    let bakOptions

    before(function() {
        fs.rmSync(root, { recursive: true, force: true })
        fs.mkdirSync(root, { recursive: true })
        bakOptions = process.env.NODE_OPTIONS
        process.env.NODE_OPTIONS = `${bakOptions || ''} --import=${pathToFileURL(fake).href}`.trim()
    })

    after(function() {
        if (bakOptions === undefined) delete process.env.NODE_OPTIONS
        else process.env.NODE_OPTIONS = bakOptions
        delete process.env.FAKE_EXSBOM_LOG
        fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
    })

    let run = (mode, logs) => {
        process.env.FAKE_EXSBOM_LOG = mode
        return captureExSbom(process.execPath, spdx, pics, (v) => logs.push(v), { workRoot: work })
    }

    //對照: 紀錄讀得到時照常完成(證明扮演之網頁走得完整個流程)
    it('紀錄讀得到: 完成並取得各層摘要與掃描紀錄之路徑', async function() {
        let logs = []
        let r = await run('keep', logs)
        assert.strict.deepStrictEqual(r.summary, [{ title: '直接使用之元件', badge: '0' }])
        assert.strict.strictEqual(r.scannedPath, 'syft.spdx.json')
        assert.strict.deepStrictEqual(r.componentShots, [])
        assert.strict.ok(fs.existsSync(r.overviewShot))
        //回傳欄位齊全(2027-01-02): 服務位址與埠一致, 無循環與爬取完整者各為空陣列
        assert.strict.deepStrictEqual(Object.keys(r), ['baseUrl', 'port', 'scannedPath', 'overviewShot', 'componentShots', 'summary', 'removedRelationships', 'incomplete'])
        assert.strict.ok(Number.isInteger(r.port) && [`http://127.0.0.1:${r.port}`, `http://[::1]:${r.port}`].includes(r.baseUrl), `${r.baseUrl} ${r.port}`)
        assert.strict.deepStrictEqual([r.removedRelationships, r.incomplete], [[], []])
    })

    it('紀錄讀不到: 拋錯作廢本次截圖(不以「未見失敗」當成功), 工作子夾仍刪除', async function() {
        let logs = []
        await assert.rejects(run('remove', logs), (e) => {
            assert.strict.match(e.message, /^無法讀取 ex-sbom\.log\([A-Z]+\)，無從確認分析是否成功，本次截圖作廢$/)
            return true
        })
        assert.strict.ok(!fs.existsSync(work), logs.join('\n'))
    })

})
