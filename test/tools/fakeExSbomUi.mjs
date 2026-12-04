//扮演ex-sbom之網頁服務(供api-exsbomLog; 以node加NODE_OPTIONS=--import扮演): 讀PORT, 只綁127.0.0.1(不觸發Windows防火牆詢問),
//頁面標題為ex-sbom(通過就緒判定), 具captureExSbom所操作之最小結構(語系鈕、上傳框、分頁、層級面板; 無被標注之套件卡片)。
//收到上傳後寫一行掃描紀錄; FAKE_EXSBOM_LOG為'remove'時再刪除工作目錄之ex-sbom.log(模擬紀錄讀不到), 其後頁面才顯示分析結果
import http from 'http'
import fs from 'fs'

let port = Number(process.env.PORT)
let page = `<!doctype html><html><head><meta charset="utf-8"><title>ex-sbom</title></head><body>
<button id="lang-zh">中文</button><input type="file" id="sbom-file-input">
<div id="file-tabs"></div><div id="tab-content"></div>
<script>
document.getElementById('sbom-file-input').addEventListener('change', async () => {
    await fetch('/upload', { method: 'POST' })
    document.getElementById('file-tabs').innerHTML = '<div>syft.spdx.json</div>'
    document.getElementById('tab-content').innerHTML = '<div class="mb-6 border"><span class="font-medium">直接使用之元件</span><span class="rounded-full">0</span></div>'
})
</script></body></html>`

let srv = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/upload') {
        req.resume()
        req.on('end', () => {
            process.stdout.write('INFO Scanned syft.spdx.json file and found 1 packages\n', () => {
                if (process.env.FAKE_EXSBOM_LOG === 'remove') fs.unlinkSync('ex-sbom.log')
                res.end('ok')
            })
        })
        return
    }
    res.setHeader('content-type', 'text/html; charset=utf-8')
    res.end(page)
})
srv.listen(port, '127.0.0.1', () => {
    process.stdout.write(`[GIN-debug] Listening and serving HTTP on 127.0.0.1:${port}\n`)
})
setTimeout(() => process.exit(0), 120000).unref() //防殘留(同fakeExSbom.mjs)
