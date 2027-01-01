import fs from 'fs'
import path from 'path'
import http from 'http'
import cp, { spawnSync } from 'child_process'
import { syncBuiltinESMExports } from 'module'
import assert from 'assert'
import fsEnsureBins from 'wsemi/src/fsEnsureBins.mjs'
import { parseChecksums, tagUrl, tagOfUrl, genManifest, genEntry, VENDORS } from '../toolg/genBinManifest.mjs'
import { makeRelease, sha256, flip, catchErr } from './tools/fakeBins.mjs'
import { runDateChild } from './tools/runDateChild.mjs'


//規格: 外部執行檔之存放下載校驗與離線(制式規格) M1~M3、U2、U3: 更新工具由廠商最新版產生清單, 且不手寫雜湊
//GitHub API與資產下載由本機HTTP伺服器扮演(genManifest之api選項), 壓縮檔以tar.exe真實製作與解出, 不連外網
describe(`toolg/genBinManifest.mjs`, function() {
    this.timeout(120000)

    let port = 0 //夾具伺服器由作業系統配發(listen(0)), 與他套件同機並行時不互撞; 實際之埠與 api 於 before 內取得
    let api = ''
    //knob: 依請求網址(at)令假伺服器故障: httpStatus 為符合之請求一律回該狀態; cut 為符合之前 n 次請求只送一半本體即切斷連線(標頭載明完整長度);
    //hang 為符合之前 n 次請求永不送完(hangAt 為 'headers' 連標頭亦不送, 否則送一半本體); body 為符合之請求回該本體(狀態 200)
    let knob = {}
    let fdt = path.resolve('./test/_tmp/genBinManifest')
    let fdWork = path.join(fdt, 'work')
    let ver = { 'syft': '9.9.9', 'grype': '8.8.8', 'osv-scanner': '7.7.7', 'ex-sbom': '0.2.0' }
    let rel = null
    let server = null

    //世界狀態: 各repo之發布(可由個案改動); 資產之位元組取自makeRelease
    let world = null
    let sums = null //repo→checksums文字
    let reset = () => {
        world = {}
        sums = {}
        for (let v of VENDORS) {
            let tag = `v${ver[v.key]}`
            let prefix = `/${v.repo}/releases/download/${tag}/`
            let assets = Object.entries(rel.files).filter(([p]) => p.startsWith(prefix)).map(([p, bytes]) => ({ name: p.slice(prefix.length), bytes }))
            world[v.repo] = { tag, draft: false, prerelease: false, assets, digest: true, flipAsset: false }
            if (v.checksums) {
                let a = assets[0]
                let name = v.key === 'osv-scanner' ? 'osv-scanner_SHA256SUMS' : `${v.key}_${ver[v.key]}_checksums.txt`
                let text = `${sha256(a.bytes)}  ${a.name}\r\n`
                sums[v.repo] = { name, text }
            }
        }
    }

    let releaseJson = (repo) => {
        let w = world[repo]
        let list = w.assets.map((a) => ({ name: a.name, size: a.bytes.length, digest: w.digest ? `sha256:${sha256(a.bytes)}` : undefined, browser_download_url: `${api}/dl/${repo}/${w.tag}/${a.name}` }))
        if (sums[repo]) {
            list.push({ name: sums[repo].name, size: sums[repo].text.length, browser_download_url: `${api}/dl/${repo}/${w.tag}/${sums[repo].name}` })
        }
        return { tag_name: w.tag, draft: w.draft, prerelease: w.prerelease, assets: list }
    }

    let hits = []
    before(async function() {
        fs.rmSync(fdt, { recursive: true, force: true })
        fs.mkdirSync(fdWork, { recursive: true })
        rel = makeRelease(fdWork, ver)
        reset()
        server = http.createServer((req, res) => {
            hits.push(req.url)
            let send = (status, body, type = 'application/json') => {
                res.writeHead(status, { 'content-type': type, 'content-length': String(Buffer.byteLength(body)) })
                res.end(body)
            }
            if (knob.at && knob.at.test(req.url)) {
                if (knob.httpStatus) {
                    return send(knob.httpStatus, '{}')
                }
                if (knob.cut > 0) {
                    knob.cut--
                    res.writeHead(200, { 'content-type': 'application/json', 'content-length': '1000' })
                    return res.write(Buffer.alloc(500, 0x20), () => req.socket.destroy())
                }
                if (knob.hang > 0) {
                    knob.hang--
                    if (knob.hangAt === 'headers') return
                    res.writeHead(200, { 'content-type': 'application/json', 'content-length': '1000' })
                    return res.write(Buffer.alloc(500, 0x20))
                }
                if (knob.body !== undefined) {
                    return send(200, knob.body)
                }
            }
            let m = /^\/repos\/([^/]+\/[^/]+)\/releases\/(latest|tags\/([^/]+))$/.exec(req.url)
            if (m && world[m[1]]) {
                let w = world[m[1]]
                if (m[3] && m[3] !== w.tag && m[3] !== 'v1.0.0') {
                    return send(404, '{}')
                }
                let j = releaseJson(m[1])
                if (m[3]) {
                    j.tag_name = m[3] //指定標籤: 假伺服器回該標籤(資產沿用)
                }
                return send(200, JSON.stringify(j))
            }
            m = /^\/dl\/([^/]+\/[^/]+)\/[^/]+\/([^/]+)$/.exec(req.url)
            if (m && world[m[1]]) {
                let w = world[m[1]]
                if (sums[m[1]] && m[2] === sums[m[1]].name) {
                    return send(200, sums[m[1]].text, 'text/plain')
                }
                let a = w.assets.find((v) => v.name === m[2])
                if (a) {
                    let b = w.flipAsset ? flip(a.bytes, 10) : a.bytes
                    res.writeHead(200, { 'content-length': String(b.length) })
                    return res.end(b)
                }
            }
            send(404, '{}')
        })
        await new Promise((resolve, reject) => {
            server.once('error', reject)
            server.listen(0, '127.0.0.1', resolve)
        })
        port = server.address().port
        api = `http://127.0.0.1:${port}`
    })

    after(async function() {
        await new Promise((resolve) => {
            server.close(resolve)
        })
        fs.rmSync(fdt, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
    })

    beforeEach(function() {
        reset()
        hits = []
        knob = {}
    })

    let gen = (o = {}) => genManifest({ pkg: 'w-scan-dep', api, workDir: fdWork, today: '2026-01-02', retryDelayMs: 10, ...o })
    let shaOf = (f) => (f.extract ? f.extract.sha256 : f.sha256)

    it(`should parse checksums text with two spaces, binary mark, CRLF and upper-case hex, ignoring other lines (M3)`, function() {
        let h1 = 'a'.repeat(64)
        let h2 = 'B'.repeat(64)
        let m = parseChecksums(`${h1}  x_windows_amd64.zip\r\n${h2} *y.exe\nnot a line\n${'c'.repeat(63)}  short.bin\n`)
        assert.strict.deepStrictEqual([...m.entries()], [['x_windows_amd64.zip', h1], ['y.exe', 'b'.repeat(64)]])
    })

    it(`should build tag asset urls, never releases/latest, and read the tag back (M2)`, function() {
        let u = tagUrl('anchore/syft', 'v1.55.0', 'syft_1.55.0_windows_amd64.zip')
        assert.strict.equal(u, 'https://github.com/anchore/syft/releases/download/v1.55.0/syft_1.55.0_windows_amd64.zip')
        assert.strict.equal(tagOfUrl(u), 'v1.55.0')
        assert.strict.equal(tagOfUrl('https://github.com/anchore/syft/releases/latest/download/x.zip'), '')
        assert.strict.equal(tagOfUrl(''), '')
    })

    it(`should generate a floating manifest of the four tools from the latest releases: tag urls, archive and extracted exe hashes, verified notes, accepted by fsEnsureBins (M1, M2, M3, U2)`, async function() {
        let { manifest, changes } = await gen()
        assert.strict.deepStrictEqual(Object.keys(manifest), ['schema', 'pkg', 'mode', 'repo', 'note', 'files'])
        assert.strict.equal(manifest.mode, 'floating')
        assert.strict.equal(manifest.repo, 'yuda-lyu/w-scan-dep')
        assert.strict.deepStrictEqual(manifest.files.map((f) => f.name), ['syft.exe', 'grype.exe', 'osv-scanner.exe', 'ex-sbom.exe'])
        for (let f of manifest.files) {
            let want = rel.manifest.files.find((v) => v.name === f.name)
            assert.strict.equal(f.url, want.url, f.name) //版本標籤之資產網址
            assert.strict.equal(f.sha256, want.sha256, f.name)
            assert.strict.equal(f.size, want.size, f.name)
            assert.strict.deepStrictEqual(f.extract, want.extract, f.name) //tar.exe真實解出成員後算得
        }
        assert.strict.equal(manifest.files[0].note, 'v9.9.9: SHA-256依廠商公告之syft_9.9.9_checksums.txt核對,且與GitHub API之asset digest一致(2026-01-02)')
        assert.strict.equal(manifest.files[2].note, 'v7.7.7: SHA-256依廠商公告之osv-scanner_SHA256SUMS核對,且與GitHub API之asset digest一致(2026-01-02)')
        assert.strict.equal(manifest.files[3].note, 'v0.2.0: 廠商未公告checksums,首次下載自算SHA-256(2026-01-02),且與GitHub API之asset digest一致') //M3: 無checksums者
        assert.strict.deepStrictEqual(changes.map((c) => [c.key, c.to, c.changed]), [['syft', 'v9.9.9', true], ['grype', 'v8.8.8', true], ['osv-scanner', 'v7.7.7', true], ['ex-sbom', 'v0.2.0', true]])
        assert.strict.equal(hits.every((u) => u.startsWith('/repos/') || u.startsWith('/dl/')), true)

        //產生之清單可被fsEnsureBins接受(離線且快取為空 → 缺檔而非E_MANIFEST)
        fs.mkdirSync(path.join(fdt, 'pkg/bin'), { recursive: true })
        fs.writeFileSync(path.join(fdt, 'pkg/bin/manifest.json'), JSON.stringify(manifest))
        let err = await catchErr(() => fsEnsureBins('bin/manifest.json', { pkgRoot: path.join(fdt, 'pkg'), cacheDir: path.join(fdt, 'cache'), mirror: '', offline: true }))
        assert.strict.equal(err && err.code, 'E_OFFLINE_MISSING', err && err.message)
        assert.strict.deepStrictEqual(err.missing.map((v) => v.sha256), manifest.files.map(shaOf))
    })

    it(`should only return the manifest object, leaving the writing of bin/manifest.json to the command line entry (U2)`, async function() {
        let before = fs.existsSync('bin/manifest.json') ? fs.readFileSync('bin/manifest.json', 'utf8') : null
        await gen()
        let after = fs.existsSync('bin/manifest.json') ? fs.readFileSync('bin/manifest.json', 'utf8') : null
        assert.strict.equal(after, before) //genManifest只回傳物件, 寫檔僅在命令列入口
    })

    it(`should reject when the vendor checksums differ from the GitHub API digest (M3)`, async function() {
        let r = 'anchore/syft'
        sums[r].text = `${'0'.repeat(64)}  ${world[r].assets[0].name}\n`
        let err = await catchErr(() => gen({ only: ['syft'], cur: rel.manifest }))
        assert.strict.equal(err instanceof Error && /differs from the GitHub API digest/.test(err.message), true, err && err.message)
    })

    it(`should reject when the checksums file has no entry for the asset (M3)`, async function() {
        sums['anchore/grype'].text = `${sha256(Buffer.from('x'))}  other.zip\n`
        let err = await catchErr(() => gen({ only: ['grype'], cur: rel.manifest }))
        assert.strict.equal(err instanceof Error && /has no entry for grype_8\.8\.8_windows_amd64\.zip/.test(err.message), true, err && err.message)
    })

    it(`should reject when the downloaded bytes differ from the verified hash (M3, D2)`, async function() {
        world['google/osv-scanner'].flipAsset = true
        let err = await catchErr(() => gen({ only: ['osv-scanner'], cur: rel.manifest }))
        assert.strict.equal(err && err.code, 'E_HASH_MISMATCH', err && err.message)
    })

    it(`should reject a draft or prerelease, a missing or ambiguous asset, and a release verifiable by neither checksums nor digest (M2, M3)`, async function() {
        world['anchore/syft'].draft = true
        let e1 = await catchErr(() => gen({ only: ['syft'], cur: rel.manifest }))
        assert.strict.equal(e1 instanceof Error && /draft or prerelease/.test(e1.message), true, e1 && e1.message)

        world['anchore/grype'].prerelease = true
        let e2 = await catchErr(() => gen({ only: ['grype'], cur: rel.manifest }))
        assert.strict.equal(e2 instanceof Error && /draft or prerelease/.test(e2.message), true, e2 && e2.message)

        world['nics-tw/ex-sbom'].assets = []
        let e3 = await catchErr(() => gen({ only: ['ex-sbom'], cur: rel.manifest }))
        assert.strict.equal(e3 instanceof Error && /has 0 asset\(s\) matching/.test(e3.message), true, e3 && e3.message)

        let w = world['google/osv-scanner']
        w.assets = [...w.assets, { name: 'osv-scanner_windows_amd64.exe', bytes: Buffer.from('dup') }]
        let e4 = await catchErr(() => gen({ only: ['osv-scanner'], cur: rel.manifest }))
        assert.strict.equal(e4 instanceof Error && /has 2 asset\(s\) matching/.test(e4.message), true, e4 && e4.message)

        reset()
        world['nics-tw/ex-sbom'].digest = false //ex-sbom無checksums檔, 且API無digest: 無可核對之雜湊
        let e5 = await catchErr(() => gen({ only: ['ex-sbom'], cur: rel.manifest }))
        assert.strict.equal(e5 instanceof Error && /neither a checksums file nor a GitHub API digest/.test(e5.message), true, e5 && e5.message)
    })

    it(`should use the given tag instead of the latest, still as a tag url (U3)`, async function() {
        let { manifest } = await gen({ only: ['osv-scanner'], cur: rel.manifest, tags: { 'osv-scanner': 'v1.0.0' } })
        let f = manifest.files.find((v) => v.name === 'osv-scanner.exe')
        assert.strict.equal(f.url, 'https://github.com/google/osv-scanner/releases/download/v1.0.0/osv-scanner_windows_amd64.exe')
        assert.strict.equal(hits.some((u) => u.includes('/releases/tags/v1.0.0')), true)
        assert.strict.equal(hits.some((u) => u.includes('/releases/latest')), false)
    })

    it(`should keep the other entries with --only, and keep the old note of an entry whose source and hashes did not change (U2, U3)`, async function() {
        let first = (await gen({ today: '2026-01-02' })).manifest
        hits = []
        let { manifest, changes } = await gen({ only: ['syft', 'ex-sbom'], cur: first, today: '2026-02-03' })
        assert.strict.deepStrictEqual(changes.map((c) => [c.key, c.changed]), [['syft', false], ['ex-sbom', false]])
        assert.strict.deepStrictEqual(manifest, first) //未選之grype、osv-scanner沿用, 選了但未變者note不因日期而變
        assert.strict.equal(hits.filter((u) => u.includes('anchore/grype') || u.includes('google/osv-scanner')).length, 0) //未選者不連網

        //版本更新: syft出新版 → 該項改變, 其餘不動
        world['anchore/syft'] = { ...world['anchore/syft'], tag: 'v9.9.10' }
        let r2 = await gen({ only: ['syft'], cur: first, today: '2026-03-04' })
        assert.strict.deepStrictEqual(r2.changes.map((c) => [c.key, c.from, c.to, c.changed]), [['syft', 'v9.9.9', 'v9.9.10', true]])
        assert.strict.equal(r2.manifest.files[0].url.includes('/v9.9.10/'), true)
        assert.strict.equal(r2.manifest.files[0].note.endsWith('(2026-03-04)'), true)
        assert.strict.deepStrictEqual(r2.manifest.files.slice(1), first.files.slice(1))
    })

    it(`should refuse --only without an existing manifest, and an empty selection`, async function() {
        let e1 = await catchErr(() => gen({ only: ['syft'] }))
        assert.strict.equal(e1 instanceof Error && /needs an existing bin\/manifest\.json/.test(e1.message), true, e1 && e1.message)
        let e2 = await catchErr(() => gen({ only: ['nope'], cur: rel.manifest }))
        assert.strict.equal(e2 instanceof Error && /no vendor selected/.test(e2.message), true, e2 && e2.message)
    })

    it(`should export genEntry returning the entry with the verification basis (M3)`, async function() {
        let r = await genEntry(VENDORS[3], { api, workDir: fdWork, today: '2026-01-02' })
        assert.strict.deepStrictEqual([r.key, r.tag, r.asset, r.checksums], ['ex-sbom', 'v0.2.0', 'ex-sbom.exe', null])
    })

    //2026-12-15: 取版本資訊與 checksums 時連線中斷(假伺服器送一半本體即切斷連線, 標頭載明完整長度)→ 自動重試(至多 3 次, 經 wsemi pmRetry), 訊息帶錯誤碼; HTTP 錯誤不重試
    for (let [name, at] of [
        ['release 資訊', /^\/repos\/anchore\/syft\//],
        ['checksums 檔', /_checksums\.txt$/],
    ]) {
        it(`${name}傳輸中斷一次→重試後照常產生, 清單與未中斷者相同(重試一次、log 記一行含錯誤碼之訊息)`, async function() {
            let want = (await gen({ only: ['syft'], cur: rel.manifest })).manifest
            hits = []
            knob = { at, cut: 1 }
            let msgs = []
            let r = await gen({ only: ['syft'], cur: rel.manifest, log: (m) => msgs.push(m) })
            assert.strict.deepStrictEqual(r.manifest, want)
            assert.strict.equal(hits.filter((u) => at.test(u)).length, 2, '該請求須恰重試一次')
            assert.strict.equal(msgs.filter((m) => /^network error \(code [A-Z_]+\), retry 1\/2: http:\/\/127\.0\.0\.1:\d+\//.test(m)).length, 1, JSON.stringify(msgs))
        })

        it(`${name}每次皆傳輸中斷→至多 3 次後中止, 訊息帶錯誤碼(取自原錯誤之 cause)而非只有 fetch failed`, async function() {
            knob = { at, cut: Infinity }
            let err = await catchErr(() => gen({ only: ['syft'], cur: rel.manifest }))
            assert.strict.ok(err instanceof Error)
            assert.strict.match(err.message, /^network error \(code [A-Z_]+\) after 3 attempts: http:\/\/127\.0\.0\.1:\d+\//)
            assert.strict.ok(err.message.includes(`(code ${err.cause.cause.code})`), `錯誤碼須取自原錯誤: ${err.message}`)
            assert.strict.equal(hits.filter((u) => at.test(u)).length, 3)
        })

        it(`${name}回 HTTP 錯誤狀態→不重試, 原樣以 HTTP 狀態中止`, async function() {
            knob = { at, httpStatus: 503 }
            let err = await catchErr(() => gen({ only: ['syft'], cur: rel.manifest }))
            assert.strict.ok(err instanceof Error)
            assert.strict.match(err.message, /^HTTP 503: http:\/\/127\.0\.0\.1:\d+\//)
            assert.strict.equal(hits.filter((u) => at.test(u)).length, 1)
        })
    }

    //2026-12-16: 取版本資訊與 checksums 之每次請求(含讀完本體)有時限, 逾時視同連線失敗重試; 修前版無時限, 本組案逾 mocha 之時限
    describe('單次請求之時限', function() {
        this.timeout(20000)

        afterEach(function() {
            server.closeAllConnections() //放開仍扣住之請求(含修前版未結束者)
        })

        for (let [name, at, hangAt] of [
            ['release 資訊(標頭已送、本體不送完)', /^\/repos\/anchore\/syft\//, 'body'],
            ['checksums 檔(連標頭亦不回)', /_checksums\.txt$/, 'headers'],
        ]) {
            it(`${name}: 每次皆懸置→至多 3 次後中止, 錯誤碼 ETIMEDOUT`, async function() {
                knob = { at, hang: Infinity, hangAt }
                let msgs = []
                let err = await catchErr(() => gen({ only: ['syft'], cur: rel.manifest, requestTimeoutMs: 1500, log: (m) => msgs.push(m) })) //時限須遠大於本機假伺服器之正常回應時間, 否則高負載時未扣住之請求亦逾時
                assert.strict.ok(err instanceof Error)
                assert.strict.match(err.message, /^network error \(code ETIMEDOUT\) after 3 attempts: http:\/\/127\.0\.0\.1:\d+\//)
                assert.strict.equal(hits.filter((u) => at.test(u)).length, 3)
                assert.strict.equal(msgs.filter((m) => /^network error \(code ETIMEDOUT\), retry [12]\/2: /.test(m)).length, 2, JSON.stringify(msgs))
            })

            it(`${name}: 只懸置一次→重試後照常產生, 清單與未懸置者相同`, async function() {
                let want = (await gen({ only: ['syft'], cur: rel.manifest })).manifest
                hits = []
                knob = { at, hang: 1, hangAt }
                let r = await gen({ only: ['syft'], cur: rel.manifest, requestTimeoutMs: 2000 })
                assert.strict.deepStrictEqual(r.manifest, want)
                assert.strict.equal(hits.filter((u) => at.test(u)).length, 2)
            })
        }

        it('未給 requestTimeoutMs 時每次請求之時限為 60 秒', async function() {
            let real = AbortSignal.timeout
            let seen = []
            AbortSignal.timeout = (ms) => {
                seen.push(ms)
                return real.call(AbortSignal, ms)
            }
            try {
                await gen({ only: ['syft'], cur: rel.manifest })
            }
            finally {
                AbortSignal.timeout = real
            }
            assert.strict.ok(seen.length >= 2, JSON.stringify(seen)) //release 資訊與 checksums 各至少一次
            assert.strict.deepStrictEqual([...new Set(seen)], [60000])
        })

    })

    //2026-12-16: 只有連線失敗才重試並以 network error 說明; 程式或參數錯誤(fetch 亦拋 TypeError)不重試, 訊息不回顯網址、標頭值(可能含 token)
    for (let [name, o] of [
        ['網址不合法', { api: 'not a url' }],
        ['協定不支援', { api: 'ftp://127.0.0.1:1' }],
        ['token 含換行(標頭值不合法)', { token: 'SECRET-TOKEN\nX' }],
    ]) {
        it(`${name}→不重試、不寫成 network error, 訊息不帶網址與 token`, async function() {
            let msgs = []
            let err = await catchErr(() => gen({ only: ['syft'], cur: rel.manifest, log: (m) => msgs.push(m), ...o }))
            assert.strict.ok(err instanceof Error)
            assert.strict.match(err.message, /^request rejected by fetch \(TypeError(, code [A-Z_]+)?\): invalid URL or header value \(check GITHUB_TOKEN\), not retried$/)
            assert.strict.equal(err.cause, undefined, '原生錯誤之訊息可能回顯標頭值, 不附於 cause')
            assert.strict.equal(msgs.filter((m) => m.startsWith('network error')).length, 0, JSON.stringify(msgs))
            assert.strict.equal(hits.length, 0)
        })
    }

    //2026-12-16: GitHub API 回非 JSON 本體時, 訊息為固定詞彙, 不帶原生 SyntaxError 之本體片段(主程式會印出訊息)
    it('release 資訊非 JSON→以固定詞彙中止, 不帶本體片段, 不重試', async function() {
        let at = /^\/repos\/anchore\/syft\//
        knob = { at, body: '<html>SECRET-BODY</html>' }
        let err = await catchErr(() => gen({ only: ['syft'], cur: rel.manifest }))
        assert.strict.ok(err instanceof Error)
        assert.strict.match(err.message, /^response is not valid JSON: http:\/\/127\.0\.0\.1:\d+\/repos\/anchore\/syft\/releases\/latest$/)
        assert.strict.equal(err.cause, undefined)
        assert.strict.equal(hits.filter((u) => at.test(u)).length, 1)
    })

    //解壓一律非同步(經 wsemi execCli): 同步之外部程式會停住事件迴圈(期間已被對方關閉之連線無從得知, 下一個請求沿用它即失敗)
    it(`should extract the archives asynchronously: no execFileSync, spawnSync or execSync is called while generating`, async function() {
        let names = ['execFileSync', 'spawnSync', 'execSync']
        let bak = Object.fromEntries(names.map((k) => [k, cp[k]]))
        let calls = []
        for (let k of names) {
            cp[k] = (...args) => {
                calls.push(`${k}:${String(args[0])}`)
                return bak[k](...args)
            }
        }
        syncBuiltinESMExports()
        try {
            spawnSync(process.execPath, ['--version'], { windowsHide: true }) //對照: 攔截有效(以具名匯入取用者亦經攔截)
            assert.strict.deepStrictEqual(calls, [`spawnSync:${process.execPath}`])
            calls = []
            let { manifest } = await gen({ only: ['syft', 'grype'], cur: rel.manifest })
            let zipped = manifest.files.filter((f) => ['syft.exe', 'grype.exe'].includes(f.name))
            assert.strict.equal(zipped.length, 2)
            assert.strict.ok(zipped.every((f) => f.extract && f.extract.member === f.name), '兩項皆經壓縮檔解出成員(走過解壓路徑)')
        }
        finally {
            for (let k of names) cp[k] = bak[k]
            syncBuiltinESMExports()
        }
        assert.strict.deepStrictEqual(calls, [])
    })

    it(`should report a failed extraction with the exit code, not the exception of a synchronous call`, async function() {
        let w = world['anchore/syft']
        w.assets = w.assets.map((a) => ({ ...a, bytes: Buffer.from('not a zip archive') })) //資產內容非壓縮檔: 摘要與大小依實際位元組計算(checksums 檔同步改), 摘要與大小核對皆過、解壓失敗
        sums['anchore/syft'].text = `${sha256(w.assets[0].bytes)}  ${w.assets[0].name}\r\n`
        let err = await catchErr(() => gen({ only: ['syft'], cur: rel.manifest }))
        assert.strict.ok(err instanceof Error)
        assert.strict.match(err.message, /^syft: extract failed \(code \d+\)/, err.message)
    })

    //CLI 讀 package.json 與現有清單失敗: 訊息為固定詞彙, 不帶原生 JSON.parse 之內容片段; 先於任何連網
    it(`CLI: an unreadable package.json or manifest is reported with fixed wording, never with a fragment of the content, before any request`, function() {
        let frag = 'SNIPPET-XYZ-0xBEEF'
        let run = (files) => {
            let d = path.join(fdt, `cli-${Math.random().toString(36).slice(2)}`)
            fs.mkdirSync(d, { recursive: true })
            for (let [f, c] of Object.entries(files)) {
                fs.mkdirSync(path.dirname(path.join(d, f)), { recursive: true })
                fs.writeFileSync(path.join(d, f), c)
            }
            return spawnSync(process.execPath, [path.resolve('toolg/genBinManifest.mjs'), '--dry-run'], { cwd: d, encoding: 'utf8', windowsHide: true })
        }
        let r1 = run({ 'package.json': `{"name": "${frag}" not json` })
        assert.strict.equal(r1.status, 1)
        assert.strict.equal(r1.stdout.trim(), 'failed: cannot read package.json: not valid JSON')
        let r2 = run({})
        assert.strict.equal(r2.status, 1)
        assert.strict.equal(r2.stdout.trim(), 'failed: cannot read package.json: read failed (ENOENT)')
        let r3 = run({ 'package.json': '{"name":"x"}', 'bin/manifest.json': `{"files": ["${frag}"` })
        assert.strict.equal(r3.status, 1)
        assert.strict.equal(r3.stdout.trim(), 'failed: cannot read bin/manifest.json: not valid JSON')
        for (let r of [r1, r2, r3]) {
            assert.strict.ok(!r.stdout.includes(frag) && !/Unexpected|Expected|position/.test(r.stdout), r.stdout)
        }
        assert.strict.equal(hits.length, 0, '不連網')
    })

    //是否直接執行以是否同一檔判定: 經目錄連接點之路徑執行者亦進入命令列(原判為被匯入, 什麼都不做而離開碼 0)
    it(`CLI: run through a junction of the toolg folder, the command line still runs`, function() {
        let d = path.join(fdt, 'cli-junction')
        fs.mkdirSync(d, { recursive: true })
        let j = path.join(d, 'toolg')
        fs.symlinkSync(path.resolve('toolg'), j, 'junction')
        try {
            let r = spawnSync(process.execPath, [path.join(j, 'genBinManifest.mjs'), '--dry-run'], { cwd: d, encoding: 'utf8', windowsHide: true })
            assert.strict.equal(r.status, 1, r.stderr)
            assert.strict.equal(r.stdout.trim(), 'failed: cannot read package.json: read failed (ENOENT)')
        }
        finally {
            fs.rmdirSync(j)
        }
        assert.strict.equal(hits.length, 0, '不連網')
    })

    //R-DATE-01: 未給opt.today(含''、null)時note之核對日期為執行主機本地之日曆日(YYYY-MM-DD, 年份4位補零), 每次產生清單取一次; 給了照用
    //時區由子行程之env.TZ指定, 固定「現在」之時刻(test/tools/reportDateChild.mjs, 首則log後模擬跨午夜); API仍由本檔之本機伺服器扮演
    it(`should write the local calendar date of the host, taken once, into the notes when opt.today is not given, and opt.today as given (R-DATE-01)`, async function() {
        let calls = [
            { instant: '2026-03-01T23:30:00Z' },
            { instant: '2026-12-31T20:00:00Z', today: '' },
            { instant: '2028-02-29T03:00:00Z', today: null },
            { instant: '2026-07-01T07:30:00Z' }, //洛杉磯夏令時間之00:30
            { instant: '2026-05-31T16:01:00Z' }, //台北午夜後一分鐘
            { instant: '0050-03-04T12:00:00Z' },
            { instant: '2026-03-01T23:30:00Z', today: '2026-01-02' },
        ]
        let zones = [
            { tz: 'Asia/Taipei', offsets: [-480, -480], days: ['2026-03-02', '2027-01-01', '2028-02-29', '2026-07-01', '2026-06-01', '0050-03-04', '2026-01-02'] },
            { tz: 'America/Los_Angeles', offsets: [480, 420], days: ['2026-03-01', '2026-12-31', '2028-02-28', '2026-07-01', '2026-05-31', '0050-03-04', '2026-01-02'] },
        ]
        for (let [k, z] of zones.entries()) {
            let got = await runDateChild(z.tz, { mode: 'gen', api, workDir: path.join(fdt, `date${k}`), calls })
            assert.strict.deepStrictEqual(got.offsets, z.offsets) //env.TZ確已生效
            assert.strict.deepStrictEqual(got.results, z.days.map((d) => ({ advanced: true, days: [d, d, d, d] }))) //四項清單之note皆為該日
        }
    })

    //接線: 未給opt.today時之日期取自wsemi nowDay2str(替身)
    it(`should take the default today of the notes from wsemi nowDay2str (R-DATE-01 wiring)`, async function() {
        let got = await runDateChild('UTC', { mode: 'gen', api, workDir: path.join(fdt, 'date-wiring'), calls: [{ instant: '2026-03-01T23:30:00Z' }], stubDay: 'STUB-DAY' })
        assert.strict.deepStrictEqual(got.results, [{ advanced: true, days: ['STUB-DAY', 'STUB-DAY', 'STUB-DAY', 'STUB-DAY'] }])
    })

})
