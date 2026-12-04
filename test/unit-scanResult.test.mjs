import fs from 'fs'
import path from 'path'
import assert from 'assert'
import cp from 'node:child_process'
import { syncBuiltinESMExports } from 'node:module'
import { EventEmitter } from 'events'
import { PassThrough } from 'stream'
import { runSyft, runGrype, runOsv, loadScan } from '../src/scan.mjs'


//R-SCAN-RESULT-01: 掃描工具以成功之離開碼結束而結果檔讀不到、解析失敗或不是該工具之結果形狀者, 一律reject(不得回報空清單, 否則報告呈現無漏洞);
//唯一合法之「無結果且無輸出檔」為osv-scanner兩次皆離開碼128(SBOM無可掃描之套件)。掃描工具以替身: 攔截child_process.spawn, 依參數寫出指定內容
describe('scan result parsing (R-SCAN-RESULT-01)', function() {
    this.timeout(30000)

    let root = path.resolve('./test/_tmp/scanResult')
    let cdx = path.join(root, 'syft.cdx.json')
    let grypeJson = path.join(root, 'grype.json')
    let osvJson = path.join(root, 'osv.json')
    let osvMd = path.join(root, 'report(osv).md')
    let log = () => {}

    //behave(args)寫出產物並回傳離開碼
    let behave = null
    let spawnBak = null
    before(function() {
        spawnBak = cp.spawn
        cp.spawn = (cmd, args) => {
            let status = behave(args)
            let c = new EventEmitter()
            c.pid = 0
            c.stdout = new PassThrough()
            c.stderr = new PassThrough()
            setImmediate(() => {
                c.emit('exit', status, null)
                c.stdout.end()
                c.stderr.end()
                c.emit('close', status, null)
            })
            return c
        }
        syncBuiltinESMExports()
    })

    beforeEach(function() {
        fs.rmSync(root, { recursive: true, force: true })
        fs.mkdirSync(root, { recursive: true })
        fs.writeFileSync(cdx, '{}')
    })

    after(function() {
        cp.spawn = spawnBak
        syncBuiltinESMExports()
        fs.rmSync(root, { recursive: true, force: true })
    })

    let argOut = (args, prefix) => (args.find((a) => a.startsWith(prefix)) || '').slice(prefix.length)
    let put = (p, content) => {
        if (content !== undefined) fs.writeFileSync(p, content)
    }

    //grype替身: json為寫出之內容(undefined即不寫)
    let grype = (json, status = 0) => {
        behave = (args) => {
            put(argOut(args, 'json='), json)
            return status
        }
        return runGrype('grype.exe', cdx, root, log, 20000)
    }
    //osv替身: 依格式寫出md、json(undefined即不寫), 離開碼依格式
    let osv = ({ md, json, mdStatus = 0, jsonStatus = mdStatus }) => {
        behave = (args) => {
            let isJson = args.includes('--format=json')
            put(argOut(args, '--output-file='), isJson ? json : md)
            return isJson ? jsonStatus : mdStatus
        }
        return runOsv('osv-scanner.exe', cdx, root, log, 20000)
    }

    let match = { artifact: { name: 'semver', version: '7.0.0' }, vulnerability: { id: 'GHSA-x', severity: 'Medium', fix: { versions: ['7.5.2'] } } }
    let grypeOk = JSON.stringify({ matches: [match] })
    let pkg = { package: { name: 'semver', version: '7.0.0', ecosystem: 'npm' }, vulnerabilities: [{ id: 'GHSA-x', summary: 's', aliases: ['CVE-1'] }] }
    let osvOk = JSON.stringify({ results: [{ packages: [pkg] }] })
    let mdOk = '| OSV URL |\n| --- |\n| https://osv.dev/GHSA-x |\n'

    describe('grype', function() {

        it('有效之結果: 取出漏洞清單(欄位不變)', async function() {
            let r = await grype(grypeOk)
            assert.strict.deepStrictEqual(r.matches, [{ name: 'semver', version: '7.0.0', id: 'GHSA-x', severity: 'Medium', fixedIn: '7.5.2' }])
        })

        it('有效之零漏洞結果({ "matches": [] }): 空清單', async function() {
            let r = await grype(JSON.stringify({ matches: [], source: {}, distro: {}, descriptor: {} }))
            assert.strict.deepStrictEqual(r.matches, [])
        })

        for (let [label, content] of [
            ['不是JSON', '{ truncated'],
            ['空檔', ''],
            ['沒有matches', '{}'],
            ['matches不是陣列', '{"matches":{}}'],
            ['matches為null', '{"matches":null}'],
            ['頂層為null', 'null'],
            ['頂層為陣列', '[]'],
            ['matches含null項', '{"matches":[null]}'],
        ]) {
            it(`結果${label}: reject, 不回報空清單`, async function() {
                await assert.rejects(grype(content), (e) => {
                    assert.strict.ok(e.message.startsWith('grype 結果解析失敗(') && e.message.includes(grypeJson), e.message)
                    return true
                })
            })
        }

        it('離開碼0而未寫出結果檔: reject', async function() {
            await assert.rejects(grype(undefined), /^Error: grype 結果解析失敗\(/)
        })

        it('離開碼0而未寫出結果檔、資料夾內有上一次之grype.json: 不讀上一次之結果', async function() {
            fs.writeFileSync(grypeJson, grypeOk)
            await assert.rejects(grype(undefined), /^Error: grype 結果解析失敗\(/)
            assert.strict.ok(!fs.existsSync(grypeJson))
        })

        it('離開碼非0仍依離開碼失敗(不看結果檔)', async function() {
            await assert.rejects(grype(grypeOk, 2), /^Error: grype 失敗 \(code 2\)/)
        })
    })

    //syft離開碼0而未寫出SBOM時, 同一資料夾上一次之SBOM不得留給grype、osv-scanner掃描
    describe('syft', function() {
        it('執行前刪除上一次之 SBOM(本次未寫出即不存在)', async function() {
            let spdx = path.join(root, 'syft.spdx.json')
            fs.writeFileSync(spdx, '{"stale":true}')
            behave = () => 0
            await runSyft('syft.exe', path.join(root, 'target'), root, log, 20000)
            assert.strict.ok(!fs.existsSync(spdx), 'syft.spdx.json')
            assert.strict.ok(!fs.existsSync(cdx), 'syft.cdx.json')
        })

        it('本次寫出之 SBOM 保留', async function() {
            behave = (args) => {
                put(argOut(args, 'spdx-json='), '{"new":1}')
                put(argOut(args, 'cyclonedx-json='), '{"new":2}')
                return 0
            }
            let r = await runSyft('syft.exe', path.join(root, 'target'), root, log, 20000)
            assert.strict.strictEqual(fs.readFileSync(r.spdx, 'utf8'), '{"new":1}')
            assert.strict.strictEqual(fs.readFileSync(r.cdx, 'utf8'), '{"new":2}')
        })
    })

    describe('osv-scanner', function() {

        it('有效之結果(離開碼1): 取出套件清單與markdown', async function() {
            let r = await osv({ md: mdOk, json: osvOk, mdStatus: 1 })
            assert.strict.strictEqual(r.mdText, mdOk.trim())
            assert.strict.deepStrictEqual(r.packages, [{ name: 'semver', version: '7.0.0', ecosystem: 'npm', vulns: [{ id: 'GHSA-x', summary: 's', aliases: ['CVE-1'] }] }])
        })

        it('有效之零漏洞結果(離開碼0, "No issues found"與{ "results": [] }): 空清單', async function() {
            let r = await osv({ md: '\nNo issues found\n', json: JSON.stringify({ results: [], experimental_config: {} }) })
            assert.strict.strictEqual(r.mdText, 'No issues found')
            assert.strict.deepStrictEqual(r.packages, [])
        })

        it('兩次皆離開碼128且無輸出檔(SBOM無可掃描之套件): 合法之無結果', async function() {
            let r = await osv({ mdStatus: 128 })
            assert.strict.strictEqual(r.mdText, '')
            assert.strict.deepStrictEqual(r.packages, [])
        })

        it('離開碼128而寫出之結果檔無法解析: reject', async function() {
            await assert.rejects(osv({ md: 'No issues found', json: '{ truncated', mdStatus: 128 }), /^Error: osv-scanner 結果解析失敗\(/)
        })

        for (let status of [0, 1]) {
            for (let [label, content] of [
                ['不是JSON', '{ truncated'],
                ['空檔', ''],
                ['沒有results', '{}'],
                ['results不是陣列', '{"results":{}}'],
                ['results為null', '{"results":null}'],
                ['頂層為null', 'null'],
                ['results含null項', '{"results":[null]}'],
                ['packages含null項', '{"results":[{"packages":[null]}]}'],
            ]) {
                it(`離開碼${status}而JSON結果${label}: reject, 不回報空清單`, async function() {
                    await assert.rejects(osv({ md: mdOk, json: content, mdStatus: status }), (e) => {
                        assert.strict.ok(e.message.startsWith('osv-scanner 結果解析失敗(') && e.message.includes(osvJson), e.message)
                        return true
                    })
                })
            }

            it(`離開碼${status}而未寫出osv.json: reject`, async function() {
                await assert.rejects(osv({ md: mdOk, mdStatus: status }), (e) => {
                    assert.strict.ok(e.message.startsWith('osv-scanner 結果解析失敗(') && e.message.includes(osvJson), e.message)
                    return true
                })
            })

            for (let [label, md] of [['未寫出', undefined], ['為空', ' \n']]) {
                it(`離開碼${status}而markdown結果${label}: reject(報告與待更新清單取自此檔)`, async function() {
                    await assert.rejects(osv({ md, json: osvOk, mdStatus: status }), (e) => {
                        assert.strict.ok(e.message.startsWith('osv-scanner 結果解析失敗(') && e.message.includes(osvMd), e.message)
                        return true
                    })
                })
            }
        }

        for (let [mdStatus, jsonStatus] of [[128, 0], [0, 128]]) {
            it(`兩次離開碼${mdStatus}、${jsonStatus}而皆未寫出結果檔: reject(非兩次皆128即不屬無結果)`, async function() {
                await assert.rejects(osv({ mdStatus, jsonStatus }), /^Error: osv-scanner 結果解析失敗\(/)
            })
        }

        it('markdown之執行離開碼128(無輸出檔)而json之執行離開碼1: reject', async function() {
            await assert.rejects(osv({ json: osvOk, mdStatus: 128, jsonStatus: 1 }), /^Error: osv-scanner 結果解析失敗\(/)
        })

        it('markdown之執行離開碼0而json之執行離開碼128(無輸出檔): reject', async function() {
            await assert.rejects(osv({ md: mdOk, mdStatus: 0, jsonStatus: 128 }), /^Error: osv-scanner 結果解析失敗\(/)
        })
    })

    describe('loadScan(既有掃描產物)', function() {
        let putAll = (g, o) => {
            fs.writeFileSync(grypeJson, g)
            fs.writeFileSync(osvJson, o)
            fs.writeFileSync(osvMd, mdOk)
        }

        it('有效之產物: 兩個清單與WScanDep所得之欄位相同', async function() {
            putAll(grypeOk, osvOk)
            let r = await loadScan(root, log)
            assert.strict.deepStrictEqual(r.grype.matches, [{ name: 'semver', version: '7.0.0', id: 'GHSA-x', severity: 'Medium', fixedIn: '7.5.2' }])
            assert.strict.deepStrictEqual(r.osv.packages, [{ name: 'semver', version: '7.0.0', ecosystem: 'npm', vulns: [{ id: 'GHSA-x', summary: 's', aliases: ['CVE-1'] }] }])
            assert.strict.strictEqual(r.osv.mdText, mdOk.trim())
        })

        it('grype.json不是grype之結果({}): reject', async function() {
            putAll('{}', osvOk)
            await assert.rejects(loadScan(root, log), /^Error: 載入 grype\.json 失敗:grype 結果解析失敗\(.*\(請先完整掃描一次\)$/)
        })

        it('osv.json不是JSON: reject, 訊息不帶檔案內容', async function() {
            putAll(grypeOk, 'SECRET-CONTENT {')
            await assert.rejects(loadScan(root, log), (e) => {
                assert.strict.ok(e.message.startsWith('載入 osv.json 失敗:osv-scanner 結果解析失敗(') && !e.message.includes('SECRET-CONTENT'), e.message)
                return true
            })
        })
    })

})
