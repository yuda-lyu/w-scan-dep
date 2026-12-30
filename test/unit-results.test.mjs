import fs from 'fs'
import fsp from 'node:fs/promises'
import path from 'path'
import assert from 'assert/strict'
import { syncBuiltinESMExports } from 'node:module'
import { clearPrevResults, writeResults } from '../src/results.mjs'
import { copyPackageJson } from '../src/install.mjs'


//R-RERUN-01: 上次結果之清除與三個結果檔之寫出; 於整個流程中之時機與次序見 api-wsdRerun.test.mjs
describe('results', function() {

    let fdt = path.resolve('./test/_tmp/results')
    let outDir = path.join(fdt, 'out')
    let picsDir = path.join(outDir, 'pics')
    let OUTS = ['result.json', 'result.md', '待更新套件.md']
    let rmBak = fsp.rm

    //withRm, 以替身取代 rm 執行 fn
    let withRm = async (fake, fn) => {
        fsp.rm = fake
        syncBuiltinESMExports()
        try {
            return await fn()
        }
        finally {
            fsp.rm = rmBak
            syncBuiltinESMExports()
        }
    }

    beforeEach(function() {
        fs.rmSync(fdt, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 })
        fs.mkdirSync(picsDir, { recursive: true })
        for (let f of OUTS) fs.writeFileSync(path.join(outDir, f), 'old')
        fs.writeFileSync(path.join(picsDir, 'a.png'), 'old')
        fs.writeFileSync(path.join(outDir, 'other.txt'), 'mine')
    })
    after(function() {
        fs.rmSync(fdt, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 })
    })

    describe('clearPrevResults', function() {

        it('只刪三個結果檔與 pics; 再跑一次(皆不存在)與 fdOut 不存在時照過, 不建立 fdOut', async function() {
            await clearPrevResults({ outDir, picsDir })
            assert.deepEqual(fs.readdirSync(outDir), ['other.txt'])
            await clearPrevResults({ outDir, picsDir })
            let none = path.join(fdt, 'none')
            await clearPrevResults({ outDir: none, picsDir: path.join(none, 'pics') })
            assert.equal(fs.existsSync(none), false)
        })

        it('最先刪 result.json(其存在代表三檔俱全); 刪不掉即拋錯而不續刪, 訊息含路徑與錯誤碼', async function() {
            let seen = []
            let err = await withRm(async (p, o) => {
                seen.push(path.basename(p))
                if (path.basename(p) === 'result.md') throw Object.assign(new Error('busy'), { code: 'EBUSY' })
                return rmBak(p, o)
            }, () => clearPrevResults({ outDir, picsDir }).then(() => null, (e) => e))
            assert.deepEqual(seen, ['result.json', 'result.md'])
            assert.ok(err.message.startsWith(`清除上次掃描結果失敗:${path.join(outDir, 'result.md')}(EBUSY)。已中止,不留下上次之結果供誤用;`), err.message)
            assert.deepEqual(OUTS.map((f) => fs.existsSync(path.join(outDir, f))), [false, true, true])
        })

        it('三檔不作遞迴刪除(該名稱若為資料夾即不刪而拋錯); pics 遞迴刪除, 遇短暫占用重試', async function() {
            let seen = []
            await withRm(async (p, o) => {
                seen.push([path.basename(p), o])
                return rmBak(p, o)
            }, () => clearPrevResults({ outDir, picsDir }))
            assert.deepEqual(seen, [...OUTS.map((f) => [f, { force: true }]), ['pics', { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }]])
            for (let f of OUTS) {
                fs.mkdirSync(path.join(outDir, f))
                fs.writeFileSync(path.join(outDir, f, 'keep.txt'), 'keep')
                await assert.rejects(clearPrevResults({ outDir, picsDir }), (e) => e.message.startsWith(`清除上次掃描結果失敗:${path.join(outDir, f)}(`))
                assert.equal(fs.readFileSync(path.join(outDir, f, 'keep.txt'), 'utf8'), 'keep')
                fs.rmSync(path.join(outDir, f), { recursive: true })
            }
        })

        it('pics 刪不掉亦拋錯', async function() {
            let err = await withRm(async (p, o) => {
                if (p === picsDir) throw new Error('no code')
                return rmBak(p, o)
            }, () => clearPrevResults({ outDir, picsDir }).then(() => null, (e) => e))
            assert.ok(err.message.startsWith(`清除上次掃描結果失敗:${picsDir}(no code)`), err.message)
        })

        it('刪除未報錯而檔案仍在者拋錯', async function() {
            let err = await withRm(async () => {}, () => clearPrevResults({ outDir, picsDir }).then(() => null, (e) => e))
            assert.ok(err.message.startsWith(`清除上次掃描結果後仍存在:${path.join(outDir, 'result.json')}。已中止,不留下上次之結果供誤用;`), err.message)
        })

        it('pics 為目錄連接點時只移除連結, 目標之內容不動', async function() {
            let target = path.join(fdt, 'target')
            fs.mkdirSync(target)
            fs.writeFileSync(path.join(target, 'keep.txt'), 'keep')
            fs.rmSync(picsDir, { recursive: true })
            fs.symlinkSync(target, picsDir, 'junction')
            await clearPrevResults({ outDir, picsDir })
            assert.equal(fs.existsSync(picsDir), false)
            assert.equal(fs.readFileSync(path.join(target, 'keep.txt'), 'utf8'), 'keep')
        })

    })

    describe('writeResults', function() {

        it('寫出三檔並回傳其路徑, 內容為 utf8 逐字相同, 不留下暫存檔', async function() {
            await clearPrevResults({ outDir, picsDir })
            let texts = { json: '{"a":"中文"}', report: '# 報告\n', update: '# 清單\r\n' }
            assert.deepEqual(writeResults(outDir, texts), { json: path.join(outDir, 'result.json'), report: path.join(outDir, 'result.md'), update: path.join(outDir, '待更新套件.md') })
            assert.deepEqual(OUTS.map((f) => fs.readFileSync(path.join(outDir, f), 'utf8')), [texts.json, texts.report, texts.update])
            assert.deepEqual(fs.readdirSync(outDir).sort(), [...OUTS, 'other.txt'].sort())
        })

        it('寫入失敗即拋錯, 其後者不寫; 訊息含路徑與錯誤碼(沒有錯誤碼者為其說明)', async function() {
            for (let [f, rest] of [['待更新套件.md', []], ['result.md', ['待更新套件.md']], ['result.json', ['result.md', '待更新套件.md']]]) {
                fs.rmSync(outDir, { recursive: true, force: true })
                fs.mkdirSync(path.join(outDir, f), { recursive: true })
                assert.throws(() => writeResults(outDir, { json: '{}', report: 'r', update: 'u' }), (err) => {
                    assert.equal(err.message, `寫入掃描結果失敗:${path.join(outDir, f)}(EISDIR)`)
                    return true
                })
                assert.deepEqual(fs.readdirSync(outDir).filter((v) => v !== f).sort(), rest)
            }
            assert.throws(() => writeResults(path.join(fdt, 'a\0b'), { json: '{}', report: 'r', update: 'u' }), /^Error: 寫入掃描結果失敗:[^(]+\(invalid fp: /)
        })

    })

    //R-READONLY-01: 複本只取內容, 不帶來源之唯讀屬性
    describe('copyPackageJson', function() {

        let src = path.join(fdt, 'package.json')
        let dst = path.join(outDir, 'package.json')
        let writable = (fp) => (fs.statSync(fp).mode & 0o222) !== 0

        it('來源唯讀、舊複本唯讀: 複本之內容為新者且可寫, 來源之屬性與內容不變', async function() {
            let text = '\uFEFF{"name":"中文"}\r\n'
            fs.writeFileSync(src, text)
            fs.writeFileSync(dst, 'old')
            fs.chmodSync(src, 0o444)
            fs.chmodSync(dst, 0o444)
            try {
                await copyPackageJson(src, outDir)
                assert.deepEqual([fs.readFileSync(dst, 'utf8'), writable(dst)], [text, true])
                assert.deepEqual([fs.readFileSync(src, 'utf8'), writable(src)], [text, false])
            }
            finally {
                fs.chmodSync(src, 0o666)
            }
        })

        it('來源讀不到時拋錯, 舊複本不動; 舊複本刪不掉時拋錯, 訊息含路徑', async function() {
            fs.writeFileSync(dst, 'old')
            await assert.rejects(copyPackageJson(path.join(fdt, 'none.json'), outDir), { code: 'ENOENT' })
            assert.equal(fs.readFileSync(dst, 'utf8'), 'old')
            fs.writeFileSync(src, '{}')
            fs.rmSync(dst)
            fs.mkdirSync(dst)
            await assert.rejects(copyPackageJson(src, outDir), (err) => err.message.startsWith(`清除隔離資料夾內舊的 package.json 失敗:${dst}(ERR_FS_EISDIR)。Windows 下多為檔案或資料夾被占用`))
        })

        it('來源即目的處之檔者不需複製, 內容與屬性不變', async function() {
            fs.writeFileSync(dst, '{"name":"self"}')
            fs.chmodSync(dst, 0o444)
            try {
                await copyPackageJson(path.join(outDir, '.', 'package.json'), outDir)
                assert.deepEqual([fs.readFileSync(dst, 'utf8'), writable(dst)], ['{"name":"self"}', false])
            }
            finally {
                fs.chmodSync(dst, 0o666)
            }
        })

    })

})
