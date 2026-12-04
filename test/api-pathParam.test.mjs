import fs from 'fs'
import path from 'path'
import assert from 'assert'
import { spawnSync } from 'node:child_process'
import { makeRelease, putMirror, makeFakePkg } from './tools/fakeBins.mjs'


//R-PATH-PARAM-01: 必須之路徑參數fpIn、fdOut給了而無效(非字串、空字串、純空白、含NUL)即reject 'invalid <名稱>: must …'(dspec V19),
//先於任何下載、讀取、刪除與寫入(V17)。未檢時fdOut為''即解析成工作目錄: 清除<cwd>/test/node_modules與package-lock.json、覆寫<cwd>/test/package.json、
//ex-sbom失敗時刪<cwd>/pics——故一律以子行程、工作目錄為本檔自建之暫存夾執行(test/tools/pathParamChild.mjs), 各案之工作目錄事前放有上述內容, 事後逐檔比對
//掃描工具、npm install以替身, W_BIN_MIRROR指本機資料夾、W_BIN_OFFLINE=1, 不連外網
describe(`WScanDep required path parameters (R-PATH-PARAM-01)`, function() {
    this.timeout(180000)

    let fdt = path.resolve('./test/_tmp/pathParam')
    let fdPkg = path.join(fdt, 'pkg')
    let fpIn = path.join(fdt, 'prj/package.json')
    let mirror = path.join(fdt, 'mirror')
    let res = null

    let nonEmpty = (n) => `invalid ${n}: must be a non-empty string`
    let noNul = (n) => `invalid ${n}: must not contain a NUL character`
    let U = { undef: true }

    //invalid, 各案: 另一參數取有效值; fpIn各案之fdOut為工作目錄內之相對路徑(未修時fpIn為''會掃工作目錄之package.json並寫入其中)
    let invalid = []
    for (let [label, v, msg] of [
        ['empty string', '', nonEmpty],
        ['spaces only', '   ', nonEmpty],
        ['tab and newline only', '\t\n', nonEmpty],
        ['ideographic space only', '　', nonEmpty],
        ['a NUL character', 'a\u0000b', noNul],
        ['undefined', U, nonEmpty],
        ['null', null, nonEmpty],
        ['a number', 5, nonEmpty],
        ['an array', ['./x'], nonEmpty],
    ]) {
        invalid.push({ id: `fdOut ${label}`, fpIn, fdOut: v, msg: msg('fdOut') })
        invalid.push({ id: `fpIn ${label}`, fpIn: v, fdOut: './out', msg: msg('fpIn') })
    }
    //fdOut無效時不讀fpIn: fpIn指向不存在之檔, 仍先以fdOut拒絕
    invalid.push({ id: 'fdOut empty with a missing fpIn', fpIn: path.join(fdt, 'no-such/package.json'), fdOut: '', msg: nonEmpty('fdOut') })

    //seed, 各案之工作目錄: 本身是一個可掃描之專案, 並有未修時會被刪除、覆寫之內容
    let seed = (cwd) => {
        for (let [rel, text] of [
            ['package.json', JSON.stringify({ name: 'cwd-prj', version: '1.0.0', dependencies: {} })],
            ['test/package.json', '{"name":"keep-test-pkg"}'],
            ['test/package-lock.json', '{"keep":true}'],
            ['test/node_modules/keep/index.js', 'keep'],
            ['test/.npmrc', 'registry=http://keep.invalid/'],
            ['pics/keep.png', 'keep'],
            ['result.json', 'keep'],
        ]) {
            let p = path.join(cwd, rel)
            fs.mkdirSync(path.dirname(p), { recursive: true })
            fs.writeFileSync(p, text)
        }
    }

    //snapshot, 資料夾內每一檔之相對路徑與內容(資料夾亦列出)
    let snapshot = (root) => {
        let out = []
        let walk = (d) => {
            for (let e of fs.readdirSync(d, { withFileTypes: true })) {
                let p = path.join(d, e.name)
                let rel = path.relative(root, p).replaceAll('\\', '/')
                if (e.isDirectory()) {
                    out.push(`${rel}/`)
                    walk(p)
                }
                else out.push(`${rel}=${fs.readFileSync(p, 'utf8')}`)
            }
        }
        walk(root)
        return out.sort()
    }

    let before0 = {}
    let cwdOf = (i) => path.join(fdt, 'cwd', `c${i}`)
    let cacheOf = (i) => path.join(fdt, 'cache', `c${i}`)
    let iControl = invalid.length

    before(function() {
        fs.rmSync(fdt, { recursive: true, force: true })
        fs.mkdirSync(path.join(fdt, 'prj'), { recursive: true })
        fs.writeFileSync(fpIn, JSON.stringify({ name: 'prj', version: '1.0.0', dependencies: {} }))
        let A = makeRelease(path.join(fdt, 'work'), { 'syft': '9.9.9', 'grype': '8.8.8', 'osv-scanner': '7.7.7', 'ex-sbom': '0.2.0' })
        putMirror(mirror, A.manifest, A.finals)
        makeFakePkg(fdPkg, A.manifest)
        let cases = []
        for (let [i, c] of [...invalid, { id: 'control', fpIn: './package.json', fdOut: './out' }].entries()) {
            seed(cwdOf(i))
            before0[c.id] = snapshot(cwdOf(i))
            cases.push({ id: c.id, cwd: cwdOf(i), cache: cacheOf(i), fpIn: c.fpIn, fdOut: c.fdOut })
        }
        let spec = { entry: path.join(fdPkg, 'src/WScanDep.mjs'), spdx: path.resolve('./test/fixtures/cycle.spdx.json'), cases }
        //子行程之npm設定與本機隔離; 工作目錄為本檔之暫存夾
        let env = { ...process.env, W_BIN_MIRROR: mirror, W_BIN_OFFLINE: '1', npm_config_userconfig: path.join(fdt, 'none-user.npmrc'), npm_config_globalconfig: path.join(fdt, 'none-global.npmrc'), npm_config_registry: 'http://127.0.0.1:9/', npm_config_update_notifier: 'false' }
        let r = spawnSync(process.execPath, [path.resolve('./test/tools/pathParamChild.mjs'), JSON.stringify(spec)], { cwd: path.join(fdt, 'cwd'), env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, windowsHide: true, timeout: 170000 })
        let line = (r.stdout || '').split('\n').find((v) => v.startsWith('@@RESULT@@'))
        assert.strict.ok(line, `子行程未回結果(status ${r.status}): ${(r.stderr || '').slice(-2000)}`)
        res = JSON.parse(line.slice('@@RESULT@@'.length))
    })

    after(function() {
        fs.rmSync(fdt, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
    })

    //對照: 有效之相對路徑照常完成, 產出落在fdOut內, 工作目錄之test/、pics/、result.json不動(證明替身管線確實跑到寫入與清除)
    it('control: should run to completion for valid relative paths and leave the rest of the working directory alone', function() {
        let r = res.control
        assert.strict.equal(r.ok, 'ok', r.error)
        assert.strict.ok(r.calls.includes('npm-install') && r.calls.includes('scan-tool'), r.calls.join(','))
        assert.strict.ok(fs.existsSync(path.join(cwdOf(iControl), 'out/result.json')))
        assert.strict.ok(fs.existsSync(cacheOf(iControl)))
        assert.strict.deepStrictEqual(snapshot(cwdOf(iControl)).filter((v) => !v.startsWith('out/')), before0.control)
    })

    for (let [i, c] of invalid.entries()) {
        it(`should reject ${c.id} with "${c.msg}" before any download, read, delete or write`, function() {
            let r = res[c.id]
            //工作目錄逐檔不變(先斷言: 失敗訊息即列出被刪除、覆寫、新增者)
            assert.strict.deepStrictEqual(snapshot(cwdOf(i)), before0[c.id])
            assert.strict.equal(r.error, c.msg, JSON.stringify(r))
            //未取得工具(快取不建)、未起任何子行程
            assert.strict.ok(!fs.existsSync(cacheOf(i)), '不得取得掃描工具')
            assert.strict.deepStrictEqual(r.calls, [])
        })
    }

})
