import fs from 'fs'
import path from 'path'
import assert from 'assert/strict'
import { isPackageJson, resolvePackageJson } from '../src/pkgJsonPath.mjs'


//R-PKGJSON-NAME-01: fpIn 所給之檔是否為 package.json(所給之檔名, 或檔案系統所記之實際檔名); 經 WScanDep 入口者見 api-wsdRerun.test.mjs
describe('package.json path', function() {

    let fdt = path.resolve('./test/_tmp/pkgJsonPath')
    let fp = path.join(fdt, 'package.json')
    let win = process.platform === 'win32'

    before(function() {
        fs.rmSync(fdt, { recursive: true, force: true })
        fs.mkdirSync(path.join(fdt, 'empty'), { recursive: true })
        fs.writeFileSync(fp, '{}')
        fs.writeFileSync(path.join(fdt, 'other.json'), '{}')
    })
    after(function() {
        fs.rmSync(fdt, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 })
    })

    it('Windows 以外: 檔名逐字為 package.json 者才是', function() {
        let f = (name) => isPackageJson(path.join(fdt, name), 'linux')
        assert.deepEqual(['package.json', 'Package.json', 'PACKAGE.JSON', 'other.json', 'package.json.bak'].map(f), [true, false, false, false, false])
    })

    it('Windows: 檔名不分大小寫', function() {
        let f = (name) => isPackageJson(path.join(fdt, name), 'win32')
        assert.deepEqual(['package.json', 'Package.json', 'PACKAGE.JSON', 'other.json', 'package.json.bak'].map(f), [true, true, true, false, false])
    })

    it('Windows: 所給之檔名或實際檔名任一為 package.json 者即是, 皆不是者否; 其他平台不看實際檔名', function() {
        let bak = fs.realpathSync.native
        let real = 'package.json'
        fs.realpathSync.native = () => path.join(fdt, real)
        try {
            let f = (name, platform) => isPackageJson(path.join(fdt, name), platform)
            assert.deepEqual([f('PACKAG~1.JSO', 'win32'), f('alias.json', 'win32'), f('alias.json', 'linux')], [true, true, false])
            real = 'Package.JSON'
            assert.equal(f('alias.json', 'win32'), true)
            real = 'other.json'
            assert.deepEqual([f('package.json', 'win32'), f('PACKAGE.JSON', 'win32'), f('alias.json', 'win32')], [true, true, false])
        }
        finally {
            fs.realpathSync.native = bak
        }
    })

    it('Windows: 取不到實際檔名時依所給之檔名', function() {
        let bak = fs.realpathSync.native
        fs.realpathSync.native = () => {
            throw Object.assign(new Error('denied'), { code: 'EACCES' })
        }
        try {
            assert.deepEqual(['package.json', 'PACKAG~1.JSO'].map((name) => isPackageJson(path.join(fdt, name), 'win32')), [true, false])
        }
        finally {
            fs.realpathSync.native = bak
        }
    })

    it('resolvePackageJson: 資料夾取其內之 package.json; 檔案照所給之寫法回傳; 其他檔、不含之資料夾與不存在者拒絕', async function() {
        assert.equal(await resolvePackageJson(fdt), fp)
        assert.equal(await resolvePackageJson(fp), fp)
        if (win) assert.equal(await resolvePackageJson(path.join(fdt, 'PACKAGE.Json')), path.join(fdt, 'PACKAGE.Json'))
        await assert.rejects(resolvePackageJson(path.join(fdt, 'other.json')), { message: `fpIn 需為 package.json 檔或其所在資料夾:${path.join(fdt, 'other.json')}` })
        await assert.rejects(resolvePackageJson(path.join(fdt, 'empty')), { message: `資料夾內找不到 package.json:${path.join(fdt, 'empty', 'package.json')}` })
        await assert.rejects(resolvePackageJson(path.join(fdt, 'none.json')), { code: 'ENOENT' })
    })

})
