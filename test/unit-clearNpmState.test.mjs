import assert from 'assert'
import fs from 'fs'
import path from 'path'
import { spawn } from 'child_process'
import { clearNpmState } from '../src/install.mjs'
import { danglingJunction, withNoopRm } from './tools/danglingLink.mjs'


//建議w-scan-dep修正.md 三:npm install 之前清空 testDir 之 package-lock.json 與 node_modules,
//並回驗確實不存在;刪除失敗即中止並說明,不以舊內容繼續掃描
describe('clearNpmState', function() {

    let root = path.resolve('./test/_tmp/clearNpmState')

    let mk = (p, s = '{}') => {
        fs.mkdirSync(path.dirname(p), { recursive: true })
        fs.writeFileSync(p, s, 'utf8')
    }

    beforeEach(function() {
        fs.rmSync(root, { recursive: true, force: true })
        fs.mkdirSync(root, { recursive: true })
    })

    after(function() {
        fs.rmSync(root, { recursive: true, force: true })
    })

    it('刪除上次之 package-lock.json 與 node_modules,保留其他檔案', async function() {
        mk(path.join(root, 'package.json'))
        mk(path.join(root, 'package-lock.json'), '{"stale":true}')
        mk(path.join(root, 'node_modules', '.package-lock.json'))
        mk(path.join(root, 'node_modules', 'w-email', 'package.json'), '{"version":"1.1.3"}')
        mk(path.join(root, 'node_modules', '@scope', 'pkg', 'lib', 'index.js'), '')
        mk(path.join(root, 'other.txt'), 'keep')

        await clearNpmState(root)

        //npm 安裝狀態已不存在
        assert.strict.ok(!fs.existsSync(path.join(root, 'package-lock.json')))
        assert.strict.ok(!fs.existsSync(path.join(root, 'node_modules')))
        //非 npm 安裝狀態不刪
        assert.strict.ok(fs.existsSync(path.join(root, 'package.json')))
        assert.strict.strictEqual(fs.readFileSync(path.join(root, 'other.txt'), 'utf8'), 'keep')
    })

    it('首次掃描(無殘留)不報錯', async function() {
        await clearNpmState(root)
        assert.strict.deepEqual(fs.readdirSync(root), [])
    })

    //刪後回驗以連結本身判定(wsemi fsExists): 刪除未生效而殘留指向不存在目標之連結, 不得視為已清除(跟進連結之判定會回「不存在」)
    it('刪除未生效而殘留懸空連結時,回驗判為仍存在而拋錯', async function() {
        danglingJunction(path.join(root, 'node_modules'))
        await withNoopRm(() => assert.rejects(clearNpmState(root), /清除上次安裝殘留後仍存在:.*node_modules/))
    })

    //2026-12-15(第 8 項): 刪除維持 fs.rm 而不改用 wsemi fsDeleteFolderSafe／fsDeleteFileSafe 之依據: 後者拒絕以連結為標的(回 invalid fd/fp: must be a folder/file or not exist),
    //  現行 rm 則移除連結本身而不動其指向處。node_modules 為指向他處之連結(junction)時, 本函數今日能清掉(連結移除、指向處完好), 改用 wsemi 即變成刪不掉而中止掃描
    it('node_modules 為指向他處資料夾之 junction: 移除連結本身, 其指向處之內容完好(今日可刪者不得變成刪不掉)', async function() {
        let real = path.join(root, '..', 'clearNpmState-real')
        fs.rmSync(real, { recursive: true, force: true })
        mk(path.join(real, 'keep', 'index.js'), 'keep')
        try {
            fs.symlinkSync(real, path.join(root, 'node_modules'), 'junction')
            mk(path.join(root, 'package-lock.json'), '{"stale":true}')
            await clearNpmState(root)
            assert.strict.equal(fs.existsSync(path.join(root, 'node_modules')), false)
            assert.strict.equal(fs.lstatSync(path.join(root, 'package-lock.json'), { throwIfNoEntry: false }), undefined)
            assert.strict.equal(fs.readFileSync(path.join(real, 'keep', 'index.js'), 'utf8'), 'keep', '指向處之內容不得被刪')
        }
        finally {
            fs.rmSync(path.join(root, 'node_modules'), { recursive: true, force: true }) //若上列失敗而連結仍在: 只移除連結本身(rm 不跟進連結)
            fs.rmSync(real, { recursive: true, force: true })
        }
    })

    it('node_modules 被占用無法刪除時拋錯並說明,不視為已清除', async function() {
        let held = path.join(root, 'node_modules', 'a')
        mk(path.join(held, 'index.js'), '')
        //Windows 下行程之工作目錄無法刪除,以子行程停在 node_modules/a 內模擬占用
        let child = spawn(process.execPath, ['-e', 'setTimeout(()=>{},60000)'], { cwd: held, stdio: 'ignore' })
        try {
            await new Promise((r) => setTimeout(r, 500))
            await assert.rejects(clearNpmState(root), (err) => {
                assert.strict.match(err.message, /清除上次安裝殘留/)
                assert.strict.ok(err.message.includes(path.join(root, 'node_modules')))
                assert.strict.match(err.message, /不以舊內容繼續掃描/)
                return true
            })
            assert.strict.ok(fs.existsSync(held))
        }
        finally {
            await new Promise((r) => {
                child.once('exit', r)
                child.kill()
            })
        }
    })

})
