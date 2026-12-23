import assert from 'assert'
import fs from 'fs'
import path from 'path'
import WScanDep from '../src/WScanDep.mjs'


//非Windows時, 掃描須先於任何下載、刪除與寫入以固定訊息拒絕(README〈不適用〉: Windows以外之作業系統)
//以改寫process.platform模擬非Windows(只在被測呼叫期間); 執行檔快取指向空資料夾且離線: 平台檢查若不存在或晚於取得執行檔, 會以E_OFFLINE_MISSING失敗, 不會下載也不會執行
describe('unit-notWindows', function() {
    this.timeout(60000)

    let fdt = path.resolve('test/_tmp/unit-notWindows')
    let fdCache = path.join(fdt, 'cache')
    let envKeys = ['W_BIN_CACHE', 'W_BIN_MIRROR', 'W_BIN_OFFLINE']
    let envOri = {}
    let msgNotWin = 'operating system is not windows'

    before(function() {
        fs.rmSync(fdt, { recursive: true, force: true })
        fs.mkdirSync(fdCache, { recursive: true })
        for (let k of envKeys) {
            envOri[k] = process.env[k]
            delete process.env[k]
        }
        process.env.W_BIN_CACHE = fdCache
        process.env.W_BIN_OFFLINE = '1'
    })

    after(function() {
        for (let k of envKeys) {
            if (envOri[k] === undefined) {
                delete process.env[k]
            }
            else {
                process.env[k] = envOri[k]
            }
        }
        fs.rmSync(fdt, { recursive: true, force: true })
    })

    //callAs, 於指定平台值下呼叫, 回傳{ msg, code }; 未拒絕時msg為'resolved'
    let callAs = async (platform, fun) => {
        let desc = Object.getOwnPropertyDescriptor(process, 'platform')
        Object.defineProperty(process, 'platform', { ...desc, value: platform })
        try {
            await fun()
            return { msg: 'resolved', code: '' }
        }
        catch (err) {
            return { msg: typeof err === 'string' ? err : err.message, code: err.code || '' }
        }
        finally {
            Object.defineProperty(process, 'platform', desc)
        }
    }

    //genEnv, 建立待掃描之輸入與留有上次產物之輸出資料夾
    let genEnv = (tag) => {
        let fdIn = path.join(fdt, tag, 'in')
        let fdOut = path.join(fdt, tag, 'out')
        fs.mkdirSync(fdIn, { recursive: true })
        fs.mkdirSync(fdOut, { recursive: true })
        fs.writeFileSync(path.join(fdIn, 'package.json'), JSON.stringify({ name: 'prj', version: '1.0.0', dependencies: {} }), 'utf8')
        fs.writeFileSync(path.join(fdOut, 'result.json'), 'last', 'utf8')
        return { fdIn, fdOut }
    }

    it('非Windows時以固定訊息拒絕, 不取得執行檔, 上次之產物不變', async function() {
        let { fdIn, fdOut } = genEnv('linux')
        let r = await callAs('linux', () => WScanDep(fdIn, fdOut))
        assert.strictEqual(r.msg, msgNotWin)
        assert.deepStrictEqual(fs.readdirSync(fdCache), [])
        assert.deepStrictEqual(fs.readdirSync(fdOut), ['result.json'])
        assert.strictEqual(fs.readFileSync(path.join(fdOut, 'result.json'), 'utf8'), 'last')
    })

    it('Windows時照常進到取得執行檔', async function() {
        let { fdIn, fdOut } = genEnv('win32')
        let r = await callAs('win32', () => WScanDep(fdIn, fdOut))
        assert.strictEqual(r.code, 'E_OFFLINE_MISSING')
    })

    it('無效參數之訊息優先於平台檢查', async function() {
        let r = await callAs('linux', () => WScanDep('', path.join(fdt, 'x')))
        assert.ok(r.msg.startsWith('invalid fdIn:') || r.msg.startsWith('invalid fpIn:'), r.msg)
    })

    it('ensureBins(預先取得執行檔)不受平台限制', async function() {
        let r = await callAs('linux', () => WScanDep.ensureBins())
        assert.strictEqual(r.code, 'E_OFFLINE_MISSING')
    })

})
