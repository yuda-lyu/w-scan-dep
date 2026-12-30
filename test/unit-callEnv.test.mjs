import fs from 'fs'
import path from 'path'
import assert from 'assert/strict'
import { pathToFileURL } from 'url'
import { makeRelease, putMirror, makeFakePkg } from './tools/fakeBins.mjs'
import { snapshotCallEnv, binCacheRoot } from '../src/callEnv.mjs'


//R-ENTRY-SYNC-01、R-BIN-ENSURE-01 規則 6: 呼叫當下之環境變數副本, 與由其算出之掃描工具快取根
describe('callEnv', function() {
    this.timeout(60000)

    let win = process.platform === 'win32'

    describe('snapshotCallEnv', function() {

        it('回傳副本而不改動傳入者; W_BIN_CACHE 與資料夾型之 W_BIN_MIRROR 依當下之工作目錄轉為絕對路徑, 其餘逐字相同', function() {
            let env = { A: 'x', W_BIN_CACHE: 'c1', W_BIN_MIRROR: './m1', W_BIN_OFFLINE: '1', PATH: 'rel;y' }
            let bak = { ...env }
            let r = snapshotCallEnv(env)
            assert.notEqual(r, env)
            assert.deepEqual(env, bak)
            assert.deepEqual(r, { ...bak, W_BIN_CACHE: path.resolve('c1'), W_BIN_MIRROR: path.resolve('m1') })
        })

        it('網址型之 W_BIN_MIRROR 不動; 未設、空字串與只有空白者不動', function() {
            for (let u of ['http://127.0.0.1:1/m', 'https://example.invalid/m/', 'HTTP://example.invalid']) {
                assert.deepEqual(snapshotCallEnv({ W_BIN_MIRROR: u }), { W_BIN_MIRROR: u })
            }
            for (let env of [{}, { W_BIN_CACHE: '', W_BIN_MIRROR: '' }, { W_BIN_CACHE: '  ', W_BIN_MIRROR: ' ' }]) {
                assert.deepEqual(snapshotCallEnv(env), env)
            }
        })

        it('首尾之空白不計入路徑; 絕對路徑維持所指', function() {
            let abs = path.resolve('./test/_tmp/x y')
            assert.equal(snapshotCallEnv({ W_BIN_CACHE: ` ${abs} ` }).W_BIN_CACHE, abs)
            assert.equal(snapshotCallEnv({ W_BIN_CACHE: ' c 1 ' }).W_BIN_CACHE, path.resolve('c 1'))
        })

        it('變數名於 Windows 不分大小寫: 沿用原來之名稱, 不另加一個; 其他平台視為另一個變數, 不動', function() {
            assert.deepEqual(snapshotCallEnv({ w_bin_cache: 'c1' }), { w_bin_cache: win ? path.resolve('c1') : 'c1' })
        })

        it('未給者取 process.env', function() {
            let r = snapshotCallEnv()
            assert.notEqual(r, process.env)
            assert.deepEqual(Object.keys(r).sort(), Object.keys(process.env).sort())
        })

    })

    //快取根之規則由 wsemi fsEnsureBins 決定而無公開之取得方式, 本套件另算一次: 以實際取得之位置為準逐案核對, 兩者不同即紅
    describe('binCacheRoot', function() {

        let fdt = path.resolve('./test/_tmp/callEnv')
        let cwd0 = process.cwd()
        let fdPkg = path.join(fdt, 'pkg')
        let mirror = path.join(fdt, 'mirror')
        let mods = null

        before(async function() {
            fs.rmSync(fdt, { recursive: true, force: true })
            fs.mkdirSync(path.join(fdt, 'cwd'), { recursive: true })
            let A = makeRelease(path.join(fdt, 'work'), { 'syft': '9.9.9', 'grype': '8.8.8', 'osv-scanner': '7.7.7', 'ex-sbom': '0.2.0' })
            putMirror(mirror, A.manifest, A.finals)
            makeFakePkg(fdPkg, A.manifest)
            let imp = (n) => import(pathToFileURL(path.join(fdPkg, 'src', n)).href)
            mods = { ...await imp('callEnv.mjs'), ensureBins: (await imp('ensureBins.mjs')).default }
        })
        after(function() {
            process.chdir(cwd0)
            fs.rmSync(fdt, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 })
        })

        let cases = [
            ['未設', {}, () => path.join(fdPkg, 'bin-cache')],
            ['空字串', { W_BIN_CACHE: '' }, () => path.join(fdPkg, 'bin-cache')],
            ['只有空白', { W_BIN_CACHE: '   ' }, () => path.join(fdPkg, 'bin-cache')],
            ['絕對路徑', { W_BIN_CACHE: path.join(fdt, 'c-abs') }, () => path.join(fdt, 'c-abs', 'w-scan-dep')],
            ['尾端空白', { W_BIN_CACHE: `${path.join(fdt, 'c-sp')} ` }, () => path.join(fdt, 'c-sp', 'w-scan-dep')],
            ['相對路徑', { W_BIN_CACHE: 'c-rel' }, () => path.join(fdt, 'cwd', 'c-rel', 'w-scan-dep')],
            ...(win ? [['他種大小寫之變數名', { w_bin_Cache: path.join(fdt, 'c-case') }, () => path.join(fdt, 'c-case', 'w-scan-dep')]] : []),
        ]
        for (let [name, env, expected] of cases) {
            it(`${name}: 與實際取得之位置相同`, async function() {
                process.chdir(path.join(fdt, 'cwd'))
                let e = mods.snapshotCallEnv({ ...env, W_BIN_MIRROR: mirror, W_BIN_OFFLINE: '1' })
                process.chdir(cwd0)
                let root = mods.binCacheRoot(e)
                assert.equal(root, expected())
                let bins = await mods.ensureBins({ env: e })
                assert.deepEqual([...new Set(Object.values(bins).map((p) => path.dirname(path.dirname(p))))], [root])
            })
        }

        it('本套件之清單之套件名即快取根所用之夾名', function() {
            let pkg = JSON.parse(fs.readFileSync('./bin/manifest.json', 'utf8')).pkg
            assert.equal(path.basename(binCacheRoot({ W_BIN_CACHE: 'x' })), pkg)
        })

    })

})
