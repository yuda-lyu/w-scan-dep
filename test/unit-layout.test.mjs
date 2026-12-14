import assert from 'assert'
import path from 'path'
import { spawnSync } from 'child_process'
import { resolveLayout, assertToolsOutside } from '../src/layout.mjs'


//產物落點(fdOut 之子夾)與掃描工具位置之防呆。
//2026-10-29 起外部執行檔經 ensureBins 存於快取(預設 <套件根>/bin-cache/, 可由 W_BIN_CACHE 改位置), 不再有 opt.fdTools 與 fdOut/tools;
//工具位置不可位於 fdOut 之 test(syft 掃描目標)、pics(每次整夾重建)或 exsbom-work(每次清除)內
describe('resolveLayout', function() {

    let fdOut = './test/_tmp/resolveLayout/out'
    let outAbs = path.resolve(fdOut)

    it('fdOut 之子夾皆錨定於 fdOut,不再有 toolsDir 與 shared', function() {
        assert.strict.deepEqual(resolveLayout(fdOut), {
            outDir: outAbs,
            testDir: path.join(outAbs, 'test'),
            scanDir: path.join(outAbs, 'scan'),
            picsDir: path.join(outAbs, 'pics'),
            exsbomDir: path.join(outAbs, 'exsbom-work'),
        })
    })

})


describe('assertToolsOutside', function() {

    let fdOut = './test/_tmp/resolveLayout/out'
    let outAbs = path.resolve(fdOut)
    let layout = resolveLayout(fdOut)

    it('工具位於 fdOut/test、pics 或 exsbom-work(含相等、子夾、大小寫不同)時拋錯,訊息含路徑與 W_BIN_CACHE 提示', function() {
        let cases = [
            ['test', path.join(outAbs, 'test', 'syft.exe')],
            ['test', path.join(outAbs, 'test', 'cache', 'w-scan-dep', 'aa', 'syft.exe')],
            ['test', path.join(outAbs, 'test', 'node_modules', 'x', 'syft.exe')],
            ['test', path.join(outAbs, 'TEST', 'syft.exe')],
            ['pics', path.join(outAbs, 'pics', 'a', 'b', 'ex-sbom.exe')],
            ['pics', path.join(outAbs, 'Pics', 'ex-sbom.exe')],
            ['exsbom-work', path.join(outAbs, 'exsbom-work', 'ex-sbom.exe')],
            ['exsbom-work', path.join(outAbs, 'exsbom-work', 'tools', 'x', 'ex-sbom.exe')],
        ]
        for (let [name, p] of cases) {
            assert.strict.throws(() => assertToolsOutside([path.join(outAbs, '..', 'ok', 'a.exe'), p], layout), (err) => {
                assert.strict.ok(err.message.includes(`掃描工具不可位於輸出資料夾之 ${name} 內`), err.message)
                assert.strict.ok(err.message.includes(p), err.message)
                assert.strict.ok(err.message.includes('W_BIN_CACHE'), err.message)
                return true
            }, p)
        }
    })

    it('工具位於 fdOut 本身、scan、tools、名稱以 test/pics 開頭之兄弟夾,或 fdOut 之外時允許', function() {
        for (let p of [
            path.join(outAbs, 'syft.exe'),
            path.join(outAbs, 'scan', 'syft.exe'),
            path.join(outAbs, 'tools', 'syft', 'syft.exe'),
            path.join(outAbs, 'testing', 'syft.exe'),
            path.join(outAbs, 'pics2', 'syft.exe'),
            path.join(outAbs, 'exsbom', 'syft.exe'),
            path.join(outAbs, '..', 'tools', 'syft.exe'),
            path.resolve('./bin-cache/aa/syft.exe'),
        ]) {
            assert.strict.doesNotThrow(() => assertToolsOutside([p], layout), p)
        }
    })

})


//R-PATHIN-01: 工具「在輸出資料夾之某夾內」＝等於該夾(path.relative 為空字串)或嚴格位於其內(wsemi isPathInside)。
//逐一對 test、pics、exsbom-work 三個基準夾驗同一張表; 本套件僅支援 Windows, 路徑語意以本機 path(win32)實跑
describe('assertToolsOutside 之路徑內判定(逐基準夾表列)', function() {

    let fdOut = './test/_tmp/resolveLayout/out'
    let outAbs = path.resolve(fdOut)
    let layout = resolveLayout(fdOut)
    let s = path.sep
    //與輸出資料夾不同之磁碟機代號
    let otherDrive = outAbs[0].toUpperCase() === 'Q' ? 'R' : 'Q'
    let toggleCase = (c) => (c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase())
    let bases = [
        ['test', layout.testDir],
        ['pics', layout.picsDir],
        ['exsbom-work', layout.exsbomDir],
    ]

    //須拒絕: 基準夾本身亦為內
    let inside = (dir) => [
        ['基準夾本身', dir],
        ['基準夾本身(尾分隔符)', dir + s],
        ['基準夾本身(尾「.」段)', dir + s + '.'],
        ['基準夾本身(下一層再「..」回來)', dir + s + 'a' + s + '..'],
        ['基準夾本身(全大寫)', dir.toUpperCase()],
        ['子項', path.join(dir, 'syft.exe')],
        ['深層子項', path.join(dir, 'a', 'b', 'syft.exe')],
        ['名稱以 .. 起首之子項', path.join(dir, '..foo')],
        ['名稱以 .. 起首之子夾內', path.join(dir, '..foo', 'syft.exe')],
        ['名稱為 ... 之子夾內', path.join(dir, '...', 'syft.exe')],
        ['大小寫不同之子項(全大寫)', path.join(dir, 'syft.exe').toUpperCase()],
        ['大小寫不同之子項(磁碟機代號)', toggleCase(dir[0]) + dir.slice(1) + s + 'syft.exe'],
        ['正斜線分隔之子項', dir.replace(/\\/g, '/') + '/syft.exe'],
        ['相對路徑之子項(依工作目錄解析)', path.relative(process.cwd(), path.join(dir, 'syft.exe'))],
    ]

    //須允許
    let outside = (dir) => [
        ['上層(..)', dir + s + '..'],
        ['上層之他處(../x)', dir + s + '..' + s + 'x' + s + 'syft.exe'],
        ['名稱以基準夾名起首之兄弟夾', dir + '2' + s + 'syft.exe'],
        ['名稱為基準夾名接 ..foo 之兄弟夾', dir + '..foo' + s + 'syft.exe'],
        ['同層名稱以 .. 起首之夾', path.join(outAbs, '..foo', 'syft.exe')],
        ['在外之絕對路徑', path.resolve(outAbs, '..', '..', 'elsewhere', 'syft.exe')],
        ['另一磁碟機之同尾路徑', otherDrive + dir.slice(1) + s + 'syft.exe'],
        ['另一磁碟機之基準夾同尾', otherDrive + dir.slice(1)],
        ['UNC 之同尾路徑', '\\\\srv\\share' + dir.slice(2) + s + 'syft.exe'],
    ]

    for (let [name, dir] of bases) {

        for (let [label, p] of inside(dir)) {
            it(`${name}: 拒絕 ${label}`, function() {
                assert.strict.throws(() => assertToolsOutside([p], layout), (err) => {
                    assert.strict.ok(err.message.includes(`掃描工具不可位於輸出資料夾之 ${name} 內`), err.message)
                    assert.strict.ok(err.message.includes(`:${p};`), err.message)
                    assert.strict.ok(err.message.includes('W_BIN_CACHE'), err.message)
                    return true
                })
            })
        }

        for (let [label, p] of outside(dir)) {
            it(`${name}: 允許 ${label}`, function() {
                assert.strict.doesNotThrow(() => assertToolsOutside([p], layout))
            })
        }

    }

})


//接線: 「位於其內或同一路徑」之判定全取自 wsemi isPathInside(基準夾在前, 選項 includeSelf: true), 本套件不另判同一路徑。
//以子行程(test/tools/layoutWiringChild.mjs)把 wsemi/src/isPathInside.mjs 換成回固定答案之替身; 真實函數之行為見上一組表列案
describe('assertToolsOutside 經 wsemi isPathInside 判定', function() {
    this.timeout(60000)

    let fdOut = path.resolve('./test/_tmp/resolveLayout/out')
    let layout = resolveLayout(fdOut)
    let child = path.resolve('./test/tools/layoutWiringChild.mjs')
    let run = (answer, exe) => {
        let r = spawnSync(process.execPath, [child, String(answer), fdOut, exe], { encoding: 'utf8', timeout: 30000, windowsHide: true })
        assert.strict.equal(r.status, 0, r.stderr)
        return JSON.parse(r.stdout)
    }

    let incl = { includeSelf: true }

    it('替身回 true 時, 位於輸出資料夾之外者亦被拒絕; 引數為(基準夾, 工具路徑, { includeSelf: true })', function() {
        let exe = path.resolve(fdOut, '..', 'elsewhere', 'syft.exe')
        let o = run(true, exe)
        assert.strict.ok(String(o.thrown).includes('掃描工具不可位於輸出資料夾之 test 內'), String(o.thrown))
        assert.strict.deepStrictEqual(o.calls, [[layout.testDir, exe, incl]])
    })

    it('替身回 false 時, 子項(含名稱以 .. 起首者)不被拒絕: 本套件沒有另一套分段比對; 三個基準夾皆問過, 每次皆帶 includeSelf: true', function() {
        for (let exe of [path.join(layout.testDir, 'syft.exe'), path.join(layout.picsDir, '..foo', 'syft.exe')]) {
            let o = run(false, exe)
            assert.strict.equal(o.thrown, null, exe)
            assert.strict.deepStrictEqual(o.calls, [[layout.testDir, exe, incl], [layout.picsDir, exe, incl], [layout.exsbomDir, exe, incl]])
        }
    })

    it('替身回 false 時, 恰為基準夾本身者亦不被本套件另行拒絕(同一路徑之判定全由 isPathInside 之 includeSelf: true 負責, 無 path.relative 之第二套判定)', function() {
        let o = run(false, layout.exsbomDir)
        assert.strict.equal(o.thrown, null)
        assert.strict.deepStrictEqual(o.calls, [[layout.testDir, layout.exsbomDir, incl], [layout.picsDir, layout.exsbomDir, incl], [layout.exsbomDir, layout.exsbomDir, incl]])
    })

})
