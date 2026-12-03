//測試輔助(不帶.test.中綴): api-reportDate與unit-genBinManifest之子行程(R-DATE-01)。時區由父行程以env.TZ指定;
//本行程把「無引數之new Date()」固定為指定時刻(Date.now照舊, 逾時與鎖之等候不受影響), 結果以「@@RESULT@@<JSON>」一行輸出:
//{ offsets: [2026-01-15與2026-07-15之getTimezoneOffset()](供父行程核對env.TZ確已生效), results: [...] }
//模擬執行中跨午夜: 取得日期之後(wsd為首個[tools]訊息、gen為首則log)固定時刻再進一日, 之後若另取「今日」即得次日; 結果之advanced標明確已推進
//用法: node reportDateChild.mjs <JSON>
//  wsd模式 { mode: 'wsd', entry: 假套件根之src/WScanDep.mjs, fpIn, fdOut, spdx: syft假SBOM檔, instants: [ISO時刻] }
//          掃描工具以替身(wsdStubs.mjs)、npm install假裝成功、ex-sbom啟動即拋錯(只作廢截圖); npm config照常; 不得使用全域fetch
//  gen模式 { mode: 'gen', api, workDir, calls: [{ instant, today }] } 呼叫toolg/genBinManifest.mjs之genManifest(today未給時略去該鍵)
//  stubDay(選給): 以module.registerHooks把wsemi/src/nowDay2str.mjs換成回傳該字串之替身(接線: 日期取自wsemi, 非本套件自組)
import fs from 'fs'
import path from 'path'
import cp from 'node:child_process'
import { registerHooks, syncBuiltinESMExports } from 'node:module'
import { pathToFileURL } from 'url'
import { writeScanOutput, fakeChildOk, fakeToolOk } from './wsdStubs.mjs'


let RealDate = Date
let fixed = null
function FakeDate(...a) {
    if (!new.target) {
        return RealDate()
    }
    return Reflect.construct(RealDate, a.length === 0 && fixed !== null ? [fixed] : a, new.target)
}
FakeDate.prototype = RealDate.prototype //使instanceof與既有之Date實例相容
Object.setPrototypeOf(FakeDate, RealDate) //now、UTC、parse取自原Date
globalThis.Date = FakeDate

let setInstant = (s) => {
    let t = RealDate.parse(s)
    if (!Number.isFinite(t)) {
        throw new Error(`invalid instant: ${s}`)
    }
    fixed = t
}
let nextDay = () => {
    fixed += 24 * 60 * 60 * 1000
}

async function runWsd(o) {
    let spdx = fs.readFileSync(o.spdx, 'utf8')
    let spawnBak = cp.spawn
    cp.spawn = (cmd, ...rest) => {
        let c = String(cmd)
        if (/^npm config /.test(c)) {
            return spawnBak(cmd, ...rest)
        }
        if (/^npm install/.test(c)) {
            return fakeChildOk()
        }
        if (/(syft|grype|osv-scanner)\.exe$/i.test(c)) {
            writeScanOutput(c, rest[0], spdx)
            return fakeToolOk()
        }
        throw new Error(`intercepted spawn: ${c}`)
    }
    syncBuiltinESMExports()
    globalThis.fetch = (url) => {
        throw new Error(`network access is forbidden in tests: ${url}`)
    }
    let WScanDep = (await import(pathToFileURL(o.entry).href)).default

    let logBak = console.log
    let advanced = true
    console.log = (...a) => {
        if (!advanced && String(a[0]).startsWith('[tools]')) {
            advanced = true
            nextDay()
        }
        logBak(...a)
    }

    let results = []
    for (let [i, instant] of o.instants.entries()) {
        setInstant(instant)
        advanced = false
        let out = path.join(o.fdOut, `out-${i}`)
        let r = await WScanDep(o.fpIn, out)
        let md = fs.readFileSync(path.join(out, 'result.md'), 'utf8')
        let up = fs.readFileSync(path.join(out, '待更新套件.md'), 'utf8')
        results.push({
            r,
            advanced,
            json: JSON.parse(fs.readFileSync(path.join(out, 'result.json'), 'utf8')).date,
            md: (/^- 掃描日期：(.*)$/m.exec(md) || [])[1],
            up: (/^- 產生日期：(.*)$/m.exec(up) || [])[1],
        })
    }
    return results
}

async function runGen(o) {
    let { genManifest } = await import('../../toolg/genBinManifest.mjs')
    let results = []
    for (let [i, c] of o.calls.entries()) {
        setInstant(c.instant)
        let workDir = path.join(o.workDir, `c${i}`)
        fs.mkdirSync(workDir, { recursive: true })
        let advanced = false
        let log = () => {
            advanced = true
            nextDay()
        }
        let opt = { pkg: 'w-scan-dep', api: o.api, workDir, log }
        if ('today' in c) {
            opt.today = c.today
        }
        let { manifest } = await genManifest(opt)
        //每一清單項之note內之核對日期(整段括號內文)
        results.push({ advanced, days: manifest.files.map((f) => (/\(([^()]*)\)/.exec(f.note) || [])[1]) })
    }
    return results
}

let o = JSON.parse(process.argv[2])
if (o.stubDay !== undefined) {
    let stub = `export default function () { return ${JSON.stringify(o.stubDay)} }`
    registerHooks({
        resolve(specifier, context, nextResolve) {
            if (specifier === 'wsemi/src/nowDay2str.mjs') {
                return { url: `data:text/javascript,${encodeURIComponent(stub)}`, shortCircuit: true }
            }
            return nextResolve(specifier, context)
        },
    })
}
let offsets = [0, 6].map((m) => new RealDate(RealDate.UTC(2026, m, 15)).getTimezoneOffset())
let results = o.mode === 'wsd' ? await runWsd(o) : await runGen(o)
process.stdout.write(`\n@@RESULT@@${JSON.stringify({ offsets, results })}\n`)
