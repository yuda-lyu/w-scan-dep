//測試輔助(不帶.test.中綴): api-reportDate與unit-genBinManifest之子行程(R-DATE-01)。時區由父行程以env.TZ指定;
//本行程之「現在」自指定時刻起算並依真實經過時間前進; 無引數之new Date()、Date()與Date.now()同取此一來源
//(wsemi 1.9.98起nowDay2str以Date.now()取現在, 只換Date建構子之假時鐘即失效); 不涵蓋performance.now與無引數之Intl.DateTimeFormat#format。
//前進之目的: 本行程內以Date.now()計經過時間之期限照常到期。跨行程鎖之過期判定另以鎖檔之真實修改時間相較, 假日期下不準——
//本輔助之各次執行各用自己之快取、不爭鎖。node:test之mock.timers不用: 其拒收1970年前之時刻(本檔須固定到0050年)。
//結果以「@@RESULT@@<JSON>」一行輸出:
//{ offsets: [2026-01-15與2026-07-15之getTimezoneOffset()](供父行程核對env.TZ確已生效),
//  clock: { at0, at5 }(三個「現在」來源與固定時刻相差之整秒, at5為視同經過5秒後; runDateChild據以核對假時鐘確已生效), results: [...] }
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
let base = null //固定之「現在」起點; null時用真實時鐘
let anchor = 0 //設定起點當下之真實時刻
let nowMs = () => (base === null ? RealDate.now() : base + (RealDate.now() - anchor))
function FakeDate(...a) {
    if (!new.target) {
        return new RealDate(nowMs()).toString()
    }
    return Reflect.construct(RealDate, a.length === 0 ? [nowMs()] : a, new.target)
}
FakeDate.prototype = RealDate.prototype //使instanceof與既有之Date實例相容
Object.setPrototypeOf(FakeDate, RealDate) //UTC、parse取自原Date
FakeDate.now = nowMs //自有屬性, 蓋掉繼承之真實now
globalThis.Date = FakeDate

let setInstant = (s) => {
    let t = RealDate.parse(s)
    if (!Number.isFinite(t)) {
        throw new Error(`invalid instant: ${s}`)
    }
    base = t
    anchor = RealDate.now()
}
//nextDay, 回傳「現在」(經假冒之Date.now讀)是否確已進一日
let nextDay = () => {
    let before = Date.now()
    base += 24 * 60 * 60 * 1000
    return Date.now() - before >= 24 * 60 * 60 * 1000
}
//假時鐘自檢: 固定於一時刻後讀三個「現在」來源(at0), 把起點之真實錨點撥早5秒(視同經過5秒)再讀(at5), 各為與該時刻相差之整秒; 完畢即復為真實時鐘
let probeClock = () => {
    let s = '2001-02-03T04:05:06Z'
    let t = RealDate.parse(s)
    let read = () => [new Date().getTime(), Date.now(), RealDate.parse(Date())].map((x) => Math.floor((x - t) / 1000))
    setInstant(s)
    let at0 = read()
    anchor -= 5000
    let at5 = read()
    base = null
    return { at0, at5 }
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
            advanced = nextDay()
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
            if (!advanced) {
                advanced = nextDay()
            }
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
let clock = probeClock()
let results = o.mode === 'wsd' ? await runWsd(o) : await runGen(o)
process.stdout.write(`\n@@RESULT@@${JSON.stringify({ offsets, clock, results })}\n`)
