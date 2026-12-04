//測試輔助(不帶.test.中綴): api-pathParam之子行程。本行程之工作目錄由父行程設為測試自建之暫存夾(spawn之cwd),
//逐案再chdir至該案之暫存夾後呼叫WScanDep——未修之版本以空字串之fdOut會刪除、覆寫工作目錄之內容, 故工作目錄一律為暫存夾。
//掃描工具、npm install、npm ls以替身(wsdStubs.mjs), ex-sbom啟動即拋錯; npm config照常; 不得使用全域fetch。
//用法: node pathParamChild.mjs <JSON>  { entry: 假套件根之src/WScanDep.mjs, spdx: syft假SBOM檔, cases: [{ id, cwd, cache, fpIn, fdOut }] }
//  fpIn、fdOut為{ undef: true }者以undefined呼叫
//結果以「@@RESULT@@<JSON>」一行輸出: { [id]: { ok } | { error }, calls: 該案起過之子行程種類 }
import fs from 'fs'
import cp from 'node:child_process'
import { syncBuiltinESMExports } from 'node:module'
import { pathToFileURL } from 'url'
import { writeScanOutput, fakeChildOk, fakeToolOk } from './wsdStubs.mjs'


let o = JSON.parse(process.argv[2])
let spdx = fs.readFileSync(o.spdx, 'utf8')

let calls = []
let spawnBak = cp.spawn
cp.spawn = (cmd, ...rest) => {
    let c = String(cmd)
    if (/^npm config /.test(c)) {
        calls.push('npm-config')
        return spawnBak(cmd, ...rest)
    }
    if (/^npm install/.test(c)) {
        calls.push('npm-install')
        return fakeChildOk()
    }
    if (/(syft|grype|osv-scanner)\.exe$/i.test(c)) {
        calls.push('scan-tool')
        writeScanOutput(c, rest[0], spdx)
        return fakeToolOk()
    }
    calls.push('spawn')
    throw new Error(`intercepted spawn: ${c}`)
}
let spawnSyncBak = cp.spawnSync
cp.spawnSync = (cmd, ...rest) => {
    if (/^npm ls /.test(String(cmd))) {
        calls.push('npm-ls')
        return { status: 0, stdout: '{}', stderr: '' }
    }
    return spawnSyncBak(cmd, ...rest) //netstat、netsh等本機查詢
}
syncBuiltinESMExports()
globalThis.fetch = (url) => {
    throw new Error(`network access is forbidden in tests: ${url}`)
}

let WScanDep = (await import(pathToFileURL(o.entry).href)).default
let val = (v) => (v !== null && typeof v === 'object' && v.undef === true ? undefined : v)

let results = {}
for (let c of o.cases) {
    process.chdir(c.cwd)
    process.env.W_BIN_CACHE = c.cache
    calls = []
    let r
    try {
        r = { ok: await WScanDep(val(c.fpIn), val(c.fdOut)) }
    }
    catch (e) {
        r = { error: e.message }
    }
    results[c.id] = { ...r, calls }
}
process.stdout.write(`\n@@RESULT@@${JSON.stringify(results)}\n`)
