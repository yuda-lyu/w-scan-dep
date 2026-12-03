//測試輔助(不帶.test.中綴, 不被runner當測試檔): WScanDep進入點測試之掃描工具替身
//(依參數寫出syft、grype、osv-scanner之假產物, 與立即成功之假子行程); api-wsdEntry與子行程reportDateChild共用
import fs from 'fs'
import { EventEmitter } from 'events'
import { PassThrough } from 'stream'


let argOut = (args, prefix) => (args.find((a) => a.startsWith(prefix)) || '').slice(prefix.length)

let semverVuln = { id: 'GHSA-c2qf-rxjj-qqgw', summary: 'semver vulnerable to Regular Expression Denial of Service', aliases: ['CVE-2022-25883'] }

//writeScanOutput, 依被攔截之掃描工具之參數寫出其產物(scan.mjs之runSyft、runGrype、runOsv所讀者); spdx為syft之SBOM內容; grype與osv各標注semver@7.0.0
export function writeScanOutput(cmd, args, spdx) {
    if (/syft\.exe$/i.test(cmd)) {
        fs.writeFileSync(argOut(args, 'spdx-json='), spdx)
        fs.writeFileSync(argOut(args, 'cyclonedx-json='), '{}')
    }
    else if (/grype\.exe$/i.test(cmd)) {
        fs.writeFileSync(argOut(args, 'table='), 'semver 7.0.0 7.5.2 npm GHSA-c2qf-rxjj-qqgw Medium\n')
        fs.writeFileSync(argOut(args, 'json='), JSON.stringify({ matches: [{ artifact: { name: 'semver', version: '7.0.0' }, vulnerability: { id: semverVuln.id, severity: 'Medium', fix: { versions: ['7.5.2'] } } }] }))
    }
    else if (/osv-scanner\.exe$/i.test(cmd)) {
        let out = argOut(args, '--output-file=')
        if (args.includes('--format=json')) fs.writeFileSync(out, JSON.stringify({ results: [{ packages: [{ package: { name: 'semver', version: '7.0.0', ecosystem: 'npm' }, vulnerabilities: [semverVuln] }] }] }))
        else fs.writeFileSync(out, '| OSV URL | CVSS | Ecosystem | Package | Version | Fixed Version | Source |\n| --- | --- | --- | --- | --- | --- | --- |\n| https://osv.dev/GHSA-c2qf-rxjj-qqgw | 5.3 | npm | semver | 7.0.0 | 7.5.2 | test/package-lock.json |\n')
    }
}

//fakeChildOk, 立即以離開碼0結束之假子行程(npm install)
export function fakeChildOk() {
    let c = new EventEmitter()
    c.pid = 0
    setImmediate(() => c.emit('exit', 0, null))
    return c
}

//fakeToolOk, 掃描工具(以spawn啟動, scan.mjs runTool)之假子行程: 有stdout/stderr串流, 串流關閉後發出close
export function fakeToolOk() {
    let c = new EventEmitter()
    c.pid = 0
    c.stdout = new PassThrough()
    c.stderr = new PassThrough()
    setImmediate(() => {
        c.emit('exit', 0, null)
        c.stdout.end()
        c.stderr.end()
        c.emit('close', 0, null)
    })
    return c
}
