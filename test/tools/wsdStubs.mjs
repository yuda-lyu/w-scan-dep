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

//fakeLsChild, npm ls(以spawn啟動, src/updatelist.mjs經runTool)之假子行程: out為{ status, stdout, stderr }, 輸出寫入串流並結束後才發出exit、close;
//out.error有值者為無法啟動(發出error事件)
export function fakeLsChild(out) {
    let c = new EventEmitter()
    c.pid = 0
    c.stdout = new PassThrough()
    c.stderr = new PassThrough()
    setImmediate(() => {
        if (out.error) {
            c.emit('error', out.error)
            return
        }
        if (out.stdout) c.stdout.write(out.stdout)
        if (out.stderr) c.stderr.write(out.stderr)
        c.stdout.end()
        c.stderr.end()
        setImmediate(() => {
            c.emit('exit', out.status, null)
            c.emit('close', out.status, null)
        })
    })
    return c
}

//fakeLsHang, 永不結束之npm ls假子行程(pid為0, 無效PID: 殺樹時wsemi回false, 改以child.kill()結束, 該呼叫使其發出exit/close); kills記錄child.kill()之呼叫次數
export function fakeLsHang() {
    let c = new EventEmitter()
    c.pid = 0
    c.kills = 0
    c.stdout = new PassThrough()
    c.stderr = new PassThrough()
    c.kill = () => {
        c.kills++
        c.stdout.end()
        c.stderr.end()
        c.emit('exit', null, 'SIGTERM')
        c.emit('close', null, 'SIGTERM')
        return true
    }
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
