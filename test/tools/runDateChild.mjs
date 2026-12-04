//測試輔助(不帶.test.中綴): 以指定時區(env.TZ)起reportDateChild.mjs並取回其結果; 非同步(父行程可同時扮演本機HTTP伺服器)
import path from 'path'
import { spawn } from 'child_process'


//假時鐘確已生效之判定(R-FAKECLOCK-01): 三個「現在」來源與固定時刻相差之整秒, 皆須落在[lo, lo+5)
let inRange = (a, lo) => Array.isArray(a) && a.length === 3 && a.every((s) => Number.isInteger(s) && s >= lo && s < lo + 5)


//runDateChild, tz為IANA時區名; 逾時(預設120秒)即結束子行程並reject; 子行程回報之假時鐘自檢不符亦reject(該次結果不能用)
export function runDateChild(tz, spec, { env = {}, timeoutMs = 120000 } = {}) {
    return new Promise((resolve, reject) => {
        let child = spawn(process.execPath, [path.resolve('test/tools/reportDateChild.mjs'), JSON.stringify(spec)], { env: { ...process.env, ...env, TZ: tz }, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
        let out = ''
        let err = ''
        child.stdout.setEncoding('utf8')
        child.stderr.setEncoding('utf8')
        child.stdout.on('data', (d) => {
            out += d
        })
        child.stderr.on('data', (d) => {
            err += d
        })
        let timer = setTimeout(() => {
            child.kill()
            reject(new Error(`reportDateChild(${tz}) timeout\n${out.slice(-2000)}\n${err.slice(-2000)}`))
        }, timeoutMs)
        child.on('error', (e) => {
            clearTimeout(timer)
            reject(e)
        })
        child.on('close', (code) => {
            clearTimeout(timer)
            let line = out.split('\n').find((v) => v.startsWith('@@RESULT@@'))
            if (code !== 0 || !line) {
                return reject(new Error(`reportDateChild(${tz}) exit ${code}\n${out.slice(-2000)}\n${err.slice(-2000)}`))
            }
            let got = JSON.parse(line.slice('@@RESULT@@'.length))
            if (!inRange(got.clock?.at0, 0) || !inRange(got.clock?.at5, 5)) {
                return reject(new Error(`reportDateChild(${tz}) fake clock not in effect: ${JSON.stringify(got.clock)}`))
            }
            resolve(got)
        })
    })
}
