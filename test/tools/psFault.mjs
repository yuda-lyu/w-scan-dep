//查埠之 PowerShell 子指令之故障注入(決定性重現「高負載下 PowerShell 5.1 啟動逾時」, 不靠系統負載)。
//wsemi execProcessPortPidsSync 之預設執行函數經 child_process 之 spawnSync 屬性於呼叫當下取用, 故置換該屬性即可攔下 powershell.exe 之呼叫;
//src/exsbom.mjs 以具名匯入取用之 spawnSync(netstat 快照、taskkill、tasklist)不受影響(本檔不呼叫 syncBuiltinESMExports)。
//以「埠」為鍵: PowerShell 腳本內之 `$want = <埠>`(wsemi 以 -EncodedCommand 傳 UTF-16LE 之 base64)指明查哪個埠,
//同時執行之他個 ex-sbom 之查詢(他埠)不被波及;netstat 一律走真實。
import cp from 'child_process'


//psWantPort, 解出 powershell.exe 引數中腳本所查之埠; 非 wsemi 之查埠腳本回 null
export function psWantPort(args) {
    let i = Array.isArray(args) ? args.indexOf('-EncodedCommand') : -1
    if (i < 0) return null
    let m = /\$want = (\d+)/.exec(Buffer.from(String(args[i + 1]), 'base64').toString('utf16le'))
    return m ? Number(m[1]) : null
}

//injectPsFault, 回傳 { arm(port, times), restore(), st }: arm 之後, 查該埠之 powershell.exe 呼叫之前 times 次以 ETIMEDOUT 失敗(times 可為 Infinity), 其後走真實
export function injectPsFault() {
    let bak = cp.spawnSync
    let st = { port: null, left: 0, hits: 0, passed: 0 }
    cp.spawnSync = (cmd, args, opt) => {
        if (/powershell\.exe$/i.test(String(cmd)) && st.port !== null && psWantPort(args) === st.port) {
            if (st.left > 0) {
                st.left--
                st.hits++
                let e = new Error(`spawnSync ${cmd} ETIMEDOUT`)
                e.code = 'ETIMEDOUT'
                return { status: null, stdout: '', stderr: '', error: e }
            }
            st.passed++
        }
        return bak(cmd, args, opt)
    }
    return {
        st,
        arm: (port, times) => {
            st.port = port
            st.left = times
        },
        restore: () => {
            cp.spawnSync = bak
        },
    }
}
