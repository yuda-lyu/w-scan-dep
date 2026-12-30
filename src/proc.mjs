// 外部指令之時限執行與樹狀結束(Windows)。
// (2026-10-30 修正,見 建議w-scan-dep修正.md(Gitea #24)三與主控裁定:npm install、syft、grype、osv-scanner 皆加時限,
//  環境變數以秒指定,逾時即結束整個子行程樹並拋出含「逾時」之錯誤)
// 只結束子行程本身不夠:shell:true 時子行程為 cmd.exe,其下之 npm(node)仍續跑;外部工具亦可能另啟行程。故逾時一律 taskkill /F /T。
// (2026-12-15 修正:殺樹改用 wsemi execProcessKillPidSync〔1.9.114 起以 System32 絕對路徑起 taskkill,不經 PATH 尋找〕,不再自寫 spawnSync;
//  離開碼 128〔已不存在〕之判讀改取明細之 notFound。)
import { spawn } from 'node:child_process'
import execProcessKillPid from 'wsemi/src/execProcessKillPid.mjs'
import isenum from 'wsemi/src/isenum.mjs'
import pmTimeout from 'wsemi/src/pmTimeout.mjs'

const TIMER_MAX_MS = 2147483647 // setTimeout 之上限(超過時 Node 改為 1 毫秒)
const KILL_WAIT_MS = 10000 // 樹狀結束後等子行程確實結束之上限
const KILL_CMD_MS = 15000 // taskkill 本身之上限(其卡住時時限不致失效)
const TIMER_MAX_SEC = Math.floor(TIMER_MAX_MS / 1000) // 時限之上限(整秒),即文件與錯誤訊息所寫之 2147483
const STREAM_GRACE_MS = 2000 // 工具結束後等其輸出串流關閉之上限(子孫行程仍握著管道時不無限等)

export const fmtMs = (ms) => (ms >= 60000 && ms % 60000 === 0 ? `${ms / 60000} 分鐘` : `${ms / 1000} 秒`)

// 讀環境變數 name(秒,正數〔wsemi isenum 之十進位寫法,不收 0x10、0b11 等〕,換算後至少 1 毫秒、至多 2147483 秒)為毫秒;
// 未設或空白為 defaultSec;不合法即拋錯(不靜默改用預設)。訊息只帶變數名與範圍,不回顯其值(值可能含機密或控制字元)
export function timeoutMsFromEnv(name, defaultSec, env = process.env) {
    const raw = env[name]
    if (raw === undefined || String(raw).trim() === '') return defaultSec * 1000
    const t = String(raw).trim()
    const s = isenum(t, { gt: 0 }) ? Number(t) : NaN
    if (!Number.isFinite(s) || s * 1000 < 1 || s > TIMER_MAX_SEC) {
        throw new Error(`環境變數 ${name} 須為正數(秒,至多 ${TIMER_MAX_SEC})`)
    }
    return s * 1000
}

// 等 p 解決或 ms 到期(到期回 false;p 之 rejection 原樣傳出;計時器於 p 先解決時清除,不拖住行程結束)。
// 毫秒取自秒數乘 1000 可帶小數,pmTimeout 只收整數,故無條件進位;超出計時器範圍或非數字者同 setTimeout 視為 1 毫秒
// (不拋錯:拋錯會使 waitChild 不結束子行程而離開)
export function within(p, ms) {
    const t = Math.ceil(ms)
    return pmTimeout(p.then(() => true), t >= 0 && t <= TIMER_MAX_MS ? t : 1).catch((e) => {
        if (e.code === 'TIMEOUT') return false
        throw e
    })
}

// 結束 pid 與其父子鏈上之子孫行程(taskkill /T 依呼叫當下之父 PID 關係追樹:中間之父行程已先結束者,其下之子孫已脫離父子鏈,追不到);
// taskkill 失敗(含逾時、無法啟動、行程已不存在)時至少結束 pid 本身(child.kill(),對已結束者無害)。
// 回傳 wsemi execProcessKillPid(useSync)之明細 { ok, pid, code, notFound, timedOut, msg }:code 為 taskkill 之離開碼(成功 0;逾時或無法啟動為 null),
// notFound 為離開碼 128(行程已不存在)。pid 無效(wsemi 拋錯,不殺任何行程)時回傳 { ok: false, pid: null, code: null, notFound: false, timedOut: false, msg }
export function killTree(pid, child) {
    let r
    try {
        r = execProcessKillPid(pid, { timeout: KILL_CMD_MS, returnDetail: true, useSync: true })
    }
    catch { // returnDetail 下只有 pid 無效會拋錯
        r = { ok: false, pid: null, code: null, notFound: false, timedOut: false, msg: 'invalid pid' }
    }
    if (!r.ok && child) child.kill()
    return r
}

// 等 child 結束(event 為 'exit' 或 'close',後者待輸出串流關閉)至多 timeoutMs;逾時即樹狀結束並等其確實結束。
// 回傳 { timedOut: false, code, error } 或 { timedOut: true, pid, killStatus, gone }。
// 時限邊界上子行程剛好自行結束(taskkill 回 128 找不到行程)視為正常結束,不報逾時
export async function waitChild(child, timeoutMs, event = 'exit') {
    const st = { exited: false, code: null, error: null }
    const done = new Promise((resolve) => {
        child.once(event, (code) => {
            st.exited = true
            st.code = code
            resolve()
        })
        // 以 on 而非 once:結束子行程失敗時可再發一次 error,無監聽者即成未捕捉例外
        child.on('error', (err) => {
            st.exited = true
            st.error = err
            resolve()
        })
    })
    await within(done, timeoutMs)
    if (st.exited) return { timedOut: false, code: st.code, error: st.error }
    const k = killTree(child.pid, child)
    const gone = await within(done, KILL_WAIT_MS)
    if (gone && k.notFound) return { timedOut: false, code: st.code, error: st.error }
    //結束未確認:子行程之句柄不再使呼叫端行程之事件迴圈無法結束(呼叫端已收到逾時之結果,不再等它)
    if (!gone && child.unref) child.unref()
    return { timedOut: true, pid: child.pid, killStatus: k.code, gone }
}

// 逾時後之結束情形說明(what 為被結束者之稱呼,連同前後間隔,如「安裝」「 syft 」)。
// 「已結束」只及於 taskkill /T 追得到者(父子鏈上之行程),故一併寫明範圍
export const killNote = (r, what) => (r.gone && r.killStatus === 0
    ? `已結束${what}子行程樹(已脫離父子鏈之行程不在內)`
    : `結束${what}子行程樹(PID ${r.pid})未確認成功(taskkill 離開碼 ${r.killStatus})`)

/**
 * 於 timeoutMs 內執行 exe(不經 shell),收集其 stdout/stderr(utf8)。
 * 逾時即樹狀結束並拋出「<label> 逾時(超過 …未完成),已結束 <label> 子行程樹(已脫離父子鏈之行程不在內);可設環境變數 <envName>(秒)調整時限」
 * (殺樹未確認時改寫「未確認成功」與 taskkill 離開碼;錯誤物件帶 timedOut: true);
 * 無法啟動(spawn 同步拋錯、其後發出 error 事件、或取不到輸出管道)或輸出超過 maxBuffer 位元組拋「<label> 執行錯誤: …」。非 0 離開碼不拋錯,交呼叫端判斷(osv-scanner 有漏洞時回非 0)。
 * 以 exit 判定結束(已結束者不再 taskkill,避免對已被重用之 PID 動手),其後最多再等 STREAM_GRACE_MS 讓輸出串流收尾;
 * 不論成敗(含逾時)離開前一律卸下輸出串流,呼叫端行程不因仍握著管道之子孫行程而無法結束
 * cwd 為子行程工作目錄(未給用呼叫端之 cwd);shell 為 true 時 exe 為整條指令字串、args 須為空陣列(npm 在 Windows 為 npm.cmd,須經 shell 啟動;
 * 有 args 時 Node 24 對 shell:true 發出 DEP0190 警告),此時子行程為 cmd.exe,逾時之樹狀結束涵蓋其下之 npm
 */
export async function runTool(exe, args, { label, timeoutMs, envName, env, cwd, shell, maxBuffer = 64 * 1024 * 1024 }) {
    let child
    try {
        child = spawn(exe, args, { env, cwd, shell, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
    }
    catch (e) {
        throw new Error(`${label} 執行錯誤: ${e.message}`)
    }
    const closed = new Promise((resolve) => child.once('close', resolve))
    const out = []
    const err = []
    let size = 0
    let overflow = false
    const collect = (chunks) => (d) => {
        size += d.length
        if (size > maxBuffer) {
            if (overflow) return
            overflow = true
            killTree(child.pid, child)
            return
        }
        chunks.push(d)
    }
    //句柄用盡等情形(EMFILE)下,spawn 不拋錯而回傳沒有 stdout、stderr 之子行程,原因於稍後以 error 事件發出:
    //短暫等該事件;沒有發出者(行程已起而讀不到其輸出)由 waitChild 結束該行程。兩者皆拒絕,不當成無輸出
    const noPipe = !child.stdout || !child.stderr
    child.stdout?.on('data', collect(out))
    child.stderr?.on('data', collect(err))
    const r = await waitChild(child, noPipe ? Math.min(timeoutMs, STREAM_GRACE_MS) : timeoutMs, 'exit')
    //正常結束者先等輸出串流收尾,讀完工具寫出之內容
    if (!noPipe && !r.timedOut && !r.error) await within(closed, STREAM_GRACE_MS)
    //卸下輸出串流須在任何拋錯之前:子孫行程仍握著管道時(殺樹失敗,或已脫離父子鏈而 taskkill 追不到者),
    //本端之讀取管道使呼叫端行程之事件迴圈不得結束
    child.stdout?.destroy()
    child.stderr?.destroy()
    if (noPipe && !r.error) throw new Error(`${label} 執行錯誤: 取不到子行程之輸出`)
    if (r.timedOut) {
        // timedOut 旗標供呼叫端區分逾時與其他失敗(不靠訊息文字判斷)
        throw Object.assign(new Error(`${label} 逾時(超過 ${fmtMs(timeoutMs)}未完成),${killNote(r, ` ${label} `)};可設環境變數 ${envName}(秒)調整時限`), { timedOut: true })
    }
    if (r.error) throw new Error(`${label} 執行錯誤: ${r.error.message}`)
    if (overflow) throw new Error(`${label} 執行錯誤: 輸出超過 ${maxBuffer} 位元組`)
    return { status: r.code, stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8') }
}
