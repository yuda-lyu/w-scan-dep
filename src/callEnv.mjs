// 呼叫當下之環境變數與掃描工具快取根(R-ENTRY-SYNC-01、R-BIN-ENSURE-01 規則 6)。
// 掃描歷時數分鐘,其間呼叫端可能改動 process.env 或工作目錄;同一輸出資料夾之後一次呼叫另須等前一次結束。
// 故於入口(第一個 await 之前)取一份環境變數,相對路徑於當下解析,其後之工具取得與各子行程一律用這一份。
import { join, resolve } from 'node:path'
import getEnvValue from 'wsemi/src/getEnvValue.mjs'
import { ROOT } from './config.mjs'

const ENV_CACHE = 'W_BIN_CACHE'
const ENV_MIRROR = 'W_BIN_MIRROR'
const PKG = 'w-scan-dep' // 同 bin/manifest.json 之 pkg
const URL_RE = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//

// 變數之值(去首尾空白;未設為空字串):判讀同 wsemi fsEnsureBins(Windows 之變數名不分大小寫,只有空白者視為未設)
const valueOf = (env, name) => (getEnvValue(env, name)?.value ?? '').trim()

/**
 * 取一份環境變數之副本,其中 W_BIN_CACHE 與資料夾型之 W_BIN_MIRROR 依當下之工作目錄轉為絕對路徑(網址型之鏡像不動);不改動傳入者
 * @param {Object} [env] 環境變數,預設 process.env
 * @returns {Object} 副本
 */
export function snapshotCallEnv(env = process.env) {
    const out = { ...env }
    for (const name of [ENV_CACHE, ENV_MIRROR]) {
        const v = valueOf(out, name)
        if (v === '' || (name === ENV_MIRROR && URL_RE.test(v))) continue
        out[getEnvValue(out, name).key] = resolve(v)
    }
    return out
}

/**
 * 掃描工具之快取根(絕對路徑),規則同 wsemi fsEnsureBins 之決定方式:W_BIN_CACHE 有值為 <W_BIN_CACHE>/w-scan-dep,否則 <套件根>/bin-cache。
 * 供取得工具之前判定其位置(assertToolsOutside);與實際取得之位置相符由 test/unit-callEnv.test.mjs 驗
 * @param {Object} env snapshotCallEnv 之回傳
 * @returns {String} 快取根
 */
export function binCacheRoot(env) {
    const v = valueOf(env, ENV_CACHE)
    return v === '' ? join(ROOT, 'bin-cache') : join(resolve(v), PKG)
}
