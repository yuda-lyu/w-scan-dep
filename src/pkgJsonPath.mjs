// fpIn 之解析(R-PKGJSON-NAME-01):接受 package.json 檔路徑,或含 package.json 之資料夾
import { stat } from 'node:fs/promises'
import { basename, join } from 'node:path'
import fsExists from 'wsemi/src/fsExists.mjs'
import fsRealPath from 'wsemi/src/fsRealPath.mjs'

const NAME = 'package.json'

/**
 * 既存之檔 abs 是否為 package.json。
 * Windows 之檔名不分大小寫,且同一檔可有 8.3 短名(如 PACKAG~1.JSO):所給之檔名,或檔案系統所記之實際檔名,任一不分大小寫等於 package.json 即是;
 * 其他平台檔名分大小寫,只認所給之檔名逐字相同
 * @param {String} abs 絕對路徑(須為既存之檔案)
 * @param {String} [platform] 平台,預設執行平台
 * @returns {Boolean}
 */
export function isPackageJson(abs, platform = process.platform) {
    if (platform !== 'win32') return basename(abs) === NAME
    return [abs, fsRealPath(abs)].some((p) => p !== null && basename(p).toLowerCase() === NAME)
}

/**
 * @param {String} abs fpIn 之絕對路徑(於入口即解析)
 * @returns {Promise<String>} package.json 之絕對路徑(檔名照呼叫端所給)
 */
export async function resolvePackageJson(abs) {
    if ((await stat(abs)).isDirectory()) {
        const p = join(abs, NAME)
        if (!fsExists(p)) throw new Error(`資料夾內找不到 package.json:${p}`)
        return p
    }
    if (!isPackageJson(abs)) throw new Error(`fpIn 需為 package.json 檔或其所在資料夾:${abs}`)
    return abs
}
