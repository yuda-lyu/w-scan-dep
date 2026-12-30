// 掃描結果(result.json、result.md、待更新套件.md、pics/)之清除與寫出(R-RERUN-01)。
// 重跑同一 fdOut 時,上次之結果於本次掃描開始前即刪除:本次中途失敗者不得留下看似有效之舊結果。
// result.json 最後寫出,故其存在即代表三個檔案俱全、屬同一次掃描;刪除時則最先刪它。
import { rm } from 'node:fs/promises'
import { join } from 'node:path'
import fsExists from 'wsemi/src/fsExists.mjs'
import fsWriteTextAtomic from 'wsemi/src/fsWriteTextAtomic.mjs'

const F_JSON = 'result.json'
const F_REPORT = 'result.md'
const F_UPDATE = '待更新套件.md'

const HINT = '已中止,不留下上次之結果供誤用;Windows 下多為檔案被占用(編輯器、防毒、同步程式),請關閉占用程式或手動移除後重跑'

/**
 * 刪除上次掃描之結果:只刪本套件自己產生者(三個檔案與 pics/),fdOut 內之其他項目一律不動;不存在者略過,不建立 fdOut。
 * 任一項刪不掉即拋錯。三個檔名處若為資料夾,不是本套件所產生,不刪而拋錯
 * @param {{outDir: String, picsDir: String}} layout resolveLayout 之回傳
 * @returns {Promise<void>}
 */
export async function clearPrevResults({ outDir, picsDir }) {
    const file = { force: true }
    const folder = { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }
    for (const [p, opt] of [
        [join(outDir, F_JSON), file],
        [join(outDir, F_REPORT), file],
        [join(outDir, F_UPDATE), file],
        [picsDir, folder],
    ]) {
        try {
            await rm(p, opt)
        }
        catch (e) {
            throw new Error(`清除上次掃描結果失敗:${p}(${e.code || e.message})。${HINT}`)
        }
        // 回驗:rm 未拋錯不代表已刪除
        if (fsExists(p)) throw new Error(`清除上次掃描結果後仍存在:${p}。${HINT}`)
    }
}

/**
 * 寫出三個結果檔:內容須先全部組好才呼叫,依 待更新套件.md → result.md → result.json 之次序,各以同夾暫存檔再改名之方式寫入(不會留下寫到一半之檔)。
 * 任一檔寫入失敗即拋錯而不寫其後者(故 result.json 存在即三檔俱全)
 * @param {String} outDir 輸出資料夾(須已存在)
 * @param {{json: String, report: String, update: String}} texts 各檔之內容
 * @returns {{json: String, report: String, update: String}} 各檔之絕對路徑
 */
export function writeResults(outDir, { json, report, update }) {
    const fps = { json: join(outDir, F_JSON), report: join(outDir, F_REPORT), update: join(outDir, F_UPDATE) }
    for (const [fp, text] of [[fps.update, update], [fps.report, report], [fps.json, json]]) {
        const r = fsWriteTextAtomic(fp, text)
        if (r.error) throw new Error(`寫入掃描結果失敗:${fp}(${r.error.code || r.error.message || r.error})`)
    }
    return fps
}
