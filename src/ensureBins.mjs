// 取得本套件之外部執行檔(syft、grype、osv-scanner、ex-sbom):套件端唯一入口,實作為 wsemi 之 fsEnsureBins。
// 規格:外部執行檔之存放下載校驗與離線(制式規格)§6 E2;本套件不另寫下載、快取、鏡像、校驗與解壓。
// opt(dspec〈輸入參數之檢測機制〉§4 V4 丙、V8):呼叫端之 opt 原樣交 wsemi fsEnsureBins 之 callerOpt,由其一處完成檢測與取鍵(wsemi 1.9.114 起):
// 本入口轉傳之鍵含下游之嚴格鍵(cacheDir、mirror、offline、fetch、names 等給了而無效即 E_ARG),屬「有嚴格鍵」之入口,opt 給了而非一般物件或不可讀者拒收(E_ARG),先於任何下載;
// 一般物件之 opt 只取其自有字串鍵屬性(存取器以呼叫端之 opt 為 this、每鍵只讀一次)。pkgRoot、floatingManifestUrl(清單之信任錨)與 callerOpt、path、fs、crypto、Readable、pipeline、spawn
// (Node 內建模組之注入鍵)不讀其值、不採用;pkgRoot 固定為本套件根。
import fsEnsureBins from 'wsemi/src/fsEnsureBins.mjs'
import { ROOT } from './config.mjs'

// 套件根(config.mjs 以本檔所在資料夾推得,不依賴工作目錄;src/ 與 dist/ 皆位於套件根之下一層)
const pkgRoot = ROOT

/**
 * 取得本套件之外部執行檔syft.exe、grype.exe、osv-scanner.exe、ex-sbom.exe: 首次使用時依bin/manifest.json下載(或自鏡像取得)，以其SHA-256與大小校驗後存於快取，之後自快取取得(亦校驗)
 *
 * 本套件為主幹模式(mode為floating): 先取GitHub主幹(master)之bin/manifest.json，取不到(含離線)時用npm包內之基準清單。各檔來源為廠商發布之版本標籤資產網址，不為releases/latest；更新版本不須發布套件，推送新清單即可(見toolg/genBinManifest.mjs)。
 * 實作為wsemi之fsEnsureBins，規格: 外部執行檔之存放下載校驗與離線(制式規格)§6。環境變數: W_BIN_CACHE(快取改放<W_BIN_CACHE>/w-scan-dep/)、W_BIN_MIRROR(鏡像，結構<鏡像>/w-scan-dep/<sha256>/<檔名>)、W_BIN_OFFLINE(1為離線)，見README〈外部執行檔〉
 *
 * @param {Object} [opt={}] 輸入設定物件，undefined或null視為未給；原樣交wsemi之fsEnsureBins之callerOpt，由其一處完成檢測與取鍵：須為一般物件，非一般物件(陣列、字串、class實例等)或不可讀(已撤銷之Proxy、取鍵或取值之存取器拋錯)時reject帶code為E_ARG之Error(invalid opt: must be a readable object，step為argument)，先於任何下載；其自有字串鍵屬性(names、cacheDir、mirror、offline、fetch、onProgress等，存取器以呼叫端之opt為this、每鍵只讀一次；各鍵之檢測由wsemi負責，給了而無效即E_ARG)視同直接給在fsEnsureBins之opt；pkgRoot、floatingManifestUrl、callerOpt、path、fs、crypto、Readable、pipeline、spawn九個鍵不讀其值、不採用(清單之信任錨與Node內建模組之注入鍵，只由本套件決定)，pkgRoot固定為本套件根
 * @returns {Promise} 回傳Promise，resolve回傳{ [檔名]: 絕對路徑 }，reject回傳帶code之Error(E_ARG、E_OFFLINE_MISSING、E_HASH_MISMATCH、E_EXTRACT等)
 * @example
 * import ensureBins from 'w-scan-dep/src/ensureBins.mjs'
 *
 * async function test() {
 *
 *     // 部署前預先取得(連網機器設W_BIN_CACHE=<資料夾>後執行，該資料夾即可作為離線鏡像W_BIN_MIRROR)
 *     let bins = await ensureBins()
 *
 *     console.log('bins', bins)
 *     // bins {
 *     //   'syft.exe': 'D:\\xxx\\node_modules\\w-scan-dep\\bin-cache\\<sha256>\\syft.exe',
 *     //   'grype.exe': '...', 'osv-scanner.exe': '...', 'ex-sbom.exe': '...'
 *     // }
 *
 * }
 * test()
 *     .catch((err) => {
 *         console.log('catch', err)
 *     })
 *
 */
async function ensureBins(opt) {

    // opt 原樣交 callerOpt,由 wsemi 統一檢測與取鍵;pkgRoot 固定為本套件根
    return fsEnsureBins('bin/manifest.json', { pkgRoot, callerOpt: opt })
}

export default ensureBins
