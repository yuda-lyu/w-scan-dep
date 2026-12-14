// 取得本套件之外部執行檔(syft、grype、osv-scanner、ex-sbom):套件端唯一入口,實作為 wsemi 之 fsEnsureBins。
// 規格:外部執行檔之存放下載校驗與離線(制式規格)§6 E2;本套件不另寫下載、快取、鏡像、校驗與解壓。
// opt(dspec〈輸入參數之檢測機制〉§4 V4 丙、V8):本入口轉傳之鍵含下游 fsEnsureBins 之嚴格鍵(cacheDir、mirror、offline、fetch、names 等給了而無效即 E_ARG),
// 屬「有嚴格鍵」之入口:opt 給了而非一般物件或不可讀(已撤銷之 Proxy、判型或列鍵即拋錯)者拒收,先於任何下載;一般物件之 opt 只取其自有屬性轉傳(不展開類別實例之鍵),
// 轉傳之鍵之檢測仍由下游(V8)。floatingManifestUrl 會改變清單之信任錨,不轉傳呼叫端之值亦不讀其值;pkgRoot 固定為本套件根。
import fsEnsureBins from 'wsemi/src/fsEnsureBins.mjs'
import getOptReader from 'wsemi/src/getOptReader.mjs'
import { ROOT } from './config.mjs'

// 套件根(config.mjs 以本檔所在資料夾推得,不依賴工作目錄;src/ 與 dist/ 皆位於套件根之下一層)
const pkgRoot = ROOT

const TAG = 'w-scan-dep ensureBins'

// 不轉傳之鍵
const NOT_FORWARDED = new Set(['floatingManifestUrl', 'pkgRoot'])

// opt 不可讀(非一般物件、已撤銷之 Proxy、判型或列鍵或取描述子拋錯):訊息同 wsemi getOptReader 之 rd.strict(V19,不帶值),帶 code 與 step 同 fsEnsureBins 之引數錯誤
function errOpt() {
    const err = new Error('invalid opt: must be a readable object')
    err.code = 'E_ARG'
    err.step = 'argument'
    return err
}

// 取呼叫端 opt 之自有屬性(不含 NOT_FORWARDED)轉為新物件:逐鍵複製描述子(資料屬性取當下之值,存取器不在此呼叫、交下游讀取時才執行),
// 使每個鍵只由下游讀取一次、讀取拋錯由下游依其鍵之嚴格與否處置;opt 未給(undefined、null)為空物件。
// 存取器仍以呼叫端之 opt 為 this 取值(複製後 this 會變成 fwd,依 this 取他鍵之存取器即讀不到而改變值,如 offline 隨另一鍵而定者失效)
function forwardOpt(rd, opt) {
    const fwd = {}
    if (rd.opt !== 'object') return fwd
    try {
        for (const k of Reflect.ownKeys(opt)) {
            if (typeof k !== 'string' || NOT_FORWARDED.has(k)) continue
            const d = Object.getOwnPropertyDescriptor(opt, k)
            if (d === undefined) continue
            if (d.get !== undefined) {
                const get = d.get
                d.get = () => get.call(opt)
            }
            Object.defineProperty(fwd, k, d)
        }
    }
    catch {
        throw errOpt()
    }
    return fwd
}

/**
 * 取得本套件之外部執行檔syft.exe、grype.exe、osv-scanner.exe、ex-sbom.exe: 首次使用時依bin/manifest.json下載(或自鏡像取得)，以其SHA-256與大小校驗後存於快取，之後自快取取得(亦校驗)
 *
 * 本套件為主幹模式(mode為floating): 先取GitHub主幹(master)之bin/manifest.json，取不到(含離線)時用npm包內之基準清單。各檔來源為廠商發布之版本標籤資產網址，不為releases/latest；更新版本不須發布套件，推送新清單即可(見toolg/genBinManifest.mjs)。
 * 實作為wsemi之fsEnsureBins，規格: 外部執行檔之存放下載校驗與離線(制式規格)§6。環境變數: W_BIN_CACHE(快取改放<W_BIN_CACHE>/w-scan-dep/)、W_BIN_MIRROR(鏡像，結構<鏡像>/w-scan-dep/<sha256>/<檔名>)、W_BIN_OFFLINE(1為離線)，見README〈外部執行檔〉
 *
 * @param {Object} [opt={}] 輸入設定物件，undefined或null視為未給；須為一般物件，非一般物件(陣列、字串、class實例等)或不可讀(已撤銷之Proxy)時reject帶code為E_ARG之Error(invalid opt: must be a readable object)，先於任何下載；只取其自有屬性轉傳wsemi之fsEnsureBins(names、cacheDir、mirror、offline、onProgress等，各鍵之檢測由其負責，給了而無效即E_ARG)，pkgRoot固定為本套件根，floatingManifestUrl不轉傳亦不讀取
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

    // opt 本身之狀態經 getOptReader(只讀自有屬性之單一判準,與 isPlainObj 同):給了而非一般物件或不可讀者拒收(V4 丙,本入口有嚴格鍵)
    const rd = getOptReader(TAG, opt)
    if (rd.opt === 'invalid' || rd.opt === 'unreadable') throw errOpt()

    // pkgRoot 固定為本套件根(forwardOpt 不複製呼叫端之 pkgRoot)
    const fwd = forwardOpt(rd, opt)
    fwd.pkgRoot = pkgRoot

    return fsEnsureBins('bin/manifest.json', fwd)
}

export default ensureBins
