// WScanDep:依賴套件漏洞掃描之函式化入口。
// 傳入 package.json 位置(fpIn)、輸出資料夾(fdOut)。
// (2026-07-23 使用者裁定: 移除 opt.install——一律複製 package.json 至 fdOut/test 全新安裝後掃 test,
//  不複製 lock 由 npm 重新解析產出 package-lock.json; 掃描目標(fdOut/test)與工具夾(fdOut/tools)分離,
//  一併根治「syft 整樹編目把剛下載之掃描工具 exe 一起掃進 SBOM」之自掃污染)
// (2026-10-02 修正: 安裝前先刪除 fdOut/test 內上一次之 package-lock.json 與 node_modules 並回驗,
//  否則重跑時 npm 依舊鎖定檔增量安裝,掃到的是上一次之相依樹)
// (2026-10-03 修正: ex-sbom 改用 fdOut/exsbom-work 內之專用工作目錄、服務埠自 18080 起自動選用並以 PID 確認身分,見 exsbom.mjs;
//  同時掃描多個專案須以不同 fdOut 執行)
// (2026-10-29 外部執行檔改依 bin/manifest.json 經 ensureBins(wsemi fsEnsureBins)取得並校驗,存於快取而非 fdOut/tools;
//  移除 opt.fdTools(改由環境變數 W_BIN_CACHE 指定共用快取),見 README〈外部執行檔〉與〈Breaking changes〉)
// (2026-10-29 修正,見 建議w-scan-dep修正.md(Gitea #24): ex-sbom 之任何失敗只作廢截圖(result.json 之 exsbom.ok/error 標明),
//  syft/grype/osv-scanner 之結果照常寫出;含相依循環之 SBOM 於上傳前剔除構成循環之關係(exsbom.removedRelationships);
//  npm install 加時限(環境變數 W_NPM_INSTALL_TIMEOUT,秒,預設 1200),逾時即結束安裝子行程樹並拋錯)
// (2026-10-30 修正,同上之同類: syft、grype、osv-scanner 亦加單次時限(環境變數 W_SYFT_TIMEOUT 預設 3600 秒、W_GRYPE_TIMEOUT 預設 1800 秒、
//  W_OSV_SCANNER_TIMEOUT 預設 600 秒),逾時即結束該工具之子行程樹並拋含「逾時」與工具名之錯誤;三個工具改為非同步執行,見 proc.mjs)
// (2026-10-30 修正,見 建議w-scan-dep調整.md(Gitea #27): 掃描範圍只算 dependencies——隔離安裝改 npm install --omit=dev,
//  devDependencies 及其所附之執行檔不落地、不入 SBOM;待更新清單(updateList)隨之只剩正式相依樹;result.json 加 scope、result.md 寫明範圍)
// (2026-10-30 run02,同上之同類: 範圍不受呼叫端 npm 設定影響——隔離安裝之子行程環境移除會抵消 --omit=dev 之 npm_config_include／production／dev／also,
//  安裝後驗證隔離資料夾內無 dev 套件,有即拋錯〔fail-closed,不輸出 scope: 'dependencies'〕,見 install.mjs)
// (2026-10-30 修正,主控裁定: 隔離安裝沿用呼叫端專案之倉庫設定——npm 之專案層 .npmrc 取自安裝目錄而讀不到呼叫端專案層者,
//  故於呼叫端專案目錄取 npm 之生效 registry 與 @scope:registry,寫入 fdOut/test/.npmrc;只帶位址,不帶 include 等安裝集合設定與認證值;
//  取得失敗即拋錯,見 npmRegistry.mjs)
// (2026-11-06 修正,使用者裁定: 公開 repo 不得含使用端之專案名、計畫名與業主字樣——報告預設文字改為中立,系統名與套件說明由呼叫端經
//  第三參數 opt.systemName、opt.packageNotes 傳入;第三參數由「一律拒收」改為接受 opt,僅已移除之 opt.fdTools 與非一般物件之 opt 仍 reject,見 scanOpt.mjs 與 README〈報告用語〉)
// (2026-12-02 第 795 項: opt 改經 wsemi getOptReader 讀取(只讀自有屬性、每鍵只取一次);opt 之鍵皆非嚴格鍵,故非一般物件之 opt 視為未給、不再 reject;
//  已移除之 opt.fdTools 給了(非 undefined、null)仍 reject(dspec V6),經 getOptReader 讀;WScanDep.ensureBins(opt) 為有嚴格鍵之轉傳入口,opt 非一般物件即拒收,見 scanOpt.mjs、ensureBins.mjs 與 README〈Breaking changes〉)
// (2026-12-04 第 846 項: 報告日期改取 wsemi nowDay2str(執行主機本地日,年份 4 位補零),自寫之格式化刪除)
// (2026-12-04 第 894 項: 必須之路徑參數 fpIn、fdOut 給了而無效(非字串、空字串、純空白、含 NUL)即 reject,先於任何下載、讀取、刪除與寫入
//  ——原未檢,fdOut 為 '' 即以工作目錄為輸出夾而清除、覆寫其 test/、刪其 pics/;掃描工具之結果檔解析失敗即 reject,不再當成無漏洞,見 scan.mjs)
// (2026-12-30 修正: 上次之結果於掃描開始前即刪除、三個結果檔組好後才依序以原子寫入寫出,見 results.mjs;快取位置之檢查先於取得工具;
//  路徑、opt 與環境變數於呼叫當下即定,見 callEnv.mjs;同一行程內對同一 fdOut 之掃描依序執行)
// (2027-01-02 修正: 來源即輸出資料夾 test 內之 package.json 者拒絕〔原刪其 node_modules、package-lock.json、.npmrc 後就地重裝〕;
//  輸入檢測於排隊之前即開始,無效者不等前次掃描即拒絕;result.json 之 exsbom.components 依套件名、版本排序;ex-sbom 網頁爬取不完整者
//  以 exsbom.incomplete 與報告註記標明)
// 流程:
//   入口) 檢測參數與時限、解析路徑、取環境變數副本;輸入(package.json、來源非 fdOut/test 內之檔、快取根不在 fdOut 之 test、pics、exsbom-work 內)
//         於排隊之前即開始檢測,無效者立即拒絕;同一 fdOut 之前一次掃描未結束者等其結束
//   0) 重做上述輸入檢測(排隊期間檔案可能已變),再經 ensureBins 取得 syft/grype/osv-scanner/ex-sbom(清單為 bin/manifest.json,校驗 SHA-256 與大小;取不到時即中止,不待 npm install 後才發現)
//   0b) 刪除 fdOut 上次之 result.json、result.md、待更新套件.md 與 pics(刪不掉即中止)
//   1) 清除 fdOut/test 上次安裝殘留,複製 package.json,寫入沿用呼叫端專案倉庫位址之 .npmrc,並 npm install --omit=dev(只裝正式相依樹;產出 package-lock.json 與 node_modules;逾時即中止;裝後驗證無 dev 套件,有即中止)
//   2) 以上述工具掃描 fdOut/test
//   3) ex-sbom 各漏洞套件截圖存 fdOut/pics/*.png(失敗時只作廢截圖、刪除 pics,續寫其餘產出)
//   4) 組好三個結果檔之內容:檢測數據 result.json(含截圖相對路徑 ./pics、截圖成敗與原因、結果文字)、md 報告 result.md(圖以相對路徑 ./pics)、連鎖更新清單 待更新套件.md
//   5) 依 待更新套件.md → result.md → result.json 之次序寫出(result.json 存在即代表三檔俱全)
// 回傳 'ok'(截圖失敗時亦同,由 result.json 之 exsbom.ok 辨識)。
import { mkdir, rm } from 'node:fs/promises'
import { basename, dirname, join, resolve } from 'node:path'
import nowDay2str from 'wsemi/src/nowDay2str.mjs'
import chkPath from 'wsemi/src/chkPath.mjs'
import foldFileName from 'wsemi/src/foldFileName.mjs'
import fsIsSameFile from 'wsemi/src/fsIsSameFile.mjs'
import fsRealPath from 'wsemi/src/fsRealPath.mjs'
import pmKeyMutex from 'wsemi/src/pmKeyMutex.mjs'
import cmpComponent from './cmpComponent.mjs'
import { snapshotCallEnv, binCacheRoot } from './callEnv.mjs'
import { resolvePackageJson } from './pkgJsonPath.mjs'
import { clearPrevResults, writeResults } from './results.mjs'
import { resolveLayout, assertToolsOutside } from './layout.mjs'
import { clearNpmState, copyPackageJson, NPM_STATE, npmInstall, npmInstallTimeoutMs } from './install.mjs'
import { npmConfigTimeoutMs, readCallerRegistry, writeRegistryNpmrc, describeRegistry, NPM_CONFIG_TIMEOUT_ENV } from './npmRegistry.mjs'
import ensureBins from './ensureBins.mjs'
import { readToolVersions } from './toolVersions.mjs'
import { runScan, scanTimeoutsMs, SCAN_TIMEOUTS } from './scan.mjs'
import { captureExSbom } from './exsbom.mjs'
import { buildReport } from './report.mjs'
import { computeUpdateList, buildUpdateListMd, npmLsTimeoutMs, NPM_LS_TIMEOUT_ENV } from './updatelist.mjs'
import { SCAN_SCOPE } from './config.mjs'
import { parseWsdOpt } from './scanOpt.mjs'

// 必須之路徑參數(R-PATH-PARAM-01):非空字串且不含 NUL(wsemi chkPath),另拒純空白(resolve 後為工作目錄下名稱為空白之路徑);
// 無效即拋,訊息依 dspec V19(不帶值)
function chkPathParam(v, name) {
    const msg = chkPath(v, name) || (v.trim() === '' ? `invalid ${name}: must be a non-empty string` : '')
    if (msg) throw new Error(msg)
}

// 同一輸出資料夾之掃描依呼叫次序先後執行,不同資料夾互不等候(R-OUT-QUEUE-01)。只及於本行程:跨行程者不支援,見 README〈已知限制〉
const outMutex = pmKeyMutex()

// 輸出資料夾之識別:實體位置(連結、8.3 短名、大小寫不同之寫法皆歸於同一處;尚未存在者取其既存上層之實體位置)。
// 大小寫之折疊取 wsemi foldFileName(逐碼位轉小寫,不依字串位置):整串 toLowerCase 會把詞尾之 Σ 轉為 ς,尚未建立之兩個寫法即得不同之鍵而並行
const outKeyOf = (outDir) => foldFileName(fsRealPath(outDir) ?? outDir)

// 輸入之檢測(R-OUT-QUEUE-01 規則 2:於排隊之前即開始;輪到執行時再做一次,排隊期間檔案可能已變),回傳 package.json 之路徑:
// fpIn 須為 package.json 或含之之資料夾;不可為 <fdOut>/test/package.json(R-PKGJSON-SAME-01:該資料夾為隔離安裝目標,其 node_modules、
// package-lock.json 與 .npmrc 會被刪除改寫,含大小寫、..、連結、8.3 短名之別稱,無法判定是否同一檔者亦拒);快取根不可在 fdOut 之 test、pics、exsbom-work 內
async function checkInputs(fpInAbs, layout, env) {
    const pkgJson = await resolvePackageJson(fpInAbs)
    if (fsIsSameFile(pkgJson, join(layout.testDir, 'package.json'), { whenUnknown: true })) {
        throw new Error(`fpIn 不可為輸出資料夾 test 內之 package.json(該資料夾為隔離安裝目標,其 node_modules、package-lock.json、.npmrc 會被刪除改寫):${pkgJson};請改用他處之 fdOut`)
    }
    assertToolsOutside([binCacheRoot(env)], layout)
    return pkgJson
}

// updateList(含 Map)序列化為純 JSON
function serializeUpdateList(ul) {
    const origins = [...ul.byOrigin.entries()].map(([origin, m]) => ({ origin, items: [...m.values()] }))
    const seen = new Set()
    const cascades = []
    for (const c of ul.cascades) {
        const k = `${c.leaf}|${c.chainStr}`
        if (seen.has(k)) continue
        seen.add(k)
        cascades.push(c)
    }
    return { origins, cascades, untraced: ul.untraced }
}

/**
 * 依賴套件漏洞掃描
 *
 * 經ensureBins取得syft、grype、osv-scanner、ex-sbom(依bin/manifest.json校驗SHA-256與大小，首次使用時下載並存於快取)，掃描指定專案之依賴套件，並將檢測數據、markdown報告、連鎖更新清單與ex-sbom各漏洞套件截圖輸出至指定資料夾，僅支援Windows
 *
 * 報告日期(result.json之date、result.md之掃描日期、待更新套件.md之產生日期)為執行主機本地時區之日曆日'YYYY-MM-DD'(不是UTC日；取自wsemi之nowDay2str)，每次掃描開始時取一次，三處相同
 *
 * 掃描範圍只算dependencies：掃描對象為網頁前後端服務或編譯出之應用程式(app)，只有dependencies所提供者(程式碼，以及這些套件所附之執行檔)會被服務或app實際使用，才算數；devDependencies之開發與建置工具不是服務，也不會包入app執行，不在範圍(其風險應由執行機自行掃描或以防毒軟體處理)。作法為隔離安裝(fdOut/test)只裝正式相依樹(npm install --omit=dev)：devDependencies及其所附之執行檔(如vite帶入之esbuild.exe)不落地、不入SBOM，syft、grype、osv-scanner、ex-sbom與待更新套件清單(updateList)皆只及正式相依樹；同時為正式套件之相依者(如vue為正式套件之對等相依，即使package.json亦列於devDependencies)照收。不提供掃描開發工具之開關。result.json之scope為'dependencies'，result.md亦寫明範圍。此範圍不受呼叫端npm設定影響(隔離安裝之子行程環境移除會使npm裝入dev套件之npm_config_include、npm_config_production、npm_config_dev、npm_config_also，不改呼叫端之process.env)，安裝後若隔離資料夾內仍有dev套件(如使用者層或全域.npmrc設了include=dev)即reject，不輸出result.*。
 *
 * 隔離安裝沿用呼叫端專案之倉庫設定：npm之專案層.npmrc取自安裝目錄(fdOut/test)，讀不到呼叫端專案層之.npmrc，專案方常把registry=只寫在專案層(自有套件只發布於私有倉庫)，隔離安裝若不沿用，會改由使用者層或預設倉庫解析而與專案實際安裝不符。故於呼叫端專案目錄(fpIn所在處)執行npm config list --json取npm之生效值(專案層、使用者層、全域層、環境變數合併後者)，只挑registry與各@scope:registry，寫入fdOut/test/.npmrc(該檔每次執行重寫，未取得任何倉庫設定時刪除)，不改呼叫端之任何設定檔與process.env。只帶倉庫位址：不帶include、production、dev、also、omit等安裝集合設定(掃描範圍仍為dependencies)，不帶認證值(_authToken、_auth、username、_password，網址內嵌之帳密亦去除；認證依主機鍵存於使用者層者npm本來就讀得到)，TLS相關設定(cafile、strict-ssl)與代理設定亦不帶。取得生效設定失敗(逾時、離開碼非0、輸出非JSON、無法啟動)即reject，不改用預設倉庫(以免掃描結果與專案實際安裝不符)，錯誤訊息只寫原因、不含npm之輸出與設定值(成功時log列出沿用之倉庫位址，已去除網址內嵌之帳密)；時限由環境變數W_NPM_CONFIG_TIMEOUT(秒，正數，至多2147483)指定，預設60，值不為正數時於任何下載與寫入前reject。
 *
 * 外部執行檔不含於npm包，快取預設為套件根之bin-cache/，可由環境變數W_BIN_CACHE改位置(多個專案共用同一份)；W_BIN_MIRROR指定離線鏡像，W_BIN_OFFLINE=1時不連網；部署前可預先呼叫WScanDep.ensureBins()，見README〈外部執行檔〉。
 * ex-sbom服務埠自18080起自動選用；同時掃描多個專案須用不同fdOut
 *
 * 路徑參數、opt與環境變數皆於呼叫當下讀取並定案：相對路徑(fpIn、fdOut、W_BIN_CACHE、資料夾型之W_BIN_MIRROR)依呼叫當下之工作目錄解析，呼叫後再改工作目錄或process.env不影響該次掃描(含其所啟動之npm與掃描工具之環境)；例外為截圖用瀏覽器，由w-playwright啟動，其所讀之環境變數(PLAYWRIGHT_BROWSERS_PATH等)依其說明
 * 同一行程內對同一輸出資料夾之多次呼叫依呼叫次序先後執行(以實體位置辨識，寫法不同或經連結指向同一處者亦同)，前一次失敗不影響後一次；不同輸出資料夾互不等候；不同行程同時對同一輸出資料夾掃描者不支援
 * 重跑同一fdOut時，上次之result.json、result.md、待更新套件.md與pics/於參數檢測與掃描工具取得皆通過之後、npm執行之前刪除(只刪此四項，fdOut內之其他檔案不動；刪不掉即reject)，故其後任何步驟失敗時不留下上次之結果；三個檔案之內容全部組好後才依待更新套件.md、result.md、result.json之次序寫出(各以暫存檔改名，不會只寫到一半)，result.json存在即代表三個檔案俱全且屬同一次掃描
 *
 * npm install之時限由環境變數W_NPM_INSTALL_TIMEOUT(秒，正數，至多2147483)指定，預設1200(20分鐘)，逾時即結束整個安裝子行程樹並reject含「逾時」之錯誤；值不為正數時於任何下載與寫入前reject。
 * syft、grype、osv-scanner之單次執行時限各由環境變數W_SYFT_TIMEOUT(預設3600秒)、W_GRYPE_TIMEOUT(預設1800秒，首次執行含下載漏洞資料庫)、W_OSV_SCANNER_TIMEOUT(預設600秒，osv-scanner對markdown與json各跑一次、各自計時)指定(秒，正數，至多2147483)，逾時即結束該工具之整個子行程樹並reject含「逾時」與工具名之錯誤(此時不寫出result.*)；值不為正數時於任何下載與寫入前reject。預設值依實測(1364個元件：syft暖6秒、冷81秒、本機被他程序占滿時519秒；grype冷資料庫86秒；osv-scanner每次3.5秒內)訂定，取實測最大值之5倍以上。
 * 待更新套件清單(updateList)追引入路徑所用之npm ls為非同步：風險套件二個以上時先以npm ls --all一次取回整棵相依樹，取不到或樹中查無之套件才逐套件查詢(每個一次，失敗時重試一次)；單次時限由環境變數W_NPM_LS_TIMEOUT(秒，正數，至多2147483)指定，預設60，逾時即結束該npm ls之子行程樹，逐套件查詢逾時者該套件列於「無法追出引入路徑之套件」(原因為固定詞彙，逾時不重試，不使整體失敗)；值不為正數時於任何下載與寫入前reject。
 *
 * ex-sbom之任何失敗(啟動失敗、截圖期間意外結束、分析SBOM失敗等)只作廢截圖：仍resolve 'ok'並寫出syft、grype、osv-scanner之結果，result.json之exsbom.ok為false、exsbom.error為原因(截圖期間意外結束時附ex-sbom.log之fatal error/panic及其後數行)，並刪除fdOut/pics；呼叫端以exsbom.ok判斷是否採用截圖。
 * ex-sbom v0.2.0對相依關係含循環之SBOM會無限遞迴而結束(npm常見，如es-abstract與string.prototype.trim互相依賴)：本套件上傳前於副本剔除構成循環之關係(syft原檔不動，grype與osv-scanner不受影響)，剔除者列於result.json之exsbom.removedRelationships([{ from, to, relationshipType, spdxElementId, relatedSpdxElement }]，無循環為[]，截圖失敗且尚未算出時為null)。
 *
 * 報告用語由呼叫端傳入(第三參數opt)：公開套件之預設文字不提任何特定系統之名稱與現況，專案自己的用語由呼叫端提供。opt.systemName為報告內文中的系統名，代入result.md〈一、依賴套件掃描技術〉之「進行…之依賴套件掃描」與「使用syft掃描…安裝依賴」兩處，未給或非預期時用中立說法(「進行依賴套件掃描」「使用syft掃描已安裝之依賴」)；opt.packageNotes為套件說明(套件名→{ heading, body })，被工具標注之套件有對應說明時附於result.md結尾，與預設說明(xlsx、vue)合併：套件名相同者覆寫該套件之預設說明，不同者新增於預設說明之後(依物件鍵序)；systemName、heading、body原樣輸出不跳脫(視為呼叫端自己撰寫之報告文字)；預設說明只含通用事實，不含特定系統之現況與規劃。給了而非預期之值(opt.systemName非單行非空白字串、opt.packageNotes非一般物件、說明項缺body、讀取拋錯等)視為未給、改用預設而不報錯，opt.debug為true時另以opt.funLog(未給用console.warn)輸出固定詞彙之警告(不含傳入之值，同一鍵或同一原因每行程一次)；opt經wsemi getOptReader讀取，只讀其自有屬性、每鍵只取一次，opt不為一般物件(字串、陣列、class實例等)或不可讀(已撤銷之Proxy)時視為未給、全取預設；未列於下列之鍵不讀其值、忽略；已移除之opt.fdTools(非undefined、null)給了即於任何下載與寫入前reject(掃描工具位置改以環境變數W_BIN_CACHE指定)。result.json、待更新套件.md與輸出檔名、報告章節結構皆不受影響。
 *
 * 掃描工具grype、osv-scanner以成功之離開碼結束而其結果檔讀不到、解析失敗或不是該工具之結果(grype.json無matches陣列、osv.json無results陣列、report(osv).md為空)者reject含「結果解析失敗」之錯誤，不寫出result.*(不以空清單代替，否則報告呈現無漏洞)；唯一合法之無結果且無輸出檔為osv-scanner兩次皆離開碼128(SBOM無可掃描之套件)
 * 被掃描工具標注而追不出引入路徑之套件(npm ls無有效輸出、回空樹或部分樹、套件名含npm套件名以外之字元，如執行檔或dll內嵌之元件)不略過：列於待更新套件.md之〈無法追出引入路徑之套件〉與result.json之updateList.untraced([{ name, version, ids, cvss, fixed, reason }]，無則[])，reason為固定詞彙；有此類套件時待更新套件.md不寫「本次無需連鎖更新之項目」；仍resolve 'ok'
 *
 * @class
 * @param {String} fpIn 輸入待掃描之package.json檔案路徑字串(檔名於Windows不分大小寫，亦收其8.3短名)，亦可傳入含package.json之資料夾路徑字串；檔案可為唯讀(複本一律可寫，不改動來源檔)；必須參數，非字串、空字串、純空白或含NUL字元即reject 'invalid fpIn: must be a non-empty string'(含NUL為'invalid fpIn: must not contain a NUL character')，先於任何下載、讀取、刪除與寫入
 * @param {String} fdOut 輸入輸出資料夾路徑字串，將產出test/(複製package.json全新安裝正式相依樹〔不含devDependencies〕之掃描目標)、result.json(含範圍欄位scope)、result.md、待更新套件.md與pics/*.png；掃描工具存於快取，不產出於此；必須參數，非字串、空字串、純空白或含NUL字元即reject 'invalid fdOut: must be a non-empty string'(含NUL為'invalid fdOut: must not contain a NUL character')，先於任何下載、讀取、刪除與寫入
 * @param {Object} [opt={}] 輸入選項物件，預設{}；只讀其自有屬性，undefined、null與非一般物件(陣列、字串、class實例、已撤銷之Proxy等)皆視為未給；未列於下列之鍵忽略；已移除之opt.fdTools給了(非undefined、null)即reject(掃描工具位置改以環境變數W_BIN_CACHE指定)
 * @param {String} [opt.systemName=''] 輸入報告內文中的系統名字串(單行非空白字串，去前後空白後代入；含換行、控制字元〔tab除外〕、雙向覆寫與零寬等格式字元者視為未給，字元集合同wsemi maskDiagCtrl)，預設''(用中立說法，不提任何系統名)
 * @param {Object} [opt.packageNotes={}] 輸入套件說明物件，鍵為套件名、值為{ heading, body }，預設{}。body為說明內文(markdown，非空白字串，必給，缺或非預期則該筆忽略)；heading為標題行(單行非空白字串，選給，未給或非預期時覆寫沿用該套件預設標題、新增則為「【套件名 套件說明】」)
 * @param {Boolean} [opt.debug=false] 輸入是否輸出非預期選項之警告布林值，預設false
 * @param {Function} [opt.funLog=null] 輸入警告出口函數(msg, info)，預設null(用console.warn)，僅opt.debug為true時使用
 * @returns {Promise} 回傳Promise，resolve回傳'ok'(截圖失敗時亦同，以result.json之exsbom.ok辨識)，reject回傳錯誤訊息
 * @example
 *
 * import wsd from 'w-scan-dep'
 *
 * async function test() {
 *
 *     let fpIn = './test/prj/package.json'
 *     let fdOut = './test/output'
 *
 *     let r = await wsd(fpIn, fdOut)
 *     console.log(r)
 *     // => 'ok'
 *
 *     // 報告用語由呼叫端傳入(系統名、套件說明):
 *     // let r2 = await wsd(fpIn, fdOut, {
 *     //     systemName: '某系統',
 *     //     packageNotes: { vue: { heading: '【vue 套件/框架說明】', body: '某系統目前使用vue2最新版(2.7.16)…' } },
 *     // })
 *
 *     // 產出於fdOut:
 *     //   result.json 檢測數據(含掃描範圍scope、各工具版本、osv/grype掃描結果、ex-sbom截圖相對路徑與成敗、連鎖更新清單)
 *     //   result.md 掃描報告
 *     //   待更新套件.md 連鎖更新清單
 *     //   pics/*.png ex-sbom拓撲總覽與各漏洞套件截圖(截圖失敗時無)
 *
 *     // 截圖是否成功:
 *     // let j = JSON.parse(fs.readFileSync('./test/output/result.json', 'utf8'))
 *     // if (!j.exsbom.ok) console.log('ex-sbom截圖失敗', j.exsbom.error)
 *
 *     // 部署前預先取得掃描工具(連網機器設W_BIN_CACHE=<資料夾>後執行，該資料夾即可作為離線鏡像W_BIN_MIRROR):
 *     // let bins = await wsd.ensureBins()
 *
 * }
 * test()
 *     .catch((err) => {
 *         console.log(err)
 *     })
 *
 */
async function WScanDep(fpIn, fdOut, opt) {
    // 必須之路徑參數先檢(R-PATH-PARAM-01):無效即 reject,先於任何下載、讀取、刪除與寫入
    chkPathParam(fpIn, 'fpIn')
    chkPathParam(fdOut, 'fdOut')

    // 第三參數 opt(2026-11-06 起接受 systemName、packageNotes、debug、funLog;見 scanOpt.mjs):經 wsemi getOptReader 讀取,先於任何下載與寫入。
    // 各鍵皆為一般之鍵,非預期即改用預設、不拋錯;唯已移除之 opt.fdTools 給了即 reject(dspec V6,指向 W_BIN_CACHE)
    const { systemName, packageNotes } = parseWsdOpt(opt)

    // npm install、npm config、npm ls 與 syft/grype/osv-scanner 之時限先行驗證:格式錯誤於任何下載與寫入前即拋錯
    const installTimeoutMs = npmInstallTimeoutMs()
    const configTimeoutMs = npmConfigTimeoutMs()
    const lsTimeoutMs = npmLsTimeoutMs()
    const scanTimeouts = scanTimeoutsMs()

    // 僅支援 Windows(掃描工具皆為 Windows 執行檔):先於任何下載、讀取、刪除與寫入檢查;預先取得執行檔之 WScanDep.ensureBins 不受此限
    if (process.platform !== 'win32') {
        throw new Error('operating system is not windows')
    }

    // 相對路徑與環境變數於呼叫當下即定(R-ENTRY-SYNC-01):以上與以下皆同步執行,第一個 await 在 scanTo 之內
    const env = snapshotCallEnv()
    const fpInAbs = resolve(fpIn)
    const layout = resolveLayout(fdOut)

    // 輸入檢測於呼叫當下即開始(R-OUT-QUEUE-01 規則 2):無效者立即拒絕,不等前一次掃描。排隊之先後仍依呼叫次序(先入列,輪到時才取該檢測之結果,
    // 不因檢測快慢而插隊);已拒絕者輪到時不做任何事,其拒絕已由回傳之 promise 交給呼叫端
    const checked = checkInputs(fpInAbs, layout, env)
    const queued = outMutex(outKeyOf(layout.outDir), () => checked.then(
        () => scanTo({ fpInAbs, layout, env, systemName, packageNotes, installTimeoutMs, configTimeoutMs, lsTimeoutMs, scanTimeouts }),
        () => {},
    ))
    return checked.then(() => queued)
}

// 一次掃描之全部步驟(參數皆於 WScanDep 入口檢測、解析完畢;此處以下不讀 process.env 與工作目錄)
async function scanTo({ fpInAbs, layout, env, systemName, packageNotes, installTimeoutMs, configTimeoutMs, lsTimeoutMs, scanTimeouts }) {
    const { outDir, testDir, scanDir, picsDir, exsbomDir } = layout
    const log = (m) => console.log(m)
    // 報告日期:執行主機本地之日曆日 'YYYY-MM-DD'(R-DATE-01)
    const date = nowDay2str()

    const pkgJson = await checkInputs(fpInAbs, layout, env)

    log('════════════════════════════════════════════')
    log(' WScanDep 依賴套件漏洞掃描')
    log(`  package.json：${pkgJson}`)
    log(`  輸出資料夾：${outDir}`)
    log(`  掃描目標：${testDir}(複製 package.json 全新安裝)`)
    log(`  掃描範圍：${SCAN_SCOPE}(只裝正式相依樹,不含 devDependencies)`)
    log('════════════════════════════════════════════')

    // 0) 經 ensureBins 取得掃描工具(依 bin/manifest.json 校驗;取不到即中止,不待 npm install 數分鐘後才發現)
    //    快取位置之檢查先於取得(見 checkInputs):位置不當者不下載、不寫入任何檔;取得後再以實際路徑檢查一次
    log('[tools] 取得/檢查掃描工具(bin/manifest.json,校驗 SHA-256 與大小)...')
    const onProgress = (ev) => {
        if (ev.step === 'manifest' && ev.source === 'baseline') log('[tools] 取不到主幹清單,改用套件內基準清單')
        else if (ev.step === 'download') log(`[tools] 下載 ${ev.name}:${ev.url}`)
        else if (ev.step === 'extract') log(`[tools] 解壓 ${ev.name}(${ev.member})`)
    }
    const bins = await ensureBins({ onProgress, env })
    assertToolsOutside(Object.values(bins), layout)
    const tools = await readToolVersions(bins)
    log(`  工具快取：${dirname(dirname(bins['syft.exe']))}`)
    for (const [k, v] of Object.entries(tools)) log(`  ${k} ${v.version}：${v.exePath}`)

    // 上次掃描之結果先刪除(R-RERUN-01):本次於其後任何步驟失敗時,不留下看似有效之舊結果;刪不掉即中止。以上之檢查未通過者不刪
    await clearPrevResults(layout)

    // 呼叫端專案(package.json 所在處)生效之 npm 倉庫設定:隔離安裝讀不到其專案層 .npmrc,須沿用(見 npmRegistry.mjs);
    // 先於建立任何檔案與資料夾取得,失敗即拋錯(不留下 fdOut)
    const callerDir = dirname(pkgJson)
    log(`[npm] 讀取呼叫端專案(${callerDir})生效之倉庫設定(npm config list --json,時限 ${configTimeoutMs / 1000} 秒,環境變數 ${NPM_CONFIG_TIMEOUT_ENV} 可調)...`)
    const registry = await readCallerRegistry(callerDir, { timeoutMs: configTimeoutMs, env })
    if (registry.strippedAuth.length > 0) log(`[npm] 已去除 ${registry.strippedAuth.join('、')} 網址內嵌之帳密(認證值不帶入隔離安裝;認證依主機鍵存於使用者層者 npm 讀得到)`)

    await mkdir(outDir, { recursive: true })

    // 1) 複製 package.json 至 fdOut/test 並全新安裝(不複製 lock, 由 npm 重新解析產出 package-lock.json 與 node_modules)
    await mkdir(testDir, { recursive: true })
    log(`[npm] 清除 test 上次安裝殘留(${NPM_STATE.join('、')})...`)
    await clearNpmState(testDir)
    await copyPackageJson(pkgJson, testDir)
    await writeRegistryNpmrc(testDir, registry.entries)
    log(registry.entries.length > 0
        ? `[npm] 隔離安裝沿用呼叫端專案之倉庫設定(僅位址,不含認證):${describeRegistry(registry.entries)}`
        : '[npm] 呼叫端專案未取得倉庫設定,隔離安裝用 npm 預設')
    log(`[npm] 於 test 全新安裝正式相依樹(npm install --omit=dev,時限 ${installTimeoutMs / 1000} 秒,環境變數 W_NPM_INSTALL_TIMEOUT 可調)...`)
    await npmInstall(testDir, { timeoutMs: installTimeoutMs, env })
    const scanTarget = testDir

    // 2) 掃描
    log(`[scan] 執行 syft / grype / osv-scanner(單次時限 ${Object.entries(scanTimeouts).map(([k, ms]) => `${k} ${ms / 1000} 秒`).join('、')};環境變數 ${Object.values(SCAN_TIMEOUTS).map((v) => v.envName).join('、')} 可調)...`)
    const scan = await runScan(tools, scanTarget, scanDir, log, scanTimeouts, env)

    // 3) ex-sbom 網頁截圖(存 fdOut/pics;ex-sbom 之工作目錄為 fdOut/exsbom-work 下本次專用子夾,結束後刪除)
    //    任何失敗只作廢截圖:刪除 pics(不留上次或本次殘缺之截圖,使 result.* 與 pics 一致),截圖欄位標明失敗與原因,由呼叫端決定是否採用
    log('[ex-sbom] 網頁展示與截圖 ...')
    let exsbom
    try {
        exsbom = { ok: true, error: null, ...await captureExSbom(tools['ex-sbom'].exePath, scan.syft.spdx, picsDir, log, { workRoot: exsbomDir, env }) }
    }
    catch (e) {
        log(`[ex-sbom] 截圖失敗,本次截圖作廢(syft/grype/osv-scanner 之結果照常寫出):${e.message}`)
        try {
            await rm(picsDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 200 })
        }
        catch (er) {
            log(`[ex-sbom] 警告:無法刪除截圖夾 ${picsDir}(${er.code || er.message}),其內截圖非本次結果`)
        }
        exsbom = { ok: false, error: e.message, overviewShot: null, componentShots: [], summary: [], removedRelationships: e.removedRelationships ?? null, incomplete: null }
    }

    // 4) 三個結果檔之內容先全部組好(任一者組不出來即拋錯,不留下部分結果)
    //    檢測數據 result.json(截圖以相對路徑 ./pics)
    const picRel = (abs) => './pics/' + basename(abs)
    log(`[update-list] 以 npm ls 追各風險套件之引入路徑(單次時限 ${lsTimeoutMs / 1000} 秒,環境變數 ${NPM_LS_TIMEOUT_ENV} 可調)...`)
    const updateList = await computeUpdateList(scanTarget, scan, exsbom, log, { timeoutMs: lsTimeoutMs, env })
    const result = {
        date,
        source: pkgJson,
        outputDir: outDir,
        scope: SCAN_SCOPE,
        tools: Object.fromEntries(Object.entries(tools).map(([k, v]) => [k, v.version])),
        osv: { summary: (scan.osv.mdText || '').split('\n').slice(0, 2).join(' ').trim(), markdown: scan.osv.mdText, packages: scan.osv.packages },
        grype: { matches: scan.grype.matches },
        exsbom: {
            ok: exsbom.ok,
            error: exsbom.error,
            overview: exsbom.overviewShot ? picRel(exsbom.overviewShot) : null,
            components: (exsbom.componentShots || []).map((c) => ({
                name: c.name, version: c.version, ids: c.ids, image: picRel(c.shot),
            })).sort(cmpComponent),
            levelSummary: exsbom.summary,
            removedRelationships: exsbom.removedRelationships,
            // 網頁爬取不完整之原因(清單可能不全);[] 為完整,截圖失敗者 null(無清單)
            incomplete: exsbom.incomplete,
        },
        updateList: serializeUpdateList(updateList),
    }
    const json = JSON.stringify(result, null, 2)
    //    md 報告 result.md(圖以相對路徑 ./pics)
    const report = buildReport({ target: pkgJson, toolVersions: tools, scan, exsbom, date, picsPrefix: './pics/', systemName, packageNotes })
    //    連鎖更新清單 待更新套件.md
    const update = buildUpdateListMd({ target: pkgJson, date, updateList, exsbomFailed: !exsbom.ok, exsbomIncomplete: (exsbom.incomplete || []).length > 0 })

    // 5) 寫出(result.json 最後寫)
    const fps = writeResults(outDir, { json, report, update })

    log('════════════════════════════════════════════')
    log(' 完成!')
    log(`  ${fps.json}`)
    log(`  ${fps.report}`)
    log(`  ${fps.update}`)
    if (exsbom.ok) log(`  ${picsDir}(${(exsbom.componentShots || []).length + 1} 張截圖)`)
    else log('  ex-sbom 截圖失敗,無截圖(原因見 result.json 之 exsbom.error)')
    log('════════════════════════════════════════════')
    return 'ok'
}

// ensureBins 以靜態屬性提供(不另加具名匯出,使 UMD 打包後 default 匯出形態不變):供部署前預先取得掃描工具,見 README〈外部執行檔〉
WScanDep.ensureBins = ensureBins

export default WScanDep
