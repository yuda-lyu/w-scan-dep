# w-scan-dep
A scanner for dependencies in nodejs.

![language](https://img.shields.io/badge/language-JavaScript-orange.svg) 
[![npm version](http://img.shields.io/npm/v/w-scan-dep.svg?style=flat)](https://npmjs.org/package/w-scan-dep) 
[![license](https://img.shields.io/npm/l/w-scan-dep.svg?style=flat)](https://npmjs.org/package/w-scan-dep) 
[![npm download](https://img.shields.io/npm/dt/w-scan-dep.svg)](https://npmjs.org/package/w-scan-dep) 
[![npm download](https://img.shields.io/npm/dm/w-scan-dep.svg)](https://npmjs.org/package/w-scan-dep) 
[![jsdelivr download](https://img.shields.io/jsdelivr/npm/hm/w-scan-dep.svg)](https://www.jsdelivr.com/package/npm/w-scan-dep)

## 定位

以syft與grype等掃描依賴套件漏洞之工具

## 何時用 / 不適用

- 適用:掃描 Node.js 專案 `package.json` 之正式相依(`dependencies`)有哪些已知漏洞,產出 `result.json` 與 `result.md`
- 適用:需要連鎖更新清單(`待更新套件.md`):依引入路徑列出各漏洞套件須由哪一層(自有套件 `wsemi`、`w-*` 或本專案)更新其依賴;`vue`、`xlsx` 屬已知案例不列
- 適用:報告需附相依拓撲與各漏洞套件之截圖(`pics/*.png`)
- 不適用:掃描原始碼本身之弱點或密鑰外洩,請用 w-scan-vulnerability
- 不適用:掃描 `devDependencies` 之開發與建置工具(掃描範圍固定為 `dependencies`)
- 不適用:Windows 以外之作業系統

## API 一覽
<!-- wpt:api:start files=WScanDep.mjs,ensureBins.mjs -->

| 名稱 | 參數 | 說明 |
| --- | --- | --- |
| WScanDep | fpIn, fdOut, [opt], [opt.systemName], [opt.packageNotes], [opt.debug], [opt.funLog] | 依賴套件漏洞掃描 |
| ensureBins | [opt] | 取得本套件之外部執行檔syft.exe、grype.exe、osv-scanner.exe、ex-sbom.exe: 首次使用時依bin/manifest.json下載(或自鏡像取得)，以其SHA-256與大小校驗後存於快取，之後自快取取得(亦校驗) |

<!-- wpt:api:end -->

## Installation

### Using npm(ES6 module):
```alias
npm i w-scan-dep
```

#### Example for collection
> **Link:** [[dev source code](https://github.com/yuda-lyu/w-scan-dep/blob/master/g.mjs)]
```alias
import wsd from 'w-scan-dep'

async function test() {

    let fpIn = './test/prj/package.json'
    let fdOut = './test/output'

    let r = await wsd(fpIn, fdOut)
    console.log(r)
    // => 'ok'

    // 產出於fdOut:
    //   result.json 檢測數據(含掃描範圍scope、各工具版本、osv/grype掃描結果、ex-sbom截圖相對路徑與成敗、連鎖更新清單)
    //   result.md 掃描報告
    //   待更新套件.md 連鎖更新清單
    //   pics/*.png ex-sbom拓撲總覽與各漏洞套件截圖(截圖失敗時無)

    // 截圖是否成功(截圖失敗時仍回傳'ok'):
    // let j = JSON.parse(fs.readFileSync(`${fdOut}/result.json`, 'utf8'))
    // if (!j.exsbom.ok) console.log('ex-sbom截圖失敗', j.exsbom.error)

}
test()
    .catch((err) => {
        console.log(err)
    })
```

> 掃描範圍：**只掃 `dependencies`**。本套件掃描之對象是網頁前後端服務或編譯出之應用程式(app)，只有 `dependencies` 所提供者(程式碼，以及這些套件所附之執行檔，如 `sharp` 之 libvips dll、`ssh2` 之 `util/pagent.exe`)會被服務或 app 實際使用，才算數；`devDependencies` 之開發與建置工具(如 vite 帶入之 `esbuild.exe`)不是系統前後端服務，也不會包入 app 執行，不構成服務之威脅，納入只會混入不相干之標註，故不在範圍(其風險應由執行機自行掃描或以防毒軟體處理)。作法：隔離安裝(`fdOut/test`)只裝正式相依樹(`npm install --omit=dev`)，syft 之各編目器(含不分正式或開發之 PE／Go binary 編目器)因而一致；同時為正式套件之相依者照收(例如 `vue` 為正式套件 `vue-router` 之對等相依，即使 `package.json` 亦列於 `devDependencies`，仍會被安裝與掃描)。`待更新套件.md` 與 `result.json` 之 `updateList` 取自同一份只含正式相依樹之安裝，引入路徑亦只含正式相依樹。`result.json` 之頂層欄位 `scope` 為 `'dependencies'`，`result.md` 之〈掃描資訊〉與 `待更新套件.md` 亦寫明範圍，供呼叫端之報告引用。此範圍不受呼叫端 npm 設定影響，裝入 dev 套件即拋錯：隔離安裝之子行程環境會移除使 npm 裝入 dev 套件之 `npm_config_include`、`npm_config_production`、`npm_config_dev`、`npm_config_also`(只動子行程之環境副本，不改呼叫端之 `process.env`)，安裝後再驗證隔離資料夾內無 dev 套件，有即拋錯而不輸出 `scope: 'dependencies'`。不提供掃描開發工具之開關。

> ex-sbom 截圖失敗：ex-sbom 之任何失敗(啟動失敗、截圖期間意外結束、分析 SBOM 失敗等)只作廢截圖，`WScanDep` 仍回傳 `'ok'` 並寫出 syft、grype、osv-scanner 之結果；`result.json` 之 `exsbom.ok` 為 `false`、`exsbom.error` 為原因(截圖期間意外結束時附 `ex-sbom.log` 中 `fatal error`／`panic` 及其後數行，總長至多約 1500 字)，`fdOut/pics` 刪除，`result.md` 註明「ex-sbom 截圖失敗」並附原因與摘錄，`待更新套件.md` 註明未納入 ex-sbom 之判定。是否採用無截圖之結果由呼叫端決定。

> ex-sbom 網頁爬取不完整：漏洞套件清單與截圖自 ex-sbom 網頁逐一取得。有「顯示所有」按鈕點了仍在(該層排在後面之套件未展開)或有漏洞卡片讀不到套件名(未截圖)時，清單與截圖可能不全；已取得者照常寫出(`exsbom.ok` 仍為 `true`)，`result.json` 之 `exsbom.incomplete` 列出原因 `[{ reason, count }]`(`reason` 為 `'expand-failed'`(仍未展開之按鈕數)或 `'unnamed-card'`(未截圖之卡片數))，完整者為 `[]`，截圖失敗者(`ok` 為 `false`)為 `null`；`result.md` 之 ex-sbom 段與 `待更新套件.md` 亦附註。`exsbom.components` 依套件名(碼元次序)、版本(含三段版本號者依數值)排序，次序與網頁卡片之排列及執行主機之語系無關。

> ex-sbom v0.2.0 之限制與本套件之處置：ex-sbom 計算相依層級(上游 `internal/service/sbom/spdx_sbom.go` 之 `getSpdxDependencyDepthMap`)時不記錄已走過之節點，SBOM 之相依關係含循環(npm 常見，如 `es-abstract` 與 `string.prototype.trim` 互相依賴)即無限遞迴，以 `fatal error: stack overflow` 結束。本套件於交給 ex-sbom 前，在 SBOM 之副本中剔除構成循環之關係(依 ex-sbom 之建圖以深度優先找出回邊；syft 原檔不動，grype 與 osv-scanner 不受影響，只影響拓撲截圖之層級)，剔除者列於 `result.json` 之 `exsbom.removedRelationships`(`[{ from, to, relationshipType, spdxElementId, relatedSpdxElement }]`，表示原 SBOM 中「from relationshipType to」之關係；無循環為 `[]`，截圖失敗且尚未算出時為 `null`)，`result.md` 亦附註。此缺陷不向上游回報，由本套件繞過。

> npm install 時限：全新安裝相依之 `npm install` 預設 20 分鐘未完成即結束整個安裝子行程樹並 reject(訊息含「npm install 逾時」)；以環境變數 `W_NPM_INSTALL_TIMEOUT=<秒>` 調整(正數，可含小數，至多 2147483；值不合法時於任何下載與寫入前 reject)。

> 隔離安裝沿用呼叫端專案之倉庫設定：隔離安裝只把 `package.json` 複製到 `fdOut/test` 再 `npm install`，而 npm 之專案層 `.npmrc` 取自安裝目錄，讀不到呼叫端專案層之 `.npmrc`；自有套件只發布於私有倉庫、專案方常把 `registry=` 只寫在專案層時，隔離安裝會改由使用者層或預設倉庫解析，自有套件拿到舊版或 `ETARGET`，掃描結果與專案實際安裝不符。故 `WScanDep` 於**呼叫端專案目錄**(`fpIn` 所在處)執行 `npm config list --json`，取 npm 之生效 `registry` 與各 `@scope:registry`(專案層、使用者層、全域層、環境變數合併後者)，寫入 `fdOut/test/.npmrc`(每次執行重寫；不改呼叫端之任何設定檔與 `process.env`)。**只帶倉庫位址**：不帶 `include`、`production`、`dev`、`also`、`omit` 等安裝集合設定(掃描範圍仍為 `dependencies`，上述保護不變)，不帶認證值(`_authToken`、`_auth`、`username`、`_password`；認證依主機鍵存於使用者層者，npm 本來就讀得到)，`cafile`、`strict-ssl`、代理等亦不帶。取得生效設定失敗(`npm config list` 逾時、離開碼非 0、輸出非 JSON、無法啟動)即 reject、不退回預設倉庫(以免掃描結果與專案實際安裝不符)，錯誤訊息只寫原因、不含 npm 之輸出與設定值(成功時 log 列出沿用之倉庫位址，已去除網址內嵌之帳密)；時限預設 60 秒，以環境變數 `W_NPM_CONFIG_TIMEOUT=<秒>` 調整(正數，可含小數，至多 2147483；值不合法時於任何下載與寫入前 reject)。**限制**：registry 網址內嵌帳密(`http://user:pass@host/`)時 npm 視為受保護而不列出，`WScanDep` 無從得知位址而 reject(請改以 `//主機/:_authToken` 等依主機鍵設定認證)；內嵌帳密之 `@scope:registry` 亦被 npm 隱藏而無法辨識，不會被沿用。

> 掃描工具時限：syft、grype、osv-scanner 亦各有**單次執行**之時限，逾時即結束該工具之整個子行程樹並 reject(訊息含「逾時」與工具名，如 `syft 逾時(超過 10 分鐘未完成),已結束 syft 子行程樹(已脫離父子鏈之行程不在內);可設環境變數 W_SYFT_TIMEOUT(秒)調整時限`；此時不寫出 `result.json`、`result.md`，其後之工具不啟動)。「子行程樹」指結束當下仍以父子關係相連之行程(`taskkill /T` 之涵蓋範圍)：中間之父行程已先結束者，其下之子孫已脫離父子鏈、追不到，故訊息不宣稱它們已結束；逾時(含殺樹未確認成功)後本套件一律放開子行程之輸出管道與句柄，呼叫端行程不因這些仍存活之行程而無法結束(npm install、`npm ls`、`npm config` 之時限同此)。以環境變數各自調整(秒，正數，可含小數，至多 2147483；值不合法時於任何下載與寫入前 reject，訊息只帶變數名與範圍、不回顯其值)：
>
> | 工具 | 環境變數 | 預設 | 備註 |
> |---|---|---|---|
> | syft | `W_SYFT_TIMEOUT` | 3600 秒(60 分鐘) | 實測 1364 個元件之專案：暖 6 秒、冷(剛安裝之檔案)81 秒；本機被他程序占滿(CPU 88%)時曾達 519 秒，故預設取寬 |
> | grype | `W_GRYPE_TIMEOUT` | 1800 秒(30 分鐘) | 首次執行須下載漏洞資料庫，實測冷資料庫 86 秒、其後約 3 秒；網路慢時請調高 |
> | osv-scanner | `W_OSV_SCANNER_TIMEOUT` | 600 秒(10 分鐘) | 對 markdown 與 json 各跑一次，各自計時；實測每次 3.5 秒內(需連 osv.dev) |

> 路徑參數與掃描結果之判定：`fpIn`、`fdOut` 須為非空字串、非純空白、不含 NUL，否則於任何下載、讀取、刪除與寫入前 reject(`invalid fpIn: …`／`invalid fdOut: …`)。grype、osv-scanner 以成功之離開碼結束而結果檔讀不到或無法解析時 reject(訊息含「結果解析失敗」)、不寫出 `result.*`，不會以空清單呈現為無漏洞；osv-scanner 兩次皆離開碼 128(SBOM 無可掃描之套件、無輸出檔)為合法之無結果。`fpIn` 為 `package.json` 檔或含該檔之資料夾；Windows 之檔名不分大小寫，故 `PACKAGE.JSON` 等寫法與其 8.3 短名(如 `PACKAG~1.JSO`)亦收。來源檔可為唯讀：`fdOut/test` 內之複本一律可寫，來源檔之內容與屬性皆不改動。來源檔不可就是 `<fdOut>/test/package.json`(該資料夾為隔離安裝目標，其 `node_modules`、`package-lock.json` 與 `.npmrc` 會被刪除改寫)：以大小寫不同、`..`、目錄連接點、硬連結或 8.3 短名指向同一檔者亦同，無法判定是否同一檔者亦拒，於任何下載、刪除與寫入前 reject。上述輸入檢測(含快取位置)於呼叫當下即開始，不等同一 `fdOut` 之前一次掃描，無效者立即 reject。

> 呼叫當下定案：路徑參數、`opt` 與環境變數皆於呼叫 `WScanDep` 當下讀畢，相對路徑(`fpIn`、`fdOut`、`W_BIN_CACHE`、資料夾型之 `W_BIN_MIRROR`)依當下之工作目錄解析；呼叫後再改 `process.env` 或工作目錄，不影響該次掃描(含其所啟動之 npm 與掃描工具之環境)。例外：截圖用瀏覽器由 `w-playwright` 啟動，其所讀之環境變數(`PLAYWRIGHT_BROWSERS_PATH` 等)依其說明，不在此列。

> 輸出資料夾 `fdOut` 須為本工具專用之資料夾：本套件於其下以固定名稱建立、覆寫與刪除項目(`test/`、`scan/`、`pics/`、`exsbom-work/`、`result.json`、`result.md`、`待更新套件.md`)，其中 `test/` 之 `package.json`、`.npmrc` 會覆寫，`package-lock.json` 與 `node_modules` 會刪除後重裝，`scan/` 之上次掃描輸出會刪除。**本套件不檢查這些元件是否為連結**：`test`、`scan`、`exsbom-work` 若被預先置為目錄連接點(junction)或符號連結，上述寫入與刪除作用於連結目標下之同名項目(`pics` 為連結時只移除連結本身，目標不動)。`fdOut` 由呼叫端選定，請勿指向他人可寫入之位置，或在其下放置不信任之連結。

> 重跑同一 `fdOut`：上次之 `result.json`、`result.md`、`待更新套件.md` 與 `pics/` 於參數檢測與掃描工具取得皆通過之後、執行 npm 之前刪除(只刪此四項，`fdOut` 內使用者自放之其他檔案不動)；任一項刪不掉(如檔案正被編輯器開啟)即 reject `清除上次掃描結果失敗:…`。故其後任何步驟失敗時，`fdOut` 內不留下上次之結果。三個檔案之內容全部組好後才依 `待更新套件.md` → `result.md` → `result.json` 之次序寫出(各先寫暫存檔再改名，不會只寫到一半)，**`result.json` 存在即代表三個檔案俱全，且屬同一次掃描**。參數檢測或工具取得未通過而 reject 者，上次之結果維持原狀。需保留歷次結果者，請每次用不同之 `fdOut` 或自行另存。

> 追不出引入路徑之套件：被標注而追不出引入路徑者(`npm ls` 失敗或查無，含非 npm 之元件)列於 `待更新套件.md` 之〈無法追出引入路徑之套件〉與 `result.json` 之 `updateList.untraced`，須人工確認；清單有此節時不代表其餘漏洞無需處理。

> 引入路徑查詢之時限：產生 `待更新套件.md` 時，被標注而可查詢之套件二個以上者先跑一次 `npm ls --all --json` 取回整棵相依樹、於記憶體追各套件之路徑；取不到(逾時、輸出不是 JSON)或樹中查無之套件才逐一跑 `npm ls <套件名> --json`(只有一個時直接逐套件查詢)，結果與原因同逐套件查詢。皆非同步、不阻塞事件迴圈，**單次**預設 60 秒未完成即結束該 `npm ls` 之整個子行程樹；逐套件查詢逾時者該套件列入〈無法追出引入路徑之套件〉(原因為固定詞彙 `npm ls 逾時未完成（可設環境變數 W_NPM_LS_TIMEOUT 調整時限）`)，日誌記兩行(第一行取自 `runTool` 之逾時訊息：寫明單次時限、子行程樹是否確認已結束——殺樹未確認成功時如實寫出 `taskkill` 離開碼〔`taskkill` 本身逾時或無法啟動時為 `null`〕，不聲稱已結束——與可設之環境變數；第二行記該套件追不出引入路徑與上列原因；不重試)，不中止整個掃描、不影響其餘套件與結果檔之順序；以環境變數 `W_NPM_LS_TIMEOUT=<秒>` 調整(正數，可含小數，至多 2147483；值不合法時於任何下載與寫入前 reject，同 `W_NPM_CONFIG_TIMEOUT`)。`npm ls` 失敗時寫入日誌之 stderr 片段(超過 120 個字元〔code point〕者截斷並另接 `...`，最長 123)先單行化(控制字元換成 `?`)並遮罩憑證樣式(網址帳密、`token=` 類鍵值對、Bearer；經 wsemi `maskDiagText`)。套件名含 npm 套件名以外之字元者不執行 `npm ls`(命令注入之防護不變，直接列入無法追出者)。

> 服務埠：ex-sbom 自 18080 起自動選用 18080～18180 中第一個可用之埠，不需關閉占用 8080 之程式。同時掃描多個專案時，須用不同之 `fdOut`；同一 node 程序內對同一 `fdOut` 之多次呼叫自動依呼叫次序先後執行(見〈已知限制〉)。就緒須確認「該埠之監聽者恰為本次啟動之 ex-sbom」(只認頁面標題會連到同埠並存之他服務)，確認經 `wsemi` 之 `execProcessPortPids`(同步模式；Windows 為 `netstat` 與 `Get-NetTCPConnection` 取聯集)，每次約 1 秒；查詢本身失敗時不當成「沒人占用」，而是中止啟動(ex-sbom 之失敗只作廢截圖，見下)。

> Windows 防火牆：ex-sbom 執行時監聽全部網路介面，防火牆對每個新的執行檔路徑會詢問一次是否允許存取(改埠不會再詢問)。選「取消」即可，掃描只經本機連線、不受影響；選「允許」則掃描期間 ex-sbom 對網路開放。執行檔存於快取(見下節)，路徑隨 ex-sbom 版本(SHA-256)而定，同一版本只在第一次詢問；多個專案共用同一快取(`W_BIN_CACHE`)時亦只問一次。

> 僅支援 Windows：掃描工具（syft / grype / osv-scanner / ex-sbom）為 Windows 版執行檔。其他作業系統可安裝與 `import`，執行掃描時以 `operating system is not windows` 拒絕，不下載工具、不更動 `fdOut`。

## 用法


前置條件:Windows、可連網;首次執行會取得 syft、grype、osv-scanner、ex-sbom(合計約 170 MB,見〈外部執行檔〉),截圖另需先以 w-playwright 取得無頭瀏覽器(見〈截圖用瀏覽器(w-playwright)〉).改寫自上方 Installation 之範例:

```js
import wsd from 'w-scan-dep'

async function test() {

    //掃描該package.json之正式相依(dependencies), 結果寫入第2參數之資料夾
    let r = await wsd('./test/prj/package.json', './test/output')
    console.log(r) //=> 'ok'

}
test()
    .catch((err) => {
        console.log(err)
    })
```

## 報告用語(系統名與套件說明)

本套件為公開套件，`result.md` 之預設文字**不提任何特定系統之名稱與現況**；專案自己的用語(系統名、各套件之補充說明)由呼叫端以第三參數 `opt` 傳入：

```js
import wsd from 'w-scan-dep'

let r = await wsd(fpIn, fdOut, {
    systemName: '某系統',
    packageNotes: {
        semver: { heading: '【semver 套件說明】', body: '某系統之 semver 說明…' },
    },
})
```

| 選項 | 型別 | 預設 | 說明 |
|---|---|---|---|
| `systemName` | 字串(單行、非空白) | `''` | 報告內文中的系統名，前後空白去除後代入〈一、依賴套件掃描技術〉之兩處(下表)。未給或非預期時用中立說法，不提任何系統名 |
| `packageNotes` | 物件：套件名 → `{ heading, body }` | `{}` | 套件說明。被 osv-scanner、grype 或 ex-sbom 任一標注之套件有對應說明時，附於 `result.md` 結尾。`body` 必給(markdown，非空白字串；缺或非預期則該筆忽略)；`heading` 選給(單行非空白字串)，未給時覆寫沿用該套件之預設標題、新增則為「【套件名 套件說明】」。與預設說明合併：套件名相同者**覆寫**該套件之預設說明(位置不變)，不同者**新增**於預設說明之後(新增者之先後依 JavaScript 物件之鍵序，整數形式之套件名會排在前面) |
| `debug` | 布林 | `false` | `true`(須恰為布林 `true`)時，上列選項(含 `funLog`)給了而非預期或讀取拋錯者另輸出警告(固定詞彙、不含傳入之值與套件名；同一則訊息之同一原因每行程一次) |
| `funLog` | 函數 `(msg, info)` | `null` | `debug` 為 `true` 時之警告出口；未給用 `console.warn`。`info` 為 `{ fn: 'w-scan-dep WScanDep', reason, key }`：`reason` 為 `'invalid'`(值非預期)、`'unreadable'`(讀取拋錯，含說明項本身與其 `heading`、`body`)或 `'unknown'`(有未列於本表之鍵)，`key` 為選項名(如 `'systemName'`；說明項之警告為 `'packageNotes'`，未列之鍵為 `'*'`，不列出鍵名) |

`systemName` 代入之位置(其餘文字不受影響)：

| 位置 | 未給(中立說法) | 給了 `systemName: '某系統'` |
|---|---|---|
| 〈一、依賴套件掃描技術〉首句 | `基於「SBOM 開源工具使用說明」所提及之工具進行依賴套件掃描：` | `基於「SBOM 開源工具使用說明」所提及之工具進行某系統之依賴套件掃描：` |
| 〈一、依賴套件掃描技術〉第 1 點 | `1. 使用 syft 掃描已安裝之依賴` | `1. 使用 syft 掃描某系統安裝依賴` |

`systemName`、`heading`、`body` 原樣輸出，**不跳脫** markdown 或 HTML(視為呼叫端自己撰寫之報告文字；`result.md` 若以網頁渲染，請勿放入不可信之內容)；「單行」指不含換行及其他控制字元(tab 除外)——判定同 wsemi 之 `maskDiagCtrl`，即 Unicode 之 Cc(含 C1，U+0080～U+009F)、Cf(格式字元：雙向控制 U+202A～U+202E、U+2066～U+2069、U+200E、U+200F、U+061C，零寬字元 U+200B～U+200D、U+2060、U+FEFF，軟連字號 U+00AD 等)、Zl(U+2028)、Zp(U+2029)類字元一律不收，含任一者視為「非預期」(`systemName` 視為未給、`heading` 該筆之標題視為未給)，不拋錯；系統名會寫入報告與日誌，這些字元可使顯示之文字與實際內容不同。含零寬連字(U+200D)之 emoji 序列亦屬 Cf 而不收。`body` 之空白與換行逐字保留(行尾兩個空白之換行、程式碼區塊內之連續空行等)；報告輸出前把連續 3 個以上之換行壓為 2 個，只及於本套件自己組出之部分，不及於 `body`。

預設之套件說明只含通用事實：`xlsx`(SheetJS 之現況與 osv-scanner 誤報之原因)、`vue`(Vue2 已知漏洞表：ReDoS、XSS via prototype pollution 之 CVSS、觸發條件與情境)。特定系統目前用哪個版本、何時升版等**現況與規劃不在預設內**，需要時由呼叫端以 `packageNotes` 提供。

輸入檢測(依 dspec〈輸入參數之檢測機制〉)：`opt` 經 wsemi `getOptReader` 讀取，對任何 `opt` 皆不 reject。`opt` 可省略(`undefined`、`null` 視為未給)；`opt` 不是一般物件(字串、陣列、`Date`、`Map`、class 實例等)或不可讀(已撤銷之 Proxy)時亦視為未給、全取預設(上表各選項皆為報告用語與警告出口，無決定寫入目標或安全之選項，故不拒收)。只讀 `opt` 之自有屬性(不讀繼承之鍵；以 Proxy 傳入者經描述子取值，`get` 陷阱不被諮詢)，每個選項只取一次；其各選項給了而非預期或讀取拋錯者(如 `systemName` 非字串或含換行、`packageNotes` 非一般物件、說明項缺 `body`)視為未給、改用預設，不報錯(`debug: true` 時警告)；未列於上表之鍵不讀其值、忽略。唯已移除之 `opt.fdTools`：給了(非 `undefined`、`null`，或讀取拋錯)即於任何下載與寫入前 reject `invalid opt.fdTools: removed, use env W_BIN_CACHE (see README 外部執行檔)`(`opt` 為非一般物件時其鍵一概不讀，不拒)。「一般物件」(`opt` 本身、`packageNotes` 與其各說明項)以 wsemi 之單一判定(`opt` 本身由 `getOptReader`、其餘由 `isPlainObj`，判準相同)：原型為 `Object.prototype` 或 `null`(含他 realm 之原生 `Object` 原型)；不讀 `Symbol.toStringTag`，故以該標籤偽稱他種類之一般物件、模組命名空間物件、`arguments` 物件皆為一般物件，原型為其他物件者(含原型為無原型之物件)則否。`result.json`、`待更新套件.md`、輸出檔名與 `result.md` 之章節結構皆不受這些選項影響。

### 還原成升版前那份報告之措辭

升版前之預設文字內含使用端之系統名與 vue 之使用現況與升版規劃。使用端要還原成原本那份報告之措辭，把自己的用語以選項傳入即可(下例以「某系統」代稱，請代入自己的系統名；範例內出現系統名的兩處不必相同，可依自己原本的用語分別寫)：

<!-- restore-example:start -->
```js
const opt = {
    systemName: '某系統',
    packageNotes: {
        vue: {
            heading: '【vue 套件/框架說明】',
            body: [
                '目前某系統都使用 vue（2.7.16），此為 vue2 最新版。其被提報之漏洞主要是中低風險漏洞，詳情如下表 1：',
                '',
                '表 1 Vue2 已知漏洞',
                '',
                '| 漏洞 | 觸發條件 | 情境 |',
                '| --- | --- | --- |',
                '| **ReDoS**<br>CVSS：3.7（Low） | 攻擊者需能注入惡意 Vue 模板 | **幾乎不受影響**：模板是開發者寫的，使用者無法控制 |',
                '| **XSS via prototype pollution**<br>CVSS：4.2（Medium） | 需先有 prototype pollution 入口 | **風險低**：除非其他依賴有 prototype pollution 漏洞可串聯 |',
                '',
                '若欲修復此 2 漏洞，仍須待之後進行大規模之底層重構，才有辦法讓某系統由 vue2 升 vue3 版。',
            ].join('\n'),
        },
    },
}
let r = await wsd(fpIn, fdOut, opt)
```
<!-- restore-example:end -->

`xlsx` 之預設說明未變，不必傳入。`test/unit-readmeRestore.test.mjs` 會取出上列範例，以中立假名代換「某系統」後逐字比對修前產出之 golden(`test/fixtures/report-restored-*.golden.md`)，確保範例可行。

## 外部執行檔

本套件執行時需要下列外部執行檔，不含於 npm 包，皆為廠商於其 GitHub Releases 發布之 Windows 版：

| 檔名 | 用途 | 來源 |
|---|---|---|
| syft.exe | 產生 SBOM | https://github.com/anchore/syft |
| grype.exe | 依 SBOM 掃描漏洞 | https://github.com/anchore/grype |
| osv-scanner.exe | 依 SBOM 掃描漏洞 | https://github.com/google/osv-scanner |
| ex-sbom.exe | 拓撲網頁與各漏洞套件截圖 | https://github.com/nics-tw/ex-sbom |

- 首次執行掃描時自動下載(或預先呼叫 `wsd.ensureBins()`)，以清單 `bin/manifest.json` 所載之 SHA-256 與大小校驗後存於 `<套件根>/bin-cache/`；之後自快取取得(亦校驗)。安裝時不下載。
- **主幹模式**：掃描工具須保持新版，故清單放於本 repo 主幹(`https://raw.githubusercontent.com/yuda-lyu/w-scan-dep/master/bin/manifest.json`)，執行時取最新清單，更新版本不須重新發布套件；取不到主幹清單(含離線)時用 npm 包內之基準清單。清單中每個檔為廠商發布之**版本標籤**資產網址(`/releases/download/<tag>/…`，非 `releases/latest`)，壓縮檔與解出之執行檔各記 SHA-256 與大小，`note` 寫明核對所依之廠商 checksums。
- 環境變數：
  - `W_BIN_CACHE=<資料夾>`：快取改放 `<資料夾>/w-scan-dep/`(套件所在之 `node_modules` 唯讀時使用，多個專案可共用同一資料夾；原 `opt.fdTools` 由此取代)。
  - `W_BIN_MIRROR=<資料夾或 http(s) 網址>`：內網鏡像，先找鏡像再連 GitHub；結構為 `<鏡像>/w-scan-dep/<sha256>/<檔名>`。鏡像之檔同樣以清單校驗，不符即不用。
  - `W_BIN_OFFLINE=1`：不連 GitHub，只用快取與鏡像（鏡像為網址時仍會連到該鏡像）(清單用 npm 包內之基準清單)；缺檔時拋出 `E_OFFLINE_MISSING`，錯誤訊息只列缺哪些檔之檔名與準備方法(不帶 sha256 與路徑)，各缺檔之 sha256、大小與應放之位置(`cachePath` 為快取內之路徑、設了鏡像時 `mirrorPath` 為鏡像內之路徑)、來源網址在錯誤物件之 `err.missing[]`，讀取方式見下。
- `wsd.ensureBins(opt)` 之 `opt`(選用)：須為一般物件(`undefined`、`null` 視為未給)，只取其自有屬性轉傳 wsemi 之 `fsEnsureBins`(`names`、`cacheDir`、`mirror`、`offline`、`fetch`、`onProgress` 等；安全或寫入目標相關之鍵給了而無效即 `E_ARG`)；非一般物件(陣列、字串、class 實例等)或不可讀(已撤銷之 Proxy)者 reject `invalid opt: must be a readable object`(`code` 為 `E_ARG`)，先於任何下載。`floatingManifestUrl`(會改變清單之信任錨)與 `pkgRoot` 不轉傳。
- 離線缺檔時之放置位置：自 `err.missing[]` 讀取(每項有 `name`、`sha256`、`size`、`cachePath`、`mirrorPath`、`url`；自壓縮檔解出者另有 `member` 與 `archive`)，把該檔放到 `cachePath` 或 `mirrorPath` 即可：

```alias
import wsd from 'w-scan-dep'

try {
    await wsd.ensureBins()
}
catch (err) {
    if (err.code === 'E_OFFLINE_MISSING') {
        console.log(err.missing) //[ { name, sha256, size, cachePath, mirrorPath, url, member, archive, ... } ]
    }
}
```

- 離線部署：
  1. 在可連網之電腦設 `W_BIN_CACHE=<空資料夾>`，呼叫 `wsd.ensureBins()` 一次(`import wsd from 'w-scan-dep'`)。
  2. 把該資料夾整個帶到內網電腦，設 `W_BIN_MIRROR=<該資料夾>`(全離線時另設 `W_BIN_OFFLINE=1`)。注意離線時用基準清單：其所載之版本為該 npm 包發布時之版本，連網機器若取到較新之主幹清單，兩邊所取得之版本會不同；要完全一致請在連網機器以同一版套件、`W_BIN_OFFLINE=1` 搭配 `W_BIN_MIRROR` 預先取得，或升到含新基準清單之套件版本。
- 掃描工具存於快取，**不在** `fdOut` 內(不再有 `fdOut/tools`)；快取位置若落在 `fdOut` 之 `test`、`pics` 或 `exsbom-work` 內會被拒絕(syft 會把 `test/` 內之工具編入 SBOM)；此檢查先於取得工具，被拒絕者不下載、不寫入任何檔案。
- 更新工具版本(維護者，需連網)：`node toolg/genBinManifest.mjs`(`--dry-run` 只列差異、`--only syft,grype`、`--tag syft=v1.55.0`)，查各廠商最新版、下載資產與 checksums 並核對後寫入 `bin/manifest.json`，推 GitHub 主幹即生效。

## 截圖用瀏覽器(w-playwright)

ex-sbom 之截圖由瀏覽器操作網頁產生。本套件**一律經自有套件 [w-playwright](https://www.npmjs.com/package/w-playwright) 啟動**瀏覽器(`wpw.launchChromium({ headless: true })`)，不直接依賴 `playwright`／`playwright-core`。

- **安裝即帶入 playwright-core**：`npm i w-scan-dep` 會經 `w-playwright` 帶入 `playwright-core`，版本由所裝之 `w-playwright` 決定(精確版本)。呼叫端不需、也不應另裝 `playwright` 或 `playwright-core`。實裝之版本，與其所用之無頭 Chromium(headless shell)之修訂號，可於專案根目錄查得：

```alias
node -p "require('./node_modules/playwright-core/package.json').version"
node -p "require('./node_modules/playwright-core/browsers.json').browsers.find((v) => v.name === 'chromium-headless-shell').revision"
```

- **瀏覽器之取得**：截圖固定用 Playwright 受管之無頭 Chromium(headless shell)，**不使用**系統安裝之 Google Chrome 或 Edge，故不需安裝它們。受管瀏覽器不含於 npm 包，亦**不會自動下載**(`autoInstall` 預設關)；請於部署前或首次掃描前呼叫一次 `ensureChromium()`：

```alias
import wpw from 'w-playwright'

await wpw.ensureChromium() //取得 headless shell(已存在即不重複下載)
```

  不要用 `npx playwright install`(依賴樹中他版 Playwright 被提升時，會下載到不同版本之瀏覽器)。未安裝時啟動失敗，ex-sbom 截圖即失敗(`result.json` 之 `exsbom.ok` 為 `false`，syft、grype、osv-scanner 之結果照常寫出，見上方〈ex-sbom 截圖失敗〉)。
- **離線**：於可連網之機器以同版 `w-playwright` 執行 `ensureChromium()`，把 Playwright 之瀏覽器資料夾(Windows 預設 `%LOCALAPPDATA%\ms-playwright` 內之 `chromium_headless_shell-<修訂號>` 等，修訂號查法見上)複製到目標機，並以環境變數 `PLAYWRIGHT_BROWSERS_PATH` 指向該資料夾。**此變數須在載入本套件前設定**(Playwright 於模組載入時決定瀏覽器目錄，執行期改動不生效)。
- **一律加入之守門參數與原因**：Windows 上 Chromium 153 起，每啟動一個新的瀏覽器根行程，即以無效密碼替目前使用者呼叫一次 `LogonUser`(安全性紀錄 4625、錯誤密碼次數 +1；本機原則 10 分鐘內 10 次即鎖定帳號)。停用 Chromium 功能 `AutofillAiWalletPrivatePasses` 即不再發生。`w-playwright` 於每次啟動之命令列**恰給一個** `--disable-features`(Playwright 預設清單＋`AutofillAiWalletPrivatePasses`＋呼叫端自給者)，並去掉 Playwright 預設之那一串；不提供停用之選項。本套件使用之 headless shell 本身不觸發此行為(無頭，錯誤密碼次數增量 0)，守門參數仍一律加入。
- **不支援之環境變數**：`PWDEBUG` 為 inspector 模式之值、`SELENIUM_REMOTE_URL` 有值時，`w-playwright` 拒絕啟動(會使守門失效)，ex-sbom 截圖即失敗(見上)。可設環境變數 `W_PLAYWRIGHT_LOGON_GUARD=1` 啟用 `w-playwright` 之執行期登入守門，細節見其說明；本套件啟動之 headless shell 不受其檢查。
- **瀏覽器卡住時**：截圖結束後之關閉有時限(約 10 秒)，逾時即結束該瀏覽器之行程並記一列日誌，已取得之截圖與各結果檔照常寫出。
- 接線測試：`test/api-wsdEntry.test.mjs` 以 `wpw.setBrowserTypeForTest` 斷言截圖之瀏覽器經 `w-playwright` 啟動且選項含守門；`test/unit-pwOnly.test.mjs` 斷言 `src`、`test`、`toolg` 無 `playwright`／`playwright-core` 之直接匯入，且 `package.json` 不宣告之。

## 測試之網路需求

`npm test`(`mocha --parallel`)大部分案例不連外網(以本機假伺服器與假廠商檔驗證)，但下列整合測試需連網，**網路不穩時會紅**：

- **掃描工具(syft、grype、osv-scanner、ex-sbom，合計約 170 MB)**：`test/WScanDep.test.mjs`(完整掃描)、`test/api-scanScope.test.mjs` 與 `test/unit-runOsv.test.mjs`(一案用真 osv-scanner)需真實之廠商檔。首次(快取 `bin-cache/` 為空)自 GitHub 下載並校驗。**取得集中於 `test/tools/binsAcquire.mjs` 之 `ensureTestBins(this)`**(需要真執行檔之測試檔於 `before` 呼叫，一次取齊全部工具)，其時限取自 wsemi 1.9.76 起之 `fsEnsureBinsBudget`(與跨程序鎖之上限同一算式)並行時取 `fsEnsureBinsBudget(…, { concurrent: true })` 之預算(`BIN_HOOK_MS`，無鏡像時約 129 分鐘，為每次嘗試皆耗盡上限之最壞情形；網路正常時約數十秒)，不沿用 mocha 之 180 秒；經 wsemi 1.9.75 起 `fsEnsureBins` 之跨程序鎖，`mocha --parallel` 之多個 worker 只下載一次，他方等候後讀快取。快取已備妥且設 `W_BIN_OFFLINE=1`(或 `W_BIN_MIRROR` 為本機資料夾並設離線)才完全不連網；僅快取已備妥而未設離線時，主幹模式仍會連 `raw.githubusercontent.com` 取主幹清單，清單較新時另下載新版工具。
- **真 `npm install`**：`test/api-scanScope.test.mjs` 與 `test/WScanDep.test.mjs` 對真實之 npm registry(取 `npm_config_registry` 所指者)安裝夾具套件，再掃描已安裝之依賴。此為本套件核心功能(掃描已安裝之依賴)之整合測試，**不以假 registry 取代**；registry 不通或逾時時這兩個檔會紅。
- **漏洞資料庫**：完整掃描另需 grype 與 osv-scanner 之漏洞資料來源(連網)。
- **Windows 防火牆**：ex-sbom 自快取路徑啟動，Windows 對新路徑會詢問一次(選「取消」即可)。
- **驗收「只下載一次」**：全綠不證明只下載一次(網速快時各自下載亦全綠)。清空 `bin-cache/` 並刪除舊事件檔(事件只附加不清空)後，設環境變數 `WSD_TEST_BINS_TRACE=<事件檔>` 再 `npm test`，以 `node test/tools/binsTrace.mjs <事件檔>` 判讀各工具之 `download` 事件須恰 1 次(離開碼 0 為通過)。

## 已知限制

- **同一 `fdOut` 不可由不同行程同時掃描**：`fdOut` 下之資料夾與檔名固定，兩個行程(或同一行程之不同 worker 執行緒)同時對同一 `fdOut` 掃描時，會互相刪除對方之安裝與結果。本套件只在同一執行緒內排隊：對同一 `fdOut`(以實體位置辨識，相對與絕對、大小寫不同、經連結指向同一處者皆視為同一個)之多次呼叫依呼叫次序先後執行，前一次失敗不影響後一次；不同 `fdOut` 可同時掃描。以排程或多個行程執行者，請各用不同之 `fdOut`，或由呼叫端確保不同時執行。
- **追引入路徑之 `npm ls`**：樹中查無之套件(如非 npm 之元件)仍各跑一次 `npm ls`，產生 `待更新套件.md` 之耗時隨此類套件數增加；取回整棵樹之 `npm ls` 永不結束者，另多等一次時限才改逐套件查詢(見〈引入路徑查詢之時限〉)。

## Breaking changes

### 來源即輸出資料夾內之 package.json 者拒絕、輸入檢測於排隊前、套件清單排序、爬取不完整之標明(晚於 1.0.97，2027-01-02)

`WScanDep` 之簽章、回傳值、輸出檔之檔名、`bin/manifest.json` 與掃描工具之版本不變。下列為可觀察之差異：

- **`fpIn` 不可為 `<fdOut>/test/package.json`**：改前照常執行，就地刪除該資料夾之 `node_modules`、`package-lock.json`、改寫 `.npmrc` 後重裝；改後 reject。**使用端**：請改用他處之 `fdOut`。
- **輸入檢測先於排隊**：同一 `fdOut` 有掃描進行中時，`fpIn` 無效(找不到檔、快取位置不當等)之呼叫，改前要等前一次結束才 reject，改後立即 reject。有效之呼叫依呼叫次序執行，不變。
- **`result.json` 之 `exsbom.components` 依套件名、版本排序**：改前依網頁卡片之次序。**使用端**：不可依賴原次序。
- **`result.json` 之 `exsbom` 新增 `incomplete`**：鍵依序為 `ok`、`error`、`overview`、`components`、`levelSummary`、`removedRelationships`、`incomplete`(見上方〈ex-sbom 網頁爬取不完整〉)。深層匯入 `src/exsbom.mjs` 之 `captureExSbom` 者：回傳新增 `incomplete`。
- **`result.md` 之 ex-sbom 失敗原因以行內程式碼呈現**，結束前之輸出摘錄所用之程式碼區塊其圍欄長度依內容調整；摘錄含三個以上之反引號時，改前區塊提早結束、其後之章節併入區塊，改後顯示完整。
- **截圖用瀏覽器之關閉有時限**：改前瀏覽器卡住時 `WScanDep` 不結束；改後約 10 秒即結束該瀏覽器之行程，結果照常寫出。**使用端**：不需調整。
- **追引入路徑改為一次取回相依樹**：可查詢之風險套件二個以上時先跑一次 `npm ls --all --json`，查無者才逐套件查詢；三個結果檔之內容與改前相同，`npm ls` 之執行次數與日誌不同。深層匯入 `src/updatelist.mjs` 之 `computeUpdateList` 並自行替身 `npm ls` 者：須一併回應 `--all`。

### 重跑先刪上次結果、結果檔之寫出次序、路徑與環境變數於呼叫當下定案、報告原樣輸出(晚於 1.0.96，2026-12-30)

`WScanDep` 之簽章、回傳值、輸出檔之檔名與欄位、`bin/manifest.json` 與掃描工具之版本不變。下列為可觀察之差異：

- **重跑同一 `fdOut` 時先刪除上次之結果**：改前，上次之 `result.json`、`result.md`、`待更新套件.md`、`pics/` 留到新結果寫出時才被覆寫，本次中途失敗者會留下上次之結果；改後，於參數檢測與工具取得皆通過之後、執行 npm 之前刪除，刪不掉即 reject。**使用端**：以 resolve／reject 判斷成敗者不需改；失敗後仍要沿用上次結果者，請於呼叫前自行另存，或每次用不同之 `fdOut`。
- **結果檔之寫出次序與方式**：改前依 `result.json` → `result.md` → `待更新套件.md`，組好一個寫一個；改後三個檔案之內容全部組好才依 `待更新套件.md` → `result.md` → `result.json` 寫出，各先寫暫存檔再改名。**使用端**：監看 `result.md` 或 `待更新套件.md` 之出現作為完成訊號者，改為監看 `result.json`。
- **快取位置之檢查先於取得工具**：改前，`W_BIN_CACHE` 落在 `fdOut` 之 `test`、`pics`、`exsbom-work` 內者，下載完才被拒絕；改後不下載、不寫入任何檔案即 reject，訊息所列之路徑由執行檔改為快取根，其餘文字不變。改前已留在該處之工具不會自動清除，請手動刪除 `<fdOut>/test/` 等處之 `w-scan-dep/` 資料夾。
- **路徑、`opt` 與環境變數於呼叫當下定案**：改前，相對路徑與部分環境變數於掃描途中才讀，呼叫後立即改工作目錄或 `process.env` 者會作用於該次掃描；改後不影響。**使用端**：須於呼叫前設定完畢(原即於呼叫前設定者不需改)。
- **同一行程內對同一 `fdOut` 之同時呼叫改為依序執行**：改前兩次掃描同時進行而互相破壞；改後後者等前者結束(不論成敗)才開始。**使用端**：同時呼叫者之總耗時為各次之和，要同時進行請用不同之 `fdOut`(不再須分成不同 node 程序)。
- **`packageNotes` 之 `body` 逐字輸出**：改前行尾空白與連續 3 個以上之換行會被壓縮；改後原樣保留。`body` 內原有多餘空行者，`result.md` 之對應處會多出這些空行。
- **`packageNotes` 讀取拋錯之警告**(`debug: true` 時)：說明項或其 `body` 讀取拋錯者，`info.reason` 由 `'invalid'` 改為 `'unreadable'`；`heading` 讀取拋錯者，改前沒有警告，改後亦以 `'unreadable'` 提示一次。同一則訊息之兩種原因各提示一次。
- **時限環境變數之上限為整 2147483 秒**：改前，`2147483` 與 `2147483.647` 之間之小數被接受，與文件及錯誤訊息不符；改後 reject。
- **`fpIn` 之檔名於 Windows 不分大小寫**：改前 `PACKAGE.JSON` 等寫法與 8.3 短名被 reject；改後接受。
- **來源 `package.json` 為唯讀時可重跑**：改前，唯讀屬性隨複製帶到 `fdOut/test`，第二次掃描即因無法覆寫而失敗；改後複本一律可寫。
- **`待更新套件.md` 之列入判定只看說明表本身之套件名**：名稱與 JavaScript 物件內建成員相同之套件(如 `constructor`)照常列入。
- **截圖檔名不重複**：改前，不同套件之截圖檔名淨化後相同，或僅大小寫不同者，後者覆蓋前者；改後重複者依序加 `-2`、`-3`。**使用端**：截圖檔名一律取自 `result.json` 之 `exsbom.components`，不自行由套件名組出；沒有重複者檔名不變。
- **報告與清單中以行內程式碼呈現之路徑等外部值**，內容含反引號者改用較長之反引號圍住，顯示完整；不含反引號與換行類字元者輸出不變。
- **子行程無法啟動或取不到輸出管道時一律 reject**：改前，系統資源用盡等情形可能成為未捕捉之例外或原生錯誤訊息；改後為 `<工具> 執行錯誤: …`、`npm install 無法啟動(<錯誤碼>)`。ex-sbom 者仍只作廢截圖。
- **ex-sbom 工作子夾之清除**：同一 node 程序先前刪不掉而留下者，改前要等該程序結束後才會被清除；改後於下次掃描同一 `fdOut` 時即清除，正在使用者不動。
- 深層匯入者：`src/updatelist.mjs` 之 `computeUpdateList` 第 5 參數、`src/install.mjs` 之 `npmInstall` 第 2 參數新增選用之 `env`，`src/scan.mjs` 之 `runSyft`、`runGrype`、`runOsv`、`runScan` 新增選用之末參數 `env`，未給時用 `process.env`。

### 逾時後呼叫端行程可結束、訊息與環境變數、產生器之連線(2026-12-16)

`WScanDep` 之簽章、回傳值與輸出檔之欄位、`bin/manifest.json` 與掃描工具之版本不變；查詢失敗時 fail-closed 之行為不變。下列為可觀察之差異：

- **逾時後呼叫端行程不再被拖住**：掃描工具、`npm config`、`npm ls`、`npm install` 逾時(含 `taskkill` 未確認成功)或無法啟動後，子行程之輸出管道與句柄一律放開；原仍握著管道之子孫行程或未能結束之子行程會使呼叫端行程無法結束。
- **逾時訊息寫明涵蓋範圍**：「已結束 … 子行程樹」改為「已結束 … 子行程樹(已脫離父子鏈之行程不在內)」(`taskkill /T` 只追得到父子關係仍相連者)。依完整訊息比對者須更新。
- **時限環境變數之錯誤訊息不再回顯其值**：`環境變數 <名> 須為正數(秒,至多 2147483),目前為「<值>」` → `環境變數 <名> 須為正數(秒,至多 2147483)`。
- **`tasklist` 失敗或逾時不再採用其部分輸出**：`tasklist` 逾時、離開碼非 0 或帶錯誤時一律當空表(「被誰占用」之提示只列 PID)；原會解析逾時前已寫出之部分。
- **工具產生器 `toolg/genBinManifest.mjs`**(發布者用)：取 release 資訊與校驗檔之每次請求加時限(60 秒，含讀完本體)，逾時視同連線失敗重試(錯誤碼 `ETIMEDOUT`)；網址或標頭值不合法(`fetch` 亦拋 `TypeError`)不再重試、不再寫成 `network error`，改為固定訊息；GitHub API 回非 JSON 本體時以固定訊息中止，不帶本體片段。

### 改用 wsemi 既有函數、單行字串收嚴、JSON 解析失敗之訊息固定詞彙、`npm ls` 與系統工具加時限(2026-12-15)

`WScanDep` 之簽章、回傳值與輸出檔之欄位、`bin/manifest.json` 與掃描工具之版本不變；各查詢失敗時 fail-closed 之行為不變。下列為可觀察之差異：

- **`opt.systemName`、`packageNotes[*].heading` 之「單行」收嚴**：原只拒換行與其餘 C0 控制字元(tab 除外)、DEL、U+0085、U+2028、U+2029；現一律以 wsemi `maskDiagCtrl` 判定(Unicode 之 Cc、Cf、Zl、Zp 類，tab 除外)，另拒**雙向控制字元**(U+202A～U+202E、U+2066～U+2069、U+200E、U+200F、U+061C)、**零寬字元**(U+200B～U+200D、U+2060、U+FEFF)、**C1 控制字元**(U+0080～U+009F)與軟連字號(U+00AD)。原放行者現視為非預期：`systemName` 視為未給(用中立說法)、`heading` 視為未給(沿用預設標題或「【套件名 套件說明】」)，不拋錯，`debug: true` 時另警告。含零寬連字(U+200D)之 emoji 序列亦屬 Cf 而不收。理由：系統名寫入報告與日誌，這些字元可使顯示之文字與實際內容不同。
- **`npm ls` 改非同步並加時限**(見〈引入路徑查詢之時限〉)：新環境變數 `W_NPM_LS_TIMEOUT`(秒，預設 60，單次)。原以同步之 `spawnSync` 執行，**無時限**且阻塞事件迴圈；現逾時即結束該 `npm ls` 之子行程樹並將該套件列入〈無法追出引入路徑之套件〉。深層匯入 `src/updatelist.mjs` 之 `computeUpdateList` 者：改為 **async**(須 `await`)，第 5 參數新增 `{ timeoutMs }`。失敗時寫入日誌之 stderr 片段改經 `maskDiagText`(單行化、遮憑證樣式)。
- **JSON 解析失敗之訊息改為固定詞彙，不再帶內容片段**：原把原生 `JSON.parse` 之訊息(帶檔案內容之片段，如 `Unexpected token 'o', ..."d/","x": not json" is not valid JSON`)寫進對外之錯誤。現：① 安裝後驗證之鎖定檔(`node_modules/.package-lock.json`、`package-lock.json`)非有效 JSON → `安裝後 <檔> 非有效 JSON 而無法驗證掃描範圍,不輸出 scope: 'dependencies'`；讀取失敗 → `安裝後無法讀取 <檔> 以驗證掃描範圍(<錯誤碼>),…`；檔案不存在仍視為無該檔(不拋錯)；② 送 ex-sbom 前讀 SBOM 失敗 → `無法讀取或解析 SBOM(<檔>):非有效 JSON` 或 `…:讀取失敗(<錯誤碼>)`(原為 `…:<原生訊息>`)。兩處皆改經 wsemi `fsReadJson`，**檔首帶 BOM 之有效 JSON 現可解析**(原因 BOM 而判為非有效 JSON，鎖定檔檢查因此 fail-closed)。深層匯入者之 `assertDependenciesOnly` 之錯誤訊息文字隨之改變。
- **`WScanDep.ensureBins(opt)` 轉傳改為單一呼叫 `fsEnsureBins('bin/manifest.json', { pkgRoot, callerOpt: opt })`**：`opt` 之檢測、鍵之轉傳與「存取器只讀一次、`this` 為呼叫端之 `opt`」由 wsemi 負責(行為同前一版)。可觀察之差異只有一項：wsemi 注入用之鍵(`fs`、`crypto`、`Readable`、`pipeline`、`spawn`、`path`)與 `callerOpt` 另被視為本入口不讀、不採用(原只擋 `pkgRoot`、`floatingManifestUrl`)，呼叫端不能再經 `WScanDep.ensureBins` 替換這些注入點；`E_ARG` 之訊息與 `step` 不變。
- **ex-sbom 埠查詢與殺行程樹改用 wsemi**：埠之監聽者查詢經 `execProcessPortPidsSync(…, { returnDetail: true })`，失敗訊息取其明細(查不到仍不當成沒人占用，中止啟動)；有界重試經 wsemi `pmRetry`(訊息「共查詢 N 次皆失敗」不變；`tries` 為無效值[0、負數、小數、非數字、`null`、`NaN`]時改用預設 3 輪，原為 `TypeError` 或不確定之輪數)；殺行程樹經 `execProcessKillPidSync`(以 System32 之絕對路徑執行 `taskkill`，找不到該行程[離開碼 128]仍視為「剛好自行結束」，行為同前)。深層匯入 `src/proc.mjs` 之 `killTree` 者：回傳值由離開碼數字改為明細物件 `{ ok, pid, code, notFound, timedOut, msg }`，`waitChild` 之 `killStatus` 仍為離開碼。
- **系統工具單次時限**：`netstat`(列監聽埠)、`netsh`(列保留埠)、`tasklist`(列映像名)各加 30 秒單次時限，原同步執行而無時限。逾時處置：`netstat` 失敗即拋錯(`netstat 執行失敗:…`，fail-closed，不把查不到當成沒人占用)；`netsh` 略過該 IP 族；`tasklist` 回空表(只影響「被誰占用」之提示，埠仍被視為被占用)。
- **工具產生器 `toolg/genBinManifest.mjs`**(發布者用，不隨使用端執行)：取 release 資訊與校驗檔之 `fetch` 遇連線中斷(`TypeError`)以 wsemi `pmRetry` 重試至多 3 次(HTTP 錯誤不重試)，訊息帶底層錯誤碼(`network error (code ECONNRESET) after 3 attempts: <網址>`，原只有 `fetch failed`)；解壓外部程式改非同步並加時限(120 秒)。`bin/manifest.json` 之內容與產生規則不變。

### 必須之路徑參數 fpIn、fdOut 給了而無效即拒;掃描結果解析失敗即失敗(2026-12-04)

- **`fpIn`、`fdOut` 收嚴**：`WScanDep(fpIn, fdOut, opt)` 之兩個路徑參數須為非空字串、非純空白、不含 NUL 字元，否則於任何下載、讀取、刪除與寫入前 reject `invalid fpIn: must be a non-empty string`／`invalid fdOut: must be a non-empty string`(含 NUL 者為 `invalid <名稱>: must not contain a NUL character`)。原未檢：`fdOut` 傳 `''` 時以**目前工作目錄**為輸出夾——刪除 `<cwd>/test` 之 `package-lock.json` 與 `node_modules`、覆寫 `<cwd>/test/package.json` 與 `.npmrc`、寫入 `<cwd>/result.*`，ex-sbom 截圖失敗時刪除 `<cwd>/pics`；`fpIn` 傳 `''` 時改掃工作目錄之 `package.json`。要用目前工作目錄者請明給 `'.'`。非字串者原拋 Node 之 `TypeError`，訊息改為上列。
- **掃描結果解析失敗即 reject**：grype、osv-scanner 以成功之離開碼結束，而 `grype.json`、`osv.json`、`report(osv).md` 讀不到、無法解析或不是該工具之結果(`grype.json` 無 `matches` 陣列、`osv.json` 無 `results` 陣列、markdown 為空)時，原只記一行警告、清單為空，報告呈現無漏洞；現 reject `grype 結果解析失敗(<檔>):…`／`osv-scanner 結果解析失敗(<檔>):…`，不寫出 `result.*`。唯一合法之「無結果且無輸出檔」為 osv-scanner 兩次皆離開碼 128(SBOM 無可掃描之套件)，行為不變。syft 與 grype 執行前會先刪除上一次之 `syft.spdx.json`、`syft.cdx.json`、`grype.json`。深層匯入 `src/scan.mjs` 之 `loadScan` 者：`grype.json`／`osv.json` 無上述陣列亦 reject(原回空清單)。
- **時限環境變數**(`W_NPM_INSTALL_TIMEOUT`、`W_NPM_CONFIG_TIMEOUT`、`W_SYFT_TIMEOUT`、`W_GRYPE_TIMEOUT`、`W_OSV_SCANNER_TIMEOUT`)之數字認定改同 wsemi `isenum`：帶正號之寫法(如 `+5`)由拒收改為接受，其餘不變。
- `opt.packageNotes` 之各說明項與其鍵只讀自有屬性(不再讀到繼承之鍵，如被加在 `Object.prototype` 上之 `body`、`heading`)，經描述子取值(Proxy 之 `get` 陷阱不被諮詢)，與 `opt` 各選項同。
- **追不出引入路徑之套件改為明列**：`npm ls` 無有效輸出、回空樹或部分樹，或套件名含 npm 套件名以外之字元時，原靜默略過該套件(全部略過時 `待更新套件.md` 寫「本次無需連鎖更新之項目」)；現列於 `待更新套件.md` 之〈無法追出引入路徑之套件〉(含漏洞編號、修補版與固定詞彙之原因)，有此類套件時不再寫「本次無需連鎖更新之項目」。`result.json` 之 `updateList` 新增 `untraced` 陣列(`[{ name, version, ids, cvss, fixed, reason }]`，無則 `[]`)。非 npm 套件之標注(如執行檔或 dll 內嵌之元件)亦會出現於此節。仍回傳 `'ok'`，`result.md` 不變。
- `待更新套件.md` 與 `updateList` 另納入 `osv.json` 有而 markdown 表格未列之套件(與 `result.md` 之綜合清單一致)。
- **ex-sbom 之紀錄讀不到即作廢截圖**：分析失敗之偵測依 `ex-sbom.log`，原讀不到時當成沒有失敗；現 `exsbom.ok` 為 `false`(其餘結果照常寫出)。

### opt 改經 wsemi getOptReader 讀取;非一般物件之 opt 於 WScanDep 視為未給、於 ensureBins 拒收(2026-12-02)

依 dspec〈輸入參數之檢測機制〉§4 V4(opt 本身之處置「丙」)：`WScanDep` 之 `opt` 各選項(`systemName`、`packageNotes`、`debug`、`funLog`)皆為一般之選項，給了而無效一律改用預設，故 `opt` 本身無效時亦同；`WScanDep.ensureBins(opt)` 轉傳之鍵含下游之嚴格鍵(`cacheDir`、`mirror`、`offline`、`fetch`、`names`)，故 `opt` 本身無效時拒收。

- **`WScanDep` 之非一般物件之 `opt` 改為視為未給**：`opt` 為字串、數字、布林、陣列、`Date`、`Map`、函數、class 實例、包裝物件、原型為其他物件者(含原型為無原型之物件)、已撤銷之 Proxy、`getPrototypeOf` 陷阱拋錯之 Proxy 時，原 reject `invalid opt: must be a plain object`，改為全取預設(與未給 `opt` 時之 `result.md` 逐字相同)照常掃描；其上之屬性(如陣列上之 `systemName`、`fdTools`)不被讀取，`debug` 亦讀不到故不警告。`invalid opt: must be a plain object` 不再出現。
- **`WScanDep.ensureBins(opt)` 拒收非一般物件或不可讀之 `opt`**：`opt` 給了(非 `undefined`、`null`)而為上列非一般物件、已撤銷之 Proxy、判型或列鍵或取描述子即拋錯之 Proxy 時，reject `invalid opt: must be a readable object`(`code` 為 `'E_ARG'`、`step` 為 `'argument'`)，先於任何下載與建立資料夾。原以解構展開 `opt` 後轉傳：class 實例、`Map`、陣列等之自有可列舉鍵會被採用(如 class 實例上之 `cacheDir`、`fetch`)，已撤銷之 Proxy 於呼叫時同步拋原生 `TypeError`；現只取一般物件(含原型為 `null` 者)之自有屬性轉傳，各鍵之檢測仍由 wsemi 之 `fsEnsureBins` 負責(給了而無效即 `E_ARG`)；`opt` 之鍵之存取器改由 `fsEnsureBins` 讀取一次(原於本入口展開時即呼叫；存取器內之 `this` 為呼叫端傳入之 `opt` 本身，不是轉傳給 `fsEnsureBins` 之副本，依賴 `this` 之 getter 因此讀得到呼叫端之物件)，拋錯者由其以 `E_ARG` 拒絕。`ensureBins` 改為 async 函數(拒收以 reject 回報，不同步拋出)。`floatingManifestUrl` 仍不轉傳(並不再讀取其值，其存取器不被呼叫)，`pkgRoot` 仍固定為本套件根(呼叫端之值不轉傳亦不讀取)。
- **已移除之 `opt.fdTools` 之處置不變**：給了(非 `undefined`、`null`，或讀取拋錯)仍於任何下載與寫入前 reject `invalid opt.fdTools: removed, use env W_BIN_CACHE (see README 外部執行檔)`(dspec V6)；改為經 `getOptReader` 讀取(只讀自有屬性、一次)，故 `opt` 為非一般物件時其上之 `fdTools` 與其他鍵同樣不被讀取、不拒。`debug: true` 時 `fdTools` 為 `undefined`／`null` 者不被當成未列之鍵提示。
- **只讀自有屬性、經描述子取值**：`opt` 之選項只取自有屬性(含不可列舉者)，不再讀到繼承之鍵(如被加在 `Object.prototype` 上之同名鍵)；以 Proxy 傳入者改經 `getOwnPropertyDescriptor` 陷阱取值，`get` 陷阱不被諮詢(兩者給值不同時，結果可能與先前不同)。說明項(`packageNotes` 之各項)之讀法不變。
- **`debug: true` 之警告**：訊息文字不變；新增「讀取拋錯」亦警告(`systemName`、`packageNotes`、`funLog` 之存取器拋錯時，原靜默改用預設)；`funLog` 收到之 `info` 改為 `{ fn: 'w-scan-dep WScanDep', reason, key }`(原 `{ fn: 'WScanDep', reason, key: 'opt.<選項>' }`，未列之鍵原為 `key: 'opt'`，現為 `'*'`)，`reason` 新增 `'unreadable'`；去重改為同一選項(`systemName`、`packageNotes`)或同一原因(其餘)每行程一次，`systemName` 與 `packageNotes` 之去重表與 wsemi 共用(上限 256 筆)；未列之鍵改以自有之字串鍵名判定(含不可列舉者)。
- 相依：`wsemi` `^1.9.93`(所用之 `getOptReader` 之 `rd.opt`、`rd.status` 與「只讀自有屬性」自 1.9.91 起)。

### 一般物件之判定改用 wsemi isPlainObj(2026-12-01)

- `opt` 本身、`opt.packageNotes` 與其各說明項之「是否為一般物件」改由 wsemi `isPlainObj` 判定(相依 `wsemi` 升為 `^1.9.91`)，只看原型、不讀 `Symbol.toStringTag`。訊息之文字不變(`invalid opt: must be a plain object`，及 `debug: true` 時之兩則警告)，個別輸入得到之訊息可能改變(見下)。
- **判定結果改變之輸入**(其餘不變；`undefined`、`null`、`{}`、`Object.create(null)`、他 realm 之一般物件照舊有效，字串、原型未被改動之陣列、`Date`、`Map`、class 實例、函數、已撤銷之 Proxy、`getPrototypeOf` 陷阱拋錯之 Proxy 照舊無效)：
  - 改為有效：以 `Symbol.toStringTag` 偽稱他種類之一般物件(含讀取該標籤即拋錯者)、模組命名空間物件(`import * as ns`)、`arguments` 物件，以及原型被改為 `Object.prototype` 或 `null` 之內建物件(如 `Object.setPrototypeOf([], null)`、原型被改之 `Date`、`Error`、`RegExp`、包裝物件)——作為 `opt` 不再 reject，作為 `packageNotes` 或說明項不再忽略(陣列之索引鍵 `0`、`1`… 會被當成套件名)。
  - 改為無效：原型為無原型之物件者(如 `Object.create(Object.create(null))`、`class extends null` 之實例)，以及他 realm 中刪除或改寫了 `Object.prototype.constructor` 後建立之物件——作為 `opt` 改為 reject，作為 `packageNotes` 或說明項改為忽略(`debug: true` 時警告)。
- 判定只取原型，不再經 `Object.prototype.toString` 讀取 `opt` 之 `Symbol.toStringTag`(以 Proxy 傳入者，其 `get` 陷阱不再收到該鍵)。因此 `get` 陷阱一律拋錯之 Proxy 作為 `opt` 時，判型通過，改在讀取 `opt.fdTools` 時 reject `invalid opt.fdTools: removed, use env W_BIN_CACHE (see README 外部執行檔)`(原為 `invalid opt: must be a plain object`)；作為 `packageNotes` 時，`debug: true` 之警告由 packageNotes 改為 entry(有自有鍵時)或不警告(無自有鍵時)。

### 截圖用瀏覽器改經 w-playwright 啟動(2026-11-13)

- **相依變更**：`dependencies` 移除 `playwright`，新增 `w-playwright`(當時為 `^1.0.1`；其 `playwright-core` 當時精確為 1.64.1，與先前實裝之 Playwright 1.64.1 同版，受管瀏覽器之版本與標準截圖樣式不變；現行版本之查法見〈截圖用瀏覽器〉)。呼叫端專案若因本套件而依賴樹中有 `playwright`，現已不再由本套件帶入。
- **啟動之命令列多一個合併後之 `--disable-features`**(含守門功能，見〈截圖用瀏覽器〉)；其餘選項(`headless: true`、全新臨時設定檔)不變。
- **新增之失敗情形**：`PWDEBUG` 為 inspector 模式之值、`SELENIUM_REMOTE_URL` 有值，或實裝之 `playwright-core` 不是 `w-playwright` 所指定之精確版本(當時為 1.64.1；例如依賴樹以 overrides 換版)時，瀏覽器啟動被拒，ex-sbom 截圖失敗(`exsbom.ok === false`)，其餘結果照常寫出。
- **`exsbom.error` 之文字變更**：瀏覽器啟動失敗時，原因改為 `w-playwright` 之固定詞彙(如 `managed browser (headless-shell) is not installed: call ensureChromium({ kind: 'headless-shell' }) or set opt.autoInstall to true`、`browser launch failed`)，不再附 Playwright 之原始訊息(其含完整命令列與設定檔路徑)。呼叫端若以 Playwright 原訊息判讀，請改依本文字或先呼叫 `ensureChromium()`。
- 深層匯入 `src/exsbom.mjs` 者：須能解析 `w-playwright`(隨本套件安裝)。

### 報告預設文字改為中立，系統名與套件說明由呼叫端傳入(2026-11-06)

- **`result.md` 之預設文字不再含特定系統之名稱與現況**：〈一、依賴套件掃描技術〉之「進行…之依賴套件掃描」「使用 syft 掃描…安裝依賴」兩處原內含使用端之系統名，改為中立說法(「進行依賴套件掃描」「使用 syft 掃描已安裝之依賴」)；預設之 `vue` 說明移除使用端目前使用之版本與升版規劃之句子，只留通用事實(Vue2 已知漏洞表，及「vue2 最新版為 2.7.16」)。
- **新增第三參數 `opt`**：`WScanDep(fpIn, fdOut, opt)` 接受 `opt.systemName`、`opt.packageNotes`、`opt.debug`、`opt.funLog`，見上方〈報告用語〉。原「第三參數一律 reject」改為：`opt` 為 `undefined`、`null`、`{}` 皆可；不是一般物件、或給了已移除之 `opt.fdTools`(掃描工具位置改以環境變數 `W_BIN_CACHE` 指定)才 reject，訊息分別為 `invalid opt: must be a plain object`、`invalid opt.fdTools: removed, use env W_BIN_CACHE (see README 外部執行檔)`。
- **呼叫端影響**：未傳選項者，`result.md` 之上述文字會變(變為中立說法)；要保留原本那份報告之措辭，請傳入 `systemName` 與 `packageNotes.vue`，範例見〈還原成升版前那份報告之措辭〉。`result.json`、`待更新套件.md`、輸出檔名與報告章節結構不變；深層匯入 `src/report.mjs` 之 `buildReport` 者，新增選用參數 `systemName`、`packageNotes`(用語同上)；`src/config.mjs` 之 `PACKAGE_NOTES.vue.body` 內容隨預設說明改變。

### 隔離安裝沿用呼叫端專案之倉庫設定

- **`fdOut/test/.npmrc` 由本套件決定**：每次執行先刪除既有者(上次或他處留下者)，再寫入呼叫端專案生效之 `registry` 與 `@scope:registry`(只有倉庫位址，不含認證值與其他設定)；呼叫端專案目錄與使用者層、全域層之 npm 設定檔不被改動。
- **新增失敗情形**：`npm config list --json`(於 `fpIn` 所在資料夾執行)逾時、離開碼非 0、輸出非 JSON、無法啟動，或 npm 未列出 `registry`(`.npmrc` 之 registry 網址內嵌帳密時)，`WScanDep` reject `無法取得呼叫端專案(…)生效之 npm 倉庫設定,已中止(…)`，不進入安裝與掃描，`fdOut` 不被建立。新環境變數 `W_NPM_CONFIG_TIMEOUT`(秒，預設 60)。
- **呼叫端影響**：專案方把 `registry=`／`@scope:registry=` 只寫在專案層 `.npmrc` 者，隔離安裝由其指定之倉庫解析，掃描所得之套件版本與專案實際安裝一致(原本會改由使用者層或預設倉庫解析)。未在專案層設定者，結果與原本相同。

### 掃描範圍限定 dependencies(Gitea #27)

- **隔離安裝改為 `npm install --omit=dev`**(其餘旗標 `--no-audit --no-fund` 與 `W_NPM_INSTALL_TIMEOUT` 時限不變)：`fdOut/test` 只裝正式相依樹(含正式套件之對等相依，以及同時為正式套件之相依者)，`devDependencies` 及其所附之執行檔不落地、不入 SBOM。原本 syft 之 npm 編目器預設不收 dev 套件，但 PE／Go binary 編目器掃描安裝所得之檔案，不分正式或開發用，故開發用套件所附之執行檔(如 vite 帶入之 `@esbuild/win32-x64/esbuild.exe` 及其 Go 標準庫)仍被掃入，範圍不一致；現已一致。
- **呼叫端影響**：①**漏洞標註數可能下降**(開發工具之執行檔不再列入；實測一個含 vite、clipboardy 為 `devDependencies` 之專案，grype 由 62 筆〔Go 標準庫 59 筆＋sharp 3 筆〕降為 3 筆，osv-scanner 由 2 個套件降為 1 個；SBOM 之 npm 套件清單〔`javascript-lock-cataloger` 收錄者〕57 項不變，`vue` 因同為 `vue-router` 之對等相依而仍在)；②**`updateList` 只剩正式相依樹**(`result.json` 之 `updateList` 與 `待更新套件.md`)：風險套件之引入路徑取自 `fdOut/test` 之 `npm ls`，該處已無開發用套件，故開發工具不再出現在引入路徑中；③`fdOut/test/node_modules` 不再含開發用套件(安裝較快、佔用較少)；④報告產線若自行依「執行檔所在之 npm 套件是否在 SBOM 之 npm 套件清單」排除開發用執行檔(呼叫端補洞)，可移除該補洞。
- **`result.json` 新增頂層欄位 `scope`**(值 `'dependencies'`，置於 `outputDir` 之後；頂層鍵依序為 `date`、`source`、`outputDir`、`scope`、`tools`、`osv`、`grype`、`exsbom`、`updateList`)；`result.md` 之〈掃描資訊〉與 `待更新套件.md` 之標頭新增「掃描範圍」一行。
- **範圍不受呼叫端 npm 設定影響，裝入 dev 套件即拋錯**：npm 以 `include` 優先於 `omit`，呼叫端環境若有 `npm_config_include=dev`(或 `npm_config_production=false`、`npm_config_dev=true`、`npm_config_also=dev`)，單靠 `--omit=dev` 會被抵消(npm 12.1.0 實測)。故隔離安裝的子行程環境移除這四項(前綴不分大小寫；只動子行程副本)；呼叫端專案自身的 `.npmrc` 之 `include` 等設定不會被讀到(npm 專案設定檔只取安裝目錄 `fdOut/test` 處，不往上層找；隔離安裝只沿用其中之倉庫位址，見上方〈隔離安裝沿用呼叫端專案之倉庫設定〉)；使用者層(`~/.npmrc`)、全域層或 `fdOut/test/.npmrc` 若設 `include[]=dev` 等同類設定，環境變數無從移除，改由安裝後驗證攔下：依 `node_modules/.package-lock.json` 與 `package-lock.json` 之 `dev` 標記確認無 dev 套件落地，有即拋錯(訊息寫明套件名、原因與排除方式〔`npm config list` 查出並移除該設定〕)，不輸出任何 `result.*`。
- 不提供「掃描開發工具」之開關(使用者明示不需要；需要時另議)。`fdOut/test` 之 `package-lock.json` 仍含開發用套件之解析結果(npm 寫出完整相依樹，其中開發用者標 `"dev": true`，syft 預設不收)，但 `node_modules` 不含。

### ex-sbom 截圖失敗之辨識、npm install 與掃描工具時限

- **ex-sbom 失敗不再使 `WScanDep` reject**：原本 ex-sbom 之任何失敗(含截圖期間意外結束、無可用之埠、分析 SBOM 失敗)使 `WScanDep` 整個 reject，syft、grype、osv-scanner 之結果不寫出；現改為只作廢截圖，仍 resolve `'ok'` 並寫出 `result.json`、`result.md`、`待更新套件.md`。**呼叫端辨識「截圖失敗」之方式**：讀 `result.json`，`exsbom.ok === false` 即截圖失敗，原因在 `exsbom.error`(此時 `exsbom.overview` 為 `null`、`exsbom.components` 與 `exsbom.levelSummary` 為 `[]`，`fdOut/pics` 已刪除)；不可再以「resolve 即有截圖」判斷。`result.md` 之 ex-sbom 段亦寫「ex-sbom 截圖失敗，本次無截圖」，綜合句只含 osv-scanner 與 grype。
- **`result.json` 之 `exsbom` 新增欄位**：鍵依序為 `ok`、`error`、`overview`、`components`、`levelSummary`、`removedRelationships`(原為 `overview`、`components`、`levelSummary`)。`removedRelationships` 為上傳 ex-sbom 前自 SBOM 副本剔除之循環關係(見上方〈ex-sbom v0.2.0 之限制與本套件之處置〉)。頂層鍵不變。
- **`npm install` 有時限**：預設 20 分鐘未完成即結束整個安裝子行程樹並 reject `npm install 逾時(超過 … 未完成)…`；安裝極慢之專案請設環境變數 `W_NPM_INSTALL_TIMEOUT=<秒>`。`W_NPM_INSTALL_TIMEOUT` 不為正數時於任何下載與寫入前 reject。npm install 改為非同步執行(原 `spawnSync` 會阻塞事件迴圈)。
- **syft、grype、osv-scanner 有時限**(同上之同類)：預設 syft 3600 秒、grype 1800 秒、osv-scanner 600 秒(皆為單次執行)，逾時即結束該工具之整個子行程樹並 reject `<工具> 逾時(超過 … 未完成)…`，不再無限等待(原本網路無回應或資料庫更新卡住時 `WScanDep` 永不結束)；環境變數 `W_SYFT_TIMEOUT`、`W_GRYPE_TIMEOUT`、`W_OSV_SCANNER_TIMEOUT`(秒)各自調整，不為正數時於任何下載與寫入前 reject。**呼叫端影響**：①慢網路或極大專案請預先調高(grype 首次須下載漏洞資料庫)；②`WScanDep` 因而可能多一種 reject(逾時)，且此時無 `result.*`，與工具失敗(非 0 離開碼)同；③三個工具改為非同步執行(原 `spawnSync` 會阻塞事件迴圈直到工具結束)，深層匯入 `src/scan.mjs` 者：`runSyft` 原為同步函式，現與 `runGrype`、`runOsv` 相同須 `await`，三者新增末參數 `timeoutMs`(該工具之時限毫秒)，`runScan` 新增末參數 `timeouts`(`{ syft, grype, 'osv-scanner' }` 各工具時限毫秒之物件)，未傳時讀各自的環境變數。
- 深層匯入 `src/exsbom.mjs` 之 `captureExSbom`：回傳新增 `removedRelationships`；截圖期間意外結束之錯誤訊息由「…本次結果作廢」改為「…意外結束(離開碼 N),本次截圖作廢;ex-sbom.log 摘錄:…」；失敗時錯誤物件帶已算出之 `removedRelationships`。
- **埠之監聽者之身分確認改用 `wsemi` 之 `execProcessPortPidsSync`**(須 `wsemi` ≥ 1.9.32)：Windows 11 26300(KB5127936)之系統 TCP 狀態值錯誤，`netstat -ano` 會整列漏列新起之監聽、對外連線反列 LISTENING，原自行解析 netstat 之確認因而隨機誤判(漏列 ex-sbom 自身即「截圖完成時埠 N 之監聽者已非本次 ex-sbom」，漏列同埠並存之他服務即連到它)；現改查 `netstat` 與 `Get-NetTCPConnection` 之聯集。**呼叫端影響**：①每次確認約 1 秒(同步呼叫；每次擷取約 3 次)；②深層匯入 `src/exsbom.mjs` 者：新增匯出 `portListeners(port, opt)` 與 `ownsPort(port, pid, opt)`(`ownsPort` 原為內部函式)，查詢失敗拋 `查詢埠 N 之監聽者失敗:…`(原為 `netstat 執行失敗:…`)；`parseNetstat` 不再把狀態欄為 `LISTENING` 而外部位址非 `0.0.0.0:0`／`[::]:0` 之列(對外連線)當成監聽，只用於選埠之快照(`listeningPorts`)。

### 外部執行檔改造

- 移除 `opt.fdTools` 與 `fdOut/tools/`：`WScanDep(fpIn, fdOut, opt)` 之 `opt.fdTools` 已移除(給了即 reject；2026-11-06 起第三參數改接受報告用語之選項，見上方〈報告預設文字改為中立…〉)；掃描工具改存於快取，要共用或改位置請設環境變數 `W_BIN_CACHE`(或預先呼叫 `wsd.ensureBins({ cacheDir })`)。原 `fdOut/tools/` 隨產出交付業主之作法取消。
- 掃描工具不再於每次執行時查 GitHub API 取 `releases/latest`，改依 `bin/manifest.json`(版本標籤網址，校驗 SHA-256 與大小)；`result.json` 之 `tools` 仍為各工具之版本標籤，但取自清單。
- 工具之取得移到 `npm install` 之前：工具取不到(離線無快取、校驗不符等)時立即中止，不待安裝掃描目標相依數分鐘後才失敗。
- 移除 `src/download.mjs`(`ensureTool`、`ensureAllTools`、`installVerDir`)及其深層匯入點；改用 `wsd.ensureBins()`(或深層匯入 `w-scan-dep/src/ensureBins.mjs`)，回傳 `{ [檔名]: 絕對路徑 }`，失敗時 reject 帶 `code` 之 Error。
- ex-sbom 等執行檔之路徑由 `<fdTools>/<工具>/<版本>/…` 改為 `<快取>/<sha256>/<檔名>`，Windows 防火牆對新路徑會再詢問一次。
- 新增相依 `wsemi`(`fsEnsureBins`)。

## Documentation
To view documentation or get support, visit [docs](https://yuda-lyu.github.io/w-scan-dep/WScanDep.html).