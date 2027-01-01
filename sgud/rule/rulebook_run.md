# 規則帳本:一次掃描之起訖、輸出資料夾與外部來源之名稱

本檔為 `rulebook.md` 之分冊(2026-12-30 sd1820 立),總說明與〈分冊索引〉見該檔.本檔各條之來源皆為 2026-12 之外部審查發現經重現後之裁定(2026-12-30).

## R-RERUN-01 重跑先刪上次結果,三個結果檔組好才寫,`result.json` 最後

### 規則(程式碼須長成什麼樣)

1. 每次掃描於**全部入口檢查與掃描工具取得皆通過之後、`npm` 執行之前**,以 `src/results.mjs` `clearPrevResults` 刪除上次之 `result.json`、`result.md`、`待更新套件.md` 與 `pics/`:只刪此四項,`fdOut` 內之其他項目不動;依此次序(`result.json` 最先);不存在者略過,不因此建立 `fdOut`.
2. 任一項刪不掉,或刪除未報錯而仍存在,即拋錯中止,訊息含路徑與錯誤碼.三個檔名處若為資料夾,不是本套件所產生,不刪而拋錯.
3. 入口檢查或工具取得未通過而 reject 者,上次之結果維持原狀(什麼都還沒做).
4. 三檔之內容**全部組好**才呼叫 `writeResults`,依 `待更新套件.md` → `result.md` → `result.json` 以 wsemi `fsWriteTextAtomic` 寫出;任一檔失敗即拋錯而不寫其後者.故 `result.json` 存在即代表三檔俱全、屬同一次掃描.
5. 結果檔之檔名只寫於 `src/results.mjs`(其餘出現處為訊息與說明).

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `clearPrevResults\(` 於 `src/` | 定義 `results.mjs`;使用 `WScanDep.mjs` 一處,在 `readToolVersions` 之後、`readCallerRegistry` 之前 | 已套 |
| Grep `writeResults\(` 於 `src/` | 定義 `results.mjs`;使用 `WScanDep.mjs` 一處,在 `buildReport`、`buildUpdateListMd` 之後 | 已套 |
| Grep `writeFile\(` 於 `src/`(程式碼) | `exsbom.mjs`(工作子夾內之 SBOM 副本)、`install.mjs`(隔離資料夾之 `package.json`)、`npmRegistry.mjs`(隔離資料夾之 `.npmrc`):皆為本次執行期之檔,非結果檔 | 刻意不套 |

### 對應測試

`test/api-wsdRerun.test.mjs`〈results of the previous scan〉〈order in which the results are written〉、`test/api-wsdShots.test.mjs`「should write none of the three results when one of them can not be composed」、`test/unit-results.test.mjs`.

## R-ENTRY-SYNC-01 路徑、`opt` 與環境變數於呼叫當下定案

### 規則

1. `WScanDep` 於第一個 `await` 之前即:檢測 `fpIn`、`fdOut`、讀畢 `opt`、讀畢各時限環境變數、`resolve` 兩個路徑、以 `src/callEnv.mjs` `snapshotCallEnv` 取一份環境變數(其中 `W_BIN_CACHE` 與資料夾型之 `W_BIN_MIRROR` 依當下之工作目錄轉為絕對路徑,網址型不動).
2. 其後(`scanTo` 內)不讀 `process.env`、不呼叫 `process.cwd()`、不對相對路徑 `resolve`:取得工具(`ensureBins({ env })`)與每個外部程式(`npm config`、`npm install`、syft、grype、osv-scanner、ex-sbom、`npm ls`)之環境一律用該份副本.
3. 內部函數之 `env` 參數預設 `process.env`,供深層匯入者與單元測試;`WScanDep` 一律明給.新增子行程時同樣須收 `env`.

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `process\.env` 於 `src/`(程式碼) | `callEnv.mjs`(取副本)、各函數之 `env = process.env` 參數預設、`exsbom.mjs` 之 `opt.env \|\| process.env` 與模組載入時之 `SYS32`(`SystemRoot`,作業系統所設) | 已套;`SYS32` 刻意不套(載入時即定,不在掃描途中讀) |
| Grep `process\.cwd` 於 `src/` | 無 | 已套 |
| Grep `resolve\(` 於 `src/`(程式碼,不含 Promise 之 `resolve()`) | `WScanDep.mjs`(`fpIn`)、`layout.mjs`(`fdOut`;另 `assertToolsOutside` 對已為絕對路徑者)、`callEnv.mjs`、`config.mjs`(套件根) | 已套 |

刻意不套:截圖用瀏覽器由 `w-playwright` 啟動,其所讀之 `process.env`(`PLAYWRIGHT_BROWSERS_PATH`、`PWDEBUG` 等)不經本套件(README〈路徑參數〉之後一段已寫明此例外).

### 對應測試

`test/api-wsdRerun.test.mjs`〈paths and environment are fixed when the function is called〉、`test/unit-callEnv.test.mjs`(`binCacheRoot` 與 wsemi 實際取得之位置逐案相同)、`test/unit-updatelist.test.mjs`「npm ls 之環境變數取自呼叫端所給」、`test/unit-spawnFail.test.mjs`「子行程之環境變數取自 opt.env」.

## R-OUT-QUEUE-01 同一行程內對同一 `fdOut` 之掃描依序執行

### 規則

1. 以 wsemi `pmKeyMutex` 排隊,鍵為 `fdOut` 之實體位置(`fsRealPath`,尚未存在者取其既存上層之實體位置)經 wsemi `foldFileName` 折疊大小寫:相對與絕對、大小寫不同、8.3 短名、經目錄連結指向同一處者為同一鍵.不以整串 `toLowerCase` 折疊(詞尾之 `Σ` 轉為 `ς`,尚未建立之兩個寫法得不同之鍵).
2. 前一次失敗不影響後一次;不同鍵互不等候,可同時進行.**輸入檢測(`checkInputs`:`package.json` 之解析、R-PKGJSON-SAME-01、快取根之位置)於呼叫當下即開始**,失敗者立即 reject、不等候.**排隊之先後依呼叫次序**:先入列,輪到時才取檢測之結果(不因檢測快慢而插隊);已拒絕者輪到時不做任何事.輪到時再檢測一次(排隊期間檔案可能已變),仍先於任何下載與刪除;取得工具後以實際路徑再查快取位置者照舊.
3. 只及於同一執行緒.不同行程、不同 worker 執行緒對同一 `fdOut` 同時掃描者不支援(README〈已知限制〉).

盤點:Grep `outMutex` 於 `src/` → `WScanDep.mjs` 宣告一處、使用一處;Grep `checkInputs\(` 於 `src/` → 定義一處、呼叫二處(入口、`scanTo`).測試:`test/api-wsdRerun.test.mjs`〈calls on the same output folder run one after another〉(立即拒絕、次序依呼叫、輪到時再檢、詞尾 `Σ`)、`test/api-wsdShots.test.mjs`「should let two scans on different output folders run at the same time」.

## R-PKGJSON-SAME-01 來源不可為隔離安裝之 `package.json`

### 規則

1. `fpIn` 解析所得之 `package.json` 與 `<fdOut>/test/package.json` 為同一檔(wsemi `fsIsSameFile`,`whenUnknown: true`:無法判定者亦拒)即於任何下載、刪除與寫入前 reject.大小寫、`..`、相對路徑、目錄連接點、硬連結、8.3 短名之別稱皆在內.理由:該資料夾之 `node_modules`、`package-lock.json`、`.npmrc` 會刪除改寫.
2. `src/install.mjs` `copyPackageJson` 之「來源即目的處者不複製」仍在(深層匯入者直呼時不毀損來源),`WScanDep` 之路徑不再走到.

盤點:Grep `fsIsSameFile\(` 於 `src/` → `WScanDep.mjs` `checkInputs` 一處.測試:`test/api-wsdRerun.test.mjs`〈the package.json of the isolated install is refused as fpIn〉.

## R-SHOT-ORDER-01 `result.json` 之元件次序

`exsbom.components` 依套件名(碼元次序)→ 版本(含三段版本號者在前、依該三段之數值,同號者如 `9.0.0` 與 `9.0.0-beta` 依碼元次序;不含者依碼元次序)排序,比較器為 `src/cmpComponent.mjs`,於 `src/WScanDep.mjs` 組 `result.json` 處一次完成;不用 `localeCompare`(隨語系而變).`result.md` 之截圖排序(`report.mjs`,`localeCompare`)與 `待更新套件.md` 之彙整次序不在本條.測試:`test/unit-cmpComponent.test.mjs`、`test/api-wsdShots.test.mjs`「should list the components by name and then by version…」.

## R-READONLY-01 寫入隔離資料夾前先移除同名檔,複本一律可寫

### 規則

1. `fdOut/test` 內之 `package.json`(`src/install.mjs` `copyPackageJson`)與 `.npmrc`(`src/npmRegistry.mjs` `writeRegistryNpmrc`)皆先 `rm` 同名檔再以 `writeFile` 寫內容.**不用 `copyFile`**:它連同唯讀屬性一併複製,來源為唯讀時,下次掃描即無法覆寫(`EPERM`).
2. 先讀到來源內容才移除舊複本;來源檔之內容與屬性一律不動.來源即為目的處之檔者(`fpIn` 指向 `fdOut/test`)不複製.
3. 結果檔於 R-RERUN-01 已先刪除,故上次之結果被設為唯讀者亦可重跑.

盤點:Grep `copyFile\(` 於 `src/` → 無(註解除外).測試:`test/api-wsdRerun.test.mjs`〈read-only files〉、`test/unit-results.test.mjs`〈copyPackageJson〉.

## R-PKGJSON-NAME-01 `fpIn` 之檔名判定

1. 唯一站點 `src/pkgJsonPath.mjs`.Windows:所給之檔名,或檔案系統所記之實際檔名(`fsRealPath`,含 8.3 短名與連結之目標),任一不分大小寫等於 `package.json` 即收;其他平台只認所給之檔名逐字相同.
2. 記錄與 `result.json` 之 `source` 照使用者所給之寫法(只轉為絕對路徑).

盤點:Grep `package\.json'` 於 `src/`(程式碼) → `pkgJsonPath.mjs`(判定)、`install.mjs`(目的檔名).測試:`test/unit-pkgJsonPath.test.mjs`、`test/api-wsdRerun.test.mjs`〈name of the package.json given as fpIn〉.

## R-SHOT-NAME-01 截圖檔名同一次掃描內不重複

1. 各漏洞套件截圖之檔名一律由 `src/shotName.mjs` `makeShotNamer()` 給(每次擷取各建一個):`vuln-<淨化後>.png`,已給出者(不分大小寫)依序加 `-2`、`-3`.不重複者之檔名與原來相同.
2. `result.json`、`result.md` 所列之檔名取自擷取時所用者,不由套件名重算.

盤點:Grep `\.screenshot\(` 於 `src/` → `exsbom.mjs` 二處(總覽 `topology-overview.png`、各套件經 `shotNameOf`).測試:`test/unit-shotName.test.mjs`、`test/api-wsdShots.test.mjs`「should write one image for each component …」(不同之圖各對應其套件;僅 `/` 與 `_` 之別、大小寫之別、非英數三類).

## R-SPAWN-FAIL-01 子行程啟動失敗與啟動後之失敗

### 規則

1. **三種啟動失敗皆以拒絕收場**:`spawn` 同步拋錯、其後發出 `error` 事件、`stdout`／`stderr` 不存在.不得成為未捕捉例外,也不得當成無輸出.取不到管道者最多等 2 秒(`STREAM_GRACE_MS`)取得 `error` 事件之原因,未發出者結束該行程後拒絕.
2. `error` 之監聽用 `on`:結束子行程失敗時可再發一次,無監聽者即成未捕捉例外.
3. 啟動前開啟之句柄(ex-sbom 之 log)於其後任何步驟失敗時關閉,錯誤以原因為準(不被關閉失敗遮蔽).
4. 子行程已啟動而其後任何步驟失敗(含關閉 log 失敗)者,先結束該子行程再拒絕.

### 站點全集(Grep `\bspawn\(` 於 `src/`,程式碼 3 處)

| 站點 | 同步拋錯 | `error` 事件 | 無管道 | 啟動後失敗 |
| --- | --- | --- | --- | --- |
| `proc.mjs` `runTool`(syft、grype、osv-scanner、`npm config list`、`npm ls`) | 已套 | 已套(`waitChild`) | 已套 | 已套(`waitChild` 樹狀結束) |
| `install.mjs` `npmInstall` | 已套 | 已套(`waitChild`) | 不適用(`stdio: 'inherit'`) | 已套(同上) |
| `exsbom.mjs` `launchOnce` | 已套(關閉 log) | 已套(換埠重試,用盡即拒絕) | 不適用(輸出導向檔案句柄) | 已套(`stopChild`) |

`spawnSync` 3 處(netstat、netsh、tasklist)以回傳之 `error` 表示失敗,見 R-EXTOOL-TIMEOUT-01.

測試:`test/unit-spawnFail.test.mjs`(替身;不耗盡真實資源).

## R-REPORT-CODE-01 外部值以行內程式碼呈現者經 `mdCode`,多行者經 `mdCodeBlock`

1. `result.md`、`待更新套件.md` 中以行內程式碼呈現外部值(路徑、錯誤原因等)者,一律經 wsemi `mdCode`:圍欄取內容中未出現過之最短反引號長度,內容首尾為反引號者加一空白,換行類字元換成空白.內容不含反引號與換行類字元時,輸出與前後各一個反引號相同.
2. 外部之多行文字(ex-sbom log 摘錄)經 wsemi `mdCodeBlock`(圍欄比內容中最長之連續反引號多 1,至少 3):固定之三個反引號會被內容提早結束,其後之章節併入區塊.
3. 固定文字(如 `` `overrides` ``)不需.

站點全集(Grep `mdCode(Block)?\(` 於 `src/`):`report.mjs` 掃描目標、截圖失敗原因首行、log 摘錄區塊,`updatelist.mjs` 掃描目標,共 4 處;兩檔其餘之反引號皆為固定文字.測試:`test/unit-report.test.mjs`〈ex-sbom failure text does not change the structure of result.md〉(以 markdown-it 解讀)、「含反引號之路徑…」「不含反引號之路徑…」.

## R-EXTKEY-01 以外部來源之名稱當物件鍵

1. **讀**:以套件名、弱點編號、授權名、檔名等外部名稱查表者,用 `Map`／`Set`,或先以 `Object.hasOwn` 判自有鍵;不寫 `表[名稱]` 後以真假判斷.
2. **寫**:以外部名稱為鍵寫入物件者用 wsemi `setOwnKey`,或改用 `Map`.

### 站點全集(2026-12-30 盤點)

盤點指令:Grep `\[[a-zA-Z_.]+\]` 與 `fromEntries|Object\.(assign|create)|setOwnKey|hasOwn` 於 `src/`(程式碼),逐一判讀.

| 站點 | 鍵之來源 | 讀／寫 | 處置 |
| --- | --- | --- | --- |
| `updatelist.mjs` `computeUpdateList` 之 `PACKAGE_NOTES` | 套件名 | 讀 | `Object.hasOwn` |
| `scanOpt.mjs` `normNotes` 之 `out` | 呼叫端所給之套件名 | 寫 | `setOwnKey`(且原型為 `null`) |
| `scanOpt.mjs` `mergePackageNotes` 之 `notes[k]` | 同上 | 讀 | 鍵取自該物件自己之 `Object.keys`,原型為 `null`;不需改 |
| `install.mjs` `npmInstallEnv` 之 `out` | 環境變數名 | 寫 | `setOwnKey` |
| `callEnv.mjs` `snapshotCallEnv` 之 `out[…key]` | 固定之兩個變數名(大小寫照原樣) | 寫 | 不需改(不會是內建成員名) |
| `report.mjs` `REPO_OF[k]`、`toolVersions[k]`;`toolVersions.mjs` `out[t.key]`;`scan.mjs` `status[fmt]`、`scanTimeoutsMs`;`scanOpt.mjs` `MSG[id]`;`WScanDep.mjs` `result.tools` | 本套件之固定名稱 | 讀、寫 | 不需改 |
| `updatelist.mjs` `collectLeaves` 之彙整表、`byOrigin`、`byLeaf`;`report.mjs` `flaggedPackages` 之彙整表;`exsbom.mjs` 之相依圖與佔用表;`install.mjs` `found`;`shotName.mjs` `used` | 套件名、識別碼、埠 | 讀、寫 | 本即 `Map`／`Set` |
| `updatelist.mjs` `findPaths`、`npmRegistry.mjs` `pickRegistrySettings`、`install.mjs` `assertDependenciesOnly` 走訪 `Object.entries(…)` | 套件名、設定名 | 走訪 | 不以名稱索引;不需改 |

測試:`test/unit-updatelist.test.mjs`「名為 constructor、toString、__proto__ 等之套件照常列入…」、`test/unit-scanOpt.test.mjs`、`test/unit-reportOpt.test.mjs`(`__proto__` 為鍵).
