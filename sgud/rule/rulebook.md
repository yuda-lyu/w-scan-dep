# 規則帳本

本檔為套件設計與開發階段之規則帳本(藍圖),為要求程式碼須長成什麼樣,或由規格產出之測試(項目/說明/流程)有哪些,包含軸、單一擁有者、已知限制、破壞性變更紀錄,以及對應是哪些測試檔案或指令等,由agent自行編列、擴充與維護.當前已做到哪些記於`sgud/state/state.md`.過長時依類型拆為`rulebook_<類型>.md`,本檔只留索引.

## 索引

| 條目 | 內容 | 位置 |
| --- | --- | --- |
| R-BIN-ENSURE-01 | 外部執行檔之存放、下載、校驗與離線(摘要,指回制式規格) | 本檔 |
| §2 前置條件 | 開發時不可放寬之處:ex-sbom 服務埠、身分確認、工作目錄、分析失敗偵測、防火牆(2026-10-29 自 `sgud/proc/process.md` 搬入) | 本檔 |
| R-EXSBOM-FAIL-01 | ex-sbom 之任何失敗只作廢截圖;截圖期間意外結束之錯誤訊息附 log 之結束原因(Gitea #24 一建議 2、二) | 本檔 |
| R-EXSBOM-CYCLE-01 | 上傳 ex-sbom 前剔除構成相依循環之關係並回傳剔除者(Gitea #24 一建議 1;上游 ex-sbom v0.2.0 之限制) | 本檔 |
| R-NPM-TIMEOUT-01 | npm install 之時限與逾時之樹狀結束(Gitea #24 三) | 本檔 |
| R-SCAN-TIMEOUT-01 | syft、grype、osv-scanner 之單次時限與逾時之樹狀結束(Gitea #24 三之同類;主控裁定 2026-10-30 run02) | 本檔 |
| R-EXSBOM-PORT-01 | ex-sbom 服務埠之監聽者之身分確認改用 wsemi `execProcessPortPids`(`useSync: true`)(useBoth),不自行解析 netstat;選埠全表快照之 netstat 解析不看狀態欄(2026-10-30 run03,wsemi 1.9.32 報告 §6 第 3 列) | 本檔 |
| R-NPM-REGISTRY-01 | 隔離安裝沿用呼叫端專案之倉庫位址設定:於 `fpIn` 所在資料夾取 `npm config list --json` 之生效 `registry` 與 `@scope:registry`,寫入 `fdOut/test/.npmrc`;只帶位址、不帶 include 等安裝集合設定與認證值;取得失敗拋錯(主控提出,Gitea #27 run02 之範圍外發現,2026-10-30 任務 20261030174519 run01) | 本檔 |
| R-REPORT-TEXT-01 | 報告用語由呼叫端傳入:預設文字與預設套件說明中立(不含使用端之系統名、專案名、計畫名與其現況規劃);`opt.systemName`、`opt.packageNotes`(新增或覆寫套件說明)、`opt.debug`、`opt.funLog`;輸入檢測依 dspec〈輸入參數之檢測機制〉(排程第 330 項,使用者 2026-11-06 裁定) | 本檔 |
| R-SCAN-SCOPE-01 | 掃描範圍只算 dependencies:隔離安裝 `npm install --omit=dev`、`result.json` 之 `scope`、`result.md`／`待更新套件.md` 之範圍說明、`updateList` 只剩正式相依樹、範圍不受呼叫端 npm 設定影響〔子行程環境移除抵消 `--omit=dev` 者＋安裝後驗證,有 dev 套件即拋錯〕(Gitea #27,使用者裁定,2026-10-30 run01、run02) | 本檔 |
| R-PW-ONLY-01 | Chromium 系瀏覽器之啟動一律經自有套件 `w-playwright`(對應其帳本 R-PW-ONLY 與 R-PW-WIRING):`src`、`test`、`toolg` 無 `playwright`／`playwright-core` 之直接匯入,`package.json` 不宣告之;唯一啟動點 `src/exsbom.mjs` 有接線測試(排程第 442 項,2026-11-13 任務 20261113103344 pm-sd) | 本檔 |
| R-EXSBOM-CLOSE-01 | 截圖用瀏覽器之關閉一律經 w-playwright `closeBrowser`(限時;卡住者結束其行程),不使掃描停住(2027-01-02) | `rulebook_exsbom.md` |
| R-PATHIN-01 | 「路徑是否位於某資料夾內」一律用 wsemi `isPathInside`,不自寫分段或字串前綴比對;基準夾本身亦算在內者另加同一路徑判定(排程第 737 項) | 本檔 |
| R-PLAINOBJ-01 | 「是否為一般物件」(dspec 表 O1、§4 V4)一律用 wsemi `isPlainObj`,不自寫判型(排程第 789 項,2026-12-01) | 本檔 |
| R-OPT-READER-01 | `WScanDep` 與 `WScanDep.ensureBins` 之 `opt` 一律經 wsemi `getOptReader` 讀取(dspec §4 V4 丙):只讀自有屬性、每鍵一次;`WScanDep` 之鍵皆一般之鍵,故非一般物件之 `opt` 視為未給,已移除之 `fdTools` 給了即拒(V6);`ensureBins` 轉傳下游之嚴格鍵,故非一般物件或不可讀之 `opt` 拒收(排程第 795 項,2026-12-02;sd795b 依主控裁定恢復 V6 並增 `ensureBins`) | 本檔 |
| R-DATE-01 | 「今日」之日期字串一律取自 wsemi `nowDay2str`(執行主機本地日 `YYYY-MM-DD`,非 UTC 日),不自寫曆法與格式化;每次掃描(或每次產生清單)取一次(排程第 846 項,使用者 2026-12-03 裁示,2026-12-04 任務 20261203194800 rwsd) | 本檔 |
| R-FAKECLOCK-01 | 假冒「現在」之測試工具,無引數之 `new Date()`、`Date()`、`Date.now()` 同取一個來源、依真實經過時間前進,並自檢(排程第 877 項,2026-12-04 任務 20261204081425 sd877) | 本檔 |
| R-PATH-PARAM-01 | 必須之路徑參數(`fpIn`、`fdOut`)給了而無效即拒,先於任何下載、讀取、刪除與寫入(排程第 894 項,2026-12-04) | 本檔 |
| R-SCAN-RESULT-01 | 掃描工具結果檔讀不到、解析失敗或非該工具之結果即失敗,不以空清單代替;osv-scanner 兩次皆 128 且無輸出檔為唯一合法之無結果(排程第 894 項) | 本檔 |
| R-UPDATELIST-01 | 追不出引入路徑之套件明列(清單與 `updateList.untraced`),不略過、不稱無需更新;「外部工具失敗而呈現為無事」之站點全集(排程第 894 項續) | 本檔 |
| R-UPDATELIST-02 | 追引入路徑先以 `npm ls --all` 一次取回整棵樹,取不到或查無者才逐套件查詢(結果與原因同逐套件者) | `rulebook_scan.md` |
| R-WSEMI-REUSE-01 | 存在性判定、數字字串、逾時競速、延遲、JSON 讀檔、自有屬性讀取等用 wsemi 既有函數,不自寫;未換者與理由(排程第 894 項) | 本檔 |
| R-TREEKILL-PATH-01 | 結束子行程樹(`killTree`、`stopChild`)一律經 wsemi `execProcessKillPid`(`useSync: true`)(1.9.114 起以 `System32` 之絕對路徑呼叫 `taskkill.exe`),不經 PATH 以裸名尋找;PATH 前端有同名假檔時仍須結束根行程與 detached 孫行程(2026-12-14 立,2026-12-15 sd1221 改經 wsemi) | 本檔 |
| R-EXTOOL-TIMEOUT-01 | 套件呼叫之每個外部程式皆有單次時限:`npm ls`(`W_NPM_LS_TIMEOUT`,非同步、樹狀結束)、netstat/netsh/行程清單查詢(30 秒)、wsemi 之埠查詢與殺樹(帶 `timeout`)等;站點全集與逾時處置(2026-12-15 sd1221) | 本檔 |
| R-JSON-MSG-01 | 對外之錯誤不帶原生 `JSON.parse` 之訊息(含內容片段):讀 JSON 檔一律經 wsemi `fsReadJson`,解析失敗用固定詞彙,`ENOENT` 回 `null`、其餘帶錯誤碼(2026-12-15 sd1221) | 本檔 |
| R-GENBIN-NET-01 | `toolg/genBinManifest.mjs` 取版本資訊與校驗檔之連線失敗以 wsemi `pmRetry` 重試至多 3 次(HTTP 錯誤不重試)、訊息帶 `cause.code`、解壓外部程式非同步且有時限(2026-12-15 sd1221) | 本檔 |
| R-RERUN-01 | 重跑先刪上次之結果(參數檢測與工具取得通過後、npm 之前;刪不掉即中止),三個結果檔全部組好才依 `待更新套件.md` → `result.md` → `result.json` 原子寫出(2026-12-30 sd1820) | `rulebook_run.md` |
| R-ENTRY-SYNC-01 | 路徑、`opt` 與環境變數於呼叫當下(第一個 `await` 之前)定案,其後各外部程式用該份環境變數(2026-12-30 sd1820) | `rulebook_run.md` |
| R-OUT-QUEUE-01 | 同一行程內對同一 `fdOut`(以實體位置辨識)之掃描依序執行,不同者互不等候;輸入檢測於排隊之前即開始,排隊依呼叫次序(2026-12-30 sd1820;2027-01-02) | `rulebook_run.md` |
| R-PKGJSON-SAME-01 | 來源之 `package.json` 不可為 `<fdOut>/test/package.json`(含各種別稱,無法判定者亦拒),於任何刪除與寫入前 reject(2027-01-02) | `rulebook_run.md` |
| R-SHOT-ORDER-01 | `result.json` 之元件依套件名、版本排序,與語系無關(2027-01-02) | `rulebook_run.md` |
| R-READONLY-01 | 寫入隔離資料夾前先移除同名檔,不用 `copyFile`,複本一律可寫,來源檔不動(2026-12-30 sd1820) | `rulebook_run.md` |
| R-PKGJSON-NAME-01 | `fpIn` 之檔名於 Windows 不分大小寫,並認實際檔名(含 8.3 短名)(2026-12-30 sd1820) | `rulebook_run.md` |
| R-SHOT-NAME-01 | 截圖檔名同一次掃描內不重複(不分大小寫判重,重複者加序號)(2026-12-30 sd1820) | `rulebook_run.md` |
| R-SPAWN-FAIL-01 | 子行程啟動失敗之三種形態皆以拒絕收場;啟動後任何步驟失敗先結束子行程,句柄必關(2026-12-30 sd1820) | `rulebook_run.md` |
| R-REPORT-CODE-01 | 外部值以行內程式碼呈現者經 wsemi `mdCode`,多行者經 `mdCodeBlock`(2026-12-30 sd1820;2027-01-02) | `rulebook_run.md` |
| R-EXTKEY-01 | 以外部來源之名稱當物件鍵:讀先判自有鍵,寫用 `setOwnKey` 或 `Map`;站點全集(2026-12-30 sd1820) | `rulebook_run.md` |
| 改動範圍 → 瀏覽器／連網測試檔 | 改哪些檔時須跑哪些瀏覽器與連外測試,離線輪次之作法 | 本檔末 |

## 分冊索引

2026-12-26 起依類型分冊(只搬移,條號、節號、標題與內容不變).他處所引之「rulebook.md 之某條」依下表找到所在之檔;〈索引〉所寫之「本檔」指拆分前之 `rulebook.md`,所在之檔以本表為準.新增規則時編號續用、寫入所屬分冊,並更新本表.

| 檔 | 內容 | 條號或節 |
|---|---|---|
| `rulebook.md`(本檔) | 總說明、依條之〈索引〉、外部執行檔、改動範圍 → 測試檔(`R-BIN-ENSURE-01` 須留本檔:`test/unit-binsAcquire.test.mjs` 讀本檔比對其文字) | 〈索引〉、R-BIN-ENSURE-01、〈改動範圍 → 瀏覽器／連網測試檔〉 |
| `rulebook_exsbom.md` | ex-sbom 之前置條件、失敗處置、相依循環、服務埠、瀏覽器經 w-playwright | §2 前置條件、R-EXSBOM-FAIL-01、R-EXSBOM-CYCLE-01、R-EXSBOM-PORT-01、R-PW-ONLY-01、R-EXSBOM-CLOSE-01 |
| `rulebook_scan.md` | 只掃 dependencies、隔離安裝之倉庫位址、結果解析失敗、追不出引入路徑、追路徑一次取回 | R-SCAN-SCOPE-01、R-NPM-REGISTRY-01、R-SCAN-RESULT-01、R-UPDATELIST-01、R-UPDATELIST-02 |
| `rulebook_process.md` | npm install、syft／grype／osv-scanner 與各外部程式之時限、樹狀結束、產生器連線、非 Windows | R-NPM-TIMEOUT-01、R-SCAN-TIMEOUT-01、R-TREEKILL-PATH-01、R-EXTOOL-TIMEOUT-01、R-GENBIN-NET-01、R-NOTWIN-01 |
| `rulebook_input.md` | 路徑是否位於資料夾內、一般物件、opt 讀取、必須之路徑參數、用 wsemi 既有函數 | R-PATHIN-01、R-PLAINOBJ-01、R-OPT-READER-01、R-PATH-PARAM-01、R-WSEMI-REUSE-01 |
| `rulebook_report.md` | 報告用語、日期、假時鐘、JSON 訊息 | R-REPORT-TEXT-01、R-DATE-01、R-FAKECLOCK-01、R-JSON-MSG-01 |
| `rulebook_run.md` | 一次掃描之起訖(上次結果之清除、寫出次序、呼叫當下定案、排隊)、輸出資料夾內之複本與檔名、子行程啟動失敗、行內程式碼、外部名稱當鍵 | R-RERUN-01、R-ENTRY-SYNC-01、R-OUT-QUEUE-01、R-PKGJSON-SAME-01、R-SHOT-ORDER-01、R-READONLY-01、R-PKGJSON-NAME-01、R-SHOT-NAME-01、R-SPAWN-FAIL-01、R-REPORT-CODE-01、R-EXTKEY-01 |

## R-BIN-ENSURE-01 外部執行檔之存放、下載、校驗與離線

**規格正本**:`dspec/外部執行檔之存放下載校驗與離線.md`(主控維護,條號 S/M/D/O/E/T 皆指該檔;本節只摘要與記本套件之落實,不重述).共用實作:wsemi `fsEnsureBins`(1.9.27+).

本套件為 **C 類、主幹模式**(`mode: "floating"`,登記於主控帳本 G10):掃描工具須保持新版(使用者 2026-10-28 選),故清單放本 repo 主幹 `bin/manifest.json`,執行時取最新清單,更新工具版本只須推 GitHub,不須發布套件;npm 包內帶同一份作為取不到主幹清單時之基準清單.

### 規則(程式碼須長成什麼樣)

1. **套件端只做三件事**(E2):①提供清單 `bin/manifest.json`(由 `toolg/genBinManifest.mjs` 產生,不手寫);②經 `src/ensureBins.mjs` 取得路徑後啟動;③主函數以靜態屬性 `WScanDep.ensureBins` 匯出(不加具名匯出).不得另寫下載、快取、鏡像、校驗、解壓;不得有 `postinstall`(D1).
2. **清單項**:廠商發布之版本標籤資產網址(`/releases/download/<tag>/…`,不得 `releases/latest`,M2),壓縮檔與解出之執行檔各記 sha256 與大小,`note` 寫明核對依據(廠商 checksums,或「首次下載自算」與日期,M3);repo 內不放任何廠商檔(S3),`bin/` 只有 `manifest.json`.
3. **不入 npm 包**:`.npmignore` 首段完整抄錄 `.gitignore`(含 `/bin-cache/`),其後只有 `/bin/*`、`!/bin/manifest.json`、`/test/_tmp/`(皆註明屬 `dspec/自有套件之npm發布範圍.md` 原則 2 第 1 條;S1、S5);`sgud/`、`docs/`、`test/`、`toolg/` 等 git 版控內容依原則 1 隨包,不得排除(原則 4).本套件 git 版控之 `test/` 僅約 280KB、無 ≥10MB 非程式碼資料,故無第 2 條之排除項.
4. **所啟動之執行檔一律為 `ensureBins` 回傳之路徑**(`<快取>/<sha256>/<檔名>`);執行期之資料交換檔不寫執行檔所在夾(ex-sbom 之工作目錄為 `fdOut/exsbom-work/<pid>-<6 碼>`,`src/exsbom.mjs`;scan 產物在 `fdOut/scan`).
5. **工具取得先於 `npm install`**:取不到(離線無快取、校驗不符)即中止,不待安裝數分鐘後才失敗(`src/WScanDep.mjs` 之 `await ensureBins(…)`;其前只有 `W_NPM_INSTALL_TIMEOUT` 與三個掃描工具時限環境變數之格式驗證,見 R-NPM-TIMEOUT-01、R-SCAN-TIMEOUT-01).
6. **快取位置不可在 `fdOut` 之 `test`/`pics`/`exsbom-work` 內**(`assertToolsOutside`,`src/layout.mjs:18`;位於其內之判定見 R-PATHIN-01):`test` 為 syft 掃描目標,工具放其內會被編入 SBOM;`pics`、`exsbom-work` 每次清除.**檢查先於取得工具**(2026-12-30 sd1820):先以快取根(`src/callEnv.mjs` `binCacheRoot`,規則同 wsemi `fsEnsureBins`:`W_BIN_CACHE` 有值為其下之 `w-scan-dep`,否則 `<套件根>/bin-cache`)判定,位置不當者不下載、不寫入任何檔;取得後再以各執行檔之實際路徑檢查一次.`binCacheRoot` 與實際取得之位置相符,由 `test/unit-callEnv.test.mjs` 逐案核對(wsemi 未公開該解析函數,見回饋 #38).先前版本已留在該處之工具不自動清除.
7. **`opt.fdTools` 已移除**(原則 14 不留相容層;dspec V6):掃描工具之位置只由環境變數 `W_BIN_CACHE`(或 `WScanDep.ensureBins({ cacheDir })`)指定;`WScanDep` 之第三參數 `opt` 給了 `fdTools`(非 `undefined`／`null`,取值拋錯亦同)即 reject `invalid opt.fdTools: removed, use env W_BIN_CACHE (see README 外部執行檔)`,先於任何下載與寫入.2026-12-02 起經 wsemi `getOptReader` 讀(只讀自有屬性、一次;`opt` 為非一般物件時其鍵一概不讀、不拒),見 R-OPT-READER-01 規則 4.〔變更紀錄〕2026-12-02 排程第 795 項首輪曾改為「不讀取、與未宣告之鍵同樣忽略」,主控裁定(sd795b)該任務書與 V6 不符,恢復.(2026-11-06 起第三參數為報告用語之選項 `systemName`、`packageNotes`、`debug`、`funLog`,見 R-REPORT-TEXT-01.)
8. **`floatingManifestUrl` 不轉傳**(清單信任錨為 GitHub 主幹,M5):`src/ensureBins.mjs` 以 `fsEnsureBins('bin/manifest.json', { pkgRoot: ROOT, callerOpt: opt })` 一行呼叫(wsemi 1.9.114 起之 `callerOpt`;2026-12-15 sd1221 取代自寫之 `errOpt`、`forwardOpt`、`NOT_FORWARDED` 約 40 行),`floatingManifestUrl` 與 `pkgRoot` 由 wsemi 排除:不轉傳亦不讀其值(存取器不呼叫);`pkgRoot` 固定為本套件根.另收嚴一項:wsemi 注入用之鍵(`fs`、`crypto`、`Readable`、`pipeline`、`spawn`、`path`)與 `callerOpt` 亦不讀、不採用(原只排除 `pkgRoot`、`floatingManifestUrl`),呼叫端不能經 `WScanDep.ensureBins` 替換注入點(測試:`test/api-ensureBins.test.mjs`「should neither read nor adopt the injection keys of fsEnsureBins …」,存取器讀取計數＋敵意 Proxy,修前紅/修後綠).`opt` 無效時之 `E_ARG`、`step`、訊息與「存取器只讀一次、`this` 為呼叫端之 `opt`」不變.
9. rollup UMD 之 external/globals 含 `url`、`crypto`、`stream`、`stream/promises`、`os`(及 wsemi 所用之 `fs`、`path`、`child_process`),`toolg/gDistRollup.mjs`.
10. **測試取得外部執行檔:集中取得、時限對齊下載預算、跨程序只下載一次**(排程第 632 項,A 類第二批,2026-11-25;規格 §6 E5、§8 T9 使用端條):`mocha --parallel` 之各 worker 為不同行程,需要真執行檔之測試(約 170 MB)首次各自下載會重複且互搶(修前實測:`WScanDep.test.mjs` 與 `api-scanScope.test.mjs` 同時啟動、空快取,syft 下載 2 次/2 行程,而 16 案全綠——全綠不證明只下載一次).
    ① `package.json` 宣告 `wsemi` `^1.9.76` 以上(1.9.75 起 `fsEnsureBins` 跨程序鎖:同一快取只下載一次,他方等候後讀快取;進度事件 `wait`,觀察事件〔`onTrace`〕`lock-wait`、`lock-takeover`;1.9.76 起另有 `fsEnsureBinsBudget`,見 ③).本套件測試與 `src` 皆自 `wsemi/src/fsEnsureBins.mjs`(原始碼)取得,**不經 `dist`**(`dist` 之 UMD 內嵌其建置時之 wsemi,使用端升 wsemi 對其無效,`npm ls` 顯示 deduped 亦會誤導).
    ② **唯一取得點** `test/tools/binsAcquire.mjs` 之 `ensureTestBins(this)`:一次取齊全部 4 個工具(不分檔各取其需),需要真執行檔之測試檔於 `before` 呼叫——`WScanDep.test.mjs` 之 `WScanDep`(其 `wsd` 於 `it` 內隱式取得,須在其前備妥)與 `captureExSbom` 兩個 describe、`api-scanScope.test.mjs` 之獨立 `before`、`unit-runOsv.test.mjs` 之巢狀 describe `with the real osv-scanner`(原只找舊版遺留之 `test/output/tools` 並於找不到時 `this.skip()`,發布包解開之目錄等乾淨環境靜默不跑該案,2026-11-25 發布包配置全套得 1 pending 而發現).任何測試不得因缺工具而 `skip`,亦不得自舊路徑 `test/output/tools` 找工具(`unit-binsAcquire` 掃描).其他測試檔與 `test/tools/` 不得靜態匯入 `src/ensureBins.mjs`(以假套件根複本＋本機假伺服器驗證取得行為者〔`api-ensureBins`、`api-wsdEntry`、`api-ensureBinsLock`〕為動態匯入複本,不在此限).取得失敗即該 hook 紅,不以 `skip` 掩蓋.
    ③ **時限取自 wsemi 之 `fsEnsureBinsBudget`、並行取其 `concurrent: true`,不自寫算式亦不自乘倍數**(排程第 633 項,2026-11-25,2026-12-14 由「自乘 2」改為 `concurrent: true`;規格 §6 E5-3):`binsAcquire.mjs` 之 `binBudgetMs(o)`＝`fsEnsureBinsBudget('bin/manifest.json', { ...o, pkgRoot: 本套件根, totalMs: BIN_TOTAL_MS })`(與 `src/ensureBins.mjs` 交給 `fsEnsureBins` 者同一份清單、同一套件根;鏡像 `W_BIN_MIRROR` 與離線 `W_BIN_OFFLINE` 由 wsemi 自環境變數讀取,與取得同源);`binHookMs(o)`＝`binBudgetMs({ ...o, concurrent: true })`(`fsEnsureBinsBudget` 之並行版,`BIN_PARALLEL_FACTOR` 與自乘 2 已移除),即 `ensureTestBins` 設給 hook 之時限.**並行**:`mocha --parallel` 之等候者最壞要先等他方持有者(上限即一個預算)、他方失敗才自行取得(再一個預算),`concurrent: true` 即涵蓋此情形(wsemi 之算法為各單元預算之兩倍加取清單之上限,故略小於把單一預算自乘 2,差 30000 毫秒).`totalMs` 明給 600000＝wsemi 預設,不縮短(縮短會使慢網路下之測試比實際使用更易逾時,最大之 osv-scanner 59 MB 於 600000 毫秒約需 96 KB/s、300000 毫秒則需約 192 KB/s);預算與傳給 `fsEnsureBins` 之 `totalMs` 同為 `BIN_TOTAL_MS`.固定值(無鏡像、連網)供對照:`BIN_BUDGET_MS`＝3880000 毫秒(約 64.7 分鐘,含取主幹清單之 `stallMs` 30000)、`BIN_HOOK_MS`＝7730000(約 128.8 分鐘;原自乘 2 為 7760000);有鏡像單一行程 7480000、並行 14930000.此為每次嘗試皆耗盡上限之最壞情形(取得失敗多為連線錯誤,數秒內即 reject),網路正常時數十秒;不沿用 mocha 之 180 秒.**本庫測試端不再有自寫算式**(原 `calcBinBudgetMs`、`BIN_STALL_MS`、`BIN_KILL_WAIT_MS` 已移除;`unit-binsAcquire` 掃描 `test/` 與 `test/tools/` 之非註解行不得含 `KILL_WAIT`、`Math.min(…totalMs`、`calcBinBudgetMs`、`lockBudget(` 等算式特徵).預算函式與鎖之對照以行為驗證:`api-ensureBinsLock` 讀持有者鎖檔 `owner.json` 之 `limitMs`(wsemi 實際用之 `lockBudget`),其值之集合(壓縮檔與直接檔各一形狀、`totalMs` 取非預設值)等於 `fsEnsureBinsBudget`(離線、單檔清單)對各檔所求值之集合——此為參照,非算式.
    ④ **真 `npm install` 保留**:`api-scanScope.test.mjs`、`WScanDep.test.mjs` 屬本套件核心功能(掃描已安裝之依賴)之整合測試,不以假 registry 取代;需連 registry(`npm_config_registry` 所指者),**網路不穩時會紅**(README〈測試之網路需求〉).
    ⑤ **驗收以事件為準**:清空 `bin-cache/`(先確認無目錄連結)後平行跑全套,設 `WSD_TEST_BINS_TRACE=<檔>` 並以 `node test/tools/binsTrace.mjs <檔>` 判讀各工具 `download` 恰 1 次(離開碼 0);另以伺服器端請求計數(`api-ensureBinsLock`)與 `fetch` 起始計數為旁證.

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `releases/latest\|api\.github\.com` 於 `src/` | 無 | 已套(改造前 `src/download.mjs:20` 為 `releases/latest`,已刪) |
| Grep `\bfetch\(` 於 `src/` | 僅 `src/exsbom.mjs`(`probeTitle` 對 127.0.0.1/[::1] 探測 ex-sbom 就緒,非下載) | 已套/刻意不套(本機探測) |
| Grep `postinstall` 於 `package.json`、`scripts/` | 無 | 已套 |
| Grep `spawn(\|spawnSync(` 於 `src/` | proc.mjs(`runTool`:syft/grype/osv 之 `spawn`,路徑來自 `tools[…].exePath`,由 scan.mjs 呼叫;`killTree`:逾時之殺樹,2026-12-15 起經 wsemi `execProcessKillPid`(`useSync: true`),proc.mjs 已無自有之 `spawnSync`;2026-10-30 起 scan.mjs 不再直接 `spawnSync`)、exsbom.mjs(ex-sbom,路徑來自 `tools['ex-sbom'].exePath`)、install.mjs(npm install 之 `spawn`;2026-10-29 自 WScanDep.mjs 移入)、updatelist.mjs(2026-12-15 起 npm ls 經 `runTool`,非 `spawnSync`)、exsbom.mjs 之系統指令(netstat、netsh、tasklist 之 `spawnSync`,各帶 30 秒時限;殺樹經 wsemi) | 已套(執行檔路徑皆源自 `ensureBins`) |
| 主控工具 `scan-bins.mjs` 之 `--only w-scan-dep`(盤點外部執行檔之取得是否走 `fsEnsureBins`) | `OK w-scan-dep: 有清單;用 fsEnsureBins` | 已套 |
| Grep `from\s+['"](\.\./)+src/ensureBins\.mjs['"]` 於 `test/`(含 `test/tools/`) | 僅 `test/tools/binsAcquire.mjs`(規則 10 ②) | 已套(`unit-binsAcquire` 接線案以檔案系統掃描,非手列) |
| 清空 `bin-cache/` 後 `WSD_TEST_BINS_TRACE=<檔> npm test`,再 `node test/tools/binsTrace.mjs <檔>` | 各工具 `download` 恰 1 次、離開碼 0(規則 10 ⑤) | 已套(2026-11-25 驗收,數字見報告) |
| `npm pack --dry-run --json` | 無外部執行檔與壓縮檔(`.exe`、`.dll`、`.node`、`.msi`、`.zip`、`.7z`、`.gz`、`.tgz`、`.NNN`);`bin/` 只有 `bin/manifest.json`;無 `CLAUDE*.md`、`tmp/`、`test/_tmp/`、`.env`;`sgud/state/state.md` 與 `test/tools/` 隨包(2026-11-02 起,npm 發布範圍原則 2〈套件測試之 npm 包檢查〉) | 已套(T1,`test/unit-binManifest.test.mjs`) |

改造前(HEAD `8529d52`)站點全集與改後對照(`file:line`):

| 站點 | 改前 | 改後 |
| --- | --- | --- |
| 查最新版 | `src/download.mjs:19-27` `fetchLatestRelease`(GitHub API `releases/latest`) | 刪;清單 `bin/manifest.json`(版本標籤網址) |
| 下載 | `src/download.mjs:29-35` `downloadTo`(`fetch`+`writeFile`,無校驗) | 刪;wsemi `fsDownloadFileVerify`(經 `fsEnsureBins`) |
| 解壓 | `src/download.mjs:38-48` `unzipAndFindExe`(`spawnSync` bsdtar) | 刪;`fsEnsureBins` 解壓並校驗 `extract` |
| 版本夾改名 | `src/download.mjs:70-92` `installVerDir` | 刪;`fsEnsureBins` 原子更名進快取 |
| 取得單一/全部工具 | `src/download.mjs:95-148` `ensureTool`、`ensureAllTools`;呼叫端 `src/WScanDep.mjs:144` | 刪;`src/WScanDep.mjs:141` `await ensureBins({ onProgress })` |
| 啟動路徑 | `src/scan.mjs` 之 `runScan`、`src/WScanDep.mjs`(`tools[…].exePath`) | 同行不變,`tools` 來自 `readToolVersions(bins)`(`src/toolVersions.mjs`),路徑即 `ensureBins` 回傳 |
| 共用工具夾 | `src/config.mjs:11` `TOOLS_DIR`、`src/layout.mjs:15-35` `opt.fdTools`/`toolsDir` | 刪;`W_BIN_CACHE`/`cacheDir`,`assertToolsOutside` |
| 資產比對 | `src/config.mjs:24-57` `TOOLS[].matchAsset/kind` | 刪;`TOOLS` 只留 `key/repo/exeName`;資產名在 `toolg/genBinManifest.mjs` 之 `VENDORS` |

### 對應測試(規格 §8)

| 規格項 | 測試檔 | 說明 |
| --- | --- | --- |
| T1 | `test/unit-binManifest.test.mjs` | `npm pack --dry-run`:先放誘餌檔(`bin/__decoy__.exe`、`.zip.001`、`.tgz`、`bin-cache/…`、`test/_tmp/…`、`tmp/…`、`CLAUDE__decoy__.md`、`.env`),包內無外部執行檔與壓縮檔、`CLAUDE*.md`、`tmp/`、`test/_tmp/`、`.env`,`bin/` 只有 `manifest.json`;反向斷言 `sgud/state/state.md`、`test/tools/` 隨包.不斷言 `sgud/`、`docs/`、`test/`、`toolg/` 等不在(原則 2①);本案原無大小上限斷言,未增設(原則 2②) |
| T2(廠商檔改驗網址) | `test/unit-binManifest.test.mjs` | 每項為廠商 repo 之版本標籤資產網址,非 `releases/latest`;sha256/size/extract/note 俱全;repo 內無廠商檔 |
| M1/M2 schema | `test/unit-binManifest.test.mjs` | `fsEnsureBins` 離線空快取得 `E_OFFLINE_MISSING`(非 `E_MANIFEST`) |
| T3 | `test/api-ensureBins.test.mjs` | 本機 HTTP 伺服器扮 GitHub(主幹清單與標籤資產):首次下載→校驗→快取;第二次只取清單、不再下載資產;離線零請求 |
| T4 | 同上 | 同長度竄改、短少、解出檔雜湊錯、404 → `E_HASH_MISMATCH`/`E_SIZE_MISMATCH`/`E_HTTP`,不留檔 |
| T5 | 同上 | `W_BIN_MIRROR` 本地資料夾:離線取得;鏡像檔被竄改→`E_OFFLINE_MISSING`;連網時鏡像優先於 GitHub |
| T6 | 同上 | `W_BIN_OFFLINE=1` 無快取無鏡像→`E_OFFLINE_MISSING`;斷言 `err.code` 與 `err.missing[]` 之欄位(名稱、sha256、大小、`cachePath`、`mirrorPath`〔有鏡像時〕、`url`、`member`、`archive`),訊息只斷言含檔名、**不含** sha256、大小與路徑(V20;2026-11-18 wsemi 1.9.64 起;另有指定空鏡像之案驗 `mirrorPath`) |
| T7 | 同上 | 快取檔同長度竄改、截短→重新取得 |
| T8 | 同上 | 主幹清單 404、非 JSON、schema 錯→用基準清單 |
| 套件根與 cwd 無關、不轉傳 `floatingManifestUrl` | 同上 | 子行程於他處 cwd 載入;傳入非本 repo 之網址仍取標準主幹清單 |
| `ensureBins(opt)` 之 `opt`(2026-12-02 sd795b;R-OPT-READER-01 規則 7) | 同上〈opt of ensureBins (V4)〉 | 非一般物件或不可讀之 `opt` 拒收;一般物件之自有屬性轉傳、`floatingManifestUrl` 與 `pkgRoot` 不轉傳亦不讀;Proxy 經描述子取值;存取器拋錯由下游以 `E_ARG` 拒絕(各案細節見 R-OPT-READER-01〈對應測試〉) |
| 主函數類入口 | `test/api-wsdEntry.test.mjs` | 攔截全域 `fetch`(斷言除本機迴圈位址外未被呼叫)與 `child_process.spawn/spawnSync`(斷言啟動者為 `ensureBins` 回傳之快取路徑、工作目錄為 `exsbom-work`);取得先於 `npm install`(2026-10-29 起 npm install 經 `spawn`);快取在 `fdOut/test` 內被拒;`opt.fdTools` 給了被拒(V6,規則 7)、非一般物件之 `opt` 視為未給(2026-12-02 起,R-OPT-READER-01;第三參數 `opt` 之報告用語見 R-REPORT-TEXT-01);靜態屬性匯出 |
| 版本推得 | `test/unit-toolVersions.test.mjs` | 以 sha256 比對基準清單與主幹清單副本取得版本標籤;不符為 `unknown` |
| E5/T9 使用端條(規則 10 ①) | `test/api-ensureBinsLock.test.mjs` | 4 個真行程(子行程 `test/tools/ensureBinsLockChild.mjs`)同時取同一空快取,經假套件根複本之 `src/ensureBins.mjs`(載入 node_modules 之 wsemi 原始碼)與本機 HTTP 伺服器:每個資產伺服器端只被請求 1 次、各工具 `download` 事件恰 1 次、至少 N-1 個行程回報 `lock-wait`(伺服器扣住資產回應直到收到事件才放行,不以延時同步)、他方等候後命中快取、無 `lock-skip`/逾時、不留 `.lock-*`/`.work-*`;再取一次不再下載;持有者鎖檔 `owner.json` 之 `limitMs` 逐值等於 `fsEnsureBinsBudget`(離線、單檔清單、`totalMs` 非預設值)之值(預算函式與鎖同一算式之參照).wsemi 1.9.74(無鎖)下此案紅(syft、grype 各 4 次) |
| 規則 10 ②③⑤ | `test/unit-binsAcquire.test.mjs` | wsemi 宣告與安裝版本 ≥ 1.9.76 且 `src/ensureBins.mjs`、`binsAcquire.mjs`(`fsEnsureBinsBudget`)皆經原始碼匯入(非 dist)、載入之 `fsEnsureBinsCore` 帶鎖;時限取得法(③):`BIN_BUDGET_MS`＝`fsEnsureBinsBudget` 對本庫清單與 `totalMs` 600000 之值且 `BIN_HOOK_MS` 為其 2 倍、鏡像與離線由環境變數決定(同取得)、預算函式拋錯不被吞、`test/` 與 `test/tools/` 無自寫算式特徵且預算與取得用同一份清單;`ensureTestBins` 之參數與時限(替身 `ensure`、替身 `budget` 回固定值 → hook 時限＝2×該值,並斷言傳給預算函式之清單、套件根、`totalMs` 與取得者一致;無 mocha context 亦求預算)、事件記錄與 `binsTrace` 判讀(含命令列離開碼 0/1/2)、各測試檔之接線(逐 describe 於首案前取得;無他檔靜態匯入 `src/ensureBins.mjs`) |
| 工具位置防呆 | `test/unit-layout.test.mjs` | `assertToolsOutside`(表列案與接線見 R-PATHIN-01) |
| 更新工具 | `test/unit-genBinManifest.test.mjs` | 本機假 GitHub API:標籤網址、checksums 與 API digest 雙重核對、`--only`/`--tag`、拒絕 draft/prerelease/無可核對來源 |

執行方式:`npm test`(全套,含需連網之 `test/WScanDep.test.mjs`「test」案——完整掃描,首次會下載 162MB 並以新快取路徑啟動 ex-sbom,Windows 防火牆會詢問一次;另 `api-scanScope.test.mjs` 連真 registry 做 `npm install`,網路不穩時會紅,規則 10 ④);離線受影響測試:`npx mocha --no-parallel "test/unit-*.test.mjs" "test/api-*.test.mjs" --timeout 180000`.

已知缺口(規則 10):①接線守門(`unit-binsAcquire` 接線案)只硬編 `WScanDep.test.mjs`、`api-scanScope.test.mjs`、`unit-runOsv.test.mjs` 三檔,並禁止測試 `skip` 與自舊路徑找工具、禁止他檔靜態匯入 `src/ensureBins.mjs`;**新增需真執行檔之測試檔須自行於 `before` 呼叫 `ensureTestBins(this)`**(經 `WScanDep`、動態匯入或自備路徑跑真工具者守門抓不到;鎖仍保證只下載一次,但其 `it` 落在 mocha 預設時限內);②雜湊不符重取主幹清單、持有者失敗後等候者自行重試之路徑,預算不涵蓋(失敗路徑,測試本就紅);③取齊 4 工具使 `api-scanScope` 多取不需要之 3 檔(規則 10 ② 之取捨);④主幹清單形狀可能與基準清單不同,預算依基準清單推得.

已知限制:廠商檔之真實 sha256/size 無法離線驗證(測試只驗清單形式與流程);由 `toolg/genBinManifest.mjs` 於產生時以廠商 checksums 與 GitHub API digest 雙重核對,並於 2026-10-29 以真實網路跑 `ensureBins` 取得四個檔、解壓並校驗通過(見報告).

## 改動範圍 → 瀏覽器／連網測試檔

本套件無像素標準圖.「連網」指會向外部資料來源(npm registry、漏洞資料庫、GitHub)發請求;禁止連網之輪次不得跑,須於報告列為未跑.

| 改動範圍 | 瀏覽器／真執行檔測試 | 是否連網 |
| --- | --- | --- |
| `src/exsbom.mjs` | `test/WScanDep.test.mjs`〈captureExSbom〉;`test/api-wsdEntry.test.mjs` 之崩潰案、`test/api-exsbomPort.test.mjs` 與 `test/api-exsbomLog.test.mjs`(替身 ex-sbom;後者起 headless shell) | 〈captureExSbom〉中上傳 SBOM 之案連網;其餘否 |
| `src/WScanDep.mjs`、`src/scan.mjs`、`src/report.mjs`、`src/updatelist.mjs` | `test/WScanDep.test.mjs`「test」(完整掃描) | 是 |
| `src/install.mjs`、`src/npmRegistry.mjs` | `test/api-scanScope.test.mjs` | 是 |
| `src/updatelist.mjs`、`src/proc.mjs`(2026-12-15;sd1221b) | `test/api-updatelistTimeout.test.mjs`(真實行程＋假 npm)、`test/api-runToolHostExit.test.mjs`(真子行程)、`test/api-killTreePath.test.mjs`、`test/unit-updatelist.test.mjs`、`test/unit-proc.test.mjs`、`test/unit-sysToolTimeout.test.mjs` | 否 |
| `toolg/genBinManifest.mjs`(2026-12-15;sd1221b) | `test/unit-genBinManifest.test.mjs`(本機假伺服器,送一半本體即切斷連線、本體不傳完) | 否 |
| 其他 | `test/unit-*`、`test/api-*`(除 `api-scanScope`) | 否——惟 `test/unit-runOsv.test.mjs` 之真 osv-scanner 案經 `ensureTestBins` 取執行檔:快取未備妥會下載、未設 `W_BIN_OFFLINE=1` 時仍連 GitHub 取主幹清單 |

不連網可跑之 `test/WScanDep.test.mjs` 案:`--grep "opt.fdTools 已移除|SBOM 無法解析|候選埠全被占用|執行檔無法啟動"`.離線跑法:`W_BIN_OFFLINE=1`(快取須已備妥)＋代理環境變數指向本機未開之埠(原生執行檔)＋以預載模組拒絕 node 之非迴圈連線與查名.
