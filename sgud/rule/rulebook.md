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
| R-PATHIN-01 | 「路徑是否位於某資料夾內」一律用 wsemi `isPathInside`,不自寫分段或字串前綴比對;基準夾本身亦算在內者另加同一路徑判定(排程第 737 項) | 本檔 |
| R-PLAINOBJ-01 | 「是否為一般物件」(dspec 表 O1、§4 V4)一律用 wsemi `isPlainObj`,不自寫判型(排程第 789 項,2026-12-01) | 本檔 |
| R-OPT-READER-01 | `WScanDep` 與 `WScanDep.ensureBins` 之 `opt` 一律經 wsemi `getOptReader` 讀取(dspec §4 V4 丙):只讀自有屬性、每鍵一次;`WScanDep` 之鍵皆一般之鍵,故非一般物件之 `opt` 視為未給,已移除之 `fdTools` 給了即拒(V6);`ensureBins` 轉傳下游之嚴格鍵,故非一般物件或不可讀之 `opt` 拒收(排程第 795 項,2026-12-02;sd795b 依主控裁定恢復 V6 並增 `ensureBins`) | 本檔 |
| R-DATE-01 | 「今日」之日期字串一律取自 wsemi `nowDay2str`(執行主機本地日 `YYYY-MM-DD`,非 UTC 日),不自寫曆法與格式化;每次掃描(或每次產生清單)取一次(排程第 846 項,使用者 2026-12-03 裁示,2026-12-04 任務 20261203194800 rwsd) | 本檔 |
| R-FAKECLOCK-01 | 假冒「現在」之測試工具,無引數之 `new Date()`、`Date()`、`Date.now()` 同取一個來源、依真實經過時間前進,並自檢(排程第 877 項,2026-12-04 任務 20261204081425 sd877) | 本檔 |
| R-PATH-PARAM-01 | 必須之路徑參數(`fpIn`、`fdOut`)給了而無效即拒,先於任何下載、讀取、刪除與寫入(排程第 894 項,2026-12-04) | 本檔 |
| R-SCAN-RESULT-01 | 掃描工具結果檔讀不到、解析失敗或非該工具之結果即失敗,不以空清單代替;osv-scanner 兩次皆 128 且無輸出檔為唯一合法之無結果(排程第 894 項) | 本檔 |
| R-UPDATELIST-01 | 追不出引入路徑之套件明列(清單與 `updateList.untraced`),不略過、不稱無需更新;「外部工具失敗而呈現為無事」之站點全集(排程第 894 項續) | 本檔 |
| R-WSEMI-REUSE-01 | 存在性判定、數字字串、逾時競速、延遲、JSON 讀檔、自有屬性讀取等用 wsemi 既有函數,不自寫;未換者與理由(排程第 894 項) | 本檔 |
| R-TREEKILL-PATH-01 | 結束子行程樹(`killTree`、`stopChild`)一律經 wsemi `execProcessKillPid`(`useSync: true`)(1.9.114 起以 `System32` 之絕對路徑呼叫 `taskkill.exe`),不經 PATH 以裸名尋找;PATH 前端有同名假檔時仍須結束根行程與 detached 孫行程(2026-12-14 立,2026-12-15 sd1221 改經 wsemi) | 本檔 |
| R-EXTOOL-TIMEOUT-01 | 套件呼叫之每個外部程式皆有單次時限:`npm ls`(`W_NPM_LS_TIMEOUT`,非同步、樹狀結束)、netstat/netsh/tasklist(30 秒)、wsemi 之埠查詢與殺樹(帶 `timeout`)等;站點全集與逾時處置(2026-12-15 sd1221) | 本檔 |
| R-JSON-MSG-01 | 對外之錯誤不帶原生 `JSON.parse` 之訊息(含內容片段):讀 JSON 檔一律經 wsemi `fsReadJson`,解析失敗用固定詞彙,`ENOENT` 回 `null`、其餘帶錯誤碼(2026-12-15 sd1221) | 本檔 |
| R-GENBIN-NET-01 | `toolg/genBinManifest.mjs` 取版本資訊與校驗檔之連線失敗以 wsemi `pmRetry` 重試至多 3 次(HTTP 錯誤不重試)、訊息帶 `cause.code`、解壓外部程式非同步且有時限(2026-12-15 sd1221) | 本檔 |
| 改動範圍 → 瀏覽器／連網測試檔 | 改哪些檔時須跑哪些瀏覽器與連外測試,離線輪次之作法 | 本檔末 |

## R-BIN-ENSURE-01 外部執行檔之存放、下載、校驗與離線

**規格正本**:`dspec/外部執行檔之存放下載校驗與離線.md`(主控維護,條號 S/M/D/O/E/T 皆指該檔;本節只摘要與記本套件之落實,不重述).共用實作:wsemi `fsEnsureBins`(1.9.27+).

本套件為 **C 類、主幹模式**(`mode: "floating"`,登記於主控帳本 G10):掃描工具須保持新版(使用者 2026-10-28 選),故清單放本 repo 主幹 `bin/manifest.json`,執行時取最新清單,更新工具版本只須推 GitHub,不須發布套件;npm 包內帶同一份作為取不到主幹清單時之基準清單.

### 規則(程式碼須長成什麼樣)

1. **套件端只做三件事**(E2):①提供清單 `bin/manifest.json`(由 `toolg/genBinManifest.mjs` 產生,不手寫);②經 `src/ensureBins.mjs` 取得路徑後啟動;③主函數以靜態屬性 `WScanDep.ensureBins` 匯出(不加具名匯出).不得另寫下載、快取、鏡像、校驗、解壓;不得有 `postinstall`(D1).
2. **清單項**:廠商發布之版本標籤資產網址(`/releases/download/<tag>/…`,不得 `releases/latest`,M2),壓縮檔與解出之執行檔各記 sha256 與大小,`note` 寫明核對依據(廠商 checksums,或「首次下載自算」與日期,M3);repo 內不放任何廠商檔(S3),`bin/` 只有 `manifest.json`.
3. **不入 npm 包**:`.npmignore` 首段完整抄錄 `.gitignore`(含 `/bin-cache/`),其後只有 `/bin/*`、`!/bin/manifest.json`、`/test/_tmp/`(皆註明屬 `dspec/自有套件之npm發布範圍.md` 原則 2 第 1 條;S1、S5);`sgud/`、`docs/`、`test/`、`toolg/` 等 git 版控內容依原則 1 隨包,不得排除(原則 4).本套件 git 版控之 `test/` 僅約 280KB、無 ≥10MB 非程式碼資料,故無第 2 條之排除項.
4. **所啟動之執行檔一律為 `ensureBins` 回傳之路徑**(`<快取>/<sha256>/<檔名>`);執行期之資料交換檔不寫執行檔所在夾(ex-sbom 之工作目錄為 `fdOut/exsbom-work/<pid>-<6 碼>`,`src/exsbom.mjs`;scan 產物在 `fdOut/scan`).
5. **工具取得先於 `npm install`**:取不到(離線無快取、校驗不符)即中止,不待安裝數分鐘後才失敗(`src/WScanDep.mjs` 之 `await ensureBins(…)`;其前只有 `W_NPM_INSTALL_TIMEOUT` 與三個掃描工具時限環境變數之格式驗證,見 R-NPM-TIMEOUT-01、R-SCAN-TIMEOUT-01).
6. **快取位置不可在 `fdOut` 之 `test`/`pics`/`exsbom-work` 內**(`assertToolsOutside`,`src/layout.mjs:18`;位於其內之判定見 R-PATHIN-01):`test` 為 syft 掃描目標,工具放其內會被編入 SBOM;`pics`、`exsbom-work` 每次清除.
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

## 2. 前置條件

(2026-10-29 自 `sgud/proc/process.md` 搬入,節號與標題不變;防火牆一條因執行檔路徑改為快取而更新)

- **ex-sbom 服務埠（2026-10-03 起自動選用）**：自 18080 起依序至 18180，取第一個未被監聽（任一位址）且非系統保留之埠（`src/config.mjs`、`src/exsbom.mjs` `startExSbom`），不必再淨空 8080。刻意避開 8080（前端開發伺服器常用，掃描期間占用會使其無法啟動）。ex-sbom 讀 `PORT` 環境變數（v0.2.0 `main.go:56-59`），本套件會覆寫呼叫端已設之 `PORT`。
  - **身分確認**：就緒須「頁面標題為 ex-sbom」且「該埠之監聽 PID 恰為本次子程序」。理由（實測）：埠被占用時 ex-sbom 印 bind 錯誤後以**離開碼 0** 結束；只綁 127.0.0.1 之服務可與 ex-sbom（綁 0.0.0.0、[::]）**同埠並存**——只認標題會連到別人。就緒前子程序結束即換下一個埠，最多 5 次；截圖期間子程序結束即中止截圖（2026-10-29 起 `WScanDep` 只作廢截圖、掃描結果照常寫出，見 R-EXSBOM-FAIL-01；「該埠可能已被他掃描接手」之防護不變）。
  - 區間內被占用之埠會記錄占用者 PID 與程式名（不自動結束他人程序）。
  - **曾有之限制（2026-10-30 run03 已解，見 R-EXSBOM-PORT-01）**：身分確認原依作業系統 TCP 表（自行解析 `netstat -ano`）。Windows 11 26300（KB5127936）之系統 TCP 狀態值錯誤，`netstat -ano` 整列漏列新起之監聽（本機實測新起之監聽約半數不在輸出中）、對外連線反列 LISTENING，使就緒或截圖完成時之確認誤判：漏列他服務之 127.0.0.1 監聽列而連到它，或漏列 ex-sbom 自身而判為「監聽者已非本次」。2026-10-30 起身分確認改用 wsemi `execProcessPortPids(port, { useSync: true, useBoth: true })`（netstat 與 `Get-NetTCPConnection` 取聯集），不再自行解析 netstat。
- **Windows 防火牆**：ex-sbom 以 `r.Run(":" + port)` 監聽全部網路介面（v0.2.0 `main.go:79`，無法設定只綁本機），防火牆依**執行檔完整路徑**對每個新路徑詢問一次並建 TCP/UDP 兩條規則（本機連接埠為「任一」，故改埠不會再詢問，實測）。選「取消」（封鎖）掃描照常完成——連線走本機迴圈位址（實測：本機 `test/output/tools` 之 ex-sbom 為封鎖規則，掃描與截圖照常）；選「允許」則掃描期間對私人與公用網路開放。
  - **2026-10-29 起執行檔路徑為 `<快取>/<sha256>/ex-sbom.exe`**（預設 `<套件根>/bin-cache/`，或 `W_BIN_CACHE`）：同一版本只在第一次詢問；ex-sbom 換版（sha256 變）即新路徑、再詢問一次。
  - **agent 實跑掃描時，ex-sbom 只能從已有規則之路徑執行**：舊版遺留之 `test/output/tools/ex-sbom/<版>/ex-sbom.exe` 已有規則（2026-11-25 起 `test/WScanDep.test.mjs` 之 `captureExSbom` 案不再沿用該路徑，一律經 `ensureTestBins` 取得快取路徑 `bin-cache/<sha256>/ex-sbom.exe`，本機該路徑亦已有 Allow 規則；於發布包解開之目錄等新路徑首次跑全套會再詢問並留下規則，2026-11-25 即留下兩條 Block 規則）；`ensureBins` 快取內之新路徑首次執行會跳詢問、留下規則——勿在 agent 自動化中首次啟動（2026-10-02 曾因驗收用了新路徑 `tmp/accept/out/tools`，留下兩條「允許」規則）。
- **ex-sbom 工作目錄（2026-10-03 修正）**：ex-sbom 把上傳之 SBOM 以原檔名寫入其工作目錄（v0.2.0 `util/file/temp_file.go:34`），處理完才刪且不檢查刪除結果（`internal/service/sbom/spdx_sbom.go:316`；實測刪除成敗不定，ex-sbom 存活時副本常被其自身占用）。現以 `fdOut/exsbom-work/<pid>-<主機識別 6 碼>-<6 碼>` 為其工作目錄，ex-sbom 結束後才刪；開始時只清名稱相符、屬本主機（主機識別為主機名稱雜湊；1.0.92 以前之 `<pid>-<6 碼>` 照舊清）且建立者已不存在之舊子夾（同號行程存在而啟動於子夾建立之後逾 5 秒者為 PID 重用，視為不存在；查不到啟動時刻者視為仍在）（`src/exsbom.mjs` `cleanStaleWork`，2026-10-30 起匯出供測試；被占用者記警告略過。確定性測試：`test/unit-exsbom.test.mjs`〈exsbom cleanStaleWork〉，占用者以 `test/tools/holdDir.mjs` 模擬——待占用者印出 cwd 並以改名被拒確認確被持有才呼叫，不以延時同步，另有「占用者啟動後 1500 毫秒才進入該目錄」案證明不依賴 spawn 回傳即持有；經真 ex-sbom 之整合案為 `test/WScanDep.test.mjs`「清除前次殘留之工作子夾…」，受本機 TCP 表異常影響）。修正前副本落在呼叫端 cwd（本 repo 根目錄之 `syft.spdx.json` 即此來源，已列 .gitignore），並會覆寫、甚至刪除呼叫端 cwd 中之同名檔。此亦使執行期資料不寫入執行檔所在之快取夾（R-BIN-ENSURE-01 規則 4）。
  - 推測（未實測）：內嵌之 osv 掃描可能依 SBOM 所在目錄讀取 `osv-scanner.toml`；修正前會吃到呼叫端 cwd 之設定，修正後不會。
- **ex-sbom 分析失敗之偵測**：ex-sbom 分析失敗時仍回 200、畫面呈「無漏洞」（`spdx_sbom.go:253-267`、`create.go:125-127`）。本套件讀其 log（`exsbom-work/<子夾>/ex-sbom.log`），見副本寫入失敗、SBOM 解析或處理失敗、漏洞掃描失敗即 throw；LEV 查詢失敗只警告。throw 由 `captureExSbom` reject，`WScanDep` 標 `result.json` 之 `exsbom.ok=false`（R-EXSBOM-FAIL-01）。
- **ex-sbom 隨 node 結束**：node 不論如何結束（含 `taskkill /F` 不加 `/T`、Ctrl+C、崩潰），ex-sbom 都會一併結束——libuv 以 Job Object 管理非 detached 子程序（2026-10-03 實測）。故不會留下 ex-sbom 孤兒，最多留下工作子夾（下次掃描清除）。
- 需連外：GitHub（主幹清單與廠商 releases 資產，首次使用；可由 `W_BIN_MIRROR`/`W_BIN_OFFLINE` 改為離線）、npm registry（安裝掃描目標之相依）、grype/osv 漏洞資料庫。
- 需 Playwright 受管之 headless shell（2026-11-13 起經自有套件 `w-playwright` 啟動，本套件不再直接相依 `playwright`，見 R-PW-ONLY-01）；ex-sbom 截圖跑無頭獨立 profile，與使用者瀏覽器無關。

## R-EXSBOM-FAIL-01 ex-sbom 之失敗只作廢截圖;意外結束之訊息附 log 之結束原因

來源:Gitea #24(`建議w-scan-dep修正.md`,提出端使用端)一之建議 2、二;主控裁定 2、4、6(2026-10-29).

### 規則

1. `captureExSbom` 之呼叫點只有一處(`src/WScanDep.mjs:236`),包在 try 內;任何 reject 皆只作廢截圖:`result.json` 之 `exsbom.ok=false`、`exsbom.error=<訊息>`、`overview=null`、`components=[]`、`levelSummary=[]`,刪除 `fdOut/pics`(上次與本次殘缺之截圖皆不留),`result.md` 寫「ex-sbom 截圖失敗,本次無截圖」;syft/grype/osv-scanner 之結果、`result.md`、`待更新套件.md` 照常寫出,`WScanDep` 仍 resolve `'ok'`.
2. 「就緒後子程序結束即中止」與「回傳前重驗埠之監聽者」兩道防護不得移除(該埠可能已被他掃描接手);只是其後果由「整份作廢」改為「只作廢截圖」.
3. `result.json` 之 `exsbom` 鍵固定為 `ok, error, overview, components, levelSummary, removedRelationships`(成功與失敗同形);頂層鍵不變.
4. ex-sbom 子程序結束之原因一律取自其 log 之本次嘗試區段(`exitReasonFromLog`,`src/exsbom.mjs:166`):最後一個行首之 `fatal error:`/`panic:` 行(含其前至多 2 行 `runtime:` 說明)及其後 20 行;無則末 3 個非空行;每行 300 字、總長 1500 字上限.訊息另附離開碼或訊號.頁面操作先失敗時,先等子程序結束事件至多 2 秒再判斷(避免服務消失之頁面錯誤蓋過結束原因).`result.md` 附原因首行與摘錄前 6 行;`待更新套件.md` 註明 ex-sbom 判定之套件未納入.
5. 擇「錯誤訊息附摘錄」而不保留工作子夾:子夾於下次掃描被 `cleanStaleWork` 清除不可靠;原因隨 `exsbom.error` 流到呼叫端;維持「正常結束時 `exsbom-work` 不存在」.

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `captureExSbom\(` 於 `src/` | 只有 `src/WScanDep.mjs:236`(try 內) | 已套 |
| Grep `logReason\(` 於 `src/exsbom.mjs` | 定義 `:219`;使用 `:299`(就緒前結束)、`:311`(未就緒)、`:428`(截圖期間結束) | 已套(三個「子程序結束/未就緒」之站點皆附 log 摘錄) |
| Grep `本次結果作廢` 於 `src/` | 無(已改「本次截圖作廢」) | 已套 |
| `captureExSbom` 之 reject 站點(Grep `throw new Error` 於 `src/exsbom.mjs`) | workRoot 未指定、SBOM 無法解析、無可用之埠、連續 5 次啟動失敗、查詢埠之監聽者失敗(`portListeners` 拋錯,R-EXSBOM-PORT-01;2026-10-30 前為 netstat 失敗)、分析 SBOM 失敗(log fatal)、`ex-sbom.log` 讀不到(R-UPDATELIST-01 規則 5)、截圖完成時埠之監聽者已非本次、截圖期間意外結束、playwright 等候逾時 | 皆經 `WScanDep` 之同一 catch(已套) |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| WScanDep 層:ex-sbom 截圖期間結束 | `test/api-wsdEntry.test.mjs`「should keep the syft, grype and osv-scanner results…」 | 扮演 ex-sbom 之 `test/tools/fakeExSbom.mjs` 於瀏覽器請求後以 Go 之 stack overflow 輸出結束(離開碼 2);斷言 resolve `'ok'`、三種掃描結果、`exsbom.ok=false`、error 含離開碼與 log 之 fatal error、上次截圖已刪、`exsbom-work` 已刪、`result.md` 註明 |
| WScanDep 層:ex-sbom 無法啟動 | 同檔「should obtain the tools by ensureBins before npm install…」 | 攔截 ex-sbom 之 spawn 拋錯 → `exsbom.ok=false` |
| 真 ex-sbom 之 stack overflow 訊息 | `test/WScanDep.test.mjs`「ex-sbom 於截圖期間因 stack overflow 結束…」 | `opt.breakCycles:false` 重現上游缺陷;訊息含 `離開碼 2`、`fatal error: stack overflow`、`getSpdxDependencyDepthMap`,長度 < 2000 |
| 被結束時訊息含離開碼 | 同檔「就緒後 ex-sbom 結束時立即中止…」 | |
| 摘錄函數 | `test/unit-exsbom.test.mjs`〈exsbom exitReasonFromLog〉 | runtime 說明行、panic、只看本次區段、長度上限 |
| 完整掃描之截圖成功 | `test/WScanDep.test.mjs`「test」 | 失敗不再 reject,故斷言 `exsbom.ok===true` |

## R-EXSBOM-CYCLE-01 上傳 ex-sbom 前剔除構成相依循環之關係

來源:Gitea #24 一之建議 1;主控裁定 2、3.上游缺陷(ex-sbom v0.2.0 `internal/service/sbom/spdx_sbom.go:140` `getSpdxDependencyDepthMap` 不記錄已走過之節點,遇循環無限遞迴、`fatal error: stack overflow`、離開碼 2)依專案原則 15 在本套件繞過,**不回報上游**.

### 規則

1. 建圖須與上游一致(2026-10-29 實讀 v0.2.0 原始碼):每筆 `relationships` 為 `spdxElementId → relatedSpdxElement` 之邊、**不看關係類型**;識別碼去 `SPDXRef-` 前綴(外部文件參照取文件名);一端為 `DOCUMENT`、`DocumentRoot-*`、`File-*` 者略過.不得只處理 `DEPENDENCY_OF`.
2. 以深度優先(堆疊迭代,不用遞迴)找回邊:起點先為入度 0 之節點(同上游),再補走其餘;同一對節點之重複關係各自判定.剔除後之圖須無循環.入度 0 之節點走不到之循環亦剔除(刻意):上游之根依 map 走訪順序隨機、其後另補根(`getRootComponents`,定義未讀),只剔除可達者無法保證任何走訪皆不無限遞迴;代價是該循環之節點在拓撲中可能成為第 0 級.可達之循環被剔除之回邊,其指向之節點仍保有樹邊,不會因剔除而變成新根.
3. 無循環時上傳原檔;有剔除時把剔除後之 JSON 寫入本次工作子夾之 `upload/<原檔名>` 再上傳,**syft 之原檔不動**(grype 與 osv-scanner 不受影響).
4. 剔除者回傳為 `removedRelationships: [{ from, to, relationshipType, spdxElementId, relatedSpdxElement }]`(from/to 為 `名稱@版本`,查無套件時為識別碼);無循環為 `[]`;`captureExSbom` 失敗時附於錯誤物件,`WScanDep` 寫入 `result.json`(失敗且尚未算出時為 `null`),`result.md` 附註(截圖成功時).
5. `opt.breakCycles:false` 只供測試重現上游缺陷.

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `setInputFiles` 於 `src/` | 只有 `src/exsbom.mjs:457`,上傳 `uploadPath` | 已套(上傳者即剔除後之檔) |
| Grep `breakDependencyCycles` 於 `src/` | 定義 `src/exsbom.mjs:102`;使用 `captureExSbom` 一處 | 已套 |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 真 ex-sbom:含循環之 SBOM 產出截圖 | `test/WScanDep.test.mjs`「含相依循環之 SBOM…」 | fixture `test/fixtures/cycle.spdx.json`(es-abstract ⇄ string.prototype.trim,has-symbols 自入度 0 走到循環;版本與相依皆經 npm registry 查證);斷言截圖、semver 卡片、剔除清單、原檔不變 |
| 無循環不剔除 | 同檔「無循環之 SBOM 不剔除任何關係…」 | |
| 演算法 | `test/unit-exsbom.test.mjs`〈exsbom breakDependencyCycles〉 | 以 Kahn 拓撲排序獨立判定剔除後無循環;自我循環、三節點循環、重複關係、不看類型、略過 DOCUMENT/DocumentRoot/File、不可達循環、深度 5 萬之鏈 |
| WScanDep 層:失敗時仍列剔除者 | `test/api-wsdEntry.test.mjs` | 見 R-EXSBOM-FAIL-01 |

## R-EXSBOM-PORT-01 ex-sbom 服務埠之監聽者之身分確認(wsemi `execProcessPortPids`(`useSync: true`))

來源:主控派工 run03(2026-10-30);wsemi 1.9.32 `execProcessPortPids`/`execProcessPortPids`(`useSync: true`)(報告 主控任務 20261030064553 之 `run01-修正報告.md` §6 第 3 列)。背景:本機(及 SEMI-WIN-DEV2;Windows 11 26300 + KB5127936)之系統回報 TCP 連線狀態值錯誤,`netstat -ano` 整列漏列新起之監聽、對外連線反列 LISTENING;以 netstat 判斷「誰在監聽某埠」者皆誤判(run01、run02 之全套因此 8 案未綠,主控經驗第三十七節)。

### 規則

1. 「誰在監聽某埠」之判斷(就緒、截圖完成時之重驗、關閉後之釋放確認)一律經 `src/exsbom.mjs` 之 `portListeners(port, opt)`／`ownsPort(port, pid, opt)` → wsemi `execProcessPortPids(port, { useSync: true, useBoth: true, returnDetail: true })`;**不自行解析 netstat**。Windows 下 wsemi 先 netstat、查無或失敗再以 `Get-NetTCPConnection -LocalPort` 確認,`useBoth` 兩者皆查取聯集(netstat 有列出時預設不再查 PowerShell,會漏掉同埠並存之 127.0.0.1 服務);`useBoth` 與 `returnDetail` 皆不可被呼叫端之 `opt` 覆寫(`...opt` 在其前;2026-12-15 sd1221 起 `returnDetail: true` 取明細 `{ ok, pids, msg, … }`,取代原以 `onTrace` 之 settle 事件收失敗訊息)。
2. **查詢失敗即拋錯**(`查詢埠 N 之監聽者失敗:<wsemi 之原因>`,原因取自明細之 `msg`;明細為 `null` 僅埠號不合法〔無從查詢,無明細可取〕,其訊息才取自 `onTrace` 之 settle 事件,同樣拋錯);空陣列才是「已確認無人」,不可以失敗代替。`launchOnce` 之 catch 先結束本次子程序再拋出(不留下占埠之子程序);`captureExSbom` 回傳前重驗之失敗經既有 catch 只作廢截圖(R-EXSBOM-FAIL-01 規則 1);`finally` 之釋放確認失敗時不宣稱「埠已釋放」(只影響 log 訊息)。**2026-12-02(sd777)補:就緒判定(`launchOnce`)與回傳前重驗(`captureExSbom`)兩站點經 `ownsPortRetry` 有界重試**(最多 3 輪、輪間隔 1 秒;暫時性失敗如高負載下 PowerShell 5.1 啟動逾時不使整個流程作廢),各輪皆失敗才拋錯,訊息為最後一輪之原因加「(共查詢 3 次皆失敗)」;已確認之結果(含「另有他服務在監聽」)不是失敗,不重試;**重試用盡不得以 netstat 之部分結果代替**(fail-closed)。**2026-12-15(sd1221):`ownsPortRetry` 改以 wsemi `pmRetry({ maxAttempts: tries, delayMs: retryMs })` 實作**,與原手寫逐項比對皆同——次數(`maxAttempts` 即總查詢數)、固定輪間隔、最後一輪後不再等待、同步拋錯(`ownsPort` 為同步函數)視為該輪失敗、用盡後拋最後一輪之原錯誤並加「(共查詢 N 次皆失敗)」;唯一差異:`tries`(非正整數)或 `retryMs`(非 0～2147483647 之數)給無效值時依 `pmRetry` 視為未給(3 輪、輪間隔 1000×n 毫秒遞增上限 15000),原為 `TypeError` 或改為 10 毫秒之不確定行為(`tries`、`retryMs` 僅內部與測試用,不屬公開選項)。
3. PID 為數字(`Set<number>`);身分確認成立條件為集合**恰為** `{本次子程序之 PID}`。
4. `opt` 僅供測試注入 `{ exec, platform, timeout }`(`exec` 為 spawnSync 形 `(prog, args, { src, timeout, maxBuffer }) => { status, stdout, error }`,以 `src`〔`netstat`、`powershell`、`lsof`〕分派固定輸出;範例 `test/tools/portExecKit.mjs`);`ownsPortRetry` 另收 `{ tries, retryMs }`(預設 3、1000)。
5. 同步呼叫(wsemi 之同步版,阻塞事件迴圈);本 OS 上新起之監聽與無人之埠每次約 0.8～1 秒(`Get-NetTCPConnection` 之 PowerShell 5.1 冷啟動)。ex-sbom 為獨立行程,不受阻塞影響;每次擷取之呼叫數為就緒時 1 輪(就緒輪詢中每輪標題探測成功後各 1 輪)＋回傳前重驗 1 輪;**結束後之釋放確認不再起 PowerShell**(2026-12-02 起改 `listeningPorts()` 之 netstat,只影響 log 訊息,見規則 8)。**每個子指令(netstat、powershell)之逾時預設 20 秒**(`QUERY_TIMEOUT_MS`;wsemi 預設 10 秒,2026-11-30 全庫連動之跟跑中 PowerShell 逾時),每輪最壞約 2×20 秒、3 輪最壞約 2 分鐘(皆同步阻塞)。
6. **選埠用之全表快照 `listeningPorts()`／`parseNetstat` 仍為 netstat**:wsemi 只提供單一埠之查詢、無全表,逐埠查詢每次約 1 秒、不適用於掃描整個埠區間(18080～18180)。其漏列只會使選埠多選到實際被占用之埠,而 ex-sbom 於被占用之埠 bind 失敗即結束(「子程序於就緒前結束」)或身分確認不符,皆換埠重試(`MAX_ATTEMPTS` 5 次、`tried` 不重試同埠)。`parseNetstat` 只以外部位址 `0.0.0.0:0`／`[::]:0` 判定監聽,**不看狀態欄**(2026-10-30 移除 `LISTENING` 之或條件:對外連線反列 LISTENING 不再被當成監聽;方向安全——只會少迴避不存在之占用)。**系統指令之單次時限**(2026-12-15 sd1221,R-EXTOOL-TIMEOUT-01):`listeningPorts()`(netstat)、`excludedPorts()`(netsh,ipv4 與 ipv6 各一次)、`processNames()`(tasklist)之 `spawnSync` 皆帶 `timeout: SYS_TOOL_MS`(30 秒;原無時限,指令不返回即永遠阻塞事件迴圈);逾時之處置各依站點:netstat 拋 `netstat 執行失敗:…`(fail-closed,查不到不可當成沒人占用)、netsh 略過該族、tasklist 回空表(只影響「被誰占用」之提示;逾時、離開碼非 0、帶 `error` 皆然,逾時前寫出之部分輸出不採用,2026-12-16 sd1221b)。
7. **為何身分確認仍須 PowerShell、不以 netstat 為主**(2026-12-02 sd777,維持規則 1):本 OS 之 TCP 表錯誤使 netstat 逐 socket 持續漏列新起之監聽;netstat 只列出本次子程序,不能排除同埠並存之他服務(只綁 127.0.0.1 者,連線優先連到它)也被列出。故 netstat 之結果只是部分,須與 PowerShell(作業系統 API)取聯集。**得不到結果之情形**:netstat/PowerShell 無法執行、逾時、離開碼非 0、輸出無法解析、埠號不合法;**處置**:fail-closed(不回傳 ok、不以空集合或部分結果代替)——暫時性者經規則 2 之重試,用盡即拋錯。
8. **失敗路徑收尾**(2026-12-02 sd777):起了 ex-sbom 子程序之後任一步拋錯,必結束本次子程序及其子孫:`launchOnce` 之 catch 與 `captureExSbom` 之 `finally` 皆經 `stopChild`;`stopChild` 先以 wsemi `execProcessKillPid(child.pid, { useSync: true, timeout: 15000 })`(Windows 為 `System32` 絕對路徑之 `taskkill /F /T /PID`,隱藏視窗;2026-12-15 sd1221 起,原自寫 `spawnSync(taskkill)`)樹狀結束(本次子程序之 handle 仍開著,PID 不會被重用),其結果不採信(不論成敗,其後一律以 `waitExit` 觀察是否真的結束),仍未結束才 `child.kill()`;`child.kill()` 只終止該行程,其再起之子孫(如 `detached` 者)不被波及。`finally` 之釋放確認改 `listeningPorts()`(netstat,不起 PowerShell;子程序已結束時其 socket 由作業系統關閉,netstat 漏列只使訊息偏樂觀),未結束者一律寫「可能未完全關閉」。

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `netstat` 於 `src/` | 只有 `src/exsbom.mjs` 之 `parseNetstat`、`listeningPorts`(選埠全表快照)與註解 | 已套(身分確認不再經 netstat 解析) |
| Grep `listeningPorts\(` 於 `src/` | 定義與 `startExSbom` 之 `opt.snapshot \|\| listeningPorts`(選埠)一處 | 已套(`ownsPort` 與 `finally` 之釋放確認已改 `portListeners`) |
| Grep `ownsPortRetry\(\|ownsPort\(\|portListeners\(` 於 `src/` | 定義(`portListeners`、`ownsPort`、`ownsPortRetry`)、`launchOnce` 就緒(`ownsPortRetry`)、`captureExSbom` 回傳前重驗(`ownsPortRetry`);**`finally` 不再呼叫**(2026-12-02 起改 `listeningPorts()`) | 已套(2 處站點皆 useBoth、有界重試、失敗語意如規則 2) |
| Grep `execProcessKillPid\|taskkill` 於 `src/exsbom.mjs` | `stopChild` 一處 `execProcessKillPid(child.pid, { useSync: true, timeout: 15000 })`;無自寫之 `taskkill`(2026-12-15 起;R-TREEKILL-PATH-01) | 已套(規則 8) |
| Grep `LISTENING` 於 `src/` | 只有註解 | 已套(不看狀態欄) |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 判定與失敗語意(替身) | `test/unit-exsbom.test.mjs`〈exsbom portListeners 與 ownsPort(身分確認)〉 | spawnSync 形之 `opt.exec`(`test/tools/portExecKit.mjs`);恰為本次子程序才 ok、**netstat 漏列而 Get-NetTCPConnection 有**、他服務只在其中一個來源(useBoth 聯集)、無人為空集合不拋錯、不依狀態欄(含對外連線反列 LISTENING)、去重、他埠之列(前綴/後綴相同)不混入、`useBoth` 不可被蓋掉、各種失敗(皆不可執行、PowerShell 逾時/離開碼/無法解析、useBoth 下 PowerShell 失敗不以 netstat 之部分結果代替、exec 拋錯、埠號不合法)皆拋錯含原因 |
| 選埠快照不看狀態欄 | 同檔〈exsbom 選埠與 log 分類〉之 `parseNetstat` 兩案 | 對外連線反列 LISTENING 不收;狀態字錯誤(CLOSED、FIN_WAIT_1)之萬用位址列仍收 |
| 真實環境 | `test/api-exsbomPort.test.mjs` | 真實 netstat、Get-NetTCPConnection 與真實監聽行程(`test/tools/holdPort.mjs`,埠 8991～8996,只綁本機迴圈位址):認得子程序 PID、結束後空集合、同埠並存之他監聽者(127.0.0.1 與 127.0.0.2)、無人之埠;`startExSbom` 以 `NODE_OPTIONS=--import` 預載 `fakeExSbom` 扮 ex-sbom:新起之監聽經真實查詢確認而就緒;在真實 `child_process.spawnSync` 接縫注入 netstat/powershell 失敗 → `startExSbom` 拋錯且埠上不留子程序 |
| 經真 ex-sbom 之整合案(run01、run02 之 8 案) | `test/WScanDep.test.mjs`〈captureExSbom〉、`test/api-wsdEntry.test.mjs` 之崩潰案 | 全套 `npm test` |
| 有界重試與預設逾時(規則 2、5;sd777) | `test/unit-exsbom.test.mjs`〈ownsPortRetry〉與「傳給子指令之逾時預設 20000 毫秒」 | 第 1 次逾時第 2 次成功、第 1 次成功不重試、他服務在監聽不重試、netstat 查到恰為本次而 PowerShell 一律逾時 → 重試 3 輪後拋錯(不回傳 ok)、`tries` 可調、輪間等待(`node:test` 之 `mock.timers` 假時鐘:差 1 毫秒未到期不進下一輪);替身 `seqExec`(`test/tools/portExecKit.mjs`) |
| 暫時性逾時不作廢、持續逾時 fail-closed 且已收尾(規則 2、7、8;sd777) | `test/WScanDep.test.mjs`〈captureExSbom〉2 案、`test/api-exsbomPort.test.mjs` 之「就緒時之身分確認遇 PowerShell 暫時逾時」 | 以 `test/tools/psFault.mjs` 於真實 `child_process.spawnSync` 接縫、依 PowerShell 腳本內之埠鍵注入 ETIMEDOUT(不靠負載):前 2 次逾時 → 重試後完成且結果正確;一律逾時 → 重試 3 次後 fail-closed 拋錯,allSettled 一返回即無殘留 ex-sbom PID、同時執行之另一個照常完成;釋放確認不再起 PowerShell(該埠被注入之查詢次數恰 3) |
| 明細取代 settle 事件、`useBoth`／`returnDetail` 不被覆蓋、`ownsPortRetry` 改 `pmRetry`(規則 1、2、4;sd1221) | `test/unit-exsbom.test.mjs`〈portListeners 與 ownsPort〉〈ownsPortRetry〉 | 失敗訊息取自明細 `msg`、埠號不合法(明細 `null`)仍拋錯含原因、呼叫端 `opt` 帶 `useBoth: false`／`returnDetail: false` 仍取聯集與明細、`tries` 2／5 之輪數與訊息「共查詢 N 次皆失敗」、無效 `tries`(0、負數、小數、非數字、`null`、`NaN`)改用 3 輪且不拋 `TypeError`、同步拋錯之 `exec` 視為該輪失敗 |
| 系統指令單次時限(規則 6;sd1221) | `test/unit-sysToolTimeout.test.mjs` | 攔截 `cp.spawnSync` 回 `ETIMEDOUT`:netstat 拋錯且帶 `timeout: 30000`、netsh 回空且 ipv4/ipv6 各一次各帶 `timeout: 30000`、tasklist 帶 `timeout: 30000` 且經 `startExSbom` 之「無可用之埠」訊息只列 PID;sd1221b:逾時帶部分輸出、離開碼 1 帶輸出、`error`(`ENOBUFS`)帶輸出三案皆只列 PID,正對照(成功)列出映像名稱與 ex-sbom 提示 |
| 樹狀收尾(規則 8;sd777) | `test/api-exsbomPort.test.mjs`「就緒後拋錯 → 本次子程序及其再起之孫行程皆已結束」 | `test/tools/fakeExSbom.mjs` 以 `FAKE_EXSBOM_GRANDCHILD` 另起 `detached` 孫行程(非 detached 者會隨 node 父行程之 job object 一併結束,測不出差異) |

### 已知缺口

- `captureExSbom` 之 `finally` 釋放確認之 log 訊息(「已關閉,埠已釋放」／「可能未完全關閉」)無測試(需整個截圖流程含 playwright 才走到)。
- (2026-12-02 已補)回傳前重驗之「查詢失敗」分支:暫時性與持續性各有 `test/WScanDep.test.mjs` 一案(sd777)。
- `stopChild` 回傳 `false`(taskkill 與 `child.kill()` 皆未能結束)時,`launchOnce` 之失敗分支忽略該結果而續試下一個埠、`captureExSbom` 之 `finally` 只改 log 訊息;無法以替身決定性重現,未改(已 `unref`,不阻止呼叫端退出)。
- `launchOnce` 內 `fh.close()` 若拋錯,子程序尚未納入 `ex` 而不被收尾(開啟之 log 檔關閉失敗,實務上不會發生),未改、無測試。
- Linux/macOS 之 lsof 路徑(wsemi 內)本機未實跑:本套件之 netstat/netsh/tasklist/taskkill 本即只支援 Windows。

## R-NPM-TIMEOUT-01 npm install 之時限

來源:Gitea #24 三;主控裁定 5.

### 規則

1. `npm install`(指令為 `npm install --omit=dev --no-audit --no-fund`,2026-10-30 起只裝正式相依樹,見 R-SCAN-SCOPE-01)只經 `src/install.mjs` 之 `npmInstall`(非同步 `spawn`,`shell:true`,`windowsHide`);逾時以 `taskkill /F /T /PID <cmd.exe>` 結束**整個子行程樹**(只結束 cmd.exe 時 npm 之 node 續跑),回驗子行程已結束後拋 `npm install 逾時(超過 … 未完成),已結束安裝子行程樹(已脫離父子鏈之行程不在內);可設環境變數 W_NPM_INSTALL_TIMEOUT(秒)調整時限`(範圍與呼叫端可結束見 R-EXTOOL-TIMEOUT-01 規則 4、5).等待、樹狀結束、環境變數解析之共用實作在 `src/proc.mjs`(`waitChild`、`killTree`、`timeoutMsFromEnv`;2026-10-30 自 install.mjs 抽出,與 R-SCAN-TIMEOUT-01 共用).
2. 時限只由環境變數 `W_NPM_INSTALL_TIMEOUT`(秒,正數,至多 2147483——超過 2^31-1 毫秒時 `setTimeout` 會改為 1 毫秒)調整;`WScanDep` 之 `opt` 不含時限選項(只有報告用語,R-REPORT-TEXT-01).預設 1200 秒(實測 2000 套件約 4 分鐘,取約 5 倍).值不合法時於任何下載與寫入前拋錯(`src/WScanDep.mjs` 開頭之 `npmInstallTimeoutMs()`),不靜默改用預設.逾時後等子行程結束之計時器於結束時清除(不拖住呼叫端結束);taskkill 失敗時至少結束 cmd.exe,訊息寫「未確認成功」.
3. 非 0 結束之訊息維持 `npm install 失敗(exit N)`.

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `npm install` 於 `src/`(程式碼) | 只有 `src/install.mjs` 之 `npmInstall` | 已套 |
| 同類(連網之外部指令無時限):Grep `spawnSync\(` 於 `src/scan.mjs`、`src/updatelist.mjs` | `scan.mjs` 無 `spawnSync`;syft、grype(可能更新漏洞資料庫)、osv-scanner(查 osv.dev)已改經 `runTool` 加時限(2026-10-30 run02,見 R-SCAN-TIMEOUT-01) | **已套**(三工具);`updatelist.mjs` 之 npm ls 原為 `spawnSync` 而刻意不套(只讀本機 node_modules、不連網),**2026-12-15 sd1221 改為已套**:實測 `ex-sbom.exe --version` 類本機指令亦曾不返回,「本機唯讀」不保證返回,改經 `runTool` 加時限(見 R-EXTOOL-TIMEOUT-01) |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 逾時與樹狀結束 | `test/api-npmInstall.test.mjs` | 真實 npm 對 `test/tools/hangRegistry.mjs`(接受連線永不回應,埠由作業系統配發〔2026-12-15 sd1221 起,原固定 8985〕);時限 15 秒;斷言訊息、不早於時限、registry 確有連線、其後所有連線皆被關閉(npm 行程已結束) |
| 正常完成與非 0 結束 | 同上 | 無相依之安裝於時限內完成;壞 package.json 為 `npm install 失敗(exit N)` |
| 環境變數之解析 | `test/unit-npmInstallTimeout.test.mjs` | 預設、正數秒、非正數拋錯 |
| WScanDep 之串接 | `test/api-wsdEntry.test.mjs`「should stop npm install with a timeout error from W_NPM_INSTALL_TIMEOUT…」「should reject a W_NPM_INSTALL_TIMEOUT that is not a positive number…」 | 時限 5 秒之真實 npm 對無回應 registry(埠由作業系統配發,原固定 8987)→ 逾時、未進入掃描;格式錯誤 → 未取工具、未建 fdOut |

## R-SCAN-TIMEOUT-01 syft、grype、osv-scanner 之單次時限

來源:Gitea #24 三之同類;主控裁定(run01 §10-②,2026-10-30):三工具之 `spawnSync` 比照 R-NPM-TIMEOUT-01 加時限.

### 規則

1. 三工具只經 `src/scan.mjs` 之 `run` → `src/proc.mjs` 之 `runTool`(非同步 `spawn`,不經 shell,`stdio: ['ignore','pipe','pipe']`,`windowsHide`;stdout/stderr 以 Buffer 收集後 utf8 解碼,上限 64 MB,超過結束子行程並拋 `<工具> 執行錯誤: 輸出超過 … 位元組`;`spawn` 同步拋錯與 `error` 事件同樣包成 `<工具> 執行錯誤: …`).以 `exit` 判定結束(已結束者不再 taskkill,避免對已被重用之 PID 動手),其後最多再等 2 秒讓輸出串流收尾(子孫行程仍握著管道時不無限等).不得再用 `spawnSync`(`spawnSync` 之 `timeout` 只結束直接子行程、且阻塞事件迴圈).`runSyft`、`runGrype`、`runOsv`、`runScan` 因而為非同步(`runSyft` 原為同步函式,深層匯入者須 `await`).
2. 時限為**單次執行**(osv-scanner 對 markdown 與 json 各跑一次,各自計時),由環境變數(秒,十進位正數〔可含小數、指數;不收 `0x10` 等進位寫法〕,換算後至少 1 毫秒、至多 2147483 秒;與 `W_NPM_INSTALL_TIMEOUT` 同風格,共用 `timeoutMsFromEnv`)各自調整:`W_SYFT_TIMEOUT`(預設 3600)、`W_GRYPE_TIMEOUT`(預設 1800)、`W_OSV_SCANNER_TIMEOUT`(預設 600).值不合法時於任何下載與寫入前拋錯(`WScanDep` 開頭之 `scanTimeoutsMs()`,與 `npmInstallTimeoutMs()` 同處),不靜默改用預設;`WScanDep` 之 `opt` 不含時限選項(只有報告用語,R-REPORT-TEXT-01).`runSyft`/`runGrype`/`runOsv` 之末參數 `timeoutMs` 與 `runScan` 之 `timeouts` 供內部與測試傳入(未傳時讀該工具自己的環境變數,不讀他工具的).
3. 預設依實測訂定(2026-10-30,真實專案 1364 個元件、865 個頂層套件):

   | 工具 | 實測 | 預設 | 倍數(對實測最大值) |
   | --- | --- | --- | --- |
   | syft | 首次(新裝檔案,冷)81.2 秒;其後 6.5、6.2 秒;**本機被他程序占滿〔CPU 88%〕時 519 秒**(經 `runScan` 實跑,CPU 時間僅 14 秒餘為等待) | 3600 秒 | 6.9 |
   | grype | 冷資料庫(全新 `GRYPE_DB_CACHE_DIR`,下載加掃描)86.1 秒;暖 2.8、2.8、2.9 秒;機器忙碌時暖資料庫 4 秒 | 1800 秒 | 20.9 |
   | osv-scanner(單次;markdown/json 各 3 次) | 2.6~3.5 秒(機器忙碌時 2.6、3.2 秒) | 600 秒 | 171 |

   預設皆明顯大於實測最大值(`test/unit-scanTimeout.test.mjs` 斷言 ≥ 5 倍).**syft 最初訂 600 秒,被同日機器忙碌時之實測 519 秒推翻(僅差 15%),改 3600 秒**;時限只為擋「卡住」,取寬的代價僅是真卡住時多等.grype:冷啟動下載資料庫之時間隨網路速度成比例,取 20 倍;osv-scanner 實測極短,取 10 分鐘以免因 osv.dev 偶發慢而誤判.機器忙碌時 syft 之耗時可差 80 倍以上(6 秒 → 519 秒),預設不可貼近任何一次實測.
4. 逾時以 `taskkill /F /T /PID <工具>`(經 wsemi `execProcessKillPid(pid, { useSync: true, timeout: 15000, returnDetail: true })`,本身亦有 15 秒上限;2026-12-15 sd1221 起,原自寫)結束**整個子行程樹**;時限邊界上工具剛好自行結束(taskkill 回 128 找不到行程,即明細之 `notFound`)視為正常結束、不報逾時.回驗已結束後拋 `<工具> 逾時(超過 … 未完成),已結束 <工具> 子行程樹(已脫離父子鏈之行程不在內);可設環境變數 <變數名>(秒)調整時限`(taskkill 失敗時訊息寫「未確認成功」並至少結束該行程;拋錯前放開子行程之輸出管道,見 R-EXTOOL-TIMEOUT-01 規則 4).逾時使 `WScanDep` 整個 reject(與工具失敗〔非 0 離開碼〕同:不寫出 `result.*`);其後之工具不啟動.
5. 非 0 離開碼仍由呼叫端判斷(`syft 失敗 (code N)`、`grype 失敗 (code N)`、`osv-scanner` 之 0/1/128 為正常),訊息不變;離開碼正常而結果檔讀不到或解析失敗之處置見 R-SCAN-RESULT-01.

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `spawnSync\(` 於 `src/scan.mjs` | 無 | 已套 |
| Grep `runTool\(` 於 `src/` | 定義在 `src/proc.mjs`;呼叫只有 `src/scan.mjs` 之 `run`(syft 一處、grype 一處、osv-scanner 兩處〔markdown、json〕,皆經 `run`) | 已套(4 次呼叫皆有時限) |
| Grep `W_SYFT_TIMEOUT\|W_GRYPE_TIMEOUT\|W_OSV_SCANNER_TIMEOUT` 於 `src/`、`README.md` | `src/scan.mjs` 之 `SCAN_TIMEOUTS`;`src/WScanDep.mjs` 註解與 JSDoc;README 引用區塊〈掃描工具時限〉(在〈外部執行檔〉節之前)與〈Breaking changes〉 | 已套 |
| 同類(其餘外部指令無時限):Grep `spawnSync\(` 於 `src/` | 2026-12-15 sd1221 前:`updatelist.mjs` 之 `npm ls`、`exsbom.mjs` 之 netstat/netsh/tasklist/taskkill 皆無時限(原判「本機指令瞬間完成」而刻意不套);現:`npm ls` 改經 `runTool`、netstat/netsh/tasklist 各帶 30 秒、殺樹經 wsemi(帶 `timeout`) | **已套**(全集與處置見 R-EXTOOL-TIMEOUT-01) |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 逾時與樹狀結束(syft、grype 各一;osv-scanner 見下列 WScanDep 層) | `test/api-scanTimeout.test.mjs` | 替身 `test/tools/hangTool.mjs`(以 `node.exe` 加 `NODE_OPTIONS=--import` 扮演,連上 `hangRegistry`〔埠由作業系統配發,原固定 8988〕後永遠等待,另啟 detached 孫行程亦連線);時限 8 秒(須長於兩個 node 啟動並連線);斷言訊息全文、不早於時限、根與孫行程皆曾連線、其後連線全數關閉.osv-scanner 之第一個參數 `-L` 使 node.exe 於載入 preload 前即以離開碼 9 結束,替身無法接住,故不在本檔 |
| 各工具各用自己的環境變數 | 同上 | `W_SYFT_TIMEOUT` 不合法不影響 grype;`runScan` 以傳入之 `timeouts` 為準且 syft 逾時即中止、不啟動後續工具 |
| 預設與環境變數解析 | `test/unit-scanTimeout.test.mjs`、`test/unit-proc.test.mjs`(`timeoutMsFromEnv`、`fmtMs`、`within`) | 預設 3600/1800/600 秒且 ≥ 實測最大值 5 倍;環境變數名;非正數、非十進位數字(`0x10`)、不足 1 毫秒(`1e-7`)、超過 2147483 秒拋錯;`+5`、前後空白接受(wsemi `isenum`);`within` 之毫秒可為小數 |
| `runTool` 基本行為 | `test/unit-proc.test.mjs`〈runTool〉、〈waitChild, killNote〉 | 收集 stdout/stderr(多位元組字元逐位元組分段輸出仍完整)、非 0 離開碼不拋錯、傳入之 env、執行檔不存在、輸出超量、計時器於先解決時清除、時限邊界上自行結束(taskkill 128)不報逾時、`killNote` 措辭 |
| WScanDep 之串接 | `test/api-wsdEntry.test.mjs`「should stop with a timeout error naming <工具> from <變數> …」(syft、grype、osv-scanner 三案)、「should reject a syft, grype or osv-scanner time limit that is not a positive number…」 | 攔截 `spawn`,卡住之工具改啟動 `hangTool.mjs`(連上埠由作業系統配發之 `hangRegistry`,原固定 8989;時限 8 秒);逾時訊息、樹狀結束、後續工具未啟動、無 `result.json`;不合法值於取工具前拒絕;掃描工具之呼叫序列斷言為 `['npm','tool','tool','tool','tool','spawn']`(以 `spawnSync` 啟動者記為 `spawnSync`,序列不符即失敗) |

## R-SCAN-SCOPE-01 掃描範圍只算 dependencies

來源:Gitea #27(`建議w-scan-dep調整.md`,提出端使用端);使用者裁定(掃描對象為網頁前後端服務或編譯出之 app,只算 `dependencies` 所提供者〔程式碼與其所附之執行檔〕,`devDependencies` 之開發與建置工具不在範圍,其風險由執行機自行掃描或防毒處理);主控裁定 1~5(2026-10-30 run01):採建議 1 之甲案、建議 2、3 照辦、不加掃開發工具之開關、`updateList` 隨之只剩正式相依樹.

背景(實測,2026-10-30):syft 之 `javascript-lock-cataloger` 預設不收 `package-lock.json` 中標 `"dev": true` 者,但 `pe-binary-package-cataloger`、`go-module-binary-cataloger` 掃描安裝所得之檔案,不分正式或開發用——全量安裝時開發用套件所附之執行檔(vite 帶入之 `@esbuild/win32-x64/esbuild.exe`→ Go 標準庫 59 筆;`clipboardy/fallbacks/windows/clipboard_*.exe`)仍被編入 SBOM,範圍不一致.

### 規則

1. **隔離安裝只裝正式相依樹**:`fdOut/test` 之安裝只經 `src/install.mjs` 之 `npmInstall`,指令為 `npm install --omit=dev --no-audit --no-fund`(常數 `NPM_INSTALL_ARGS`)——其餘旗標與 R-NPM-TIMEOUT-01 之時限不變.**不得移除 `--omit=dev`**;**不得加 `--omit=peer`／`--omit=optional`**(正式套件之對等相依與選用相依屬正式相依樹;fixture 之 `peer-only` 擋 `--omit=peer`);**不得改為全量安裝後依名稱刪除 `devDependencies` 所列者**(同時為正式套件之相依者會被誤刪,如 `vue` 為 `vue-router` 之對等相依、`term-size` 為 `boxen` 之相依而亦列於 `devDependencies`;且只列於開發樹之傳遞相依刪不掉).
2. **同時為正式套件之相依者照收**(實測 npm 行為):`devDependencies` 與正式套件之 `peerDependencies`／`dependencies` 重疊者,`--omit=dev` 下仍安裝,且版本為 `devDependencies` 所釘者(與全量安裝相同,SBOM 內之 npm 套件版本不變).
3. **不提供「掃描開發工具」之開關**(使用者明示不需要;專案原則 14,需要時另議):`WScanDep` 之 `opt` 無此選項(只有報告用語,R-REPORT-TEXT-01;`opt.fdTools` 已移除,R-BIN-ENSURE-01 規則 7),無環境變數.
4. **範圍欄位與說明**:`result.json` 頂層 `scope: 'dependencies'`(`src/config.mjs` 之 `SCAN_SCOPE`),鍵序為 `date, source, outputDir, scope, tools, osv, grype, exsbom, updateList`(頂層新增一鍵,屬破壞性變更,README〈Breaking changes〉已列);`result.md`〈掃描資訊〉與 `待更新套件.md` 標頭各一行「- 掃描範圍：」＋`SCAN_SCOPE_NOTE`(後者另加「本清單之引入路徑亦只含正式相依樹」);`WScanDep` 之 JSDoc 與 README〈掃描範圍〉說明範圍與理由.
5. **`updateList` 只剩正式相依樹**(讀碼確認,未改 `src/updatelist.mjs` 之演算法):`computeUpdateList` 之風險葉套件取自 osv／grype 結果與 ex-sbom 截圖(皆源自 syft 對 `fdOut/test` 之 SBOM),引入路徑取自 `fdOut/test` 之 `npm ls <名> --json`(`src/updatelist.mjs` `npmLs`/`findPaths`)——僅及 `node_modules` 內已安裝者;缺少 `devDependencies` 時 `npm ls` 仍回有效 JSON(實測 `api-installScope` 的 `logs` 為空).故開發工具不再出現在引入路徑.
6. **已知殘留(刻意)**:`fdOut/test/package-lock.json` 仍含開發用套件之解析結果(`"dev": true`;`npm install --omit=dev` 仍解析並寫出完整相依樹,只是不下載、不落地),syft 之 lock 編目器預設跳過;grype／osv-scanner 吃 SBOM(`-L`／`sbom:`)不讀 lock.
7. **範圍不受呼叫端 npm 設定影響**(主控裁定,2026-10-30 run02;`scope: 'dependencies'` 是報告引用之依據,必須為真):npm 以 `include` 優先於 `omit`,下列設定會抵消 `--omit=dev`(npm 12.1.0 逐項實測,見報告 `run02-修正報告.md` §2):環境變數 `npm_config_include=dev`、`npm_config_production=false`、`npm_config_dev=true`、`npm_config_also=dev|development`(前綴與鍵名不分大小寫),以及使用者層(`~/.npmrc`)、全域層、安裝目錄內(`fdOut/test/.npmrc`)設定檔之 `include[]=dev`／`production=false`.處置:①**子行程環境移除上述四項**(`src/install.mjs` 之 `NPM_DEV_OVERRIDE_ENV`／`npmInstallEnv`,只動環境副本,不改 `process.env`;registry、快取、`userconfig`、`omit`、`only`、`optional`、`NODE_ENV`、鍵名僅前綴相同者〔`include_workspace_root`、`devdir`〕皆照傳,不過度移除);②**呼叫端專案之 `.npmrc` 不會被讀到**(npm 之專案設定檔取自安裝目錄 `fdOut/test`〔其 `package.json` 所在,不往上層找〕;實測上層專案之 `include[]=dev` 不生效,含 `fdOut` 位於專案內之形態);③設定檔層環境變數無從移除者,**安裝後驗證**(`assertDependenciesOnly`,`npmInstall` 成功後必呼叫):讀 `node_modules/.package-lock.json`(只列實際落地者)之 `dev: true` 項,與 `package-lock.json` 中 `dev: true` 且路徑實際存在於磁碟者;有即**拋錯**(訊息列套件〔至多 5 個〕、原因、排除方式〔`npm config list` 查出並移除該設定〕、不輸出 `scope: 'dependencies'`),`WScanDep` 因而 reject 且不寫出任何 `result.*`;`node_modules` 有套件卻兩份鎖定檔皆無、或鎖定檔非有效 JSON,亦拋錯(fail-closed);`devOptional`／`optional`／`peer` 標記不算 dev(正式樹所需者合法落地);無 `node_modules`(零相依)通過.**不採** CLI 再加 `--include=prod`:實測它擋得住 `include=dev`(環境與設定檔)卻擋不住 `production=false`,且未獲裁定改指令.

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `npm install` 於 `src/`(程式碼) | 只有 `src/install.mjs` 之 `NPM_INSTALL_ARGS` 與 `npmInstall`(及 `WScanDep.mjs` 之 log 文字) | 已套(含 `--omit=dev`) |
| Grep `omit` 於 `src/` | 只有 `src/install.mjs`(`--omit=dev`) | 已套 |
| Grep `npm_config_` 於 `src/`(程式碼) | 只有 `src/install.mjs` 之 `NPM_DEV_OVERRIDE_ENV`(四項:include、production、dev、also);`spawn(\`npm install` 處帶 `env: npmInstallEnv()` | 已套(規則 7);新增 npm 子行程時同樣須經 `npmInstallEnv`／驗證 |
| Grep `assertDependenciesOnly` 於 `src/` | `install.mjs` 定義,且 `npmInstall` 成功路徑末呼叫一次 | 已套(規則 7;變異 M6 證明缺此呼叫即紅) |
| Grep `devDependencies` 於 `src/`(程式碼,不含註解) | 無(沒有依 `devDependencies` 欄位自行過濾之邏輯) | 已套 |
| Grep `SCAN_SCOPE` 於 `src/` | `config.mjs` 定義(`SCAN_SCOPE`、`SCAN_SCOPE_NOTE`);`WScanDep.mjs` 之 `result.scope` 與 log;`report.mjs`、`updatelist.mjs` 之說明句 | 已套(3 個產出各一處) |
| 真實驗收(腳本副本 主控任務 20261030151214 之 `run01-evidence/real-accept.mjs`,放 repo 內 `./tmp/` 下執行;報告 `…\run01-修正報告.md`) | 修前:SBOM 65 元件含 esbuild.exe、clipboard_*.exe、Go 標準庫;修後:60 元件,npm 套件清單 57 項不變,libvips／term-size 在,`vue` 在,grype 62→3 | 已套 |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 安裝集合 | `test/api-installScope.test.mjs` | 真實 npm 對本機假 registry(`test/tools/fakeNpmRegistry.mjs`,埠 8997;夾具 `test/tools/scopeFixture.mjs`):`dev-tool`、`dev-only-sub` 不落地;`prod-mid`、`prod-ui`、`semver`、`peer-fw`(亦列於 devDependencies 之對等相依,版本為所釘之 1.0.0)、`peer-only`(未列於 devDependencies 之對等相依)照裝;`node_modules` 恰為正式相依樹 |
| `updateList` 只含正式路徑 | 同上 | `computeUpdateList` 對該安裝:`semver@7.0.0` 同時被 `prod-mid` 與 `dev-tool` 引入,引入路徑只有 `prod-mid`;`npm ls` 無需 log 警告 |
| 真實 syft 之 SBOM | `test/api-scanScope.test.mjs` | 連網(npm registry)＋真實 syft(`ensureBins`):`boxen@4.2.0`(→ `term-size@2.2.1`,亦列於 devDependencies)之 `term-size.exe` 仍在;`clipboardy@2.3.0`(devDependencies)之 `clipboard_*.exe`、套件與只在開發樹之 `arch` 不在;npm 套件清單為正式相依樹(此案修前亦綠,為「不誤傷」守門) |
| `WScanDep` 層 | `test/api-wsdEntry.test.mjs` | 呼叫序列首項 `npm install --omit=dev --no-audit --no-fund`(cwd 為 `fdOut/test`);`result.json` 鍵序含 `scope` 且為 `'dependencies'`(含 ex-sbom 失敗案);`result.md` 範圍說明;整合案(真實 npm＋假 registry＋假掃描工具,埠 8998):dev 套件不落地、`updateList` 只有 `prod-mid->semver@7.0.0`、`待更新套件.md` 無 `dev-tool` |
| 範圍不受呼叫端 npm 設定影響(規則 7) | `test/api-installScopeEnv.test.mjs`(埠 8999,真實 npm＋假 registry,離線) | 6 案:呼叫端環境 `npm_config_include=dev`、`NPM_CONFIG_INCLUDE=dev`、`production=false`、`dev=true`、`also=dev`、`also=development` 下 dev 套件不落地、`node_modules` 恰為正式相依樹、`process.env` 不變;1 案:上層專案 `.npmrc`(`include[]=dev`)不被讀到;4 案:使用者層 `include[]=dev`、使用者層 `production=false`、全域 `include[]=dev`、安裝目錄內 `.npmrc` 時 dev 套件落地(前提)→ `npmInstall` 拋錯,訊息含套件名、「掃描範圍 dependencies 不成立」、`npm config list`、隔離資料夾路徑 |
| 子行程環境副本與安裝後驗證(單元) | `test/unit-installGuard.test.mjs` | `npmInstallEnv`:四項任意大小寫皆移除、其餘(registry、cache、userconfig、omit、only、optional、`include_workspace_root`、`devdir`、`NODE_ENV`、`PATH`)照傳、不改傳入物件與 `process.env`;`assertDependenciesOnly`:隱藏鎖定檔 `dev:true` 拋錯、`package-lock.json` 之 `dev:true` 且落地拋錯(巢狀路徑報末段名)、省略成功狀態〔鎖定檔含 dev 項但未落地〕通過、`devOptional`／`optional`／`peer` 不誤報、零相依通過、有套件無鎖定檔拋錯、鎖定檔損毀拋錯、超過 5 個截斷 |
| `WScanDep` 入口層(規則 7) | `test/api-wsdEntry.test.mjs`「…npm_config_include=dev and npm_config_production=false…」「…should reject without writing any result when a dev package is installed…」 | 入口完成且 dev 不落地、交給 `spawn` 之 env 副本無四項而 `process.env` 仍有、其餘設定(registry)照傳、`result.json` 之 `scope` 為真;使用者層 `include[]=dev` 時入口 reject、呼叫序列僅 `['npm']`、`result.json`／`result.md`／`待更新套件.md` 皆未寫出 |
| 說明句 | `test/unit-report.test.mjs` | `buildReport`(截圖成敗皆有)與 `buildUpdateListMd` 之範圍說明句及位置 |
| 完整掃描 | `test/WScanDep.test.mjs`「test」 | 鍵序含 `scope`;`result.md` 含範圍說明(需連網與真 ex-sbom) |
| 不受影響:安裝時限(R-NPM-TIMEOUT-01) | `test/api-npmInstall.test.mjs`、`test/unit-npmInstallTimeout.test.mjs`、`test/api-wsdEntry.test.mjs`「should stop npm install with a timeout error…」 | 同一行 `spawn` 改動後仍綠 |

### 變異(2026-10-30 run01,皆被抓到;完整表見報告)

M1 移除 `--omit=dev`(= 修前);M2 加 `--omit=peer`;M4 `result.json` 不寫 `scope`;M5 `scope` 值為 `'all'`;M6 `result.md` 不寫範圍;M7 `待更新套件.md` 不寫範圍;M8 全量安裝後依名稱刪 `devDependencies` 所列者.

### 變異(2026-10-30 run02,規則 7;15 個皆被抓到,腳本副本 主控任務 20261030151214 之 `run02-evidence/mutate.mjs`)

M0 = run01 之碼(不傳環境副本且無驗證)12 案紅;M1 不移除環境變數(保留驗證)7 案紅;M2 只移除 `include` 6 案紅;M3 比對不分大小寫去掉 `/i` 2 案紅;M4 過度移除(所有 `npm_config_*`)單元 1 案紅;M5 改動 `process.env` 而非副本 8 案紅;M6 不呼叫驗證 5 案紅;M7 驗證只看隱藏鎖定檔(去 `package-lock.json` 之落地檢查)1 案紅;M8 驗證只看 `package-lock.json` 2 案紅;M9 去落地檢查(`dev:true` 一律算裝入,誤報)10 案紅;M10 去「有套件卻無鎖定檔」之 fail-closed 1 案紅;M11 `devOptional` 也當 dev(誤報)1 案紅;M12 鎖定檔損毀當作沒有(fail-open)1 案紅;M13 訊息不截斷 1 案紅;M14 訊息去掉排除方式 5 案紅.

## R-NPM-REGISTRY-01 隔離安裝沿用呼叫端專案之倉庫位址設定

來源:主控提出(Gitea #27 run02 之範圍外發現,見 主控任務 20261030151214 之 `run02-修正報告.md` §2 案 19、§8-3),任務 20261030174519 run01;主控裁定 1~5.

背景(實測,npm 12.1.0):隔離安裝只把掃描目標 `package.json` 複製到 `fdOut/test` 再 `npm install --omit=dev`;npm 之專案層設定檔取自安裝目錄,讀不到呼叫端專案層之 `.npmrc`。自有套件只發布於私有倉庫,專案方常把 `registry=` 只寫在專案層;專案層設 `registry=A`、使用者層設 `registry=B` 時,隔離安裝由 B 解析(自有套件拿到舊版或 `ETARGET`),掃描結果與專案實際安裝不符.

### 規則

1. **於呼叫端專案目錄取生效值**:`WScanDep` 在建立 `fdOut` 之前,於 `dirname(package.json)` 執行 `npm config list --json`(`src/npmRegistry.mjs` 之 `readCallerRegistry`,經 `runTool` 的 `shell: true`〔Windows 之 npm 為 `npm.cmd`〕與 `cwd`,有時限與樹狀結束),取專案層、使用者層、全域層、環境變數合併後之設定.**不自行解析 `.npmrc`**(優先序與環境變數展開以 npm 為準).時限 `W_NPM_CONFIG_TIMEOUT`(秒,預設 60,不合法值於任何下載與寫入前拋錯,同其他時限變數).
2. **只帶倉庫位址類**(`REGISTRY_KEY` 白名單):預設倉庫 `registry` 與各 `@scope:registry`.不帶 `include`／`production`／`dev`／`also`／`omit`(R-SCAN-SCOPE-01 之 `scope: 'dependencies'` 不得失真,規則 7 之環境移除與安裝後驗證不變)、不帶 TLS(`cafile`、`strict-ssl`)與代理設定、不帶認證(`_authToken`、`_auth`、`username`、`_password`,依主機鍵者 npm 本來就由使用者層讀得到).值須為 http(s) 網址,否則拋錯(訊息只寫鍵名);網址內嵌之帳密去除(`strippedAuth` 標出被去除之鍵,log 一行說明).
3. **帶入方式:寫 `fdOut/test/.npmrc`,不用 CLI 旗標**.理由:隔離安裝為 `shell:true`,旗標值須過 cmd.exe,網址內 `& % ^` 有誤解析與注入風險;`.npmrc` 無此問題(值以 `JSON.stringify` 引號包住)且留有可檢視之證據.專案層設定檔優先於使用者／全域層;環境變數本就照傳安裝子行程且已含於生效值,故安裝所見等同呼叫端專案.不採環境變數法(`npm_config_@scope:registry`):npm 讀環境變數會把鍵名 `_` 換 `-`、轉小寫,含底線之 scope 名會被改壞.
4. **`fdOut/test/.npmrc` 由本工具決定**:`writeRegistryNpmrc` 先刪既有者(上次或他處留下者,含 `include[]=dev`)並回驗,再寫入(`entries` 空則不建);位於 `clearNpmState` 之後、`npmInstall` 之前.不改呼叫端專案目錄、使用者層與全域層設定檔、`process.env`.
5. **取得失敗即拋錯,不退回現行行為**(主控裁定 4 之判斷:退回會使隔離安裝改由預設倉庫解析,掃描結果與專案實際安裝不符而不自知,正是本規則要消除者;`npm config` 失敗時 `npm install` 多半同樣失敗,拋錯無額外代價).失敗態:逾時(`runTool` 樹狀結束)、離開碼非 0、輸出非 JSON 物件、無法啟動(含資料夾不存在、npm 不在 PATH)、**npm 未列出 `registry`**.訊息 `無法取得呼叫端專案(<資料夾>)生效之 npm 倉庫設定,已中止(不改用隔離資料夾之預設設定,以免掃描結果與專案實際安裝不符):<原因>`;**訊息與 log 不含 npm 之 stdout／stderr 原文、不含設定值**(`JSON.parse` 之錯誤訊息亦不附,其含輸入片段).發生於 `mkdir(outDir)` 之前:不進入安裝與掃描、`fdOut` 不被建立.「呼叫端無任何 npm 設定」不是失敗:npm 一律列出 `registry`(未設為預設倉庫),照實寫入(與未沿用時等價).
6. **不新增結果欄位**(`result.json`／`result.md`／`待更新套件.md` 不變);log 多二行(讀取設定、沿用之倉庫位址〔已去除帳密〕).

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `npm config` 於 `src/`(程式碼) | 只有 `src/npmRegistry.mjs`(`NPM_CONFIG_CMD`) | 已套 |
| Grep `readCallerRegistry`／`writeRegistryNpmrc` 於 `src/WScanDep.mjs` | 各一處,前者在 `mkdir(outDir)` 之前、後者在 `copyFile` 之後與 `npmInstall` 之前 | 已套 |
| Grep `REGISTRY_KEY` 於 `src/` | 定義與 `pickRegistrySettings` 一處 | 已套 |
| Grep `spawn(` 於 `src/`(`shell`) | `install.mjs`(`npm install`,`shell:true`)與 `proc.mjs`(`runTool`,`shell` 由呼叫端給;`readCallerRegistry` 傳 `true` 並以空 args) | 已套(args 為空,無 Node 24 DEP0190 警告) |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 挑選與去帳密(單元) | `test/unit-npmRegistry.test.mjs`〈pickRegistrySettings〉 | 只挑 `registry`／`@scope:registry`(`include`、`production`、`dev`、`also`、`omit`、`only`、`optional`、`cafile`、代理、各種認證鍵一律不帶,其值不出現在輸出);網址內嵌帳密去除並標出鍵;非 http(s)／非網址拋錯且訊息不含該值(5 種);`null`／空字串／非字串略過;排序;`REGISTRY_KEY` 邊界(前後綴相同之鍵不收) |
| `.npmrc` 產生與寫入(單元) | 同上〈renderNpmrc 與 writeRegistryNpmrc〉 | 一行註解加引號包住之位址行;寫入不動資料夾內他檔;既有 `.npmrc`(含 `include[]=dev`)被取代;entries 空時刪除既有並回傳 `null`;無既有檔不建檔 |
| 時限變數(單元) | 同上〈npmConfigTimeoutMs〉 | 預設 60 秒、換算、6 種不合法值拋錯並指明變數名 |
| 屬實前提 | `test/api-npmRegistry.test.mjs`「前提」二案 | 真實 npm:專案層 A／使用者層 B 時未沿用之安裝由 B 解析(B 被詢問、A 完全未被詢問);`@scope:registry` 只設在專案層時 `@acme/lib` 改向預設倉庫詢問而失敗 |
| 專案層 A、使用者層 B → 由 A 安裝 | 同上〈registry: 專案層 A、使用者層 B〉、`test/api-wsdEntry.test.mjs`「should install from the registry of the calling project (A)…」 | 取得之生效 registry 為 A;寫入後隔離安裝由 A 解析、B 完全未被詢問;於 `package.json` 所在資料夾查詢(`cfgCalls`);呼叫端專案目錄不被改動;registry 只在使用者層、環境變數優先於專案層、全未設(預設倉庫)各一案 |
| `@scope:registry` 只設在專案層 | 同上、`api-wsdEntry`「…@scope:registry that only the calling project sets」 | 該 scope 之套件取自指定倉庫(S),其餘取自 A,A 未被詢問 `@acme/lib` |
| 不帶 include 等 | 同上、`api-wsdEntry`「should not carry include[]=dev…」 | 專案層含 `include[]=dev`、`production=false`、`omit[]=optional`、`strict-ssl=false`(前提:該設定在呼叫端目錄確實生效):`.npmrc` 只含倉庫位址行、dev 套件不落地、安裝後驗證通過、`scope` 為 `dependencies` |
| 認證值不出現 | 同上、`api-wsdEntry`「should write no credential…」 | 專案層／使用者層之 `_authToken`、`_auth`、`username`、`_password`(依主機鍵與不分主機)不出現在 `.npmrc`、`package-lock.json` 等 `fdOut` 全部檔案、取得之設定物件與攔截到之 log;網址內嵌帳密之 registry(npm 不列出)拋錯且訊息無帳密;其他 npm 若列出則去除(替身 npm) |
| 取得失敗 | 同上〈取得生效設定失敗〉、`api-wsdEntry`(3 案＋內嵌帳密 1 案) | 替身 npm(`test/tools/fakeNpm/`)模擬離開碼 1／截斷 JSON／非 JSON／`[]`／`null`／輸出缺 registry／非網址 registry／逾時;npm 不在 PATH;資料夾不存在:皆拋錯、訊息指明資料夾與原因、不含 stderr／stdout 與認證值;`WScanDep` 層 `calls` 為空、`fdOut` 不被建立、未退回使用者層之 B;逾時案驗證行程樹已結束(PID 回驗) |
| `fdOut/test/.npmrc` 由本工具決定 | `api-wsdEntry`「should replace a stale .npmrc…」 | 預置含舊倉庫與 `include[]=dev` 之 `.npmrc`,執行後只剩呼叫端專案之位址 |
| 時限變數入口 | `api-wsdEntry`「should reject a W_NPM_CONFIG_TIMEOUT that is not a positive number…」 | 於取工具、讀 npm 設定與任何寫入之前拒絕 |
| 不受影響 | `test/api-installScopeEnv.test.mjs`、`api-installScope`、`unit-installGuard`、`api-npmInstall`、`unit-proc`、`api-scanTimeout`、`api-wsdEntry` 既有案 | `runTool` 新增選項 `cwd`／`shell` 後仍綠 |

### 已知缺口

- **內嵌帳密之 `@scope:registry` 無從辨識**:npm 對網址內嵌帳密之 `registry`／`@scope:registry` 視為受保護(`npm config get` 拒絕、`config list --json` 省略該鍵)。預設 `registry` 缺席可辨識而拋錯;`@scope:registry` 缺席與未設無從區分,不會被沿用(該 scope 改由預設倉庫解析,安裝多半失敗)。處置:`.npmrc` 勿於網址內嵌帳密,改以 `//主機/:_authToken` 依主機鍵設定。
- **TLS 與代理設定不帶**(`cafile`、`strict-ssl`、`proxy`、`https-proxy` 等):若私有倉庫須專案層才有之自簽憑證設定,隔離安裝連線失敗(多為使用者層設定,則 npm 本來讀得到)。依裁定 3 只帶位址;需要時另議。
- **工作區(workspaces)**:查詢結果就是 npm 在 `package.json` 所在資料夾所見者(專案層檔位置由 npm 決定,monorepo 根目錄之 `.npmrc` npm 於成員資料夾是否讀取,以 npm 為準);無 workspaces 夾具,未驗證。
- 真實 npm 本身之輸出(stdio 繼承)不在 `api-wsdEntry` 之 console 攔截範圍;認證值檢查涵蓋 `fdOut` 全部檔案、攔截到之 log 與錯誤訊息。

### 變異(2026-10-30 run01;腳本副本 主控任務 20261030174519 之 `run01-evidence/mutate.mjs`)

對照組(BASE)unit 25／api 21／entry(`-g registry`:新案 10＋既有 1)11 全綠;M0~M17 共 18 個變異皆被抓到(紅案數):M0 = 修前(`WScanDep` 不查詢、不寫 `.npmrc`)9;M1 只帶 `registry`、不帶 `@scope:registry` 16;M2 `.npmrc` 多帶 `include[]=dev` 13;M3 不去除網址內嵌帳密 3;M4 執行 npm config 失敗靜默退回預設 3;M5 忽略離開碼非 0 2;M6 離開碼非 0 之訊息附 stderr 2;M7 輸出非 JSON 之訊息附 stdout 5;M8 於錯誤目錄(`process.cwd()`)查詢 6;M9 不先刪既有 `.npmrc`、改附加寫入 3;M10 時限變數名稱錯 9;M11 npm 未列出 registry 不拋錯 3;M12 查詢但不寫檔 5;M13 `.npmrc` 值不加引號 1;M14 放行非 http(s) 網址 4;M15 `WScanDep` 吞掉查詢失敗 4;M16 `runTool` 不傳 `cwd` 12;M17 不標出被去除帳密之鍵 2.腳本每次還原並回驗位元組全等.

## R-REPORT-TEXT-01 報告用語由呼叫端傳入(公開套件不得寫死使用端之系統名與現況)

來源:主控立案(排程第 330 項,任務 20261106102000 sd330);使用者 2026-11-06 裁定:公開 repo 不得含使用端之專案名、計畫名與業主字樣,要清除並守門.守門名單在主控私有處,不入本庫(本庫看不到名單).輸入檢測依 `dspec/輸入參數之檢測機制.md`(K1 種類由程式碼宣告、K3 非預期之 opt 視為未給、V4 opt 本身、V5 各鍵、V6 已移除之鍵、V7 未宣告之鍵、V9 不改寫、V11 每鍵讀一次、K9/V20 不回顯值).

### 規則(程式碼須長成什麼樣)

1. **預設文字中立**:`src/`(含 `config.mjs` 之 `PACKAGE_NOTES`、`report.mjs` 之固定句、註解與 JSDoc)、`README.md`、`test/`、`sgud/` 不得出現特定使用端系統/專案/計畫之名稱,也不得寫使用端之現況與規劃(目前使用之版本、升版規劃).預設套件說明只留通用事實(漏洞名稱、CVSS、觸發條件、情境、套件本身之現況).測試需要系統名時一律用中立假名「範例系統」,README 範例用「某系統」.
2. **`opt.systemName`**(S1 單行非空白字串;前後空白去除後使用;含換行、**Unicode 之 Cc／Cf／Zl／Zp 類字元〔判定即 wsemi `maskDiagCtrl`,不自寫字元清單;tab 除外〕**——含 C0／C1 控制字元、DEL、U+0085、U+2028、U+2029、雙向控制〔U+202A～U+202E、U+2066～U+2069、U+200E、U+200F、U+061C〕、零寬字元〔U+200B～U+200D、U+2060、U+FEFF〕、軟連字號 U+00AD〔2026-12-15 sd1221 起,原只拒 C0、DEL、U+0085、U+2028、U+2029〕——、非字串、包裝物件、空白者視為未給;`heading` 同;理由:系統名寫入報告與日誌,雙向控制與零寬字元可使顯示與實際內容不同;`isLine(v)` 為 `typeof v === 'string' && v.trim() !== '' && maskDiagCtrl(v.replaceAll('\t', ' ')) === v.replaceAll('\t', ' ')`,含零寬連字之 emoji 序列亦被拒):代入 `result.md`〈一、依賴套件掃描技術〉兩處——首句「進行{名}之依賴套件掃描」(`src/report.mjs:60`)與第 1 點「使用 syft 掃描{名}安裝依賴」(`:63`);未給時用中立說法「進行依賴套件掃描」「使用 syft 掃描已安裝之依賴」.
3. **`opt.packageNotes`**(O1 一般物件:套件名 → `{ heading?, body }`):與預設說明合併(`mergePackageNotes`,`src/scanOpt.mjs:103`)——套件名相同者覆寫(位置不變),不同者新增於預設說明之後;`body` 必給且為非空白字串(否則該筆忽略),`heading` 選給且為單行非空白字串(否則覆寫沿用預設標題、新增用「【套件名 套件說明】」);原樣輸出、不跳脫;不改動預設說明與呼叫端之物件;以 `__proto__`、`constructor` 為鍵不污染原型(結果物件原型為 null).被 osv-scanner、grype 或 ex-sbom 任一標注之套件才顯示(`src/report.mjs:149`).
4. **輸入檢測集中於 `parseWsdOpt`**(`src/scanOpt.mjs:140`),`WScanDep` 於路徑參數檢查(R-PATH-PARAM-01)後即呼叫(`src/WScanDep.mjs:169`,先於任何下載、讀 npm 設定與寫入);**opt 之讀取一律經 wsemi `getOptReader`**(R-OPT-READER-01):`opt` 為 `undefined`／`null` 視為未給;其他非一般物件(判定同 wsemi `isPlainObj`,見 R-PLAINOBJ-01——原型為 `Object.prototype` 或 `null`,含他 realm 之原生 `Object` 原型;不讀 `Symbol.toStringTag`;陣列、`Date`、`Map`、class 實例、函數、包裝物件、原型為其他物件者〔含原型為無原型之物件〕、已撤銷之 Proxy、`getPrototypeOf` 陷阱拋錯之 Proxy 皆否;模組命名空間、`arguments`、以 `Symbol.toStringTag` 偽稱他種類之一般物件皆是)**視為未給、全取預設,不報錯**(2026-12-02 起;原 reject `invalid opt: must be a plain object`);只讀自有屬性(含不可列舉者,不讀繼承之鍵,Proxy 之 `get` 陷阱不被諮詢);各鍵給了而非預期或讀取拋錯者視為未給、改用預設,不報錯;已移除之 `fdTools` 給了(非 `undefined`／`null`,或讀取拋錯)即拋 `invalid opt.fdTools: removed, use env W_BIN_CACHE (see README 外部執行檔)`(V6,先於任何警告;R-BIN-ENSURE-01 規則 7;`opt` 為非一般物件時其鍵一概不讀、不拒);其餘未宣告之鍵不讀其值、忽略;每鍵只讀一次;不改寫 `opt`.`parseWsdOpt` 除 `fdTools` 外對任何輸入不拋錯.
5. **`opt.debug === true`**(恰為布林 true,只取自有屬性;其他值視為 false)時,非預期或讀取拋錯之選項另警告:固定詞彙、不含傳入之值與鍵名;`systemName`、`packageNotes` 之警告由 `getOptReader` 輸出(同一 tag、同一鍵每行程一次,去重表與 wsemi 共用),`funLog` 本身、說明項(entry、heading)與未宣告之鍵由本檔輸出(同一原因每行程一次);`resetWarned()` 供測試重設兩者;出口為 `opt.funLog(msg, info)`(函數;拋錯與回傳 rejected promise 皆吞掉),否則 `console.warn`;`info` 為 `{ fn: 'w-scan-dep WScanDep', reason: 'invalid'|'unreadable'|'unknown', key: 選項名|'packageNotes'|'*' }`(2026-12-02 起;原 `{ fn: 'WScanDep', reason, key: 'opt.<選項>' }`);`funLog` 非函數或讀取拋錯時以 `console.warn` 警告該鍵;`debug` 非 true 時不讀 `funLog`.
6. **等價**:給與原本等價之 `systemName` 與 `packageNotes.vue` 時,`result.md` 逐字等於修前產出(golden 取自修前 HEAD 之 `buildReport` 以同一夾具之產出,系統名代換為「範例系統」).`result.json`、`待更新套件.md`、輸出檔名與報告章節結構不受影響.
7. **不用 `opt` 傳入時限或掃描範圍**:時限仍只經環境變數(R-NPM-TIMEOUT-01、R-SCAN-TIMEOUT-01),掃描範圍無開關(R-SCAN-SCOPE-01).
8. 打包產物 `dist/`、`docs/dist/`、`docs/` 為發布流程(`script.txt`:`cleanFolder` → `jsdoc` → `gDistRollup` → `genDocsDist`)自動重產,不手改;2026-11-06 修正時 `dist/`、`docs/dist/` 仍為舊產物(含舊預設文字),由發布流程重產後才中立.以新 `src/` 另編至暫存目錄之 UMD 已驗證可打包、default 匯出與靜態屬性 `ensureBins` 不變、第三參數檢測在 bundle 內生效且不含舊字樣.

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `systemName\|packageNotes` 於 `src/` | `scanOpt.mjs`(檢測與合併)、`report.mjs`(代入)、`WScanDep.mjs`(傳遞與 JSDoc) | 已套 |
| Grep `PACKAGE_NOTES` 於 `src/` | 定義 `config.mjs:41`;使用 `report.mjs` 一處(經 `mergePackageNotes`) | 已套(預設說明不被直接改動) |
| `node node_modules/mocha/bin/mocha.js --no-parallel test/unit-reportOpt.test.mjs`,其中「未給選項…不含任何『系統』字樣」「…差異恰為…」二案 | 預設報告與預設說明不含「系統」二字,且與修前產出之差異恰為白名單 4 行 | 已套(全文釘住,新增任何特定系統用語都會失敗) |
| Grep `parseWsdOpt(` 於 `src/` | 定義 `scanOpt.mjs:140`;使用 `WScanDep.mjs:169` 一處,在任何下載與寫入之前 | 已套 |
| 守門(主控私有名單掃描整個 repo) | 無命中 | 由主控發布前掃描;本庫自檢只能以上列「系統」字樣測試與 Grep 殘留 |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 預設中立(規則 1) | `test/unit-reportOpt.test.mjs`〈predefined text is neutral〉 | 兩處中立說法;報告與預設說明皆不含「系統」;預設 vue 說明保留通用事實(Vue2 已知漏洞表)而無使用端現況與規劃;與修前產出之差異恰為白名單 4 行;章節結構與修前相同 |
| systemName(規則 2) | 同檔〈systemName〉 | 代入兩處且其餘不變;去前後空白;截圖失敗亦代入;16 種非預期值(含換行、U+2028、NUL、DEL、包裝物件)視為未給 |
| 單行之字元類(規則 2;sd1221) | `test/unit-scanOpt.test.mjs`〈opt.systemName (S1 單行非空白字串)〉 | 23 個碼位(U+202A～U+202E、U+2066～U+2069、U+200E、U+200F、U+061C、U+200B～U+200D、U+2060、U+FEFF、U+0080／0081／008F／0090／009F、U+00AD)各於中段、首、尾之 `systemName` 視為未給(不拋錯);tab 與一般文字照收;BMP 全範圍逐碼對拍 `maskDiagCtrl`(被拒者恰為其會改寫者,tab 除外);`packageNotes.heading` 含此類字元者沿用預設標題;修前(自寫之字元清單)紅 |
| packageNotes(規則 3) | 同檔〈packageNotes〉 | 新增(順序在預設之後)、未標注者不顯示、heading 預設、覆寫(位置不變)、只給 body 沿用預設標題、非預期 heading/entry/packageNotes 之退回預設、`Object.create(null)`、getter 拋錯、`__proto__`、預設與傳入物件不被改動(凍結物件)、原樣輸出 |
| 等價(規則 6) | 同檔〈equivalent to the current report〉、`test/unit-readmeRestore.test.mjs`、golden `test/fixtures/report-restored-{ok,ng}.golden.md`、夾具 `test/tools/reportFixture.mjs` | 截圖成功與失敗兩種報告逐字等於修前產出;README 之還原範例(`restore-example` 標記間)取出後代換為中立假名,通過檢測且產出同一份 golden |
| opt 檢測(規則 4、5) | `test/unit-scanOpt.test.mjs` | opt 本身(4 種一般物件之未給、15 種非一般物件視為未給〔能帶屬性者帶上有效之 `systemName`、`packageNotes`、`debug`,不被讀取〕;模組命名空間與 `Symbol.toStringTag` 偽裝有效,見 R-PLAINOBJ-01〈對應測試〉)、`fdTools`(7 種值拒、其餘鍵有效仍拒、`undefined`／`null` 為未給且 debug 時不當成未宣告之鍵、讀取拋錯〔存取器、`getOwnPropertyDescriptor` 陷阱〕拒、存取器恰讀 1 次、繼承之 `fdTools` 與 Proxy 之 `get` 陷阱不被讀,見 R-OPT-READER-01)、只讀自有屬性(繼承鍵、Proxy `get` 陷阱、不可列舉、debug 非 true 不讀 funLog)、各鍵正規化、getter/Proxy 拋錯(debug 時 `unreadable`)、每鍵只讀一次、entry 只讀一次、跨 realm 物件、不改寫(凍結)、`__proto__`、debug 警告(固定詞彙、不含值與鍵名、去重、funLog 路徑與 `info` 形式、async funLog 不成為 unhandledRejection) |
| WScanDep 層(規則 4、6) | `test/api-wsdEntry.test.mjs`「should treat an opt that is not a plain object as not given…」「should reject the removed opt.fdTools before doing anything…」「should write neutral wording…」、`test/WScanDep.test.mjs`「opt.fdTools 已移除:拒絕,且不建立 fdOut」 | 非一般物件之 `opt`(字串、帶 `systemName` 與 `fdTools` 之陣列、布林)之 `result.md` 與未給逐字相同;`opt.fdTools` 給了(含存取器、`debug` 開啟、其餘鍵無效者)於任何下載與寫入前 reject(`calls`、`cfgCalls`、`netCalls` 為空,`fdOut` 與 `fdTools` 所指之處不被建立),存取器恰讀 1 次;未給、`{}`、`null` 之 `result.md` 逐字相同且中立;給了則代入並附自訂說明;`result.json`(除輸出路徑)與 `待更新套件.md` 不變 |

### 變異(2026-11-06 sd330;腳本 `tmp/sd330/mut.mjs`〔已清理〕)

對照組:`unit-reportOpt`＋`unit-scanOpt`＋`unit-readmeRestore` 134 通過(含 `unit-report` 為 140)、`api-wsdEntry` 受影響案 2 通過.34 個變異皆被抓到(紅案數):系統名被忽略 7、第 1 點未代入 7、首句漏「之」6、呼叫端說明被忽略 15、預設說明丟失 11、自訂不覆寫預設 9、新增標題錯 5、單行檢查移除 17、控制字元只擋 CR/LF 10、漏擋 U+0085 2、純空白被接受 1、系統名未去空白 3、空白 body 被接受 3、一般物件判定全收 2、移除 toString 判定 2、`fdTools` 不拒絕 8、`fdTools` 取值拋錯被放行 1、非一般物件之 `opt` 被接受 15、`debug` 恆 true 1、警告回顯值 5、警告去重移除 1、`funLog` 非函數不警告 1、rejected promise 未吞 1(初版存活,補「不成為 unhandledRejection」案後被抓)、預設說明被改寫 30、預設 vue 回到含現況句式 5、通用事實缺一列 3、系統名未檢測 14、說明順序顛倒 5、無效 entry 不警告 1、heading 不檢單行 3、heading 非預期不計警告 1、中立第 1 點退回含混寫法 3、`WScanDep` 未傳選項 1、未檢測 `opt` 2.每次還原並以 sha256 與快照回驗.

### 已知限制

- **公開庫之歷史與已發布版本**:git 歷史中修前之 commit 與已發布之 npm 版本仍含舊預設文字,本次修正無法消除(不在 `sgud/` 與程式碼範圍).
- **`dist/`、`docs/dist/`** 見規則 8:發布流程重產前仍為舊產物.
- **不跳脫**:`systemName`、`heading`、`body` 原樣輸出,`result.md` 若以網頁渲染須由呼叫端保證內容可信.
- **報告輸出前之換行壓縮**(既有行為):連續 3 個以上換行壓為 2 個,含說明內文.
- **`業主` 一詞**(`src/report.mjs:46`「供業主查核」、README 與 `sgud/proc/process.md` 之說明)為通用角色詞,未改(改動會使「給與原本等價之選項時報告逐字相同」不成立);是否視為使用端字樣由主控裁定.
- 預設 xlsx 說明為既有行為(無條件稱被標注之 xlsx 為誤報),未改.

## R-PW-ONLY-01 Chromium 系瀏覽器之啟動一律經 w-playwright

來源:主控立案(排程第 442 項,任務 20261113103344 pm-sd 遷移輪);設計為 w-playwright 之設計報告 §5.1 本套件之列,全庫盤點規則為其帳本 R-PW-ONLY、R-PW-WIRING(本條為本套件之落實).起因:Chromium 系瀏覽器(真 Chrome 153 起、完整 Chromium、Edge)每啟動一個新根行程即以錯誤密碼替目前 Windows 使用者呼叫一次 `LogonUser`,10 分鐘內 10 次即鎖帳號;`w-playwright` 於每次啟動合併出恰一串含守門功能 `AutofillAiWalletPrivatePasses` 之 `--disable-features`.本套件只用 headless shell(本即不觸發),仍一律經之,使啟動方式與全庫一致、日後改通道不致漏守門.

### 規則(程式碼須長成什麼樣)

1. **啟動點唯一且經 w-playwright**:瀏覽器只在 `src/exsbom.mjs` `captureExSbom` 內以 `wpw.launchChromium({ headless: true })` 啟動(`import wpw from 'w-playwright'`;使用端一律取主檔 default,不深層匯入).不傳 `channel`、`executablePath`(固定 Playwright 受管之 headless shell,不用系統 Chrome／Edge).不傳 `autoInstall`(預設關,維持修前「缺檔即啟動失敗、截圖失敗」之行為;取得瀏覽器見 README〈截圖用瀏覽器〉).
2. **不直接匯入、不宣告 `playwright`／`playwright-core`**:`src`、`test`、`toolg` 之 `.mjs`／`.js`(含動態 `import()`、`require()`)命中數 0;`package.json` 之各類相依皆無 `playwright`、`playwright-core`;`dependencies` 有 `w-playwright`(`^1.0.1`).`playwright-core` 之版本由 `w-playwright` 精確釘住(1.64.1),本套件不另管.
3. **打包**:`toolg/gDistRollup.mjs` 之 `external` 與 `globals` 以 `'w-playwright'` 取代 `'playwright'`(其餘標準寫法不動;不把 `w-playwright` 打進 dist,否則連帶要求可解析 `playwright-core`、繞開精確釘版).
4. **接線測試**(R-PW-WIRING):以 `wpw.setBrowserTypeForTest` 斷言截圖啟動送出之選項含守門——`args` 恰一個 `--disable-features=`、為 `args` 之末、含 `AutofillAiWalletPrivatePasses`;並**斷言替身確被呼叫(次數 1)**(依賴樹有兩份 `w-playwright` 時替身可能空過).至少一案不用替身(真啟動 headless shell):`test/api-wsdEntry.test.mjs`「crash」案與 `test/WScanDep.test.mjs` 之 `captureExSbom` 組.
5. **失敗行為**:`w-playwright` 拒絕啟動(`PWDEBUG` 為 inspector 值、`SELENIUM_REMOTE_URL` 有值、`playwright-core` 版本與其內附表不符、受管瀏覽器缺檔)時,依 R-EXSBOM-FAIL-01 只作廢截圖(`exsbom.ok=false`),`exsbom.error` 為 `w-playwright` 之固定詞彙(不含 Playwright 原訊息).
6. **不另開守門之旁路**:不提供停用守門之選項(`w-playwright` 亦無);本套件不傳 `ignoreDefaultArgs`、`args`.

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| `rg -n --glob '*.{mjs,js}' --glob '!**/node_modules/**' --glob '!**/dist/**' "(from\s+\|import\(\s*\|require\(\s*)['\"\`]playwright(-core)?['\"\`/]" <本套件根>`(w-playwright 帳本 R-PW-ONLY 原式;防空集合:對 `w-playwright/src/_pw.mjs` 同式必命中) | 0 命中 | 已套(2026-11-13:0;對照 `_pw.mjs` 命中 2 行) |
| `rg -n --glob '**/package.json' --glob '!**/node_modules/**' "\"playwright(-core)?\"\s*:" <本套件根>` | 0 命中 | 已套 |
| Grep `wpw\.(launchChromium\|launchChromiumPersistent)\(` 於 `src/` | `src/exsbom.mjs` 一處(`captureExSbom`) | 已套;與接線測試逐點對照(一點一案) |
| `toolg/gDistRollup.mjs` Grep `playwright` | 僅 `'w-playwright'`(`globals`、`external` 各一) | 已套 |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 規則 2、啟動點全集 | `test/unit-pwOnly.test.mjs`(5 案,不啟動瀏覽器) | 盤點正則抓得到靜態／動態／`require` 三式且不誤判 `w-playwright`;掃描檔數 ≥30 且含 `src/exsbom.mjs`(防空集合);`src`／`test`／`toolg` 0 命中;`package.json` 無 `playwright`／`playwright-core`、有 `w-playwright` 且安裝版 ≥1.0.1;`src` 之 `wpw.launchChromium(` 站點恰一處且在 `exsbom.mjs` |
| 規則 1、4、5 | `test/api-wsdEntry.test.mjs`「…only through w-playwright, with the merged options carrying the logon guard (R-PW-WIRING)」 | 替身 `launch` 只收選項並拋錯(不啟動瀏覽器):次數 1、`headless:true`、無 `channel`、恰一個 `--disable-features=`、為 `args` 之末、含守門功能、`ignoreDefaultArgs` 非空;`WScanDep` 回傳 `'ok'`、`exsbom.ok=false`、錯誤非被攔截之 ex-sbom 啟動、不留 `pics`／`exsbom-work` |
| 規則 4(不用替身) | 同檔「crash」案(扮演 ex-sbom 之 `fakeExSbom` 由瀏覽器請求觸發崩潰,真啟動 headless shell)、`test/WScanDep.test.mjs` | 真路徑經 `w-playwright` 啟動 headless shell 並完成截圖 |

### 變異(2026-11-13 pm-sd;皆暫改後立即還原並以 Grep 回驗)

- M1 啟動點改為不經 `wpw`(以拋錯函式取代 `wpw.launchChromium(...)`):接線案紅(替身呼叫 0 次,`seen.length` 斷言失敗).
- M2 `src/exsbom.mjs` 加入 `import … from 'playwright-core'`:`unit-pwOnly`「0 hits」案紅.
- M3 `package.json` `devDependencies` 加入 `playwright-core`:`unit-pwOnly`「not declare」案紅.
- 修前紅:接線案在 `src` 尚未改時整檔 `before` 失敗(`playwright` 已自 `package.json`／`node_modules` 移除,`src/exsbom.mjs` 無法載入)——此為弱紅(原因是模組缺失而非斷言),故另以 M1 證明斷言本身能抓到「不經 `w-playwright`」.

### 已知限制

- 本套件之測試中,`WScanDep.test.mjs` 之 `captureExSbom` 組走到瀏覽器步驟之案(約 8 案,其中兩個同時執行案各啟動一次)每次 `captureExSbom` 即啟動一次 headless shell;`captureExSbom` 內部自行啟動、無注入瀏覽器之接縫,同檔共用瀏覽器須改 API(屬 headless shell,不觸發錯誤密碼計數,設計 §5.2 列為效能選做),本輪未改.
- 守門對 headless shell 無可驗證之 `chrome://version`(headless shell 無此頁);生效以 `w-playwright` 之 `api-pwDrift`(命令列)與接線測試(選項)為證,錯誤密碼次數增量 0 為旁證.

## R-PATHIN-01 路徑是否位於某資料夾內:用 wsemi,不自寫

排程第 737 項.

### 規則(程式碼須長成什麼樣)

1. 「某路徑是否嚴格位於某資料夾內」一律用 wsemi `isPathInside(基準夾, 路徑)`(自原始碼 `wsemi/src/isPathInside.mjs` 匯入;須 `wsemi` ≥ 1.9.86);`src/`、`test/`、`toolg/` 不另寫分段比對(`relative` 之 `..`／`sep`／`isAbsolute` 判斷)或字串前綴比對(`p.startsWith(dir)`).
2. 「基準夾本身亦算在內」寫為 `isPathInside(b, p, { includeSelf: true })`(2026-12-14 起;原為 `isPathInside(b, p) || relative(b, p) === ''`),不另寫同一路徑之第二套判定(`path.relative`)——`src/layout.mjs` 不再匯入 `relative`.名稱以 `..` 起首之子項(如 `..foo`)在內.接線以 `test/unit-layout.test.mjs` 與 `test/tools/layoutWiringChild.mjs` 之替身記錄第三引數釘住(三個基準夾皆問過、皆帶 `{ includeSelf: true }`);「基準夾本身被拒」之真實路徑案仍有(不用替身).

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 |
| --- | --- |
| Grep `isAbsolute\(\|\.sep\b` 於 `src/`、`toolg/` | 無 |
| Grep `isPathInside\(` 於 `src/`、`test/`、`toolg/` | 下表「已套」各站點 |
| Grep `startsWith\(\|relative\(` 於 `src/`、`test/`、`toolg/` | 命中者除下表之 `relative` 站點外,只有下表「刻意不套」類 |

| 站點 | 判準 |
| --- | --- |
| `src/layout.mjs` `assertToolsOutside`(工具不可等於或位於 `fdOut` 之 `test`、`pics`、`exsbom-work`) | 已套(規則 2) |
| `test/api-wsdEntry.test.mjs`(工具快取路徑不在套件 `src/` 與 `fdOut` 內;ex-sbom 工作目錄嚴格位於 `exsbom-work` 內) | 已套(規則 1) |
| `test/unit-pwOnly.test.mjs`(`src/` 之檔案篩選) | 已套(規則 1) |
| `test/WScanDep.test.mjs`(ex-sbom 讀取之副本位於本次工作目錄內) | 已套(規則 1) |
| `test/unit-binManifest.test.mjs` 對 `npm pack` 清單之 `startsWith('bin/')` 等 | 刻意不套(包內以 `/` 分隔之相對名稱分類,非檔案系統路徑) |
| 網址、SBOM 識別碼、套件與標籤名稱、訊息字串、命令列參數、環境變數名、點檔名(`startsWith('.')`)之前綴判斷 | 刻意不套(非路徑內判定) |
| `relative(` 之 `test/unit-pwOnly.test.mjs`(顯示用相對路徑)、`test/unit-layout.test.mjs`(組相對路徑案) | 刻意不套(非分段比對);`src/layout.mjs` 已無 `relative`(2026-12-14) |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 規則 1、2 之行為 | `test/unit-layout.test.mjs`「assertToolsOutside 之路徑內判定」 | 三個基準夾逐一:基準夾本身(含尾分隔符、`.`、`..` 往返、大小寫不同)、子項、`..foo`／`...` 子項、磁碟機代號大小寫、正斜線、相對路徑皆拒絕;`..`、`../x`、同前綴兄弟夾、`<基準夾名>..foo` 兄弟夾、在外之絕對路徑、另一磁碟機、UNC 皆允許(本套件僅支援 Windows,以本機 `path` 實跑) |
| 接線(經 wsemi) | `test/unit-layout.test.mjs`「assertToolsOutside 經 wsemi isPathInside 判定」＋子行程 `test/tools/layoutWiringChild.mjs` | 以 `module.registerHooks` 換掉 `wsemi/src/isPathInside.mjs`:替身回 true 則在外者亦拒、引數為(基準夾, 路徑);回 false 則子項不拒而基準夾本身仍拒 |
| 公開入口 | `test/api-wsdEntry.test.mjs`「reject a tool cache placed inside fdOut/test」 | `WScanDep` 於 `npm install` 前拒絕 |

執行:`npx mocha --no-parallel "test/unit-layout.test.mjs" --timeout 60000`.

### 已知限制

- 只比對路徑字串(同 wsemi `isPathInside`):不解析符號連結、junction、8.3 短名與 UNC 回送別名;工具快取經此類別名指向上列資料夾內者不被拒.

## R-PLAINOBJ-01 是否為一般物件:用 wsemi,不自寫

排程第 789 項(2026-12-01,任務 sd789);依 dspec〈輸入參數之檢測機制〉表 O1「原型為 `Object.prototype` 或 `null`」、§4 V4「不讀 `Symbol.toStringTag`」,wsemi `isPlainObj` 為其單一判定.原則 14:改用後刪除自寫版,不留相容.

### 規則(程式碼須長成什麼樣)

1. 「是否為一般物件」一律用 wsemi `isPlainObj(v)`(自原始碼 `wsemi/src/isPlainObj.mjs` 匯入;須 `wsemi` ≥ 1.9.91);`src/`、`toolg/` 不另寫以 `Object.prototype.toString`、`Object.getPrototypeOf` 判型之函數.
2. 判定結果:原型為 `Object.prototype` 或 `null`(含他 realm 之原生 `Object` 原型)為是;不讀 `Symbol.toStringTag`、不呼叫存取器、對任何輸入不拋錯(判型拋錯者為否).故以 `Symbol.toStringTag` 偽稱他種類之一般物件(含讀取該標籤即拋錯者)、模組命名空間物件、`arguments` 物件、原型被改為 `Object.prototype` 或 `null` 之內建物件(陣列、`Date`、`Error`、`RegExp`、包裝物件)為是,原型為其他物件者(含原型為無原型之物件、`class extends null` 之實例、他 realm 中 `Object.prototype.constructor` 被刪改後之物件)為否.與修前自寫版(`Object.prototype.toString` 為 `[object Object]` 且原型或原型之原型為 null)之差異逐項見 README〈Breaking changes〉2026-12-01 節(皆以 `tmp/sd789/probe.mjs`〔已清理〕對新舊 `parseWsdOpt` 實跑核對).
3. 本規則只換判定;判定為否之後之處置依各呼叫處既有規則(`packageNotes` 與 entry 視為未給,R-REPORT-TEXT-01 規則 3~5;`opt` 本身:2026-12-02 起經 `getOptReader` 讀取,非一般物件視為未給、不再 reject,見 R-OPT-READER-01——原記「V4 丙之『改回視為未給』另案」已於第 795 項完成).

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 |
| --- | --- |
| Grep `isPlainObj\(` 於 `src/`、`toolg/` | 下表「已套」之直接呼叫站點(2026-12-02 起 `opt` 本身改經 `getOptReader`,不再直接呼叫,見下表) |
| Grep `getPrototypeOf\|\[object Object\]\|toString\.call\|isPlainObject` 於 `src/`、`toolg/` | 無 |
| Grep `typeof [a-zA-Z_.]+ [!=]== 'object'` 於 `src/`、`toolg/` | 只有下表「刻意不套」類 |

| 站點 | 判準 |
| --- | --- |
| `src/scanOpt.mjs:142` `parseWsdOpt`(`opt` 本身:經 `getOptReader`,其內部判定與 `isPlainObj` 同一,wsemi `rd.opt`) | 已套(2026-12-02 起,原直接呼叫 `isPlainObj`) |
| `src/scanOpt.mjs:76` `normNotes`(`opt.packageNotes`) | 已套 |
| `src/scanOpt.mjs:59` `normEntry`(`packageNotes` 之各 entry) | 已套 |
| `src/npmRegistry.mjs` `readCallerRegistry`(`npm config list --json` 之 `JSON.parse` 結果是否為物件) | 已套(2026-12-04 第 894 項;原自寫 `typeof`／`Array.isArray`,對 `JSON.parse` 結果等價) |
| `src/updatelist.mjs:61`(`npm ls --json` 之 `JSON.parse` 結果) | 刻意不套(同上;只判是否取得物件) |
| `test/` 內之輔助判斷(`api-wsdEntry.test.mjs:132,137`、`unit-readmeRestore.test.mjs:21`、`test/tools/binsTrace.mjs:28`) | 刻意不套(測試輔助,非產品判定) |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 三站點之判定 | `test/unit-scanOpt.test.mjs`〈一般物件之判定(wsemi isPlainObj; V4、表 O1)〉與〈opt itself (V4)〉 | `opt` 本身:`Symbol.toStringTag` 偽裝、模組命名空間(另斷言夾具不匯出 opt 之鍵名)、`arguments` 有效;包裝一般物件之 Proxy 有效且 `get` 陷阱未收到 `Symbol.toStringTag`;原型為無原型之物件、`getPrototypeOf` 陷阱拋錯之 Proxy 為非一般物件(2026-12-02 起 `opt` 視為未給、其鍵不被讀取,不再 reject,見 R-OPT-READER-01).`packageNotes`:`Symbol.toStringTag` 偽裝有效、帶 entry 鍵之 class 實例／`Map`／函數視為未給、原型為無原型之物件視為未給並警告.entry:`Symbol.toStringTag` 偽裝有效、帶 `body` 之 class 實例／陣列／函數／`Map`／`Date` 忽略、原型為無原型之物件忽略並警告.各站點各有只有它抓得到之案(含「拿掉判定」時可觀察之帶鍵非一般物件) |

執行:`npx mocha --no-parallel "test/unit-scanOpt.test.mjs" --timeout 60000`.

變異(2026-12-01 sd789;鏡像根 `tmp/sd789/mut/<id>/`,已清理):修前之 `src/scanOpt.mjs` 跑新測試 70 通過/10 失敗;修後 80/0;逐站點改回自寫判型(M1 opt 本身 6 紅、M2 packageNotes 2 紅、M3 entry 2 紅)、逐站點拿掉判定(M4 15 紅、M5 3 紅、M6 1 紅)皆被抓到.

### 已知限制

- `isPlainObj` 對「無原型且自有 `constructor` 為原生 `Object` 之物件」作原型者亦判為是(wsemi 以此辨識他 realm 之 `Object.prototype`,刻意建立者無從區分),見 wsemi `isPlainObj` 之 JSDoc;反方向:他 realm 中刪除或改寫 `Object.prototype.constructor` 後建立之物件判為否.
- 原型被改為 `Object.prototype` 或 `null` 之陣列等內建物件判為是(只看原型);dspec 表 O1 之無效例列「陣列」而定義只看原型,此類輸入之歸屬由規格端裁示(已記入 `sgud/feedback/feedback.md`),本庫隨 wsemi 之單一判定,不自行加判.
- (2026-12-02 已處理,見 R-OPT-READER-01)原記「`opt` 之各鍵仍以 `o[k]` 讀取,會讀到繼承之屬性;V4『只讀自有屬性』與 V4 丙之『非一般物件之 `opt` 視為未給』同屬另案」——`opt` 之各鍵改經 `getOptReader`,兩者皆已做.(2026-12-04 已處理,見 R-WSEMI-REUSE-01)`packageNotes` 與其各 entry 之鍵改經 `getOptReader(…).read`,只讀自有屬性.

## R-OPT-READER-01 `WScanDep` 與 `WScanDep.ensureBins` 之 opt 一律經 wsemi `getOptReader` 讀取

排程第 795 項(2026-12-02,任務 sd795;第 789 項 sd789 〈需裁示〉1 之另案;最末輪 sd795b 依主控裁定:恢復 V6 之 `opt.fdTools` 拒絕、`ensureBins(opt)` 依 V4 丙處理);依 dspec〈輸入參數之檢測機制〉§4 V4(使用者 2026-11-30 裁示丙)、V5、V6、V7、V8、V11、V16、K3、K9、§11 第 660 行〈寫入或刪除目標之路徑 opt 比照〉.原則 14:不留相容.

### 規則(程式碼須長成什麼樣)

1. **`opt` 之讀取只經 `getOptReader(TAG, opt)`**(`WScanDep`:`src/scanOpt.mjs` `parseWsdOpt`,`TAG` 為 `'w-scan-dep WScanDep'`;`ensureBins`:`src/ensureBins.mjs:76`,`TAG` 為 `'w-scan-dep ensureBins'`):不自寫以 `o[k]`、`Object.keys`、lodash `get`、解構展開讀 `opt` 之鍵之函數(`packageNotes` 與其各 entry 之鍵亦經 `getOptReader(…).read`,2026-12-04 起,見 R-WSEMI-REUSE-01).只讀自有屬性、經描述子取值(Proxy 只觸發 `getOwnPropertyDescriptor`,`get` 陷阱不被諮詢)、每鍵只取一次.
2. **`WScanDep` 無嚴格鍵**(`systemName`、`packageNotes`、`debug`、`funLog` 皆為報告用語與警告出口之一般之鍵;輸出資料夾 `fdOut` 為必須參數而非 `opt` 之鍵,無安全、資料口徑、寫入目標之 `opt` 鍵,故第 660 行〈寫入目標之路徑 opt〉不適用、不用 `rd.strict`、無整數鍵):`opt` 給了而非一般物件(`rd.opt` 為 `'invalid'`)或判型即拋錯(`'unreadable'`)時,各鍵視為未給、全取預設,不報錯、不警告(V4 丙);`parseWsdOpt` 除 `opt.fdTools`(規則 4)外對任何輸入不拋錯.已移除之 `fdTools` 之拒絕(V6)不使 `WScanDep` 成為「有嚴格鍵」:V6 之 reject 經 `rd.status` 判定,`opt` 為非一般物件時其鍵一概不讀、不拒(2026-12-02 sd795b 之解讀,dspec V4 之嚴格鍵指 §11 之 K3 例外之鍵,V6 不在其列).
3. **各鍵依其種類以 `rd(key, def, check, desc, defDesc)` 讀**:`systemName`(S1 單行非空白字串,預設 `''`)、`packageNotes`(O1 一般物件,於 `check` 內整理並保留其結果〔檢測之值即使用之值,K4〕,預設只用預設說明);給了而非預期或讀取拋錯 → 取預設,`debug` 時由 `getOptReader` 警告(`invalid opt.<鍵>: must be <desc>, using default <defDesc>`).`debug`、`funLog` 取自 `rd.debug`、`rd.funLog`(`funLog` 只於 `debug` 為 true 時才讀).
4. **已移除之鍵 `opt.fdTools` 給了即拒**(V6、原則 14;R-BIN-ENSURE-01 規則 7):`rd.status('fdTools') !== 'absent'`(給了〔非 `undefined`／`null`〕或讀取拋錯)即拋 `REMOVED_FDTOOLS`(`invalid opt.fdTools: removed, use env W_BIN_CACHE (see README 外部執行檔)`,指向 `W_BIN_CACHE`),`src/scanOpt.mjs:145`,先於任何警告、下載與寫入;只讀自有屬性、一次(繼承之 `fdTools`、Proxy 之 `get` 陷阱不被讀).**其餘未宣告之鍵不讀其值**(V7):`debug` 時以 `Reflect.ownKeys`(只列自有之字串鍵名,不取描述子、不呼叫存取器)判斷是否有未宣告之鍵,提示一次,不含鍵名;`fdTools`(此處只可能為 `undefined`／`null`)不算未宣告.〔變更紀錄〕sd795 首輪(主控任務書「給了該鍵之處置依 V4:未知鍵不讀」)曾改為不讀取、忽略,主控裁定該任務書未對照 V6,sd795b 恢復.
5. **警告之出口與 `info`**:同 R-REPORT-TEXT-01 規則 5;本檔自行輸出者(`funLog` 本身、說明項 entry／heading、未宣告之鍵)與 `getOptReader` 輸出者之 `info` 同形(`{ fn: TAG, reason, key }`).
6. **相依**:`wsemi` ≥ 1.9.91(`getOptReader` 之 `rd.opt`、`rd.status`、只讀自有屬性),`package.json` 現為 `^1.9.93`.
7. **`WScanDep.ensureBins(opt)` 為有嚴格鍵之轉傳入口**(2026-12-02 sd795b;V4 丙、V8、V16):下游 wsemi `fsEnsureBins`(1.9.93)之 `cacheDir`、`mirror`、`offline`、`fetch`、`names` 等給了而無效即 `E_ARG`,但其本身以 `get(opt, …)` 讀取、不拒類別實例等非一般物件;故本入口(`src/ensureBins.mjs`):①`opt` 給了而非一般物件(`rd.opt` 為 `'invalid'`)或不可讀(`'unreadable'`;或列鍵、取描述子拋錯)→ reject `invalid opt: must be a readable object`(同 `rd.strict` 之訊息,V19、不帶值;`code` 為 `'E_ARG'`、`step` 為 `'argument'` 同下游之引數錯誤),先於任何下載與建立資料夾,**以 reject 回報**(`ensureBins` 為 async,不同步拋出);②一般物件(含原型為 `null`)只取其自有屬性,逐鍵複製描述子(資料屬性取當下之值,存取器照原樣交下游、本層不呼叫,故每鍵只由下游讀一次、讀取拋錯由下游以 `E_ARG` 拒絕),不展開類別實例之鍵;③`floatingManifestUrl`(會改變清單之信任錨)與 `pkgRoot`(固定為本套件根)依名稱排除、**不讀其值**;④轉傳之鍵之檢測仍由下游(V8).`opt` 為 `undefined`／`null` 視為未給.**(2026-12-15 sd1221)上述①～④改由 wsemi 1.9.114 起之 `fsEnsureBins` 之 `callerOpt` 一行完成**(`fsEnsureBins('bin/manifest.json', { pkgRoot: ROOT, callerOpt: opt })`),本層自寫之 `errOpt`、`forwardOpt`、`NOT_FORWARDED` 約 40 行已刪;另 wsemi 注入用之鍵(`fs`、`crypto`、`Readable`、`pipeline`、`spawn`、`path`)與 `callerOpt` 亦不讀、不採用(R-BIN-ENSURE-01 規則 8).

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `getOptReader` 於 `src/` | `scanOpt.mjs:18` 匯入、`:39` `resetWarned`、`:142` 呼叫(`opt`)、`:61` `normEntry` 與 `:88` `normNotes`(子物件之 `rd.read`);`ensureBins.mjs:7` 匯入、`:76` 呼叫 | 已套 |
| Grep `fdTools` 於 `src/` | `scanOpt.mjs:23` `REMOVED_FDTOOLS`、`:145` 經 `rd.status` 判定、`:181` 排除於未宣告之鍵;其餘為註解與 JSDoc;無 `opt.fdTools`、`opt['fdTools']` 之直接讀取 | 已套 |
| Grep `opt\.[a-zA-Z]+\|opt\[\|o\[k\]\|readOnce` 於 `src/scanOpt.mjs`、`src/WScanDep.mjs`(排除註解) | 無對 `opt`、entry、`packageNotes` 之直接屬性讀取(`packageNotes` 與 entry 經 `getOptReader(…).read`) | 已套 |
| Grep `Object\.keys\(opt\|\.\.\.opt\|opt \|\|` 於 `src/WScanDep.mjs`、`src/scanOpt.mjs` | 無 | 已套 |
| `src/exsbom.mjs`、`src/npmRegistry.mjs`、`src/updatelist.mjs` 之 `opt` 參數(內部函數,不對外匯出;`exsbom` 之 `opt.snapshot`、`opt.workRoot` 等為測試注入) | 不屬 `WScanDep` 之 `opt`,不在本規則 | 刻意不套 |
| Grep `\.\.\.o\b\|\|\| {}\|opt \|\|` 於 `src/ensureBins.mjs` | 無(不再以解構展開 `opt`) | 已套(2026-12-02 sd795b) |
| `src/ensureBins.mjs` 之 `opt`(`WScanDep.ensureBins` 靜態屬性;規則 7) | 2026-12-15 起:`fsEnsureBins(…, { pkgRoot, callerOpt: opt })` 為轉傳之唯一站點;Grep `forwardOpt\|errOpt\|NOT_FORWARDED` 於 `src/` 無命中 | 已套(2026-12-02 sd795b;2026-12-15 sd1221 改由 wsemi `callerOpt`) |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 規則 2(非一般物件視為未給) | `test/unit-scanOpt.test.mjs`〈opt itself (V4)〉 | 15 種非一般物件(能帶屬性者帶有效之 `systemName`、`packageNotes`、`debug`、`fdTools`)皆不拋錯、`systemName` 為 `''`、無說明、無警告;另〈一般物件之判定〉之「原型為無原型之物件」案 |
| 規則 4(`fdTools`,V6) | 同檔〈removed key opt.fdTools (V6)〉 | 7 種值(`'C:/x/tools'`、空字串、`0`、`false`、`{}`、`['a']`、`'x'`)皆拋 `REMOVED_FDTOOLS`;其餘鍵皆有效或皆無效、`debug` 開啟時仍先拒且不輸出警告、訊息不含傳入之值;`undefined`／`null` 為未給,`debug` 時不當成未宣告之鍵;讀取拋錯(存取器、`getOwnPropertyDescriptor` 陷阱拋錯之 Proxy)拒;存取器恰讀 1 次;繼承之 `fdTools`(`Object.prototype`)與 Proxy 之 `get` 陷阱不被讀取;`opt` 為非一般物件時其上之 `fdTools` 不被讀取、不拒(〈opt itself (V4)〉表之 `withKeys`) |
| 規則 1、4(只讀自有屬性、未宣告之鍵) | 同檔〈only own properties of opt are read〉 | `Object.prototype` 上之同名鍵(`systemName`、`debug`)不被讀取;Proxy 之 `get` 陷阱不被諮詢;`debug` 開啟列未宣告之鍵時不取其描述子、不呼叫其存取器;`debug` 非 true 時不讀 `funLog`(只讀一次);不可列舉之自有屬性為給了 |
| 規則 3、5(讀取拋錯、`info`) | 同檔〈opt.debug 與 opt.funLog〉、〈opt.packageNotes〉 | 讀取拋錯之 `systemName`、`packageNotes`、`funLog` 取預設並於 `debug` 時警告(`reason: 'unreadable'`);`info` 之形式;entry 之 `body` 只讀一次 |
| 規則 4(WScanDep 層) | `test/api-wsdEntry.test.mjs`「should reject the removed opt.fdTools before doing anything…」「should treat an opt that is not a plain object as not given…」、`test/WScanDep.test.mjs`「opt.fdTools 已移除:拒絕,且不建立 fdOut」 | 見 R-REPORT-TEXT-01 之對應測試 |
| 規則 7(`ensureBins`) | `test/api-ensureBins.test.mjs`〈opt of ensureBins (V4)〉 | ①17 種非一般物件或不可讀之 `opt`(字串、數字、布林、`Symbol`、`BigInt`、陣列、`Date`、`Map`、函數、class 實例、包裝物件、原型為無原型之物件、已撤銷之 Proxy、`getPrototypeOf`／`ownKeys`／`getOwnPropertyDescriptor` 陷阱拋錯之 Proxy;能帶屬性者帶有效之 `cacheDir`、`fetch`〔指向本機假伺服器〕、`mirror`、`offline`)皆 reject(非同步拋出)`invalid opt: must be a readable object`、`code` `E_ARG`、`step` `argument`,假伺服器零請求、全域 `fetch`(禁用)零呼叫、`opt` 之 `cacheDir` 與守門之快取根皆未被建立;②`undefined`、`null`、`{}`、原型為 `null` 之 `opt`(帶 `names`)通過檢查而止於下游之 `E_OFFLINE_MISSING`(`err.missing` 為所給之 `names`);③存取器恰由下游讀 1 次、`floatingManifestUrl` 與 `pkgRoot` 之存取器 0 次、呼叫端之 `pkgRoot` 不被採用;④Proxy 之 `get` 陷阱不被諮詢、自有屬性經描述子取得;⑤存取器拋錯由下游以 `E_ARG` 拒絕且不帶所拋之值.全部案於離線、空鏡像、專屬快取根、全域 `fetch` 禁用下執行(守門,使修前版本亦不連外) |

執行:`npx mocha --no-parallel "test/unit-scanOpt.test.mjs" "test/api-ensureBins.test.mjs" "test/api-wsdEntry.test.mjs" --timeout 180000`.

### 變異(2026-12-02 sd795;腳本 `tmp/sd795/mut.mjs`〔已清理〕,鏡像根 `tmp/sd795/mut/<id>/`)

對照組 `unit-scanOpt` 91 通過/0 失敗;12 個變異皆被抓到(紅案數):M1 非一般物件改回 reject 16、M2 `systemName` 改以 `opt[k]` 讀 15、M3 仍讀取 `fdTools` 3、M4 未宣告之鍵改以 `Object.keys` 列 1、M5 `fdTools` 自未宣告之鍵排除 1、M6 `debug` 非 true 時亦查 `funLog` 狀態 1、M7 `resetWarned` 不重設 `getOptReader` 5、M8 `packageNotes` 檢測後再讀 1、M9 拿掉 `funLog` 非函數之警告 2、M10 `info` 之 `fn` 改回舊形式 1、M11 `systemName` 之檢查放寬 1、M12 `packageNotes` 之檢查拿掉 2.修前(舊 `src/scanOpt.mjs`)跑新 `unit-scanOpt`:61 通過/30 失敗;`api-wsdEntry` 新案 1 紅.

### 變異(2026-12-02 sd795b;腳本 `tmp/sd795b/mut.mjs`〔已清理〕,鏡像根 `tmp/sd795b/mut/<id>/`;每次改碼後全部重跑)

對照組 `unit-scanOpt` 93 通過/0 失敗、`api-ensureBins` 22 通過/0 失敗;30 個變異皆被抓到(紅案數;scanOpt 者跑 `unit-scanOpt`、ensureBins 者跑 `api-ensureBins`):沿用 sd795 者 M1 非一般物件改回 reject 16、M2 `systemName` 改以 `opt[k]` 讀 15、M4 未宣告之鍵改以 `Object.keys` 列 1、M6 `debug` 非 true 時亦查 `funLog` 狀態 1、M7 `resetWarned` 不重設 `getOptReader` 5、M8 `packageNotes` 檢測後再讀 1、M9 拿掉 `funLog` 非函數之警告 2、M10 `info` 之 `fn` 改回舊形式 1、M11 `systemName` 之檢查放寬 1、M12 `packageNotes` 之檢查拿掉 2(sd795 之 M3「仍讀取 `fdTools`」與 M5「`fdTools` 自未宣告之鍵排除」隨裁定改寫為下列 V1~V7);V6 之恢復:V1 拿掉 `fdTools` 之拒絕 11、V2 讀取拋錯之 `fdTools` 被放行 1、V3 `fdTools` 改以 `opt[k]` 讀 10、V4 未宣告之鍵之提示不排除 `fdTools` 1、V5 `fdTools` 為 `null` 亦拒 1、V6 `fdTools` 之拒絕移到警告之後 1、V7 訊息被改 10;`ensureBins`:E1 拿掉非一般物件之拒收 1、E2 轉傳改回解構展開 4、E3 `floatingManifestUrl` 被轉傳 2、E4a 呼叫端之 `pkgRoot` 被複製 1、E4b 不設 `pkgRoot` 19、E5 拒收之錯誤不帶 `code` 1、E5b 不帶 `step` 1、E6 非 async(同步拋出)1、E7 列鍵或取描述子拋錯被吞 1、E8 轉傳時逐鍵取值(於本層呼叫存取器或 `get` 陷阱)1、E9 不可讀之 `opt` 被放行 1、E10 `opt` 未給時亦列鍵 1、E11 訊息被改 1.E8 於初版測試存活(存取器恰讀 1 次與下游拒絕之訊息皆不分辨本層或下游讀取),補「Proxy 之 `get` 陷阱不被諮詢」案後被抓到.修前(sd795 結束時之 `src/scanOpt.mjs`、`src/ensureBins.mjs`)跑新測試:`unit-scanOpt` 與 `api-ensureBins` 合計 99 通過/16 失敗(`unit-scanOpt` 12:V6 之 7 種值、其餘鍵有效仍拒、`undefined`／`null` 之 `debug` 提示、讀取拋錯、存取器只讀一次、`get` 陷阱;`api-ensureBins` 4:拒收案、轉傳案、Proxy `get` 陷阱案、存取器拋錯案;「`undefined`／`null`／`{}` 通過」案修前亦綠,為守門),`api-wsdEntry` 新案「reject the removed opt.fdTools」1 紅.

### 已知限制

- **`ensureBins` 對轉傳之鍵不檢測**(V8,由下游 `fsEnsureBins` 負責):wsemi 1.9.92 起 `fsEnsureBins` 對給了而無效之 `opt.cacheDir` 拋 `E_ARG`(原靜默改走預設),經本入口轉傳之使用端受其影響(本套件之文件與測試皆未依賴舊行為).wsemi 1.9.93 之 `fsEnsureBins` 本身不拒類別實例、陣列、`Map` 等非一般物件之 `opt`(逐一以其自有可列舉鍵為 opt,字串視為 `{ 0: 'x' }`;只拒已撤銷之 Proxy),故非一般物件之拒收由本入口負責(已列回饋,`sgud/feedback/feedback.md`).
- **`opt.floatingManifestUrl` 給了而被靜默忽略**:本入口不轉傳亦不讀(信任錨);給了不拒、`debug` 時亦不提示(K3 之警告出口屬下游).
- **debug 警告之去重表與 wsemi 共用**(上限 256 筆,滿了即不再警告):`systemName`、`packageNotes` 之警告受其限;`resetWarned()` 亦重設 wsemi 之整張表(僅供測試).
- `info.key` 於「未宣告之鍵」為 `'*'`(`getOptReader` 無對應之詞彙).
- 說明項之 `body`、`heading` 讀法:2026-12-04 起亦經 `getOptReader(…).read`(只讀自有屬性),見 R-WSEMI-REUSE-01.

## R-DATE-01 「今日」之日期:取自 wsemi,不自寫曆法與格式化

來源:排程第 846 項(使用者 2026-12-03 裁示:日期處理優先用 wsemi 之日期函數,不在各套件自寫曆法運算;dayjs 由 wsemi 統一提供、本套件不另宣告),任務 20261203194800 之 rwsd(2026-12-04).

### 規則(程式碼須長成什麼樣)

1. 取「今日」之日期字串一律呼叫 wsemi `nowDay2str()`(`'YYYY-MM-DD'`,年份 4 位補零),不以 `getFullYear`／`getMonth`／`getDate`／`padStart` 或 `toISOString().slice` 自組.
2. 時區語意:**執行主機本地時區之日曆日**(不是 UTC 日、不固定任何時區)——報告之掃描日期、產生日期與清單 note 之核對日期皆為操作者所見之日,依主機時區為預期行為.
3. 一次執行只取一次:每次掃描(或每次 `genManifest`)取得後沿用,多個輸出不得各自重取(執行中跨午夜時各輸出仍一致).
4. `package.json` 不宣告 `dayjs`;`src`、`toolg` 不直接匯入 `dayjs`.wsemi 1.9.98 起 `nowDay2str` 不經 `dayjs`,本套件之 UMD 不再內嵌之(2026-12-04 以 `^1.9.99` 重建後之 sourcemap 來源清單已無 `dayjs`).
5. 不屬本規則:機器紀錄之時戳用內建 `toISOString()`(UTC、帶 Z),期限與經過時間用 `Date.now()`——非曆法運算.

### 語意(與改前之自寫版)

改前 `src/WScanDep.mjs` 之 `isoDate` 與 `toolg/genBinManifest.mjs` 之 `localDate`(本機年月日,月日補零、年份不補零).現代年份逐字相同(時區、夏令、午夜前後);唯一可達差異:年份 < 1000 時改為補零 4 位(如 `50-03-04` → `0050-03-04`).

現況(wsemi `^1.9.99`,2026-12-04):「現在」取自 `Date.now()`(1.9.98 起;之前經 `dayjs`,即 `new Date()`);年份超出 0000～9999 或時鐘無效時回 `''`(實測;不拋錯).一般環境之結果不變.

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `getFullYear|getMonth\(|getDate\(|padStart\(2` 於 `src/`、`toolg/` | 0 命中 | 已套 |
| Grep `from\s+['"]dayjs` 於 `src/`、`toolg/`;`package.json` 之 dependencies／devDependencies | 0 命中;無 `dayjs` | 已套 |
| Grep `new Date\(|Date\.now\(` 於 `src/`、`toolg/` | 只有 `src/exsbom.mjs` 之 `stopChild` 期限、`ex-sbom.log` 之分隔標頭(`toISOString`)、就緒期限 | 刻意不套(規則 5) |

| 站點 | 改前 | 改後 |
| --- | --- | --- |
| `src/WScanDep.mjs` 報告日期(`result.json` 之 `date`、`result.md`、`待更新套件.md`) | 自寫 `isoDate(new Date())` | `nowDay2str()`(函數開頭取一次) |
| `toolg/genBinManifest.mjs` `genManifest` 之 `today` 預設(寫入清單 note) | 自寫 `localDate(new Date())` | `opt.today || nowDay2str()` |

### 對應測試

| 測試 | 內容 |
| --- | --- |
| `test/api-reportDate.test.mjs` | 三時區(Asia/Taipei、America/Los_Angeles、UTC)子行程 `env.TZ`,核對一月與七月之 `getTimezoneOffset` 與假時鐘自檢(R-FAKECLOCK-01);7 個時刻(跨月、跨年、閏日、洛杉磯夏令 00:30、台北午夜前十分鐘與後一分鐘、0050 年);取得日期後模擬跨午夜;三個輸出同為本地日.接線案:`nowDay2str` 換成替身,三個輸出皆為其回傳值.子行程之 npm 設定與本機隔離.另有鑑別前提案 |
| `test/unit-genBinManifest.test.mjs`(R-DATE-01 兩案) | 兩時區;`today` 未給、`''`、`null`、給定;首則 log 後模擬跨午夜,四項 note 同日;假時鐘自檢;接線案 |
| 替身與子行程 | `test/tools/reportDateChild.mjs`、`test/tools/runDateChild.mjs`、`test/tools/wsdStubs.mjs`(掃描工具替身,`api-wsdEntry` 共用) |

執行:`npx mocha --no-parallel "test/api-reportDate.test.mjs" "test/unit-genBinManifest.test.mjs" --timeout 180000`(約 2 分).

### 已知限制

- 時鐘無效或年份超出 0000～9999 時 `nowDay2str` 回 `''`,本套件不另檢查,三個輸出之日期欄為空字串(實務上取不到此類時鐘).
- `genEntry` 單獨呼叫而未給 `opt.today` 時 note 寫 `(undefined)`(改前即如此;本套件內只經 `genManifest` 呼叫,其必給).

〔變更紀錄〕2026-12-04 排程第 877 項(wsemi `^1.9.99`):原限制「`dayjs` 之改寫 `format` 外掛影響日期字串」已不成立(1.9.98 起不經 `dayjs`;以對 `dayjs` 裝改寫 `format` 之外掛實測,`nowDay2str` 不變).

## R-FAKECLOCK-01 假冒「現在」之測試:所有「現在」來源同取一處

來源:排程第 877 項(2026-12-04,任務 20261204081425 sd877).wsemi 1.9.98 起 `nowDay2str` 以 `Date.now()` 取現在(原經 `new Date()`),只換 `Date` 建構子之假時鐘即不再假冒「現在」,R-DATE-01 之 4 案轉紅.被測函數用哪一個取現在屬相依之內部實作,假時鐘不得依賴之.

### 規則(測試工具須長成什麼樣)

1. 固定「現在」時,無引數之 `new Date()`、無 `new` 之 `Date()` 與 `Date.now()` 三者同取一個來源.
2. 固定之「現在」依真實經過時間前進,不凍結:本行程內以 `Date.now()` 計經過時間之期限(`src/exsbom.mjs` 之期限迴圈、wsemi 之鎖等待)照常到期,凍結則永不到期.跨行程鎖之過期判定另以鎖檔之真實修改時間相較(wsemi `fsEnsureBinsCore`),假日期下不準:用假時鐘之子行程須各用自己之快取、不爭鎖.
3. 工具自檢:三個來源於固定後、及視同經過 5 秒後,與固定時刻相差之整秒各在容許範圍(整數,非整數即不符);由唯一之啟動輔助 `test/tools/runDateChild.mjs` 核對,不符即 reject(用到它之各案一併涵蓋,含接線案).不靠被測函數目前用哪一個取現在來保證鑑別力.
4. 模擬跨午夜者回報「現在」是否確已進一日(`advanced`),不只回報回呼被呼叫.
5. 固定之時刻在當地午夜**之前**者留 10 分鐘以上餘裕(假時鐘前進,餘裕須大於取日前可能之停頓).
6. 不涵蓋 `performance.now`／`performance.timeOrigin` 與無引數之 `Intl.DateTimeFormat#format`(本套件之產品碼目前不以之取日期);被測物改用它們時須另擴充.
7. 需固定到 1970 年前者不可用 `node:test` 之 `mock.timers`(Node v24.22.1 拒收負值時刻,實測);不需者可用.

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `globalThis\.Date|global\.Date|Date\.now\s*=|\.now\s*=|mock\.timers\.enable|useFakeTimers|setSystemTime|registerHooks` 於 `test/`(排除 `test/output/`) | `test/tools/reportDateChild.mjs`(`globalThis.Date = FakeDate`、`FakeDate.now`、`registerHooks` 接線替身);`test/tools/layoutWiringChild.mjs`(`registerHooks`);`test/unit-exsbom.test.mjs`(`mock.timers.enable`) | 見下表 |

| 站點 | 假冒之物 | 判定 |
| --- | --- | --- |
| `test/tools/reportDateChild.mjs` `FakeDate`(子行程;`api-reportDate`、`unit-genBinManifest` 經 `test/tools/runDateChild.mjs` 起,後者核對自檢) | 「現在」(日曆日) | 已套(規則 1～5;2026-12-04 修:原只換建構子) |
| `test/unit-exsbom.test.mjs` `mock.timers.enable({ apis: ['setTimeout'] })` | 只有 `setTimeout`(重試間隔),不假冒「現在」 | 刻意不套(不涉 `Date`) |
| `registerHooks`(`reportDateChild.mjs` 之 `stubDay`;`layoutWiringChild.mjs`) | 換掉 `nowDay2str`／`isPathInside` 模組(接線案),非時鐘 | 不適用 |

### 對應測試與變異

`npx mocha --no-parallel "test/api-reportDate.test.mjs" "test/unit-genBinManifest.test.mjs" --timeout 180000`.

變異(2026-12-04,最終碼 10 個皆被抓到,對照組 7/0;各使 6 案紅,另 1 案為不起子程序之前提案):拿掉 `Date.now` 之覆寫、無 `new` 之 `Date()` 回真實時鐘、無引數 `new Date()` 不假冒、假時鐘凍結、起點不記錨點、只換建構子(修前形態)、`nextDay` 不推進、`Date()` 回不可解析字串、只有 `new Date()` 停在起點、兩倍速.另以產品變異確認「一次執行只取一次日期」仍抓得到(清單各項重取、更新清單另取一次).

## R-PATH-PARAM-01 必須之路徑參數給了而無效即拒

來源:排程第 894 項(2026-12-04).原 `fdOut` 未檢即 `resolve`,`''` 解析成工作目錄:清除 `<cwd>/test` 之 `package-lock.json`、`node_modules`,覆寫 `<cwd>/test/package.json`、`.npmrc`,寫入 `<cwd>/result.*`,ex-sbom 失敗時刪 `<cwd>/pics`(修前紅實測).

### 規則(程式碼須長成什麼樣)

1. 公開入口之必須路徑參數以 `chkPathParam(v, name)`(`src/WScanDep.mjs`:wsemi `chkPath` 判定,另拒 `v.trim() === ''`)檢測,無效即拋 `invalid <名稱>: must be a non-empty string`／`must not contain a NUL character`(dspec V19,不帶值).
2. 檢測位於函數最前,先於任何下載、讀取、刪除與寫入(V17);通道為 reject(async 函數).
3. 明給之 `'.'`、相對路徑照常接受(既有之 `fdOut` 指向專案根時只刪 npm 狀態、不整夾刪除,見 `src/install.mjs`).

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 |
| --- | --- |
| Grep `chkPathParam\(` 於 `src/` | 定義與 `fpIn`、`fdOut` 兩呼叫 |

| 路徑參數 | 判準 |
| --- | --- |
| `WScanDep(fpIn, …)` | 已套 |
| `WScanDep(…, fdOut)` | 已套 |
| `WScanDep.ensureBins(opt)` 之 `opt.cacheDir`、`opt.mirror` | 不適用(`opt` 之鍵,轉傳 wsemi `fsEnsureBins` 由其檢測,V8) |
| 內部模組之路徑引數(`runSyft`／`runGrype`／`runOsv` 之 `outDir`、`loadScan(outDir)`、`captureExSbom` 之 `spdxPath`／`shotsDir`／`opt.workRoot`、`clearNpmState`、`writeRegistryNpmrc`、`readCallerRegistry`、`resolveLayout`) | 刻意不套(非套件主入口;本套件內只由 `WScanDep` 以已驗之 `fpIn`、`fdOut` 推得之路徑呼叫) |
| `toolg/genBinManifest.mjs` | 不適用(維護者工具) |

### 對應測試與變異

`test/api-pathParam.test.mjs`(20 案;子行程 `test/tools/pathParamChild.mjs`,工作目錄為暫存夾,事後逐檔比對;含有效相對路徑之對照).執行:`npx mocha --no-parallel "test/api-pathParam.test.mjs" --timeout 180000`.變異(2026-12-04)H1-no-fpIn、H1-no-fdOut、H1-no-blank、H1-late(檢測移到取得工具之後)皆被抓到.

### 已知限制

- 只判參數本身,不判指向之位置(如 `fdOut` 指向使用者資料夾);不拒 `' . '` 等尾端空白、點被 Windows 修剪之寫法(非本項範圍).
- 不檢查 `fdOut` 之中間元件是否為連結(2026-12-16 sd1221b,外審發現):`test`、`scan`、`exsbom-work` 預先被置為 junction／符號連結時,固定檔名之寫入與刪除落到連結目標(`pics` 為連結者只移除連結本身;實測).判定**不在本套件防護範圍**:`fdOut` 由呼叫端選定、屬呼叫端之專用工作資料夾,能在其下放置連結者已有寫入權;README〈使用〉節寫明 `fdOut` 須為專用資料夾、不得指向他人可寫之位置.改變此判定(要擋)時以 wsemi `fsGetEntryKind` 判 `link`,不自寫.

## R-SCAN-RESULT-01 掃描結果解析失敗即失敗

來源:排程第 894 項(2026-12-04).原 `grype.json`、`osv.json` 解析失敗只記警告、清單為空,報告呈現無漏洞.

### 規則(程式碼須長成什麼樣)

1. 掃描工具以成功之離開碼結束時,其結果須讀得到、解析成功且為該工具之結果:`grype.json` 頂層有 `matches` 陣列、`osv.json` 頂層有 `results` 陣列(零漏洞時工具寫出空陣列,2026-12-04 以本機既有真實產物核對 grype v0.121.0、osv-scanner v2.7.0)、`report(osv).md` 非空(零漏洞時寫 `No issues found`).不符一律拋 `<工具> 結果解析失敗(<檔>):…`,不得回空清單;訊息不含檔案內容(JSON 解析錯誤為 `fsReadJson` 之固定訊息).
2. 唯一合法之「無結果且無輸出檔」:osv-scanner 之 markdown 與 json 兩次**皆**離開碼 128(「No packages found」,SBOM 無可掃描之套件)且兩個輸出檔皆不存在.僅一次為 128、或有輸出檔者,照規則 1 判讀.
3. 執行前刪除上一次之產物(`syft.spdx.json`、`syft.cdx.json`、`grype.json`、`osv.json`、`report(osv).md`),不得讀到、掃到上一次者.
4. `loadScan` 之兩個 JSON 經同一判讀(`readGrypeMatches`、`readOsvPackages`).
5. 通道:`runGrype`／`runOsv`／`loadScan` reject → `WScanDep` reject,不寫出 `result.*`.

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 |
| --- | --- |
| Grep `JSON\.parse\|fsReadJson` 於 `src/scan.mjs` | 只有 `readScanList` 之 `fsReadJson` |

| 讀取掃描產物之站點 | 判準 |
| --- | --- |
| `src/scan.mjs` `runGrype`、`runOsv`、`loadScan` 之 JSON | 已套 |
| `src/scan.mjs` `runOsv` 之 markdown | 已套 |
| `src/scan.mjs` `loadScan` 之 markdown | 刻意不套(缺檔視為空,維持原行為;本套件無呼叫端) |
| syft 之 SBOM(`syft.cdx.json`、`syft.spdx.json`) | 規則 3 已套;規則 1 刻意不套(不在本套件解析清單:cdx 缺漏或損壞時 grype、osv-scanner 以非成功離開碼失敗,spdx 於 `captureExSbom` 解析失敗即拋、只作廢截圖) |
| `src/exsbom.mjs` 讀 `ex-sbom.log` 判定分析失敗 | 已套(讀不到即拋,R-UPDATELIST-01 規則 5) |
| `src/updatelist.mjs` `npmLs` | 見 R-UPDATELIST-01 |

### 對應測試與變異

`test/unit-scanResult.test.mjs`(替身:攔截 `child_process.spawn`;含 syft 之刪舊兩案)、`test/api-wsdEntry.test.mjs` 兩案(`grype.json`、`osv.json` 截斷 → `WScanDep` reject、無 `result.*`)、`test/unit-runOsv.test.mjs`(真 osv-scanner 之 128).變異(2026-12-04)S1～S12 皆被抓到(S10 初版存活,補「一次 128、一次 0 而皆未寫出」兩案後被抓).

### 已知限制

- SBOM 零套件(syft 未編目到任何套件)時報告寫「未回報任何漏洞」,不與 `package.json` 是否有相依對照.
- 不比對離開碼與清單內容之一致性(如離開碼 1 而 `results` 為空).

## R-UPDATELIST-01 追不出引入路徑之套件明列

來源:排程第 894 項續(2026-12-04,主控裁示甲).原 `npm ls` 取不到引入路徑時略過該套件,`待更新套件.md` 靜默少列,全部略過時寫「本次無需連鎖更新之項目」.

### 規則(程式碼須長成什麼樣)

1. `computeUpdateList` 對每個被標注之套件(已知案例 `PACKAGE_NOTES` 除外):查無任何引入路徑即記入 `untraced`(`{ name, version, ids, cvss, fixed, reason }`,依名稱、版本排序),不得 `continue` 而不記.
2. 原因為固定詞彙(`src/updatelist.mjs` `UNTRACED`),不帶 npm 之輸出:套件名含 npm 套件名以外之字元／`npm ls` 無有效輸出／回報錯誤且樹中查無／樹中查無.`error` 鍵本身不算失敗(`npm ls` 遇 peer 等相依問題亦帶 `error` 而樹完整);只在查無路徑時用以區分原因.
3. `待更新套件.md`:有 `untraced` 即寫〈無法追出引入路徑之套件〉一節(有待更新項目時為〈三〉,否則〈一〉),且不寫「本次無需連鎖更新之項目」;`result.json` 之 `updateList` 恆含 `untraced`.不 reject.
4. 被標注套件之全集為 osv markdown 表格、`osv.json`(markdown 未列者)、grype、ex-sbom 之聯集.
5. ex-sbom 之紀錄讀不到即拋(只作廢截圖,R-EXSBOM-FAIL-01 規則 1).

### 「外部工具／程序失敗而呈現為無事」之站點全集(2026-12-04)

| 站點 | 失敗時 | 判定 |
| --- | --- | --- |
| `npm ls`(無輸出、非 JSON、空樹、錯誤物件、部分樹、套件名不可查詢) | 原略過該套件 | 已套(規則 1～3) |
| `npm ls` 逾時(2026-12-15 sd1221 起有時限,`W_NPM_LS_TIMEOUT`) | 結束子行程樹,列為無法追出(固定詞彙),不重試、不中止整個掃描 | 已套(R-EXTOOL-TIMEOUT-01) |
| osv markdown 表格解析不到而 `osv.json` 有 | 原待更新清單漏列 | 已套(規則 4) |
| `ex-sbom.log` 讀不到(`captureExSbom`) | 原當成分析沒有失敗 | 已套(規則 5) |
| grype／osv-scanner 結果檔、syft／grype 舊產物 | — | 已套(R-SCAN-RESULT-01) |
| syft／grype／osv-scanner／`npm install`／`npm config list` 非成功離開碼、逾時、無法啟動 | 拋錯 | 已套(既有) |
| ex-sbom 啟動、查埠、分析失敗、中途結束 | 只作廢截圖並於 `result.*` 標明 | 已套(R-EXSBOM-FAIL-01) |
| ex-sbom 網頁爬取:「顯示所有」鈕點擊失敗被吞、紅色卡片讀不到元件名稱即略過、卡片樣式改版使紅卡 0 張 | ex-sbom 之套件清單少列而不標明 | **未套(待裁示;須以真 ex-sbom 網頁驗證,離線不可驗)** |
| ex-sbom 紀錄中無 `Scanned` 行 | 只記 log 警告 | 刻意不套(SBOM 無套件時合法無此行;上游紀錄格式非本套件契約) |
| ex-sbom LEV 查詢失敗 | 只記 log 警告 | 刻意不套(附加指標,非漏洞有無) |
| syft 離開碼 0 而 SBOM 零套件或少套件 | 報告寫未回報／未偵測到 | 刻意不套(無失敗訊號;已知限制) |
| `npm install` 跳過安裝失敗之選用相依(離開碼 0) | 該套件不在掃描範圍 | 刻意不套(npm 語意;已知限制) |
| `loadScan` 缺 markdown 視為空 | 重產報告之 osv 段寫未回報 | 刻意不套(本套件無呼叫端) |
| `netstat`／`netsh`／`tasklist`／`taskkill` 失敗 | 只影響選埠重試與訊息 | 不適用(不入報告) |
| 工具版本推不出 | 報告寫 `unknown` | 不適用(已標明) |

### 對應測試與變異

`test/unit-updatelist.test.mjs`(攔截 `spawn`〔2026-12-15 起 `npm ls` 經 `runTool`,原攔截 `spawnSync`〕,含時限與環境變數解析、逾時列為無法追出、stderr 片段經 `maskDiagText` 等案)、`test/api-updatelistTimeout.test.mjs`(真實行程＋假 npm,R-EXTOOL-TIMEOUT-01)、`test/api-wsdEntry.test.mjs`「list the packages whose path cannot be traced」、`test/api-exsbomLog.test.mjs`(2 案;`test/tools/fakeExSbomUi.mjs` 扮 ex-sbom 網頁,經真實 `captureExSbom` 與 headless shell,只連本機).執行:`npx mocha --no-parallel "test/unit-updatelist.test.mjs" "test/api-exsbomLog.test.mjs" --timeout 180000`.變異(2026-12-04)U1～U14 皆被抓到.

## R-WSEMI-REUSE-01 用 wsemi 既有函數,不自寫

來源:排程第 894 項(2026-12-04;自寫寫法盤查之 A 類).

| 用途 | 用法 | 站點 |
| --- | --- | --- |
| 路徑上是否有項目(含刪後回驗) | `fsExists`(不跟進連結) | `WScanDep.mjs` `resolvePackageJson`、`install.mjs`(落地判定、刪後回驗)、`npmRegistry.mjs`(刪後回驗)、`scan.mjs`(128 之無輸出檔) |
| 環境變數之正數秒 | `isenum(t, { gt: 0 })` | `proc.mjs` `timeoutMsFromEnv` |
| 逾時競速 | `pmTimeout`(毫秒須整數,先 `Math.ceil`;超出計時器範圍者傳 1,同 `setTimeout`) | `proc.mjs` `within` |
| 延遲 | `delay` | `exsbom.mjs` |
| 讀 JSON 檔 | `fsReadJson`(R-JSON-MSG-01) | `scan.mjs`、`toolVersions.mjs`、`install.mjs` `readJsonIfExists`、`exsbom.mjs` `captureExSbom`(讀 SBOM)、`toolg/genBinManifest.mjs`(2026-12-15 sd1221 增後三處) |
| 取得外部執行檔之 `opt` 轉傳 | `fsEnsureBins('bin/manifest.json', { pkgRoot, callerOpt: opt })`(R-BIN-ENSURE-01 規則 8) | `ensureBins.mjs`(2026-12-15 取代自寫 `errOpt`、`forwardOpt`、`NOT_FORWARDED`) |
| 埠之監聽者查詢(取明細) | `execProcessPortPids(port, { useSync: true, useBoth: true, returnDetail: true })`(R-EXSBOM-PORT-01 規則 1) | `exsbom.mjs` `portListeners`(2026-12-15 取代 `onTrace` 之 settle 事件) |
| 有界重試 | `pmRetry`(R-EXSBOM-PORT-01 規則 2;R-GENBIN-NET-01) | `exsbom.mjs` `ownsPortRetry`、`toolg/genBinManifest.mjs` `request`(2026-12-15) |
| 結束行程樹 | `execProcessKillPid(pid, { useSync: true, timeout, returnDetail })`(R-TREEKILL-PATH-01) | `proc.mjs` `killTree`、`exsbom.mjs` `stopChild`(2026-12-15) |
| 單行字串之字元類判定 | `maskDiagCtrl`(R-REPORT-TEXT-01 規則 2) | `scanOpt.mjs` `isLine`(2026-12-15) |
| 診斷文字之單行化與憑證遮罩 | `maskDiagText(s, [], { oneline: true, maxLen })` | `updatelist.mjs` `npmLs` 之 stderr 片段(2026-12-15) |
| 外部程式(非同步、逾時) | `execCli(cmd, args, { cwd, timeoutMs })` | `toolg/genBinManifest.mjs` `extractMember`(2026-12-15) |
| 子物件只讀自有屬性 | `getOptReader(…).read` | `scanOpt.mjs`(`packageNotes` 與其各 entry) |
| 一般物件判定 | `isPlainObj`(R-PLAINOBJ-01) | `npmRegistry.mjs` |
| 路徑位於資料夾內(含基準夾本身) | `isPathInside(b, p, { includeSelf: true })`(R-PATHIN-01 規則 2) | `layout.mjs` `assertToolsOutside`(2026-12-14) |
| 字串截斷(UTF-16 碼元,刪節號 `…`) | `strTruncate(s, n, { ellipsis: '…' })`(`maxChars` 非有限正整數者改為拋錯,原自寫為不截或不當截) | `exsbom.mjs` `exitReasonFromLog`(單行 300、總長 `maxChars`;2026-12-14) |
| 行程是否存活 | `isPidAlive`(pid 0、超出範圍者視為不存活,ESRCH 以外之錯誤保守視為存活) | `exsbom.mjs` `cleanStaleWork`(原自寫 `process.kill(pid, 0)` 對 pid 0 成功而視為存活,建立者 PID 為 0 之子夾由保留改為清除;超出範圍者原即清除;2026-12-14) |

刻意不換(2026-12-15 sd1221 重列;原①②③④已因 wsemi 1.9.114 起殺樹改用 `System32` 絕對路徑、`returnDetail`、`fsReadJson` 而改為「已換」,見上表):①`netstat`／`netsh`／`tasklist` 之全表快照、保留埠、映像名查詢維持自寫之 `spawnSync`(wsemi 之 `execProcessPortPids`(`useSync: true`) 只查單一埠、無全表;已各加 30 秒時限,R-EXTOOL-TIMEOUT-01);②`runTool`(syft、grype、osv-scanner、`npm install` 以外之 `npm config list`、`npm ls`)不換 `execCli`:`execCli` 無 shell 選項(Windows 下 `npm` 為 `npm.cmd`,`runTool` 以 `shell: true` 起)、逾 `maxBuffer` 時回 `ok: true` 加 `truncated: true` 靜默截斷(本套件須完整收集輸出並於逾出時拋錯)、時限以毫秒傳入而本套件以環境變數之秒數設定並共用 `timeoutMsFromEnv`,且 `runTool` 之逾時訊息、樹狀結束與守門測試(R-NPM-TIMEOUT-01、R-SCAN-TIMEOUT-01、R-TREEKILL-PATH-01)已建立;`npm ls` 因此選 `runTool` 而非 `execCli`(`toolg` 之 tar 解壓無需 shell,選 `execCli`);③(2026-12-14 逐項核實)截斷、`layout` 之含自身內含判定已換(見上表);其餘維持自寫,理由與證據:`scanOpt.mjs` 之 `warnOnce`(`getOptReader` 之 `rd.warn` 訊息為 `invalid opt.<鍵>: must be …`、`ropt.known` 每個未知鍵一行且含鍵名,與本套件固定詞彙及不顯示鍵名之規則衝突;不可列舉之未知鍵亦不報)、`WScanDep.mjs` 之路徑參數檢查(訊息 `must be a non-empty string` 與 wsemi 之 `must be a non-blank string` 逐字不同)、`npmRegistry.mjs` 之 `cleanRegistryUrl`(wsemi `isHttpUrl` 較 `new URL` 嚴:拒 `http:host`、`http:/host`、反斜線、前後空白、`https:///x`,會改變合法輸入之處置).

### 刪除站點:`rm` 與 wsemi `fsDeleteFileSafe`／`fsDeleteFolderSafe` 逐站比對(2026-12-15 sd1221;結論:11 站全部維持 `rm`)

實測(`tmp/sd1221/probe-delete.mjs`,Windows、Node v24.22.1;探測腳本結束後隨 `tmp/` 清理,可依下列步驟重做:建夾具後各呼叫一次並記下是否仍存在、目標是否完好):

| 目標 | `rm(p, { recursive: true, force: true })` | `fsDeleteFolderSafe(p)` | `rm(p, { force: true })`(檔案站) | `fsDeleteFileSafe(p)` |
| --- | --- | --- | --- | --- |
| 資料夾 | 刪 | 刪 | 拋 `ERR_FS_EISDIR` | 拒(`invalid fp: must be a file or not exist`) |
| 資料夾連結(junction),目標有內容 | **只刪連結本身,目標完好** | **拒**(`invalid fd: must be a folder or not exist`) | 刪連結 | **拒** |
| 失效之 junction(目標已不存在) | 刪 | **拒** | (未測) | (未測) |
| 路徑為檔案(對資料夾站為型別不符;對檔案站為一般檔案) | 刪 | **拒** | 刪 | 刪 |
| 不存在 | 無事 | 無事 | 無事 | 無事 |

判準:**只要有一項會使現在刪得掉之物變成刪不掉,該站維持 `rm`**——上表之「連結」與「型別不符」兩列,`fsDelete*Safe` 皆拒收,而本套件各站之目標(隔離安裝資料夾 `node_modules`、截圖夾、ex-sbom 工作子夾、`.npmrc`、掃描工具之舊輸出檔)可能為前次殘留或使用者以連結(junction)建立者,拒收即使其後之重建、驗證與寫入無法進行(fail-closed 方向上雖安全,但屬「現在刪得掉變成刪不掉」之行為變更,且 `fsDelete*Safe` 為同步〔重試時阻塞事件迴圈〕)。`install.mjs` 之 `node_modules` 為連結者之既有行為由 `test/unit-clearNpmState.test.mjs` 之 junction 案釘住(連結被刪、目標完好)。

| 站點 | 目標 | 現行 | 決定 |
| --- | --- | --- | --- |
| `WScanDep.mjs` `picsDir`(截圖失敗時作廢) | 資料夾 | `rm` recursive、force、`maxRetries: 3` | 維持(連結、型別不符會變刪不掉) |
| `exsbom.mjs` `cleanStaleWork` 之舊工作子夾 | 資料夾 | 同上 | 維持 |
| `exsbom.mjs` `shotsDir`(就緒後重建截圖夾) | 資料夾 | 同上 | 維持 |
| `exsbom.mjs` `captureExSbom` 之 `finally` 清本次工作子夾 | 資料夾 | `rm` recursive、force、`maxRetries: 5` | 維持 |
| `install.mjs` `clearNpmState` 之 `node_modules`、`package-lock.json` | 資料夾(可為 junction)與檔案 | `rm` recursive、force、`maxRetries: 5` | 維持(junction 案釘住) |
| `npmRegistry.mjs` 重寫 `.npmrc` 前先刪 | 檔案 | `rm` force、`maxRetries: 5`(**非 recursive 時 `maxRetries` 被忽略**,實為無重試) | 維持 |
| `scan.mjs`:107、108(SBOM 舊檔)、126(`grype.json`)、144、145(osv 之 md、json) | 檔案 | `rm(p, { force: true })`,**無重試**;失敗即拋錯使整個掃描中止(fail-closed:舊結果不得被誤讀為本次) | 維持:改 `fsDeleteFileSafe` 可多得至多數次重試(防毒短暫占用),但拒收連結,屬行為變更;**不改**,列為可選之改進(見 `sgud/feedback/feedback.md`),待裁示 |

盤點指令:Grep `\brm\(` 於 `src/`(預期 11 站,如上表);Grep `fsDeleteFileSafe|fsDeleteFolderSafe` 於 `src/`(預期無)。

語意備註:Windows(Node v24.22.1 實測)之 `fs.access` 本即不跟進 junction,與 `fsExists` 同回「存在」;`fs.existsSync`／`stat` 才跟進.檔案符號連結本機無建立權限,未實測.

## R-TREEKILL-PATH-01 結束子行程樹:一律經 wsemi `execProcessKillPid`(`useSync: true`)(`taskkill.exe` 以 System32 絕對路徑呼叫)

來源:2026-12-14 評估是否改用 wsemi `execProcessKillPid`(`useSync: true`) 取代 `killTree`／`stopChild`,當時 wsemi 以裸名 `taskkill` 呼叫而不改,並以測試鎖住「不得退為裸名」;**2026-12-15 sd1221**:wsemi 1.9.114 起 `execProcessKillPid`(`useSync: true`) 亦以 `System32` 絕對路徑呼叫(讀其原始碼確認),前提消失,兩處改經 wsemi,守門測試保留且須仍有效.

### 規則(程式碼須長成什麼樣)

1. `src/proc.mjs` 之 `killTree` 與 `src/exsbom.mjs` 之 `stopChild` 經 wsemi `execProcessKillPid(pid, { useSync: true, timeout, returnDetail })`;本套件**不得**自寫以裸名 `taskkill` 呼叫之程式:裸名經 PATH(及目前目錄)尋找,PATH 前端有同名可執行檔時被劫持,殺不掉子行程樹,且被判為「已結束」之路徑上不會有任何錯誤訊息.未來若 wsemi 退回裸名,`test/api-killTreePath.test.mjs` 轉紅.
2. 逐項比對(改前自寫 → 改後):①離開碼 128(找不到該行程,多為時限邊界上子行程剛好自行結束)→ 明細之 `notFound: true`(wsemi 以離開碼 128 判定),`waitChild` 依 `k.notFound` 判為「剛好自行結束」不報逾時,`killStatus` 仍為離開碼(`k.code`);②`child.kill()` 後援:`killTree` 於 `!k.ok && child` 時照舊呼叫,PID 無效(wsemi 回 `false`,不殺任何行程)時以明細 `{ ok: false, pid: null, code: null, notFound: false, timedOut: false, msg: 'invalid pid' }` 代之並走後援;③逾時:`timeout: KILL_CMD_MS`(15 秒)傳給 wsemi,逾時得 `timedOut: true`、`ok: false` 而走後援;④`killNote` 只於 `gone && killStatus === 0` 寫「已結束…子行程樹(已脫離父子鏈之行程不在內)」(2026-12-16 sd1221b 起附涵蓋範圍,見 R-EXTOOL-TIMEOUT-01 規則 5),否則寫「未確認成功」與離開碼(不變).`killTree` 之回傳值由離開碼數字改為明細物件(內部函數,深層匯入者須改讀 `.code`).`stopChild` 不採信殺樹結果(其後以 `waitExit` 觀察)(不變).
3. 上限時間(`timeoutMsFromEnv`、`within`)不變.

### 為何改為經 wsemi(2026-12-15)

2026-12-14 之實測(PATH 前端放一份改名為 `taskkill.exe` 之他程式):wsemi 當時之同步結束函數與 `execCli` 逾時殺樹皆以裸名呼叫,結果為 `{ ok: false, code: 1 }` 且行程仍在.wsemi 1.9.114 起 `execProcessKillPid`(`useSync: true`) 改以 `System32` 絕對路徑(`cp.spawnSync`)呼叫,並提供 `returnDetail`;本輪(1.9.115)以同一劫持夾具重跑 `test/api-killTreePath.test.mjs`,`killTree` 於劫持之 PATH 下仍回 `ok`、`code` 0、`notFound` 假,根行程與 detached 孫行程皆結束.`execCli` 之逾時殺樹是否亦已改絕對路徑未重測(本套件不用其殺樹).

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 |
| --- | --- |
| Grep `taskkill` 於 `src/` | 無非註解之命中(殺樹皆經 wsemi) |
| Grep `execProcessKillPid`(`useSync: true`) 於 `src/` | `proc.mjs`(`killTree`)與 `exsbom.mjs`(`stopChild`)各一處 |

### 測試

| 項目 | 測試檔 |
| --- | --- |
| 前提:PATH 前端假檔使裸名 `taskkill` 對不存在之 PID 回 1(真者回 128);絕對路徑不受影響 | `test/api-killTreePath.test.mjs` |
| `killTree` 於劫持之 PATH 下回明細 `ok: true`、`code: 0`、`notFound: false`(2026-12-15 前為數字 0),結束根行程與 detached 孫行程 | 同上 |
| `killTree` 之明細與後援:找不到該行程(離開碼 128)回 `notFound` 與 `code` 128 並以 `child.kill()` 後援;PID 無效回 `ok: false` 並後援、未給 `child` 不拋錯;`waitChild` 於 PID 無效而改以 `child.kill()` 時仍報逾時、`killStatus` 為 `null`(sd1221) | `test/unit-proc.test.mjs`〈waitChild, killNote〉 |
| `runTool` 逾時於劫持之 PATH 下訊息為「已結束…子行程樹」,無「未確認成功」,孫行程已結束 | 同上 |
| `stopChild` 於劫持之 PATH 下仍結束 ex-sbom 假子行程樹 | `test/api-exsbomPort.test.mjs`(sd777 案之 PATH 劫持變體) |
| 共用夾具(假 `taskkill.exe`、臨時 PATH、孫行程腳本、存活判定) | `test/tools/taskkillHijack.mjs` |

變異:2026-12-14(改經 wsemi 前)將 `killTree` 或 `stopChild` 改為裸名 `taskkill`,上列案轉紅(實跑,各還原後回綠);2026-12-15 改經 wsemi 後,守門測試於 wsemi 退回裸名時轉紅(夾具即 2026-12-14 之劫持夾具,現行 wsemi 1.9.115 綠),`src/` 側之機械變異見 sd1221 之 mutcheck 報告.執行:`npx mocha --no-parallel "test/api-killTreePath.test.mjs" "test/api-exsbomPort.test.mjs" --timeout 180000`.

## R-EXTOOL-TIMEOUT-01 套件呼叫之每個外部程式皆有單次時限

來源:2026-12-15 sd1221(主控提示:曾實測 `ex-sbom.exe --version` 不返回;本套件原 `npm ls`、netstat、netsh、tasklist 之 `spawnSync` 無時限,同步阻塞事件迴圈且不返回即永遠卡住)。

### 規則(程式碼須長成什麼樣)

1. **不得有無時限之外部程式呼叫**:`spawn`／`spawnSync`／`execFile*` 一律帶時限;會再起子行程者(npm、cmd.exe 包裝)以非同步 `runTool`(樹狀結束),不用 `spawnSync` 之 `timeout`(只終止直接子行程且整段阻塞).系統指令(netstat、netsh、tasklist)為單一程式、無子行程樹,以 `spawnSync` 之 `timeout`(`SYS_TOOL_MS` 30 秒)為限.
2. **`npm ls`**:`src/updatelist.mjs` 之 `npmLs` 經 `src/proc.mjs` 之 `runTool('npm ls <名> --json', [], { label: 'npm ls', timeoutMs, envName: 'W_NPM_LS_TIMEOUT', cwd, shell: true, maxBuffer })`(非同步)。**為何選 `runTool` 而非 wsemi `execCli`**:同套件 `npm config list --json` 已用 `runTool` 且 `shell: true`(Windows 之 `npm` 為 `npm.cmd`,`execCli` 無 shell 選項);`runTool` 已有環境變數(秒)之時限約定、`taskkill` 樹狀結束與逾時訊息及其守門測試(R-TREEKILL-PATH-01);`execCli` 逾 `maxBuffer` 回 `ok: true` 加 `truncated: true`(靜默截斷)而不拋。時限單次(每個被標注之套件各一次),預設 60 秒(`W_NPM_LS_TIMEOUT`,正數秒、至多 2147483,值不合法於任何下載與寫入前拋錯,與 `W_NPM_CONFIG_TIMEOUT` 同寫法);逾時結束整個子行程樹,**該套件列入〈無法追出引入路徑之套件〉**(`UNTRACED.timeout` 固定詞彙 `npm ls 逾時未完成（可設環境變數 W_NPM_LS_TIMEOUT 調整時限）`),日誌兩行(runTool 之逾時訊息一行、追不出引入路徑一行),**不重試**(其他失敗重試至多 2 次),不使整個掃描中止(R-UPDATELIST-01:不以「無事」呈現);命令注入之防護(套件名只收 `/^[@a-z0-9._/-]+$/i`,否則不執行 `npm ls` 並列入無法追出者)不放寬;日誌內之 stderr 片段(超過 120 個 code point 者截斷並接 `...`,最長 123)先經 wsemi `maskDiagText(…, [], { oneline: true, maxLen: 120 })`.`computeUpdateList` 為 async(呼叫端 `await`,結果順序不變:依被標注套件之順序逐一查詢).
3. **系統指令**:netstat(`listeningPorts`)、netsh(`excludedPorts`,ipv4／ipv6 各一次)、tasklist(`processNames`)各帶 `timeout: SYS_TOOL_MS`;逾時之處置見 R-EXSBOM-PORT-01 規則 6(netstat fail-closed 拋錯、netsh 略過該族、tasklist 失敗或逾時回空表).**凡以 `spawnSync` 取系統指令輸出者,先判 `r.error` 與 `r.status`,不解析失敗或逾時前之部分輸出**(2026-12-16 sd1221b:`processNames` 原未判,逾時前之部分輸出被採用).
4. **逾時(含殺樹未確認、無法啟動)之後,呼叫端行程不得被子行程拖住**(2026-12-16 sd1221b):`runTool` 於任何拋錯之前一律 `child.stdout.destroy()`／`stderr.destroy()`(子孫行程仍握著管道——殺樹失敗,或中間父行程已結束而脫離父子鏈、`taskkill /T` 追不到者——時,本端讀取管道使事件迴圈不得結束);`waitChild` 於殺樹後仍未見子行程結束(`gone` 假)時 `child.unref()`(`npm install` 之 `stdio: 'inherit'` 無管道,只需此項).以真子行程驗:`test/api-runToolHostExit.test.mjs`(宿主不呼叫 `process.exit`,須自然結束).
5. **「已結束子行程樹」之措辭須寫明涵蓋範圍**(2026-12-16 sd1221b):`taskkill /F /T` 依呼叫當下之父 PID 關係追樹,中間父行程已先結束者之子孫不在其內、離開碼仍為 0;故 `killNote` 之確認分支為「已結束…子行程樹(已脫離父子鏈之行程不在內)」,不得改回只寫「已結束…子行程樹」.
6. **環境變數之錯誤訊息只帶變數名與範圍,不回顯其值**(dspec〈輸入參數之檢測機制〉K9;2026-12-16 sd1221b):`timeoutMsFromEnv` 之訊息 `環境變數 <名> 須為正數(秒,至多 2147483)`.

### 站點全集(套件呼叫外部程式之每一處是否帶時限;2026-12-15 sd1221 盤點)

盤點指令(可重跑):Grep `spawn\(|spawnSync\(|execFile|execSync|execCli|execProcess|runTool\(` 於 `src/`、`toolg/`。

| 站點 | 外部程式 | 時限 | 備註 |
| --- | --- | --- | --- |
| `scan.mjs` `run` → `runTool` | syft | `W_SYFT_TIMEOUT`(預設 3600 秒) | 樹狀結束(R-SCAN-TIMEOUT-01) |
| 同上 | grype | `W_GRYPE_TIMEOUT`(1800 秒) | 同上 |
| 同上 | osv-scanner(markdown、json 各一次) | `W_OSV_SCANNER_TIMEOUT`(600 秒,各自計時) | 同上 |
| `install.mjs` `npmInstall` | `npm install` | `W_NPM_INSTALL_TIMEOUT`(1200 秒) | 樹狀結束(R-NPM-TIMEOUT-01) |
| `npmRegistry.mjs` `readCallerRegistry` → `runTool` | `npm config list --json` | `W_NPM_CONFIG_TIMEOUT`(60 秒) | 逾時即中止(R-NPM-REGISTRY-01) |
| `updatelist.mjs` `npmLs` → `runTool` | `npm ls <名> --json` | `W_NPM_LS_TIMEOUT`(60 秒,單次) | **2026-12-15 新增**(原無時限) |
| `exsbom.mjs` `launchOnce` | ex-sbom 常駐服務(`spawn`,非一次性指令) | 就緒期限 `READY_MS` 90 秒(每次嘗試),結束時 `stopChild`(殺樹 15 秒、`waitExit` 5＋5 秒) | 本套件不呼叫 `ex-sbom.exe --version` 之類一次性指令;版本取自 `bin/manifest.json`(`toolVersions.mjs` 讀檔),故無「不返回」之站點 |
| `exsbom.mjs` `portListeners` → wsemi `execProcessPortPids`(`useSync: true`) | netstat、powershell(`Get-NetTCPConnection`) | `QUERY_TIMEOUT_MS` 20 秒(每個子指令);`ownsPortRetry` 至多 3 輪 | R-EXSBOM-PORT-01 |
| `exsbom.mjs` `stopChild`、`proc.mjs` `killTree` → wsemi `execProcessKillPid`(`useSync: true`) | taskkill | `timeout`(15 秒) | R-TREEKILL-PATH-01 |
| `exsbom.mjs` `listeningPorts` | netstat | `SYS_TOOL_MS` 30 秒 | **2026-12-15 新增** |
| `exsbom.mjs` `excludedPorts` | netsh(×2) | `SYS_TOOL_MS` 30 秒 | **2026-12-15 新增** |
| `exsbom.mjs` `processNames` | tasklist | `SYS_TOOL_MS` 30 秒 | **2026-12-15 新增** |
| `toolg/genBinManifest.mjs` `extractMember` → `execCli` | bsdtar(`tar`)解壓 | 120 秒 | **2026-12-15**(原同步 `execFileSync`、無時限) |
| `toolg/genBinManifest.mjs` 之 `fetch` 與下載 | HTTP(非程式) | 重試至多 3 次(R-GENBIN-NET-01);下載經 wsemi `fsDownloadVerify` 系函數(自有時限) | — |
| 測試端:`test/unit-genBinManifest.test.mjs` 之 `node --version` | node | 一次性、固定短命令 | 僅驗攔截,非產品站點 |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| `npm ls` 卡住之時限、樹狀結束、事件迴圈不被阻塞(真實行程＋假 npm) | `test/api-updatelistTimeout.test.mjs` | 子行程跑 `computeUpdateList`,PATH 前端為 `test/tools/fakeNpm`(`ls` 之 hang 模式寫 pid 檔);時限 1 秒:列為無法追出(固定詞彙)、日誌含「逾時(超過」、20 ms 計時器之計數不停(事件迴圈未被阻塞)、假 npm 之 PID 已結束;逐套件各自限時且依掃描結果之順序續查;正常樹之順序;套件名不合規則者不起行程(注入防護)。修前(同步 `spawnSync`)2 案紅(卡住 → 外層以 40 秒牆鐘結束) |
| `computeUpdateList` 之 `runTool` 串接、環境變數(秒)解析、stderr 片段遮罩 | `test/unit-updatelist.test.mjs`(攔截 `spawn`) | 見「變更斷言清單」(報告):`spawnSync` 簽章改 `spawn`,新增 `args` 為 `[]` 之斷言;逾時之日誌取自 `runTool` 之訊息(殺樹未確認時逐字釘住「未確認成功(taskkill 離開碼 …)」,不得再稱已結束;真實行程之 `api-updatelistTimeout` 釘住「已結束」);預設 60 秒界線以假時鐘驗(59999 毫秒前不殺);`NPM_LS_MAX_BUFFER`(128 MiB)與 70 MiB 輸出不被當成超量;無有效輸出之日誌逐字(stdout 字元數、stderr 片段) |
| `WScanDep` 之串接:`W_NPM_LS_TIMEOUT` 不合法於任何下載與寫入前拒 | `test/api-wsdEntry.test.mjs`(早期拒絕之案涵蓋 4 個環境變數)、卡住之 `npm ls` 案(`W_NPM_LS_TIMEOUT=1`) | — |
| 系統指令時限 | `test/unit-sysToolTimeout.test.mjs` | 見 R-EXSBOM-PORT-01 測試表 |
| 逾時後呼叫端行程可結束(規則 4) | `test/api-runToolHostExit.test.mjs`(子行程角色在 `test/tools/hostExitChild.mjs`) | 脫離父子鏈之孫行程握著管道、殺樹失敗(`taskkill` 回非 0 且 `child.kill()` 無作用)兩案;修前版兩案皆逾 35 秒看門狗 |
| 「已結束」措辭與環境變數訊息(規則 5、6) | `test/unit-proc.test.mjs`、`api-scanTimeout`、`api-wsdEntry`、`api-updatelistTimeout`、`unit-npmInstallTimeout`、`unit-scanTimeout` | 訊息以全文相等釘住 |

## R-JSON-MSG-01 對外之錯誤不帶原生 `JSON.parse` 之訊息

來源:2026-12-15 sd1221。原生 `JSON.parse` 之訊息帶輸入之內容片段(如 `Unexpected token 'o', ..."d/","x": not json" is not valid JSON`),寫進對外之錯誤會把檔案內容(鎖定檔、SBOM)帶出。

### 規則(程式碼須長成什麼樣)

1. 讀 JSON 檔一律經 wsemi `fsReadJson`(解析失敗為固定訊息之 `SyntaxError`、不含內容片段;檔首 BOM 先移除一個;`ENOENT` 等讀取失敗之 `error.code` 可分辨)。`ENOENT` 回 `null`(`install.mjs`)／拋讀取失敗(`exsbom.mjs`),其餘帶錯誤碼。
2. 對外之錯誤文字用固定詞彙:`安裝後 <檔> 非有效 JSON 而無法驗證掃描範圍,不輸出 scope: 'dependencies'`、`安裝後無法讀取 <檔> 以驗證掃描範圍(<錯誤碼>),…`、`無法讀取或解析 SBOM(<檔>):非有效 JSON`／`…:讀取失敗(<錯誤碼>)`;不附 `e.message`。
3. 既有行為不變:`readJsonIfExists` 之 `ENOENT` 回 `null`(視為無該鎖定檔,不拋錯)、讀取失敗(如目錄)帶錯誤碼(`EISDIR`);fail-closed(解析失敗即拋錯,不輸出 `scope: 'dependencies'`)。
4. **HTTP 回應之 JSON 亦同**(2026-12-16 sd1221b):`res.json()` 之 `SyntaxError` 訊息帶本體片段(如 `Unexpected token '<', "<html>SECR"... is not valid JSON`),改拋固定訊息 `response is not valid JSON: <網址>`(不帶 `cause`)。

### 盤點指令與站點全集

盤點指令(可重跑):Grep `JSON\.parse` 於 `src/`、`toolg/`(預期:`npmRegistry.mjs` `readCallerRegistry` 一處〔解析命令 stdout,訊息已不附內容,見 R-NPM-REGISTRY-01 規則 5〕、`updatelist.mjs` 一處〔`npm ls` 之 stdout,解析失敗被吞並列為無法追出者,不外洩〕);Grep `\.message` 於 `src/install.mjs`、`src/exsbom.mjs` 之 JSON 讀取處(預期無)。

| 站點 | 修前 | 處置 |
| --- | --- | --- |
| `install.mjs` `readJsonIfExists`(`assertDependenciesOnly` 讀兩份鎖定檔) | `JSON.parse` 之訊息寫入錯誤 | **已套**(`fsReadJson`) |
| `exsbom.mjs` `captureExSbom` 讀 SBOM | 同上 | **已套** |
| `toolg/genBinManifest.mjs` `main` 讀 `package.json`、`bin/manifest.json` | 同上 | **已套**(固定詞彙 `cannot read <檔>: not valid JSON`／`read failed (<碼>)`) |
| `scan.mjs`、`toolVersions.mjs` | — | 原已用 `fsReadJson` |
| `npmRegistry.mjs` `readCallerRegistry` | `JSON.parse` 錯誤訊息不附 | 維持(原即固定詞彙,R-NPM-REGISTRY-01 規則 5) |
| `updatelist.mjs` `npmLs` | 解析失敗被吞 | 維持(不外洩;列為無法追出者) |
| `toolg/genBinManifest.mjs` `getJson`(GitHub API 之回應) | 原生 `SyntaxError` 含本體片段,經主程式印出 | **已套**(2026-12-16 sd1221b;規則 4) |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 兩份鎖定檔之非有效 JSON 為固定訊息(含哨兵字串 `SNIPPET-XYZ-0xBEEF` 不外洩)、空檔與截斷之文字、目錄為檔案(`EISDIR`)、ENOENT 視為無、帶 BOM 之有效 JSON 照常解析 | `test/unit-installGuard.test.mjs` | 修前 3 案紅(原生訊息帶片段;BOM 被判無效) |
| SBOM 之非有效 JSON、目錄、不存在之三種固定訊息 | `test/WScanDep.test.mjs`「SBOM 非有效 JSON 之訊息為固定詞彙…」(於啟動 ex-sbom 前即拋錯,離線可跑:`W_BIN_OFFLINE=1`＋`--grep`) | 修前之訊息以探測腳本對修前／修後各跑一次比對(報告附) |
| `toolg` 之 `main` 讀檔之固定訊息 | `test/unit-genBinManifest.test.mjs`(CLI 案) | — |
| `toolg` 之 API 回非 JSON 本體 | `test/unit-genBinManifest.test.mjs`(假伺服器回 `<html>SECRET-BODY</html>`) | 固定訊息、無 `cause`、不重試(1 次請求) |

## R-GENBIN-NET-01 `toolg/genBinManifest.mjs` 之連線重試、錯誤碼與外部程式

來源:2026-12-15 sd1221(照 w-scan-vulnerability 之同類修法)。發布者用之工具,不隨使用端執行;`bin/manifest.json` 之內容與產生規則不變。

### 規則(程式碼須長成什麼樣)

1. 取 release 資訊與校驗檔之 `fetch`:**單次請求帶時限**(`signal: AbortSignal.timeout`,`REQUEST_TIMEOUT_MS` 60 秒,涵蓋回應標頭與本體;`opt.requestTimeoutMs` 僅供測試;2026-12-16 sd1221b 起,原無時限)。**連線失敗**以 wsemi `pmRetry` 重試,**至多 3 次**(`MAX_ATTEMPTS`;輪間隔預設遞增,測試以 `opt.retryDelayMs` 縮短):「連線失敗」= 逾時(`err.name === 'TimeoutError'`),或 `TypeError` 且訊息為 `fetch failed`／`terminated` 且 `cause.code` 為字串。**只以 `instanceof TypeError` 判定是錯的**(2026-12-16 前):網址不合法、協定不支援、標頭值不合法亦拋 `TypeError`。**HTTP 錯誤**(非 2xx)不重試,直接拋 `HTTP <狀態>: <網址>`。
2. 訊息:連線失敗 `network error (code <cause.code>|ETIMEDOUT) after 3 attempts: <網址>`(`cause` 為原錯誤);每次重試於日誌記 `network error (code X), retry n/2: <網址>`。其他 `TypeError` 拋固定訊息 `request rejected by fetch (TypeError[, code X]): invalid URL or header value (check GITHUB_TOKEN), not retried`,**不帶 `cause`、不帶原訊息**(原訊息回顯網址或權杖值,如 `Headers.append: "Bearer …" is an invalid header value`)。
3. 解壓外部程式(`tar`)改非同步 `execCli(…, { cwd, timeoutMs: 120000 })`(原同步 `execFileSync`,停住事件迴圈);失敗訊息 `<工具>: extract failed (code N|timeout): <stderr 首段>`。
4. 資產下載仍經 wsemi `fsDownloadFileVerify`(自有重試與錯誤碼,不變)。

### 盤點指令與站點全集

Grep `fetch\(` 於 `toolg/genBinManifest.mjs`(預期:`request` 一處,經 `pmRetry`);Grep `execFileSync|spawnSync` 於 `toolg/`(預期無)。

### 對應測試

`test/unit-genBinManifest.test.mjs`:假伺服器送一半本體即切斷連線(`knob.cut`):release 資訊與校驗檔各「切斷一次 → 重試後產生之清單與未切斷者相同、日誌一行含錯誤碼」「每次皆切斷 → 至多 3 次後中止、訊息帶 `cause.code`」「HTTP 503 → 不重試」;解壓為非同步(攔截 `cp.execFileSync/spawnSync/execSync`,產生過程 0 次呼叫);解壓失敗(位元組不是壓縮檔但校驗碼相符)為 `extract failed (code N)`;CLI 讀 `package.json`／`bin/manifest.json` 失敗之固定訊息。修前 7 案紅(無重試、訊息只有 `fetch failed`、`execFileSync`、解壓失敗為原生例外、CLI 讀檔訊息)。sd1221b 增:〈單次請求之時限〉(假伺服器 `hang` 模式:送出標頭後本體不傳完、或收到請求不回應;3 次 `ETIMEDOUT`、只卡一次則重試後清單相同)、非網路之 `TypeError` 3 案(網址不合法、`ftp:`、權杖含換行:固定訊息、不重試、不發請求)、非 JSON 本體 1 案。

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

## R-NOTWIN-01 非 Windows 之拒絕(2026-12-23)

- **規則**:本套件之執行檔皆為 Windows 版;實際執行之入口於取得執行檔(下載)、刪除、寫檔之前檢查 `process.platform`,非 `win32` 即以固定訊息 `operating system is not windows` 拒絕(與 w-ffmpeg、w-html2docx 相同).`import` 不拋錯;`ensureBins`(預先取得執行檔)不受限,供於他機備妥離線鏡像;無效參數之訊息優先.
- **站點**(全集):`src/WScanDep.mjs` 之主函數.
- **why**:於 Linux 安裝本套件而未用到該功能者不受影響;用到時若不檢查,會先下載 Windows 執行檔再以系統錯誤(`spawn EACCES`)失敗,看不出原因.
- **盤點**:`git grep -nE "ensureBins\(|ensureTools\(" -- src`,每個會接著執行該檔之呼叫端,其前須有平台檢查.
- **測試**:`test/unit-notWindows.test.mjs`(改寫 `process.platform`、離線且空快取;拿掉檢查即轉紅).

