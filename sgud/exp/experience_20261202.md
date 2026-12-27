# 累積經驗(較早之章節)

本檔由 `experience.md` 於 2026-12-26 抽出(只搬移,標題與內容不變),索引見該檔.內文之「本檔」「上節」等為抽出前之說法.

## 測試取得外部執行檔：集中取得、時限對齊預算、跨程序只下載一次（2026-11-25，任務 20261124223109 tsd632，排程第 632 項）

- **全綠不證明只下載一次**：修前（wsemi 1.9.74、清空 `bin-cache`）全套 377 通過，兩個真下載檔同時啟動時 16 案全綠，syft 卻被兩個 worker 各下載一次（以 `NODE_OPTIONS=--import` 預載模組包住 `globalThis.fetch`，記每次 `/releases/download/` 之起始 pid；wsemi 之下載每次請求取用全域 `fetch`，故包住即可涵蓋）。單跑全套多半撞不上（本機下載約 30 秒）；要穩定重現須只跑兩個真下載檔。
- **本庫測試經 `src` 取得，不經 `dist`**：`src/ensureBins.mjs` 匯入 `wsemi/src/fsEnsureBins.mjs`，測試匯入 `src/…`，故升 wsemi 即生效（他庫之 `dist` 內嵌舊 wsemi 者不然）。以 `unit-binsAcquire` 釘住（宣告、安裝版、匯入形式、解析到單一副本、載入之核心含鎖）。
- **預算算式以行為驗證，不釘 wsemi 原始碼字面**：初版以字串比對 `lockBudget` 之 `return` 行，複審指出漏報（`n`、`x` 推算被改而 `return` 行不變）與誤報（重排即紅）。改為 `api-ensureBinsLock` 讀持有者鎖檔 `owner.json` 之 `limitMs`（wsemi 實際用之 `lockBudget`）與 `calcBinBudgetMs` 對照，`totalMs` 取非預設值、壓縮檔與直接檔各一形狀。（第 633 項起已改取 wsemi `fsEnsureBinsBudget`，`calcBinBudgetMs` 已移除，見末節。）
- **等候者可在持有者釋放鎖之前即命中快取而進入下一檔，瞬間同時有兩個 `.lock-*`**：初版假設「請求到達時快取夾內只有一個鎖」，20 次連跑 4 次紅（`limitMs` 讀到 `undefined`）；改為收集所有看到之 `limitMs` 值，與預期之兩種形狀值集合比對（並斷言兩值相異以保鑑別力），25 次連跑全綠。鎖之暫存夾 `.lock-<鍵>.new-<亂數>` 亦以 `.lock-` 起頭，列鎖須以 `^\.lock-[0-9a-f]{32}$` 篩。
- **跨程序鎖測試以事件閘門同步**：本機假伺服器扣住所有資產回應，直到 N-1 個子行程回報 `lock-wait`（`onTrace`）才放行；鎖不存在時永遠等不到事件，逾上限（60 秒，取大以免高負載誤紅，有鎖時收到事件即放行不影響耗時）才放行並使斷言轉紅。wsemi 1.9.74 下此案紅（syft、grype 各 4 次、osv-scanner 3 次）。
- **`totalMs` 不縮短**：初版明給 300000（以為「90 MB 以下單檔 100 KB/s 亦足」，90 MB 是 syft 解壓後大小，實際下載 zip；osv-scanner 59 MB 於 300000 毫秒需約 192 KB/s，比 wsemi 預設 600000 之 96 KB/s 更易逾時）。改回預設，預算 3880000 毫秒。
- **「略過」會因配置而靜默不跑**：`unit-runOsv` 之真 osv-scanner 案原只找舊版遺留之 `test/output/tools` 並於找不到時 `this.skip()`，開發機有遺留所以一直綠，發布包解開之目錄全套得 1 pending 才發現。已改經 `ensureTestBins`，並以 `unit-binsAcquire` 掃描禁止測試 `skip` 與自舊路徑找工具。
- **發布包解開之目錄跑全套**：`npm pack` 不含 `.gitignore`、`.npmignore`，`unit-binManifest` 二案（依賴二檔）必敗（全套時其中一案因 `npm pack --dry-run` 掃到平行測試正在增刪之 `test/_tmp` 而 `ENOENT`，單跑則為誘餌檔入包之斷言失敗），與取得方式無關；其餘 397 通過（最終碼，0 pending；首次得 394 通過＋1 pending 即 `unit-runOsv` 之略過）。另：於新路徑首次跑真實掃描會觸發 Windows 防火牆詢問並留下規則（本次留下兩條 Block）——要重跑發布包配置，請解到**同一路徑**以重用規則。
- **`quiet-run --cwd <他處>` 之日誌仍寫在啟動時之 repo 根 `tmp/quiet-run/`**（不是 `--cwd` 之下）。
- **`npm i wsemi@^1.9.75` 會補 `package.json` 檔尾換行並同步 `package-lock.json` 之根 `version`**（原檔無尾換行、鎖檔版本落後）；尾換行以 `tmp/` 腳本還原，鎖檔版本同步為 npm 自動寫入，未手改。

- **wsemi 1.9.70 起 `execProcessPortPids(Sync)` 之埠號無效訊息改 V19 格式**（2026-11-19）：由 `port is not an integer between 1 and 65535` 改為 `invalid port: must be an integer from 1 to 65535`（wsemi `src/_execPortPids.mjs` 之 `MSG_PORT`，不帶輸入值）。本庫 `portListeners` 以 `查詢埠 <port> 之監聽者失敗:` 為前綴包裝（`src/exsbom.mjs`），前綴不變；`test/unit-exsbom.test.mjs` 之「埠號不合法為失敗(拋錯)」案原以正規式比對舊字面，升版後紅，期望改新字面（仍斷言拋錯）。先升版、不改期望、跑一次取紅，再改期望取綠。`src/` 之註解無引用舊訊息。

## 測試端時限改取 wsemi `fsEnsureBinsBudget`、並行取兩倍（2026-11-25，任務 20261125104406 t633c，排程第 633 項）

- **取代自寫算式（承上「預算算式以行為驗證」）**：wsemi 1.9.76 起匯出 `fsEnsureBinsBudget(manifest, opt)`，與鎖之上限同一算式（單一來源）。`binsAcquire.mjs` 移除 `calcBinBudgetMs`、`BIN_STALL_MS`、`BIN_KILL_WAIT_MS` 與清單形狀白名單（wsemi 自己涵蓋 `parts`、檔案組、鏡像，不必再「遇未涵蓋形狀就拋錯」）。對本庫清單，新舊數值逐位相同（無鏡像 3880000、有鏡像 7480000、離線 3850000），故行為變化只有一個：並行倍數。
- **並行倍數 2**：`mocha --parallel` 之等候者最壞要先等他方持有者（上限一個預算）、他方失敗才自行取得（再一個預算），hook 時限取 `BIN_PARALLEL_FACTOR`(2)×預算＝7760000。鏡像與離線不另傳——`fsEnsureBinsBudget` 與 `fsEnsureBins` 同讀 `W_BIN_MIRROR`／`W_BIN_OFFLINE`，預算與取得同源；只有固定常數 `BIN_BUDGET_MS`／`BIN_HOOK_MS` 明給 `mirror: ''`、`offline: false`，使其不隨開發機環境變數而變。倍數 2 只涵蓋一個競爭者（規格寫「約兩倍」）；三個以上 worker 且持有者連續失敗之理論最壞更大，屬失敗路徑，不涵蓋。
- **注入接縫驗「取自預算函式」**：`ensureTestBins(ctx, { ensure, budget })` 之 `budget` 替身回固定值 123456，斷言 hook 時限＝2×123456，並斷言預算函式收到之 `['bin/manifest.json', { pkgRoot, totalMs }]` 與取得者一致（清單、套件根＝`src/config.mjs` 之 `ROOT`、`totalMs` 同值、無自帶 `mirror`／`offline`）。只用真 wsemi 比對數值（`BIN_BUDGET_MS === fsEnsureBinsBudget(…)`）會變成對自己呼叫自己；替身固定值才分得出「自行另算」與「取自預算函式」。
- **時限須於開始取得之前設定（複審發現之存活變異）**：初版斷言只在 `await ensureTestBins` 之後看 `ctx.ts`，把 `ctx.timeout(hook)` 挪到 `ensure` 之後（下載期間仍是 180 秒）全部斷言仍過。補：替身 `ensure` 於被呼叫時記下 `ctx.ts.length`，斷言為 1。凡「在動作之前設定」之斷言，要在動作被呼叫之時點取樣，不在動作結束之後。
- **變異之判讀**：22 個變異（`tmp` 腳本，註解行不算）中 20 個為案例級轉紅；M4（`pkgRoot` 錯）、M5（清單名錯）在匯入 `binsAcquire.mjs` 時即由 `fsEnsureBinsBudget` 拋 `E_MANIFEST`（cause 為 `ENOENT`；`BIN_BUDGET_MS` 於模組載入時求值），整檔無法載入、無摘要行，依「無摘要行不算判定」歸為載入期殺死而非案例級；其效果是共用工具壞掉時所有匯入它之測試檔皆於載入期紅（吵而不靜默）。`pkgRoot` 誤用 `process.cwd()` 之變異存活（mocha 於套件根執行時兩者相同），影響低，未處理。
- **「無自寫算式」守門之正則要含常數與 `Math.min(…, 60000)` 形**：初版只擋 `KILL_WAIT`、`Math.min(…totalMs`、舊函式名，複審以 `Math.min(BIN_TOTAL_MS, 60000)`、`SLACK_MS` 試出漏報；已擴充並以變異驗證。
- **命名空間匯入使修前紅可逐案觀察**：新測試以 `import * as acq` 取用新匯出，對修前之 `binsAcquire.mjs` 跑時 8 案個別轉紅（而非整檔 `SyntaxError` 無法載入），可看出各案鑑別之處。
- **鎖檔 `limitMs` 對照只是參照**：預算函式與鎖是同一算式，兩者互相對照抓不到「同時算錯」；故另斷言每個預期值大於 `totalMs`（至少涵蓋一次下載）。對照用 `offline: true` 去掉主幹清單之 `stallMs`（耦合 1.9.76 之行為：離線不加 `stallMs`）。
- **本機路徑改寫**：`sgud/` 內三檔共 24 處本機路徑（主控報告、規格、他套件原始碼之絕對路徑）已於本輪改為名稱（`主控任務 <編號> 之 <檔>`、`dspec/<檔>`、去掉本機根）；公開庫不寫本機路徑。
- **發布包配置重跑沿用同一路徑**：發布包解開目錄之 `ex-sbom.exe` 路徑含快取內雜湊，換路徑就觸發新的防火牆詢問；本輪解到與上輪相同之暫存路徑以重用既有規則（解開用 `tar --strip-components=1`，`npm install` 約 4 分鐘〔1036 套件〕，安裝產生之 `package-lock.json` 無倉庫位址仍先刪）。

## 一般物件之判定改用 wsemi `isPlainObj`（2026-12-01，任務 sd789，排程第 789 項）

- **換判定函數也是行為改變，先列「新舊判定不同之輸入」再動測試**：自寫版以 `Object.prototype.toString` 為 `[object Object]` 且原型或原型之原型為 null 判定；`isPlainObj` 只看原型。差異不只盤查表提示之「null 原型、他 realm」（兩版皆收），還有：`Symbol.toStringTag` 偽裝（含讀標籤即拋錯）、模組命名空間、`arguments`、原型被改為 `Object.prototype`／`null` 之陣列等內建物件改為有效；原型為無原型之物件、`class extends null` 實例、他 realm 刪改 `Object.prototype.constructor` 後之物件改為無效；`get` 一律拋錯之 Proxy 作為 `opt` 時改在讀 `fdTools` 才拒（訊息改變）。後四類是獨立審查以探測找出，自己初版只列了前三類——以「新舊兩版之 `parseWsdOpt` 對同一組邊角輸入實跑」之腳本逐項核對後才寫入 README。
- **既有測試釘住舊判定**：`unit-scanOpt` 之無效表把「模組命名空間」「`Symbol.toStringTag` 偽裝」列為無效（sd330 時刻意之設計，但與 V4「不讀 `Symbol.toStringTag`」相反），改判定前先 Grep 測試之 `toStringTag|命名空間` 即可找到。
- **「拿掉判定」之變異要帶鍵之非一般物件才看得出**：無鍵之 class 實例作為 `packageNotes`，拿掉判定後 `Object.keys` 仍為空、結果同為「視為未給」，測不出；改用帶 entry 鍵（`semver`）或帶 `body` 之 class 實例／陣列／`Map`／函數。補後 M5（拿掉 packageNotes 判定）由 3 紅增為 4 紅、M6（拿掉 entry 判定）由 1 紅增為 2 紅。
- **全套於高負載下之兩案偶發失敗與本次無關**：首次全套 477/2——`api-wsdEntry` 之「user-level include=dev」案 npm 以 `0xC0000409`（3221226505）原生崩潰、`captureExSbom` 之「呼叫端已設 PORT」案 PowerShell 查埠失敗（排鎖時等待原因為可用記憶體與 CPU）；兩檔單獨重跑 40/0，兩案各連跑 5 次皆綠。
- **`npm i wsemi@1.9.91` 照例補了 `package.json` 檔尾換行**，以 `tmp/` 腳本還原（同上 11-25 之例）；鎖檔之根 `version` 由 npm 同步，未手改。

## `opt` 讀取改經 wsemi `getOptReader`（2026-12-02，任務 sd795，排程第 795 項）

- **接手先核 `package.json` 之 wsemi 版本，不信 `state.md` 之舊記載**：`state.md` 寫 `^1.9.91`，實為使用端之連動更新已升至 `^1.9.93`（HEAD 即如此）；本輪因而不需升版，只需核對 1.9.91→1.9.93 之破壞性變更與本套件之關係（`isPathInside`、`fsEnsureBins` 之 `cacheDir`：後者經 `WScanDep.ensureBins` 原樣轉傳，見規則帳本 R-OPT-READER-01〈已知限制〉）。
- **`rd.status('funLog')` 會讀 `funLog`**：`getOptReader` 只在 `debug` 恰為 true 時預讀 `funLog`；之後若在 `debug` 非 true 時呼叫 `rd.status('funLog')`，該鍵才首次被讀（存取器被呼叫）。須先判 `rd.debug`（變異 M6 以「debug 非 true 時存取器不被呼叫」之案抓到）。
- **`rd()` 之警告以（tag, 鍵）去重且與 wsemi 共用，測試中同一鍵第二次警告須先 `resetWarned()`**：「讀取拋錯」案連續兩次呼叫 `systemName` 之警告，第二次被去重而斷言落空；`resetWarned` 須同時重設 `getOptReader.resetWarned()`（變異 M7）。
- **要證明「不讀其值」須涵蓋三層**：存取器不被呼叫、Proxy 之 `get` 陷阱未收到該鍵、Proxy 之 `getOwnPropertyDescriptor` 陷阱未收到該鍵。第三層抓到「`debug` 時以 `Object.keys` 列未宣告之鍵」（會對每個自有鍵取描述子）→ 改 `Reflect.ownKeys`（只觸發 `ownKeys` 陷阱；代價：不可列舉之自有鍵亦算「存在」，與 `getOptReader` 之自有屬性語意一致）。
- **非一般物件之 `opt` 之測試要帶有效之鍵**（陣列帶 `systemName`、`debug: true` 等）：無鍵時「視為未給」與「仍讀其鍵」同為預設值，變異（仍讀鍵）不可觀察。
- **完整掃描檔（`WScanDep.test.mjs`）內「給了即 reject」之案，改為「忽略」後會跑完整掃描（連網）**：此類案改放 `api-wsdEntry.test.mjs`（攔截 spawn／fetch 之替身管線）；該檔之 `makeFakePkg` 以工作目錄之 `./src` 複製成假套件根，故修前紅之鏡像根須以鏡像根為 cwd（`quiet-run --cwd`），不能只換 `src` 之 import 路徑。
- **任務書之處置須先對照規格再動工(2026-12-02 sd795b)**:首輪依主控任務書「給了該鍵之處置依 V4:未知鍵不讀」將已移除之 `opt.fdTools` 改為忽略,與 dspec V6(已移除之鍵給了即無效)互斥,經主控裁定恢復;改前 Grep 規格之 V 條(`V6`)與本庫舊測試(`fdTools`)即可發現張力(首輪已於報告列〈需裁示〉1,主控採 V6).恢復 V6 時之細節:經 `rd.status('fdTools')` 判定,`undefined`／`null` 為未給(同原行為與 V5),讀取拋錯即拒(V11),「未宣告之鍵」之提示須排除 `fdTools`,`opt` 為非一般物件時其鍵一概不讀、不拒。
- **轉傳入口之 `opt`(`ensureBins`)不能只靠下游**:wsemi 1.9.93 之 `fsEnsureBins` 有嚴格鍵,但對類別實例、陣列、`Map` 等非一般物件之 opt 照樣以其自有可列舉鍵採用(只拒已撤銷之 Proxy);須自己判 `rd.opt`。轉傳時**複製描述子而不取值**(`Object.getOwnPropertyDescriptor` → `Object.defineProperty`),使存取器只由下游讀一次、讀取拋錯由下游以 `E_ARG` 處置;改為逐鍵 `opt[k]` 取值之變異(E8)於初版測試存活——「恰讀 1 次」與「下游拒絕之訊息」皆不分辨由哪一層讀,須以「Proxy 之 `get` 陷阱不被諮詢」才分得出。`ensureBins` 改為 async 後,拒收以 reject 回報(V16);測試以同步呼叫取回 Promise 判定「未同步拋出」(`catchErr` 以 `await fun()` 包覆,同步拋出與 reject 不分)。
- **修前紅之守門**:拒收類案之修前版會走到下游而「連外」或寫入;測試內以離線(`W_BIN_OFFLINE`)、空鏡像、專屬快取根與禁用全域 `fetch` 守門(skill role-coder-for-test §5.2),修前版只會以 `E_OFFLINE_MISSING` 失敗、不連外。
- **下游盤點用 node 腳本逐套件掃 `src`／`test`／`toolg`**：Grep 工具之 `glob` 不支援大括號內之 `!` 排除（本套件自身之檔照列、排除失效）；自有套件群共 137 個套件無依賴 `w-scan-dep` 者，另 2 個套件之註解提及（其中一處之敘述「同 w-scan-dep 明確拒絕已移除之 `opt.fdTools`」已與本輪行為不同，只列不改）。
