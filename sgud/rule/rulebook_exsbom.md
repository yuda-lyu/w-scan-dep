# 規則帳本:ex-sbom 與截圖

本檔為 `rulebook.md` 之分冊(2026-12-26 起,只搬移),總說明與〈分冊索引〉見該檔.內文之「本檔」「上節」「下表」等為拆分前之說法,所引之條號與節依〈分冊索引〉找到所在之檔.

## 2. 前置條件

(2026-10-29 自 `sgud/proc/process.md` 搬入,節號與標題不變;防火牆一條因執行檔路徑改為快取而更新)

- **ex-sbom 服務埠（2026-10-03 起自動選用）**：自 18080 起依序至 18180，取第一個未被監聽（任一位址）且非系統保留之埠（`src/config.mjs`、`src/exsbom.mjs` `startExSbom`），不必再淨空 8080。刻意避開 8080（前端開發伺服器常用，掃描期間占用會使其無法啟動）。ex-sbom 讀 `PORT` 環境變數（v0.2.0 `main.go:56-59`），本套件會覆寫呼叫端已設之 `PORT`。
  - **身分確認**：就緒須「頁面標題為 ex-sbom」且「該埠之監聽 PID 恰為本次子程序」。理由（實測）：埠被占用時 ex-sbom 印 bind 錯誤後以**離開碼 0** 結束；只綁 127.0.0.1 之服務可與 ex-sbom（綁 0.0.0.0、[::]）**同埠並存**——只認標題會連到別人。就緒前子程序結束即換下一個埠，最多 5 次；截圖期間子程序結束即中止截圖（2026-10-29 起 `WScanDep` 只作廢截圖、掃描結果照常寫出，見 R-EXSBOM-FAIL-01；「該埠可能已被他掃描接手」之防護不變）。
  - 區間內被占用之埠會記錄占用者 PID 與程式名（不自動結束他人程序）。
  - **曾有之限制（2026-10-30 run03 已解，見 R-EXSBOM-PORT-01）**：身分確認原依作業系統 TCP 表（自行解析 `netstat -ano`）。Windows 11 26300（KB5127936）之系統 TCP 狀態值錯誤，`netstat -ano` 整列漏列新起之監聽（本機實測新起之監聽約半數不在輸出中）、對外連線反列 LISTENING，使就緒或截圖完成時之確認誤判：漏列他服務之 127.0.0.1 監聽列而連到它，或漏列 ex-sbom 自身而判為「監聽者已非本次」。2026-10-30 起身分確認改用 wsemi `execProcessPortPids(port, { useSync: true, useBoth: true })`（netstat 與 `Get-NetTCPConnection` 取聯集），不再自行解析 netstat。
- **Windows 防火牆**：ex-sbom 以 `r.Run(":" + port)` 監聽全部網路介面（v0.2.0 `main.go:79`，無法設定只綁本機），防火牆依**執行檔完整路徑**對每個新路徑詢問一次並建 TCP/UDP 兩條規則（本機連接埠為「任一」，故改埠不會再詢問，實測）。選「取消」（封鎖）掃描照常完成——連線走本機迴圈位址（實測：本機 `test/output/tools` 之 ex-sbom 為封鎖規則，掃描與截圖照常）；選「允許」則掃描期間對私人與公用網路開放。
  - **2026-10-29 起執行檔路徑為 `<快取>/<sha256>/ex-sbom.exe`**（預設 `<套件根>/bin-cache/`，或 `W_BIN_CACHE`）：同一版本只在第一次詢問；ex-sbom 換版（sha256 變）即新路徑、再詢問一次。
  - **agent 實跑掃描時，ex-sbom 只能從已有規則之路徑執行**：舊版遺留之 `test/output/tools/ex-sbom/<版>/ex-sbom.exe` 已有規則（2026-11-25 起 `test/WScanDep.test.mjs` 之 `captureExSbom` 案不再沿用該路徑，一律經 `ensureTestBins` 取得快取路徑 `bin-cache/<sha256>/ex-sbom.exe`，本機該路徑亦已有 Allow 規則；於發布包解開之目錄等新路徑首次跑全套會再詢問並留下規則，2026-11-25 即留下兩條 Block 規則）；`ensureBins` 快取內之新路徑首次執行會跳詢問、留下規則——勿在 agent 自動化中首次啟動（2026-10-02 曾因驗收用了新路徑 `tmp/accept/out/tools`，留下兩條「允許」規則）。
- **ex-sbom 工作目錄（2026-10-03 修正）**：ex-sbom 把上傳之 SBOM 以原檔名寫入其工作目錄（v0.2.0 `util/file/temp_file.go:34`），處理完才刪且不檢查刪除結果（`internal/service/sbom/spdx_sbom.go:316`；實測刪除成敗不定，ex-sbom 存活時副本常被其自身占用）。現以 `fdOut/exsbom-work/<pid>-<主機識別 6 碼>-<6 碼>` 為其工作目錄，ex-sbom 結束後才刪；開始時只清名稱相符、屬本主機（主機識別為主機名稱雜湊；1.0.92 以前之 `<pid>-<6 碼>` 照舊清）且建立者已不存在之舊子夾（同號行程存在而啟動於子夾建立之後逾 5 秒者為 PID 重用，視為不存在；查不到啟動時刻者視為仍在；**建立者為本行程者以登記為準**，2026-12-30 sd1820：模組層集合記錄本行程正在使用之子夾名稱，`mkdtempSync` 後同一段同步執行內加入，該次擷取結束〔不論成敗、刪不刪得掉〕即移除；不在集合內者為先前刪不掉而留下，清除之，在集合內者為同時進行之他次掃描，不動）（`src/exsbom.mjs` `cleanStaleWork`，2026-10-30 起匯出供測試；被占用者記警告略過。確定性測試：`test/unit-exsbom.test.mjs`〈exsbom cleanStaleWork〉，占用者以 `test/tools/holdDir.mjs` 模擬——待占用者印出 cwd 並以改名被拒確認確被持有才呼叫，不以延時同步，另有「占用者啟動後 1500 毫秒才進入該目錄」案證明不依賴 spawn 回傳即持有；經真 ex-sbom 之整合案為 `test/WScanDep.test.mjs`「清除前次殘留之工作子夾…」，受本機 TCP 表異常影響）。修正前副本落在呼叫端 cwd（本 repo 根目錄之 `syft.spdx.json` 即此來源，已列 .gitignore），並會覆寫、甚至刪除呼叫端 cwd 中之同名檔。此亦使執行期資料不寫入執行檔所在之快取夾（R-BIN-ENSURE-01 規則 4）。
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
3. `result.json` 之 `exsbom` 鍵固定為 `ok, error, overview, components, levelSummary, removedRelationships, incomplete`(成功與失敗同形);頂層鍵不變.
6. **爬取不完整須標明(2027-01-02)**:清單自網頁逐一取得,展開迴圈結束後仍有「顯示所有」按鈕(點擊無效或超過 50 次)或漏洞卡片讀不到套件名(未截圖)者,`captureExSbom` 回傳 `incomplete: [{ reason: 'expand-failed'|'unnamed-card', count }]`(完整為 `[]`);不作廢已取得之截圖;`result.json` 之 `exsbom.incomplete`(截圖失敗為 `null`)、`result.md` 之 ex-sbom 段與 `待更新套件.md` 註明可能不全.測試:`test/api-wsdShots.test.mjs`、`test/unit-report.test.mjs`〈incomplete ex-sbom listing〉.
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
6. **選埠用之全表快照 `listeningPorts()`／`parseNetstat` 仍為 netstat**:wsemi 只提供單一埠之查詢、無全表,逐埠查詢每次約 1 秒、不適用於掃描整個埠區間(18080～18180)。其漏列只會使選埠多選到實際被占用之埠,而 ex-sbom 於被占用之埠 bind 失敗即結束(「子程序於就緒前結束」)或身分確認不符,皆換埠重試(`MAX_ATTEMPTS` 5 次、`tried` 不重試同埠)。`parseNetstat` 只以外部位址 `0.0.0.0:0`／`[::]:0` 判定監聽,**不看狀態欄**(2026-10-30 移除 `LISTENING` 之或條件:對外連線反列 LISTENING 不再被當成監聽;方向安全——只會少迴避不存在之占用)。**系統指令之單次時限**(2026-12-15 sd1221,R-EXTOOL-TIMEOUT-01):`listeningPorts()`(netstat)、`excludedPorts()`(netsh,ipv4 與 ipv6 各一次)、`processNames()`(行程清單查詢,2027-01-02 起經 wsemi `execProcessList`,原 tasklist)皆帶 `timeout: SYS_TOOL_MS`(30 秒;原無時限,指令不返回即永遠阻塞事件迴圈);逾時之處置各依站點:netstat 拋 `netstat 執行失敗:…`(fail-closed,查不到不可當成沒人占用)、netsh 略過該族、行程清單回空表(只影響「被誰占用」之提示;逾時、離開碼非 0、帶 `error`、輸出不完整皆然,部分輸出不採用)。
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
| 系統指令單次時限(規則 6;sd1221) | `test/unit-sysToolTimeout.test.mjs` | 攔截 `cp.spawnSync` 回 `ETIMEDOUT`:netstat 拋錯且帶 `timeout: 30000`、netsh 回空且 ipv4/ipv6 各一次各帶 `timeout: 30000`、行程清單查詢(powershell)帶 `timeout: 30000` 且經 `startExSbom` 之「無可用之埠」訊息只列 PID;逾時帶完整輸出、離開碼 1 帶輸出、`error`(`ENOBUFS`)帶輸出、輸出缺結束列四案皆只列 PID,正對照(成功)列出映像名稱與 ex-sbom 提示 |
| 樹狀收尾(規則 8;sd777) | `test/api-exsbomPort.test.mjs`「就緒後拋錯 → 本次子程序及其再起之孫行程皆已結束」 | `test/tools/fakeExSbom.mjs` 以 `FAKE_EXSBOM_GRANDCHILD` 另起 `detached` 孫行程(非 detached 者會隨 node 父行程之 job object 一併結束,測不出差異) |

### 已知缺口

- `captureExSbom` 之 `finally` 釋放確認之 log 訊息(「已關閉,埠已釋放」／「可能未完全關閉」)無測試(需整個截圖流程含 playwright 才走到)。
- (2026-12-02 已補)回傳前重驗之「查詢失敗」分支:暫時性與持續性各有 `test/WScanDep.test.mjs` 一案(sd777)。
- `stopChild` 回傳 `false`(taskkill 與 `child.kill()` 皆未能結束)時,`launchOnce` 之失敗分支忽略該結果而續試下一個埠、`captureExSbom` 之 `finally` 只改 log 訊息;無法以替身決定性重現,未改(已 `unref`,不阻止呼叫端退出)。
- (2026-12-30 sd1820 已補)`launchOnce` 內寫 log 失敗、關閉 log 失敗之收尾,見 R-SPAWN-FAIL-01。
- Linux/macOS 之 lsof 路徑(wsemi 內)本機未實跑:本套件之 netstat/netsh/tasklist/taskkill 本即只支援 Windows。

## R-PW-ONLY-01 Chromium 系瀏覽器之啟動一律經 w-playwright

來源:主控立案(排程第 442 項,任務 20261113103344 pm-sd 遷移輪);設計為 w-playwright 之設計報告 §5.1 本套件之列,全庫盤點規則為其帳本 R-PW-ONLY、R-PW-WIRING(本條為本套件之落實).起因:Chromium 系瀏覽器(真 Chrome 153 起、完整 Chromium、Edge)每啟動一個新根行程即以錯誤密碼替目前 Windows 使用者呼叫一次 `LogonUser`,10 分鐘內 10 次即鎖帳號;`w-playwright` 於每次啟動合併出恰一串含守門功能 `AutofillAiWalletPrivatePasses` 之 `--disable-features`.本套件只用 headless shell(本即不觸發),仍一律經之,使啟動方式與全庫一致、日後改通道不致漏守門.

### 規則(程式碼須長成什麼樣)

1. **啟動點唯一且經 w-playwright**:瀏覽器只在 `src/exsbom.mjs` `captureExSbom` 內以 `wpw.launchChromium({ headless: true })` 啟動(`import wpw from 'w-playwright'`;使用端一律取主檔 default,不深層匯入).不傳 `channel`、`executablePath`(固定 Playwright 受管之 headless shell,不用系統 Chrome／Edge).不傳 `autoInstall`(預設關,維持修前「缺檔即啟動失敗、截圖失敗」之行為;取得瀏覽器見 README〈截圖用瀏覽器〉).
2. **不直接匯入、不宣告 `playwright`／`playwright-core`**:`src`、`test`、`toolg` 之 `.mjs`／`.js`(含動態 `import()`、`require()`)命中數 0;`package.json` 之各類相依皆無 `playwright`、`playwright-core`;`dependencies` 有 `w-playwright`(`^1.0.1`).`playwright-core` 之版本由所裝之 `w-playwright` 精確釘住,本套件不另管;**README 與本帳本不寫死其版號與瀏覽器修訂號**(隨 `w-playwright` 升版而變,2026-12-30 sd1820),README 改附查詢指令,歷史段落所記者註明為當時之版本.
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

## R-EXSBOM-CLOSE-01 截圖用瀏覽器之關閉限時

來源:2027-01-02.`browser.close()` 於瀏覽器卡住時不返回,整次掃描隨之停住;而截圖與三個結果檔當時都已可寫出.

### 規則

1. `src/exsbom.mjs` 關閉瀏覽器只經 `closeChrome`(其內為 `wpw.closeBrowser(browser, { pid })`),不直接呼叫 `browser.close()`.
2. `pid` 於啟動後隨即以 `wpw.getBrowserPid(browser)` 取得:卡住之後即取不到,而 `closeBrowser` 只結束由同一個瀏覽器物件取得之行程.
3. 關閉之結果不是 `closed` 者記一列警告日誌,不拋錯、不作廢已取得之截圖.
4. 啟動期間已中止者(呼叫端之 `finally` 先跑完),啟動完成後自行關閉.

### 盤點指令與站點全集

| 盤點指令(可重跑) | 預期 | 判準 |
| --- | --- | --- |
| Grep `browser\.close\(` 於 `src/` | 0 命中 | 已套 |
| Grep `closeChrome\(\)` 於 `src/exsbom.mjs` | 2 處(啟動期間已中止、`finally`) | 已套 |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 規則 1、3 | `test/api-wsdShots.test.mjs`「…when the browser does not close (R-EXSBOM-CLOSE-01)」 | 替身瀏覽器之 `close()` 不返回且取不到識別碼:掃描仍於時限後完成、截圖與結果檔俱在(改前逾時) |
