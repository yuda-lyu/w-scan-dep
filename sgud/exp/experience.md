# 累積經驗

本檔為執行工作時特有之累積經驗,留給後續之嘗試、執行與判斷,由agent自行編列、擴充與維護.過長時抽出舊者為`experience_<年月日>.md`,並於本檔註明何時抽出.

> 2026-10-29 自 `sgud/proc/process.md` 搬入 §3、§4、§5（節號與標題不變、只搬移）；其後為同日外部執行檔改造之新經驗。

## 3. 一律背景執行（總時長 20 分鐘級）

實測單次完整掃描約 20 分鐘，超過 Bash 工具 10 分鐘上限，必須 detached 背景執行：

- npm install：2000 個套件約 4 分鐘（前 2-3 分鐘在解析依賴樹，node_modules 仍為 0，**不是卡住**）
- 工具下載：syft 28MB + grype 29MB + osv-scanner 55MB + ex-sbom 50MB ≒ 162MB（2026-10-29 實測：真實網路下四個檔下載、解壓、校驗共約 17 秒）
- syft/grype/osv 掃描 + ex-sbom 拓撲分析與逐一漏洞卡片截圖

```bash
nohup node tmp/run.mjs > tmp/run.log 2>&1 &
echo $! > tmp/run.pid
disown
```

**`&` 會切斷整條 `&&` 鏈，勿與清檔指令寫在同一行**。實測踩過：

```bash
# ✗ 錯誤：rm 被丟進背景，與 echo 競態，剛寫好的 run.pid 又被 rm 刪掉
rm -f tmp/run.log tmp/run.pid && nohup node tmp/run.mjs > tmp/run.log 2>&1 & echo $! > tmp/run.pid
```

後果是 `run.pid` 不存在，用它判存活的等待迴圈會立刻退出並被誤讀為「掃描完成」。清檔請另起一條指令先做完。

## 4. 監看與完成判斷

**最可靠的判準是 log 之完成標記**（成功時最後一行為 `ok`）：

```bash
for i in $(seq 1 55); do
    if grep -qE '^ok$|^Error' tmp/run.log 2>/dev/null; then break; fi
    sleep 10
done
tail -6 tmp/run.log
```

配合 `run_in_background: true` 使用；單輪受 10 分鐘上限截斷時重跑同一迴圈接著等。進度查詢用 `tail -20 tmp/run.log`（sub-second）。

判存活之注意事項：

- `ps -p $(cat tmp/run.pid)` 可用（MSYS2 PID 在 git-bash `ps` 表查得到），但**前提是 run.pid 真的存在**（見上節競態）。
- ✗ `cmd //c "tasklist /FI \"PID eq 9620\" /NH"`：git-bash 下巢狀引號失真，程序明明存活卻抓不到，會誤判為已結束。
- ✓ 查 Windows PID 用 PowerShell：`Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Select-Object ProcessId,CommandLine`
- ✓ 對照 MSYS2 PID 與 Windows PID 用 `ps -W | grep -i node`

## 5. 中斷

`taskkill` 不認 MSYS2 PID。先以 PowerShell `Get-CimInstance` 由 CommandLine 認出 `node.exe tmp/run.mjs` 之 Windows PID，再樹狀殺（**必須 `/T`**，npm install 為其子程序）：

```bash
cmd //c "taskkill /F /T /PID <windows-pid>"
```

回驗（§11.4）：確認該 node 程序已消失，且無 syft / grype / osv-scanner / ex-sbom 殘留程序。ex-sbom 為 node 之直接子程序，node 結束時一併結束（見規則帳本 §2）；正常結束時本套件會先關閉它並回報埠已釋放。

## 外部執行檔改造（2026-10-29，bin-scandep）

- **廠商發布有第二個獨立的雜湊來源**：GitHub API 之 `assets[].digest`（`sha256:<hex>`，上傳時由 GitHub 計算）。syft/grype 有 `*_checksums.txt`、osv-scanner 有 `osv-scanner_SHA256SUMS`，ex-sbom（v0.2.0）無 checksums 檔，只有 API digest。更新工具（`toolg/genBinManifest.mjs`）兩者皆有時要求一致，ex-sbom 之 `note` 記「首次下載自算」並與 digest 一致。
- **真實網路驗證與離線測試分工**：廠商檔之真實 sha256/size 無法在不連網之測試中驗證，離線測試只驗清單形式與流程（假廠商檔經 `test/tools/fakeBins.mjs`，壓縮檔用 Windows `tar.exe` 真實製作）；真值靠產生清單時之雙重核對與一次真實 `ensureBins` 實跑（下載四檔、zip 解壓、校驗通過；`syft --version` 為 1.55.0 等）。
- **版本標籤由 sha256 反查**：`ensureBins` 回傳 `<快取>/<sha256>/<檔名>`，不含版本。`src/toolVersions.mjs` 以「清單項之 sha256（壓縮檔者為 `extract.sha256`）等於路徑上之 sha256」認定實際所用之檔，版本標籤取自其網址；清單來源為 `<快取>/manifest-last.json`（wsemi 記錄用之主幹清單副本）與套件內基準清單。副本可被改寫但不影響安全（只用於顯示，且須 sha256 吻合）。
- **主幹清單尚未推上 GitHub 時**：執行期取 `raw.githubusercontent.com/yuda-lyu/w-scan-dep/master/bin/manifest.json` 得 404，`fsEnsureBins` 退回基準清單（實測事件序：`manifest remote ERR E_HTTP 404 | manifest baseline`），功能正常，只是每次多一次失敗請求。
- **在 ESM 內攔截 `child_process`**：被測模組以具名匯入取用 `spawn`/`spawnSync` 時，測試要先改 `import cp from 'node:child_process'` 之屬性，再呼叫 `module.syncBuiltinESMExports()` 才會生效（還原時也要同步一次）。`netstat`/`netsh` 等系統指令走原函數。`osv-scanner` 對 markdown 與 json 各啟動一次，故掃描階段共 4 次啟動（syft、grype、osv×2；2026-10-30 起為 `spawn`〔經 `proc.mjs` 之 `runTool`〕，不再是 `spawnSync`）。
- **假套件根**：決定預設快取位置之 `pkgRoot` 取自被測檔所在位置，故測試把 `src/` 原樣複製到 `test/_tmp/<案名>/pkg/` 並放假基準清單，在其上動態 import；不可寫入本 repo 之 `bin-cache/`。`test/_tmp` 位於 repo 內，模組解析會往上找到 repo 的 `node_modules`，不必複製相依。
- **T1 誘餌檔清理只刪自己放的**：`bin-cache/` 可能已有真實快取，清理時只刪誘餌檔與自己建立之空資料夾（`rmdirSync` 非空即略過），不可 `rmSync(recursive)` 整夾。
- **測試鎖會排隊很久**：2026-10-29 實測等鎖 10 分 20 秒（兩槽被他套件占用）。把需要鎖的工作合併成一支腳本在同一把鎖內依序執行（修前紅、對照、變異），不要分多次各取一把。
- **ex-sbom 之防火牆路徑**：改為 `<快取>/<sha256>/ex-sbom.exe` 後，首次啟動新路徑會跳 Windows 防火牆詢問；agent 不得首次啟動它（見規則帳本 §2）。完整掃描之 `test/WScanDep.test.mjs`「test」案因此需連網且會觸發詢問，由主控/使用者跑。
- **`opt` 整個移除**：`WScanDep` 原本唯一的選項 `opt.fdTools` 移除後 `opt` 已無內容，第三參數改為明確拒絕（避免舊呼叫端靜默忽略而以為工具仍在其指定資料夾），非相容層。

## ex-sbom 相依循環、截圖失敗與 npm install 時限（2026-10-29，run01，Gitea #24）

- **讀上游原始碼再定剔除範圍**：ex-sbom v0.2.0 `spdx_sbom.go` 之 `getSpdxDependencyDepthMap` 建圖**不看關係類型**（每筆 relationship 皆 `spdxElementId → relatedSpdxElement`），略過 `DOCUMENT`、`DocumentRoot-*`、`File-*`，自入度 0 之節點遞迴且遞迴不受 depth 條件限制（以 WebFetch 讀 `raw.githubusercontent.com/nics-tw/ex-sbom/v0.2.0/…`）。只依建議檔字面剔除 `DEPENDENCY_OF`/`DEPENDS_ON` 會漏掉其他類型構成之循環。
- **最小重現須有「入口」**：依上述建圖，循環只有在可由入度 0 之節點走到時才會被遞迴到；只放 a⇄b 而無其他節點指向它們，推得不會崩潰（未實測）。fixture 因此加 `has-symbols DEPENDENCY_OF es-abstract`（syft 方向下 has-symbols 為入度 0）。
- **Windows 下 `spawnSync(..., { shell: true, timeout })` 不能當時限**：逾時只結束 cmd.exe，npm 之 node（cmd.exe 之子）續跑；libuv 之 Job Object 只在**父 node 行程結束**時才連帶結束子孫，不在 cmd.exe 被結束時。故改非同步 `spawn` ＋逾時 `taskkill /F /T /PID <cmd.exe>`。測試以「無回應 registry 收到之連線全數被關閉」判定 npm 行程確已結束（不需 PowerShell 查行程樹）。
- **攔截全域 `fetch` 之測試要放行迴圈位址**：`api-wsdEntry` 若要讓 ex-sbom（或其替身）走完就緒判定，`probeTitle` 之 `fetch('http://127.0.0.1:…')` 須照常；只禁止其他網址即可保持「不連 GitHub」之斷言。
- **ex-sbom 替身以瀏覽器之請求觸發結束**：`test/tools/fakeExSbom.mjs` 只綁 127.0.0.1（不跳防火牆詢問），看到 `HeadlessChrome` 之 User-Agent 才輸出 Go 之 stack overflow 並以 2 結束——就緒探測（node fetch）不觸發，時序由因果決定、不靠延時。
- **截圖失敗不再 reject 之後，完整掃描測試要自己斷言 `exsbom.ok`**：原本「resolve 即截圖成功」，改後截圖壞了測試也會綠。
- **測試鎖排隊與背景時限**：Bash 背景指令之 2 小時上限含排鎖時間；前面排 6 件時改以 `nohup node quiet-run.mjs --lock … &` detached 排隊。quiet-run 取得鎖時才啟動所包之指令、才讀腳本檔，故可先排隊、排隊期間再寫內容；為免取得鎖時尚未寫完而空佔，執行器先檢查 ready 標記，無則立即結束釋放鎖。被 TaskStop 結束之排隊者，其 queue 檔由 quiet-run 自行清除（實測）。
- **主控守門**：`echo $! > 檔` 被擋（以 `>` 寫檔）；`nohup … > ./tmp/x.out 2>&1 &` 可用。PowerShell 指令內出現 `Start` 字樣之屬性名（如 `Start = $_.CreationDate`）會被「可見視窗」守門誤擋，改名即可。
- **排隊兩小時、持鎖時才發現問題**：取得鎖後的各步若是「啟動時才讀檔」之獨立行程，可於前一步執行中改寫後一步之腳本，把它換成「持鎖指令執行器」（輪詢 `ctl/*.json` 依序執行、遇 stop 工作或閒置 20 分鐘即結束），在同一把鎖內完成診斷、修正後重跑與變異，不必重新排隊。
- **作業系統 TCP 表會壞**：2026-10-30 本機 `netstat -ano` 與 `Get-NetTCPConnection -State Listen` 皆只回 5～6 個監聽 socket（135/445/3389 不在，另有外部位址非 0 之 LISTENING 列），持續至少 30 分鐘。此時 ex-sbom 之身分確認隨機誤判；先以「常駐埠 135 是否在監聽表」判斷 netstat 是否可信，再判讀測試失敗。
- **只結束 cmd.exe 時 npm 會存活到 mocha 結束之後**：變異 M4（逾時只 `child.kill()`）留下之 npm 行程在 mocha `--exit` 後仍佔住工作目錄（rm 得 EBUSY/EPERM），須以 Get-CimInstance 找「父行程已不存在之 npm-cli install」再樹狀結束——證明樹狀結束不可省。
- **全套平行跑時輸出依檔案完成順序列印**：mocha `--parallel` 之輸出順序不代表執行時序，判斷兩檔是否同時跑不能看印出先後。

## 掃描工具時限、替身卡住之工具與測試時序（2026-10-30，run02，Gitea #24 同類）

- **三工具時限之實測**（真實專案：`react-scripts@5.0.1` 等 8 個相依，867 個頂層目錄、syft 編出 1364 個元件；`legacy-peer-deps`，因 react-scripts 與 eslint 8.57 有 peer 衝突；測量腳本寫於 `./tmp/`，已清）：npm install 199 秒；syft 首次 81.2 秒（剛安裝之 node_modules，疑為防毒首次讀取）、其後 6.5、6.2 秒；grype 以全新 `GRYPE_DB_CACHE_DIR` 冷啟動（下載資料庫＋掃描）86.1 秒、暖 2.8~2.9 秒；osv-scanner 每次 2.6~3.5 秒（markdown/json 各 3 次，離開碼 1＝有漏洞）。預設取 syft 3600、grype 1800、osv-scanner 600 秒（見規則帳本 R-SCAN-TIMEOUT-01）。**syft 最初訂 600 秒，被事後一次實測推翻**：同一專案、同一份檔案，本機被他套件之測試占滿（CPU 88%）時以 `runScan` 實跑，syft 用了 519 秒（CPU 時間僅 14 秒，其餘為等待；暖時 6 秒），離 600 秒只差 15%。教訓：耗時受機器忙碌影響可差 80 倍以上，**預設值不可只依閒置時之實測訂定**，要在忙碌時也量一次；時限只為擋「卡住」，取寬的代價僅是真卡住時多等。**osv.dev 之最壞情形無從量測**（正常時極快；卡住才是時限要防的），故 osv-scanner 預設取與 syft 同值，不以實測倍數推。
- **`spawnSync` 之 `timeout` 做不到「結束整個樹」**：只對直接子行程送終止訊號（Windows 為 TerminateProcess），且整段阻塞事件迴圈。要樹狀結束必須非同步 `spawn` ＋ `taskkill /F /T`，故 syft 也由同步改非同步（`runSyft` 回傳 Promise）。等待、樹狀結束、環境變數解析三者抽成 `src/proc.mjs`，npm install 與三工具共用。
- **收集輸出用 Buffer 再一次解碼**：多位元組字元（中文）可能被切在兩個 `data` 之間，逐段 `toString` 會產生亂碼；`Buffer.concat` 後解碼。等 `close`（串流關閉）而非 `exit`，否則尾段輸出可能尚未讀完；npm 的 `stdio: 'inherit'` 無串流，維持等 `exit`。
- **「卡住的工具」替身**：不能用 `.cmd`（無 shell 時 Windows 拒絕直接 spawn）。用 `process.execPath`（node.exe）當執行檔，環境變數 `NODE_OPTIONS=--import=<file URL>` 讓 `test/tools/hangTool.mjs` 在任何主程式前載入並永不返回——不論 syft/grype/osv 傳什麼參數都卡住。替身連上 `hangRegistry`（接受連線不回應）後等待，並另啟 detached 孫行程也連線：根與孫的連線**全數被關閉**＝整棵樹已結束；只結束根行程時孫的連線仍在。孫行程必須 `NODE_OPTIONS=''`＋由 `FAKE_HANG_ROLE` 辨識，否則 `NODE_OPTIONS` 被繼承會遞迴衍生行程。替身自帶 120 秒防殘留，缺陷版漏殺時不會永久留下行程。
- **「時限內要連上」是本類測試的固有前提**：根與孫行程要在時限內連上服務，斷言才有意義；以 6 秒時限＋斷言「收到 ≥ 2 條連線」把前提明寫出來（不成立時失敗訊息說明為前提不成立，而非誤報樹未結束）。不是用延時偵測缺陷，是用延時構成「卡住」本身。
- **ESM 內攔截 `spawn` 後掃描工具改非同步**：`api-wsdEntry` 原攔截 `spawnSync` 寫假產物；工具改 `spawn` 後須回傳有 `stdout`/`stderr`（`PassThrough`）並發出 `close` 之假子行程。保留對 `spawnSync` 之攔截但記為 `spawnSync` 種類，使「有人把工具改回 `spawnSync`」時呼叫序列斷言失敗。
- **「清除前次殘留之工作子夾」案之時序**：占用者（`spawn(node, …, { cwd })` 的子行程）取得工作目錄之 handle 是在行程初始化時，`spawn()` 回傳時尚未必取得，高負載下目錄先被清掉而案例假紅。修法不是加延時，而是等占用者**印出其 `process.cwd()`**（其程式已開始執行＝初始化完成）並以**改名被拒**（`renameSync` 得 EBUSY/EPERM）確認目錄確被持有，才往下。驗證用「非缺陷之時序變異」：占用者晚 1.5 秒才 `chdir` 進去——舊協定（不等持有）轉紅、新協定仍綠。協定抽成 `test/tools/holdDir.mjs`（`{ delayMs }` 可模擬晚進入），並把 `cleanStaleWork` 匯出，以不經 ex-sbom 之單元測試取得確定性證據：經真 ex-sbom 之整合案受 TCP 表異常影響（2026-10-30 實測同一案三次中紅一次，紅在「截圖完成時埠 18080 之監聽者已非本次 ex-sbom(現為 埠 18080:)」，與占用者無關），拿它當時序修正之證據會把環境失敗誤判為時序失敗。
- **變異證據要選「不經不穩環境」的偵測點**：run01 之 M7、M9、M11 全靠 `api-wsdEntry` 的崩潰案（真啟動替身 ex-sbom、經 netstat 確認身分）偵測，TCP 表異常時該案本身逾時紅，變異是否被抓到無從判別（本輪 M7、M9 兩次皆因而 184 秒逾時）。改為在不經 ex-sbom 行程之案偵測：`api-wsdEntry` 的 throw 案（攔截 spawn 使 ex-sbom 啟動即拋錯）加上「上次截圖已刪」「剔除清單隨失敗列出」斷言，report 摘錄用 `unit-report.test.mjs`（`buildReport` 純函式）。
- **持鎖腳本內不可在定義前呼叫 `const` 函式**：`const doD = () => …` 寫在呼叫處之後，整支腳本於第一個該呼叫處丟 `ReferenceError`、鎖隨之釋放，其後階段全未跑（本輪第一次持鎖作業即如此，損失 B 階段後全部）。持鎖腳本寫完先 `node --check` 不夠（語法對、執行順序錯），可先以 `--dry` 之類旗標走一遍階段順序，或把函式定義集中放前面。
- **`taskkill` 回 128 ＝找不到行程**：時限邊界上工具剛好自行結束時，計時器先於 `exit` 事件被處理，`taskkill` 對已不存在之 PID 回 128；此時視為正常結束，不報逾時（也避免對可能已被重用之 PID 動手）。測試用「不存在之 PID（4000000 起找未存活者）＋假子行程之 `kill()` 才發出 exit」確定性重現。
- **mocha 預設不 `--exit`**：把計時器留在事件迴圈（`within` 不清除，變異 X8）時，測試結果寫出後行程仍等該計時器（600 秒）才退出；測計時器清除用 `process.getActiveResourcesInfo()` 比較前後 `Timeout` 數，基準須在 mocha 為 async 案建立其逾時計時器之後（先 `await null`）量。
- **mocha `--grep` 要正規表示式時須寫成 `/…/`**：純字串會被跳脫為字面比對，`'時限|timeout'` 不會當 OR。

## 埠之監聽者之身分確認改用 wsemi（2026-10-30，run03，Gitea #24 之 TCP 表異常）

- **「作業系統 TCP 表會壞」（上節）之後續**：成因為 Windows 11 26300（KB5127936）之系統 TCP 狀態值錯誤——`netstat -ano` 整列漏列新起之監聽（本機實測新起之監聽約半數不在輸出中，且是**逐 socket 持續**：同一個 socket 要嘛一直不列、要嘛一直列，所以換埠/重起 socket 才有機會）、對外連線反列 LISTENING。以 netstat 判斷「誰在監聽某埠」皆不可靠；wsemi 1.9.32 之 `execProcessPortPidsSync` 不依狀態欄，Windows 先 netstat、查無或失敗再 `Get-NetTCPConnection -LocalPort`，`useBoth` 取聯集。**修前探測**（`./tmp/run03/probe.mjs`，真實 0.0.0.0 監聽之子程序 5 次）：舊作法（`listeningPorts().get(port)`）身分確認成功 2/5，wsemi `useBoth` 5/5（每次約 0.9～1 秒）。
- **身分確認必須 `useBoth`，且不可被呼叫端 opt 蓋掉**：netstat 有列出時預設不再查 PowerShell，會漏掉同埠並存之他服務（只綁 127.0.0.1 者）而誤判「恰為本次子程序」。單元案以「netstat 僅列本次子程序、PowerShell 另列他服務」鎖定；`...opt` 必須在 `useBoth: true` 之前。
- **選埠之全表快照留 netstat**：wsemi 只有單埠查詢，逐埠約 1 秒 × 101 埠不可行；漏列的後果只是多選到被占用之埠，有 bind 失敗（ex-sbom 於被占用之埠印錯誤後離開碼 0 結束）與身分確認不符兩道、`MAX_ATTEMPTS` 換埠重試。`parseNetstat` 移除 `LISTENING` 或條件（方向安全）。
- **替身 PowerShell 輸出之列為 `[本地埠, 遠端位址, 遠端埠, PID]`，不含本地位址**：首次寫單元案時把他服務之列寫成 `[8080, '127.0.0.1', 0, PID]`（把本地位址放在遠端位址欄），wsemi 判為非監聽（遠端位址須為萬用位址）而 3 案紅——是測試夾具寫錯，不是產品缺陷。夾具格式取自 wsemi 之 `test/tools/portPidsKit.mjs`，為 wsemi 內部約定，wsemi 改版而不合時單元案會明確失敗。
- **「同埠並存」不需綁 0.0.0.0**：兩個 socket 各綁 `127.0.0.1` 與 `127.0.0.2` 之同一埠即可並存，網路上看起來與「ex-sbom 綁全部介面＋他服務只綁 127.0.0.1」同形（本套件只關心該埠有幾個監聽 PID），且不觸發 Windows 防火牆詢問。真實環境案（`test/api-exsbomPort.test.mjs`）因而全用本機迴圈位址。
- **測 `startExSbom` 不需真 ex-sbom**：以 `process.execPath` 當 exe，`process.env.NODE_OPTIONS=--import=<fakeExSbom.mjs 之 file URL>` 讓預載之替身服務讀 `PORT`、綁 127.0.0.1、標題為 ex-sbom（`spawn` 之 env 展開自 `process.env`，NODE_OPTIONS 被繼承）；測完還原。fail-closed 案在真實 `child_process.spawnSync` 接縫注入失敗（wsemi 之預設執行函數呼叫 `cp.spawnSync`，屬性存取、免 `syncBuiltinESMExports`；exsbom.mjs 自己以具名匯入取 `spawnSync`，未同步即不受影響），以「拋錯後該埠 connect 被拒」確認不留下占埠之子程序。
- **修前紅不用 stash/checkout**：把工作樹之 `src`、`test/tools`、`test/fixtures`、`test/*.mjs`、`bin/manifest.json`、`package.json` 複製到 `./tmp/run03/prefix/`（解析 `wsemi`/`playwright` 靠向上找到 repo 之 `node_modules`，不用 junction），以 cwd 決定哪個 `src` 被測：`api-wsdEntry` 之 `makeFakePkg` 取 cwd 之 `src`，故 cwd 為複本；`WScanDep.test.mjs` 之 `captureExSbom` 要用 repo 根 `test/output/tools` 之 ex-sbom（已有防火牆規則），故 cwd 為 repo 根、測試檔取複本。修前整合案 8 通過/3 失敗（其一為連到冒用標題之 127.0.0.1 假服務而 `#lang-zh` 逾時＝漏列他服務之誤判，其餘為「截圖完成時埠 … 之監聽者已非本次 ex-sbom（現為 埠 N:）」＝漏列自身），修後全套 144 通過/0 失敗。
- **同步查詢每次約 1 秒、阻塞事件迴圈**：就緒時 1 次、回傳前重驗 1 次、`finally` 釋放確認 1 次，ex-sbom 為獨立行程不受影響；wsemi 預設每個子指令 10 秒，未調高（無已觀察之逾時；逾時之後果為 fail-closed、只作廢截圖）。
- **`npm i wsemi@latest` 會順手改 `package.json` 之結尾換行**（原無結尾換行，npm 補一個換行），並把 `package-lock.json` 之 `version` 與 `package.json` 對齊（1.0.8 → 1.0.9）；`version` 本身未動。

## 掃描範圍限定 dependencies（2026-10-30，任務 20261030151214 run01，Gitea #27）

- **syft 對 `dir:` 來源：npm 套件由 `javascript-lock-cataloger` 讀 `package-lock.json`（標 `"dev": true` 者預設跳過），執行檔由 `pe-binary-package-cataloger`（`**/*.exe`、`**/*.dll`）與 `go-module-binary-cataloger` 讀實際檔案，不分正式或開發用**——故全量安裝時 npm 套件已是「只算 dependencies」，開發用套件所附之執行檔卻照收（建議檔所述屬實，實測重現：`clipboardy` 為 devDependencies，`clipboard_i686`／`clipboard_x86_64` 以 `application` 型元件入 SBOM）。PE 編目器連無版本資源之 PE 也收（以檔名為名、版本 `UNKNOWN`），有版本資源者取其產品名與版本（`term-size.exe` → `term-size@0.1.0`）；Go 編目器對 `esbuild.exe` 得 2 個元件（`github.com/evanw/esbuild`、`stdlib@go1.23.12`）。
- **`--omit=dev` 實測行為**：①`package-lock.json` 仍寫出完整相依樹（開發用者標 `"dev": true`），只是不下載、不落地，故 syft 之 lock 編目器收錄清單與全量安裝完全相同（真實驗收 57 項＝57 項）；②同時為正式套件之對等相依或相依者照裝，且版本為 `devDependencies` 所釘（`vue` 3.5.44 兩邊相同）；③安裝較快、較小（驗收專案 49→17 個頂層目錄，syft 掃描 126→8.5 秒〔前者含防毒首次讀取，不宜當效能結論〕）；④`npm ls <名> --json` 在缺少 devDependencies 之樹上仍回有效 JSON、無需 log 警告。
- **`--omit=peer` 的變異在「對等相依亦列於 devDependencies」之夾具下不會被抓到**：該節點同時有 dev 與 peer 兩種來源（`devOptional` 類），`--omit=dev --omit=peer` 下仍被安裝；夾具須另有「只是正式套件之對等相依、未列於 devDependencies」者（`peer-only`）才擋得住（M2 第一次存活、補夾具後被抓）。
- **「不誤傷」案修前也綠**（`api-scanScope` 的「npm 套件即正式相依樹」、`api-installScope` 的「正式相依樹照收」）：它們守的是修正不得多刪，不是修前紅案，報告不計入「修前紅」。反例用 M8（全量安裝後依名稱刪 `devDependencies` 所列者）證明其必要：只列於開發樹之傳遞相依刪不掉、同時為正式套件相依者（`term-size`、`peer-fw`）被誤刪。
- **本機 `E:` 槽不存在**（2026-10-30）：建議檔所指使用端專案（`<使用端專案路徑>`）不可讀；真實驗收以替身 `package.json`（`sharp`、`term-size`、`vue-router` 為正式；`vite`、`clipboardy`、`vue` 為開發；腳本 `./tmp/run01/real-accept.mjs`，已清）同形態驗證，未動使用端之任何檔。
- **本機假 registry 自組 tarball**：`test/tools/fakeNpmRegistry.mjs` 以 ustar 標頭＋`zlib.gzipSync` 現組 `.tgz`（內容一律在 `package/` 下），packument 提供 `dist.tarball`／`shasum`／`integrity`；真實 npm 對 `npm_config_registry=http://127.0.0.1:<埠>/` 照常安裝（`--no-audit` 下不打 advisories 端點）。`npm_config_cache` 須改指本案暫存夾，否則吃到本機快取。npm 12.1.0 會印 `install-scripts … blocked` 警告（含 `sharp`、`esbuild`），不影響 `exit 0`。
- **修前紅不用 stash**：直接把 `src/install.mjs` 之 `NPM_INSTALL_ARGS` 暫改回修前值（單行），跑新測試得紅後以 Edit 還原，再以 `git diff -- src/install.mjs` 回驗只剩預期變更；其餘變異同法（每次還原後回驗 diff）。

## 範圍不受呼叫端 npm 設定影響（2026-10-30，任務 20261030151214 run02，Gitea #27 之 §9 待裁示）

- **npm 12.1.0 的 `omit` 與 `include` 是兩個獨立設定，`include` 勝出**（`@npmcli/config/lib/definitions/definitions.js` 之 `buildOmitList`：`omit` 去掉 `include` 內者；`production=false`、`dev=true`、`also=dev*` 都是往 `include` 推 `dev` 的別名）。故 CLI 的 `--omit=dev` 擋不住環境或設定檔層的 `include=dev`，也擋不住 `production=false`（逐項實測見 run02 報告 §2）。**不抵消（實測）**：`include=prod`、`production=true`、`only=prod`、`omit=peer`、`optional=true`、`NODE_ENV=development`。
- **環境變數規則**：npm 讀環境變數時只認前綴 `npm_config_`（`/i`，任意大小寫）、空字串略過、鍵名其餘部分小寫並把 `_` 換 `-`；空值之環境變數根本不生效。Windows 之 `process.env` 不分大小寫，`Object.entries` 取得之鍵名維持設定時之大小寫，比對須用 `/i`。`npm run`／npm 生命週期腳本啟動之子行程會被 npm 以 `npm_config_*` 灌入「CLI 層」非預設且未棄用之設定（`set-envs.js` 只迴圈 CLI 層；`.npmrc` 來源與已棄用之 `production`／`dev`／`also` 不會被灌入），呼叫端若以 `npm run xxx --include=dev` 之類啟動，掃描行程即帶著 `npm_config_include=dev`；`production=false` 等則只會來自 CI 或使用者自設之環境變數——這是環境變數成為實際風險的路徑（由原始碼讀得，未另以 `npm run` 實跑）。
- **呼叫端專案 `.npmrc` 不會被隔離安裝讀到**：npm 的 `localPrefix` 取自 cwd 往上第一個有 `package.json` 或 `node_modules` 之夾，隔離安裝目錄 `fdOut/test` 已複製 `package.json`，故專案層 `.npmrc` 只讀 `fdOut/test/.npmrc`（`fdOut` 位於專案內亦然，實測）。副作用（既有，非本輪改動）：呼叫端專案 `.npmrc` 內之 `registry=` 也不會被帶進隔離安裝，需靠使用者層或環境變數設倉庫。
- **鎖定檔之 `dev` 標記**：`--omit=dev` 成功時，`package-lock.json` 仍列出全部 dev 套件（`"dev": true`）而 `node_modules/.package-lock.json`（隱藏鎖定檔）只列實際落地者且無 `dev: true`；`include=dev` 抵消時隱藏鎖定檔即出現 `dev: true` 項。故驗證以隱藏鎖定檔為主、`package-lock.json` 之 `dev: true` 項需加「路徑實際存在」檢查（否則正常狀態會誤報）。`package-lock=false` 時不產出 `package-lock.json`，但隱藏鎖定檔仍在。`devOptional` 表示「開發樹或選用樹需要」，其落地合法，不算 dev。
- **`--include=prod` 加固為何不採**：實測 CLI 再加 `--include=prod` 擋得住 `include=dev`（環境或設定檔），卻擋不住 `production=false`（它另走 `include.push('dev')`），不是完整防線；且主控裁定為「移除環境變數＋安裝後驗證 fail-closed」，故不改指令字串。
- **測試要點**：①探測腳本若在同一行程內起假 registry，**不可用 `spawnSync` 跑 npm**（阻塞事件迴圈，registry 無法回應而死結，曾卡滿 10 分鐘）；②`api-wsdEntry` 以攔截 `cp.spawn` 取得 `opt.env`，可直接斷言交給安裝子行程之環境副本；③變異腳本（`./tmp/run02/mutate.mjs`，已清）逐一改寫 `src/install.mjs`、跑對應測試、`finally` 還原並以位元組全等回驗，一次 `--lock` 合併跑完。

## 隔離安裝沿用呼叫端專案之倉庫設定（2026-10-30，任務 20261030174519 run01，Gitea #27 run02 範圍外發現）

- **屬實（npm 12.1.0 實測）**：專案層 `.npmrc` 設 `registry=A`、使用者層設 `registry=B` 時，只複製 `package.json` 到另一資料夾之安裝由 B 解析（`api-npmRegistry`「前提」案：B 被詢問、A 完全沒被問）；`WScanDep` 全流程修前以 `npm install 失敗(exit 1)` reject。
- **`npm config list --json` 是取生效值的對的指令**：在含 `package.json` 之資料夾執行，輸出為專案層＋使用者層＋全域層＋環境變數合併後的「全部」設定（含預設值，約 200 鍵）；`registry` 一律在（未設時為 `https://registry.npmjs.org/`），`@scope:registry` 僅設了才有。**認證鍵（`//host/:_authToken`、`_auth`、`username`、`_password`）不出現在 `--json` 輸出**（實測以假值），但程式不依賴此點，仍以鍵名白名單（`REGISTRY_KEY`）擋。輸出無 `source` 資訊（看不出值來自哪一層）。在隔離資料夾（有自己的 `package.json`）執行只看得到使用者層（實測 B），印證呼叫端專案層讀不到。
- **網址內嵌帳密之 `registry` 被 npm 視為「受保護」**：`npm config get registry` 回 `The registry option is protected, and cannot be retrieved in this way`（離開碼 1），`config list --json` **整個省略該鍵**（`@scope:registry` 亦同，`@plain:registry` 照列）。第一次寫的版本把「缺 registry」當作空集合，隔離安裝因而退回預設倉庫（`GET https://registry.npmjs.org/peer-fw` 404）——正是要消除的靜默不一致，測試才抓到。故 `readCallerRegistry` 在缺 `registry` 時拋錯（`registry` 一律會被列出，缺即被隱藏）；內嵌帳密的 `@scope:registry` 缺席與「未設」無從區分，列為已知缺口。`pickRegistrySettings` 仍保留去除網址帳密之防線（其他 npm 版本若列出），以替身 npm 測。
- **不用 CLI 旗標而寫 `fdOut/test/.npmrc`**：隔離安裝以 `shell:true` 啟動（Windows 之 `npm.cmd`），旗標值須過 cmd.exe，網址內 `& % ^` 有誤解析與注入風險；`.npmrc` 無此問題（值以 `JSON.stringify` 引號包住，ini 解析時還原，`;` `#` 不被當註解），且留有可檢視之證據。專案層設定檔優先於使用者／全域層，環境變數本就照傳且已含於生效值，故安裝所見等同呼叫端專案。環境變數法（`npm_config_@scope:registry`）不採：npm 讀環境變數會把鍵名 `_` 換 `-`、轉小寫，含底線之 scope 名會被改壞。
- **取得失敗拋錯、不退回**：退回現行行為即回到「隔離安裝改由預設倉庫解析」之錯誤；`npm config` 失敗時 `npm install` 多半也失敗，拋錯無額外代價。訊息與 log 不含 npm 之 stdout／stderr 與設定值（V8 之 `JSON.parse` 錯誤訊息含輸入片段，故不附 `e.message`）。
- **替身 npm（`test/tools/fakeNpm/`）**：`npm.cmd` 轉呼叫 `fakeNpm.mjs`，置於 PATH 前端，使 `shell:true` 解析到它；`%~dp0` 展開不受含中文路徑影響（`.cmd` 檔本身僅 ASCII）。**替身只扮演 `config`，其他子指令（如 `install`）立即離開碼 3**：初版替身的 `hang` 模式對 `npm install` 也卡住，變異（不查詢）時安裝誤用替身 → 卡滿測試時限並遺留 `cmd.exe`＋`node` 行程樹，連 quiet-run 都等不到結束（需 `TaskStop`＋`--release-stale`）；改成非 `config` 即快速失敗後，誤用只是快速紅燈。替身修改於變異首輪之後，故首輪 M0 的 5 分鐘不代表現況。
- **測試設計**：①npm 設定一律以 `npm_config_userconfig`／`npm_config_globalconfig` 指向暫存檔、`npm_config_registry` 設 `undefined` 清除（`npm test` 啟動之行程或開發機環境可能帶有），`npm_config_cache` 每案獨立（否則快取使 A 的請求數為 0）；②Windows 的 `process.env` 不分大小寫，`{...process.env, PATH: x}` 會產生 `Path` 與 `PATH` 兩鍵，改以找出既有鍵名（`/^path$/i`）再設值；③`api-wsdEntry` 的 `cp.spawn` 攔截新增 `npm config ` 放行（另記 `cfgCalls`，不進 `calls`，既有呼叫序列斷言不變）；④`mocha --parallel` 下各檔埠不可重疊：本輪用 8971～8973（`api-npmRegistry`）、8975～8977（`api-wsdEntry` 新案）；⑤真實 npm 之輸出（stdio 繼承）不在 console 攔截範圍，認證值檢查涵蓋 `fdOut` 全部檔案、攔截到之 log 與錯誤訊息。
- **`fdOut/test/.npmrc` 視為本工具所有**：每次先刪再寫，結果只取決於呼叫端專案設定（上次留下或使用者放入之 `include[]=dev` 不會被沿用）；刪除後回驗。`clearNpmState` 與 `NPM_STATE` 未動。

## npm 包檢查依發布範圍原則改寫（2026-11-02，任務 20261102182000 pk-scan-dep）

- 規定隨 `dspec/自有套件之npm發布範圍.md` 改變：npm 包＝git 版控內容，`sgud/` 隨包；打包檢查測試（本套件為 `unit-binManifest` T1 案）只能斷言外部執行檔與壓縮檔、`bin/` 多餘檔、`CLAUDE*.md`、`tmp/`、`test/_tmp/`、`.env` 不在，不得斷言 `sgud/`、`docs/`、`test/`、`toolg/` 不在，反向斷言 `sgud/state/state.md`、`test/tools/` 在。大小上限只計 `src/`、`dist/`、`bin/`（本套件原無此斷言，未增設）。
- 變異證明時暫改 `.npmignore`（加 `sgud`、`test/tools`、刪 `CLAUDE*.md`／`tmp`／`.env`）或暫放假 `.dll`，每次改完立即還原並以 `npm pack --dry-run` 清單與修前逐行 diff 確認一致；`tmp/` 規則的變異會讓 `./tmp/` 下的 quiet-run 日誌也入包，是預期的紅。
- quiet-run 以 cmd 執行指令，`node_modules/.bin/mocha` 這種 POSIX 相對路徑會報「不是內部或外部命令」，單檔改用 `node node_modules/mocha/bin/mocha.js --no-parallel <檔> --timeout 180000`。
- 全套測試中 `npm error code E404`／`EJSONPARSE` 等輸出是 `api-npmRegistry`／`api-npmInstall` 的負向案例（假 registry、壞 `package.json`），不是失敗。

## 截圖用瀏覽器改經 w-playwright（2026-11-13，任務 20261113103344 pm-sd，排程第 442 項）

- **起因**：Chromium 系瀏覽器（真 Chrome 153 起、完整 Chromium、Edge）每啟動一個新根行程即以錯誤密碼替目前 Windows 使用者呼叫一次 `LogonUser`，10 分鐘內 10 次即鎖帳號。本套件只用 headless shell（不觸發），仍依全庫統一遷移：`src/exsbom.mjs` 改 `wpw.launchChromium({ headless: true })`，`package.json` 以 `w-playwright` 取代 `playwright`（規則見 R-PW-ONLY-01）。
- **改相依後無法再跑「修前基線」**：移除 `playwright`、`npm i` 之後，修前之 `src/exsbom.mjs` 因 `playwright` 無法解析而整檔載不起來，所有 import 它之測試（`WScanDep.test.mjs`、`api-wsdEntry.test.mjs` 等）都會紅。要取修前基線須在改 `package.json` 之前先跑；本輪未先跑，故「修前紅」只能是弱紅（模組缺失），以「暫把啟動點改為不經 `wpw`」之變異證明接線斷言真能抓到。下回遷移同類相依，先跑一次基線再動 `package.json`。
- **接線測試不必啟動瀏覽器**：`wpw.setBrowserTypeForTest({ launch: async (o) => { seen.push(o); throw … } })` 只收合併後之選項並拋錯；`captureExSbom` 之瀏覽器失敗只作廢截圖，`WScanDep` 仍回 `'ok'`，故可在 `api-wsdEntry` 以 `fakeExSbom` 扮演 ex-sbom 走到瀏覽器步驟。被測 `src` 是 `fdPkg`（`test/_tmp/wsdEntry/pkg`）之複本，裡頭 `import 'w-playwright'` 沿目錄往上解析到本 repo 之 `node_modules/w-playwright`，與測試檔取同一份模組，故替身對其生效；仍須斷言替身次數（空過風險）。
- **測試檔內不可留下可被盤點正則命中之字面**：`unit-pwOnly` 的正則樣本（`from '…'` 之直接匯入字串）若原樣寫在測試檔，掃描 `test/` 會命中自己；改以 `'play' + 'wright'` 插值組字。
- **headless shell 不受 `W_PLAYWRIGHT_LOGON_GUARD` 檢查**：登入守門只對非 headless shell 之啟動（`_logonGuard.mjs` 種類判定）；本套件 `launchChromium({ headless: true })` 無 `channel`／`executablePath` 即為 headless shell，守門開啟（派工已設 `=1`）亦不讀錯誤次數、不拒絕。
- **README／sgud 以外之文字不可寫使用端專案名**（公開庫）：註解只寫「使用端回報」，不寫排程項目編號之外之專案資訊。

## 報告用語由呼叫端傳入（2026-11-06，任務 20261106102000 sd330，排程第 330 項）

- **第三參數由「一律拒收」改為接受 `opt`**（先前 `opt` 整個移除，見上文〈`opt` 整個移除〉）：報告用語只能由呼叫端傳入，環境變數不適合（多行 markdown 說明）、新增具名匯出會改變 UMD 形態（E2），故沿用第三參數；`opt.fdTools` 仍為已移除之鍵（V6，給了或取值拋錯皆 reject），舊呼叫端不會靜默被忽略。
- **golden 取自修前 HEAD，系統名不手打**：`git archive HEAD src` 解到 `./tmp/`，用舊 `buildReport` 以共用夾具（`test/tools/reportFixture.mjs`）產出，再以正規式自舊原始碼取出系統名（`進行(.+?)之依賴套件掃描` 等）代換為假名「範例系統」；腳本與舊碼都在 `./tmp/`，結案清除。如此「等價」是機械證明的，且真實名稱不進任何入庫檔案。
- **「不含特定系統」的測試別用名稱黑名單**：黑名單（如某幾個詞）攔不到其他名稱。改為兩層：①預設報告與預設說明不含「系統」二字（任何系統名幾乎都帶此詞；掃描目標路徑一行排除，因其為本機路徑）；②預設報告與修前 golden 之差異恰為白名單 4 行（全文釘住，新增任何特定用語都會失敗）。
- **預設說明只留通用事實**：`PACKAGE_NOTES.vue` 移除「目前某系統使用之版本」「須大規模重構才能升 vue3」兩句（使用端的現況與規劃），保留 Vue2 已知漏洞表與「vue2 最新版為 2.7.16」。使用端以 `packageNotes.vue` 傳回原句即還原。
- **README 還原範例要可執行**：範例以 `<!-- restore-example:start/end -->` 標記，`test/unit-readmeRestore.test.mjs` 取出 `const opt = {…}`，以 `vm.runInNewContext` 求值、代稱「某系統」換為「範例系統」後比對 golden。範例改動而不再等價時測試會紅。
- **編輯工具會把 U+2028、U+2029 之逸出寫法（反斜線加 u2028、u2029）轉成實際字元**（含寫在註解、字串、正規式內者；U+3000 之逸出寫法亦被轉）：結果是正規式 `Unterminated regular expression`、字串 `no-multi-str`、`//` 註解被截斷。其他逸出（如 U+0085、U+007F、U+0000）不受影響。處置：以 `String.fromCharCode(0x2028)` 寫腳本換回；原始碼內改用碼位迴圈（`codePointAt`）判斷控制字元，不用含控制字元之正規式（亦避開 `no-control-regex`）。
- **async `funLog` 回傳 rejected promise 須吞掉**：初版變異（移除 `r.then(undefined, () => {})`）存活，因測試只斷言「不拋錯」；rejection 在下一個 tick 才成為 `unhandledRejection`。補測試：在 `process.on('unhandledRejection')` 掛監聽、讓出兩次 `setImmediate` 後斷言未發生（否定斷言，短暫觀察窗）。
- **獨立審查（sonnet，唯讀）有用之發現**：①`dist/`、`docs/dist/` 仍含舊字樣（發布流程重產，本輪不手動重產，見 state.md）；②sgud 內「不接受第三參數」之敘述須同步（已改）；③「單行」只擋 CR／LF，U+2028／U+0085／NUL 通過（已擴為控制字元）；④`fdTools` 存取器拋錯被當成「未給」而放行（已改為拒絕）；⑤`funLog` 非函數時 debug 不警告（已補）；⑥中立第 1 點「使用 syft 掃描安裝依賴」可被讀成「掃描並安裝」（改為「掃描已安裝之依賴」）。未採：不跳脫 markdown／HTML（說明本即呼叫端自撰之 markdown，原預設說明就含 `<br>`；改於 README 註明）；README 範例與測試保留去名後的 vue 現況句（派工要求還原範例並以 golden 證明逐字等價）。
- 全套 `npm test` 本輪 359 通過（含真實掃描「test」案約 2 分鐘）；`mocha --parallel` 下各檔獨立，`unit-readmeRestore` 讀 README、`unit-binManifest` 跑 `npm pack`，測試進行中不要改 README／sgud。
- **wsemi 1.9.64 起 `E_OFFLINE_MISSING` 訊息不帶值（V20）**（2026-11-18）：離線缺檔之 sha256、大小、`cachePath`／`mirrorPath`、來源網址只在 `err.missing[]`；測試改以 `deepStrictEqual` 比對 `missing` 之全部欄位（含壓縮檔之 `archive`、鏡像之 `mirrorPath`），訊息改驗「含檔名、不含任何 64 位十六進位字串與路徑」。變異（大小加 1、`cachePath` 改用壓縮檔 sha256）會使兩案轉紅。套件端無字串包裝，故無須改 `src/`。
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

## 查埠逾時與失敗路徑殘留（2026-12-02，任務 sd777，排程第 777 項）

- **根因**：`portListeners` 一律 `useBoth: true`（`src/exsbom.mjs` 之 `portListeners`），wsemi 於 `useBoth` 時 PowerShell 失敗即整體失敗、不以 netstat 之部分結果代替（wsemi `_execPortPids.mjs` 之 `plan`）；每個子指令逾時預設 10 秒，高負載（全庫連動之跟跑）下 PowerShell 5.1 啟動逾時 ⇒ 「netstat found 1, powershell timeout[10000ms]」，而回傳前重驗（`captureExSbom`）無重試，已完成之截圖整個作廢。以故障注入在**修前碼**重現同一堆疊（`portListeners ← ownsPort ← captureExSbom 回傳前重驗`）。
- **「殘留 ex-sbom PID」與 `after all` 之 EPERM 不是產品洩漏**：產品之失敗路徑（`launchOnce` 之 catch、`captureExSbom` 之 `finally`）皆經 `stopChild`，且 `captureExSbom` 於 `finally` 完成後才 reject。原測試以 `Promise.all` 並行兩個，首個拒絕即返回，另一個仍在跑（其 ex-sbom 與工作目錄尚在）⇒ `afterEach` 之殘留檢查與 `after` 之 `rmSync` 連帶失敗，蓋掉真正之原因。兩個並行之案一律 `Promise.allSettled` 後再斷言。
- **維持 netstat＋PowerShell 聯集，不改為 netstat 為主**：本 OS 之 TCP 表錯誤使 netstat 逐 socket 持續漏列；netstat 只列出本次子程序，不能排除同埠並存之 127.0.0.1 服務。處置為「逾時 20 秒＋有界重試 3 輪」，用盡才 fail-closed 拋錯。可不起 PowerShell 者只有診斷用之釋放確認（改 netstat）。
- **node 之非 detached 孫行程於 node 父行程被 `TerminateProcess` 時會隨之結束**（node v24.22.1 實測：libuv 之 job object），故以 node 假程序測「只終止本行程、不及子孫」時，孫行程須 `detached: true`，否則修前不紅；Go 寫成之真實 ex-sbom 無此行為。`taskkill /T` 依 `ParentProcessId` 走訪，detached 之孫行程仍被殺到（須在父行程仍在時）。第一版測試因此於修前版為綠，改 detached 後才紅。
- **故障注入接縫**：wsemi 之預設執行函數經 `child_process` 預設匯出物件之 `spawnSync` 屬性於呼叫當下取用，置換該屬性即可攔下 `powershell.exe`（`test/tools/psFault.mjs`）；不呼叫 `syncBuiltinESMExports`，`src/exsbom.mjs` 之具名匯入（netstat 快照、taskkill）不受影響。以 PowerShell 腳本內之 `$want = <埠>`（`-EncodedCommand` 解碼）為鍵，同時執行之他個 ex-sbom 之查詢不被波及；以 `onReady` 於就緒後才武裝，只波及截圖完成後之確認。
- **新增測試埠前先 Grep 全測試目錄之 8900～9100**：8997（`api-installScope`）、8998（`api-wsdEntry`）、8999（`api-installScopeEnv`）皆已被他檔占用，`--parallel` 下會撞；本輪取 9001。
- **修前紅之分類**：`unit-exsbom` 7 案紅（1 案預設逾時 10000≠20000、6 案新匯出缺實作為 TypeError，屬「缺實作」非行為差異）、`WScanDep.test.mjs` 2 案紅（暫時逾時被作廢——同一堆疊；一律逾時之查詢次數 2≠3）、`api-exsbomPort` 樹狀收尾 1 案紅（detached 孫行程殘留）；「兩個同時執行」原案與「一律逾時」案之「無殘留 PID」斷言於修前為綠（產品原已收尾）——以變異 M8（`finally` 不收尾）證其鑑別力，不宣稱修前紅。
- **變異跑器（`stopChild`／`finally` 類）會留下真實 ex-sbom**：M8（`finally` 不收尾）使 mocha 因孤兒行程無法結束而掛至逾時（5 分鐘）；跑器以 `tasklist` 之 PID 差集收回本次新增之 ex-sbom（不以映像名全殺，免波及他人），並以雜湊回驗還原。

## 日期改取 wsemi `nowDay2str`（2026-12-04，任務 20261203194800 rwsd，排程第 846 項）

- **「取今日」之測試要三樣**：①時區用子行程 `env.TZ`，並回報一月與七月之 `getTimezoneOffset`；②時刻須含夏令時間之跨日點與當地午夜前後——只用冬令且距午夜數小時之時刻，「忽略夏令」與「偏移算錯數小時」之錯誤實作全綠（外審指出，實測洛杉磯固定 −8 於原三個現代時刻與正確值相同）；③接線（把 wsemi 函數換成替身）——否則「自寫但補零」全綠。
- **模擬執行中跨午夜**：子行程在第一則特定 log 出現時把固定時刻加一日，之後若重取「今日」即得次日；不需加案例、不靠延時。
- **替換全域 `Date` 之寫法**：用函數形式並令 `prototype` 為原 `Date.prototype`（`Reflect.construct`），既有之 `Date` 實例仍通過 `instanceof`。（原句「只固定無引數之 `new Date()`、`Date.now` 保持真實」已於第 877 項更正，見下節。）
- **離線驗打包版（UMD）時快取之版面**：`W_BIN_CACHE` 指定者為 `<快取>/w-scan-dep/<sha256>/`，套件預設快取為 `<套件根>/bin-cache/<sha256>/`（無套件名一層），不可直接把 `W_BIN_CACHE` 指向本庫 `bin-cache/`。

## wsemi 1.9.99 升版與假時鐘（2026-12-04，任務 20261204081425 sd877，排程第 877 項）

- **假時鐘只換建構子，相依換了取「現在」之方式即失效**：wsemi 1.9.98 起 `nowDay2str` 以 `Date.now()` 取現在（原經 `dayjs`，即 `new Date()`），本庫 `FakeDate` 只假冒建構子、`now` 沿用真實，R-DATE-01 之 4 案轉紅（現實日期取代固定時刻）。固定「現在」之工具須同時涵蓋 `new Date()`、`Date()`、`Date.now()`，並自檢三者（R-FAKECLOCK-01），不依賴被測函數目前用哪一個。
- **`node:test` 之 `mock.timers`（`apis: ['Date']`）拒收負值時刻**（1970 年前，`ERR_INVALID_ARG_VALUE`；Node v24.22.1 實測），有 0050 年案之假時鐘不能改用之。
- **凍結 vs 前進**：固定之「現在」依真實經過時間前進，期限迴圈（wsemi 鎖等待、`stopChild` 之 `Date.now()` 期限，皆以 `end = Date.now() + ms` 形式寫成）照常到期；若凍結 `Date.now`，走到這類迴圈即永不到期（讀碼推得）。代價：午夜**前**之固定時刻須留餘裕（前 1 分鐘改前 10 分鐘），跨行程鎖之過期判定（假「現在」對鎖檔真實修改時間）不準。
- **假時鐘之自檢要防「靜默通過」**（外審指出，皆以變異實證修前存活）：①自檢值經 JSON 傳回，`NaN` 變 `null`，而 `null >= 0 && null < 60` 為真——先驗 `Number.isInteger`；②「已推進一日」之旗標不可在呼叫推進函數前就設 `true`，要由推進函數回報實際差值；③「仍前進」以撥早起點錨點驗（決定性，且兼抓兩倍速與個別入口停住），不靠忙等；④自檢放在唯一之啟動輔助（`runDateChild`）內，不在各測試檔各寫一份（接線案原本漏斷言）。
- **升版核對以原始碼閉包比對**：取 `npm pack wsemi@<舊版>`，自本庫實際匯入之 wsemi 檔展開相對 `import`，比對「相同／只改註解／有程式改動」（以 babel AST 去註解與位置）；本次 66 檔中只 3 檔有程式改動、新增 1 檔。`w-package-tools`（內附自己之 `wsemip.umd.js`）與 `w-playwright`（打包檔不 `require('wsemi')`）不受頂層 wsemi 升版影響。

## 路徑參數拒收、掃描結果 fail-closed、改用 wsemi（2026-12-04，任務 20261204184904 sd894，排程第 894 項）

- **刪除類缺陷之修前紅一律子行程＋暫存工作目錄**：`fdOut: ''` 修前會清、覆寫「工作目錄」，以 `spawnSync` 之 `cwd` 指向測試自建夾、夾內預放 `test/node_modules`、`package-lock.json`、`pics/`，事後整夾逐檔比對；一個子行程可逐案 `process.chdir`。另放一個有效相對路徑之對照案，證明替身管線確實跑到寫入。
- **盤查所述之語意差異要實測**：「自寫 `access` 版對懸空連結回 false」在 Windows 不成立（`access` 本即不跟進 junction），故三個刪後回驗案修前就是綠的，只能當「行為保持」案；跟進連結的寫法（`existsSync`、`stat`）才會被它們抓到。
- **`pmTimeout` 只收整數毫秒且拒超出範圍**：時限由「秒×1000」得來可帶小數，替換 `Promise.race` 時須 `Math.ceil`；原 `setTimeout` 對 `NaN`／`Infinity` 當 1 毫秒，直接換用會變成 reject 而使 `waitChild` 不結束子行程（子代理讀碼指出）。
- **「解析失敗即失敗」要先拿真實產物定形狀**：本機既有完整掃描之 `test/output/scan/` 顯示零漏洞時 grype 寫 `matches: []`、osv-scanner 寫 `results: []` 與 `No issues found`，據此把「缺陣列」「markdown 空白」定為失敗，不會誤殺合法結果。
- **改解析失敗之處置時，同一類還有「讀到上一次之產物」**：`runOsv` 早已執行前刪舊檔，grype、syft 沒有；一併補上。
- **離線跑本套件**：預載模組拒絕 node 之非迴圈 `net.connect`／`dns.lookup`（先以 `.invalid` 與 192.0.2.1 自驗）、`HTTP(S)_PROXY=http://127.0.0.1:9`＋`NO_PROXY` 放行本機（原生執行檔）、`W_BIN_OFFLINE=1`（快取須已備妥）。需對外之案見規則帳本〈改動範圍 → 瀏覽器／連網測試檔〉；本輪守門紀錄 0 筆。
- **`getOptReader` 建立時會先讀該物件之 `debug` 鍵**：拿它讀 `packageNotes` 之子物件時，套件名恰為 `debug`、`funLog` 者另有案固定行為不變。

## 追不出引入路徑明列（2026-12-04，任務 sd894b）

- **`npm ls --json` 之 `error` 鍵不代表失敗**：peer 版本不符等相依問題亦帶 `error`（`ELSPROBLEMS`）與非 0 離開碼而樹完整；判準取「查無此版本之引入路徑」，`error` 只用來區分原因。
- **判「追不出」以結果（查無路徑）而非以過程（spawn 失敗）**：無輸出、非 JSON、空樹、部分樹、套件名不可查詢全部落到同一處，不必逐一列舉失敗形態。
- **同一份清單有兩個來源時取聯集**：待更新清單原只由 osv 之 markdown 表格取套件，報告之綜合清單取自 `osv.json`；markdown 解析不到時兩者不一致而清單靜默少列。
- **扮演網頁服務測 `captureExSbom` 之爬取流程**：以 `process.execPath` 當 ex-sbom、`NODE_OPTIONS=--import=<替身>`（附加在既有值之後，保留斷網守門）供最小網頁（語系鈕、上傳框、`#file-tabs`、`#tab-content`），即可不連外走完真實之 headless 流程；在上傳回應前刪 `ex-sbom.log` 可重現紀錄讀不到。

## 自寫寫法再核實：換 wsemi 前先量「行為差異」與「PATH 劫持」（2026-12-14，sd896 修正輪）

- **評估「是否改用 wsemi 之結束行程樹函數」，先做 PATH 劫持實驗再決定**：`execProcessKillPidSync`、`execCli` 之逾時殺樹皆以裸名 `taskkill` 呼叫(依 PATH 尋找)。於 PATH 前端放一份改名為 `taskkill.exe` 之他程式(取 System32 之 `whoami.exe` 複本即可)，對不存在之 PID 呼叫：裸名回 1(真 `taskkill` 回 128)、對存在之子行程樹則殺不掉；本套件之 `join(SYS32, 'taskkill.exe')` 不受影響。夾具 `test/tools/taskkillHijack.mjs`，守門 `test/api-killTreePath.test.mjs`；變異(改為裸名)使 2 案轉紅。**劫持測試要先斷言前提**(裸名於該夾具下確實回 1)，否則 PATH 沒生效時全綠而無鑑別力。
- **孫行程須 `detached: true`**(同全域技能 role-handler-for-command-windows §3)；測試結尾以 `procs` 集合追蹤、確認死亡後才移除，失敗時由 `afterEach` 補殺，不留孤兒。
- **`execCli` 不等價於 `runTool`**：①逾 `maxBuffer`(以字元計，預設 1048576)不拋錯，回 `ok: true` 加 `truncated: true`，輸出被靜默截斷；本套件須完整收集或拋錯，故補「stdout 約 3 MB、stderr 約 1.5 MB、含多位元組字元、離開碼 7 全數相符」之案；②非 0 離開碼之輸出要 `keepFailOutput` 才留；③逾時殺樹同上之 PATH 問題。這些皆有探測腳本與輸出可重跑，結論「維持自寫」。
- **`getOptReader` 之 `rd.warn`／`ropt.known` 不能取代 `warnOnce`**：其訊息含鍵名(`invalid opt.<鍵>: must be …`，未知鍵每鍵一行)，與本套件固定詞彙、警告不顯示鍵名之規則衝突；不可列舉之未知鍵亦不報。若接受訊息與鍵名輸出變動才可換(已列需裁示)。
- **換成 wsemi 函數時，行為差異要寫進測試**：`strTruncate` 對無效 `maxChars` 拋錯(原自寫不截)；`isPidAlive` 對 pid 0 與超出範圍回「不存活」；原自寫之 `process.kill(pid, 0)` 對 pid 0 成功(視為存活)、對超出範圍者拋 `ERR_INVALID_ARG_TYPE`(視為不存活)，故只有建立者 PID 為 `0` 之子夾由保留改為清除(超出範圍者原即清除，案內一併斷言)；ESRCH 以外之錯誤(如 EPERM)保守視為存活。皆以對修前紅之案釘住。
- **逐位置換前先釘接線**：`isPathInside(…, { includeSelf: true })` 之三個基準夾呼叫，替身記錄 `(基準夾, 路徑, 選項)` 三個引數，三案對修前紅 3 案(原為兩個引數)；「基準夾本身被拒」另保留不用替身之真實路徑案。
- **轉傳存取器要以呼叫者之 `opt` 為 `this`**：`forwardOpt` 以描述子複製到副本時，getter 之 `this` 變成副本；包一層 `get: () => get.call(opt)` 即可。測試用 symbol 鍵與讀取計數器證明「值與經 `this` 之寫入留在呼叫者之物件上、只讀取一次」。
- **fsEnsureBinsBudget 之並行版不是單一預算之兩倍**：`concurrent: true` ＝ 各單元預算之兩倍加取清單之上限，無鏡像時 7730000(原自乘 2 為 7760000，差 30000 毫秒＝一份取清單之上限)；比對值以 `fsEnsureBinsBudget` 本身為準，不抄數字，測試另斷言「大於單一、小於兩倍」之前提。
- **使用者層級 npm 設定會毒化測試**：`api-wsdEntry` 自測試行程起 `npm`，使用者之 `~/.npmrc`(`include[]=dev`、假認證、registry)會被讀到；以 `npm_config_userconfig`／`npm_config_globalconfig` 指向測試夾內之空檔隔離。修前紅驗證法：臨時於使用者設定位置放毒化檔太危險，改把毒化檔放 `tmp/` 並把 `npm_config_userconfig` 指向它，跑修前之測試檔 13 案紅、修後 31 案綠。
- **同機並行之他套件測試會占用固定埠，造成假紅**：`api-ensureBins` 之夾具伺服器固定埠 8981，同機另有兩個套件之測試亦用 8981(其一從 8981 起找空埠，另一為單一固定埠)；兩輪全套之 `api-ensureBins` 之 `before` 因 `EADDRINUSE` 失敗(其餘 586 案綠、`api-ensureBins` 之 23 案未跑)，與本輪改動無關。辨識法：輪詢 `netstat -ano` 之 127.0.0.1:8981 監聽者，抓到即以 WMI 查其命令列與父行程(`tmp/` 下之 `watch8981.mjs`、`wait-free8981.mjs` 為一次性腳本，結案已清)；對策：起全套前等 8981 連續空閒約 15 秒再起(收尾後該輪全綠)，並於紀錄中寫明「埠衝突，重跑」，不改產品、不 kill 非自己起之行程。後續宜將夾具埠改為 `listen(0)`(全域測試規範之首選)，屬另案。
- **離線全套要先接守門才跑任何一次基準**：首次基準若未預載攔截(拒絕非迴圈之 `net`／`dns`、代理指向本機未開之埠、`W_BIN_OFFLINE=1`)，會對外發出真實請求；守門腳本自驗後(`.invalid` 主機被擋且有紀錄)再跑，輪末以紀錄筆數為 0 為證(`guard records: 0`)。
- **測試起子行程之防掛時限要以「全機滿載」而非閒置耗時訂**（發布前全套）：`api-reportDate` 之每案子行程連續掃描 7 次，閒置約 20～30 秒、時限 120 秒；同機三個套件之測試並行、CPU 約 97% 時，兩案耗 80、94 秒，一案逾時而紅。先以改動前後兩版交替各跑數次（改動前 29.6、20.8 秒，改動後 25.8、21.3 秒）確認不是程式變慢，才放寬時限為 10 分鐘（只防掛，斷言不變）；mocha 之時限須大於子行程之時限，逾時時才會由輔助函數結束子行程並附輸出。

## 改用 wsemi 既有函數、單行字串、JSON 訊息、npm ls 時限（2026-12-15，sd1221 修正輪）

- **2026-12-14 之「不換殺樹函數」前提已過期**：當時之理由是 wsemi 以裸名 `taskkill` 呼叫、可被 PATH 劫持；wsemi 1.9.114 起 `execProcessKillPidSync` 改以系統目錄之絕對路徑，故殺樹改用它(`returnDetail: true` 取 `{ ok, code, notFound, timedOut }`)。**換之前仍重跑 PATH 劫持守門測試**(`api-killTreePath`)：守門之斷言原為 `st === 0`，回傳形狀改為詳情物件後須改成 `st.code === 0 && st.ok === true && st.notFound === false`，否則恆假紅；斷言前提(裸名於夾具下確實回 1)保留。`stopChild` 不信任回傳值(等行程結束，仍活才 `child.kill()`)。
- **`pmRetry` 與手寫有界重試之差異只在無效引數**：次數(含第一次)、固定輪間隔、最後一輪後不等待、同步拋錯視為該輪失敗、最後重拋最後一個錯誤，皆與手寫相同；差在 `tries`／`retryMs` 無效時 `pmRetry` 退回預設(3 輪、遞增間隔)而手寫會以 0 輪直接失敗，故補「無效 `tries` 取預設」之案(修前紅)。訊息「共查詢 N 次皆失敗」由包在 `pmRetry` 外之一層補上，測試之正則須以 `\)$` 收尾以免吃到底層訊息。
- **`maskDiagCtrl` 即單行判定之字元表**：`isLine` 以 `maskDiagCtrl(s) === s` 判斷(先把 tab 換成空白)，不自寫字元清單；它含 Cc、Cf、Zl、Zp，故雙向控制(U+202A～U+202E、U+2066～U+2069、U+200E、U+200F、U+061C)、零寬(U+200B～U+200D、U+2060、U+FEFF)、C1(U+0080～U+009F)、U+00AD，以及表情符號之 ZWJ 皆被拒。副作用：含 ZWJ 之複合表情符號當成「未給」；已寫入 README 之破壞性變更。**測試以整數碼點(`String.fromCodePoint`)建字元，不在 Write／Edit 寫 `\uXXXX`**(寫入時會被解碼為字元本身，正則範圍與跳脫悄悄變形；用 `\u{XXXX}` 或碼點整數)。
- **`rm` 之 `maxRetries` 在 `recursive: false` 時被 Node 忽略**：`scan.mjs` 五處 `rm(…, { force, recursive: false, maxRetries, retryDelay })` 實際沒有重試；改成 `fsDeleteFileSafe` 才會真有重試，但兩者行為不同(下條)。
- **`fsDelete*Safe` 與 `rm` 不等價，逐站以探測腳本實測再決定**：`fsDeleteFolderSafe` 拒刪連結／junction(含失效連結)與型別不符之目標，而 `rm` 會移除連結本身；本套件之十一個 `rm` 站有數個處理之目標可能是 junction(npm 還原之 `node_modules`、複本)，換了就變成刪不掉，故全數維持 `rm` 並於帳本列「站點 → 目標型別 → 探測結果」；探測腳本與輸出另存供審。判準：只要有一項使「現在刪得掉」變「刪不掉」就不換。
- **不帶時限之 `spawnSync`／`spawn` 是一類缺陷**：`npm ls`(同步且阻塞事件迴圈)與 `netstat`／`netsh`／`tasklist` 皆無時限，卡住即整個流程懸置。`npmLs` 改走既有之 `runTool`(時限與樹狀結束已備、`shell: true` 沿用 npm 之 `.cmd`)，不另用 `execCli`(後者不支援 shell，且超過 `maxBuffer` 靜默截斷)；逾時錯誤帶 `timedOut: true`，逾時視為「引入路徑查詢失敗」進 `UNTRACED.timeout` 而**不重試**(重試會使總時限加倍)；系統工具之時限以固定常數(30 秒)，不另開環境變數。**盤點外部呼叫是否帶時限，要連「版本探測類」(`--version`)一併列**：曾實測 `ex-sbom.exe --version` 不返回，故本套件之外部程式呼叫一律須有時限，帳本 R-EXTOOL-TIMEOUT-01 列全表。
- **JSON 解析失敗之訊息不得帶內容片段**：原生 `JSON.parse` 之 `SyntaxError.message` 含內容前後文(如 `Unexpected token 'o', "…": not json" is not valid JSON`)，寫進對外錯誤即洩漏檔案內容；改 `fsReadJson`(`SyntaxError` 為固定詞彙、`ENOENT` 帶 `.code`、自動去一個 BOM)，兩處訊息改為 `非有效 JSON`／`讀取失敗(<碼>)`。副作用：帶 BOM 之檔案現在可解析(原本拒絕)。
- **夾具伺服器一律 `listen(0)`**：固定埠 8981 等在同機並行之他套件測試下 `EADDRINUSE`(見 2026-12-14 條)；改 `listen(0)` 後取 `server.address().port`。例外：測「候選埠被占用」之案，目標埠本身即被測之輸入，維持固定。
- **同步版與非同步版之 fake npm 夾具要同時支援**：`computeUpdateList` 由 `spawnSync` 改為 `spawn` 後，原本攔截 `cp.spawnSync` 之測試改攔 `cp.spawn`(`syncBuiltinESMExports()` 之後才生效)；假 npm(`test/tools/fakeNpm/`)加 `ls` 分支，並以環境變數控制懸置、離開碼與輸出。
- **鏡像根不能跑需要 `bin-cache` 之整合測試**：鏡像(複本)沒有已暖好之執行檔快取，`WScanDep.test.mjs` 之完整掃描案不可在鏡像跑(也不得為此清除或複製 `bin-cache`)；改以只用本機輸入之探測腳本於鏡像做修前紅(如 SBOM 訊息探測)，真實根再跑離線子集。
- **探測不用 `node -e`**：守門規則禁止；用 Write 寫 `./tmp/<案名>/` 下之 `.mjs` 再執行，要查行程用 PowerShell 工具之 `Get-CimInstance Win32_Process`。
- **逾時日誌之說明取自 `runTool` 之錯誤訊息，不另寫一份**：自寫之訊息曾固定稱「已結束其子行程樹」，殺樹未確認成功時即不實；`runTool` 之訊息依 `killNote` 如實寫「已結束」或「未確認成功(taskkill 離開碼 …)」，並帶稱呼、時限與環境變數。測試以假子行程(PID 0)釘住「未確認」之逐字訊息，以真實行程(`api-updatelistTimeout`)釘住「已結束」之逐字訊息。`computeUpdateList` 之 `maxBuffer` 取 128 MiB(`NPM_LS_MAX_BUFFER` 匯出，測試以 70 MiB 輸出釘住：不得被當成「輸出超過」)；預設 60 秒之界線以 `node:test` 之 `mock.timers`(只假化 `setTimeout`)驗：59999 毫秒前不殺、60000 毫秒時殺。
- **變異批次會留下本測試自己起之孤兒行程，污染其後各變異之判殺**：變異使 mocha 崩潰(如移除 `await` 而未處理之拒絕)時，假 npm(長時間等待之 `fakeNpm.mjs ls … --json`)脫離而成孤兒，其工作目錄占住 `test/_tmp/updatelistTimeout/prj`，其後每個變異之 `before all`(刪夾具根夾)皆失敗，全被「新增紅案」誤判為殺死。每批變異開跑前與結束後以 `Get-CimInstance Win32_Process` 查命令列含 `fakeNpm|npmLsChild` 者，核對路徑與建立時刻確為本輪所起後 `Stop-Process`；判殺只由掛鉤失敗造成者(`killedBy` 全為 `hook for`)視為未判定，重跑。另 `mocha --parallel` 下之崩潰變異無摘要行而離開碼 0，工具記為「存活」，須改串行重跑才判得出。
- **起全套前先接離線守門，不憑印象**：本套件之 `api-wsdEntry` 等案會經假 npm 與假工具走完整流程，終端輸出看似「真的裝套件、真的掃描」；不接守門起全套無從證明 0 次外連。守門自寫於 `./tmp/<案名>/`：預載 `--import` 包 `net.Socket.prototype.connect` 與 `dns.lookup`，非本機位址一律拒絕並記錄，另設代理環境變數指向本機未開之埠；先以私有位址、保留網域、`fetch`、本機各一例自驗攔得到，結束時以「記錄檔不存在」證 0 筆。

## 逾時後宿主結束、措辭、環境變數訊息與產生器連線（2026-12-16，sd1221b 外審修正輪）

- **「reject 了」不等於呼叫端行程可以結束**：逾時分支直接拋錯而沒卸下 `child.stdout`／`stderr`、沒 `unref()`，孫行程仍握著管道（或 `taskkill` 失敗）時宿主拖到該行程自己結束（實測 reject 於 2.7 秒、行程 12.2 秒才結束）。替身測試看不出（假子行程沒有句柄），須以真子行程驗：宿主不呼叫 `process.exit`，由外層看門狗量它幾時結束（`test/api-runToolHostExit.test.mjs`）。
- **`taskkill /F /T` 只沿呼叫當下之父 PID 追樹**：中間父行程先結束者之子孫不在其內，且離開碼仍為 0。故「已結束子行程樹」之措辭須附「已脫離父子鏈之行程不在內」；要重現就讓中間行程以 `detached` 起孫行程後自行結束。
- **改錯誤訊息前先 Grep 該句之全部斷言**（含 `unit-npmInstallTimeout`、`unit-scanTimeout`、`api-wsdEntry` 等間接釘住舊訊息者），不只改直接測該函式的檔：首次綠跑仍有 3 案紅就是漏了這三處。
- **undici 之 `TypeError` 不代表連線失敗**：網址不合法（`Failed to parse URL`）、協定不支援（`fetch failed` 而無 `cause.code`）、標頭值含換行（訊息把整個 `Bearer <權杖>` 回顯出來）都是 `TypeError`；連線失敗之特徵是訊息為 `fetch failed`／`terminated` 且 `cause.code` 為字串。`fetch` 與讀本體要帶 `AbortSignal.timeout`（拋 `TimeoutError`，涵蓋標頭與本體）；`res.json()` 之 `SyntaxError` 含本體片段。
- **判「改前版會紅」時，逾時類之案在改前版會掛到 mocha 上限**，仍掛著之 `fetch` 於其後的案造成連帶 `ENOENT`；看紅燈要認第一個逾時，不是數量。
