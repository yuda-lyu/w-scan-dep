# 規則帳本:外部程式之時限與結束

本檔為 `rulebook.md` 之分冊(2026-12-26 起,只搬移),總說明與〈分冊索引〉見該檔.內文之「本檔」「上節」「下表」等為拆分前之說法,所引之條號與節依〈分冊索引〉找到所在之檔.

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
2. 時限為**單次執行**(osv-scanner 對 markdown 與 json 各跑一次,各自計時),由環境變數(秒,十進位正數〔可含小數、指數;不收 `0x10` 等進位寫法〕,換算後至少 1 毫秒、至多整 2147483 秒〔含小數者亦以此為限,與文件及訊息一致,2026-12-30 sd1820〕;與 `W_NPM_INSTALL_TIMEOUT` 同風格,共用 `timeoutMsFromEnv`)各自調整:`W_SYFT_TIMEOUT`(預設 3600)、`W_GRYPE_TIMEOUT`(預設 1800)、`W_OSV_SCANNER_TIMEOUT`(預設 600).值不合法時於任何下載與寫入前拋錯(`WScanDep` 開頭之 `scanTimeoutsMs()`,與 `npmInstallTimeoutMs()` 同處),不靜默改用預設;`WScanDep` 之 `opt` 不含時限選項(只有報告用語,R-REPORT-TEXT-01).`runSyft`/`runGrype`/`runOsv` 之末參數 `timeoutMs` 與 `runScan` 之 `timeouts` 供內部與測試傳入(未傳時讀該工具自己的環境變數,不讀他工具的).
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
| 同類(其餘外部指令無時限):Grep `spawnSync\(` 於 `src/` | 2026-12-15 sd1221 前:`updatelist.mjs` 之 `npm ls`、`exsbom.mjs` 之 netstat/netsh/tasklist/taskkill 皆無時限(原判「本機指令瞬間完成」而刻意不套);現:`npm ls` 改經 `runTool`、netstat/netsh/行程清單查詢各帶 30 秒、殺樹經 wsemi(帶 `timeout`) | **已套**(全集與處置見 R-EXTOOL-TIMEOUT-01) |

### 對應測試

| 項目 | 測試檔 | 說明 |
| --- | --- | --- |
| 逾時與樹狀結束(syft、grype 各一;osv-scanner 見下列 WScanDep 層) | `test/api-scanTimeout.test.mjs` | 替身 `test/tools/hangTool.mjs`(以 `node.exe` 加 `NODE_OPTIONS=--import` 扮演,連上 `hangRegistry`〔埠由作業系統配發,原固定 8988〕後永遠等待,另啟 detached 孫行程亦連線);時限 8 秒(須長於兩個 node 啟動並連線);斷言訊息全文、不早於時限、根與孫行程皆曾連線、其後連線全數關閉.osv-scanner 之第一個參數 `-L` 使 node.exe 於載入 preload 前即以離開碼 9 結束,替身無法接住,故不在本檔 |
| 各工具各用自己的環境變數 | 同上 | `W_SYFT_TIMEOUT` 不合法不影響 grype;`runScan` 以傳入之 `timeouts` 為準且 syft 逾時即中止、不啟動後續工具 |
| 預設與環境變數解析 | `test/unit-scanTimeout.test.mjs`、`test/unit-proc.test.mjs`(`timeoutMsFromEnv`、`fmtMs`、`within`) | 預設 3600/1800/600 秒且 ≥ 實測最大值 5 倍;環境變數名;非正數、非十進位數字(`0x10`)、不足 1 毫秒(`1e-7`)、超過 2147483 秒拋錯;`+5`、前後空白接受(wsemi `isenum`);`within` 之毫秒可為小數 |
| `runTool` 基本行為 | `test/unit-proc.test.mjs`〈runTool〉、〈waitChild, killNote〉 | 收集 stdout/stderr(多位元組字元逐位元組分段輸出仍完整)、非 0 離開碼不拋錯、傳入之 env、執行檔不存在、輸出超量、計時器於先解決時清除、時限邊界上自行結束(taskkill 128)不報逾時、`killNote` 措辭 |
| WScanDep 之串接 | `test/api-wsdEntry.test.mjs`「should stop with a timeout error naming <工具> from <變數> …」(syft、grype、osv-scanner 三案)、「should reject a syft, grype or osv-scanner time limit that is not a positive number…」 | 攔截 `spawn`,卡住之工具改啟動 `hangTool.mjs`(連上埠由作業系統配發之 `hangRegistry`,原固定 8989;時限 8 秒);逾時訊息、樹狀結束、後續工具未啟動、無 `result.json`;不合法值於取工具前拒絕;掃描工具之呼叫序列斷言為 `['npm','tool','tool','tool','tool','spawn']`(以 `spawnSync` 啟動者記為 `spawnSync`,序列不符即失敗) |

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

1. **不得有無時限之外部程式呼叫**:`spawn`／`spawnSync`／`execFile*` 一律帶時限;會再起子行程者(npm、cmd.exe 包裝)以非同步 `runTool`(樹狀結束),不用 `spawnSync` 之 `timeout`(只終止直接子行程且整段阻塞).系統指令(netstat、netsh,及行程清單查詢)為單一程式、無子行程樹,以 `spawnSync` 之 `timeout`(`SYS_TOOL_MS` 30 秒)為限.
2. **`npm ls`**:`src/updatelist.mjs` 之 `npmLs` 經 `src/proc.mjs` 之 `runTool('npm ls <名> --json', [], { label: 'npm ls', timeoutMs, envName: 'W_NPM_LS_TIMEOUT', cwd, shell: true, maxBuffer })`(非同步)。**為何選 `runTool` 而非 wsemi `execCli`**:同套件 `npm config list --json` 已用 `runTool` 且 `shell: true`(Windows 之 `npm` 為 `npm.cmd`,`execCli` 無 shell 選項);`runTool` 已有環境變數(秒)之時限約定、`taskkill` 樹狀結束與逾時訊息及其守門測試(R-TREEKILL-PATH-01);`execCli` 逾 `maxBuffer` 回 `ok: true` 加 `truncated: true`(靜默截斷)而不拋。時限單次(每個被標注之套件各一次),預設 60 秒(`W_NPM_LS_TIMEOUT`,正數秒、至多 2147483,值不合法於任何下載與寫入前拋錯,與 `W_NPM_CONFIG_TIMEOUT` 同寫法);逾時結束整個子行程樹,**該套件列入〈無法追出引入路徑之套件〉**(`UNTRACED.timeout` 固定詞彙 `npm ls 逾時未完成（可設環境變數 W_NPM_LS_TIMEOUT 調整時限）`),日誌兩行(runTool 之逾時訊息一行、追不出引入路徑一行),**不重試**(其他失敗重試至多 2 次),不使整個掃描中止(R-UPDATELIST-01:不以「無事」呈現);命令注入之防護(套件名只收 `/^[@a-z0-9._/-]+$/i`,否則不執行 `npm ls` 並列入無法追出者)不放寬;日誌內之 stderr 片段(超過 120 個 code point 者截斷並接 `...`,最長 123)先經 wsemi `maskDiagText(…, [], { oneline: true, maxLen: 120 })`.`computeUpdateList` 為 async(呼叫端 `await`,結果順序不變:依被標注套件之順序逐一查詢).
3. **系統指令**:netstat(`listeningPorts`)、netsh(`excludedPorts`,ipv4／ipv6 各一次)各帶 `timeout: SYS_TOOL_MS`;行程清單(`processNames`)經 wsemi `execProcessList({ useSync: true, timeout: SYS_TOOL_MS })`(2027-01-02 起,原 tasklist),查詢失敗或逾時回空表.逾時之處置見 R-EXSBOM-PORT-01 規則 6(netstat fail-closed 拋錯、netsh 略過該族).**凡以 `spawnSync` 取系統指令輸出者,先判 `r.error` 與 `r.status`,不解析失敗或逾時前之部分輸出**.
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
| `updatelist.mjs` `npmLsAll` → `runTool` | `npm ls --all --json` | 同上(單次) | 2027-01-02(R-UPDATELIST-02);逾時即改逐套件查詢 |
| `exsbom.mjs` `launchOnce` | ex-sbom 常駐服務(`spawn`,非一次性指令) | 就緒期限 `READY_MS` 90 秒(每次嘗試),結束時 `stopChild`(殺樹 15 秒、`waitExit` 5＋5 秒) | 本套件不呼叫 `ex-sbom.exe --version` 之類一次性指令;版本取自 `bin/manifest.json`(`toolVersions.mjs` 讀檔),故無「不返回」之站點 |
| `exsbom.mjs` `portListeners` → wsemi `execProcessPortPids`(`useSync: true`) | netstat、powershell(`Get-NetTCPConnection`) | `QUERY_TIMEOUT_MS` 20 秒(每個子指令);`ownsPortRetry` 至多 3 輪 | R-EXSBOM-PORT-01 |
| `exsbom.mjs` `stopChild`、`proc.mjs` `killTree` → wsemi `execProcessKillPid`(`useSync: true`) | taskkill | `timeout`(15 秒) | R-TREEKILL-PATH-01 |
| `exsbom.mjs` `listeningPorts` | netstat | `SYS_TOOL_MS` 30 秒 | **2026-12-15 新增** |
| `exsbom.mjs` `excludedPorts` | netsh(×2) | `SYS_TOOL_MS` 30 秒 | **2026-12-15 新增** |
| `exsbom.mjs` `processNames` | 行程清單查詢(wsemi `execProcessList`;2027-01-02 起,原 tasklist) | `SYS_TOOL_MS` 30 秒 | **2026-12-15 新增時限** |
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

## R-NOTWIN-01 非 Windows 之拒絕(2026-12-23)

- **規則**:本套件之執行檔皆為 Windows 版;實際執行之入口於取得執行檔(下載)、刪除、寫檔之前檢查 `process.platform`,非 `win32` 即以固定訊息 `operating system is not windows` 拒絕(與 w-ffmpeg、w-html2docx 相同).`import` 不拋錯;`ensureBins`(預先取得執行檔)不受限,供於他機備妥離線鏡像;無效參數之訊息優先.
- **站點**(全集):`src/WScanDep.mjs` 之主函數.
- **why**:於 Linux 安裝本套件而未用到該功能者不受影響;用到時若不檢查,會先下載 Windows 執行檔再以系統錯誤(`spawn EACCES`)失敗,看不出原因.
- **盤點**:`git grep -nE "ensureBins\(|ensureTools\(" -- src`,每個會接著執行該檔之呼叫端,其前須有平台檢查.
- **測試**:`test/unit-notWindows.test.mjs`(改寫 `process.platform`、離線且空快取;拿掉檢查即轉紅).
