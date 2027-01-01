# 規則帳本:掃描範圍、倉庫設定與結果

本檔為 `rulebook.md` 之分冊(2026-12-26 起,只搬移),總說明與〈分冊索引〉見該檔.內文之「本檔」「上節」「下表」等為拆分前之說法,所引之條號與節依〈分冊索引〉找到所在之檔.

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
| Grep `npm_config_` 於 `src/`(程式碼) | 只有 `src/install.mjs` 之 `NPM_DEV_OVERRIDE_ENV`(四項:include、production、dev、also);`spawn(\`npm install` 處帶 `env: npmInstallEnv(env)` | 已套(規則 7);新增 npm 子行程時同樣須經 `npmInstallEnv`／驗證 |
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
| Grep `readCallerRegistry`／`writeRegistryNpmrc` 於 `src/WScanDep.mjs` | 各一處,前者在 `mkdir(outDir)` 之前、後者在 `copyPackageJson` 之後與 `npmInstall` 之前 | 已套 |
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

1. `computeUpdateList` 對每個被標注之套件(已知案例 `PACKAGE_NOTES` 除外,以自有鍵判定,R-EXTKEY-01):查無任何引入路徑即記入 `untraced`(`{ name, version, ids, cvss, fixed, reason }`,依名稱、版本排序),不得 `continue` 而不記.
2. 原因為固定詞彙(`src/updatelist.mjs` `UNTRACED`),不帶 npm 之輸出:套件名含 npm 套件名以外之字元／`npm ls` 無有效輸出／回報錯誤且樹中查無／樹中查無.`error` 鍵本身不算失敗(`npm ls` 遇 peer 等相依問題亦帶 `error` 而樹完整);只在查無路徑時用以區分原因.
3. `待更新套件.md`:有 `untraced` 即寫〈無法追出引入路徑之套件〉一節(有待更新項目時為〈三〉,否則〈一〉),且不寫「本次無需連鎖更新之項目」;`result.json` 之 `updateList` 恆含 `untraced`.不 reject.
4. 被標注套件之全集為 osv markdown 表格、`osv.json`(markdown 未列者)、grype、ex-sbom 之聯集.
5. ex-sbom 之紀錄讀不到即拋(只作廢截圖,R-EXSBOM-FAIL-01 規則 1).

## R-UPDATELIST-02 追引入路徑先一次取回整棵相依樹

來源:排程第 1971 項所併之甲6(2027-01-02),前為 2026-12-29 外審一條(原裁定另案評估).採用條件:「一次取回於 1500 個套件之樹不逾 256 MB 且結果與逐套件者逐值相同才採用,否則維持現況並把數字寫入帳本」.

### 規則(程式碼須長成什麼樣)

1. 可查詢(名稱僅含 npm 套件名字元)之風險套件二個以上時,`computeUpdateList` 先跑一次 `npm ls --all --json`(`npmLsAll`),各套件之引入路徑於記憶體以 `findPaths` 追出;只有一個時不取整棵樹(逐套件查詢即一次).
2. 整棵樹取不到(逾時、無法啟動、輸出超過 `NPM_LS_MAX_BUFFER`、非 JSON)即寫一行日誌、改逐套件查詢;不列為追不出.
3. 整棵樹中查無者(含 npm 回錯誤物件)逐套件查詢,原因(`UNTRACED`)取自該查詢,**不取整棵樹之 `error`**(他處之相依問題亦使整棵樹帶 `error`).
4. 套件名不可查詢者即使整棵樹中有同名之鍵亦不追,照列為追不出(R-UPDATELIST-01 規則 2).

### 依據

- npm 之 `ls`(`lib/commands/ls.js`,本機 npm 隨附版):走訪(廣度優先、重複者只展開一次)與是否帶套件名無關,帶名者只是輸出時濾去與該名無關之節點;故查得者之路徑(含次序)與帶名查詢相同.
- 量測(Windows,本機既有相依樹,唯讀;2027-01-02):

| 相依樹 | 套件數 | `--all` 輸出位元組 | `--all` 耗時 | npm 行程峰值 | 解析與追路徑(耗時／行程峰值) | 逐套件平均耗時 | 抽樣葉套件路徑相同 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 小 | 49 | 7,852 | 1.8 秒 | 134 MB | —／75 MB | 2.0 秒 | 14／14 |
| 中 | 925 | 237,979 | 1.6 秒 | 136 MB | 11 毫秒／78 MB | 2.2 秒 | 13／13 |
| 大 | 1,712 | 531,034 | 1.3 秒 | 160 MB | 16 毫秒／80 MB | 1.3 秒 | 14／14 |

- 新舊 `computeUpdateList` 整個回傳值之對拍(真實 npm、自造樹:缺件、版本不合、多餘套件、peer、循環、重複引用、別名、scope、隨機樹)逐字相同.

盤點指令(可重跑):Grep `npm ls` 於 `src/updatelist.mjs`(預期兩個起行程處:`npmLsAll`、`npmLs`,皆經 `runTool` 帶 `NPM_LS_TIMEOUT_ENV` 時限與 `NPM_LS_MAX_BUFFER`).

測試:`test/unit-updatelist.test.mjs`〈一次取回整棵樹〉與「npm ls 逾時…」、`test/api-updatelistTimeout.test.mjs`(真實行程＋假 npm).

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
