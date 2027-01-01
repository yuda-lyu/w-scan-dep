# 累積經驗

本檔為執行工作時特有之累積經驗,留給後續之嘗試、執行與判斷,由agent自行編列、擴充與維護.過長時抽出舊者為`experience_<年月日>.md`,並於本檔註明何時抽出.

> 2026-10-29 自 `sgud/proc/process.md` 搬入 §3、§4、§5（節號與標題不變、只搬移）；其後為同日外部執行檔改造之新經驗。

較早之章節於 2026-12-26 抽出至下列各檔(只搬移,標題與內容不變;檔名之日期為所含最後一則之日期),需要時以項次或代號 Grep:

| 檔 | 內容 |
|---|---|
| `experience_20261113.md` | 2026-10-29 至 2026-11-13:外部執行檔改造;ex-sbom 相依循環、截圖失敗與 npm install 時限;掃描工具時限、替身卡住之工具與測試時序;埠之監聽者之身分確認改用 wsemi;掃描範圍限定 dependencies;範圍不受呼叫端 npm 設定影響;隔離安裝沿用呼叫端專案之倉庫設定;npm 包檢查依發布範圍原則改寫;報告用語由呼叫端傳入;截圖用瀏覽器改經 w-playwright |
| `experience_20261202.md` | 2026-11-25 至 2026-12-02:測試取得外部執行檔;測試端時限改取 wsemi fsEnsureBinsBudget、並;一般物件之判定改用 wsemi isPlainObj;opt 讀取改經 wsemi getOptReader |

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

## 重跑、呼叫當下定案、啟動失敗(2026-12-30,sd1820 外審修正輪)

- **替身要蓋到「多次呼叫」才看得出入口後才讀值之缺陷**:原測試工具以「每次呼叫包一層環境變數」執行,同時呼叫兩次時互相污染,看似被測碼有問題;改為整個 `describe` 前後各設一次.要驗「呼叫當下定案」,作法是呼叫後立即(同一同步段)改 `opt`、`process.env`、工作目錄,再等結果.
- **`copyFile` 會把唯讀屬性帶到複本**:Windows 上來源唯讀時第一次成功、第二次掃描才 `EPERM`,故只跑一次之測試看不到;以內容寫出(先 `rm` 再 `writeFile`)即無此問題.`rm(…, { force: true })` 可刪唯讀檔;對資料夾作非遞迴 `rm` 得 `ERR_FS_EISDIR`(正好用於「不是本套件所產生者不刪」);非遞迴時 `maxRetries` 無效,寫了只是誤導.
- **`spawn` 之失敗有三型**:同步拋錯(如 `UNKNOWN`)、稍後發 `error` 事件、管道為 `null`(句柄用盡時與 `error` 同時出現).只接 `error` 者在第三型會先於讀 `stdout` 時拋 `TypeError`,真正原因成為未捕捉例外.以替身子行程重現即可,不需耗盡真實句柄.
- **`{}` 作查表物件,`表[名稱]` 會讀到內建成員**:名為 `constructor`、`toString`、`__proto__` 之套件因此被當成已有說明而不列;盤點時讀與寫分開看,寫入 `__proto__` 為鍵者會改到原型而不留鍵.
- **「先檢查再下載」須先知道會下載到哪裡**:wsemi `fsEnsureBins` 沒有公開快取根之解析函數,本套件依同規則自算,並以測試逐案與實際取得位置比對(規則改了會紅);已提回饋 #38.
- **同名判重要不分大小寫**:Windows 檔案系統不分大小寫,`vuln-A.png` 與 `vuln-a.png` 是同一檔;淨化字元(`/` → `_`)也會使不同套件同名.
- **因環境而略過之案不算證據**:以真的符號連結驗「實際檔名」之案,在無建立連結權限之機器上只會 `skip`;改為替換 `fs.realpathSync.native`(wsemi `fsRealPath` 之底層),兩個分支都驗得到.
- **新舊兩版之對拍依序跑**:兩版同時跑時會選到同一段服務埠而互相換埠,耗時由十餘秒變成逾兩分鐘(結果仍相同).
- **逐列換行之檔混在同一套件**:`src/scan.mjs` 為 CRLF,其餘為 LF;以腳本批次改檔者須先偵測該檔之換行並保留.

## 一次取回相依樹、同一檔之判定、排隊次序(2027-01-02,sd2013 修正輪)

- **`npm ls <名稱>` 與 `npm ls --all` 之走訪相同,位置參數只裁輸出**(npm `lib/commands/ls.js`:廣度優先、去重方式不因過濾改變,命中節點之祖先全數保留),故同一套件版本之引入路徑在兩者相同;`problems`／`error` 欄則不同,判「為何追不出」仍須取自逐套件之查詢.以真 npm 於自建與隨機之相依樹新舊對拍(104 個葉節點逐值相同),並植錯確認對拍抓得到.
- **採不採用先量再說**:以本機既有之三種規模相依樹量輸出位元組、耗時與記憶體峰值(取回行程＋解析),再對照上限;量測表寫入帳本,不以「應該夠小」決定.
- **以 then-only 物件驗「不呼叫使用端回傳值之 then」時,自家以外之呼叫者也會呼叫它**:wsemi `getOptReader` 自己之警告輸出會對 `opt.funLog` 之回傳值呼叫 `then`,以「給錯型別之鍵」觸發警告即誤判為本套件呼叫;改以未知鍵觸發、使只有本套件之輸出路徑被走到.另 `pm2resolve` 把「有 `then` 之一般物件」當成功值交回,不會呼叫其 `then`.
- **`strCompareForVersion` 只比字串中第一個 `n.n.n`,忽略 prerelease**:`9.0.0-beta` 與 `9.0.0` 視為相等;說明文字只能寫「含三段版本號者依數值」,不得寫成依語意化版本排序.
- **「同一檔」之判定要同時考慮比不出來**:`fsIsSameFile` 於取不到實體位置時回 `null`,會刪除、覆寫之站點以 `whenUnknown: true` 當同一檔(拒絕).
- **先登記排隊、輪到時才等檢查結果**:把檢查的 promise 放進排隊之工作內(`queued = mutex(key, () => checked.then(...))`),排隊次序即呼叫次序,不因檢查快慢而插隊;不合格者輪到時不做任何事,立即之拒絕由回傳之 `checked.then(() => queued)` 給出.
