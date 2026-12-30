# 規則帳本:報告用語、日期與錯誤訊息

本檔為 `rulebook.md` 之分冊(2026-12-26 起,只搬移),總說明與〈分冊索引〉見該檔.內文之「本檔」「上節」「下表」等為拆分前之說法,所引之條號與節依〈分冊索引〉找到所在之檔.

## R-REPORT-TEXT-01 報告用語由呼叫端傳入(公開套件不得寫死使用端之系統名與現況)

來源:主控立案(排程第 330 項,任務 20261106102000 sd330);使用者 2026-11-06 裁定:公開 repo 不得含使用端之專案名、計畫名與業主字樣,要清除並守門.守門名單在主控私有處,不入本庫(本庫看不到名單).輸入檢測依 `dspec/輸入參數之檢測機制.md`(K1 種類由程式碼宣告、K3 非預期之 opt 視為未給、V4 opt 本身、V5 各鍵、V6 已移除之鍵、V7 未宣告之鍵、V9 不改寫、V11 每鍵讀一次、K9/V20 不回顯值).

### 規則(程式碼須長成什麼樣)

1. **預設文字中立**:`src/`(含 `config.mjs` 之 `PACKAGE_NOTES`、`report.mjs` 之固定句、註解與 JSDoc)、`README.md`、`test/`、`sgud/` 不得出現特定使用端系統/專案/計畫之名稱,也不得寫使用端之現況與規劃(目前使用之版本、升版規劃).預設套件說明只留通用事實(漏洞名稱、CVSS、觸發條件、情境、套件本身之現況).測試需要系統名時一律用中立假名「範例系統」,README 範例用「某系統」.
2. **`opt.systemName`**(S1 單行非空白字串;前後空白去除後使用;含換行、**Unicode 之 Cc／Cf／Zl／Zp 類字元〔判定即 wsemi `maskDiagCtrl`,不自寫字元清單;tab 除外〕**——含 C0／C1 控制字元、DEL、U+0085、U+2028、U+2029、雙向控制〔U+202A～U+202E、U+2066～U+2069、U+200E、U+200F、U+061C〕、零寬字元〔U+200B～U+200D、U+2060、U+FEFF〕、軟連字號 U+00AD〔2026-12-15 sd1221 起,原只拒 C0、DEL、U+0085、U+2028、U+2029〕——、非字串、包裝物件、空白者視為未給;`heading` 同;理由:系統名寫入報告與日誌,雙向控制與零寬字元可使顯示與實際內容不同;`isLine(v)` 為 `typeof v === 'string' && v.trim() !== '' && maskDiagCtrl(v.replaceAll('\t', ' ')) === v.replaceAll('\t', ' ')`,含零寬連字之 emoji 序列亦被拒):代入 `result.md`〈一、依賴套件掃描技術〉兩處——首句「進行{名}之依賴套件掃描」(`src/report.mjs:60`)與第 1 點「使用 syft 掃描{名}安裝依賴」(`:63`);未給時用中立說法「進行依賴套件掃描」「使用 syft 掃描已安裝之依賴」.
3. **`opt.packageNotes`**(O1 一般物件:套件名 → `{ heading?, body }`):與預設說明合併(`mergePackageNotes`,`src/scanOpt.mjs:103`)——套件名相同者覆寫(位置不變),不同者新增於預設說明之後;`body` 必給且為非空白字串(否則該筆忽略),`heading` 選給且為單行非空白字串(否則覆寫沿用預設標題、新增用「【套件名 套件說明】」);原樣輸出、不跳脫;不改動預設說明與呼叫端之物件;以 `__proto__`、`constructor` 為鍵不污染原型(結果物件原型為 null).被 osv-scanner、grype 或 ex-sbom 任一標注之套件才顯示(`src/report.mjs:149`).
4. **輸入檢測集中於 `parseWsdOpt`**(`src/scanOpt.mjs:140`),`WScanDep` 於路徑參數檢查(R-PATH-PARAM-01)後即呼叫(`src/WScanDep.mjs:169`,先於任何下載、讀 npm 設定與寫入);**opt 之讀取一律經 wsemi `getOptReader`**(R-OPT-READER-01):`opt` 為 `undefined`／`null` 視為未給;其他非一般物件(判定同 wsemi `isPlainObj`,見 R-PLAINOBJ-01——原型為 `Object.prototype` 或 `null`,含他 realm 之原生 `Object` 原型;不讀 `Symbol.toStringTag`;陣列、`Date`、`Map`、class 實例、函數、包裝物件、原型為其他物件者〔含原型為無原型之物件〕、已撤銷之 Proxy、`getPrototypeOf` 陷阱拋錯之 Proxy 皆否;模組命名空間、`arguments`、以 `Symbol.toStringTag` 偽稱他種類之一般物件皆是)**視為未給、全取預設,不報錯**(2026-12-02 起;原 reject `invalid opt: must be a plain object`);只讀自有屬性(含不可列舉者,不讀繼承之鍵,Proxy 之 `get` 陷阱不被諮詢);各鍵給了而非預期或讀取拋錯者視為未給、改用預設,不報錯;已移除之 `fdTools` 給了(非 `undefined`／`null`,或讀取拋錯)即拋 `invalid opt.fdTools: removed, use env W_BIN_CACHE (see README 外部執行檔)`(V6,先於任何警告;R-BIN-ENSURE-01 規則 7;`opt` 為非一般物件時其鍵一概不讀、不拒);其餘未宣告之鍵不讀其值、忽略;每鍵只讀一次;不改寫 `opt`.`parseWsdOpt` 除 `fdTools` 外對任何輸入不拋錯.
5. **`opt.debug === true`**(恰為布林 true,只取自有屬性;其他值視為 false)時,非預期或讀取拋錯之選項另警告:固定詞彙、不含傳入之值與鍵名;`systemName`、`packageNotes` 之警告由 `getOptReader` 輸出(同一 tag、同一鍵每行程一次,去重表與 wsemi 共用),`funLog` 本身、說明項(entry、heading)與未宣告之鍵由本檔輸出(同一則訊息之同一 `reason` 每行程一次;說明項本身、`body`、`heading` 讀取拋錯者 `reason` 為 `'unreadable'`,值非預期者為 `'invalid'`,2026-12-30 sd1820);`resetWarned()` 供測試重設兩者;出口為 `opt.funLog(msg, info)`(函數;拋錯與回傳 rejected promise 皆吞掉),否則 `console.warn`;`info` 為 `{ fn: 'w-scan-dep WScanDep', reason: 'invalid'|'unreadable'|'unknown', key: 選項名|'packageNotes'|'*' }`(2026-12-02 起;原 `{ fn: 'WScanDep', reason, key: 'opt.<選項>' }`);`funLog` 非函數或讀取拋錯時以 `console.warn` 警告該鍵;`debug` 非 true 時不讀 `funLog`.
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
- **報告輸出前之換行壓縮**:連續 3 個以上換行壓為 2 個、行尾空白之去除,只及於本套件自己組出之部分;說明內文(`body`)逐字輸出(2026-12-30 sd1820,原含說明內文).測試:`test/unit-reportOpt.test.mjs`「body 內之連續換行、首尾空白與換行原樣保留…」.
- **`業主` 一詞**(`src/report.mjs:46`「供業主查核」、README 與 `sgud/proc/process.md` 之說明)為通用角色詞,未改(改動會使「給與原本等價之選項時報告逐字相同」不成立);是否視為使用端字樣由主控裁定.
- 預設 xlsx 說明為既有行為(無條件稱被標注之 xlsx 為誤報),未改.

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
