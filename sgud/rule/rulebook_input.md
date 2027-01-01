# 規則帳本:選項、參數與改用 wsemi

本檔為 `rulebook.md` 之分冊(2026-12-26 起,只搬移),總說明與〈分冊索引〉見該檔.內文之「本檔」「上節」「下表」等為拆分前之說法,所引之條號與節依〈分冊索引〉找到所在之檔.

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
| 行程是否存活 | `isPidAlive`(ESRCH 以外之錯誤保守視為存活) | `exsbom.mjs` `cleanStaleWork`(2026-12-14);子夾名稱之 PID 非 1～2147483647 者(`isPidAlive` 對其回 false)另於呼叫前判為無從判斷而保留(2027-01-02;原清除) |
| 行程清單(PID → 名稱) | `execProcessList({ useSync: true, timeout })`(拋錯即回空表) | `exsbom.mjs` `processNames`(2027-01-02;原自寫 `tasklist /FO CSV /NH`,兩者之名稱於本機 303 個行程逐一相同) |
| 讀 JSON 之失敗種類 | `fsReadJson` 之 `state`(`missing`／`corrupt`) | `install.mjs` `readJsonIfExists`、`exsbom.mjs` `captureExSbom`(2027-01-02) |
| 檔名大小寫折疊 | `foldFileName` | `WScanDep.mjs` `outKeyOf`(2027-01-02) |
| 是否同一檔 | `fsIsSameFile` | `WScanDep.mjs` `checkInputs`(R-PKGJSON-SAME-01)、`toolg/genBinManifest.mjs` 之直接執行判定(2027-01-02;原比對小寫路徑,經目錄連接點執行時判為被匯入而什麼都不做) |
| 呼叫使用端函數而不等結果 | `pm2resolve(fn)(…)` | `scanOpt.mjs` `warnOnce` 之 `funLog`(2027-01-02;回傳只有 `then` 之物件者不呼叫其 `then`) |
| markdown 行內程式碼、程式碼區塊 | `mdCode`、`mdCodeBlock` | `report.mjs`、`updatelist.mjs`(R-REPORT-CODE-01) |

刻意不換(2026-12-15 sd1221 重列;原①②③④已因 wsemi 1.9.114 起殺樹改用 `System32` 絕對路徑、`returnDetail`、`fsReadJson` 而改為「已換」,見上表):①`netstat`／`netsh` 之全表快照、保留埠查詢維持自寫之 `spawnSync`(wsemi 之 `execProcessPortPids`(`useSync: true`) 只查單一埠、無全表;已各加 30 秒時限,R-EXTOOL-TIMEOUT-01);②`runTool`(syft、grype、osv-scanner、`npm install` 以外之 `npm config list`、`npm ls`)不換 `execCli`:`execCli` 無 shell 選項(Windows 下 `npm` 為 `npm.cmd`,`runTool` 以 `shell: true` 起)、逾 `maxBuffer` 時回 `ok: true` 加 `truncated: true` 靜默截斷(本套件須完整收集輸出並於逾出時拋錯)、時限以毫秒傳入而本套件以環境變數之秒數設定並共用 `timeoutMsFromEnv`,且 `runTool` 之逾時訊息、樹狀結束與守門測試(R-NPM-TIMEOUT-01、R-SCAN-TIMEOUT-01、R-TREEKILL-PATH-01)已建立;`npm ls` 因此選 `runTool` 而非 `execCli`(`toolg` 之 tar 解壓無需 shell,選 `execCli`);③(2026-12-14 逐項核實)截斷、`layout` 之含自身內含判定已換(見上表);其餘維持自寫,理由與證據:`scanOpt.mjs` 之 `warnOnce`(`getOptReader` 之 `rd.warn` 訊息為 `invalid opt.<鍵>: must be …`、`ropt.known` 每個未知鍵一行且含鍵名,與本套件固定詞彙及不顯示鍵名之規則衝突;不可列舉之未知鍵亦不報)、`WScanDep.mjs` 之路徑參數檢查(訊息 `must be a non-empty string` 與 wsemi 之 `must be a non-blank string` 逐字不同)、`npmRegistry.mjs` 之 `cleanRegistryUrl`(wsemi `isHttpUrl` 較 `new URL` 嚴:拒 `http:host`、`http:/host`、反斜線、前後空白、`https:///x`,會改變合法輸入之處置).

### 刪除站點:`rm` 與 wsemi `fsDeleteFileSafe`／`fsDeleteFolderSafe` 逐站比對(2026-12-15 sd1221;結論:11 站全部維持 `rm`;2026-12-30 sd1820 增 2 站,同)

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
| `results.mjs` `clearPrevResults`(2026-12-30 sd1820;三個結果檔與 `pics`,R-RERUN-01) | 檔案與資料夾 | 檔案 `rm` force;`pics` recursive、force、`maxRetries: 5` | `rm`(`pics` 為連結時只刪連結,與他站同) |
| `install.mjs` `copyPackageJson` 寫新複本前先刪(2026-12-30 sd1820;R-READONLY-01) | 檔案 | `rm` force | `rm` |
| `npmRegistry.mjs` 重寫 `.npmrc` 前先刪 | 檔案 | `rm` force、`maxRetries: 5`(**非 recursive 時 `maxRetries` 被忽略**,實為無重試) | 維持 |
| `scan.mjs`:107、108(SBOM 舊檔)、126(`grype.json`)、144、145(osv 之 md、json) | 檔案 | `rm(p, { force: true })`,**無重試**;失敗即拋錯使整個掃描中止(fail-closed:舊結果不得被誤讀為本次) | 維持:改 `fsDeleteFileSafe` 可多得至多數次重試(防毒短暫占用),但拒收連結,屬行為變更;**不改**,列為可選之改進(見 `sgud/feedback/feedback.md`),待裁示 |

盤點指令:Grep `\brm\(` 於 `src/`(預期 13 處,如上表);Grep `fsDeleteFileSafe|fsDeleteFolderSafe` 於 `src/`(預期無)。

語意備註:Windows(Node v24.22.1 實測)之 `fs.access` 本即不跟進 junction,與 `fsExists` 同回「存在」;`fs.existsSync`／`stat` 才跟進.檔案符號連結本機無建立權限,未實測.
