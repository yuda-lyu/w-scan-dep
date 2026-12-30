// WScanDep 第三參數 opt 之讀取與檢測,以及報告用語(系統名、套件說明)之整理。
// 規格:dspec〈輸入參數之檢測機制〉§4 V4(使用者 2026-11-30 裁示丙)——opt 一律經 wsemi getOptReader 讀:undefined/null 視為未給;
// 須為一般物件(判定同 wsemi isPlainObj),只讀其自有屬性、每鍵只取一次(快照,不經 get 陷阱);讀取拋錯與非預期之值視為未給、改用預設(K3、V5、V11)。
// 本函數之鍵皆為一般之鍵(報告用語與警告出口;無安全、資料口徑或寫入目標之鍵,輸出資料夾 fdOut 為必須參數而非 opt),故不用 rd.strict:
// opt 給了而非一般物件或判型即拋錯時視為未給、全取預設,不報錯(V4 丙;2026-12-02 第 795 項起,原為 reject)。
// 已移除之 opt.fdTools(V6,原則 14 不留相容):給了(非 undefined、null)或讀取拋錯即 reject,訊息指出改用之鍵;經 getOptReader 讀(只讀自有屬性、一次),
// 故 opt 非一般物件時其上之 fdTools 與其他鍵同樣不被讀取。其餘未宣告之鍵不讀其值、忽略(V7);不改寫呼叫端之 opt(V9)。
// opt.debug 恰為 true 時,非預期之選項另警告(K3:固定詞彙、不含傳入之值、同一鍵或同一原因每行程一次)。
// 報告用語由呼叫端傳入(公開套件之預設文字不得寫死特定系統之名稱與現況):
//   opt.systemName   報告內文中的系統名(單行非空白字串,不含控制字元〔tab 除外〕與雙向、零寬等格式字元〔集合同 wsemi maskDiagCtrl〕);未給或非預期則用中立說法(不提任何系統名)
//   opt.packageNotes 套件說明(物件:套件名 → { heading?, body }),新增或覆寫預設說明
//   opt.debug        true 時,非預期之選項另輸出警告(固定詞彙,不含傳入之值)
//   opt.funLog       警告出口(函數);未給則 console.warn
// 本檔不由 WScanDep.mjs 以外匯出(WScanDep.mjs 僅 default 匯出)。
// 一般物件之判定(dspec 表 O1、§4 V4 之單一判定):opt 本身由 getOptReader 判定(同 isPlainObj),opt.packageNotes 與其各 entry 以 wsemi isPlainObj 判定——
// 原型為 Object.prototype 或 null(含他 realm 之原生 Object 原型),不讀 Symbol.toStringTag、不呼叫存取器,判型拋錯(已撤銷之 Proxy)為否。

import getOptReader from 'wsemi/src/getOptReader.mjs'
import isPlainObj from 'wsemi/src/isPlainObj.mjs'
import maskDiagCtrl from 'wsemi/src/maskDiagCtrl.mjs'
import setOwnKey from 'wsemi/src/setOwnKey.mjs'

const TAG = 'w-scan-dep WScanDep'
const KNOWN_KEYS = ['systemName', 'packageNotes', 'debug', 'funLog']
const REMOVED_FDTOOLS = 'invalid opt.fdTools: removed, use env W_BIN_CACHE (see README 外部執行檔)'

// 單一鍵之「必須為某種類、改用預設」由 getOptReader 之 rd 警告(systemName、packageNotes);下列四則為本檔自行輸出(funLog 本身、packageNotes 之子項、整份 opt 之未宣告鍵)
const MSG = {
    funLog: `[${TAG}] invalid opt.funLog: must be a function, using console.warn`,
    entry: `[${TAG}] invalid opt.packageNotes entry: must be a plain object with a non-blank string body (heading optional), entry ignored`,
    heading: `[${TAG}] invalid opt.packageNotes entry heading: must be a single-line non-blank string, using default heading`,
    unknown: `[${TAG}] unknown opt keys ignored (known: ${KNOWN_KEYS.join(', ')})`,
}

// 本檔自行輸出之警告:每行程每原因一次(getOptReader 之警告另有其去重表,同一 tag、同一鍵每行程一次)
const warned = new Set()

// 重設已警告之紀錄(供測試):本檔與 getOptReader 兩者
export function resetWarned() {
    warned.clear()
    getOptReader.resetWarned()
}

// 單行非空白字串(原始字串;包裝物件、含換行或控制字元者無效)。無效字元之集合不自行列舉,取 wsemi maskDiagCtrl 之判定(單一實作,與 log 之遮蔽同一規則):
// Unicode 類別 Cc(C0 控制字元〔\r \n 等〕、DEL、C1 控制字元 U+0080~U+009F)、Cf(格式字元:雙向覆寫與隔離 U+202A~U+202E 與 U+2066~U+2069、U+200E、U+200F、U+061C、
// 零寬字元 U+200B~U+200D 與 U+2060、BOM U+FEFF、軟連字號 U+00AD 等)、Zl(U+2028)、Zp(U+2029);tab(U+0009)屬 Cc 但放行,故比對前先換成空白。
// 系統名會寫入報告與日誌,雙向與零寬字元可使文字之顯示與實際內容不同,故一併拒收。
// 因取 Cf 全類,會連帶拒收文字中之軟連字號與合字用之零寬連接字(如表情符號序列之 U+200D);系統名限單行純文字,不受影響之使用面大於此代價
function isLine(v) {
    if (typeof v !== 'string' || v.trim() === '') return false
    const s = v.replaceAll('\t', ' ')
    return maskDiagCtrl(s) === s
}

// 系統名:有效則去前後空白後回傳,否則回空字串(=中立說法)
export function resolveSystemName(v) {
    return isLine(v) ? v.trim() : ''
}

// 讀取器 rd 之鍵 k 不可用之原因:讀取拋錯為 'unreadable',其餘(值非預期)為 'invalid'
const whyOf = (rd, k) => (rd.status(k) === 'unreadable' ? 'unreadable' : 'invalid')

// 整理一筆套件說明(rd 之鍵 k):body 為非空白字串才有效;heading 非預期則不帶(由呼叫端用預設 heading)。
// 回 { entry, badHeading } 或 { badEntry };badEntry、badHeading 為原因('invalid'、'unreadable'),無則 null
function normEntry(rdNotes, k) {
    const raw = rdNotes.read(k)
    // 鍵只讀自有屬性、每鍵一次、讀取拋錯視為未給(同 opt 各鍵: wsemi getOptReader 之 rd.read)
    const rd = getOptReader(TAG, raw)
    if (rd.opt === 'unreadable') return { badEntry: 'unreadable' }
    if (!isPlainObj(raw)) return { badEntry: whyOf(rdNotes, k) }
    const body = rd.read('body')
    if (typeof body !== 'string' || body.trim() === '') return { badEntry: whyOf(rd, 'body') }
    const heading = rd.read('heading')
    if (isLine(heading)) return { entry: { heading, body }, badHeading: null }
    return { entry: { body }, badHeading: rd.status('heading') === 'absent' ? null : whyOf(rd, 'heading') }
}

// 整理呼叫端之套件說明:回 { notes: 新物件(原型 null,鍵為套件名,值為 { heading?, body }), badEntry, badHeading, bad };
// badEntry、badHeading 為出現過之原因(Set:'invalid'、'unreadable')
function normNotes(custom) {
    const out = Object.create(null)
    const r = { notes: out, badEntry: new Set(), badHeading: new Set(), bad: false }
    if (custom === undefined || custom === null) return r
    if (!isPlainObj(custom)) {
        r.bad = true
        return r
    }
    let keys
    try {
        keys = Object.keys(custom)
    }
    catch {
        r.bad = true
        return r
    }
    const rd = getOptReader(TAG, custom)
    for (const k of keys) {
        const ne = normEntry(rd, k)
        if (ne.badEntry) {
            r.badEntry.add(ne.badEntry)
            continue
        }
        if (ne.badHeading) r.badHeading.add(ne.badHeading)
        setOwnKey(out, k, ne.entry) // 套件名為 '__proto__' 者亦為一般鍵
    }
    return r
}

// 預設說明與呼叫端說明合併:回 Map(套件名 → { heading, body })。
// 預設之順序在前(被覆寫者位置不變),新增者依給定順序接於其後;呼叫端說明未給 heading 者,沿用預設 heading,無預設則「【套件名 套件說明】」。不改動 defaults 與 custom。
export function mergePackageNotes(defaults, custom) {
    const m = new Map()
    for (const [k, v] of Object.entries(defaults)) m.set(k, { heading: v.heading, body: v.body })
    const { notes } = normNotes(custom)
    for (const k of Object.keys(notes)) {
        const e = notes[k]
        const heading = e.heading !== undefined ? e.heading : (m.has(k) ? m.get(k).heading : `【${k} 套件說明】`)
        m.set(k, { heading, body: e.body })
    }
    return m
}

// 本檔自行輸出之警告:同一 id 每行程一次;出口為 funLog(msg, info)(函數),否則 console.warn
function warnOnce(id, msg, info, funLog) {
    if (warned.has(id)) return
    warned.add(id)
    try {
        if (typeof funLog === 'function') {
            const r = funLog(msg, info)
            // 回傳 thenable(如 async 函數)時,其 rejection 一律忽略,否則成為 unhandledRejection 而使行程崩潰
            if (r !== null && r !== undefined && typeof r.then === 'function') r.then(undefined, () => {})
        }
        else {
            console.warn(msg)
        }
    }
    catch {
        // 出口拋錯一律忽略
    }
}

/**
 * 讀取並檢測 WScanDep 之 opt,回傳整理後之報告用語。本函數無嚴格鍵(V4 丙):opt 非一般物件或不可讀時視為未給,各鍵非預期時改用預設,皆不拋錯;
 * 唯一之拋錯為已移除之 opt.fdTools(V6)給了(非 undefined、null)或讀取拋錯,拋 REMOVED_FDTOOLS(先於任何警告)。
 * @param {*} opt 呼叫端之 opt(不被改寫;只讀其自有屬性,每鍵只取一次;其餘未宣告之鍵不讀其值)
 * @returns {{ systemName: String, packageNotes: Object }} systemName 為空字串表示未給(中立說法);packageNotes 為只含有效 entry 之新物件(原型 null)
 */
export function parseWsdOpt(opt) {
    // 於此讀 opt.debug(恰為 true 才啟用),debug 時才讀 opt.funLog;opt 非一般物件或不可讀時各鍵皆為未給、rd.debug 為 false
    const rd = getOptReader(TAG, opt)

    // 已移除之鍵 opt.fdTools(V6):經 rd 讀(只讀自有屬性、一次),給了(非 undefined、null)或讀取拋錯(V11)即拒,先於任何警告;opt 非一般物件時 rd 皆為未給,不拒
    if (rd.status('fdTools') !== 'absent') throw new Error(REMOVED_FDTOOLS)

    const funLog = rd.funLog
    // 同一則訊息、同一原因每行程一次
    const warn = (id, key, reason = 'invalid') => {
        if (rd.debug) warnOnce(`${id}|${reason}`, MSG[id], { fn: TAG, reason, key }, funLog)
    }

    // funLog 給了而非函數(或讀取拋錯):警告該鍵,警告改走 console.warn(debug 時 funLog 已於 getOptReader 內讀過,rd.status 不重讀;debug 非 true 時不呼叫,funLog 不被讀取)
    if (rd.debug && funLog === null && rd.status('funLog') !== 'absent') warn('funLog', 'funLog')

    // systemName(S1 單行非空白字串):非預期或讀取拋錯則取預設 ''(中立說法),debug 時由 getOptReader 警告
    const systemName = resolveSystemName(rd('systemName', '', isLine, 'a single-line non-blank string', '(neutral wording)'))

    // packageNotes(O1 一般物件):於 check 內整理並保留其結果(檢測之值即使用之值);非一般物件、列鍵拋錯或讀取拋錯則只用預設說明,debug 時由 getOptReader 警告
    let nn = null
    const checkNotes = (v) => {
        const r = normNotes(v)
        if (r.bad) return false
        nn = r
        return true
    }
    rd('packageNotes', null, checkNotes, 'a plain object', 'notes only')
    if (nn === null) nn = normNotes(undefined)
    for (const why of nn.badEntry) warn('entry', 'packageNotes', why)
    for (const why of nn.badHeading) warn('heading', 'packageNotes', why)

    // 未宣告之鍵:不讀其值;debug 時以 Reflect.ownKeys 只列自有之字串鍵名(不取描述子、不呼叫存取器)提示一次,不含鍵名(本函數不轉傳 opt)。
    // 已移除之 fdTools(此處只可能為 undefined、null,給了已於上拒絕)為宣告過之鍵,不算未宣告
    if (rd.debug) {
        let keys = []
        try {
            keys = Reflect.ownKeys(opt)
        }
        catch {
            keys = []
        }
        if (keys.some((k) => typeof k === 'string' && k !== 'fdTools' && !KNOWN_KEYS.includes(k))) warn('unknown', '*', 'unknown')
    }

    return { systemName, packageNotes: nn.notes }
}
