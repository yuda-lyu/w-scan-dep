import assert from 'assert'
import vm from 'vm'
import { parseWsdOpt, resetWarned } from '../src/scanOpt.mjs'
import * as moduleNs from './tools/reportFixture.mjs'


//2026-11-06 sd330: WScanDep 第三參數 opt(systemName、packageNotes、debug、funLog)之檢測
//2026-12-02 sd795(第 795 項): opt 改經 wsemi getOptReader 讀取; 本函數之鍵皆為一般之鍵(無 K3 例外之嚴格鍵), 故非一般物件之 opt 視為未給(V4 丙); 已移除之 fdTools 給了仍拒(V6, 經 getOptReader 讀)
//規格: dspec〈輸入參數之檢測機制〉§4 V4(opt 本身: undefined/null 視為未給; 須為一般物件, 只讀其自有屬性、每鍵只取一次; 非一般物件或判型即拋錯者, 一般之鍵全取預設、不報錯)、
//V5/K3(各鍵給了而非預期者視為未給、改用預設, 不報錯)、V6(已移除之鍵 fdTools 給了即無效)、V7(其餘未宣告之鍵忽略且不讀其值)、V9(不改寫呼叫端之 opt)、
//V11(每鍵只讀一次, 讀取拋錯即無效)、K3 debug(true 時警告, 固定詞彙、不含傳入之值、每行程同一鍵或同一原因一次)、V19 訊息格式
describe('parseWsdOpt (WScanDep third argument)', function() {

    let warns = []
    let warnBak = null

    beforeEach(function() {
        resetWarned()
        warns = []
        warnBak = console.warn
        console.warn = (m) => warns.push(String(m))
    })

    afterEach(function() {
        console.warn = warnBak
    })

    let SECRET = 'SECRET-VALUE-0xBEEF'

    function boom(msg) {
        throw new Error(msg)
    }

    describe('opt itself (V4)', function() {

        for (let [label, v] of [['undefined', undefined], ['null', null], ['{}', {}], ['Object.create(null)', Object.create(null)]]) {
            it(`${label}: 視為未給, 取預設(系統名為空字串=中立說法, 無自訂說明)`, function() {
                let r = parseWsdOpt(v)
                assert.strict.equal(r.systemName, '')
                assert.strict.deepStrictEqual({ ...r.packageNotes }, {})
                assert.strict.deepStrictEqual(warns, [])
            })
        }

        it('跨 realm 建立之一般物件有效(不以 Object.prototype 同一性判定)', function() {
            let o = vm.runInNewContext('({ systemName: "範例系統", packageNotes: { semver: { body: "B" } } })')
            let r = parseWsdOpt(o)
            assert.strict.equal(r.systemName, '範例系統')
            assert.strict.deepStrictEqual(Object.keys(r.packageNotes), ['semver'])
        })

        let revoked = (() => {
            let p = Proxy.revocable({}, {})
            p.revoke()
            return p.proxy
        })()
        //2026-12-01 sd789: 改以 wsemi isPlainObj 判定後, 模組命名空間物件與以 Symbol.toStringTag 偽裝者改為有效(見下方〈一般物件之判定〉), 自本表移出;
        //原型為「無原型之物件」者(Object.create(Object.create(null)))改為非一般物件, 加入本表
        //2026-12-02 sd795: 非一般物件之 opt 由 reject 改為視為未給(V4 丙: 本函數無嚴格鍵); 能帶自有屬性者皆帶上有效之 systemName、packageNotes 與 debug,
        //使「仍讀其鍵」之實作可觀察(結果會代入範例系統或輸出警告);fdTools: 'x' 亦帶上: V6 之 reject 只對一般物件之 opt 之自有屬性(經 getOptReader 讀),
        //非一般物件之 opt 其鍵一概不讀,故不拒(2026-12-02 sd795b 之解讀,見規則帳本 R-OPT-READER-01 規則 4)
        let protoTrapThrows = new Proxy({ systemName: '範例系統', debug: true }, { getPrototypeOf: () => boom(SECRET) }) //V4: 判型即拋錯(getPrototypeOf 陷阱)
        let withKeys = (o) => Object.assign(o, { systemName: '範例系統', packageNotes: { semver: { body: 'B' } }, debug: true, fdTools: 'x' })
        for (let [label, v] of [['字串', 'x'], ['數字', 1], ['布林 true', true], ['布林 false', false], ['陣列', withKeys([])], ['Date', withKeys(new Date())], ['Map', withKeys(new Map())], ['函數', withKeys(() => ({}))], ['class 實例', withKeys(new (class A {})())], ['包裝物件', withKeys(Object('x'))], ['Symbol', Symbol('s')], ['BigInt', 1n], ['原型為無原型之物件(Object.create(Object.create(null)))', withKeys(Object.create(Object.create(null)))], ['已撤銷之 Proxy', revoked], ['getPrototypeOf 陷阱拋錯之 Proxy', protoTrapThrows]]) {
            it(`${label}: 非一般物件, 視為未給(取預設, 其自有之鍵不被讀取), 不拋錯、不警告`, function() {
                let r = null
                assert.strict.doesNotThrow(() => {
                    r = parseWsdOpt(v)
                }, label)
                assert.strict.equal(r.systemName, '', label)
                assert.strict.deepStrictEqual({ ...r.packageNotes }, {}, label)
                assert.strict.deepStrictEqual(warns, [], label) //debug 亦讀不到(V4: 一般之鍵全部視為未給)
            })
        }

        it('不改寫呼叫端之 opt(凍結之 opt 可通過; 回傳新物件)', function() {
            let notes = { semver: { body: 'B' } }
            let opt = Object.freeze({ systemName: ' S ', packageNotes: Object.freeze(notes) })
            Object.freeze(notes.semver)
            let r = parseWsdOpt(opt)
            assert.strict.equal(r.systemName, 'S')
            assert.strict.notEqual(r.packageNotes, notes)
            assert.strict.equal(opt.systemName, ' S ')
        })

    })

    //2026-12-01 sd789(第 789 項): 一般物件改以 wsemi isPlainObj 判定(dspec 表 O1「原型為 Object.prototype 或 null」、§4 V4「不讀 Symbol.toStringTag」之單一判定);
    //三個判定處(opt 本身、opt.packageNotes、packageNotes 之各 entry)各有只有它抓得到之案
    describe('一般物件之判定(wsemi isPlainObj; V4、表 O1)', function() {

        let tagged = (o) => Object.assign(Object.defineProperty({}, Symbol.toStringTag, { value: 'Array' }), o) //以 Symbol.toStringTag 偽稱他種類之一般物件
        let protoNull = (o) => Object.assign(Object.create(Object.create(null)), o) //原型為無原型之物件: 非 Object.prototype 亦非 null

        describe('opt 本身', function() {

            it('以 Symbol.toStringTag 偽裝之一般物件有效(V4 不讀 Symbol.toStringTag), 其鍵照常讀取', function() {
                let r = parseWsdOpt(tagged({ systemName: '範例系統' }))
                assert.strict.equal(r.systemName, '範例系統')
            })

            it('模組命名空間物件(原型 null)有效, 無宣告之鍵則取預設', function() {
                //前提: 夾具 reportFixture.mjs 不匯出 systemName、packageNotes、debug、funLog、fdTools(否則本案之意義改變)
                for (let k of ['systemName', 'packageNotes', 'debug', 'funLog', 'fdTools']) assert.strict.ok(!(k in moduleNs), `夾具不得匯出 ${k}`)
                let r = parseWsdOpt(moduleNs)
                assert.strict.equal(r.systemName, '')
                assert.strict.deepStrictEqual({ ...r.packageNotes }, {})
            })

            it('arguments 物件(原型 Object.prototype)有效', function() {
                let args = (function() {
                    return arguments
                })()
                assert.strict.equal(parseWsdOpt(args).systemName, '')
            })

            it('判型不讀 Symbol.toStringTag: 包裝一般物件之 Proxy 有效, 且其 get 陷阱未收到 Symbol.toStringTag', function() {
                let got = []
                let px = new Proxy({ systemName: '範例系統' }, {
                    get: (t, k, r) => {
                        got.push(k)
                        return Reflect.get(t, k, r)
                    },
                })
                assert.strict.equal(parseWsdOpt(px).systemName, '範例系統')
                assert.strict.ok(!got.includes(Symbol.toStringTag), '判型時不得讀取 Symbol.toStringTag')
            })

            it('原型為無原型之物件者非一般物件(原型非 Object.prototype 亦非 null): 視為未給, 其 systemName 不被採用(2026-12-02 起不拋錯)', function() {
                let r = parseWsdOpt(protoNull({ systemName: '範例系統' }))
                assert.strict.equal(r.systemName, '')
            })

        })

        describe('opt.packageNotes', function() {

            it('以 Symbol.toStringTag 偽裝之 packageNotes 有效, 其 entry 照常採用', function() {
                let r = parseWsdOpt({ packageNotes: tagged({ semver: { body: 'B' } }) })
                assert.strict.deepStrictEqual(Object.keys(r.packageNotes), ['semver'])
            })

            it('帶 entry 鍵之 class 實例、Map、函數之 packageNotes 視為未給(表 O1 之非一般物件; 帶鍵使拿掉判定時可觀察)', function() {
                let withKey = (o) => Object.assign(o, { semver: { body: 'B' } })
                for (let [label, v] of [['class 實例', withKey(new (class A {})())], ['Map', withKey(new Map())], ['函數', withKey(() => 1)]]) {
                    assert.strict.deepStrictEqual({ ...parseWsdOpt({ packageNotes: v }).packageNotes }, {}, label)
                }
            })

            it('原型為無原型之物件之 packageNotes 視為未給(K3), debug 時警告 packageNotes', function() {
                let r = parseWsdOpt({ debug: true, packageNotes: protoNull({ semver: { body: 'B' } }) })
                assert.strict.deepStrictEqual({ ...r.packageNotes }, {})
                assert.strict.deepStrictEqual(warns, ['[w-scan-dep WScanDep] invalid opt.packageNotes: must be a plain object, using default notes only'])
            })

        })

        describe('opt.packageNotes 之各 entry', function() {

            it('以 Symbol.toStringTag 偽裝之 entry 有效', function() {
                let r = parseWsdOpt({ packageNotes: { semver: tagged({ body: 'B' }) } })
                assert.strict.deepStrictEqual(Object.keys(r.packageNotes), ['semver'])
                assert.strict.equal(r.packageNotes.semver.body, 'B')
            })

            it('帶 body 之 class 實例、陣列、函數、Map、Date 之 entry 忽略(表 O1 之非一般物件; 帶 body 使拿掉判定時可觀察)', function() {
                let withBody = (o) => Object.assign(o, { body: 'B' })
                let r = parseWsdOpt({
                    packageNotes: {
                        a: withBody(new (class A {})()),
                        b: withBody([]),
                        c: withBody(() => 1),
                        d: withBody(new Map()),
                        e: withBody(new Date()),
                        ok: { body: 'K' },
                    },
                })
                assert.strict.deepStrictEqual(Object.keys(r.packageNotes), ['ok'])
            })

            it('原型為無原型之物件之 entry 忽略, debug 時警告 entry', function() {
                let r = parseWsdOpt({ debug: true, packageNotes: { semver: protoNull({ body: 'B' }), vue: { body: 'V' } } })
                assert.strict.deepStrictEqual(Object.keys(r.packageNotes), ['vue'])
                assert.strict.deepStrictEqual(warns, ['[w-scan-dep WScanDep] invalid opt.packageNotes entry: must be a plain object with a non-blank string body (heading optional), entry ignored'])
            })

            //entry 之 body、heading 只讀自有屬性(同 opt 之各鍵): Object.prototype 上被加之同名鍵不被讀到
            it('entry 之 body 與 heading 不讀繼承之鍵', function() {
                let own = { a: {}, b: { body: 'B' } }
                let r
                Object.prototype.body = 'inherited body' // eslint-disable-line no-extend-native
                Object.prototype.heading = 'inherited heading' // eslint-disable-line no-extend-native
                try {
                    r = parseWsdOpt({ packageNotes: own })
                }
                finally {
                    delete Object.prototype.body
                    delete Object.prototype.heading
                }
                assert.strict.deepStrictEqual(Object.keys(r.packageNotes), ['b'])
                assert.strict.deepStrictEqual({ ...r.packageNotes.b }, { body: 'B' })
                assert.strict.ok(!Object.prototype.hasOwnProperty.call(r.packageNotes.b, 'heading'))
            })

            //套件名與讀取器自身之鍵名相同(debug、funLog 皆為 npm 上可能之套件名)時照常採用
            it('套件名為 debug、funLog 之 entry 照常採用', function() {
                let r = parseWsdOpt({ packageNotes: { debug: { body: 'D' }, funLog: { body: 'F' } } })
                assert.strict.deepStrictEqual(Object.keys(r.packageNotes), ['debug', 'funLog'])
                assert.strict.equal(r.packageNotes.debug.body, 'D')
                assert.strict.equal(r.packageNotes.funLog.body, 'F')
            })

            it('entry 之 body 存取器拋錯視為未給(該筆忽略), 不拋錯', function() {
                let get = () => {
                    throw new Error('boom')
                }
                let bad = Object.defineProperty({}, 'body', { get, enumerable: true })
                let r = parseWsdOpt({ packageNotes: { a: bad, b: { body: 'B' } } })
                assert.strict.deepStrictEqual(Object.keys(r.packageNotes), ['b'])
            })

        })

    })

    //dspec V6: 已移除之鍵 opt.fdTools 給了即無效, 訊息指出改用之鍵(原則 14 不留相容); 經 getOptReader 讀(只讀自有屬性、一次: V4、V11)
    //(2026-12-02 sd795 曾改為不讀取而忽略, 經主控裁定〔sd795b〕恢復 V6; opt 非一般物件時其上之 fdTools 不被讀取, 見〈opt itself (V4)〉表之 withKeys)
    describe('removed key opt.fdTools (V6)', function() {

        let REMOVED = 'invalid opt.fdTools: removed, use env W_BIN_CACHE (see README 外部執行檔)'
        let isRemoved = (e) => e instanceof Error && e.message === REMOVED

        for (let v of ['C:/x/tools', '', 0, false, {}, ['a'], 'x']) {
            it(`fdTools 為 ${JSON.stringify(v)}: 拋錯, 指向 W_BIN_CACHE`, function() {
                assert.strict.throws(() => parseWsdOpt({ fdTools: v }), isRemoved)
            })
        }

        it('其餘鍵皆有效時 fdTools 仍使整個 opt 無效; debug 開啟時亦先拒, 不輸出任何警告; 訊息不含傳入之值(K9)', function() {
            assert.strict.throws(() => parseWsdOpt({ systemName: '範例系統', fdTools: 'x' }), isRemoved)
            assert.strict.throws(() => parseWsdOpt({ debug: true, systemName: 5, packageNotes: 5, fdTools: SECRET }), isRemoved)
            assert.strict.deepStrictEqual(warns, [])
        })

        it('fdTools 為 undefined 或 null 視為未給(V5), 不拋錯; debug 開啟時亦不當作未宣告之鍵提示', function() {
            assert.strict.doesNotThrow(() => parseWsdOpt({ fdTools: undefined }))
            assert.strict.doesNotThrow(() => parseWsdOpt({ fdTools: null }))
            parseWsdOpt({ debug: true, fdTools: undefined })
            assert.strict.deepStrictEqual(warns, [])
            parseWsdOpt({ debug: true, fdTools: null })
            assert.strict.deepStrictEqual(warns, [])
        })

        //V11: 讀取拋錯(存取器、Proxy)即無效, 不得當成「未給」而放行已移除之鍵
        it('fdTools 之取值拋錯(存取器、Proxy 之 getOwnPropertyDescriptor 陷阱)視為無效: 拋錯, 不放行', function() {
            let opt = {}
            Object.defineProperty(opt, 'fdTools', { enumerable: true, get: () => boom(SECRET) })
            assert.strict.throws(() => parseWsdOpt(opt), isRemoved)
            let px = new Proxy({}, { getOwnPropertyDescriptor: (t, k) => (k === 'fdTools' ? boom(SECRET) : Reflect.getOwnPropertyDescriptor(t, k)) })
            assert.strict.throws(() => parseWsdOpt(px), isRemoved)
        })

        //V4(只讀自有屬性)、V11(每鍵只讀一次)
        it('fdTools 只讀一次: 存取器(回 undefined 視為未給)恰呼叫 1 次', function() {
            let n = 0
            let opt = {}
            Object.defineProperty(opt, 'fdTools', {
                enumerable: true,
                get: () => {
                    n++
                    return undefined
                },
            })
            assert.strict.doesNotThrow(() => parseWsdOpt(opt))
            assert.strict.equal(n, 1)
        })

        it('fdTools 只讀自有屬性: Object.prototype 上之 fdTools(繼承)不被讀取', function() {
            assert.strict.equal(Object.getOwnPropertyDescriptor(Object.prototype, 'fdTools'), undefined, '前提: Object.prototype 原本無 fdTools')
            try {
                //刻意於 Object.prototype 暫加同名鍵(模擬原型被污染), finally 刪除
                Object.defineProperty(Object.prototype, 'fdTools', { value: 'x', configurable: true, writable: true }) // eslint-disable-line no-extend-native
                assert.strict.doesNotThrow(() => parseWsdOpt({ systemName: '範例系統' }))
            }
            finally {
                delete Object.prototype.fdTools
            }
        })

        it('fdTools 經描述子取值: Proxy 之 get 陷阱不被諮詢(給了者仍被拒)', function() {
            let gets = []
            let px = new Proxy({ fdTools: 'x' }, {
                get: (t, k, r) => {
                    gets.push(k)
                    return k === 'fdTools' ? undefined : Reflect.get(t, k, r)
                },
            })
            assert.strict.throws(() => parseWsdOpt(px), isRemoved)
            assert.strict.deepStrictEqual(gets, [])
        })

    })

    //2026-12-02 sd795: opt 經 wsemi getOptReader 讀取——只讀其自有屬性(不讀繼承之鍵)、經描述子取值(Proxy 之 get 陷阱不被諮詢), 每鍵只取一次(V4、V11)
    describe('only own properties of opt are read (V4, getOptReader)', function() {

        it('Object.prototype 上之同名鍵(繼承)不被讀取: systemName、debug 皆視為未給', function() {
            let had = Object.getOwnPropertyDescriptor(Object.prototype, 'systemName') !== undefined || Object.getOwnPropertyDescriptor(Object.prototype, 'debug') !== undefined
            assert.strict.equal(had, false, '前提: Object.prototype 原本無 systemName、debug')
            try {
                //刻意於 Object.prototype 暫加同名鍵(模擬原型被污染), finally 刪除
                Object.defineProperty(Object.prototype, 'systemName', { value: '繼承之系統', configurable: true, writable: true }) // eslint-disable-line no-extend-native
                Object.defineProperty(Object.prototype, 'debug', { value: true, configurable: true, writable: true }) // eslint-disable-line no-extend-native
                let r = parseWsdOpt({ packageNotes: 5 })
                assert.strict.equal(r.systemName, '')
                assert.strict.deepStrictEqual(warns, []) //繼承之 debug 不生效, 故 packageNotes 非預期亦不警告
            }
            finally {
                delete Object.prototype.systemName
                delete Object.prototype.debug
            }
        })

        it('Proxy 之 get 陷阱不被諮詢(經描述子取自有屬性之值)', function() {
            let gets = []
            let px = new Proxy({ systemName: '範例系統', packageNotes: { semver: { body: 'B' } }, debug: true, funLog: () => {} }, {
                get: (t, k, r) => {
                    gets.push(k)
                    return k === 'systemName' ? '由 get 陷阱給之值' : Reflect.get(t, k, r)
                },
            })
            let r = parseWsdOpt(px)
            assert.strict.equal(r.systemName, '範例系統')
            assert.strict.deepStrictEqual(Object.keys(r.packageNotes), ['semver'])
            assert.strict.deepStrictEqual(gets, [])
        })

        it('未宣告之鍵不被讀取: debug 開啟而列未宣告之鍵時只用 ownKeys, 不取描述子、不呼叫存取器', function() {
            let n = 0
            let descs = []
            let target = { debug: true, systemName: '範例系統' }
            Object.defineProperty(target, 'extra', {
                enumerable: true,
                get: () => {
                    n++
                    return 1
                },
            })
            let px = new Proxy(target, {
                getOwnPropertyDescriptor: (t, k) => {
                    descs.push(k)
                    return Reflect.getOwnPropertyDescriptor(t, k)
                },
            })
            assert.strict.equal(parseWsdOpt(px).systemName, '範例系統')
            assert.strict.deepStrictEqual(warns, ['[w-scan-dep WScanDep] unknown opt keys ignored (known: systemName, packageNotes, debug, funLog)'])
            assert.strict.equal(n, 0)
            assert.strict.ok(!descs.includes('extra'), '未宣告之鍵之描述子不被取')
        })

        it('debug 非 true 時不讀 funLog(存取器不被呼叫); debug 為 true 時只讀一次', function() {
            let n = 0
            let mk = (debug) => Object.defineProperty({ debug, systemName: 5 }, 'funLog', {
                enumerable: true,
                get: () => {
                    n++
                    return () => {}
                },
            })
            for (let d of [undefined, false, 'true', 1]) parseWsdOpt(mk(d))
            assert.strict.equal(n, 0)
            parseWsdOpt(mk(true))
            assert.strict.equal(n, 1)
        })

        it('不可列舉之自有屬性亦為給了(只看是否為自有屬性)', function() {
            let opt = Object.defineProperty({}, 'systemName', { value: '範例系統', enumerable: false })
            assert.strict.equal(parseWsdOpt(opt).systemName, '範例系統')
        })

    })

    describe('opt.systemName (S1: 單行非空白字串)', function() {

        it('有效: 去前後空白後回傳', function() {
            assert.strict.equal(parseWsdOpt({ systemName: '範例系統' }).systemName, '範例系統')
            assert.strict.equal(parseWsdOpt({ systemName: ' \t範例 系統\u3000' }).systemName, '範例 系統')
        })

        for (let [label, v] of [['null', null], ['空字串', ''], ['純空白', ' \t\u3000'], ['數字', 123], ['布林', true], ['物件', {}], ['陣列', ['a']], ['函數', () => 'a'], ['包裝物件', Object('a')], ['含 LF', 'a\nb'], ['含 CR', 'a\rb'], ['含 U+2028', 'a\u2028b'], ['含 U+2029', 'a\u2029b'], ['含 U+0085', 'a\u0085b'], ['含 NUL', 'a\u0000b'], ['含 DEL', 'a\u007fb'], ['Symbol', Symbol('s')], ['BigInt', 1n]]) {
            it(`${label}: 視為未給(中立說法), 不拋錯`, function() {
                assert.strict.equal(parseWsdOpt({ systemName: v }).systemName, '')
            })
        }

        //2026-12-15: 系統名寫入報告與日誌, 字元判定取 wsemi maskDiagCtrl(Cc、Cf、Zl、Zp)之單一實作。下列為使用端指定須拒收之各類(雙向控制、零寬、C1),
        //  逐字元各一案(碼位以整數給, 不寫跳脫序列); 舊判定只拒 \r \n U+2028 U+2029 U+0085 NUL DEL 等, 對下列各類皆放行, 改前紅
        let rejectedChars = [
            ['U+202A', 0x202a], ['U+202B', 0x202b], ['U+202C', 0x202c], ['U+202D', 0x202d], ['U+202E', 0x202e], //雙向覆寫與嵌入
            ['U+2066', 0x2066], ['U+2067', 0x2067], ['U+2068', 0x2068], ['U+2069', 0x2069], //雙向隔離
            ['U+200E', 0x200e], ['U+200F', 0x200f], ['U+061C', 0x061c], //方向標記
            ['U+200B', 0x200b], ['U+200C', 0x200c], ['U+200D', 0x200d], ['U+2060', 0x2060], ['U+FEFF', 0xfeff], //零寬
            ['U+0080', 0x0080], ['U+0081', 0x0081], ['U+008F', 0x008f], ['U+0090', 0x0090], ['U+009F', 0x009f], //C1 控制(U+0085 見上表)
            ['U+00AD', 0x00ad], //軟連字號(Cf, 屬 maskDiagCtrl 之集合而不在逐項清單內: 證明取的是 wsemi 之判定而非另寫一份清單)
        ]
        for (let [label, cp] of rejectedChars) {
            let ch = String.fromCodePoint(cp)
            it(`含 ${label}(位於中段、首尾): 視為未給(中立說法), 不拋錯`, function() {
                assert.strict.equal(parseWsdOpt({ systemName: `範例${ch}系統` }).systemName, '')
                assert.strict.equal(parseWsdOpt({ systemName: `${ch}範例系統` }).systemName, '')
                assert.strict.equal(parseWsdOpt({ systemName: `範例系統${ch}` }).systemName, '')
            })
        }

        //tab 維持放行(去前後空白後保留中段之 tab, 與改前一致); 一般文字(含中日韓、全形空白、emoji 之單一符號、一般標點)不受影響
        it('tab 與一般文字維持放行', function() {
            assert.strict.equal(parseWsdOpt({ systemName: '範例\t系統' }).systemName, '範例\t系統')
            assert.strict.equal(parseWsdOpt({ systemName: '\t範例\t系統\t' }).systemName, '範例\t系統')
            assert.strict.equal(parseWsdOpt({ systemName: 'Alpha-Beta v2.0 (測試)／日本語　全形空白' }).systemName, 'Alpha-Beta v2.0 (測試)／日本語　全形空白')
        })

        //期望值由測試端依規格所寫之 Unicode 類別(Cc、Cf、Zl、Zp, tab 放行)自行列出, 不取自被測物所用之函數:
        //BMP 全範圍, 加 BMP 以外屬 Cf 之區段(U+110BD 起之數區、U+E0001、U+E0020～U+E007F)
        it('逐碼: 被拒收者恰為 Cc、Cf、Zl、Zp 類之字元(tab 除外)', function() {
            let re = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u
            let diff = []
            let nReject = 0
            let check = (from, to) => {
                for (let cp = from; cp <= to; cp++) {
                    if (cp >= 0xd800 && cp <= 0xdfff) continue //孤立代理碼位不是單一字元
                    let ch = String.fromCodePoint(cp)
                    let expected = ch !== '\t' && re.test(ch)
                    if (expected) nReject++
                    if ((parseWsdOpt({ systemName: `a${ch}b` }).systemName === '') !== expected) diff.push(cp.toString(16))
                }
            }
            check(0, 0xffff)
            check(0x110b0, 0x110d0)
            check(0x13430, 0x13440)
            check(0x1bca0, 0x1bca4)
            check(0x1d173, 0x1d17b)
            check(0xe0000, 0xe0080)
            assert.strict.deepEqual(diff, [])
            assert.strict.ok(nReject > 150, `前提: 應拒收者 ${nReject} 個`)
        })

        it('packageNotes.heading 含雙向控制或零寬字元: 視為未給(沿用預設標題), 不拋錯', function() {
            for (let cp of [0x202e, 0x2066, 0x200f, 0x061c, 0x200b, 0xfeff, 0x0080]) {
                let h = `標題${String.fromCodePoint(cp)}`
                let o = parseWsdOpt({ packageNotes: { 'pkg-a': { heading: h, body: '說明內文' } } })
                assert.strict.deepEqual(o.packageNotes['pkg-a'], { body: '說明內文' }, `U+${cp.toString(16)}`)
            }
        })

        it('取值拋錯(getter)視為無效, 不拋錯', function() {
            let opt = {}
            Object.defineProperty(opt, 'systemName', { enumerable: true, get: () => boom(SECRET) })
            assert.strict.equal(parseWsdOpt(opt).systemName, '')
        })

        it('每個鍵只讀一次(V11)', function() {
            let n = 0
            let opt = {}
            Object.defineProperty(opt, 'systemName', {
                enumerable: true,
                get: () => {
                    n++
                    return '範例系統'
                },
            })
            assert.strict.equal(parseWsdOpt(opt).systemName, '範例系統')
            assert.strict.equal(n, 1)
        })

    })

    describe('opt.packageNotes', function() {

        it('有效 entry 正規化為 { heading?, body }(heading 無效則不帶), 保持給定順序, 只含有效者', function() {
            let r = parseWsdOpt({
                packageNotes: {
                    b: { heading: ' H ', body: 'B1', extra: 'x' },
                    a: { body: 'B2' },
                    bad1: { body: '' },
                    bad2: 'text',
                    bad3: { heading: 'ok', body: 5 },
                    c: { heading: 'two\nlines', body: 'B3' },
                },
            })
            assert.strict.deepStrictEqual(Object.keys(r.packageNotes), ['b', 'a', 'c'])
            assert.strict.deepStrictEqual({ ...r.packageNotes.b }, { heading: ' H ', body: 'B1' }) //heading、body 原樣, 不去空白(原樣輸出)
            assert.strict.deepStrictEqual({ ...r.packageNotes.a }, { body: 'B2' })
            assert.strict.deepStrictEqual({ ...r.packageNotes.c }, { body: 'B3' })
        })

        for (let [label, v] of [['null', null], ['字串', 'x'], ['數字', 1], ['陣列', [{ body: 'x' }]], ['Map', new Map()], ['Date', new Date()], ['函數', () => ({})], ['class 實例', new (class A {})()]]) {
            it(`${label}: 視為未給, 不拋錯`, function() {
                assert.strict.deepStrictEqual({ ...parseWsdOpt({ packageNotes: v }).packageNotes }, {})
            })
        }

        it('取值拋錯(getter、Proxy ownKeys)之 packageNotes 或 entry 視為無效, 不拋錯', function() {
            let opt = {}
            Object.defineProperty(opt, 'packageNotes', { enumerable: true, get: () => boom(SECRET) })
            assert.strict.deepStrictEqual({ ...parseWsdOpt(opt).packageNotes }, {})
            let px = new Proxy({}, { ownKeys: () => boom(SECRET) })
            assert.strict.deepStrictEqual({ ...parseWsdOpt({ packageNotes: px }).packageNotes }, {})
            let bad = {}
            Object.defineProperty(bad, 'body', { enumerable: true, get: () => boom(SECRET) })
            let r = parseWsdOpt({ packageNotes: { x: bad, y: { body: 'ok' } } })
            assert.strict.deepStrictEqual(Object.keys(r.packageNotes), ['y'])
        })

        //K4、V11: 檢測當下所得之 entry 即使用之 entry(不於檢測後再讀一次而得到不同之值)
        it('entry 之 body 只讀一次(檢測之值即使用之值)', function() {
            let n = 0
            let entry = Object.defineProperty({}, 'body', {
                enumerable: true,
                get: () => {
                    n++
                    return n === 1 ? 'B' : ''
                },
            })
            let r = parseWsdOpt({ packageNotes: { semver: entry } })
            assert.strict.deepStrictEqual(Object.keys(r.packageNotes), ['semver'])
            assert.strict.equal(r.packageNotes.semver.body, 'B')
            assert.strict.equal(n, 1)
        })

        it('以 __proto__ 為鍵: 不污染原型, 結果物件之原型不被改', function() {
            let evil = JSON.parse('{"__proto__":{"body":"polluted"},"semver":{"body":"ok"}}')
            let r = parseWsdOpt({ packageNotes: evil })
            assert.strict.equal({}.body, undefined)
            assert.strict.equal(Object.getPrototypeOf(r.packageNotes), null)
            assert.strict.equal(r.packageNotes.semver.body, 'ok')
            assert.strict.equal(Object.prototype.hasOwnProperty.call(r.packageNotes, '__proto__'), true) //作為一般鍵保存(僅是不匹配任何套件名), 不改變原型
        })

    })

    describe('opt.debug 與 opt.funLog (K3: 警告固定詞彙、不含傳入之值、每行程每原因一次)', function() {

        it('debug 未給或非 true: 靜默(不警告)', function() {
            for (let d of [undefined, false, 'true', 1, {}, null]) {
                parseWsdOpt({ debug: d, systemName: 123, packageNotes: 5, funLog: 'x' })
            }
            assert.strict.deepStrictEqual(warns, [])
        })

        it('debug 為 true: 非預期之鍵各警告一次(console.warn), 內容為固定詞彙, 不含傳入之值', function() {
            parseWsdOpt({ debug: true, systemName: SECRET + '\n1', packageNotes: SECRET + 2 })
            assert.strict.deepStrictEqual(warns, [
                '[w-scan-dep WScanDep] invalid opt.systemName: must be a single-line non-blank string, using default (neutral wording)',
                '[w-scan-dep WScanDep] invalid opt.packageNotes: must be a plain object, using default notes only',
            ])
            for (let w of warns) assert.strict.ok(!w.includes(SECRET), w)
            //同一原因第二次不再警告
            parseWsdOpt({ debug: true, systemName: SECRET + '\n1', packageNotes: SECRET + 2 })
            assert.strict.equal(warns.length, 2)
        })

        it('entry 非預期: 各原因警告一次, 不含套件名與值', function() {
            parseWsdOpt({ debug: true, packageNotes: { [SECRET]: 'text', b: { heading: SECRET + '\nx', body: 'B' }, c: { body: SECRET, bad: 1 }, d: { body: 9 } } })
            assert.strict.deepStrictEqual(warns, [
                '[w-scan-dep WScanDep] invalid opt.packageNotes entry: must be a plain object with a non-blank string body (heading optional), entry ignored',
                '[w-scan-dep WScanDep] invalid opt.packageNotes entry heading: must be a single-line non-blank string, using default heading',
            ])
            for (let w of warns) assert.strict.ok(!w.includes(SECRET), w)
        })

        //讀取拋錯(存取器)與值非預期分開: 說明項本身、其 body、其 heading 之讀取拋錯者 reason 為 unreadable; 兩種原因各提示一次, 皆不含套件名、值與錯誤內容
        it('entry 之讀取拋錯: 說明項本身、body、heading 皆警告(reason unreadable), 與值非預期(invalid)各提示一次', function() {
            let getter = (o, k) => Object.defineProperty(o, k, { enumerable: true, get: () => boom(SECRET) })
            let msgEntry = '[w-scan-dep WScanDep] invalid opt.packageNotes entry: must be a plain object with a non-blank string body (heading optional), entry ignored'
            let msgHeading = '[w-scan-dep WScanDep] invalid opt.packageNotes entry heading: must be a single-line non-blank string, using default heading'
            let revoked = Proxy.revocable({}, {})
            revoked.revoke()
            let run = (packageNotes) => {
                resetWarned()
                let got = []
                let r = parseWsdOpt({ debug: true, packageNotes, funLog: (m, info) => got.push([m, info.reason, info.key]) })
                assert.strict.ok(!JSON.stringify(got).includes(SECRET))
                return { names: Object.keys(r.packageNotes), got }
            }
            //單一原因
            assert.strict.deepStrictEqual(run(getter({}, SECRET)), { names: [], got: [[msgEntry, 'unreadable', 'packageNotes']] })
            assert.strict.deepStrictEqual(run({ [SECRET]: revoked.proxy }), { names: [], got: [[msgEntry, 'unreadable', 'packageNotes']] })
            assert.strict.deepStrictEqual(run({ [SECRET]: getter({}, 'body') }), { names: [], got: [[msgEntry, 'unreadable', 'packageNotes']] })
            assert.strict.deepStrictEqual(run({ a: getter({ body: 'B' }, 'heading') }), { names: ['a'], got: [[msgHeading, 'unreadable', 'packageNotes']] })
            assert.strict.deepStrictEqual(run({ a: { body: 5 } }), { names: [], got: [[msgEntry, 'invalid', 'packageNotes']] })
            assert.strict.deepStrictEqual(run({ a: { heading: 5, body: 'B' } }), { names: ['a'], got: [[msgHeading, 'invalid', 'packageNotes']] })
            //未給之 heading(含 undefined、null)不警告
            assert.strict.deepStrictEqual(run({ a: { body: 'B' }, b: { heading: undefined, body: 'B' }, c: { heading: null, body: 'B' } }), { names: ['a', 'b', 'c'], got: [] })
            //兩種原因並存: 各一次, 同一原因多筆亦只一次
            assert.strict.deepStrictEqual(run({ a: { body: 5 }, b: getter({}, 'body'), c: {}, d: getter({}, 'body'), e: { heading: 5, body: 'B' }, f: getter({ body: 'B' }, 'heading') }), {
                names: ['e', 'f'],
                got: [[msgEntry, 'invalid', 'packageNotes'], [msgEntry, 'unreadable', 'packageNotes'], [msgHeading, 'invalid', 'packageNotes'], [msgHeading, 'unreadable', 'packageNotes']],
            })
            //heading 讀取拋錯者以預設標題採用, 不報錯
            assert.strict.deepStrictEqual({ ...parseWsdOpt({ packageNotes: { a: getter({ body: 'B' }, 'heading') } }).packageNotes.a }, { body: 'B' })
        })

        it('未宣告之鍵: 忽略(V7), debug 為 true 時提示一次, 不含鍵名', function() {
            let r = parseWsdOpt({ debug: true, [SECRET]: 1, sysName: '拼錯之鍵' })
            assert.strict.equal(r.systemName, '')
            assert.strict.deepStrictEqual(warns, ['[w-scan-dep WScanDep] unknown opt keys ignored (known: systemName, packageNotes, debug, funLog)'])
            assert.strict.deepStrictEqual(parseWsdOpt({ [SECRET]: 1 }).systemName, '') //debug 未開: 靜默
        })

        it('只有已宣告之鍵(含 debug、funLog)時不觸發未知鍵提示', function() {
            parseWsdOpt({ debug: true, funLog: () => {}, systemName: 'S', packageNotes: {} })
            assert.strict.deepStrictEqual(warns, [])
        })

        //2026-12-02 sd795: info 改為 getOptReader 之形式 { fn: tag, reason, key: 鍵名 }(本檔自行輸出之警告亦同此形式)
        it('有 funLog(函數)則交 funLog(msg, info), 不用 console.warn; funLog 拋錯不影響', function() {
            let got = []
            parseWsdOpt({ debug: true, systemName: 5, packageNotes: { a: 'text', b: { heading: 'x\ny', body: 'B' } }, sysName: 1, funLog: (m, info) => got.push([m, info]) })
            assert.strict.deepStrictEqual(got, [
                ['[w-scan-dep WScanDep] invalid opt.systemName: must be a single-line non-blank string, using default (neutral wording)', { fn: 'w-scan-dep WScanDep', reason: 'invalid', key: 'systemName' }],
                ['[w-scan-dep WScanDep] invalid opt.packageNotes entry: must be a plain object with a non-blank string body (heading optional), entry ignored', { fn: 'w-scan-dep WScanDep', reason: 'invalid', key: 'packageNotes' }],
                ['[w-scan-dep WScanDep] invalid opt.packageNotes entry heading: must be a single-line non-blank string, using default heading', { fn: 'w-scan-dep WScanDep', reason: 'invalid', key: 'packageNotes' }],
                ['[w-scan-dep WScanDep] unknown opt keys ignored (known: systemName, packageNotes, debug, funLog)', { fn: 'w-scan-dep WScanDep', reason: 'unknown', key: '*' }],
            ])
            assert.strict.deepStrictEqual(warns, [])
            resetWarned()
            assert.strict.doesNotThrow(() => parseWsdOpt({ debug: true, systemName: 5, funLog: () => boom(SECRET) }))
        })

        //V11、K3: 讀取拋錯(存取器)之鍵視為未給、改用預設; debug 時警告該鍵(reason 為 unreadable), 訊息不含存取器之錯誤內容
        it('讀取拋錯之 systemName、packageNotes、funLog: 取預設, debug 時各警告一次(reason unreadable)', function() {
            let got = []
            let opt = { debug: true, funLog: (m, info) => got.push([m, info]) }
            for (let k of ['systemName', 'packageNotes']) Object.defineProperty(opt, k, { enumerable: true, get: () => boom(SECRET) })
            let r = parseWsdOpt(opt)
            assert.strict.equal(r.systemName, '')
            assert.strict.deepStrictEqual({ ...r.packageNotes }, {})
            assert.strict.deepStrictEqual(got, [
                ['[w-scan-dep WScanDep] invalid opt.systemName: must be a single-line non-blank string, using default (neutral wording)', { fn: 'w-scan-dep WScanDep', reason: 'unreadable', key: 'systemName' }],
                ['[w-scan-dep WScanDep] invalid opt.packageNotes: must be a plain object, using default notes only', { fn: 'w-scan-dep WScanDep', reason: 'unreadable', key: 'packageNotes' }],
            ])
            resetWarned()
            let opt2 = { debug: true, systemName: 5 }
            Object.defineProperty(opt2, 'funLog', { enumerable: true, get: () => boom(SECRET) })
            parseWsdOpt(opt2)
            assert.strict.deepStrictEqual(warns, [
                '[w-scan-dep WScanDep] invalid opt.funLog: must be a function, using console.warn',
                '[w-scan-dep WScanDep] invalid opt.systemName: must be a single-line non-blank string, using default (neutral wording)',
            ])
            for (let w of warns.concat(got.map((g) => g[0]))) assert.strict.ok(!w.includes(SECRET), w)
        })

        //funLog 為 async 函數(回傳 rejected promise)時, 其 rejection 一律忽略, 否則成為 unhandledRejection 而使呼叫端行程崩潰; 以短暫觀察窗斷言「沒有發生」(否定斷言)
        it('funLog 回傳 rejected promise: 不成為 unhandledRejection', async function() {
            let seen = []
            let h = (e) => seen.push(e)
            process.on('unhandledRejection', h)
            try {
                parseWsdOpt({ debug: true, systemName: 5, funLog: () => Promise.reject(new Error(SECRET)) })
                await new Promise((resolve) => setImmediate(resolve))
                await new Promise((resolve) => setImmediate(resolve))
            }
            finally {
                process.off('unhandledRejection', h)
            }
            assert.strict.deepStrictEqual(seen, [])
        })

        //警告呼叫後不等結果(dspec〈呼叫函數並處置錯誤之作法〉): 回傳只有 then 之物件(如延遲執行之查詢建構器)者不呼叫其 then, 即不啟動其查詢。
        //只以未宣告之鍵觸發本套件自行輸出之警告(各鍵型別不合之警告出自 wsemi 之讀取器, 其出口之處置不在本套件)
        it('funLog 回傳只有 then 之物件: 不呼叫其 then', async function() {
            let n = 0
            let nCall = 0
            let thenOnly = {
                then: () => {
                    n++
                },
            }
            let funLog = () => {
                nCall++
                return thenOnly
            }
            parseWsdOpt({ debug: true, zz: 1, funLog })
            await new Promise((resolve) => setImmediate(resolve))
            assert.strict.strictEqual(nCall, 1)
            assert.strict.strictEqual(n, 0)
        })

        it('funLog 非函數: 警告該鍵並改用 console.warn(其餘警告亦走 console.warn)', function() {
            parseWsdOpt({ debug: true, systemName: 5, funLog: 'x' })
            assert.strict.deepStrictEqual(warns, [
                '[w-scan-dep WScanDep] invalid opt.funLog: must be a function, using console.warn',
                '[w-scan-dep WScanDep] invalid opt.systemName: must be a single-line non-blank string, using default (neutral wording)',
            ])
        })

        it('resetWarned 後可再警告(去重表為行程層級)', function() {
            parseWsdOpt({ debug: true, systemName: 5 })
            resetWarned()
            parseWsdOpt({ debug: true, systemName: 5 })
            assert.strict.equal(warns.length, 2)
        })

    })

})
