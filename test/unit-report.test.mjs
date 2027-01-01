import assert from 'assert'
import MarkdownIt from 'markdown-it'
import { buildReport } from '../src/report.mjs'
import { buildUpdateListMd } from '../src/updatelist.mjs'


//建議w-scan-dep修正.md(Gitea #24)一建議 2、二(主控裁定 2、4): ex-sbom 截圖失敗時 result.md 註明失敗與原因, 並附 ex-sbom.log 摘錄(前 6 行);
//不依賴 ex-sbom 與本機 TCP 表(api-wsdEntry 之崩潰案需真的啟動替身 ex-sbom 並經埠之監聽者查詢確認身分; 2026-10-30 前該查詢為 netstat, 作業系統 TCP 表異常時會假紅, 現改 wsemi 之 execProcessPortPidsSync)
describe('buildReport (ex-sbom screenshot failure)', function() {

    let scan = { osv: { packages: [], mdText: '' }, grype: { matches: [] } }
    let build = (exsbom) => buildReport({ target: 'prj/package.json', toolVersions: {}, scan, exsbom, date: '2026-10-30', picsPrefix: './pics/' })
    let head = 'ex-sbom(PID 1)於截圖期間意外結束(離開碼 2),本次截圖作廢;ex-sbom.log 摘錄:'
    let lines = ['fatal error: stack overflow', 'runtime: goroutine stack exceeds', 'line3', 'line4', 'line5', 'line6', 'line7', 'line8']

    //建議w-scan-dep調整.md(Gitea #27, 主控裁定 3): result.md 寫明掃描範圍(只算 dependencies; 對象為網頁前後端服務或 app, 開發與建置工具不在範圍及其理由), 截圖成敗皆照寫
    it('result.md 之「掃描資訊」寫明掃描範圍: 只算 dependencies(含其所附之執行檔), devDependencies 之開發與建置工具不在範圍', function() {
        let ng = build({ ok: false, error: head, overviewShot: null, componentShots: [], summary: [], removedRelationships: null })
        let ok = build({ ok: true, error: null, overviewShot: 'C:/x/pics/topology-overview.png', componentShots: [], summary: [], removedRelationships: [] })
        let line = '- 掃描範圍：僅 dependencies（正式相依樹，含其所附之執行檔）；devDependencies 之開發與建置工具不在範圍內（其風險由執行機自行掃描或以防毒軟體處理）。'
        for (let md of [ng, ok]) {
            assert.strict.ok(md.includes(line), md)
            //位於「掃描資訊」節內(掃描日期、掃描目標之後, 工具版本表之前)
            assert.strict.ok(md.indexOf('- 掃描目標：') < md.indexOf(line) && md.indexOf(line) < md.indexOf('本次掃描所使用之各工具版本'), md)
        }
    })

    it('osv-scanner 之表格以換行結尾者, 其後至多一個空白列, 且表格文字不變', function() {
        let ok = { ok: true, error: null, overviewShot: null, componentShots: [], summary: [], removedRelationships: [] }
        let table = '| a | b |\n| --- | --- |\n| 1 | 2 |'
        for (let end of ['', '\n', '\n\n\n']) {
            let md = buildReport({ target: 'prj/package.json', toolVersions: {}, scan: { ...scan, osv: { packages: [], mdText: table + end } }, exsbom: ok, date: '2026-10-30', picsPrefix: './pics/' })
            assert.strict.ok(md.includes(`\n\n${table}\n\ngrype 掃描結果：`), JSON.stringify([end, md]))
            assert.strict.ok(!/\n{3,}/.test(md), JSON.stringify([end, md]))
        }
    })

    it('截圖失敗: 註明「ex-sbom 截圖失敗，本次無截圖」與原因首行, 不引用截圖', function() {
        let md = build({ ok: false, error: head, overviewShot: null, componentShots: [], summary: [], removedRelationships: null })
        assert.strict.ok(md.includes('ex-sbom 截圖失敗，本次無截圖（`ex-sbom(PID 1)於截圖期間意外結束(離開碼 2),本次截圖作廢`）。'), md)
        assert.strict.ok(!md.includes('](./pics/'), md)
    })

    it('原因含 log 摘錄時: 附程式碼區塊, 只取前 6 行(其後之行不附, 全文見 result.json)', function() {
        let md = build({ ok: false, error: [head, ...lines].join('\n'), overviewShot: null, componentShots: [], summary: [], removedRelationships: [] })
        assert.strict.ok(md.includes('ex-sbom 結束前之輸出（摘錄）：'), md)
        let block = md.split('```')[1]
        assert.strict.deepStrictEqual(block.trim().split('\n'), lines.slice(0, 6))
        assert.strict.ok(!md.includes('line7') && !md.includes('line8'), md)
    })

    it('原因只有一行時不附摘錄區塊', function() {
        let md = build({ ok: false, error: '埠 18080 啟動失敗', overviewShot: null, componentShots: [], summary: [], removedRelationships: null })
        assert.strict.ok(md.includes('ex-sbom 截圖失敗，本次無截圖（`埠 18080 啟動失敗`）。'), md)
        assert.strict.ok(!md.includes('ex-sbom 結束前之輸出（摘錄）') && !md.includes('```'), md)
    })

    it('截圖成功且有剔除之循環關係時, 註明剔除者; 失敗時不註明', function() {
        let removedRelationships = [{ from: 'string.prototype.trim@1.2.11', to: 'es-abstract@1.24.2', relationshipType: 'DEPENDENCY_OF' }]
        let ok = build({ ok: true, error: null, overviewShot: 'C:/x/pics/topology-overview.png', componentShots: [], summary: [], removedRelationships })
        assert.strict.ok(ok.includes('剔除 1 筆構成循環之關係') && ok.includes('string.prototype.trim@1.2.11 DEPENDENCY_OF es-abstract@1.24.2'), ok)
        let ng = build({ ok: false, error: head, overviewShot: null, componentShots: [], summary: [], removedRelationships })
        assert.strict.ok(!ng.includes('剔除 1 筆構成循環之關係'), ng)
    })

})


//R-REPORT-CODE-01: ex-sbom 失敗原因與結束前輸出為外部文字, 以行內程式碼與程式碼區塊呈現, 其內容(反引號、直線、換行、似標題之文字)不改變報告之結構
//以 markdown-it(CommonMark)解讀, 不取自被測物所用之函數
describe('ex-sbom failure text does not change the structure of result.md', function() {

    let scan = { osv: { packages: [{ name: 'pkg-a', version: '1.0.0', vulns: [{ id: 'GHSA-x' }] }], mdText: '' }, grype: { matches: [] } }
    let packageNotes = { 'pkg-a': { heading: '### 後續章節', body: '說明內文' } }
    let read = (error) => {
        let md = buildReport({ target: 'prj/package.json', toolVersions: {}, scan, exsbom: { ok: false, error, overviewShot: null, componentShots: [], summary: [], removedRelationships: null }, date: '2027-01-02', packageNotes })
        let tokens = new MarkdownIt().parse(md, {})
        let headings = tokens.map((t, i) => (t.type === 'heading_open' ? `${t.tag} ${tokens[i + 1].content}` : null)).filter(Boolean)
        let fences = tokens.filter((t) => t.type === 'fence').map((t) => t.content)
        let cause = tokens.find((t) => t.type === 'inline' && t.content.startsWith('ex-sbom 截圖失敗，本次無截圖'))
        return { md, headings, fences, codes: cause.children.filter((c) => c.type === 'code_inline').map((c) => c.content) }
    }
    let head = 'ex-sbom(PID 1)於截圖期間意外結束,本次截圖作廢;ex-sbom.log 摘錄:'
    let reference = () => read(`${head}\nfatal error: x`).headings

    let cases = [
        ['反引號(三個以上)', ['fatal error: x', '```', '````js', 'goroutine 1']],
        ['直線(似表格)', ['fatal error: x', '| a | b |', '| --- | --- |']],
        ['換行(多行, 含空行)', ['fatal error: x', '', 'goroutine 1', '', 'main()']],
        ['似標題之文字', ['# fatal', '## 二、掃描結果', '---', '===']],
    ]
    for (let [name, excerpt] of cases) {
        it(`摘錄含${name}: 逐字在一個程式碼區塊內, 其後之章節仍為標題`, function() {
            let r = read([head, ...excerpt].join('\n'))
            assert.strict.deepStrictEqual(r.fences, [`${excerpt.slice(0, 6).join('\n')}\n`], r.md)
            assert.strict.deepStrictEqual(r.headings, reference(), r.md)
            assert.strict.ok(r.headings.includes('h3 後續章節'), r.md)
        })
    }

    it('原因首行含反引號、直線與似標題之文字: 整段在行內程式碼內, 逐字', function() {
        for (let cause of ['埠 18080 啟動失敗 `x` | y', '```開頭與結尾```', '# 似標題 ## ', 'a``b`c']) {
            let r = read(cause)
            assert.strict.deepStrictEqual(r.codes, [cause], r.md)
            assert.strict.deepStrictEqual([r.fences, r.headings], [[], reference()], r.md)
        }
    })

})


//R-EXSBOM-FAIL-01: ex-sbom 網頁爬取不完整者(exsbom.incomplete), 兩份 markdown 註明清單可能不全; 完整者不註明
describe('incomplete ex-sbom listing noted in the two markdown files', function() {

    let scan = { osv: { packages: [], mdText: '' }, grype: { matches: [] } }
    let ok = (incomplete) => ({ ok: true, error: null, overviewShot: null, componentShots: [{ name: 'a', version: '1.0.0', ids: [], shot: 'C:/x/pics/a.png' }], summary: [], removedRelationships: [], incomplete })
    let build = (exsbom) => buildReport({ target: 'prj/package.json', toolVersions: {}, scan, exsbom, date: '2027-01-02', picsPrefix: './pics/' })
    let list = (exsbomIncomplete) => buildUpdateListMd({ target: 'prj/package.json', date: '2027-01-02', updateList: { byOrigin: new Map(), cascades: [], untraced: [] }, exsbomIncomplete })

    it('result.md: 寫明原因與筆數, 位於 ex-sbom 段之截圖之前; 清單與其餘內容同完整者', function() {
        let md = build(ok([{ reason: 'expand-failed', count: 2 }, { reason: 'unnamed-card', count: 1 }]))
        let note = '註：本次 ex-sbom 網頁爬取不完整（2 個「顯示所有」未能展開、1 張漏洞卡片讀不到套件名），下列 ex-sbom 之截圖與漏洞套件清單可能不全。'
        assert.strict.ok(md.includes(note), md)
        assert.strict.ok(md.indexOf('使用 ex-sbom 通過網頁呈現：') < md.indexOf(note) && md.indexOf(note) < md.indexOf('![a (1.0.0)]'), md)
        assert.strict.equal(md.replace(`${note}\n\n`, ''), build(ok([])))
        assert.strict.equal(build(ok(undefined)), build(ok([])))
    })

    it('待更新套件.md: 不完整者多一行註記, 完整者不變', function() {
        let note = '> 註：本次 ex-sbom 網頁爬取不完整，ex-sbom 判定之漏洞套件可能有漏列（詳見掃描報告）。'
        assert.strict.ok(list(true).includes(note))
        assert.strict.equal(list(true).replace(`${note}\n\n`, ''), list(false))
        assert.strict.equal(list(undefined), list(false))
    })

    it('待更新套件.md: 兩個旗標皆未給時, 不註明截圖失敗, 亦不註明爬取不完整', function() {
        let md = buildUpdateListMd({ target: 'prj/package.json', date: '2027-01-02', updateList: { byOrigin: new Map(), cascades: [], untraced: [] } })
        assert.strict.ok(!md.includes('截圖失敗') && !md.includes('爬取不完整'), md)
    })

})


//R-REPORT-CODE-01: 兩份 markdown 之「掃描目標」以行內程式碼呈現呼叫端之路徑; 路徑可含反引號(Windows 檔名所允許), 所用之反引號長度須與內容中出現者不同, 否則提前結束而路徑被截斷
//以 CommonMark 之規則(起訖之反引號長度相同; 內容首尾皆為空格者各去一個)由測試端自行解讀, 不取自被測物所用之函數
describe('scan target shown as inline code', function() {

    let read = (md) => {
        let line = md.split('\n').find((l) => l.startsWith('- 掃描目標：')).slice('- 掃描目標：'.length)
        let open = /^`+/.exec(line)[0].length
        let rest = line.slice(open)
        let end = [...rest.matchAll(/`+/g)].find((v) => v[0].length === open)
        let s = rest.slice(0, end.index)
        if (s.startsWith(' ') && s.endsWith(' ') && s.trim() !== '') s = s.slice(1, -1)
        return { text: s, tail: rest.slice(end.index + open), line }
    }
    let both = (target) => [
        buildReport({ target, toolVersions: {}, scan: { osv: { packages: [], mdText: '' }, grype: { matches: [] } }, exsbom: null, date: '2026-12-30' }),
        buildUpdateListMd({ target, date: '2026-12-30', updateList: { byOrigin: new Map(), cascades: [], untraced: [] } }),
    ].map(read)

    it('含反引號之路徑(一個、連續、首尾)完整呈現', function() {
        for (let target of ['C:/a`b/package.json', 'C:/a``b`c/package.json', '`x`', 'C:/a```', '``C:/a']) {
            for (let r of both(target)) assert.strict.deepStrictEqual([r.text, r.tail], [target, ''], r.line)
        }
    })

    it('不含反引號之路徑: 前後各一個反引號, 其間逐字為該路徑', function() {
        for (let target of ['C:/prj/package.json', 'C:\\開源 (x)\\p_q*r\\package.json']) {
            for (let r of both(target)) assert.strict.equal(r.line, `\`${target}\``)
        }
    })

})


//建議w-scan-dep調整.md(Gitea #27, 主控裁定 5): 待更新套件.md 寫明掃描範圍與「引入路徑只含正式相依樹」(updateList 取自只裝正式相依樹之 npm ls)
describe('buildUpdateListMd (scan scope)', function() {

    it('待更新套件.md 之標頭寫明掃描範圍, 無待更新項目時亦然', function() {
        let md = buildUpdateListMd({ target: 'prj/package.json', date: '2026-10-30', updateList: { byOrigin: new Map(), cascades: [] } })
        assert.strict.ok(md.includes('- 掃描範圍：僅 dependencies（正式相依樹，含其所附之執行檔）；devDependencies 之開發與建置工具不在範圍內（其風險由執行機自行掃描或以防毒軟體處理）；本清單之引入路徑亦只含正式相依樹。'), md)
        assert.strict.ok(md.indexOf('- 掃描目標：') < md.indexOf('- 掃描範圍：') && md.indexOf('- 掃描範圍：') < md.indexOf('本次無需連鎖更新之項目'), md)
    })

})
