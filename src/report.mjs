// 報告產製:結合範本結構 + 真實掃描資料 + ex-sbom 截圖 + 已知套件說明。
// 產出之 md 內圖片路徑相對於報告檔(位於 ROOT),截圖置於 ROOT/shots。
import { basename } from 'node:path'
import mdCode from 'wsemi/src/mdCode.mjs'
import mdCodeBlock from 'wsemi/src/mdCodeBlock.mjs'
import { PACKAGE_NOTES, GUIDE_URL, TOOLS, SCAN_SCOPE_NOTE } from './config.mjs'
import { resolveSystemName, mergePackageNotes } from './scanOpt.mjs'

const REPO_OF = Object.fromEntries(TOOLS.map((t) => [t.key, t.repo]))

// ex-sbom 網頁爬取不完整之原因(exsbom.incomplete,見 exsbom.mjs)→ 報告用語
const INCOMPLETE_TEXT = {
    'expand-failed': (n) => `${n} 個「顯示所有」未能展開`,
    'unnamed-card': (n) => `${n} 張漏洞卡片讀不到套件名`,
}

// 由掃描結果組出被標注漏洞之套件清單(以 osv 為主,grype 補充)
function flaggedPackages(scan) {
    const map = new Map()
    for (const p of scan.osv.packages) {
        if (!p.name) continue
        map.set(`${p.name}@${p.version}`, {
            name: p.name, version: p.version,
            osvVulns: p.vulns.map((v) => v.id),
            grypeVulns: [],
        })
    }
    for (const m of scan.grype.matches) {
        const k = `${m.name}@${m.version}`
        if (!map.has(k)) map.set(k, { name: m.name, version: m.version, osvVulns: [], grypeVulns: [] })
        map.get(k).grypeVulns.push(m.id)
    }
    return [...map.values()]
}

// systemName:報告內文中的系統名(單行非空白字串),未給或非預期則用中立說法(不提任何系統名);
// packageNotes:呼叫端的套件說明(套件名 → { heading?, body }),與預設說明合併(新增或覆寫);兩者皆由呼叫端傳入,見 scanOpt.mjs
export function buildReport({ target, toolVersions, scan, exsbom, date, picsPrefix = 'shots/', systemName, packageNotes }) {
    const L = []
    const pkgs = flaggedPackages(scan)
    const sys = resolveSystemName(systemName)
    const rel = (abs) => picsPrefix + basename(abs)

    L.push('# 依賴套件掃描報告')
    L.push('')

    // 掃描資訊
    L.push('## 掃描資訊')
    L.push('')
    L.push(`- 掃描日期：${date}`)
    L.push(`- 掃描目標：${mdCode(target)}`)
    L.push(`- 掃描範圍：${SCAN_SCOPE_NOTE}。`)
    L.push('')
    L.push('本次掃描所使用之各工具版本（取自執行當下之主幹清單 bin/manifest.json 所載之廠商發布版本，下載後已校驗 SHA-256 與大小，供業主查核）：')
    L.push('')
    L.push('| 工具 | 版本 | 來源 |')
    L.push('| --- | --- | --- |')
    for (const k of ['syft', 'grype', 'osv-scanner', 'ex-sbom']) {
        if (toolVersions[k]) {
            const repo = REPO_OF[k] ? `https://github.com/${REPO_OF[k]}` : '—'
            L.push(`| ${k} | ${toolVersions[k].version} | ${repo} |`)
        }
    }
    L.push('')

    // 一、掃描技術
    L.push('## 一、依賴套件掃描技術')
    L.push(`基於「SBOM 開源工具使用說明」所提及之工具進行${sys ? `${sys}之` : ''}依賴套件掃描：`)
    L.push(GUIDE_URL)
    L.push('')
    L.push(sys ? `1. 使用 syft 掃描${sys}安裝依賴` : '1. 使用 syft 掃描已安裝之依賴')
    L.push('2. 使用 grype 與 osv-scanner 依照各自資料庫去判斷所依賴之風險套件')
    L.push('')
    L.push('註：grype 未列於「Guide_to_SBOM_and_OSV_Tools」，但此為 syft 同家產品，資料庫 osv-scanner 相較更新比較完整。')
    L.push('')

    // 二、掃描結果
    L.push('## 二、掃描結果')
    L.push('')
    L.push('osv-scanner 掃描如下：')
    L.push('')
    L.push(scan.osv.mdText || '(osv-scanner 未回報任何漏洞)')
    L.push('')

    // grype 對照
    if (scan.grype.matches.length) {
        const g = scan.grype.matches.map((m) => `${m.name}(${m.version}) → ${m.id} [${m.severity}]`).join('；')
        L.push(`grype 掃描結果：${g}。`)
    } else {
        L.push('grype 掃描結果：未標注任何漏洞套件。')
    }
    L.push('')

    // ex-sbom 網頁呈現(截圖依套件名、版本排序,呈現較整齊)
    const exShots = [...(exsbom?.componentShots || [])].sort(
        (a, b) => (a.name || '').localeCompare(b.name || '') || (a.version || '').localeCompare(b.version || ''),
    )
    L.push('使用 ex-sbom 通過網頁呈現：')
    L.push('')
    const exFailed = exsbom?.ok === false
    if (exFailed) {
        // 原因首行;截圖期間意外結束者其後為 ex-sbom.log 摘錄,取前 6 行附於程式碼區塊(全文見 result.json 之 exsbom.error)
        const [head, ...excerpt] = String(exsbom.error || '').split('\n')
        L.push(`ex-sbom 截圖失敗，本次無截圖（${mdCode(head.replace(/;ex-sbom\.log 摘錄:$/, ''))}）。`)
        L.push('')
        if (excerpt.length) {
            L.push('ex-sbom 結束前之輸出（摘錄）：')
            L.push('')
            L.push(mdCodeBlock(excerpt.slice(0, 6).join('\n')))
            L.push('')
        }
    }
    const incomplete = exFailed ? [] : (exsbom?.incomplete || [])
    if (incomplete.length) {
        const why = incomplete.map((x) => INCOMPLETE_TEXT[x.reason](x.count)).join('、')
        L.push(`註：本次 ex-sbom 網頁爬取不完整（${why}），下列 ex-sbom 之截圖與漏洞套件清單可能不全。`)
        L.push('')
    }
    const removed = exFailed ? [] : (exsbom?.removedRelationships || [])
    if (removed.length) {
        const list = removed.map((r) => `${r.from} ${r.relationshipType} ${r.to}`).join('、')
        L.push(`註：本次 SBOM 之相依關係含循環，ex-sbom（v0.2.0）無法處理含循環之相依關係，故交給 ex-sbom 之 SBOM 副本剔除 ${removed.length} 筆構成循環之關係（只影響下方拓撲之層級呈現，不影響 osv-scanner 與 grype 之結果）：${list}。`)
        L.push('')
    }
    if (exsbom?.overviewShot) {
        L.push(`![ex-sbom 拓撲總覽](${rel(exsbom.overviewShot)})`)
        L.push('')
    }
    for (const c of exShots) {
        L.push(`![${c.name} (${c.version})](${rel(c.shot)})`)
        L.push('')
    }

    // ex-sbom(依其內建漏洞資料庫)判定之漏洞套件清單(與上方截圖逐一對應)
    const exPkgs = exShots
    if (exPkgs.length) {
        const exList = exPkgs.map((c) => `${c.name}(${c.version})`).join('、')
        L.push(`ex-sbom(依其內建漏洞資料庫)判定為漏洞之套件共 ${exPkgs.length} 個，分別為：${exList}。`)
        L.push('')
    }

    // 摘要句(資料驅動)
    if (exsbom?.summary?.length) {
        const lvl = exsbom.summary.map((s) => `${s.title.replace(/\s*[（(].*$/, '').trim()}(${s.badge})`).join('、')
        L.push(`ex-sbom 拓撲分層漏洞概況：${lvl}。`)
        L.push('')
    }

    // 三項工具之綜合(去重,以套件名為單位;各工具資料庫不同故標注範圍略有差異)
    const allNames = new Set([...pkgs.map((p) => p.name), ...exPkgs.map((c) => c.name)].filter(Boolean))
    const toolsText = exFailed ? 'osv-scanner 與 grype 兩項工具(各自資料庫不同；ex-sbom 截圖失敗，未納入)' : 'osv-scanner、grype 與 ex-sbom 三項工具(各自資料庫不同)'
    if (allNames.size) {
        L.push(`綜合 ${toolsText}，本次被標注為漏洞之套件(以套件名去重)共 ${allNames.size} 種：${[...allNames].join('、')}。`)
    } else {
        L.push(exFailed ? '本次 osv-scanner 與 grype 未偵測到被標注為漏洞之套件(ex-sbom 截圖失敗，未納入)。' : '本次掃描未偵測到被標注為漏洞之套件。')
    }
    L.push('')

    // 套件說明(命中預設說明或呼叫端說明者;三項工具任一標注即納入;順序:預設者在前〔被覆寫者位置不變〕,呼叫端新增者其後)
    // 換行壓縮(連續 3 個以上之換行壓為 2 個)只及於以上由本套件組成之內容;說明之 heading、body 原樣輸出,一字不動(含其內之連續換行與首尾空白)
    let md = L.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd()
    for (const [name, note] of mergePackageNotes(PACKAGE_NOTES, packageNotes)) {
        if (allNames.has(name)) md += `\n\n${note.heading}\n\n${note.body}`
    }
    return md + '\n'
}
