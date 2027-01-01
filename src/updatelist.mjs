// 待更新套件計算:對每個被標注之風險套件,自實際相依樹(npm ls)找出所有引入路徑,
// 定位每條路徑中「最底層的自有套件」(fix 起點)——只要它更新其直接依賴(風險套件本身,
// 或引入風險套件之外部中介),再由上層自有套件連鎖重發版,該漏洞即消失。
// 產出 z待更新套件.md:以「底層自有套件」分組列出待更新之外部套件 + 連鎖更新鏈。
// (2026-12-04 第 894 項: 追不出引入路徑之套件〔npm ls 失敗、回空樹或部分樹、套件名不可查詢〕明列於清單與 updateList.untraced,
//  不再略過;R-UPDATELIST-01)
// (2026-12-15: npm ls 改非同步並加時限〔runTool,逾時即樹狀結束;原 spawnSync 無時限且阻塞事件迴圈〕;stderr 片段先經 maskDiagText 才寫日誌。)
// (2027-01-02: 可查詢之風險套件二個以上時,先以 npm ls --all 一次取回整棵樹、於記憶體追路徑;取不到或樹中查無者才逐套件查詢,
//  故結果與原因同逐套件者。npm ls 之走訪與是否帶套件名無關,帶名者只是輸出時濾去與該名無關之節點;R-UPDATELIST-02)
import maskDiagText from 'wsemi/src/maskDiagText.mjs'
import mdCode from 'wsemi/src/mdCode.mjs'
import { SELF_OWNED, PACKAGE_NOTES, SCAN_SCOPE_NOTE } from './config.mjs'
import { runTool, timeoutMsFromEnv } from './proc.mjs'

export const NPM_LS_TIMEOUT_ENV = 'W_NPM_LS_TIMEOUT'
// 單次 npm ls 之輸出上限(位元組):含大型相依樹之完整 JSON,超過即視為無法啟動或輸出超量(重試一次,仍不行列為無法追出者)
export const NPM_LS_MAX_BUFFER = 128 * 1024 * 1024
// 對單一套件之 npm ls 於本機唯讀,通常數秒內結束(大型相依樹亦在十餘秒內);預設 60 秒容納極忙之機器。時限為單次 npm ls 之上限
export const NPM_LS_TIMEOUT_DEFAULT = 60

// 時限(毫秒)取自環境變數 W_NPM_LS_TIMEOUT(秒,正數,至多 2147483);未設為預設值,不合法即拋錯(不靜默改用預設)
export function npmLsTimeoutMs(env = process.env) {
    return timeoutMsFromEnv(NPM_LS_TIMEOUT_ENV, NPM_LS_TIMEOUT_DEFAULT, env)
}

const isOwn = (node) => node.root === true || SELF_OWNED(node.name)
const normFixed = (f) => (!f || f === '--' || f === '') ? '' : f

// 解析 osv markdown 表格 → 每列 { osvUrl, cvss, pkg, version, fixed }
function parseOsvTable(md) {
    const rows = []
    for (const line of (md || '').split('\n')) {
        if (!/^\|\s*https?:\/\//.test(line)) continue
        const c = line.split('|').map((s) => s.trim())
        // c[0]='' c[1]=url c[2]=cvss c[3]=eco c[4]=pkg c[5]=ver c[6]=fixed c[7]=source
        rows.push({ osvUrl: c[1], cvss: c[2], pkg: c[4], version: c[5], fixed: c[6] })
    }
    return rows
}

// 匯整所有風險葉套件(name@version) + 其修補版 / CVSS / 漏洞 ID
function collectLeaves(scan, exsbom) {
    const map = new Map()
    const get = (name, version) => {
        const k = `${name}@${version}`
        if (!map.has(k)) map.set(k, { name, version, ids: new Set(), cvss: '', fixed: '' })
        return map.get(k)
    }
    for (const r of parseOsvTable(scan.osv.mdText)) {
        const e = get(r.pkg, r.version)
        if (r.osvUrl) e.ids.add(r.osvUrl.split('/').pop())
        if (!e.cvss) e.cvss = r.cvss
        if (!normFixed(e.fixed) && normFixed(r.fixed)) e.fixed = r.fixed
    }
    for (const m of scan.grype.matches) {
        const e = get(m.name, m.version)
        if (m.id) e.ids.add(m.id)
        if (!normFixed(e.fixed) && m.fixedIn) e.fixed = m.fixedIn
    }
    for (const c of exsbom?.componentShots || []) {
        const e = get(c.name, c.version)
        for (const id of c.ids || []) e.ids.add(id)
    }
    // osv.json 有而 markdown 表格未列者(如表格格式改版而解析不到)亦納入,與 result.md 之綜合清單(取自 osv.json)一致
    for (const p of scan.osv.packages || []) {
        if (map.has(`${p.name}@${p.version}`)) continue
        const e = get(p.name, p.version)
        for (const v of p.vulns) if (v.id) e.ids.add(v.id)
    }
    return [...map.values()].map((e) => ({ ...e, ids: [...e.ids] }))
}

// 追不出引入路徑之原因(固定詞彙,不帶 npm 之輸出)
const UNTRACED = {
    name: '套件名含 npm 套件名以外之字元，未查詢',
    noOutput: 'npm ls 無有效輸出',
    timeout: `npm ls 逾時未完成（可設環境變數 ${NPM_LS_TIMEOUT_ENV} 調整時限）`,
    error: 'npm ls 回報錯誤，其相依樹中查無此版本之引入路徑',
    noPath: '相依樹中查無此版本之引入路徑',
}

// 可放進 npm ls 命令列之套件名字元(經 shell,先驗字元避免命令注入)
const isQueryable = (name) => /^[@a-z0-9._/-]+$/i.test(name)

// npm ls --all --json(於 target 執行):一次取回整棵樹;取不到(逾時、無法啟動、輸出超量、非 JSON)回 null,由呼叫端退回逐套件查詢
async function npmLsAll(target, log, timeoutMs, env) {
    try {
        const r = await runTool('npm ls --all --json', [], {
            label: 'npm ls --all', timeoutMs, envName: NPM_LS_TIMEOUT_ENV, env, cwd: target, shell: true, maxBuffer: NPM_LS_MAX_BUFFER,
        })
        const j = JSON.parse(r.stdout)
        if (j && typeof j === 'object') return j
    }
    catch (e) {
        if (e.timedOut) log(`[update-list] ${e.message}`)
    }
    log('[update-list] 一次取回相依樹未成，改逐套件查詢')
    return null
}

// npm ls <name> --json(於 target 執行),回傳 { tree };取不到回 { why: 原因 }。
// 經 runTool(本套件之外部指令執行器:非同步、單次時限、逾時即樹狀結束、環境變數以秒設時限,與 readCallerRegistry 之 npm config 同一機制)。
// Windows 之 npm 為 npm.cmd,須經 shell;以字串命令避免 DEP0190。
// name 來自掃描結果之套件名,先驗字元避免命令注入。
// npm ls 遇問題會以非 0 結束但 stdout 仍含合法 JSON;偶發空輸出(或無法啟動、輸出超量)則重試一次。逾時不重試(同一指令卡住,再等一輪只是加倍等待),直接回逾時原因。
// stderr 片段寫入日誌前先經 maskDiagText(遮憑證、單行化、超過 120 個 code point 者截斷並接 ...;npm 之 stderr 可能含倉庫網址帳密或權杖)
async function npmLs(target, name, log, timeoutMs, env) {
    if (!isQueryable(name)) return { why: UNTRACED.name }
    for (let attempt = 0; attempt < 2; attempt++) {
        let r
        try {
            r = await runTool(`npm ls ${name} --json`, [], {
                label: `npm ls ${name}`, timeoutMs, envName: NPM_LS_TIMEOUT_ENV, env, cwd: target, shell: true, maxBuffer: NPM_LS_MAX_BUFFER,
            })
        }
        catch (e) {
            if (e.timedOut) {
                // 逾時之說明(稱呼、時限、子行程樹是否確已結束、可調之環境變數)取自 runTool 之訊息,不另寫一份(另寫者曾於結束未確認時仍稱「已結束」)
                log(`[update-list] ${e.message}`)
                return { why: UNTRACED.timeout }
            }
            r = { stdout: '', stderr: e.message } // 無法啟動或輸出超量:視同無輸出
        }
        try {
            const j = JSON.parse(r.stdout)
            if (j && typeof j === 'object') return { tree: j }
        } catch { /* 空或非 JSON,下方重試/回報 */ }
        if (attempt === 1) {
            log(`[update-list] npm ls ${name} 無有效輸出（stdout ${((r.stdout || '').trim().length)} 字元；stderr: ${maskDiagText(r.stderr || '', [], { oneline: true, maxLen: 120 })}）`)
        }
    }
    return { why: UNTRACED.noOutput }
}

// DFS 找出 root→(name@version 節點) 的所有路徑(每節點 {name, version, root?})
function findPaths(tree, leafName, leafVersion) {
    const out = []
    const walk = (node, name, path) => {
        const here = [...path, { name, version: node.version }]
        if (name === leafName && node.version === leafVersion) out.push(here)
        for (const [dn, dnode] of Object.entries(node.dependencies || {})) walk(dnode, dn, here)
    }
    const root = { name: tree.name, version: tree.version, root: true }
    for (const [dn, dnode] of Object.entries(tree.dependencies || {})) walk(dnode, dn, [root])
    return out
}

// 由一條路徑求 fix 起點:最深之自有節點(含 root),其下一節點即待更新之依賴
function fixEdge(path) {
    let lastOwn = 0
    for (let i = 0; i < path.length - 1; i++) if (isOwn(path[i])) lastOwn = i
    const origin = path[lastOwn]
    const dep = path[lastOwn + 1]
    // 連鎖更新鏈:自 fix 起點往上至 root 之自有節點(bottom → top)
    const chain = path.slice(0, lastOwn + 1).filter(isOwn).reverse()
    return { origin, dep, chain }
}

const label = (n) => n.root ? `主系統 package.json（${n.name}）` : n.name

// 計算待更新結構(非同步:以 npm ls 追引入路徑〔見上〕,結果順序同掃描結果之順序)。timeoutMs 為單次 npm ls 之時限(毫秒,預設 NPM_LS_TIMEOUT_DEFAULT 秒;WScanDep 傳入 npmLsTimeoutMs() 之值);env 為 npm ls 之環境變數(預設 process.env)
export async function computeUpdateList(target, scan, exsbom, log = console.log, { timeoutMs = NPM_LS_TIMEOUT_DEFAULT * 1000, env = process.env } = {}) {
    const leaves = collectLeaves(scan, exsbom)
        .filter((l) => !Object.hasOwn(PACKAGE_NOTES, l.name)) // vue/xlsx 屬已知案例(見報告),不列入連鎖更新
    const byOrigin = new Map()   // originLabel -> Map(depKey -> record)
    const cascades = []          // { leaf, chainStr }
    const untraced = [] // { name, version, ids, cvss, fixed, reason }:追不出引入路徑者

    // 只有一個可查詢者時逐套件查詢即只起一次 npm ls,不另取整棵樹
    const whole = leaves.filter((l) => isQueryable(l.name)).length > 1 ? await npmLsAll(target, log, timeoutMs, env) : null

    for (const leaf of leaves) {
        let ls = null
        let paths = whole && isQueryable(leaf.name) ? findPaths(whole, leaf.name, leaf.version) : []
        if (paths.length === 0) {
            ls = await npmLs(target, leaf.name, log, timeoutMs, env)
            paths = ls.tree ? findPaths(ls.tree, leaf.name, leaf.version) : []
        }
        if (paths.length === 0) {
            // npm ls 遇相依問題亦帶 error 而樹仍完整,故只在查無引入路徑時才依 error 區分原因
            const reason = ls.why || (ls.tree.error ? UNTRACED.error : UNTRACED.noPath)
            log(`[update-list] ${leaf.name}@${leaf.version} 追不出引入路徑：${reason}`)
            untraced.push({ name: leaf.name, version: leaf.version, ids: leaf.ids, cvss: leaf.cvss, fixed: normFixed(leaf.fixed), reason })
            continue
        }
        for (const p of paths) {
            const { origin, dep, chain } = fixEdge(p)
            const oLabel = label(origin)
            const direct = dep.name === leaf.name  // fix 起點是否直接依賴風險套件
            if (!byOrigin.has(oLabel)) byOrigin.set(oLabel, new Map())
            const depKey = `${dep.name}@${dep.version}->${leaf.name}@${leaf.version}`
            byOrigin.get(oLabel).set(depKey, {
                depName: dep.name, depVersion: dep.version, direct,
                leafName: leaf.name, leafVersion: leaf.version,
                fixed: normFixed(leaf.fixed), ids: leaf.ids, cvss: leaf.cvss,
            })
            cascades.push({
                leaf: `${leaf.name}@${leaf.version}`,
                chainStr: chain.map((n) => n.root ? '主系統' : n.name).join(' → '),
            })
        }
    }
    // 依套件名、版本排序,不隨掃描結果之順序而變
    untraced.sort((a, b) => `${a.name}`.localeCompare(`${b.name}`) || `${a.version}`.localeCompare(`${b.version}`))
    return { byOrigin, cascades, untraced }
}

// 漏洞編號與 CVSS 之括號內文字
const idText = (rec) => rec.ids.length ? `${rec.ids.join(', ')}${rec.cvss ? `, CVSS ${rec.cvss}` : ''}` : (rec.cvss ? `CVSS ${rec.cvss}` : '')

// 追不出引入路徑之套件一節(R-UPDATELIST-01)
function untracedSection(untraced, no) {
    const L = [`## ${no}、無法追出引入路徑之套件`, '']
    L.push('下列套件被掃描工具標注，但追不出其引入路徑，未列入待更新清單，請人工確認引入來源與修補版本：')
    L.push('')
    for (const rec of untraced) {
        const ids = idText(rec)
        L.push(`- [ ] **${rec.name}@${rec.version}**${ids ? `（${ids}）` : ''}${rec.fixed ? `；修補版 ${rec.fixed}` : ''}`)
        L.push(`  - 原因：${rec.reason}`)
    }
    L.push('')
    return L
}

// 產製 z待更新套件.md
export function buildUpdateListMd({ target, date, updateList, exsbomFailed = false, exsbomIncomplete = false }) {
    const { byOrigin, cascades, untraced = [] } = updateList
    const L = []
    L.push('# 待更新套件清單')
    L.push('')
    L.push(`- 產生日期：${date}`)
    L.push(`- 掃描目標：${mdCode(target)}`)
    L.push(`- 掃描範圍：${SCAN_SCOPE_NOTE}；本清單之引入路徑亦只含正式相依樹。`)
    L.push('')
    // ex-sbom 截圖失敗時,其判定之漏洞套件未納入(2026-10-29,Gitea #24)
    if (exsbomFailed) {
        L.push('> 註：本次 ex-sbom 截圖失敗，本清單只依 osv-scanner 與 grype 之結果，ex-sbom 判定之漏洞套件未納入。')
        L.push('')
    }
    if (exsbomIncomplete) {
        L.push('> 註：本次 ex-sbom 網頁爬取不完整，ex-sbom 判定之漏洞套件可能有漏列（詳見掃描報告）。')
        L.push('')
    }
    L.push('> 原理：每個風險套件都由一或多個「最底層之自有套件」引入。只要該底層自有套件更新其直接依賴')
    L.push('>（風險套件本身，或引入風險套件之外部中介套件），再由上層自有套件連鎖重發版（cascade），')
    L.push('> 該漏洞即可消除。以下依「底層自有套件（修復起點）」分組，列出各自需更新之外部套件。')
    L.push('> 註：vue、xlsx 屬已知案例（框架升級／誤報），詳見掃描報告，不列於本連鎖更新清單。')
    L.push('')

    if (byOrigin.size === 0) {
        // 有追不出者時不得稱無需更新:其是否需更新無從判斷
        if (untraced.length) return [...L, ...untracedSection(untraced, '一')].join('\n')
        L.push('本次無需連鎖更新之項目（未偵測到可經套件更新修復之風險套件，或風險套件均為已知案例）。')
        L.push('')
        return L.join('\n')
    }

    // 依 origin 名稱排序(主系統置頂)
    const origins = [...byOrigin.keys()].sort((a, b) => {
        if (a.startsWith('主系統')) return -1
        if (b.startsWith('主系統')) return 1
        return a.localeCompare(b)
    })

    L.push('## 一、待更新套件（依底層自有套件分組）')
    L.push('')
    for (const o of origins) {
        L.push(`### ${o}`)
        for (const rec of byOrigin.get(o).values()) {
            const ids = idText(rec)
            if (rec.direct) {
                const to = rec.fixed ? `→ ${rec.fixed}` : '→ ⚠ 目前無修補版／需查最新版'
                L.push(`- [ ] 更新 **${rec.depName}**：${rec.depVersion} ${to}`)
                L.push(`  - 清除漏洞：${rec.leafName}@${rec.leafVersion}（${ids}）`)
            } else {
                const need = rec.fixed ? `需其引入之 ${rec.leafName} ≥ ${rec.fixed}` : `目前 ${rec.leafName} 無修補版／需查最新版`
                L.push(`- [ ] 更新 **${rec.depName}**（現 ${rec.depVersion}；其傳遞引入 ${rec.leafName}@${rec.leafVersion}）`)
                L.push(`  - 升至不再引入風險版本之 ${rec.depName}，${need}；或於此自有套件加 npm \`overrides\` 強制 ${rec.leafName}`)
                L.push(`  - 清除漏洞：${rec.leafName}@${rec.leafVersion}（${ids}）`)
            }
        }
        L.push('')
    }

    // 連鎖更新鏈(去重)
    L.push('## 二、連鎖更新鏈（由底層往上重發版之順序）')
    L.push('')
    const seen = new Set()
    const byLeaf = new Map()
    for (const c of cascades) {
        const k = `${c.leaf}|${c.chainStr}`
        if (seen.has(k)) continue
        seen.add(k)
        if (!byLeaf.has(c.leaf)) byLeaf.set(c.leaf, [])
        byLeaf.get(c.leaf).push(c.chainStr)
    }
    for (const [leaf, chains] of [...byLeaf.entries()].sort()) {
        L.push(`- **${leaf}**`)
        for (const ch of chains) L.push(`  - ${ch}`)
    }
    L.push('')
    L.push('> 說明：以「nodemailer」為例，`w-email → w-web-sso → 主系統` 表示先於 w-email 更新 nodemailer 並發版，')
    L.push('> w-web-sso 再更新 w-email 發版，最後主系統更新 w-web-sso。逐層重發即完成連鎖更新。')
    L.push('')
    if (untraced.length) L.push(...untracedSection(untraced, '三'))
    return L.join('\n')
}
