// 各漏洞套件截圖之檔名(R-SHOT-NAME-01)

/**
 * 建立一次掃描用之命名函數:以「套件名@版本」得檔名 vuln-<淨化後>.png,同一次掃描內不重複。
 * 淨化為把英數、_ . @ - 以外之連續字元換成一個 _,故不同之套件可得同一檔名(如 @a/b 與 @a_b、非英數之名稱);
 * Windows 之檔名不分大小寫,僅大小寫不同者亦為同一檔。與已給出之檔名重複者(不分大小寫)依序加 -2、-3…
 * @returns {Function} (key) => 檔名
 */
export function makeShotNamer() {
    const used = new Set()
    return (key) => {
        const base = `vuln-${key.replace(/[^\w.@-]+/g, '_')}`
        let name = base
        for (let i = 2; used.has(name.toLowerCase()); i++) name = `${base}-${i}`
        used.add(name.toLowerCase())
        return `${name}.png`
    }
}
