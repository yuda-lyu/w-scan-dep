//測試輔助(不帶.test.中綴, 不被runner當測試檔): 整個WScanDep流程之離線替身台, 供api-wsdRerun、api-wsdShots使用
//被測之src/原樣複製到獨立之假套件根, 掃描工具取自本機鏡像資料夾(W_BIN_MIRROR、W_BIN_OFFLINE=1); 所有外部程式(npm、syft、grype、osv-scanner、ex-sbom、netstat、powershell、taskkill等)皆以替身,
//未列出者一律拋錯, 不起任何真實子行程; 全域fetch只放行本機位址
//替身比真實少了什麼: npm install不產生node_modules與鎖定檔, ex-sbom只有標題頁而無上傳與分析, 瀏覽器只有本流程所用之方法——真實者見WScanDep.test.mjs、api-scanScope.test.mjs、api-exsbomPort.test.mjs
import fs from 'fs'
import path from 'path'
import http from 'http'
import cp from 'node:child_process'
import { EventEmitter } from 'events'
import { PassThrough } from 'stream'
import { syncBuiltinESMExports } from 'node:module'
import { pathToFileURL } from 'url'
import { makeRelease, putMirror, makeFakePkg } from './fakeBins.mjs'
import { writeScanOutput, fakeLsChild } from './wsdStubs.mjs'
import { ns, ps, row } from './portExecKit.mjs'


//EXSBOM_PID, 假ex-sbom之PID自此起每個遞減4: 不存在之行程(超出Windows實際會配發者); 對它之taskkill亦由替身處理, 不會殺到任何真行程
const EXSBOM_PID = 2147483644

//envOf, 使假套件根取用本機鏡像之環境變數
export const envOf = (h, cache) => ({ W_BIN_CACHE: cache, W_BIN_MIRROR: h.mirror, W_BIN_OFFLINE: '1' })

//childAfter, 於fn完成後才結束之假子行程(fn拋錯者離開碼1)
function childAfter(fn) {
    let c = new EventEmitter()
    c.pid = 0
    c.stdout = new PassThrough()
    c.stderr = new PassThrough()
    c.kill = () => true
    let finish = (code) => setImmediate(() => {
        c.stdout.end()
        c.stderr.end()
        c.emit('exit', code, null)
        c.emit('close', code, null)
    })
    Promise.resolve().then(fn).then(() => finish(0), () => finish(1))
    return c
}

//openWsd, 建立替身台; 回傳h:
//  h.WScanDep 被測函數; h.fdPkg 假套件根; h.calls 起過之外部程式種類(依序); h.installs 各次npm install之工作目錄; h.envs 各外部程式所收之環境變數[{ name, env }]; h.logs 主控台訊息
//  h.on 各階段之掛鉤(reset後為預設): config() → npm config之輸出物件; install(cwd)、tool(名稱, 引數)可為非同步(完成後子行程才結束, 拋錯即離開碼1); exsbom 'throw'(啟動即拋錯)或'serve'(以本機伺服器扮演)
//  h.close() 還原全部替身
export async function openWsd(fdt) {
    let fdPkg = path.join(fdt, 'pkg')
    let mirror = path.join(fdt, 'mirror')
    fs.rmSync(fdt, { recursive: true, force: true })
    fs.mkdirSync(fdt, { recursive: true })
    let A = makeRelease(path.join(fdt, 'work'), { 'syft': '9.9.9', 'grype': '8.8.8', 'osv-scanner': '7.7.7', 'ex-sbom': '0.2.0' })
    putMirror(mirror, A.manifest, A.finals)
    makeFakePkg(fdPkg, A.manifest)
    let spdx = fs.readFileSync(path.resolve('./test/fixtures/cycle.spdx.json'), 'utf8')

    let h = { fdt, fdPkg, mirror, manifest: A.manifest, calls: [], installs: [], envs: [], logs: [], servers: [], on: {} }
    h.reset = () => {
        h.calls = []
        h.installs = []
        h.envs = []
        h.logs = []
        h.on = {
            config: () => ({ registry: 'https://registry.example.invalid/' }),
            install: async () => {},
            tool: async () => {},
            exsbom: 'throw',
        }
    }
    h.reset()

    //serveExSbom, 以本行程內之伺服器扮演ex-sbom(標題頁), 其「行程」為PID固定之假子行程, 結束時一併關閉伺服器; 埠被占用時同真品: 該行程自行結束
    let serveExSbom = (opt) => {
        let c = new EventEmitter()
        c.pid = EXSBOM_PID - 4 * h.servers.length
        c.unref = () => {}
        let srv = http.createServer((req, res) => {
            res.setHeader('connection', 'close')
            res.end('<!doctype html><html><head><title>ex-sbom</title></head><body></body></html>')
        })
        let s = { port: Number(opt.env.PORT), child: c, live: true }
        s.end = () => {
            if (!s.live) return
            s.live = false
            srv.closeAllConnections()
            srv.close(() => c.emit('exit', 0, null))
        }
        c.kill = s.end
        srv.once('error', () => {
            s.live = false
            c.emit('exit', 0, null)
        })
        srv.listen(s.port, '127.0.0.1')
        h.servers.push(s)
        return c
    }

    //替身
    let bak = { spawn: cp.spawn, spawnSync: cp.spawnSync, fetch: globalThis.fetch, log: console.log }
    cp.spawn = (cmd, ...rest) => {
        let c = String(cmd)
        let opt = rest.find((v) => v && !Array.isArray(v) && typeof v === 'object') || {}
        h.envs.push({ name: (/^npm \S+/.exec(c) || /([^\\/]+)\.exe$/i.exec(c) || [c]).at(-1), env: { ...(opt.env || process.env) } })
        if (/^npm config /.test(c)) {
            h.calls.push('npm-config')
            return fakeLsChild({ status: 0, stdout: JSON.stringify(h.on.config(opt)), stderr: '' })
        }
        if (/^npm install/.test(c)) {
            h.calls.push('npm-install')
            h.installs.push(opt.cwd)
            return childAfter(() => h.on.install(opt.cwd, opt))
        }
        if (/^npm ls /.test(c)) {
            h.calls.push('npm-ls')
            return fakeLsChild({ status: 0, stdout: '{}', stderr: '' })
        }
        let name = (/([^\\/]+)\.exe$/i.exec(c) || [])[1] || ''
        if (['syft', 'grype', 'osv-scanner'].includes(name)) {
            h.calls.push(name)
            writeScanOutput(c, rest[0], spdx)
            return childAfter(() => h.on.tool(name, rest[0]))
        }
        if (name === 'ex-sbom') {
            h.calls.push(name)
            if (h.on.exsbom === 'serve') return serveExSbom(opt)
        }
        throw new Error(`intercepted spawn: ${name || c}`)
    }
    cp.spawnSync = (cmd, args, opt) => {
        let name = path.win32.basename(String(cmd)).toLowerCase().replace(/\.exe$/, '')
        let live = h.servers.filter((s) => s.live)
        let out = (stdout) => ({ status: 0, stdout: opt && opt.encoding ? stdout : Buffer.from(stdout), stderr: '' })
        if (name === 'netstat') return out(ns(live.map((s) => row('TCP', `127.0.0.1:${s.port}`, '0.0.0.0:0', 'LISTENING', String(s.child.pid)))))
        if (name === 'powershell') return out(ps(live.map((s) => [s.port, '0.0.0.0', 0, s.child.pid])))
        if (name === 'netsh' || name === 'tasklist' || name === 'chcp') return out('')
        if (name === 'taskkill') {
            for (let s of live) if (args.map(String).includes(String(s.child.pid))) s.end()
            return out('')
        }
        //測試夾具自己用之tar(makeRelease)於替身掛上之前已跑完, 其餘皆不該出現
        throw new Error(`intercepted spawnSync: ${name}`)
    }
    globalThis.fetch = (url, init) => {
        if (/^http:\/\/(127\.0\.0\.1|\[::1\]):/.test(String(url))) return bak.fetch(url, init)
        throw new Error(`network access is forbidden in tests: ${url}`)
    }
    console.log = (...m) => {
        h.logs.push(m.join(' '))
    }
    syncBuiltinESMExports()

    h.close = () => {
        for (let s of h.servers) s.end()
        cp.spawn = bak.spawn
        cp.spawnSync = bak.spawnSync
        globalThis.fetch = bak.fetch
        console.log = bak.log
        syncBuiltinESMExports()
    }
    h.importSrc = (name) => import(pathToFileURL(path.join(fdPkg, 'src', name)).href)
    try {
        h.WScanDep = (await h.importSrc('WScanDep.mjs')).default
    }
    catch (e) {
        h.close()
        throw e
    }
    return h
}

//mkPrj, 建立待掃描之專案, 回傳package.json之路徑
export function mkPrj(fd, name = 'prj') {
    fs.mkdirSync(fd, { recursive: true })
    let fp = path.join(fd, 'package.json')
    fs.writeFileSync(fp, JSON.stringify({ name, version: '1.0.0', dependencies: {} }))
    return fp
}

//gate, 事件閘門: wait為待放行之Promise, reached為已走到閘門之Promise
export function gate() {
    let g = {}
    g.wait = new Promise((resolve) => {
        g.open = resolve
    })
    g.reached = new Promise((resolve) => {
        g.arrive = resolve
    })
    return g
}

//fakeBrowserType, 只有截圖流程所用方法之假瀏覽器(交wpw.setBrowserTypeForTest): cards為[{ name, version, ids }], 各張截圖之內容為其「名稱@版本」, 可據以核對檔案與元件之對應;
//summary為層級摘要(預設一層); over為覆寫瀏覽器之方法(如close); expand={ ok, stuck }為頁面之「顯示所有」按鈕: ok顆點擊後消失, stuck顆點擊無效而一直在(ok者先被點)
export function fakeBrowserType(cards, summary, { expand = {}, over = {} } = {}) {
    let cur = null
    let { ok = 0, stuck = 0 } = expand
    let one = (over = {}) => {
        let l = { click: async () => {}, waitFor: async () => {}, count: async () => 0, scrollIntoViewIfNeeded: async () => {}, screenshot: async () => {}, ...over }
        l.first = () => l
        l.locator = () => one()
        l.getByText = () => one()
        l.nth = (i) => one({
            click: async () => {
                cur = cards[i]
            },
        })
        return l
    }
    let mkPage = () => {
        let nEval = 0
        return {
            goto: async () => {},
            setInputFiles: async () => {},
            screenshot: async ({ path: fp }) => fs.writeFileSync(fp, 'overview'),
            evaluate: async () => {
                nEval++
                return nEval === 1 ? (summary || [{ title: '第 0 級', badge: String(cards.length) }]) : { name: cur.name, version: cur.version, ids: cur.ids }
            },
            locator: (s) => {
                if (s.includes('顯示所有')) {
                    return one({
                        count: async () => ok + stuck,
                        click: async () => {
                            if (ok > 0) ok--
                        },
                    })
                }
                if (s.includes('.bg-red-50')) return one({ count: async () => cards.length })
                if (s === '#component-modal > div') return one({ screenshot: async ({ path: fp }) => fs.writeFileSync(fp, `${cur.name}@${cur.version}`) })
                return one()
            },
        }
    }
    return { launch: async () => ({ newContext: async () => ({ newPage: async () => mkPage() }), close: async () => {}, on: () => {}, once: () => {}, off: () => {}, isConnected: () => true, version: () => 'fake', ...over }) }
}
