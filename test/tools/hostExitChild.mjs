//api-runToolHostExit.test.mjs 之子行程(測試輔助, 不帶.test.中綴)。角色由第 1 個引數指定, 其餘為 <case> <dir>:
//  host:   宿主程序(受測), 呼叫 runTool(時限 TIMEOUT_MS)至逾時, 把結果寫入 <dir>/result.json 後即不再持有任何自己之工作; 不呼叫 process.exit, 須自然結束
//            case 'orphan':   工具之孫行程已脫離父子鏈並握著工具之輸出管道(taskkill /T 追不到), 殺樹本身成功
//            case 'killfail': 令殺樹失敗(taskkill 回非 0、child.kill() 無作用), 工具仍存活
//  tool:   受 runTool 執行之工具: 寫下自己之 PID; case 'orphan' 起 mid; 其後長睡(TOOL_LIFE_MS, 防殘留)
//  mid:    起 detached 之 orphan(繼承工具之輸出管道)、寫下其 PID, 隨即結束(orphan 於是脫離父子鏈)
//  orphan: 睡 ORPHAN_LIFE_MS 後自行結束(防殘留)
import cp, { spawn } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { runTool } from '../../src/proc.mjs'

const TIMEOUT_MS = 8000 // runTool 之時限: 須長於「工具→mid→orphan 三個 node 起動」所需之時間
const ORPHAN_LIFE_MS = 50000 // 遠長於測試之看門狗: 宿主若被管道拖住, 即逾看門狗
const TOOL_LIFE_MS = 90000

const self = fileURLToPath(import.meta.url)
const [role, name, dir] = process.argv.slice(2)

const writePid = (file, pid) => fs.writeFileSync(path.join(dir, file), String(pid))

if (role === 'orphan') {
    setTimeout(() => process.exit(0), ORPHAN_LIFE_MS)
}
else if (role === 'mid') {
    const g = spawn(process.execPath, [self, 'orphan', name, dir], { detached: true, stdio: ['ignore', 1, 2], windowsHide: true })
    writePid('orphan.pid', g.pid)
    g.unref()
    setTimeout(() => process.exit(0), 300)
}
else if (role === 'tool') {
    writePid('tool.pid', process.pid)
    if (name === 'orphan') spawn(process.execPath, [self, 'mid', name, dir], { stdio: 'inherit', windowsHide: true })
    setTimeout(() => process.exit(0), TOOL_LIFE_MS)
}
else if (role === 'host') {
    if (name === 'killfail') {
        const real = cp.spawnSync
        cp.spawnSync = (file, args, o) => (/taskkill(\.exe)?$/i.test(String(file))
            ? { status: 1, signal: null, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), pid: 0, output: null }
            : real(file, args, o))
        cp.ChildProcess.prototype.kill = () => true
    }
    let out
    try {
        await runTool(process.execPath, [self, 'tool', name, dir], { label: 'tool', timeoutMs: TIMEOUT_MS, envName: 'W_TOOL_TIMEOUT' })
        out = { rejected: false }
    }
    catch (e) {
        out = { rejected: true, timedOut: e.timedOut === true, message: e.message }
    }
    fs.writeFileSync(path.join(dir, 'result.json'), JSON.stringify(out))
}
