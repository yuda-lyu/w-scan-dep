//測試輔助(不帶.test.中綴): 於 PATH 最前端放一個同名之假 taskkill.exe, 證明被測物以 System32 絕對路徑呼叫 taskkill(不經 PATH 以裸名尋找)
//
//why: 以裸名 'taskkill' 起行程時, 由 PATH 依序找 taskkill.exe;
//     PATH 前端若有一個同名檔(可由使用者可寫之資料夾放入), 結束子行程樹之動作即被它取代。本套件之 src/proc.mjs killTree 與 src/exsbom.mjs stopChild
//     皆經 wsemi execProcessKillPidSync(1.9.114 起以 System32 絕對路徑呼叫 taskkill), 不受影響(R-TREEKILL-PATH-01); 此工具供守門測試造出「PATH 前端有假 taskkill」之環境。
//假 taskkill.exe 為 System32\whoami.exe 之複本(無害: 收到 /F /T /PID 等引數即以離開碼 1 結束, 殺不了任何行程; 真 taskkill 對不存在之 PID 回 128)
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'

export const SYS32 = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32')

//makeHijackDir, 建立放有假 taskkill.exe 之資料夾(dir 須為測試自建之暫存夾), 回傳 dir
export function makeHijackDir(dir) {
    fs.mkdirSync(dir, { recursive: true })
    fs.copyFileSync(path.join(SYS32, 'whoami.exe'), path.join(dir, 'taskkill.exe'))
    return dir
}

//withHijackedPath, 暫時把 dir 置於 PATH 最前端執行 fn, 結束後還原
export async function withHijackedPath(dir, fn) {
    const bak = process.env.PATH
    process.env.PATH = `${dir}${path.delimiter}${bak}`
    try {
        return await fn()
    }
    finally {
        process.env.PATH = bak
    }
}

//deadPid, 取一個目前沒有行程之 PID(以免誤殺他人之行程)
export function deadPid() {
    let pid = 4000000
    const alive = () => {
        try {
            process.kill(pid, 0)
            return true
        }
        catch {
            return false
        }
    }
    while (alive()) pid += 4
    return pid
}

//bareTaskkillStatus, 以裸名 taskkill(依 PATH 尋找)對不存在之 PID 動作之離開碼: 真 taskkill 回 128、假者回 1; 供前提檢查(PATH 前端之假檔確實生效)
export function bareTaskkillStatus() {
    return spawnSync('taskkill', ['/F', '/T', '/PID', String(deadPid())], { windowsHide: true }).status
}

//treeScript, 供 node -e 之程式碼: 起一個 detached 之孫行程(睡 120 秒, 防殘留), 其 PID 寫入 pidFile, 自身亦睡 120 秒;
//孫行程為 detached: 只結束根行程時它續跑(非 detached 之後代會隨 node 父行程結束而結束, 測不出樹狀結束, 見 role-handler-for-command-windows §3)
export function treeScript(pidFile) {
    return [
        'const { spawn } = require("child_process")',
        'const fs = require("fs")',
        'const g = spawn(process.execPath, ["-e", "setTimeout(() => {}, 120000)"], { detached: true, stdio: "ignore", windowsHide: true })',
        `fs.writeFileSync(${JSON.stringify(pidFile)}, String(g.pid))`,
        'g.unref()',
        'setTimeout(() => {}, 120000)',
    ].join(';')
}

//pidAlive, 行程是否存在(EPERM 視為存在)
export function pidAlive(pid) {
    try {
        process.kill(pid, 0)
        return true
    }
    catch (e) {
        return e.code === 'EPERM'
    }
}

//waitFor, 條件輪詢(非固定延時): cond 為真即回傳 true, 逾 ms 回傳 false
export async function waitFor(cond, ms, step = 50) {
    const end = Date.now() + ms
    while (!cond()) {
        if (Date.now() >= end) return false
        await new Promise((resolve) => setTimeout(resolve, step))
    }
    return true
}
