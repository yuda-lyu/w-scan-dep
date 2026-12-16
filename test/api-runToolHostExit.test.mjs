import assert from 'assert'
import fs from 'fs'
import path from 'path'
import { spawn } from 'child_process'
import { pidAlive, waitFor } from './tools/taskkillHijack.mjs'


//R-EXTOOL-TIMEOUT-01: runTool 逾時(或殺樹失敗)之後, 呼叫端(宿主程序)不得因子行程之句柄或輸出管道而無法結束。
//以真子行程驗: 宿主(test/tools/hostExitChild.mjs 之 host 角色)呼叫 runTool 至逾時後不呼叫 process.exit, 量其自然結束之時間。
//修前版(逾時分支直接拋錯, 未卸下輸出串流、未 unref)於兩案皆逾看門狗(orphan 存活 50 秒、工具存活 90 秒)
describe('runTool 逾時後宿主程序可結束(真子行程)', function() {
    this.timeout(90000)

    let root = path.resolve('./test/_tmp/runToolHostExit')
    let tool = path.resolve('./test/tools/hostExitChild.mjs')
    let LIMIT_MS = 35000 //時限 8 秒 + 殺樹確認上限 10 秒 + 行程起動, 於平行全套之負載下仍有餘裕
    let dirs = []

    before(function() {
        fs.rmSync(root, { recursive: true, force: true })
    })

    afterEach(async function() {
        //本案自起之行程若殘留(缺陷時)由本檔結束之: 只對本案記下之 PID, 並回驗確已結束
        for (let dir of dirs) {
            for (let file of ['orphan.pid', 'tool.pid']) {
                let fp = path.join(dir, file)
                if (!fs.existsSync(fp)) continue
                let pid = Number(fs.readFileSync(fp, 'utf8'))
                if (!pidAlive(pid)) continue
                try {
                    process.kill(pid)
                }
                catch {
                    //已結束
                }
                assert.strict.ok(await waitFor(() => !pidAlive(pid), 10000), `${file} PID ${pid} 未能結束`)
            }
        }
        dirs = []
    })

    after(function() {
        fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
    })

    //runHost, 起宿主並等其自然結束; 逾 LIMIT_MS 即結束之並回 exited: false。回傳 { exited, code, ms, orphanAlive, result }
    let runHost = async (name) => {
        let dir = path.join(root, name)
        fs.mkdirSync(dir, { recursive: true })
        dirs.push(dir)
        let t0 = Date.now()
        let child = spawn(process.execPath, [tool, 'host', name, dir], { stdio: ['ignore', 'ignore', 'ignore'], windowsHide: true })
        let code = await new Promise((resolve) => {
            let timer = setTimeout(() => {
                child.removeAllListeners('exit')
                child.kill()
                resolve('timeout')
            }, LIMIT_MS)
            child.once('exit', (c) => {
                clearTimeout(timer)
                resolve(c)
            })
        })
        let ms = Date.now() - t0
        let pidFile = path.join(dir, 'orphan.pid')
        let orphanAlive = fs.existsSync(pidFile) && pidAlive(Number(fs.readFileSync(pidFile, 'utf8')))
        let resultFile = path.join(dir, 'result.json')
        let result = fs.existsSync(resultFile) ? JSON.parse(fs.readFileSync(resultFile, 'utf8')) : null
        return { exited: code !== 'timeout', code, ms, orphanAlive, result }
    }

    it('脫離父子鏈之孫行程仍握著輸出管道: 宿主於逾時後自然結束, 不等該孫行程', async function() {
        let r = await runHost('orphan')
        assert.strict.ok(r.result, '前提: 宿主已收到 runTool 之拋錯並寫下結果')
        assert.strict.strictEqual(r.result.timedOut, true, r.result.message)
        assert.strict.ok(r.result.message.includes('已結束 tool 子行程樹'), r.result.message) //前提: 殺樹本身成功(非 killfail 之情境)
        assert.strict.ok(r.exited, `宿主程序逾 ${LIMIT_MS} 毫秒仍未結束(管道拖住事件迴圈)`)
        assert.strict.strictEqual(r.code, 0)
        assert.strict.ok(r.orphanAlive, `前提: 宿主結束時孫行程仍存活(握著管道); 否則本案無鑑別力(宿主於 ${r.ms} 毫秒結束)`)
    })

    it('殺樹失敗(taskkill 回非 0、child.kill() 無作用): 仍拋逾時錯誤, 宿主不因子行程句柄與管道而無法結束', async function() {
        let r = await runHost('killfail')
        assert.strict.ok(r.result, '前提: 宿主已收到 runTool 之拋錯並寫下結果')
        assert.strict.strictEqual(r.result.timedOut, true, r.result.message)
        assert.strict.ok(r.result.message.includes('未確認成功(taskkill 離開碼 1)'), r.result.message) //前提: 走到「結束未確認」之分支
        assert.strict.ok(r.exited, `宿主程序逾 ${LIMIT_MS} 毫秒仍未結束(子行程句柄拖住事件迴圈)`)
        assert.strict.strictEqual(r.code, 0)
    })

})
