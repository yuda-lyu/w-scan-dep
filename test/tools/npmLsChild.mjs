//api-updatelistTimeout.test.mjs 之子行程(測試輔助, 不帶.test.中綴): 於獨立行程跑 computeUpdateList, 使 npm ls 卡住時由外層測試依牆鐘時間判懸置並結束本行程樹
//輸入: 環境變數 NPM_LS_CASE(JSON: { target, scan, timeoutMs })。輸出: 最後一行 `@@RESULT@@<JSON>`(untraced、cascades、日誌、等待期間事件迴圈之計時器觸發次數)
//事件迴圈之計時器每 20 毫秒觸發一次並計數: 同步等待(spawnSync)會使其在等待期間不觸發, 非同步等待則觸發數十次以上
import { computeUpdateList } from '../../src/updatelist.mjs'

const c = JSON.parse(process.env.NPM_LS_CASE)
const logs = []
let ticks = 0
const timer = setInterval(() => {
    ticks++
}, 20)

const ul = await computeUpdateList(c.target, c.scan, null, (m) => logs.push(m), { timeoutMs: c.timeoutMs })
clearInterval(timer)
process.stdout.write(`@@RESULT@@${JSON.stringify({ untraced: ul.untraced, cascades: ul.cascades, origins: [...ul.byOrigin.keys()], logs, ticks })}\n`)
