//測試輔助(不帶.test.中綴): 刪後回驗與落地判定之懸空連結夾具
import fs from 'fs'
import path from 'path'
import fsp from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'


//danglingJunction, 於p建一個指向不存在資料夾之junction(Windows不需權限), 回傳前確認前提: 連結本身在、跟進連結則不存在
export function danglingJunction(p) {
    fs.mkdirSync(path.dirname(p), { recursive: true })
    fs.symlinkSync(`${p}.gone`, p, 'junction')
    if (!fs.lstatSync(p).isSymbolicLink() || fs.existsSync(p)) throw new Error(`前提不成立: ${p} 不是懸空連結`)
}

//withNoopRm, 期間node:fs/promises之rm不做任何事(模擬刪除未生效而未拋錯), 使回驗成為唯一之把關
export async function withNoopRm(fn) {
    let bak = fsp.rm
    fsp.rm = async () => {}
    syncBuiltinESMExports()
    try {
        return await fn()
    }
    finally {
        fsp.rm = bak
        syncBuiltinESMExports()
    }
}
