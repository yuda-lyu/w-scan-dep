//unit-layout 之子行程: 以 module.registerHooks 把 wsemi/src/isPathInside.mjs 換成回固定答案之替身, 再載入 src/layout.mjs,
//印出替身收到之引數與 assertToolsOutside 之結果(R-PATHIN-01 之接線: 「嚴格位於其內」之判定取自 wsemi isPathInside, 本套件不另有分段比對)
//用法: node layoutWiringChild.mjs <替身之答案 true|false> <fdOut> <工具路徑>
import { registerHooks } from 'node:module'


let [answer, fdOut, exe] = process.argv.slice(2)
let stub = `export default function (fdBase, fp) { globalThis.insideCalls.push([fdBase, fp]); return ${answer === 'true'} }`

registerHooks({
    resolve(specifier, context, nextResolve) {
        if (specifier === 'wsemi/src/isPathInside.mjs') {
            return { url: `data:text/javascript,${encodeURIComponent(stub)}`, shortCircuit: true }
        }
        return nextResolve(specifier, context)
    },
})

globalThis.insideCalls = []
let { resolveLayout, assertToolsOutside } = await import('../../src/layout.mjs')

let thrown = null
try {
    assertToolsOutside([exe], resolveLayout(fdOut))
}
catch (err) {
    thrown = err.message
}
console.log(JSON.stringify({ thrown, calls: globalThis.insideCalls }))
