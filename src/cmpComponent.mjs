// result.json 之 exsbom.components 次序(R-SHOT-ORDER-01):套件名(碼元次序)→ 版本(含 x.y.z 者在前、依數值,再依碼元次序);
// 與語系無關,同一輸入次序相同
import strCompareForVersion from 'wsemi/src/strCompareForVersion.mjs'

const cmpCode = (a, b) => (a < b ? -1 : a > b ? 1 : 0)
const isVer = (v) => strCompareForVersion(v, v) === 0
const cmpVer = (a, b) => (isVer(b) - isVer(a)) || (isVer(a) ? strCompareForVersion(a, b) : 0) || cmpCode(a, b)

export default (a, b) => cmpCode(a.name, b.name) || cmpVer(a.version, b.version)
