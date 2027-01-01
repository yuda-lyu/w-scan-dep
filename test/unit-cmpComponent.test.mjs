import assert from 'assert'
import cmpComponent from '../src/cmpComponent.mjs'


//R-SHOT-ORDER-01: result.json 之 exsbom.components 依套件名(碼元次序)、再依版本排序(含 x.y.z 者在前依數值, 再依碼元次序), 與語系無關
describe('cmpComponent: order of exsbom.components', function() {

    let c = (name, version) => ({ name, version })
    //由小到大之期望次序(大寫字母之碼元在小寫之前; 9 在 10 之前; 無版本號者在後)
    let sorted = [
        c('B', '1.0.0'),
        c('a', '2.0.0'),
        c('b', '9.0.0'),
        c('b', '9.0.0-beta'),
        c('b', '9.1.0'),
        c('b', '10.0.0'),
        c('b', ''),
        c('b', 'abc'),
    ]

    it('任兩者之比較方向與期望次序一致, 同一者比較得 0', function() {
        for (let i = 0; i < sorted.length; i++) {
            assert.strict.equal(cmpComponent(sorted[i], sorted[i]), 0, `${i}`)
            for (let j = i + 1; j < sorted.length; j++) {
                assert.strict.ok(cmpComponent(sorted[i], sorted[j]) < 0, `${i} < ${j}`)
                assert.strict.ok(cmpComponent(sorted[j], sorted[i]) > 0, `${j} > ${i}`)
            }
        }
    })

    it('打散後排序皆回到期望次序', function() {
        for (let k of [1, 3, 5, 7]) {
            let mixed = sorted.map((_, i) => sorted[(i * k + 2) % sorted.length])
            assert.strict.deepStrictEqual(mixed.sort(cmpComponent), sorted, `step ${k}`)
        }
    })

    it('套件名依碼元次序, 不依語系(ä 在 z 之後)', function() {
        assert.strict.ok(cmpComponent(c('z', '1.0.0'), c('ä', '1.0.0')) < 0)
        assert.strict.ok(cmpComponent(c('ä', '1.0.0'), c('z', '1.0.0')) > 0)
    })

})
