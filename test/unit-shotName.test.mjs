import assert from 'assert/strict'
import { makeShotNamer } from '../src/shotName.mjs'


//R-SHOT-NAME-01: 同一次掃描內各漏洞套件之截圖檔名互不相同(Windows 檔名不分大小寫), 寫入檔案後與元件之對應見 api-wsdShots.test.mjs
describe('makeShotNamer', function() {

    let names = (keys) => {
        let f = makeShotNamer()
        return keys.map((k) => f(k))
    }

    it('不重複者: vuln-<套件名@版本>.png, 英數與 _ . @ - 以外之連續字元換成一個 _', function() {
        assert.deepEqual(names(['semver@7.0.0', '@scope/pkg@1.2.3-beta.1', 'a b//c@1']), ['vuln-semver@7.0.0.png', 'vuln-@scope_pkg@1.2.3-beta.1.png', 'vuln-a_b_c@1.png'])
    })

    it('淨化後相同者依序加 -2、-3: / 與 _、非英數之名稱', function() {
        assert.deepEqual(names(['@a/b@1', '@a_b@1', '@a b@1']), ['vuln-@a_b@1.png', 'vuln-@a_b@1-2.png', 'vuln-@a_b@1-3.png'])
        assert.deepEqual(names(['中文@1', '日本@1']), ['vuln-_@1.png', 'vuln-_@1-2.png'])
    })

    it('僅大小寫不同者亦加序號, 各保留自己之大小寫', function() {
        assert.deepEqual(names(['Foo@1', 'foo@1', 'FOO@1']), ['vuln-Foo@1.png', 'vuln-foo@1-2.png', 'vuln-FOO@1-3.png'])
    })

    it('加了序號之檔名若已被他套件用掉, 取下一個序號', function() {
        assert.deepEqual(names(['a@1-2', 'a@1', 'A@1']), ['vuln-a@1-2.png', 'vuln-a@1.png', 'vuln-A@1-3.png'])
        assert.deepEqual(names(['a@1', 'a@1', 'a@1-2']), ['vuln-a@1.png', 'vuln-a@1-2.png', 'vuln-a@1-2-2.png'])
    })

    it('各次掃描各自計數', function() {
        assert.deepEqual([names(['a@1']), names(['a@1'])], [['vuln-a@1.png'], ['vuln-a@1.png']])
    })

})
