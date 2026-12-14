import fs from 'fs'
import path from 'path'
import assert from 'assert'
import { makeRelease, putMirror, makeFakePkg } from './tools/fakeBins.mjs'
import { runDateChild } from './tools/runDateChild.mjs'


//R-DATE-01: 報告日期(result.json之date、result.md之掃描日期、待更新套件.md之產生日期)為執行主機本地之日曆日, 格式YYYY-MM-DD(年份4位補零),
//取自wsemi nowDay2str。語意依主機時區(本機日), 不是UTC日; 以子行程之env.TZ指定時區、固定「現在」之時刻驗之(R-DATE-01 盤點與對應測試)
//掃描工具、npm install以替身(test/tools/wsdStubs.mjs), W_BIN_MIRROR指本機資料夾、W_BIN_OFFLINE=1, 不連外網
//CHILD_TIMEOUT_MS: 每案之子行程連續掃描7次(各次照常起npm config list), 閒置時約20至30秒, 全機CPU滿載時曾逾120秒(2026-12-14);
//只作防掛之上限(非效能要求), 故放寬為10分鐘; mocha之時限須大於它, 使逾時由runDateChild結束子行程並附其輸出
const CHILD_TIMEOUT_MS = 600000

describe(`WScanDep report date (R-DATE-01)`, function() {
    this.timeout(CHILD_TIMEOUT_MS + 60000)

    let fdt = path.resolve('./test/_tmp/reportDate')
    let fdPkg = path.join(fdt, 'pkg')
    let fpIn = path.join(fdt, 'prj/package.json')
    let mirror = path.join(fdt, 'mirror')

    //跨月(UTC 03-01 23:30)、跨年(UTC 12-31 20:00)、閏日(UTC 02-29 03:00): 本地日與UTC日不同之時刻;
    //07-01 07:30: 洛杉磯夏令時間之00:30(忽略夏令即成06-30); 05-31 15:50與16:01: 台北午夜前十分鐘與後一分鐘(假時鐘依真實時間前進, 午夜前留餘裕);
    //0050年: 年份補零
    let instants = ['2026-03-01T23:30:00Z', '2026-12-31T20:00:00Z', '2028-02-29T03:00:00Z', '2026-07-01T07:30:00Z', '2026-05-31T15:50:00Z', '2026-05-31T16:01:00Z', '0050-03-04T12:00:00Z']
    //offsets: 一月與七月之getTimezoneOffset()
    let zones = [
        { tz: 'Asia/Taipei', offsets: [-480, -480], days: ['2026-03-02', '2027-01-01', '2028-02-29', '2026-07-01', '2026-05-31', '2026-06-01', '0050-03-04'] },
        { tz: 'America/Los_Angeles', offsets: [480, 420], days: ['2026-03-01', '2026-12-31', '2028-02-28', '2026-07-01', '2026-05-31', '2026-05-31', '0050-03-04'] },
        { tz: 'UTC', offsets: [0, 0], days: ['2026-03-01', '2026-12-31', '2028-02-29', '2026-07-01', '2026-05-31', '2026-05-31', '0050-03-04'] },
    ]
    let env = null

    before(function() {
        fs.rmSync(fdt, { recursive: true, force: true })
        fs.mkdirSync(path.join(fdt, 'prj'), { recursive: true })
        fs.writeFileSync(fpIn, JSON.stringify({ name: 'prj', version: '1.0.0', dependencies: {} }))
        let A = makeRelease(path.join(fdt, 'work'), { 'syft': '9.9.9', 'grype': '8.8.8', 'osv-scanner': '7.7.7', 'ex-sbom': '0.2.0' })
        putMirror(mirror, A.manifest, A.finals)
        makeFakePkg(fdPkg, A.manifest)
        //子行程之npm設定與本機隔離(npm config list照常執行但不讀使用者層、全域層之設定檔)
        env = { W_BIN_MIRROR: mirror, W_BIN_OFFLINE: '1', npm_config_userconfig: path.join(fdt, 'none-user.npmrc'), npm_config_globalconfig: path.join(fdt, 'none-global.npmrc'), npm_config_registry: 'http://127.0.0.1:9/' }
    })

    after(function() {
        fs.rmSync(fdt, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
    })

    let run = (tz, name, o) => {
        let spec = { mode: 'wsd', entry: path.join(fdPkg, 'src/WScanDep.mjs'), fpIn, fdOut: path.join(fdt, name), spdx: path.resolve('./test/fixtures/cycle.spdx.json'), ...o }
        return runDateChild(tz, spec, { env: { ...env, W_BIN_CACHE: path.join(fdt, `cache-${name}`) }, timeoutMs: CHILD_TIMEOUT_MS })
    }

    //每次掃描於取得日期後模擬跨午夜(advanced): 三個輸出仍為同一日
    zones.forEach((z, k) => {
        it(`should write the local calendar date of the host (${z.tz}), taken once per scan, as YYYY-MM-DD into result.json, result.md and the update list (R-DATE-01)`, async function() {
            let got = await run(z.tz, `z${k}`, { instants })
            //env.TZ確已生效(否則下列斷言不能區分本地日與UTC日、有無夏令); 假時鐘確已生效由runDateChild核對
            assert.strict.deepStrictEqual(got.offsets, z.offsets)
            assert.strict.deepStrictEqual(got.results, z.days.map((d) => ({ r: 'ok', advanced: true, json: d, md: d, up: d })))
        })
    })

    //接線: 日期取自wsemi nowDay2str(替身), 三個輸出皆為其回傳值; 本套件不自組日期
    it(`should take the date of all three outputs from wsemi nowDay2str (R-DATE-01 wiring)`, async function() {
        let got = await run('UTC', 'wiring', { instants: instants.slice(0, 1), stubDay: 'STUB-DAY' })
        assert.strict.deepStrictEqual(got.results, [{ r: 'ok', advanced: true, json: 'STUB-DAY', md: 'STUB-DAY', up: 'STUB-DAY' }])
    })

    //鑑別前提: 有時刻使各時區之本地日互異、與UTC日不同
    it(`should use instants whose local day differs between the zones and from UTC (premise of the cases above)`, function() {
        let [tpe, la, utc] = zones.map((z) => z.days)
        assert.ok(tpe.some((d, i) => d !== utc[i]), 'no instant separates Taipei from UTC')
        assert.ok(la.some((d, i) => d !== utc[i]), 'no instant separates Los_Angeles from UTC')
        assert.ok(tpe.some((d, i) => d !== la[i]), 'no instant separates Taipei from Los_Angeles')
        for (let days of [tpe, la, utc]) {
            assert.strict.equal(days.length, instants.length)
        }
    })
})
