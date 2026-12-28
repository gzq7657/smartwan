// SPDX-License-Identifier: GPL-2.0-or-later
// node health-streaks.mjs path/to/smartwan-repo [--upstream]
// Run the JS-compatible health functions in isolation, never shell out to the probe.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import vm from 'node:vm';

const source = readFileSync(join(process.argv[2] || '.', 'smartwan/files/usr/share/smartwan/health.uc'), 'utf8')
    .replaceAll('\r\n', '\n');
const events = [];
const h = vm.createContext({
    SHF_DISABLED_RECHECK: 3,
    sw_mono: () => 10,
    time: () => 123,
    type: v => v == null ? 'null' : Array.isArray(v) ? 'array' :
        typeof v === 'number' ? (Number.isInteger(v) ? 'int' : 'double') : typeof v,
    length: v => v.length,
    sw_bool: v => v === true || v === '1',
    shf_safe: () => true,
    shf_notify: (name, prev, next) => events.push([name, prev, next]),
});
for (const name of ['shf_is_num', 'shf_int', 'shf_record_new', 'shf_rec_params', 'shf_phase_public',
    'shf_ext_state', 'shf_interval', 'shf_verdict', 'shf_apply_round']) {
    const fn = source.match(new RegExp('^function ' + name + '\\([^]*?^\\}', 'm'));
    assert.ok(fn, name);
    vm.runInContext(fn[0], h, { filename: 'health.uc' });
}
function line(up = 3, down = 3) {
    events.length = 0;
    const iface = {name: 'test', track: ['192.0.2.1', '192.0.2.2', '192.0.2.3'], enabled: true,
        up, down, family: 'ipv4', quality_check: true, reliability: 2, loss_fail: 20, loss_recover: 5};
    return Object.assign(h.shf_record_new({}, iface), { managed: true, routed: true });
}
const samples = {
    F: {ok_count: 1, loss: 0, rtt_avg: 20},     // reliability fail
    Q: {ok_count: 3, loss: 21, rtt_avg: 20},    // poor quality
    H: {ok_count: 3, loss: 20, rtt_avg: 20},    // threshold hold
    S: {ok_count: 2, loss: 5, rtt_avg: 20},     // recovery
};
const run = (rec, codes) => Array.from(codes, code => h.shf_apply_round(rec, samples[code]));
const o = 'online', d = 'degraded', f = 'offline';
if (process.argv.includes('--upstream')) {
    assert.deepEqual(run(line(), 'FFFS'), [o, o, f, o]);
    assert.deepEqual(run(line(), 'FFFFFFSSSS'), [o, o, f, f, f, f, f, f, f, o]);
    console.log('Confirmed upstream recovery after 1 success (short outage) or 4 (long outage)');
} else {
    assert.deepEqual(run(line(), 'FFFSSS'), [o, o, f, f, f, o]);
    assert.deepEqual(events, [['test', o, f], ['test', f, o]]);
    assert.deepEqual(run(line(), 'FFFFFFSSS'), [o, o, f, f, f, f, f, f, o]);
    assert.deepEqual(run(line(), 'QQQSSS'), [d, d, f, f, f, o]);
    assert.deepEqual(run(line(), 'FFSFF'), [o, o, o, o, o]);
    assert.deepEqual(run(line(), 'FFHFFF'), [o, o, d, o, o, f]);
    assert.deepEqual(run(line(), 'FFFSSHSSFSSS'), [o, o, f, f, f, f, f, f, f, f, f, o]);

    const rec = line();
    run(rec, 'FFFS');
    assert.equal(rec.phase, 'connecting');
    assert.equal(rec.next_run, 15);
    h.shf_rec_params(rec, rec.alpha); // same settings keep the progress
    assert.equal(rec.score, 1);
    h.shf_rec_params(rec, {...rec.alpha, up: 2}); // changed settings restart counting
    assert.equal(rec.score, 0);
    assert.equal(h.shf_ext_state(rec), f);
    assert.deepEqual(run(rec, 'SS'), [f, o]);
    assert.equal(rec.next_run, 20);
    for (const up of [1, 2, 3, 7, 100]) for (const down of [1, 2, 3, 7, 100]) {
        const r = line(up, down);
        assert.equal(r.score, up + down);
        for (let cycle = 0; cycle < 2; cycle++) {
            assert.deepEqual(run(r, 'F'.repeat(down)), [...Array(down - 1).fill(o), f]);
            assert.equal(r.score, 0);
            assert.equal(r.next_run, 13);
            assert.deepEqual(run(r, 'S'.repeat(up)), [...Array(up - 1).fill(f), o]);
            assert.equal(r.score, up + down);
        }
    }
    console.log('Health streak checks passed: 25 up/down pairs, repeated outages, loss, hold, intervals, reconfiguration');
}
