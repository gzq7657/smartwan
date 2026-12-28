// SPDX-License-Identifier: GPL-2.0-or-later
// node tests/cleanup.mjs (from SmartWAN repository root)
// Offline harness. No connection tracking commands or network calls are run.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import vm from 'node:vm';

const calls = [], logs = [];
const tag = 'private-session-output-must-not-be-logged';
const a = 0x10000, b = 0x11000, mask = 0x1f000;
const model = {
    settings: { mark_mask: mask, switch_mode: 'fast' },
    ifaces: [
        { name: 'wan1', mark: a, enabled: true, flush_conntrack: true },
        { name: 'wan2', mark: b, enabled: true, flush_conntrack: true },
        { name: 'spare', mark: 0x12000, enabled: false, flush_conntrack: false },
    ],
};
model.byName = Object.fromEntries(model.ifaces.map(line => [line.name, line]));
let respond = () => ({code: 0, out: tag});
const h = vm.createContext({
    D: {model},
    type: v => v == null ? 'null' : Array.isArray(v) ? 'array' : typeof v === 'boolean' ? 'bool' :
        typeof v === 'number' ? (Number.isInteger(v) ? 'int' : 'double') : typeof v,
    length: v => v.length,
    int: (v, radix) => radix ? parseInt(v, radix) : Math.trunc(v),
    substr: (s, offset, n) => s.slice(offset, n === undefined ? undefined : offset+n),
    sw__trim: s => s.trim(), sw__lc: s => s.toLowerCase(),
    sw__index_of: (s, needle) => s.indexOf(needle), sw__is_digits: s => /^\d+$/.test(s),
    sw_run: (cmd, limit) => { calls.push([cmd, limit]); return respond(cmd); },
    d_logc: (...args) => logs.push(args),
    d_apply() {}, d_write_status() {},
});
for (const [mod, names] of Object.entries({
    common: 'sw_bool sw__hexval sw__parse_hex sw_hex sw_hexstr',
    model: 'sw__model_mask_covers sw_model_iface',
    route: 'sw_route_flush_conntrack',
    daemon: 'd_bool swd_on_health_change swd_method_flush',
})) {
    const path = join('.', 'smartwan/files/usr/share/smartwan', mod+'.uc');
    const code = readFileSync(path, 'utf8').replaceAll('\r\n', '\n');
    assert.doesNotMatch(code, /conntrack\s+(?:-F|--flush)/);
    for (const name of names.split(' ')) {
        const fn = code.match(new RegExp('^function ' + name + '\\([^]*?^\\}', 'm'));
        assert.ok(fn, name);
        vm.runInContext(fn[0], h, { filename: mod + '.uc' });
    }
}
const cmd = (val, bits=mask) => ['conntrack -D --mark 0x' + val.toString(16) + '/0x' + bits.toString(16), 20];
const only = (...expected) => assert.deepEqual(calls.splice(0), expected);
const safe = obj => assert.ok(!JSON.stringify(obj).includes(tag));
const route = h.sw_route_flush_conntrack;
const manual = arg => h.swd_method_flush(null, arg);
const event = (state='offline') => h.swd_on_health_change('wan1', 'online', state);

for (let i = 0; i < 16; i++) {
    const mark = a + i * 0x1000;
    assert.equal(route(mark, mask).ok, true);
    only(cmd(mark));
}
for (const [mark, bits] of [[0x11000, 0x1f000], [0x1000, 0xf000], [0x80010000, 0x8001f000]]) {
    assert.equal(route('0x'+mark.toString(16), ''+bits).ok, true);
    only(cmd(mark, bits));
}
for (const bad of [0, '0', -1, '', null, undefined, true, {}, '0xjunk', 0x100000000, 1.5]) {
    assert.equal(route(bad, mask).ok, false);
    assert.equal(route(a, bad).ok, false);
}
for (const [mark, bits] of [
    [a+1, mask], [a, 0x10000], [a, 0x1e000], [0x80010000, mask], [a, 0xf000],
]) assert.equal(route(mark, bits).ok, false);
for (const bad of [null, {interface:null}, {interface:''}, {interface:1}, {interface:tag}]) {
    const r = manual(bad);
    assert.equal(r.ok, false);
    safe(r);
}
only();

assert.equal(manual({interface:'wan2'}).flushed, 1);
only(cmd(b));
assert.equal(manual({}).flushed, 2);
only(cmd(a), cmd(b));
assert.equal(manual({ubus_rpc_session: tag}).flushed, 2);
only(cmd(a), cmd(b));
model.settings.mark_mask = 0;
assert.equal(manual({interface:'wan1'}).flushed, 0);
event();
assert.equal(logs.at(-1)[1], 'warn');
only();
model.settings.mark_mask = mask;
event('disabled');
only(cmd(a));
assert.equal(logs.at(-1)[1], 'notice');
model.settings.switch_mode = 'secured';
event();
model.settings.switch_mode = 'fast';
model.ifaces[0].flush_conntrack = false;
event();
model.ifaces[0].flush_conntrack = true;
event('online');
only();

for (const fail of [() => ({code:1,out:'0 flow entries have been deleted '+tag}),
    () => ({code:127,out:tag}), () => ({code:'0',out:tag}), () => null, () => { throw Error(tag); }]) {
    respond = fail;
    const result = route(a, mask);
    assert.equal(result.ok, false);
    safe(result);
    only(cmd(a));
    event();
    only(cmd(a));
    assert.equal(logs.at(-1)[1], 'warn');
    const r = manual({interface:'wan1'});
    assert.equal(r.ok, false);
    assert.equal(r.flushed, 0);
    assert.equal(r.errors.length, 1);
    safe(r);
    only(cmd(a));
}
respond = command => ({code:command === cmd(a)[0] ? 1 : 0, out:tag});
const partial = manual({});
assert.equal(partial.ok,false);
assert.equal(partial.flushed,1);
assert.equal(partial.errors.length,1);
only(cmd(a),cmd(b));
safe(partial);
safe(logs);
console.log('Scoped cleanup checks passed: 16 marks, custom masks, invalid inputs, auto/manual, failures, redaction');
