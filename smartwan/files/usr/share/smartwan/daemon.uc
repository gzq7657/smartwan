// SPDX-License-Identifier: GPL-2.0-or-later
//
// daemon.uc —— smartwand 的守护进程主体（不单独安装执行；由 tools/bundle_ucode.py
// 与 common/model/geo/route/nft/dns/health/snapshot/txn/proxy/diag 拼成单文件后安装为
// /usr/sbin/smartwand）。
//
// 为什么是单文件：真机实测 ucode 的 include() 会把被包含文件放进**子作用域**，
// 顶层 function/let 不会泄漏给调用方（include(path, scope) 也不往 scope 上挂），
// require() 只认已安装模块、import 需要显式 export。把模块拼成一个文件即可共享
// 顶层作用域，且保持每个模块独立可读、可单测。
//
// SPDX-License-Identifier: GPL-2.0-or-later
//
// smartwand —— smartwan 控制面守护进程
//
// 契约：docs/design.md 6.1/6.2/6.3/6.4/6.5 + docs/design-v2.md 第 4、5 节
//       （冲突时以 design-v2 为准）。
//
// 结构：
//   * include() 按固定顺序载入
//       common → model → geo → route → nft → dns → health → snapshot → txn → proxy → diag
//     （本地 .uc 文件一律用 include()，禁止 import/require 本地文件；geo.uc / snapshot.uc
//      等可能尚未随包生成的文件载入失败只记日志，不阻断守护进程启动）
//   * ubus 对象 smartwan：
//       v1: status / interfaces / reconfigure / switch / flush / probe / notify / log
//       v2: geo_status / geo_update / geo_reload / audit / snapshots / snapshot / rollback / diag
//   * 唯一写锁：/var/run/smartwan/lock（目录 + 心跳，mkdir 的原子性保证单实例）
//   * 所有数据面下发串行：入口统一走 d_apply()，它在 d_apply_inner() 里调用
//     txn.uc 的 sw_txn_apply()（预检 → 快照 → 路由 → nft → 校验 → 失败回滚）。
//     txn.uc 不可用时退化为 d_legacy_apply()（v1 的"清理 + route + nft"流程）。
//   * auto_rollback=1 时启用看门狗：应用后 60s 内若"应用前至少一条在线、现在全掉线"，
//     自动回滚到本次事务开始时生成的快照并记日志。
//   * GEO 定时器：按 uci `config geo` 的 daily_time（每天几点）在后台检查
//     /usr/sbin/smartwan-geo --quiet；失败只记日志（脚本自己会在成功后 ubus geo_reload）。
//   * status.json 按 design.md 6.5 原子写入（sw_write_json：tmp + rename）。
//
// 参数约定（真机实测 Kwrt 25.12 / ucode b885dd0f）：
//   自发布对象的方法必须写成 { args, call }；且 **所有可能传入的字段名都必须出现在 args 里**。
//   ucode 的 uc_ubus_object_call_args() 对未声明字段直接返回 UBUS_STATUS_INVALID_ARGUMENT（code 2），
//   不会忽略。LuCI 经 HTTP /ubus 网关调用时会注入 ubus_rpc_session，若未声明则所有读写调用全部
//   失败（"无效参数"），页面读不到状态、写无法保存。
//   d_method_wrap() 会统一注入 ubus_rpc_session；这里只需声明各方法自己的可选参数。

let D_FS = null;
let D_UBUS = null;
let D_ULOOP = null;
try { D_FS = require('fs'); } catch (e) { D_FS = null; }
try { D_UBUS = require('ubus'); } catch (e) { D_UBUS = null; }
try { D_ULOOP = require('uloop'); } catch (e) { D_ULOOP = null; }

// 单文件打包：所有模块已内置（见 tools/bundle_ucode.py），可选模块状态恒为 true
let D_MODS = { geo: true, snapshot: true, txn: true, proxy: true, diag: true };

const D_RUN_DIR = '/var/run/smartwan';
const D_LOCK = '/var/run/smartwan/lock';
const D_STATUS = '/var/run/smartwan/status.json';
const D_CONF = '/etc/config/smartwan';
const D_RULESET = '/var/run/smartwan/ruleset.nft';
const D_LOCK_STALE = 30;      // 锁心跳超过这么多秒视为残留锁
const D_LOG_RING = 200;       // 内存日志环形缓冲行数
const D_STATUS_EVERY = 5;     // 无变化时 status.json 的刷新间隔（秒）
const D_WATCH_MS = 60000;     // 自动回滚看门狗：应用后观察 60 秒（design-v2 2.1）
const D_SNAP_KEEP = 10;       // 快照保留份数（design-v2 第 4 节 prune(keep=10)）
const D_GEO_BUSY_MAX = 600;   // GEO 更新最长占用标记（秒），超时后允许再次触发

// 这些下发原因允许启动"自动回滚看门狗"：
// 只有"改配置/改线路"这类动作才可能把本来好用的网络改坏；
// state-change（健康检测自身变化）/ auto-rollback 不再触发，避免阴雨天气把配置反复回滚。
const D_WATCH_REASONS = {
	start: true,
	reconfigure: true,
	apply: true,
	'switch': true,
	'geo-reload': true,
	'rollback': true
};

let D = {
	model: null,
	conn: null,
	obj: null,
	t0: sw_mono(),
	started: time(),
	generation: 0,
	override: null,
	applied: [],
	nft_ok: false,
	route_ok: false,
	dns_ok: false,
	dirty: false,
	busy: false,
	locked: false,
	ring: [],
	counters: null,
	counters_at: 0,
	counter_prev: {},      // 上一次读到的策略命中数（用于算增量并记日志）
	counter_logged: {},    // 策略名 -> 上次记命中日志的时间（节流）
	pending_reason: null,
	reconf_timer: null,
	hb_timer: null,
	dns_timer: null,
	last_dns_at: 0,
	last_status_at: 0,
	last_counters_at: 0,
	proxy_route_seen: {},   // 按目标 IP 的代理出站规则：是否已记录过「开始有流量」
	last_proxy_routes_at: 0,   // 按目标 IP 的代理出站规则：是否已记录过「开始有流量」
	last_txn: null,        // 最近一次事务结果摘要（供 status/diag 参考）
	watch: null,           // { timer, snapshot_id, pre_online, at }
	rb_guard: false,       // 正在自动回滚（防止递归触发）
	geo_timer: null,
	geo_busy: false,
	geo_busy_at: 0,
	last_openbox_at: 0,
	openbox_dns_reapplied: false,
	openbox_dns_sig: null
};

// ---------------------------------------------------------------------------
// 基础工具
// ---------------------------------------------------------------------------

function d_now() {
	return time();
}

function d_hexstr(n) {
	if (type(n) != 'int' && type(n) != 'double') return null;
	try { return sprintf('0x%x', n); } catch (e) { return null; }
}

// 宽松取数字（ubus 消息里可能是字符串）
function d_num(v, def) {
	if (type(v) == 'int' || type(v) == 'double') return v;
	if (type(v) == 'string' && length(v) > 0) {
		let n = null;
		try { n = v * 1; } catch (e) { n = null; }
		if (type(n) == 'int' || type(n) == 'double') return n;
	}
	return def;
}

function d_bool(v) {
	try { return sw_bool(v); } catch (e) { return false; }
}

function d_hms(t) {
	try {
		let lt = localtime(t);
		if (type(lt) == 'object')
			return sprintf('%02d:%02d:%02d', lt.hour, lt.min, lt.sec);
	} catch (e) { }
	return '';
}

// 记录日志：既写 logger（logread 可见），也进内存环形缓冲（logread 不可用时兜底）。
// cat 是分类（run/balance/policy/health/geo），日志页按它筛选；文本里也会带上 [运行]/[负载]…
function d_logc(cat, level, msg) {
	let text = '' + msg;
	try { sw_logx(cat, level, text); } catch (e) { }
	D.ring[length(D.ring)] = { t: d_now(), level: level, cat: cat, msg: text };
	if (length(D.ring) > D_LOG_RING) {
		let keep = [];
		let start = length(D.ring) - D_LOG_RING;
		for (let i = start; i < length(D.ring); i++) keep[length(keep)] = D.ring[i];
		D.ring = keep;
	}
}

function d_log(level, msg) {
	d_logc('run', level, msg);
}

/*
 * 可选模块（geo / snapshot / txn / proxy / diag）的函数一律"先查 D_MODS，再直接调用"。
 * 这里提供两个薄封装，只为统一 try/catch 与空值语义；真正的可用性判断在 D_MODS 上，
 * 不做任何动态函数名查找（ucode 里对未声明标识符的读取行为不宜依赖）。
 *
 * 注意：**异常必须留痕**。以前这里静默吞掉异常，于是某个模块里一个笔误
 * （例如调用了这版 ucode 没有的 gethostname()）在外部只表现为
 * 「未载入或缺失」，排查成本极高。现在按 tag 去重记一条 err 日志。
 */
let d_try_seen = {};

function d_try_note(tag, e) {
	let key = '' + tag;

	if (d_try_seen[key] == true) return;

	d_try_seen[key] = true;

	let stack = '';
	try {
		if (e != null && type(e) == 'object' && type(e.stack) == 'string') stack = ' @ ' + e.stack;
	} catch (e2) { stack = ''; }

	d_logc("run", 'err', '调用 ' + key + ' 时异常（已按此提示降级，最多记录一次）：' + ('' + e) + stack);
}

function d_try0(fn, tag) {
	if (type(fn) != 'function') return null;
	let r = null;
	try { r = fn(); } catch (e) { d_try_note(tag != null ? tag : 'd_try0', e); r = null; }
	return r;
}

function d_try1(fn, a, tag) {
	if (type(fn) != 'function') return null;
	let r = null;
	try { r = fn(a); } catch (e) { d_try_note(tag != null ? tag : 'd_try1', e); r = null; }
	return r;
}

function d_try2(fn, a, b, tag) {
	if (type(fn) != 'function') return null;
	let r = null;
	try { r = fn(a, b); } catch (e) { d_try_note(tag != null ? tag : 'd_try2', e); r = null; }
	return r;
}

function d_try3(fn, a, b, c, tag) {
	if (type(fn) != 'function') return null;
	let r = null;
	try { r = fn(a, b, c); } catch (e) { d_try_note(tag != null ? tag : 'd_try3', e); r = null; }
	return r;
}

// 兼容两种 uloop 定时器实现的创建器（需要 set() 的显式起表）
// 注意：uloop.timer(timeout, callback) 的 callback 是必填参数，缺省时返回 null
function d_timer_new(ms, cb) {
	if (D_ULOOP == null) return null;
	let t = null;
	try { t = D_ULOOP.timer(ms, cb); } catch (e) { t = null; }
	if (t == null) return null;
	if (type(t.set) == 'function') {
		try { t.set(ms); } catch (e) { return null; }
	}
	return t;
}

function d_timer_kill(t) {
	if (type(t) != 'object') return;
	try { if (type(t.set) == 'function') t.set(0); } catch (e) { }
}

// ---------------------------------------------------------------------------
// 锁：/var/run/smartwan/lock（目录 + beat 心跳）
// 守护进程是唯一写者，启动时独占该锁并持有到进程结束；mkdir 保证原子性
// ---------------------------------------------------------------------------

function d_lock_beat() {
	if (D_FS == null) return;
	try { D_FS.writefile(D_LOCK + '/beat', '' + d_now()); } catch (e) { }
}

function d_lock_beat_age() {
	if (D_FS == null) return null;
	let txt = null;
	try { txt = D_FS.readfile(D_LOCK + '/beat'); } catch (e) { txt = null; }
	if (type(txt) != 'string' || length(txt) == 0) return null;
	let beat = d_num(trim(txt), null);
	if (beat == null) return null;
	return d_now() - beat;
}

function d_lock_wipe() {
	// 路径固定（不含外部输入），只清本进程创建的 beat/started 与目录本身
	if (D_FS == null) return;
	try { D_FS.unlink(D_LOCK + '/beat'); } catch (e) { }
	try { D_FS.unlink(D_LOCK + '/started'); } catch (e) { }
	try { D_FS.rmdir(D_LOCK); } catch (e) { }
}

function d_lock_mkdir() {
	if (D_FS == null) return false;
	try { D_FS.mkdir(D_LOCK); return true; } catch (e) { return false; }
}

function d_lock_acquire() {
	if (D_FS == null) return false;
	try { D_FS.mkdir(D_RUN_DIR); } catch (e) { }

	if (d_lock_mkdir()) {
		d_lock_beat();
		try { D_FS.writefile(D_LOCK + '/started', '' + d_now()); } catch (e) { }
		D.locked = true;
		return true;
	}

	let age = d_lock_beat_age();
	if (age != null && age <= D_LOCK_STALE) {
		sw_log('err', 'smartwand: 已有实例持有写锁（心跳 ' + age + 's 前），本实例退出');
		return false;
	}

	// 残留锁：清掉后重试一次
	d_lock_wipe();
	if (!d_lock_mkdir()) {
		sw_log('err', 'smartwand: 无法获取写锁 ' + D_LOCK);
		return false;
	}
	d_lock_beat();
	try { D_FS.writefile(D_LOCK + '/started', '' + d_now()); } catch (e) { }
	D.locked = true;
	sw_log('warn', 'smartwand: 清理了残留写锁 ' + D_LOCK);
	return true;
}

function d_lock_release() {
	if (!D.locked) return;
	d_lock_wipe();
	D.locked = false;
}

// ---------------------------------------------------------------------------
// 运行态采集与状态组装
// ---------------------------------------------------------------------------

function d_collect_states(m) {
	let states = {};
	let snap = null;
	try { snap = sw_health_status(); } catch (e) { snap = null; }
	let hs = (type(snap) == 'object' && type(snap.ifaces) == 'object') ? snap.ifaces : {};

	let ifl = (m != null && type(m.ifaces) == 'array') ? m.ifaces : [];
	for (let i = 0; i < length(ifl); i++) {
		let ifc = ifl[i];
		if (type(ifc) != 'object' || type(ifc.name) != 'string') continue;
		let name = ifc.name;

		let st = {
			state: 'disabled',
			score: 0,
			latency: null,
			loss: null,
			managed: false,
			dev: null, src4: null, gw4: null, src6: null, gw6: null
		};

		let src = hs[name];
		if (type(src) == 'object') {
			st.state = (type(src.state) == 'string') ? src.state : 'disabled';
			st.score = d_num(src.score, 0);
			st.latency = d_num(src.latency, null);
			st.loss = d_num(src.loss, null);
			st.managed = (src.managed == true);
			st.dev = src.dev;
			st.src4 = src.src4;
			st.gw4 = src.gw4;
			st.src6 = src.src6;
			st.gw6 = src.gw6;
		} else {
			// health 尚未运行（首次下发前）：直接查一次路由状态
			let r = null;
			try { r = sw_route_status(ifc.network); } catch (e) { r = null; }
			if (type(r) == 'object') {
				st.dev = r.dev;
				st.src4 = r.src4;
				st.gw4 = r.gw4;
				st.src6 = r.src6;
				st.gw6 = r.gw6;
				st.state = (r.up == true) ? 'online' : 'disabled';
			}
		}

		states[name] = st;
	}

	return states;
}

// switch 覆盖态：临时只走某条线路（重建 nft 时把 balance 强制为单成员 failover）
function d_effective_model(m) {
	if (D.override == null) return m;
	let ifc = null;
	try { ifc = sw_model_iface(m, D.override); } catch (e) { ifc = null; }
	if (type(ifc) != 'object') {
		d_logc("balance", 'warn', '覆盖线路 ' + D.override + ' 已不存在，清除覆盖');
		D.override = null;
		return m;
	}
	let b = (type(m.balance) == 'object') ? m.balance : {};
	b.enabled = true;
	b.mode = 'failover';
	b.members = [ D.override ];
	m.balance = b;
	return m;
}

// 参与调度的线路集合：优先用 model.uc 的权威计算，失败时按 design.md 4.2 自行兜底
function d_scheduled_names(m, snap) {
	let out = [];
	if (m == null) return out;

	let hs = (type(snap) == 'object' && type(snap.ifaces) == 'object') ? snap.ifaces : {};

	try {
		let eff = sw_model_effective(m, hs);
		let list = null;
		if (type(eff) == 'array') list = eff;
		else if (type(eff) == 'object') {
			if (type(eff.ifaces) == 'array') list = eff.ifaces;
			else if (type(eff.members) == 'array') list = eff.members;
			else if (type(eff.scheduled) == 'array') list = eff.scheduled;
		}
		if (type(list) == 'array') {
			for (let i = 0; i < length(list); i++) {
				let x = list[i];
				let nm = null;
				if (type(x) == 'string') nm = x;
				else if (type(x) == 'object') {
					if (type(x.name) == 'string') nm = x.name;
					else if (type(x.iface) == 'string') nm = x.iface;
				}
				if (nm != null) out[length(out)] = nm;
			}
		}
	} catch (e) { }

	if (length(out) > 0) return out;

	// 兜底：balance 关掉 → 不参与；主线路可用则只用主线路，否则才带 standby
	let b = (type(m.balance) == 'object') ? m.balance : {};
	if (!d_bool(b.enabled)) return out;

	let primary = [], backup = [];
	let ifl = (m != null && type(m.ifaces) == 'array') ? m.ifaces : [];
	for (let i = 0; i < length(ifl); i++) {
		let ifc = ifl[i];
		if (type(ifc) != 'object' || type(ifc.name) != 'string') continue;
		if (!d_bool(ifc.enabled)) continue;
		let st = hs[ifc.name];
		let state = (type(st) == 'object' && type(st.state) == 'string') ? st.state : 'online';
		if (state != 'online' && state != 'degraded') continue;
		if (d_bool(ifc.standby)) backup[length(backup)] = ifc.name;
		else primary[length(primary)] = ifc.name;
	}
	if (length(primary) > 0) return primary;
	return backup;
}

// 应用前的"在线线路数"（看门狗判据：>=1 说明本来有网）
function d_online_count(m, states) {
	if (m == null || type(states) != 'object') return 0;
	let n = 0;
	let ifl = (type(m.ifaces) == 'array') ? m.ifaces : [];
	for (let i = 0; i < length(ifl); i++) {
		let ifc = ifl[i];
		if (type(ifc) != 'object' || type(ifc.name) != 'string') continue;
		if (!d_bool(ifc.enabled)) continue;
		let st = states[ifc.name];
		if (type(st) != 'object') continue;
		if (st.state == 'online' || st.state == 'degraded') n++;
	}
	return n;
}

function d_counters_flush() {
	D.counters = null;
	D.counters_at = 0;
	D.counter_prev = {};
}

/* 策略的实际出口（用于日志可读性）：target=线路时给 label，其余给 target 名 */
function d_policy_target_text(p) {
	if (type(p) != 'object') return '?';

	if (p.kind == 'iface' && type(p.iface) == 'object') {
		let lb = p.iface.label;
		let nm = p.iface.name;
		if (type(lb) == 'string' && length(lb) > 0) return lb;
		if (type(nm) == 'string') return nm;
	}

	return (type(p.target) == 'string') ? p.target : '?';
}

/*
 * 命中日志：策略计数器增长时记一条（同一策略 60 秒内最多一条）。
 * 「域名分流到底生效没有、实际走了哪条线」以前只能靠计数器数字猜，
 * 这里让它直接出现在 smartwan 日志里。
 */
/*
 * 从连接跟踪回查「这条规则命中的实际会话」用的协议与端口。
 *
 * 规则本身可能没限制协议/端口（策略没填 → nft 里就是 any），这时只能看真实连接。
 * 设备上不一定装了 conntrack-tools（真机就没有），所以直接读内核接口
 * /proc/net/nf_conntrack，格式：
 *   ipv4 2 tcp 6 431998 ESTABLISHED src=10.99.99.2 dst=154.26.212.127
 *        sport=54321 dport=80 packets=2 bytes=120 src=... dst=... mark=65536 zone=0 use=2
 *
 * 第一个 dst=/dport= 就是原始方向的「目标地址/目标端口」。
 * 有集合名时只认 dst 落在该集合里的会话，避免同一条线路上别的流量串进来。
 * 任何异常都返回 null（只是少一行信息，不影响日志本身）。
 */
function d_ct_proto_port(mark, setname) {
	if (type(mark) != 'int' || mark <= 0)
		return null;

	let out = null;

	try { out = sw_run("cat /proc/net/nf_conntrack 2>/dev/null", 5); } catch (e) { return null; }

	if (type(out) != 'object' || type(out["out"]) != 'string')
		return null;

	let want = "mark=" + mark;

	/* 集合内地址（归一化后比较：内核里 IPv6 是补零写法，集合里是压缩写法） */
	let addrs = {};
	let want_filter = false;

	if (type(setname) == 'string' && length(setname) > 0 && type(sw__nft_set_elements) == 'function') {
		let el = [];

		try { el = sw__nft_set_elements(setname); } catch (e) { el = []; }

		if (type(el) == 'array' && length(el) > 0) {
			want_filter = true;

			for (let i = 0; i < length(el); i++) {
				let nrm = null;

				try { nrm = sw__norm_v6(el[i]); } catch (e) { nrm = null; }

				addrs[(nrm != null) ? nrm : el[i]] = true;
			}
		}
	}

	let lines = split(out["out"], "\n");

	for (let i = 0; i < length(lines); i++) {
		let ln = sw__trim(lines[i]);

		if (length(ln) == 0 || index(ln, want) < 0)
			continue;

		let toks = sw__split_ws(ln);

		if (length(toks) < 4)
			continue;

		let proto = toks[2];

		if (proto != "tcp" && proto != "udp" && proto != "icmp" && proto != "icmpv6")
			continue;

		let dst = null;
		let dport = null;

		for (let k = 0; k < length(toks); k++) {
			let tk = toks[k];

			if (substr(tk, 0, 4) == "dst=" && dst == null)
				dst = substr(tk, 4);

			if (substr(tk, 0, 6) == "dport=" && dport == null)
				dport = substr(tk, 6);
		}

		if (want_filter) {
			if (dst == null)
				continue;

			let nrm = null;

			try { nrm = sw__norm_v6(dst); } catch (e) { nrm = null; }

			if (addrs[(nrm != null) ? nrm : dst] != true)
				continue;
		}

		if (proto == "icmp" || proto == "icmpv6")
			return proto;

		if (dport != null && length(dport) > 0)
			return proto + ":" + dport;

		return proto;
	}

	return null;
}

/* 输出一条命中日志（d_counters_tick / d_counters_log_hits 共用） */
function d_counters_emit(d, delta) {
	let p = null;

	if (type(sw__nft_ctx_last) == 'object' && type(sw__nft_ctx_last["policies"]) == "array") {
		let pols = sw__nft_ctx_last["policies"];

		for (let i = 0; i < length(pols); i++)
			if (type(pols[i]) == 'object' && pols[i]["name"] == d.name) {
				p = pols[i];
				break;
			}
	}

	if (p == null && type(D.model) == 'object' && type(D.model.policies) == "array") {
		let pols = D.model.policies;

		for (let i = 0; i < length(pols); i++)
			if (type(pols[i]) == 'object' && pols[i]["name"] == d.name) {
				p = pols[i];
				break;
			}
	}

	let label = (type(p) == 'object' && type(p.label) == 'string' && length(p.label) > 0)
	            ? p.label : d.name;
	let target = (type(p) == 'object') ? d_policy_target_text(p) : '?';

	/* 匹配目标：优先用逐域名规则里的具体域名 */
	let what = d.match;

	if (type(d.domain) == 'string' && length(d.domain) > 0)
		what = d.domain;
	else if (length(what) > 0 && substr(what, 0, 1) == '@' && type(p) == 'object') {
		if (type(p.domain) == 'array' && length(p.domain) > 0)
			what = join(',', p.domain);
		else if (type(p.dst4) == 'array' && length(p.dst4) > 0)
			what = join(',', p.dst4);
		else if (type(p.dst6) == 'array' && length(p.dst6) > 0)
			what = join(',', p.dst6);
		else if (type(p.match_geo) == 'string' && length(p.match_geo) > 0)
			what = '运营商:' + p.match_geo;
	}

	if (length(what) == 0)
		what = '所有流量';

	let pp = '';

	if (length(d.proto) > 0) {
		pp = d.proto;

		if (length(d.dport) > 0)
			pp = pp + ':' + d.dport;
	}
	else if (length(d.dport) > 0) {
		pp = 'port:' + d.dport;
	}

	/* 规则没限制协议/端口时（策略里没填 → nft 里就是 any），
	   从 conntrack 里取这条规则实际命中的会话的协议与端口 */
	if (length(pp) == 0) {
		let ct = null;

		try { ct = d_ct_proto_port(d.mark, d.setname); } catch (e) { ct = null; }

		if (type(ct) == 'string' && length(ct) > 0)
			pp = ct;
	}

	if (length(pp) == 0)
		pp = 'any';

	let fam_tag = (length(d.family) > 0) ? ' ' + d.family : '';

	d_logc("policy", 'info', sprintf('策略命中：%s%s %s → %s [%s] → %s，+%d 包，累计 %d',
	                      what, fam_tag, pp, label, d.name, target, delta, d.packets));
}

/*
 * Open-Box 内核进程与「出口绑定」自愈服务的状态（供「兼容提醒」页显示）。
 *
 * Open-Box 更新频繁，每次更新都会重启内核并重新生成配置（把 auto_detect_interface
 * 写回 true）。自愈服务 openbox-detach-iface 会盯 PID、等稳定、再修正，
 * 这里把它的状态暴露出来，让用户能一眼看到「现在是谁在跑、稳不稳、修过几次」。
 */
function d_openbox_proc() {
	let out = {
		kernel: null, pid: null, phase: null,
		uptime: null, settle_left: null, fixed: null, at: null,
		service: false, enabled: true
	};

	/* 自愈服务写的状态文件 */
	let st = null;

	try { st = sw_read_json("/var/run/openbox-detach-iface.state"); } catch (e) { st = null; }

	if (type(st) == "object") {
		if (type(st["kernel"]) == "string" && length(st["kernel"]) > 0)
			out["kernel"] = st["kernel"];

		if (type(st["pid"]) == "string" && length(st["pid"]) > 0)
			out["pid"] = st["pid"];

		if (type(st["phase"]) == "string")
			out["phase"] = st["phase"];

		out["uptime"] = (type(st["uptime"]) == "int") ? st["uptime"] : null;
		out["settle_left"] = (type(st["settle_left"]) == "int") ? st["settle_left"] : null;
		out["fixed"] = (type(st["fixed"]) == "int") ? st["fixed"] : null;
		out["at"] = (type(st["at"]) == "int") ? st["at"] : null;
	}

	/* 服务是否在跑：用状态文件 phase 判断（去掉 pidof fork/exec，减少 status 耗时） */
	out["service"] = (type(st) == "object" && type(st["phase"]) == "string"
	                  && length(st["phase"]) > 0 && st["phase"] != "disabled");

	if (type(D.model) == "object" && type(D.model.settings) == "object")
		out["enabled"] = (D.model.settings["openbox_detach_iface"] != false);

	return out;
}

/*
 * 代理出站选路明细（用 conntrack 拿「实际」走了哪条线）。
 *
 * 为什么需要它：本插件只生成 ip rule，而内核路由层没有计数器 —— 从 nft/ip 侧
 * 看不到「这条规则到底有没有被用」。但装了 conntrack-tools 之后，可以反过来看：
 * 抓 reserved_marks 的那些会话，按目标地址聚合，**源地址就说明实际从哪条线出去的**
 * （PPPoE 每条线路有独立源地址），再和配置上「应该走哪条」对照：
 *
 *   * 一致  → 策略生效
 *   * 不一致 → 被 SO_BINDTODEVICE（内核出口网卡绑定）之类绕过了，需要处理
 *
 * 返回 [ {
 *   dst, fam, proto, dport,
 *   sessions,                       // 该目标的活跃会话数
 *   actual: [ { src, line, label, dev, sessions, protos } ],
 *   planned: { table, line, label, dev, prio } | null,
 *   match: true | false | null      // null = 该目标没有对应策略（走 proxy_line 兜底）
 * } ]
 */
function d_proxy_routes() {
	let out = [];
	let st = null;

	try { st = sw_read_json(sw_state_dir() + "/applied.json"); } catch (e) { st = null; }

	if (type(st) != "object")
		return out;

	/* ---- ① 源地址 → 线路映射（PPPoE 每线一个源地址，可据此反推出口） ---- */
	let bysrc = {};
	let tablemap = {};

	if (type(st["ifaces"]) == "object") {
		for (let nm in st["ifaces"]) {
			let r = st["ifaces"][nm];

			if (type(r) != "object")
				continue;

			let t = int(r["table"]);
			let mdl = (type(D.model) == "object" && type(D.model.byName) == "object")
			          ? D.model.byName[nm] : null;
			let label = (type(mdl) == "object" && type(mdl.label) == "string" && length(mdl.label) > 0)
			            ? mdl.label : nm;
			let dev = null;
			let src4 = null;
			let src6 = null;

			if (type(r["v4"]) == "object") {
				dev = r["v4"]["dev"];
				src4 = r["v4"]["src"];
			}

			if (type(r["v6"]) == "object") {
				if (dev == null)
					dev = r["v6"]["dev"];
				src6 = r["v6"]["src"];
			}

			let rec = { line: nm, label: label, dev: dev, table: t };

			if (type(src4) == "string" && length(src4) > 0)
				bysrc[src4] = rec;

			if (type(src6) == "string" && length(src6) > 0)
				bysrc[src6] = rec;

			if (t > 0)
				tablemap["" + t] = rec;
		}
	}

	/* ---- ② 抓 reserved_marks 的会话（conntrack-tools 没装就退化为「只显示配置」） ---- */
	let rmarks = [];

	if (type(D.model) == "object" && type(D.model.settings) == "object"
	    && type(D.model.settings.reserved_marks) == "array")
		rmarks = D.model.settings.reserved_marks;

	let have_ct = false;
	let bydst = {};
	let ct_bins = [ "/usr/sbin/conntrack", "/sbin/conntrack", "/usr/bin/conntrack", "conntrack" ];

	for (let mi = 0; mi < length(rmarks); mi++) {
		let mk = sw_hexstr(sw_hex(rmarks[mi]));
		let r = null;

		/*
		 * 必须用绝对路径：smartwand 由 procd 拉起，PATH 不一定含 /usr/sbin，
		 * 用裸命令名会 code=127（真机踩过：明细一直「无流量」）。
		 * 依次尝试常见安装位置，第一个能跑通的就用它。
		 */
		for (let bi = 0; bi < length(ct_bins) && r == null; bi++) {
			let one = null;

			try { one = sw_run(ct_bins[bi] + " -L -m " + mk, 8); } catch (e) { one = null; }

			if (type(one) == "object" && type(one["code"]) == "int" && one["code"] == 0
			    && type(one["out"]) == "string")
				r = one;
		}

		if (type(r) != "object" || type(r["out"]) != "string")
			continue;

		have_ct = true;

		let lines = split(r["out"], "\n");

		for (let i = 0; i < length(lines); i++) {
			let ln = sw__trim(lines[i]);

			if (length(ln) == 0)
				continue;

			let toks = sw__split_ws(ln);

			if (length(toks) < 4)
				continue;

			let proto = toks[0];

			if (proto != "tcp" && proto != "udp")
				continue;

			let src = null;
			let dst = null;
			let dport = null;

			for (let k = 0; k < length(toks); k++) {
				let tk = toks[k];

				if (substr(tk, 0, 4) == "src=" && src == null)
					src = substr(tk, 4);
				else if (substr(tk, 0, 4) == "dst=" && dst == null)
					dst = substr(tk, 4);
				else if (substr(tk, 0, 6) == "dport=" && dport == null)
					dport = substr(tk, 6);
			}

			if (dst == null)
				continue;

			/* DNS 请求不是「代理出站」，隐藏 53/853/5353 端口，避免明细被 DNS 刷屏 */
			if (dport == "53" || dport == "853" || dport == "5353")
				continue;

			/*
			 * 只要「从本机 WAN 发出」的会话：源地址必须是本插件已知的线路地址。
			 *
			 * 同一个 mark 下既有「代理内核 → 代理服务器」（src 是 WAN 的地址），
			 * 也有「TUN 内客户端 → 各种网站」（src 是 10.x 内网地址）。
			 * 后者是代理内核在处理别人的流量，不是「代理出站」，混进来会列出一百多个目标。
			 */
			let sk = (type(src) == "string") ? src : "";

			if (type(bysrc[sk]) != "object")
				continue;

			/*
			 * 只要公网目标：代理内核连代理服务器才有意义。
			 * 它处理 LAN 互访 / 本机回环 / 组播 / ULA 时也会打同样的 mark，
			 * 那些不是「代理出站」，混进来会把明细刷得没法看。
			 */
			let pub = false;

			try { pub = (sw__is_public_ip(dst) == true); } catch (e) { pub = false; }

			if (pub != true)
				continue;

			let nrm = null;

			try { nrm = sw__norm_v6(dst); } catch (e) { nrm = null; }

			let key = (nrm != null) ? nrm : dst;
			let e = bydst[key];

			if (type(e) != "object") {
				/* 判定地址族：含冒号就是 IPv6 */
				let fam = (index(dst, ":") >= 0) ? "IPv6" : "IPv4";

				e = { dst: dst, fam: fam, protos: {}, actual: {}, sessions: 0, dport: null };
				bydst[key] = e;
			}

			e["sessions"] = int(e["sessions"]) + 1;

			let pp = proto + ((dport != null && length(dport) > 0) ? ":" + dport : "");

			e["protos"][pp] = ((type(e["protos"][pp]) == "int") ? e["protos"][pp] : 0) + 1;

			if (dport != null && length(dport) > 0 && e["dport"] == null)
				e["dport"] = dport;

			/* 源地址 → 哪条线 */
			e["actual"][sk] = ((type(e["actual"][sk]) == "int") ? e["actual"][sk] : 0) + 1;
		}
	}

	/* ---- ③ 配置期望：policy_rules（按目标 IP）与 proxy_rules（按 mark 兜底） ---- */
	let planner = {};
	let rules = (type(st["policy_rules"]) == "array") ? st["policy_rules"] : [];

	for (let i = 0; i < length(rules); i++) {
		let r = rules[i];

		if (type(r) != "object" || type(r["dst"]) != "string")
			continue;

		let pnrm = null;

		try { pnrm = sw__parse_cidr(r["dst"]); } catch (e) { pnrm = null; }

		let t = int(r["table"]);
		let inf = tablemap["" + t];

		planner[r["dst"]] = {
			table: t,
			line: (type(inf) == "object") ? inf["line"] : null,
			label: (type(inf) == "object") ? inf["label"] : null,
			dev: (type(inf) == "object") ? inf["dev"] : null,
			prio: int(r["prio"])
		};

		/* 用 CIDR 里的地址也建一份索引，方便按会话里的裸 IP 命中 */
		if (type(pnrm) == "object" && type(pnrm["addr"]) == "string")
			planner[pnrm["addr"]] = planner[r["dst"]];
	}

	/* ---- ④ 组装明细 ---- */
	for (let key in bydst) {
		let e = bydst[key];
		let planned = null;

		/* 先按裸地址找，再按 /32、/128 形式找 */
		planned = planner[e["dst"]];

		if (type(planned) != "object")
			planned = planner[e["dst"] + ((e["fam"] == "IPv6") ? "/128" : "/32")];

		let act = [];
		let match = null;
		let n_ok = 0;
		let n_bad = 0;

		for (let src in e["actual"]) {
			let inf = bysrc[src];
			let n = int(e["actual"][src]);

			sw__push(act, {
				src: src,
				line: (type(inf) == "object") ? inf["line"] : null,
				label: (type(inf) == "object") ? inf["label"] : null,
				dev: (type(inf) == "object") ? inf["dev"] : null,
				sessions: n
			});

			if (type(planned) == "object") {
				if (type(inf) == "object" && inf["line"] == planned["line"])
					n_ok = n_ok + n;
				else
					n_bad = n_bad + n;
			}
		}

		if (type(planned) == "object")
			match = (n_bad == 0 && n_ok > 0);

		sw__push(out, {
			dst: e["dst"],
			fam: e["fam"],
			protos: e["protos"],
			sessions: int(e["sessions"]),
			actual: act,
			planned: planned,
			match: match,
			live: have_ct
		});
	}

	/* ---- ⑤ 配置里有、但当前没有会话的目标也列出来（方便确认规则已就位） ---- */
	for (let dst in planner) {
		let found = false;

		for (let i = 0; i < length(out); i++)
			if (out[i]["dst"] == dst || out[i]["dst"] + ((out[i]["fam"] == "IPv6") ? "/128" : "/32") == dst)
				found = true;

		if (found)
			continue;

		/* 只列 CIDR 形式的（裸地址索引是别名，避免重复） */
		if (index(dst, "/") < 0)
			continue;

		let pnrm = null;

		try { pnrm = sw__parse_cidr(dst); } catch (e) { pnrm = null; }

		sw__push(out, {
			dst: dst,
			fam: (type(pnrm) == "object" && pnrm["family"] == "v6") ? "IPv6" : "IPv4",
			protos: {},
			sessions: 0,
			actual: [],
			planned: planner[dst],
			match: null,
			live: have_ct
		});
	}

	return out;
}

/*
 * 代理出站「按目标 IP 选路」的生效提示。
 *
 * ip rule 在内核路由层执行，没有计数器 —— 看不到类似 nft 那样的「命中 N 个包」。
 * 这里退一步：从 conntrack 统计每个目标地址的活跃会话数，**每个目标第一次出现流量时**
 * 记一条 notice，之后只在数量从 0 变正时再记（不刷屏）。
 */
function d_proxy_routes_tick() {
	let list = [];

	try { list = d_proxy_routes(); } catch (e) { list = []; }

	if (length(list) == 0)
		return;

	let now = time();

	for (let i = 0; i < length(list); i++) {
		let r = list[i];
		let n = int(r.sessions);

		if (n <= 0)
			continue;

		let key = r.dst;
		let prev = (type(D.proxy_route_seen[key]) == "int") ? D.proxy_route_seen[key] : 0;

		D.proxy_route_seen[key] = n;

		/* 实际走出接口（源地址反推） */
		let act = [];
		let ok_n = 0;
		let bad_n = 0;

		for (let j = 0; j < length(r.actual); j++) {
			let a = r.actual[j];
			let nm = (type(a.label) == "string" && length(a.label) > 0) ? a.label
			         : ((type(a.line) == "string") ? a.line : a.src);

			sw__push(act, nm + " ×" + int(a.sessions));

			if (type(r.planned) == "object") {
				if (type(a.line) == "string" && a.line == r.planned.line)
					ok_n = ok_n + int(a.sessions);
				else
					bad_n = bad_n + int(a.sessions);
			}
		}

		let plan_txt = "兜底（proxy_line / 主路由）";

		if (type(r.planned) == "object") {
			plan_txt = ((type(r.planned.label) == "string" && length(r.planned.label) > 0)
			            ? r.planned.label : ("" + r.planned.line))
			           + "（table " + r.planned.table + "，priority " + r.planned.prio + "）";
		}

		/*
		 * 首次有流量 → 记一条。只记「有对应策略」或「会话数 ≥ 2」的目标：
		 * 代理内核会临时连很多一次性地址（测速/订阅/探活），全记会刷屏。
		 */
		if (prev == 0 && (type(r.planned) == "object" || n >= 2)) {
			d_logc("policy", 'notice', sprintf('代理出站选路：%s 开始有流量，实际走 %s；策略指定 %s，%d 条活跃会话',
			                      r.dst, join(" + ", act), plan_txt, n));
		}

		/* 实际与策略不一致 → 报警（同目标 60 秒最多一条） */
		if (type(r.planned) == "object" && bad_n > 0) {
			let lk = "mismatch|" + r.dst;
			let last = D.counter_logged[lk];

			if (type(last) != "int" || (now - last) >= 60) {
				D.counter_logged[lk] = now;

				d_logc("policy", 'warn', sprintf('代理出站与策略不一致：%s 实际走 %s，但策略要求 %s —— 通常是代理内核的出口网卡绑定（SO_BINDTODEVICE）绕过了 ip rule；可开启「关闭内核的出口网卡绑定」',
				                      r.dst, join(" + ", act), plan_txt));
			}
		}
	}
}

/*
 * 心跳专用：读 nft 计数器并记命中日志。
 * 与 d_counters() 解耦 —— 后者有 2 秒缓存早退（供 ubus status 高频调用），
 * 若共用会导致心跳 tick 被早退掉、日志时有时无。
 */
function d_counters_tick() {
	let detail = [];

	try { detail = sw_nft_counters_detail(); } catch (e) { detail = []; }

	let now = time();

	for (let i = 0; i < length(detail); i++) {
		let d = detail[i];
		let key = d.name + '|' + ((type(d.domain) == 'string') ? d.domain : '')
		          + '|' + d.family + '|' + d.proto + '|' + d.dport + '|' + d.match;
		let old = D.counter_prev[key];

		if (type(old) != 'int' && type(old) != 'double') old = 0;

		let delta = d.packets - old;

		D.counter_prev[key] = d.packets;

		if (delta <= 0)
			continue;

		let last = D.counter_logged[key];

		if (type(last) == 'int' && (now - last) < 10)
			continue;

		D.counter_logged[key] = now;

		d_counters_emit(d, delta);
	}
}

// 策略命中计数：nft.uc 返回 { "<policy>": 命中包数 }。
// UI（overview.js）按「线路名」读 counters[name] 展示，所以这里额外按策略 target
// 聚合出一份线路级合计；与策略名同名的键不覆盖（策略名优先）。
function d_counters() {
	let now = sw_mono();
	if (D.counters != null && (now - D.counters_at) < 2000) return D.counters;

	let raw = {};
	try {
		let r = sw_nft_counters();
		if (type(r) == 'object') raw = r;
	} catch (e) { raw = {}; }

	let out = {};
	for (let k in raw) {
		let v = raw[k];
		if (type(v) == 'int' || type(v) == 'double') out[k] = v;
	}

	let policies = [];

	if (type(sw__nft_ctx_last) == 'object' && type(sw__nft_ctx_last["policies"]) == "array")
		policies = sw__nft_ctx_last["policies"];
	else {
		let m = D.model;

		if (m != null && type(m.policies) == "array")
			policies = m.policies;
	}

	let agg = {};
	for (let i = 0; i < length(policies); i++) {
		let p = policies[i];
		if (type(p) != 'object' || type(p.name) != 'string') continue;
		let hits = out[p.name];
		if (type(hits) != 'int' && type(hits) != 'double') continue;
		let tgt = (type(p.target) == 'string') ? p.target : '';
		if (length(tgt) == 0 || tgt == 'balance' || tgt == 'main' || tgt == 'block' || tgt == 'proxy') continue;
		let prev = agg[tgt];
		agg[tgt] = ((type(prev) == 'int' || type(prev) == 'double') ? prev : 0) + hits;
	}
	for (let k in agg) {
		if (out[k] == null) out[k] = agg[k];
	}

	D.counters = out;
	D.counters_at = now;

	return out;
}

/* 后台解析子进程：加载 model → 解析 → 写集合 → 退出。用标记文件防并发。 */
function d_dns_child() {
	let busy = '/var/run/smartwan/dns_refresh.busy';

	try { sw_run('touch ' + busy, 5); } catch (e) { }

	try {
		let m = sw_model_load();

		if (type(m) == 'object')
			sw_dns_self_refresh(m, { force: true });
	}
	catch (e) { }

	try { sw_run('rm -f ' + busy, 5); } catch (e) { }
}

/* 后台诊断子进程：生成诊断文本写结果文件（主循环不阻塞） */
function d_diag_child() {
	let busy = '/var/run/smartwan/diag.busy';

	try { sw_run('touch ' + busy, 5); } catch (e) { }

	try {
		let m = null;

		try { m = sw_model_load(); } catch (e) { m = null; }

		let text = null;

		try { text = sw_diag(m); } catch (e) { text = null; }

		if (type(text) == 'string' && length(text) > 0) {
			try { sw__fs_write('/var/run/smartwan/diag.txt', text); } catch (e) { }
			try { sw__fs_write('/var/run/smartwan/diag.meta', sprintf('%d', time())); } catch (e) { }
		}
	}
	catch (e) { }

	try { sw_run('rm -f ' + busy, 5); } catch (e) { }
}

/* 自建域名解析：解析策略域名 → 写真实 IP 进集合（不依赖代理插件/dnsmasq 视图）
 * force=true 忽略刷新周期（配置变更/手动触发）；返回 null 表示本版本没有这个能力。 */
function d_dns_tick(m, force) {
	if (type(sw_dns_self_refresh) != 'function')
		return null;

	/* 周期判断：未到刷新周期且非 force 时，不 fork 子进程（避免每 30 秒白 fork 一次）。
	 * 注意必须直接读文件：后台子进程写 dns.json，主进程的 SDS.last 内存缓存不会更新。 */
	if (force != true) {
		let at = 0;

		try {
			let doc = sw_read_json("/var/run/smartwan/dns.json");

			if (type(doc) == "object" && doc.at != null)
				at = int(doc.at);
		} catch (e) { }

		let refresh = 300;

		if (type(D.model) == 'object' && type(D.model.settings) == 'object'
		    && type(D.model.settings.dns) == 'object'
		    && type(D.model.settings.dns.refresh) == 'int')
			refresh = D.model.settings.dns.refresh;

		if (at > 0 && (time() - at) < refresh)
			return { ok: true, skipped: true, reason: "未到刷新周期" };
	}

	/* 后台解析：popen 启动子进程，主循环不阻塞（子进程自己写集合/缓存）。
	 * 标记文件防并发：子进程在跑时跳过本次触发。 */
	let busy = '/var/run/smartwan/dns_refresh.busy';
	let running = false;

	try { running = sw__exec_quiet('test -f ' + busy, 3); } catch (e) { running = false; }

	if (running)
		return { ok: true, skipped: true, busy: true, reason: "后台解析已在进行" };

	let p = null;

	try { p = D_FS.popen('/usr/bin/ucode /usr/sbin/smartwand --dns-refresh >/dev/null 2>&1 &', 'r'); } catch (e) { p = null; }

	if (p == null)
		return null;

	try { p.read('all'); } catch (e) { }
	try { p.close(); } catch (e) { }

	D.last_dns_at = sw_mono();
	d_logc("dns", 'info', '已启动后台自建解析子进程（主循环不阻塞）');

	return { ok: true, spawned: true };
}

function d_dns_nftset() {
	try { return (sw_dns_nftset_supported() == true); } catch (e) { return false; }
}

// 单条线路的对外视图（design.md 6.4 status.ifaces[name] 字段）
// global_on = 总开关；关闭时统一显示 disabled（守护进程已清空运行态）
function d_iface_public(ifc, hs, scheduled, global_on) {
	let st = (type(hs) == 'object') ? hs : {};
	let enabled = d_bool(ifc.enabled) && (global_on != false);
	let state;

	if (global_on == false) {
		state = 'disabled';
	} else if (type(st.state) == 'string') {
		state = st.state;
	} else {
		state = enabled ? 'online' : 'disabled';
	}

	/*
	 * 地址按线路的 family 过滤：IPv4-only 的线路不该把接口上的链路本地 IPv6
	 * （PPPoE 口一定有一条 fe80::）当成「公网 IP」显示出来。
	 * 链路本地地址一律不展示，另外给 UI 两个标志位说明地址性质：
	 *   src4_public=false + src4_cgnat=true → 运营商大内网（地址不是真公网，查不到运营商正常）
	 */
	let fam = (type(ifc.family) == 'string') ? ifc.family : 'both';
	let want4 = (fam == 'both' || fam == 'ipv4');
	let want6 = (fam == 'both' || fam == 'ipv6');

	let src4 = want4 ? st.src4 : null;
	let gw4 = want4 ? st.gw4 : null;
	let src6 = want6 ? st.src6 : null;
	let gw6 = want6 ? st.gw6 : null;

	if (type(src4) == 'string' && sw__is_link_local(src4)) src4 = null;
	if (type(src6) == 'string' && sw__is_link_local(src6)) src6 = null;

	let out = {
		name: ifc.name,
		label: ifc.label,
		network: ifc.network,
		index: d_num(ifc.index, null),
		mark: d_num(ifc.mark, null),
		table: d_num(ifc.table, null),
		enabled: enabled,
		family: ifc.family,
		method: (type(ifc.method) == 'string') ? ifc.method : ifc.track_method,
		port: d_num(ifc.port, d_num(ifc.track_port, null)),
		track: (type(ifc.track) == 'array') ? ifc.track : [],
		weight: d_num(ifc.weight, 1),
		standby: d_bool(ifc.standby),
		state: state,
		score: d_num(st.score, 0),
		latency: d_num(st.latency, null),
		loss: d_num(st.loss, null),
		last_change: d_num(st.last_change, null),
		probes: (type(st.probes) == 'array') ? st.probes : [],
		dev: st.dev,
		src4: src4,
		gw4: gw4,
		src6: src6,
		gw6: gw6,
		src4_public: (type(src4) == 'string') ? sw__is_public_ip(src4) : false,
		src4_cgnat: (type(src4) == 'string') ? sw__is_cgnat(src4) : false,
		src6_public: (type(src6) == 'string') ? sw__is_public_ip(src6) : false,
		operator_cgnat: (ifc.operator_cgnat == true),
		rx_bytes: d_num(st.rx_bytes, null),
		tx_bytes: d_num(st.tx_bytes, null),
		sample_time: d_num(st.sample_time, null),
		managed: (global_on == false) ? false : (st.managed == true),
		conns: (st.conns != null) ? st.conns : null,
		scheduled: (scheduled == true),
		operator: (type(ifc.operator_resolved) == 'string') ? ifc.operator_resolved
		          : ((type(ifc.operator) == 'string') ? ifc.operator : null),
		operator_source: (type(ifc.operator_source) == 'string') ? ifc.operator_source : null,
		/* IPv4 线路走本线路实测 myip.ipip.net 得到的真实出口公网 IP 与归属运营商 */
		operator_ipip_ip: (type(ifc.operator_ipip_ip) == 'string') ? ifc.operator_ipip_ip : null,
		operator_ipip_org: (type(ifc.operator_ipip_org) == 'string') ? ifc.operator_ipip_org : null,
		/*
		 * 自动发现标记：这条线路是从防火墙外网区域自动纳入的（没有对应的 config interface 段）。
		 * true 表示「临时生效、未写入配置」，UI 会显示「自动」并提供「固化」按钮。
		 */
		auto: (ifc.auto == true)
	};

	return out;
}

function d_balance_info(m, snap, scheduled) {
	let b = (m != null && type(m.balance) == 'object') ? m.balance : {};
	let settings = (m != null && type(m.settings) == 'object') ? m.settings : {};

	let members = [];
	if (type(b.members) == 'array') {
		for (let i = 0; i < length(b.members); i++) {
			if (type(b.members[i]) == 'string') members[length(members)] = b.members[i];
		}
	}

	let sched = [];
	for (let i = 0; i < length(scheduled); i++) sched[length(sched)] = scheduled[i];

	let sticky = d_num(b.sticky, 0);
	if (sticky == 0) sticky = d_num(settings.sticky, 0);

	return {
		enabled: d_bool(b.enabled),
		mode: (type(b.mode) == 'string') ? b.mode : 'hash',
		members: members,
		scheduled: sched,
		sticky: sticky
	};
}

// status.json 内容（design.md 6.5）
function d_snapshot() {
	let snap = null;
	try { snap = sw_health_status(); } catch (e) { snap = null; }
	let hs = (type(snap) == 'object' && type(snap.ifaces) == 'object') ? snap.ifaces : {};

	let out = {
		generation: D.generation,
		updated: d_now(),
		override: D.override,
		ifaces: {}
	};

	for (let name in hs) {
		let s = hs[name];
		if (type(s) != 'object') continue;

		/* 运营商识别结果来自模型（IPv4 走本线路实测 ipip，IPv6 用 GEO 库），
		   一并写进 status.json，诊断报告与外部脚本都能直接看到 */
		let ifc = null;
		try { ifc = (type(D.model) == 'object') ? sw_model_iface(D.model, name) : null; } catch (e) { ifc = null; }

		out.ifaces[name] = {
			state: s.state,
			score: s.score,
			latency: s.latency,
			loss: s.loss,
			last_change: s.last_change,
			probes: s.probes,
			dev: s.dev,
			src4: s.src4,
			gw4: s.gw4,
			src6: s.src6,
			gw6: s.gw6,
			scheduled: s.scheduled,
			managed: s.managed,
			weight: s.weight,
			standby: s.standby,
			operator: (type(ifc) == 'object' && type(ifc.operator_resolved) == 'string')
			          ? ifc.operator_resolved : null,
			operator_source: (type(ifc) == 'object' && type(ifc.operator_source) == 'string')
			          ? ifc.operator_source : null,
			operator_ipip_ip: (type(ifc) == 'object' && type(ifc.operator_ipip_ip) == 'string')
			          ? ifc.operator_ipip_ip : null,
			operator_ipip_org: (type(ifc) == 'object' && type(ifc.operator_ipip_org) == 'string')
			          ? ifc.operator_ipip_org : null
		};
	}

	return out;
}

function d_write_status(reason) {
	let snap = null;
	try { snap = d_snapshot(); } catch (e) { snap = null; }
	if (snap == null) return false;
	try {
		sw_write_json(D_STATUS, snap);
	} catch (e) {
		sw_log('warn', '写入 status.json 失败（' + reason + '）: ' + '' + e);
		return false;
	}
	D.last_status_at = sw_mono();
	return true;
}

// ---------------------------------------------------------------------------
// 事务下发（design-v2 第 4 节）：txn.uc 的 sw_txn_apply，失败退化为 v1 流程
// ---------------------------------------------------------------------------

// 归一化事务结果，保证后面代码只看到一套字段
function d_txn_norm(r) {
	let out = {
		ok: false,
		errors: [],
		warnings: [],
		applied: [],
		nft: { ok: false, mode: null },
		route_ok: false,
		rolled_back: false,
		snapshot: null,
		precheck: null,
		verify: null,
		legacy: false
	};
	if (type(r) != 'object') return out;

	out.ok = (r.ok == true);
	if (type(r.errors) == 'array') for (let i = 0; i < length(r.errors); i++) out.errors[length(out.errors)] = '' + r.errors[i];
	if (type(r.warnings) == 'array') for (let i = 0; i < length(r.warnings); i++) out.warnings[length(out.warnings)] = '' + r.warnings[i];
	if (type(r.applied) == 'array') out.applied = r.applied;
	out.nft = (type(r.nft) == 'object') ? r.nft : { ok: false, mode: null };
	out.rolled_back = (r.rolled_back == true);
	out.snapshot = (type(r.snapshot) == 'object') ? r.snapshot : null;
	out.precheck = (type(r.precheck) == 'object') ? r.precheck : null;
	out.verify = (type(r.verify) == 'object') ? r.verify : null;

	/* route_ok：事务结果里显式给了就用它；否则看校验结论（rule 为 null = 跳过检查，按成功算） */
	if (r.route_ok != null) out.route_ok = (r.route_ok == true);
	else if (type(r.verify) == 'object') out.route_ok = (r.verify.rule != false);
	else out.route_ok = true;

	return out;
}

// 旧流程（txn.uc 载入失败时的兜底）：清不再需要的表号 → route_apply → nft_apply
function d_legacy_apply(m_eff, states) {
	let res = {
		ok: true, errors: [], warnings: [], applied: [],
		nft: { ok: false, mode: 'legacy' }, route_ok: false,
		rolled_back: false, snapshot: null, legacy: true
	};

	let old_applied = (type(D.applied) == 'array') ? D.applied : [];
	let want_tables = {};
	let ifl_m = (type(m_eff.ifaces) == 'array') ? m_eff.ifaces : [];
	for (let i = 0; i < length(ifl_m); i++) {
		let t = (type(ifl_m[i]) == 'object') ? ifl_m[i].table : null;
		if (type(t) == 'int' || type(t) == 'double') want_tables[t] = true;
	}
	let stale = [];
	for (let i = 0; i < length(old_applied); i++) {
		let rec = old_applied[i];
		let t = (type(rec) == 'object') ? rec.table : null;
		if (type(t) != 'int' && type(t) != 'double') stale[length(stale)] = rec;
		else if (want_tables[t] != true) stale[length(stale)] = rec;
	}
	if (length(stale) > 0) {
		try { sw_route_cleanup(stale); }
		catch (e) { res.errors[length(res.errors)] = '清理旧路由失败: ' + '' + e; }
	}

	let rres = null;
	try { rres = sw_route_apply(m_eff, states); }
	catch (e) { rres = null; res.errors[length(res.errors)] = '下发路由失败: ' + '' + e; }

	res.route_ok = (type(rres) == 'object');
	if (type(rres) == 'object' && type(rres.errors) == 'array')
		for (let i = 0; i < length(rres.errors); i++) res.errors[length(res.errors)] = '路由: ' + '' + rres.errors[i];

	if (type(rres) == 'object' && type(rres.applied) == 'array') res.applied = rres.applied;

	let nres = null;
	try { nres = sw_nft_apply(m_eff, states); }
	catch (e) { nres = null; res.errors[length(res.errors)] = '下发 nft 规则失败: ' + '' + e; }

	res.nft = { ok: (type(nres) == 'object' && nres.ok == true), mode: 'legacy' };
	if (type(nres) == 'object' && type(nres.errors) == 'array')
		for (let i = 0; i < length(nres.errors); i++) res.errors[length(res.errors)] = 'nft: ' + '' + nres.errors[i];

	if (!res.nft.ok) d_logc("run", 'err', 'nft 规则下发未成功，检查 ' + D_RULESET + '（失败脚本另见 /var/run/smartwan/ruleset.last.nft）');

	res.ok = res.nft.ok;
	return res;
}

// 统一入口：优先事务（预检 + 快照 + 校验 + 自动回滚），否则退化
function d_txn_apply(m_eff, states, reason) {
	if (D_MODS.txn) {
		let r = d_try3(sw_txn_apply, m_eff, states, { reason: reason });

		if (type(r) == 'object') {
			let norm = d_txn_norm(r);
			norm.legacy = false;
			return norm;
		}
		d_logc("run", 'warn', 'sw_txn_apply 没有返回结果，退化为内置下发流程');
	} else {
		d_logc("run", 'warn', 'txn.uc 未载入，使用内置下发流程（无预检/无快照/无自动回滚）');
	}

	let legacy = d_legacy_apply(m_eff, states);
	return d_txn_norm(legacy);
}

// ---------------------------------------------------------------------------
// 自动回滚看门狗（design-v2 2.1 settings.auto_rollback）
// ---------------------------------------------------------------------------

function d_auto_rollback_on(m) {
	let s = (m != null && type(m.settings) == 'object') ? m.settings : {};
	// 字段缺失时按 design-v2 的默认值 1 处理
	if (s.auto_rollback == null) return true;
	return d_bool(s.auto_rollback);
}

function d_watch_cancel() {
	if (type(D.watch) != 'object') { D.watch = null; return; }
	d_timer_kill(D.watch.timer);
	D.watch = null;
}

/*
 * 这个下发原因是否允许启动看门狗 / 触发快照清理：
 *   * 白名单原因（改配置、改线路、GEO 更新、回滚后重下发）—— 可能"把好网络改坏"
 *   * hotplug 类原因（含 "hotplug ifup wan" 这种带参数的串）
 * 排除 state-change / auto-rollback：健康检测自身波动或回滚后的收敛不能再触发看门狗，
 * 否则一次运营商大故障会把配置反复回滚。
 */
function d_watch_reason_ok(reason) {
	if (type(reason) != 'string' || length(reason) == 0) return false;
	if (D_WATCH_REASONS[reason] == true) return true;
	if (sw__contains(reason, 'hotplug')) return true;
	return false;
}

/**
 * 应用成功后启动看门狗：
 *   pre_online  = 应用前的在线线路数（>=1 才有意义）
 *   snapshot_id = 本次事务生成的快照（回滚目标）
 * 满足条件才起表，60 秒后由 d_watch_fire() 判定。
 */
function d_watch_arm(reason, m, pre_online, snapshot_id) {
	d_watch_cancel();

	if (D.rb_guard) return false;
	if (!d_auto_rollback_on(m)) return false;
	if (pre_online <= 0) {
		d_logc("balance", 'info', '自动回滚看门狗未启动：应用前没有在线线路，无法判定"改坏了"');
		return false;
	}
	if (type(snapshot_id) != 'string' || length(snapshot_id) == 0) {
		d_logc("run", 'warn', '自动回滚看门狗未启动：本次没有快照可回滚');
		return false;
	}

	let t = d_timer_new(D_WATCH_MS, d_watch_fire);
	if (t == null) {
		d_logc("run", 'warn', '自动回滚看门狗未启动：uloop 定时器不可用');
		return false;
	}

	D.watch = { timer: t, snapshot_id: snapshot_id, pre_online: pre_online, at: sw_mono() };
	d_logc("balance", 'info', sprintf('自动回滚看门狗已启动：%d 秒后若在线线路全部掉线则回滚到快照 %s',
	                      D_WATCH_MS / 1000, snapshot_id));
	return true;
}

function d_watch_fire() {
	let w = D.watch;
	D.watch = null;

	if (type(w) != 'object') return;
	if (D.rb_guard) return;

	let m = D.model;
	let states = d_collect_states(m);
	let online = d_online_count(m, states);

	if (online > 0) {
		d_logc("balance", 'info', sprintf('自动回滚看门狗：仍有 %d 条线路在线，不回滚（快照 %s 保留）',
		                      online, w.snapshot_id));
		return;
	}

	if (!D_MODS.snapshot) {
		d_logc("run", 'err', '自动回滚失败：snapshot.uc 未载入（缺 sw_snap_restore）');
		return;
	}

	D.rb_guard = true;
	d_logc("balance", 'err', sprintf('自动回滚触发：应用前有 %d 条在线线路，现在全部掉线；回滚到快照 %s',
	                     w.pre_online, w.snapshot_id));

	let r = d_try1(sw_snap_restore, w.snapshot_id);

	if (type(r) == 'object' && r.ok == true) {
		d_logc("run", 'notice', '已恢复到快照 ' + w.snapshot_id + '，重新下发恢复后的配置');
		D.override = null;
		// no_watch：回滚后的这次下发不再启动看门狗，避免来回震荡
		let res = d_apply('auto-rollback', { keep_override: true, no_watch: true });
		d_logc("run", res.ok ? 'notice' : 'err',
		      '自动回滚后的重新下发' + (res.ok ? '成功' : '失败（见错误清单）'));
	} else {
		let errs = (type(r) == 'object' && type(r.errors) == 'array') ? join('; ', r.errors) : '未知原因';
		d_logc("run", 'err', '自动回滚失败：' + errs);
	}

	D.rb_guard = false;
	d_write_status('auto-rollback');
}

// ---------------------------------------------------------------------------
// GEO 定时更新（design-v2 2.4 config geo）
// ---------------------------------------------------------------------------

// 读 config geo：优先用 geo.uc 的 sw_geo_status()（它已处理 uci 默认值），失败再直读 uci
function d_geo_conf() {
	let out = { enabled: true, auto_update: true, daily_time: "04:00" };

	let g = D_MODS.geo ? d_try0(sw_geo_status) : null;
	if (type(g) == 'object') {
		out.enabled = (g.enabled == null) ? true : d_bool(g.enabled);
		out.auto_update = (g.auto_update == null) ? true : d_bool(g.auto_update);
		out.daily_time = (type(g.daily_time) == 'string' && length(g.daily_time) > 0) ? g.daily_time : "04:00";
		return out;
	}

	let uci = null;
	try { uci = require('uci'); } catch (e) { uci = null; }
	if (uci == null) return out;

	let c = null;
	try { c = uci.cursor(); } catch (e) { c = null; }
	if (c == null) return out;

	let s = null;
	try { s = c.get('smartwan', 'geo'); } catch (e) { s = null; }
	if (type(s) != 'object') return out;

	out.enabled = (s.enabled == null) ? true : d_bool(s.enabled);
	out.auto_update = (s.auto_update == null) ? true : d_bool(s.auto_update);
	out.daily_time = (type(s.daily_time) == 'string' && length(s.daily_time) > 0) ? s.daily_time : "04:00";
	return out;
}

function d_geo_busy_clear() {
	if (!D.geo_busy) return;
	if ((sw_mono() - D.geo_busy_at) > D_GEO_BUSY_MAX) {
		D.geo_busy = false;
		d_logc("geo", 'warn', 'GEO 更新占用标记超时，已清除（上次 smartwan-geo 可能异常退出）');
	}
}

/**
 * 后台拉起 smartwan-geo：**不能阻塞 uloop**。
 * 原因：脚本成功后自己会 `ubus call smartwan geo_reload`；若守护进程在 sw_run() 里同步
 * 等待脚本退出，就等于自己等自己（ubus 请求要回到 uloop 才会被处理）→ 死锁到超时。
 * 因此这里用 popen 把 shell 立刻放走（子进程由 init 收养），完成后由脚本的 geo_reload
 * 回调我们做重下发。
 */
function d_geo_spawn(why, extra) {
	if (D_FS == null) return false;

	let script = '/usr/sbin/smartwan-geo';
	let exists = false;
	try { exists = (type(D_FS.stat(script)) == 'object'); } catch (e) { exists = false; }
	if (!exists) exists = sw__exec_quiet('test -x ' + script, 10);
	if (!exists) {
		d_logc("geo", 'warn', 'GEO 更新跳过：不存在可执行的 ' + script + '（' + why + '）');
		return false;
	}

	d_geo_busy_clear();
	if (D.geo_busy) {
		d_logc("geo", 'info', 'GEO 更新已在进行，跳过本次触发（' + why + '）');
		return false;
	}

	/* extra 只允许内部常量（--force / --dry-run），不拼接任何外部输入 */
	let cmd = script + ' --quiet';

	if (type(extra) == 'string' && length(extra) > 0)
		cmd = cmd + ' ' + extra;

	let p = null;
	try { p = D_FS.popen(cmd + ' >/dev/null 2>&1 &', 'r'); } catch (e) { p = null; }
	if (p == null) {
		d_logc("geo", 'warn', 'GEO 更新启动失败：popen 失败（' + why + '）');
		return false;
	}

	// shell 立刻退出（真正的更新脚本被 init 收养），这里只做善后，不等待更新结果
	try { p.read('all'); } catch (e) { }
	try { p.close(); } catch (e) { }

	D.geo_busy = true;
	D.geo_busy_at = sw_mono();
	d_logc("geo", 'notice', '已在后台启动 GEO 数据更新（' + cmd + '，' + why + '）');
	return true;
}

function d_geo_tick() {
	D.geo_timer = null;

	/* 到 daily_time 且今天还没更新才触发；否则只重新排下一次检查 */
	let needed = false;

	try { needed = (sw_geo_update_needed() == true); } catch (e) { needed = false; }

	if (needed)
		d_geo_spawn('timer');

	d_geo_timer_start();
}

function d_geo_timer_start() {
	let g = d_geo_conf();

	if (!g.enabled || !g.auto_update) {
		d_logc("geo", 'info', 'GEO 自动更新未启用（enabled/auto_update），不启动定时器');
		return false;
	}

	/* 每 60 秒检查一次：到 daily_time 且今天没更新时，由 d_geo_tick 触发更新 */
	let ms = 60000;
	let t = d_timer_new(ms, d_geo_tick);
	if (t == null) {
		d_logc("geo", 'warn', 'GEO 自动更新定时器创建失败（uloop 不可用）');
		return false;
	}

	d_geo_timer_kill();
	D.geo_timer = t;
	d_logc("geo", 'info', sprintf('GEO 定时更新：每天 %s 检查 smartwan-geo --quiet',
	                              (type(g.daily_time) == 'string' && length(g.daily_time) > 0) ? g.daily_time : "04:00"));
	return true;
}

function d_geo_timer_kill() {
	if (type(D.geo_timer) != 'object') { D.geo_timer = null; return; }
	d_timer_kill(D.geo_timer);
	D.geo_timer = null;
}

// ---------------------------------------------------------------------------
// 下发（唯一入口，串行化）
// ---------------------------------------------------------------------------

function d_teardown(reason, errors) {
	D.override = null;
	d_watch_cancel();

	try { sw_health_stop(); } catch (e) { }

	try {
		sw_nft_clear();
	} catch (e) {
		errors[length(errors)] = '清除 nft 表失败: ' + '' + e;
	}

	if (type(D.applied) == 'array' && length(D.applied) > 0) {
		try {
			sw_route_cleanup(D.applied);
		} catch (e) {
			errors[length(errors)] = '清理路由规则失败: ' + '' + e;
		}
	}
	D.applied = [];

	try {
		sw_dns_clear();
	} catch (e) {
		errors[length(errors)] = '清除域名分流失败: ' + '' + e;
	}

	D.nft_ok = false;
	D.route_ok = false;
	D.dns_ok = false;
	D.generation++;
	d_counters_flush();
	d_logc("run", 'notice', '总开关已关闭，数据面已清理（' + reason + '）');
	d_write_status(reason);

	return { ok: true, errors: errors, reason: reason, generation: D.generation, changed: true };
}

function d_apply_inner(reason, opts) {
	let errors = [];
	let warnings = [];

	let m = null;
	try {
		m = sw_model_load();
	} catch (e) {
		m = null;
		errors[length(errors)] = '读取 uci 配置失败: ' + '' + e;
	}
	if (type(m) != 'object') {
		// 配置完全读不出来：保留上一次下发的规则，避免断网
		d_logc("run", 'err', '模型加载失败，保留上一次下发结果（' + reason + '）');
		return { ok: false, errors: errors, reason: reason, generation: D.generation, changed: false };
	}
	D.model = m;

	if (!opts.keep_override) D.override = null;

	let enabled = false;
	if (type(m.settings) == 'object') enabled = d_bool(m.settings.enabled);
	if (!enabled) return d_teardown(reason, errors);

	/* 硬门禁：没有 GEO 数据不允许启用插件。
	   GEO 库是运营商识别 / 国内分流 / 策略命中集的基础，缺数据时下发出来的规则
	   会把本该直连或走指定线路的流量全部导错，所以宁可不启用。 */
	if (opts.skip_geo_gate != true) {
		/* 门禁检查必须用最新 GEO 状态（force 绕过缓存）：smoke/CI 里刚播种 GEO 样本，
		 * 若命中 30 秒旧缓存会误判「未就绪」而拒绝下发。 */
		let gr = d_geo_ready(true);
		if (gr.ready != true) {
			let why = 'GEO 数据未就绪，已拒绝启用插件';
			if (length(gr.missing) > 0)
				why += '（缺少集合：' + join(', ', gr.missing) + '）';
			else if (gr.has_manifest != true)
				why += '（缺少 /usr/share/smartwan/data/sets.json，尚未下载过 GEO 数据）';
			why += '。请到「GEO 库」页执行「立即更新」后再启用。';

			d_logc("run", 'warn', why);
			errors[length(errors)] = why;

			/* 保持数据面为“未下发”，避免用坏数据接管流量 */
			let td = d_teardown(reason + ':geo-gate', errors);
			td.ok = false;
			return td;
		}
	}

	// 1) 健康检测：建立/续用运行态（保留历史分数），并立刻刷新 dev/gw
	try {
		sw_health_start(m, swd_on_health_change);
	} catch (e) {
		errors[length(errors)] = '健康检测启动失败: ' + '' + e;
	}

	// 2) 运行态（route.uc / nft.uc 判断可用线路的依据）
	let states = d_collect_states(m);
	let m_eff = d_effective_model(m);

	// 应用前的在线线路数：自动回滚看门狗的判据（必须在下发前采集）
	let pre_online = d_online_count(m, states);

	// 3) 事务下发：生成/预检 → 快照 → 路由 → nft → 校验 → 失败回滚
	let txn = d_txn_apply(m_eff, states, reason);

	D.last_txn = {
		ok: txn.ok,
		legacy: txn.legacy,
		rolled_back: txn.rolled_back,
		snapshot: (type(txn.snapshot) == 'object' && txn.snapshot.id != null) ? txn.snapshot.id : null,
		errors: length(txn.errors),
		warnings: length(txn.warnings),
		updated: d_now()
	};

	D.nft_ok = (type(txn.nft) == 'object' && txn.nft.ok == true);
	D.route_ok = (txn.route_ok == true);

	if (type(txn.applied) == 'array') {
		D.applied = txn.applied;
	} else {
		D.applied = [];
	}

	for (let i = 0; i < length(txn.warnings); i++)
		warnings[length(warnings)] = 'txn: ' + txn.warnings[i];
	for (let i = 0; i < length(txn.errors); i++)
		errors[length(errors)] = 'txn: ' + txn.errors[i];

	if (txn.rolled_back)
		d_logc("run", 'warn', '本次下发失败已自动回滚到事务前快照（' + reason + '）');

	// 4) 域名分流（dnsmasq nftset 段，写 uci /etc/config/dhcp 的 ipset 段）
	//    必须在 nft 表建立之后：集合要先存在，dnsmasq reload 才有写入目标（design.md 4.4）
	try {
		let dres = sw_dns_sync(m);
		D.dns_ok = (type(dres) == 'object' && dres.ok == true);
		if (type(dres) == 'object' && type(dres.errors) == 'array') {
			for (let i = 0; i < length(dres.errors); i++)
				errors[length(errors)] = 'dns: ' + '' + dres.errors[i];
		}
	} catch (e) {
		D.dns_ok = false;
		errors[length(errors)] = '域名分流同步失败: ' + '' + e;
	}

	/*
	 * 4b) 自建域名解析：自己查公共 DNS，把**真实 IP** 写进 d_<策略>_v4/_v6 集合。
	 *     必须在 nft 表建好之后（集合要先存在）。代理在场时这一步是域名策略能命中的关键：
	 *     dnsmasq 那条路拿到的是 FakeIP，写进集合也匹配不到真实流量。
	 *     解析失败只记日志，绝不影响本次下发结果。
	 *
	 *     注意：补 to-rule 的内部 reconfigure（reason=openbox-dns-resolved）不 force，
	 *     否则会形成「解析出结果 → 补 reconfigure → force 再解析 → 结果又变 → 再补」的死循环。
	 */
	let dns_force = (reason != "openbox-dns-resolved");
	let dself = d_dns_tick(m, dns_force);

	if (type(dself) == 'object' && dself.ok != true && type(dself.errors) == 'array') {
		for (let i = 0; i < length(dself.errors) && i < 4; i++)
			warnings[length(warnings)] = 'dns-self: ' + '' + dself.errors[i];
	}

	/* 订阅策略的域名解析好后补一次 reconfigure：route 在 DNS 之前执行，
	 * 首次下发时还拿不到真实 IP，补这一次才会生成 `ip rule to`。 */
	if (type(dself) == 'object' && length((type(dself.domains) == 'array') ? dself.domains : []) > 0) {
		d_openbox_dns_observe(dself);
		d_openbox_dns_replan();
	}

	D.generation++;
	d_counters_flush();
	d_logc("run", txn.ok ? 'notice' : 'warn', '已下发（' + reason + '，第 ' + D.generation + ' 代）');

		/*
		 * 表刚重建 → 集合元素被清空。这里**立即**按 DNS 缓存补回（毫秒级），
		 * 不等心跳：心跳最多滞后 1 秒，那段时间域名过滤完全不生效，
		 * 而且期间若有并发写还会互相覆盖。
		 */
		if (txn.ok) {
			try { sds_restore_sets(); } catch (e) { }
			D.last_restored_gen = D.generation;
		}
	d_write_status(reason);

	// 5) 自动回滚看门狗（只在"改配置/改线路"类原因、且事务真的成功时才起表）
	let snap_id = (type(txn.snapshot) == 'object' && txn.snapshot.id != null) ? '' + txn.snapshot.id : null;

	if (opts.no_watch != true && txn.ok && txn.legacy != true && d_watch_reason_ok(reason))
		d_watch_arm(reason, m, pre_online, snap_id);

	// 6) 快照清理（保留最近 10 份，避免把 /etc 撑爆）
	if (d_watch_reason_ok(reason) || reason == 'state-change'
	    || reason == 'openbox-subscriptions' || reason == 'openbox-dns-resolved') {
		let pr = D_MODS.snapshot ? d_try1(sw_snap_prune, D_SNAP_KEEP) : null;
		if (type(pr) == 'object' && type(pr.errors) == 'array' && length(pr.errors) > 0)
			d_logc("run", 'warn', '快照清理有问题：' + join('; ', pr.errors));
	}

	return {
		ok: txn.ok,
		errors: errors,
		warnings: warnings,
		reason: reason,
		generation: D.generation,
		changed: true,
		rolled_back: txn.rolled_back,
		snapshot: snap_id,
		precheck: txn.precheck,
		verify: txn.verify
	};
}

function d_apply(reason, opts) {
	if (type(opts) != 'object') opts = {};
	if (D.busy) {
		// 单线程 uloop 下不会真正并发，这里只做防御
		d_logc("run", 'warn', '正在下发中，忽略本次请求（' + reason + '）');
		return { ok: false, errors: [ '正在下发中' ], reason: reason, generation: D.generation };
	}

	D.busy = true;
	d_lock_beat();

	let out = null;
	try {
		out = d_apply_inner(reason, opts);
	} catch (e) {
		d_logc("run", 'err', '下发异常（' + reason + '）: ' + '' + e);
		out = { ok: false, errors: [ '下发异常: ' + '' + e ], reason: reason, generation: D.generation };
	}

	D.busy = false;
	d_lock_beat();

	if (type(out) != 'object') out = { ok: false, errors: [], reason: reason, generation: D.generation };
	if (type(out.errors) == 'array' && length(out.errors) > 0) {
		out.ok = false;
		let shown = [];
		for (let i = 0; i < length(out.errors) && i < 8; i++) shown[length(shown)] = out.errors[i];
		d_logc("run", 'warn', '下发有 ' + length(out.errors) + ' 个问题: ' + join('; ', shown));
	}

	return out;
}

// 健康状态变化回调（design.md 5.2：状态变化才重算并重下发）
function swd_on_health_change(name, old_state, new_state) {
	D.dirty = true;

	if (new_state == 'offline' || new_state == 'disabled') {
		let m = D.model;
		let ifc = null;
		try { ifc = (m != null) ? sw_model_iface(m, name) : null; } catch (e) { ifc = null; }

		if (type(ifc) == 'object' && d_bool(ifc.flush_conntrack)) {
			let mode = 'secured';
			try { mode = '' + m.settings.switch_mode; } catch (e) { mode = 'secured'; }

			if (mode == 'fast') {
				let result = null;
				try {
					result = sw_route_flush_conntrack(ifc.mark, m.settings.mark_mask);
				} catch (e) { result = null; }
				if (type(result) == 'object' && result.ok == true)
					d_logc("balance", 'notice', '线路 ' + name + ' 下线，已定向清理其会话（switch_mode=fast）');
				else
					d_logc("balance", 'warn', '线路 ' + name + ' 未匹配会话或定向清理失败，未扩大清理范围');
			} else {
				d_logc("balance", 'info', '线路 ' + name + ' 下线，保留既有会话（switch_mode=secured）');
			}
		}
	}

	// 可用集合变了 → 重新生成 nft / 刷新路由
	d_apply('state-change', { keep_override: true });
	d_write_status('state-change');
}

// ---------------------------------------------------------------------------
// 延迟重下发（hotplug 抖动合并）
// ---------------------------------------------------------------------------

function d_reconf_timer_cb() {
	let reason = (type(D.pending_reason) == 'string') ? D.pending_reason : 'hotplug';
	D.pending_reason = null;
	d_apply(reason, { keep_override: true });
	d_write_status(reason);
}

function d_schedule_reconfigure(delay_ms, reason) {
	D.pending_reason = reason;
	if (D_ULOOP == null) {
		d_apply(reason, { keep_override: true });
		return false;
	}

	if (D.reconf_timer == null) {
		let t = null;
		try { t = D_ULOOP.timer(delay_ms, d_reconf_timer_cb); } catch (e) { t = null; }
		D.reconf_timer = t;
	}

	if (D.reconf_timer == null) {
		// 定时器不可用：退化为同步执行
		D.pending_reason = null;
		d_apply(reason, { keep_override: true });
		return false;
	}

	/* 兼容两种 uloop 实现：需要 set() 的版本显式起表；构造即计时的版本直接用 */
	if (type(D.reconf_timer.set) == 'function') {
		try {
			D.reconf_timer.set(delay_ms);
		} catch (e) {
			D.pending_reason = null;
			d_apply(reason, { keep_override: true });
			return false;
		}
	}
	return true;
}

// ---------------------------------------------------------------------------
// 日志读取
// ---------------------------------------------------------------------------

/* 日志分类标签（文本里的 [运行]/[负载]/[策略]/[健康]/[GEO]）→ 分类 id */
let d_log_cat_tags = [
	{ tag: '[运行] ', cat: 'run' },
	{ tag: '[负载] ', cat: 'balance' },
	{ tag: '[策略] ', cat: 'policy' },
	{ tag: '[健康] ', cat: 'health' },
	{ tag: '[GEO] ', cat: 'geo' },
	{ tag: '[解析] ', cat: 'dns' }
];

/* 把一行 syslog 拆成 { t, level, cat, msg }（识别不出来就按 run/info 处理）。
 *
 * 实际行有两种形态（都以 smartwan 为 ident）：
 *   Wed Dec  9 22:03:32 2026 daemon.info ucode[13688]: [smartwan] warn: [健康] 线路 wan16 ...
 *   Wed Dec  9 22:03:32 2026 user.notice smartwan: [负载] 线路 wan ...
 * 所以先按空白切词取时间戳与 syslog 级别，再找 [smartwan] 标记取正文，
 * 正文里可能还有 "<级别>: " 与分类标签。
 */
let d_log_marker = '[smartwan] ';

function d_log_parse(line) {
	let raw = '' + line;
	let t = '';
	let level = 'info';
	let cat = 'run';
	let msg = raw;

	let toks = sw__split_ws(raw);

	if (length(toks) >= 5) {
		t = toks[0] + ' ' + toks[1] + ' ' + toks[2] + ' ' + toks[3];

		/* toks[4] 形如 daemon.info / user.notice / kern.warning */
		let sev = toks[4];
		let dot = rindex(sev, '.');

		if (dot >= 0 && (dot + 1) < length(sev))
			level = substr(sev, dot + 1);

		if (level == 'warning')
			level = 'warn';

		if (level == 'error')
			level = 'err';
	}

	let mi = index(raw, d_log_marker);

	if (mi >= 0) {
		msg = substr(raw, mi + length(d_log_marker));

		/* 去掉正文前的 "<级别>: "（ucode 的 log 模块会加） */
		let colon = index(msg, ': ');

		if (colon > 0 && colon <= 12) {
			let lv = trim(substr(msg, 0, colon));

			if (length(lv) > 0 && length(lv) <= 10 && index(lv, ' ') < 0) {
				level = lv;
				msg = substr(msg, colon + 2);
			}
		}
	}

	/* 分类标签（可能存在，也可能没有——老日志/其它来源） */
	for (let i = 0; i < length(d_log_cat_tags); i++) {
		let it = d_log_cat_tags[i];
		let p = index(msg, it.tag);

		if (p >= 0) {
			cat = it.cat;
			msg = substr(msg, 0, p) + substr(msg, p + length(it.tag));
			break;
		}
	}

	return { t: t, level: level, cat: cat, msg: trim(msg) };
}

/* 分类是否匹配筛选条件；"error" 是跨分类的错误视图 */
function d_log_match(e, want) {
	if (want == null || want == '' || want == 'all') return true;

	if (want == 'error')
		return (e.level == 'err' || e.level == 'warn' || e.level == 'crit'
		        || e.level == 'alert' || e.level == 'emerg' || e.level == 'error');

	return (e.cat == want);
}

function d_read_log(n, want) {
	let entries = [];

	let raw = null;
	try { raw = sw_run('logread', 8); } catch (e) { raw = null; }
	if (type(raw) == 'object' && type(raw.out) == 'string' && length(raw.out) > 0) {
		let all = split(raw.out, '\n');
		for (let i = 0; i < length(all); i++) {
			let l = trim(all[i]);
			if (length(l) == 0) continue;
			if (index(l, 'smartwan') < 0) continue;
			entries[length(entries)] = d_log_parse(l);
		}
	}

	if (length(entries) == 0) {
		// 兜底：守护进程内存环形缓冲
		for (let i = 0; i < length(D.ring); i++) {
			let e = D.ring[i];
			if (type(e) != 'object') continue;
			entries[length(entries)] = {
				t: d_hms(e.t),
				level: (type(e.level) == 'string') ? e.level : 'info',
				cat: (type(e.cat) == 'string') ? e.cat : 'run',
				msg: (type(e.msg) == 'string') ? e.msg : ('' + e.msg)
			};
		}
	}

	let kept = [];
	let cats = { run: 0, balance: 0, policy: 0, health: 0, geo: 0, dns: 0 };
	let errs = 0;

	for (let i = 0; i < length(entries); i++) {
		let e = entries[i];

		if (cats[e.cat] != null) cats[e.cat] = cats[e.cat] + 1;
		if (d_log_match(e, 'error')) errs = errs + 1;
		if (d_log_match(e, want)) kept[length(kept)] = e;
	}

	let sliced = kept;

	if (length(kept) > n) {
		sliced = [];
		for (let i = length(kept) - n; i < length(kept); i++) sliced[length(sliced)] = kept[i];
	}

	/* lines 保持字符串数组（老接口兼容），entries 给日志页做分类着色 */
	let lines = [];
	for (let i = 0; i < length(sliced); i++) {
		let e = sliced[i];
		lines[length(lines)] = sprintf('%s[%s] %s', (length(e.t) > 0 ? e.t + ' ' : ''), e.cat, e.msg);
	}

	return {
		entries: sliced,
		lines: lines,
		counts: { run: cats.run, balance: cats.balance, policy: cats.policy, health: cats.health,
		          geo: cats.geo, dns: cats.dns, error: errs },
		total: length(entries)
	};
}

// ---------------------------------------------------------------------------
// ubus 方法实现（design.md 6.4 + design-v2 第 5 节）
// ---------------------------------------------------------------------------

function swd_method_status(req, msg) {
	msg = (type(msg) == 'object') ? msg : {};
	let want0 = (type(msg.interface) == 'string' && length(msg.interface) > 0) ? msg.interface : null;

	/* 缓存 3 秒：前端 3 秒轮询，几乎每次轮询都命中缓存，避免 status 全量重算（conntrack/health/openbox） */
	if (want0 == null && D.status_cache != null && (sw_mono() - D.status_at) < 3)
		return D.status_cache;

	let m = D.model;

	let snap = null;
	try { snap = sw_health_status(); } catch (e) { snap = null; }

	let hs = (type(snap) == 'object' && type(snap.ifaces) == 'object') ? snap.ifaces : {};

	let want = want0;

	let scheduled = d_scheduled_names(m, snap);
	let smap = {};
	for (let i = 0; i < length(scheduled); i++) smap[scheduled[i]] = true;

	let global_on = (m != null && type(m.settings) == 'object') ? d_bool(m.settings.enabled) : false;

	let ifaces = {};
	let ifl = (m != null && type(m.ifaces) == 'array') ? m.ifaces : [];
	for (let i = 0; i < length(ifl); i++) {
		let ifc = ifl[i];
		if (type(ifc) != 'object' || type(ifc.name) != 'string') continue;
		let name = ifc.name;
		if (want != null && name != want) continue;
		ifaces[name] = d_iface_public(ifc, hs[name], smap[name] == true, global_on);
	}

	let out = {
		enabled: (m != null) ? d_bool((type(m.settings) == 'object') ? m.settings.enabled : false) : false,
		uptime: sw_mono() - D.t0,
		generation: D.generation,
		applied: { nft: D.nft_ok, route: D.route_ok },
		override: D.override,
		ifaces: ifaces,
		balance: d_balance_info(m, snap, scheduled),
		counters: d_counters(),
		/* 代理出站选路明细：目标地址 → 线路/接口/活跃会话（ip rule 无计数器，用 conntrack 旁证） */
		/* Open-Box 内核进程 + 出口绑定自愈服务状态 */
		openbox_proc: (function() {
			try { return d_openbox_proc(); } catch (e) { return null; }
		})(),
		/* 订阅出口摘要（v3）：只含数量/时间/错误，不把整份订阅表塞进 status */
		openbox_subs: (function() {
			try {
				let s = sw_ob_status();

				return {
					enabled: (s.enabled == true),
					ok: (s.ok == true),
					at: s.at,
					source: s.source,
					count: length((type(s.subscriptions) == 'array') ? s.subscriptions : []),
					errors: (type(s.errors) == 'array') ? s.errors : []
				};
			} catch (e) { return null; }
		})(),
		proxy_routes: (function() {
			try { return d_proxy_routes(); } catch (e) { return []; }
		})(),
		conns: {
			total: (type(snap) == 'object' && snap.conns_total != null) ? snap.conns_total : null,
			available: (type(snap) == 'object' && snap.conns_available == true)
		},
		dns: { nftset: d_dns_nftset(), ok: D.dns_ok },
		mode: (m != null && type(m.settings) == 'object' && type(m.settings.mode) == 'string')
		      ? m.settings.mode : 'router',
		/*
		 * 代理出站选线相关：line 是 uci 原始值（空 = 自动），resolved 是自动解析出的
		 * 实际线路（uci 不写回，便于界面显示「自动 → 实际线路」）。
		 */
		proxy_line: (m != null && type(m.settings) == 'object' && type(m.settings.proxy_line) == 'string')
		            ? m.settings.proxy_line : '',
		proxy_line_resolved: (m != null && type(m.settings) == 'object')
		                     ? m.settings.proxy_line_resolved : null,
		proxy_line6: (m != null && type(m.settings) == 'object' && type(m.settings.proxy_line6) == 'string')
		             ? m.settings.proxy_line6 : '',
		proxy_line6_resolved: (m != null && type(m.settings) == 'object')
		                      ? m.settings.proxy_line6_resolved : null,
		proxy_follow_policy: (m != null && type(m.settings) == 'object')
		                     ? d_bool(m.settings.proxy_follow_policy) : false,
		respect_foreign_mark: (m != null && type(m.settings) == 'object')
		                      ? d_bool(m.settings.respect_foreign_mark) : false,
		auto_rollback: (m != null) ? d_auto_rollback_on(m) : true,
		watchdog: (type(D.watch) == 'object')
		          ? { active: true, snapshot: D.watch.snapshot_id, pre_online: D.watch.pre_online }
		          : { active: false },
		last_txn: D.last_txn,
		geo_ready: d_geo_ready(),
		dns: d_dns_public(),
		updated: d_now()
	};

	if (want != null && ifaces[want] == null) out.error = '未知线路: ' + want;

	if (want == null) {
		D.status_cache = out;
		D.status_at = sw_mono();
	}

	return out;
}

/* 自建解析的对外摘要（status / dns_status 共用），不把整个域名表塞进 status */
function d_dns_public() {
	let conf = { mode: 'off', enabled: false, servers: [], refresh: 300, line: 'auto' };

	if (type(D.model) == 'object' && type(D.model.settings) == 'object'
	    && type(D.model.settings.dns) == 'object') {
		let d = D.model.settings.dns;

		conf.mode = (type(d.mode) == 'string') ? d.mode : 'off';
		conf.enabled = (d.enabled == true);
		conf.servers = (type(d.servers) == 'array') ? d.servers : [];
		conf.refresh = (type(d.refresh) == 'int') ? d.refresh : 300;
		conf.line = (type(d.line) == 'string') ? d.line : 'auto';
	}

	let st = null;

	try { st = sw_dns_self_status(); } catch (e) { st = null; }

	let domains = (type(st) == 'object' && type(st.domains) == 'object') ? st.domains : {};
	let okn = 0, badn = 0, v4 = 0, v6 = 0;
	let names = [];

	for (let k in domains) {
		let d = domains[k];

		sw__push(names, k);

		if (type(d) != 'object') continue;
		if (d.ok == true) okn = okn + 1; else badn = badn + 1;
		if (type(d.v4) == 'array') v4 = v4 + length(d.v4);
		if (type(d.v6) == 'array') v6 = v6 + length(d.v6);
	}

	return {
		mode: conf.mode,
		enabled: conf.enabled,
		servers: conf.servers,
		refresh: conf.refresh,
		line: conf.line,
		at: (type(st) == 'object' && type(st.at) == 'int') ? st.at : 0,
		sets: (type(st) == 'object' && type(st.sets) == 'int') ? st.sets : 0,
		stale: (type(st) == 'object' && type(st.stale) == 'int') ? st.stale : 0,
		elements: (type(st) == 'object' && type(st.elements) == 'int') ? st.elements : 0,
		domains: length(names),
		ok_domains: okn,
		bad_domains: badn,
		v4_addrs: v4,
		v6_addrs: v6,
		errors: (type(st) == 'object' && type(st.errors) == 'array') ? st.errors : []
	};
}

/*
 * dns_status：detail 返回摘要 + 域名明细。
 *
 * 早前全量（含 24 个集合的 bases）会 57 KB / 17 秒卡死；现在 detail 已精简为
 * 每个域名只有 v4/v6/ok/stale/error/policy（不含 bases），130 个域名约十几 KB，
 * 全量返回不再卡，所以这里不再截断（保留一个极大上限作保险）。
 */
const D_DNS_DETAIL_MAX = 10000;

function d_dns_detail_slim(st) {
	if (type(st) != 'object')
		return null;

	let doms = (type(st.domains) == 'object') ? st.domains : {};
	let bases = (type(st.bases) == 'object') ? st.bases : {};
	let slim = {
		at: st.at,
		mode: st.mode,
		ttl: st.ttl,
		refresh: st.refresh,
		servers: st.servers,
		line: st.line,
		sets: st.sets,
		elements: st.elements,
		stale: st.stale,
		over_budget: st.over_budget,
		cursor: st.cursor,
		errors: (type(st.errors) == 'array') ? st.errors : [],
		domain_total: 0,
		base_total: 0,
		domains: { }
	};

	let n = 0;

	for (let k in doms) {
		slim.domain_total = slim.domain_total + 1;

		if (n >= D_DNS_DETAIL_MAX)
			continue;

		let d = doms[k];

		if (type(d) != 'object')
			continue;

		slim.domains[k] = {
			v4: (type(d.v4) == 'array') ? d.v4 : [],
			v6: (type(d.v6) == 'array') ? d.v6 : [],
			ok: d.ok,
			stale: d.stale,
			error: d.error,
			policy: d.policy
		};

		n = n + 1;
	}

	for (let b in bases)
		slim.base_total = slim.base_total + 1;

	return slim;
}

/* dns_status：返回自建解析摘要 + 前 N 条域名明细（明细已精简，见 d_dns_detail_slim） */
function swd_method_dns_status(req, msg) {
	let st = null;

	try { st = sw_dns_self_status(); } catch (e) { st = null; }

	let out = d_dns_public();

	out.ok = true;
	out.detail = d_dns_detail_slim(st);

	return out;
}

/* dns_exclude_clear：一键清空排除名单（下次解析会重新尝试这些域名） */
function swd_method_dns_exclude_clear(req, msg) {
	let ok = false;

	try { ok = (sw_dns_exclude_clear() == true); } catch (e) { ok = false; }

	return { ok: ok };
}

/* dns_resolve：手动「立即解析」（强制忽略刷新周期） */
function swd_method_dns_resolve(req, msg) {
	let m = D.model;

	if (type(m) != 'object') {
		try { m = sw_model_load(); } catch (e) { m = null; }
	}

	let r = null;

	try { r = d_dns_tick(m, true); } catch (e) { r = null; }

	if (type(r) != 'object')
		return { ok: false, skipped: false, reason: "自建解析不可用", domains: [], sets: 0, elements: 0, errors: [] };

	return r;
}

/*
 * 一键恢复默认配置。
 *
 * 背景：配置项很多（线路 / 负载 / 策略 / 域名 / 订阅出口 / GEO / 代理共存），
 * 手工改错后逐项回退很麻烦，所以提供「恢复默认」。
 *
 * 恢复范围：**整份覆盖** /etc/config/smartwan，包括线路段（config interface）也一并清空。
 *   —— 因为有了「从防火墙自动发现外网接口」的能力：默认配置里不预置任何线路，
 *   守护进程启动后会读防火墙的非 lan 区域，把 wan / wan6 / wan1 / wan16 之类
 *   接口自动纳回调度（标 auto，立即生效）。用户确认无误后可在「线路」页点「固化」持久化。
 *
 * 安全：先把现有配置备份成 /etc/config/smartwan.bak.<时间戳>；写失败自动回滚。
 */
/*
 * 一键重启整个插件服务（/etc/init.d/smartwan restart）。
 *
 * 关键：不能在本方法里同步 restart —— 那会 kill 掉正在应答 ubus 的守护进程，
 * ubus 响应永远发不出去，前端表现为「调用超时/无反应」。
 * 所以 setsid + & 双重脱离 + sleep 1，让 ubus 先返回 ok，再真正重启。
 */
function swd_method_restart(req, msg) {
	try {
		sw_run("setsid /bin/sh -c 'sleep 1; /etc/init.d/smartwan restart' >/dev/null 2>&1 &", 5);
	} catch (e) { }

	return { ok: true };
}

function swd_method_reset_config(req, msg) {
	let out = { ok: false, backup: null, source: null, errors: [] };
	let cur = "/etc/config/smartwan";
	let def = "/usr/share/smartwan/smartwan.default";

	/* 1) 备份（失败就中止，绝不覆盖没有备份的配置） */
	let bak = cur + ".bak." + time();
	let r = null;

	try { r = sw_run("cp " + cur + " " + bak, 15); } catch (e) { r = null; }

	if (type(r) != "object" || r["code"] != 0) {
		sw__push(out["errors"], "备份现有配置失败，已中止（未做任何修改）");
		return out;
	}

	out["backup"] = bak;

	/* 2) 找默认模板 */
	let has = function(pth) {
		let rr = null;

		try { rr = sw_run("test -f " + pth, 10); } catch (e) { rr = null; }

		return (type(rr) == "object" && rr["code"] == 0);
	};

	if (!has(def)) {
		def = cur + "-opkg";

		if (!has(def)) {
			sw__push(out["errors"], "找不到默认配置模板（" + def + "），已中止；原配置未改动");
			return out;
		}
	}

	out["source"] = def;

	/* 3) 整份覆盖 + commit；失败则从备份回滚 */
	try { r = sw_run("cp " + def + " " + cur + " && uci commit smartwan", 30); } catch (e) { r = null; }

	if (type(r) != "object" || r["code"] != 0) {
		try { sw_run("cp " + bak + " " + cur + " && uci commit smartwan", 30); } catch (e) { }

		sw__push(out["errors"], "写入默认配置失败，已从备份回滚："
		                        + ((type(r) == "object" && type(r["out"]) == "string") ? sw__trim(r["out"]) : "未知错误"));
		return out;
	}

	/*
	 * 清除「首次固化」标记：恢复默认 = 回到出厂 = 等同于新装，
	 * 让下次模型加载判定为「首次」（无标记 + interface=0），自动发现并固化线路。
	 */
	try { sw_run("rm -f " + D_FIRST_PERSIST_MARK, 8); } catch (e) { }

	/* 4) 让模型失效 + 异步重下发（不在这里同步 sw_model_load，避免 ubus 方法超时） */
	D.model = null;

	d_schedule_reconfigure(300, 'reset-config');

	out["ok"] = true;

	d_logc("run", 'notice', sprintf("已恢复默认配置（备份 %s）；线路将按「新装」自动固化", bak));

	return out;
}

function swd_method_openbox_status(req, msg) {
	let out = null;

	try { out = sw_ob_status(); } catch (e) { out = null; }

	if (type(out) != 'object')
		out = { ok: false, state: false, subscriptions: [], errors: [ '订阅出口模块不可用' ] };

	out.ok = (out.ok == true) && (length((type(out.errors) == 'array') ? out.errors : []) == 0);

	return out;
}

function swd_method_openbox_sync(req, msg) {
	let r = null;

	try { r = sw_ob_sync(null, { force: true }); } catch (e) { r = null; }

	let out = null;

	try { out = sw_ob_status(); } catch (e) { out = null; }

	if (type(out) != 'object')
		out = { ok: false, state: false, subscriptions: [], errors: [] };

	if (type(r) == 'object') {
		out.sync = {
			ok: (r.ok == true),
			changed: (r.changed == true),
			source: r.source,
			stats: r.stats,
			errors: (type(r.errors) == 'array') ? r.errors : []
		};

		if (r.changed == true) {
			D.openbox_dns_reapplied = false;
			d_schedule_reconfigure(300, 'openbox-subscriptions');
		}
	}

	return out;
}

function swd_method_interfaces(req, msg) {
	let m = D.model;

	let snap = null;
	try { snap = sw_health_status(); } catch (e) { snap = null; }
	let hs = (type(snap) == 'object' && type(snap.ifaces) == 'object') ? snap.ifaces : {};

	let scheduled = d_scheduled_names(m, snap);
	let smap = {};
	for (let i = 0; i < length(scheduled); i++) smap[scheduled[i]] = true;

	let global_on = (m != null && type(m.settings) == 'object') ? d_bool(m.settings.enabled) : false;

	let arr = [];
	let ifl = (m != null && type(m.ifaces) == 'array') ? m.ifaces : [];
	for (let i = 0; i < length(ifl); i++) {
		let ifc = ifl[i];
		if (type(ifc) != 'object' || type(ifc.name) != 'string') continue;
		arr[length(arr)] = d_iface_public(ifc, hs[ifc.name], smap[ifc.name] == true, global_on);
	}

	return { ifaces: arr, count: length(arr), updated: d_now() };
}

function swd_method_reconfigure(req, msg) {
	let res = d_apply('reconfigure', { keep_override: false });
	return {
		ok: (res.ok == true),
		errors: (type(res.errors) == 'array') ? res.errors : [],
		warnings: (type(res.warnings) == 'array') ? res.warnings : [],
		rolled_back: (res.rolled_back == true),
		snapshot: res.snapshot,
		generation: D.generation
	};
}

function swd_method_switch(req, msg) {
	msg = (type(msg) == 'object') ? msg : {};
	let name = msg.interface;
	if (type(name) != 'string' || length(name) == 0)
		return { ok: false, error: '缺少参数 interface' };

	let m = D.model;
	let ifc = null;
	try { ifc = (m != null) ? sw_model_iface(m, name) : null; } catch (e) { ifc = null; }
	if (type(ifc) != 'object') return { ok: false, error: '未知线路: ' + name };

	D.override = name;
	d_logc("balance", 'notice', '临时只走线路 ' + name + '（reconfigure 或重启后自动清除）');

	let res = d_apply('switch', { keep_override: true });
	return {
		ok: (res.ok == true),
		interface: name,
		override: D.override,
		errors: (type(res.errors) == 'array') ? res.errors : []
	};
}

function swd_method_flush(req, msg) {
	if (type(msg) != 'object')
		return { ok: false, flushed: 0, errors: [ '清理参数无效' ] };
	let target_given = false;
	for (let key in msg)
		if (key == 'interface') target_given = true;
	let m = D.model;
	let errors = [];
	let targets = [];

	if (target_given) {
		if (type(msg.interface) != 'string' || length(msg.interface) == 0)
			return { ok: false, flushed: 0, errors: [ '线路参数无效' ] };
		targets[length(targets)] = msg.interface;
	} else {
		let ifl = (m != null && type(m.ifaces) == 'array') ? m.ifaces : [];
		for (let i = 0; i < length(ifl); i++) {
			let ifc = ifl[i];
			if (type(ifc) != 'object' || type(ifc.name) != 'string') continue;
			if (!d_bool(ifc.enabled)) continue;
			targets[length(targets)] = ifc.name;
		}
	}

	let flushed = 0;
	for (let i = 0; i < length(targets); i++) {
		let name = targets[i];
		let ifc = null;
		try { ifc = (m != null) ? sw_model_iface(m, name) : null; } catch (e) { ifc = null; }
		if (type(ifc) != 'object') {
			errors[length(errors)] = '未知线路，未清理会话';
			continue;
		}
		let result = null;
		try {
			result = sw_route_flush_conntrack(ifc.mark, m.settings.mark_mask);
		} catch (e) { result = null; }
		if (type(result) == 'object' && result.ok == true)
			flushed++;
		else
			errors[length(errors)] = name + ' 未匹配会话或定向清理失败，未扩大清理范围';
	}

	if (length(targets) == 0) errors[length(errors)] = '没有可清理的线路';
	if (flushed > 0) d_logc("balance", 'notice', '已清理 ' + flushed + ' 条线路的会话');

	return { ok: (length(errors) == 0), flushed: flushed, errors: errors };
}

function swd_method_probe(req, msg) {
	msg = (type(msg) == 'object') ? msg : {};
	let name = msg.interface;
	if (type(name) != 'string' || length(name) == 0)
		return { ok: false, error: '缺少参数 interface' };

	let res = null;
	try { res = sw_health_probe_now(D.model, name); } catch (e) { res = null; }
	if (type(res) != 'object')
		return { ok: false, ifname: name, results: [], error: '探测失败（线路不存在或探测器异常）' };

	D.dirty = true;
	return res;
}

function swd_method_notify(req, msg) {
	msg = (type(msg) == 'object') ? msg : {};
	let action = (type(msg.action) == 'string' && length(msg.action) > 0) ? msg.action : 'ifup';
	let net = (type(msg.interface) == 'string') ? msg.interface : '';

	let matched = [];
	let m = D.model;
	let ifl = (m != null && type(m.ifaces) == 'array') ? m.ifaces : [];
	for (let i = 0; i < length(ifl); i++) {
		let ifc = ifl[i];
		if (type(ifc) != 'object' || type(ifc.network) != 'string') continue;
		if (length(net) > 0 && ifc.network == net && type(ifc.name) == 'string')
			matched[length(matched)] = ifc.name;
	}

	d_logc("policy", 'info', 'hotplug 事件: ' + action + ' ' + net +
	      (length(matched) > 0 ? '（命中线路 ' + join(',', matched) + '）' : '（与本插件无关）'));

	if (length(matched) > 0) {
		// 合并 1 秒内的多次事件后全量重下发（PPPoE 重拨会连发多个）
		d_schedule_reconfigure(1000, 'hotplug ' + action + ' ' + net);
	}

	return { ok: true, action: action, interface: net, matched: matched };
}

function swd_method_log(req, msg) {
	msg = (type(msg) == 'object') ? msg : {};
	let n = d_num(msg.lines, 200);
	if (n == null) n = 200;
	if (n < 1) n = 1;
	if (n > 1000) n = 1000;

	let want = (type(msg.cat) == 'string' && length(msg.cat) > 0) ? msg.cat : 'all';
	let r = d_read_log(n, want);

	return {
		lines: r.lines,
		entries: r.entries,
		counts: r.counts,
		total: r.total,
		filter: want,
		count: length(r.lines)
	};
}

/* ---- v2: GEO ---- */

function swd_method_geo_status(req, msg) {
	let g = D_MODS.geo ? d_try0(sw_geo_status) : null;

	if (type(g) != 'object') {
		return {
			enabled: false,
			auto_update: false,
			daily_time: "04:00",
			last_update: null,
			sets: {},
			set_list: [],
			missing: [],
			errors: [ 'GEO 功能不可用：geo.uc 未载入或 sw_geo_status() 缺失' ]
		};
	}

	// 归一化集合信息（保留 count/updated/updated_ts/exists/file/family/bytes）
	// 同时给一份数组视图 set_list：CLI 的 jsonfilter 没法遍历对象的键，只能按下标取，
	// 否则命令行 `smartwan geo status` 没法列出集合明细。
	let sets = {};
	let raw = (type(g.sets) == 'object') ? g.sets : {};
	let set_list = [];
	for (let name in raw) {
		let s = raw[name];
		if (type(s) != 'object') { sets[name] = { count: null, updated: null }; continue; }
		sets[name] = {
			count: (s.count == null) ? null : s.count,
			updated: (s.updated == null) ? null : s.updated,
			updated_ts: (s.updated_ts == null) ? null : s.updated_ts,
			exists: (s.exists == true),
			file: (type(s.file) == 'string') ? s.file : null,
			family: (s.family == null) ? null : s.family,
			bytes: (s.bytes == null) ? null : s.bytes
		};
		set_list[length(set_list)] = {
			name: name,
			count: sets[name].count,
			updated: sets[name].updated,
			exists: sets[name].exists,
			file: sets[name].file
		};
	}

	return {
		enabled: d_bool(g.enabled),
		auto_update: d_bool(g.auto_update),
		daily_time: (type(g.daily_time) == 'string' && length(g.daily_time) > 0) ? g.daily_time : "04:00",
		last_update: (type(g.last_update) == 'string' && length(g.last_update) > 0) ? g.last_update : null,
		cn_direct: d_bool(g.cn_direct),
		cn_target: (type(g.cn_target) == 'string') ? g.cn_target : null,
		cn_fallback_target: (type(g.cn_fallback_target) == 'string') ? g.cn_fallback_target : null,
		cn_fallback_target6: (type(g.cn_fallback_target6) == 'string') ? g.cn_fallback_target6 : null,
		dir: (type(g.dir) == 'string') ? g.dir : '/usr/share/smartwan/data',
		sets: sets,
		set_list: set_list,
		missing: (type(g.missing) == 'array') ? g.missing : [],
		sources: d_num(g.sources, 0),
		busy: D.geo_busy,
		errors: (type(g.errors) == 'array') ? g.errors : []
	};
}

/**
 * geo_update：**异步触发**，不阻塞 uloop（见 d_geo_spawn 的注释：脚本自己会
 * `ubus call smartwan geo_reload`，同步等待会自锁）。
 * 返回 { ok, updated:[], errors:[], started, note }：
 *   ok=false 只在"脚本不存在/起不来"这类立刻能判定的失败时返回；
 *   实际下载/合并结果请稍后用 geo_status（last_update/sets）或日志确认。
 */
function swd_method_geo_update(req, msg) {
	msg = (type(msg) == 'object') ? msg : {};
	let force = d_bool(msg.force);

	let g = d_geo_conf();
	if (!g.enabled) {
		return { ok: false, started: false, updated: [], force: force,
		         errors: [ 'GEO 总开关已关闭（config geo enabled=0），未执行更新' ] };
	}

	let started = d_geo_spawn(force ? 'ubus force' : 'ubus', force ? '--force' : null);

	if (!started) {
		return { ok: false, started: false, updated: [], force: force,
		         errors: [ 'GEO 更新未启动（smartwan-geo 缺失、popen 失败或已有更新在跑），详见日志' ] };
	}

	return {
		ok: true,
		started: true,
		updated: [],
		force: force,
		last_update: null,
		note: '已在后台执行 /usr/sbin/smartwan-geo --quiet；完成后脚本会自行调用 ubus geo_reload ' +
		      '触发重下发，可用 geo_status 查看 last_update 与各集合条数'
	};
}

function swd_method_geo_reload(req, msg) {
	D.geo_busy = false;

	let g = D_MODS.geo ? d_try0(sw_geo_status) : null;
	let last = (type(g) == 'object' && type(g.last_update) == 'string') ? g.last_update : null;

	d_logc("geo", 'notice', 'GEO 数据已更新' + ((last == null) ? '' : '（last_update=' + last + '）') +
	                '，开始按新数据重下发');

	/* 安装时因为没有 GEO 数据被临时停用的插件：数据到位后按原意图恢复启用。
	   pending_enable 由 postinst 在「原来 enabled=1 但无数据，只能先置 0」时写 1。 */
	let resumed = false;

	if (d_geo_ready().ready == true) {
		let pr = null;

		try { pr = sw_run('uci -q get smartwan.settings.pending_enable', 10); } catch (e) { pr = null; }

		let pend = (type(pr) == 'object' && type(pr.out) == 'string') ? trim(pr.out) : '';

		if (pend == '1') {
			sw__exec_quiet('uci -q set smartwan.settings.enabled=1 && ' +
			               'uci -q delete smartwan.settings.pending_enable && ' +
			               'uci -q commit smartwan', 15);
			resumed = true;
			d_logc("geo", 'notice', 'GEO 数据已就绪，按安装前的设置自动恢复启用插件');
		}
	}

	let res = d_apply('geo-reload', { keep_override: true });

	return {
		ok: (res.ok == true),
		last_update: last,
		resumed: resumed,
		errors: (type(res.errors) == 'array') ? res.errors : [],
		rolled_back: (res.rolled_back == true),
		generation: D.generation
	};
}

/* ---- 运行依赖：检查 / 一键安装 ---- */

const D_DEPS = [
	/* 候选包名按固件实际命名排列：
	   Kwrt/ImmortalWrt 用 nftables-json 提供 nft，纯 nftables 是它的 provides 名，
	   只写 nftables 会出现「opkg 说已安装但二进制仍缺失」。 */
	{ name: 'nftables',        kind: 'bin', cmd: 'nft',   pkgs: [ 'nftables-json', 'nftables' ] },
	{ name: 'iproute2',        kind: 'bin', cmd: 'ip',    pkgs: [ 'iproute2', 'ip-full' ] },
	{ name: 'ucode',           kind: 'bin', cmd: 'ucode', pkgs: [ 'ucode' ] },
	{ name: 'ucode-mod-fs',    kind: 'mod', mod: 'fs',    pkgs: [ 'ucode-mod-fs' ] },
	{ name: 'ucode-mod-uci',   kind: 'mod', mod: 'uci',   pkgs: [ 'ucode-mod-uci' ] },
	{ name: 'ucode-mod-ubus',  kind: 'mod', mod: 'ubus',  pkgs: [ 'ucode-mod-ubus' ] },
	{ name: 'ucode-mod-uloop', kind: 'mod', mod: 'uloop', pkgs: [ 'ucode-mod-uloop' ] },
	{ name: 'ucode-mod-log',   kind: 'mod', mod: 'log',   pkgs: [ 'ucode-mod-log' ] },
	/*
	 * conntrack（命令包）：按 mark 清会话，以及「代理出站选路明细」里
	 * 用会话的源地址反查实际走了哪条线路，都要它。
	 * 25.12 与 Kwrt 的包名是 conntrack；早期固件叫 conntrack-tools，两个都列进候选。
	 * 缺它不影响数据面，相关功能会自动降级。
	 */
	{ name: 'conntrack',       kind: 'bin', cmd: 'conntrack',
	  pkgs: [ 'conntrack', 'conntrack-tools' ] },
	/* wget 的实际包名在多数固件上是 wget-ssl / wget-nossl，裸 wget 只是 provides */
	{ name: '下载工具',         kind: 'any', cmds: [ 'curl', 'wget' ],
	  pkgs: [ 'curl', 'wget-ssl', 'wget-nossl', 'wget' ] }
];

function d_dep_ok(d) {
	/* command -v 是 shell 内建，必须经 sh -c 才能被 timeout 包住 */
	if (d.kind == 'bin')
		return sw__exec_quiet('sh -c "command -v ' + d.cmd + '"', 5);

	if (d.kind == 'mod')
		return sw__exec_quiet('ucode -e \'require("' + d.mod + '")\'', 10);

	if (d.kind == 'any') {
		for (let i = 0; i < length(d.cmds); i++)
			if (sw__exec_quiet('sh -c "command -v ' + d.cmds[i] + '"', 5))
				return true;

		return false;
	}

	return true;
}

/* 检查全部依赖，返回 { ok, deps, missing }，并落盘 /var/run/smartwan/deps.json */
function d_deps_check() {
	let deps = [];
	let missing = [];

	for (let i = 0; i < length(D_DEPS); i++) {
		let d = D_DEPS[i];
		let ok = false;

		try { ok = d_dep_ok(d); } catch (e) { ok = false; }

		deps[length(deps)] = {
			name: d.name, kind: d.kind, ok: ok, pkgs: d.pkgs,
			/* probe 让 smartwan-deps 装完能自己再验证一遍「能力」，
			   而不是只看 opkg 的包状态（包在、二进制被删的情况真实存在） */
			probe: d.cmd ?? d.mod ?? d.cmds ?? null
		};

		if (!ok)
			missing[length(missing)] = {
				name: d.name, kind: d.kind, pkgs: d.pkgs,
				probe: d.cmd ?? d.mod ?? d.cmds ?? null
			};
	}

	let out = {
		ok: (length(missing) == 0),
		deps: deps,
		missing: missing,
		checked_at: d_now(),
		pkgmgr: sw__exec_quiet('sh -c "command -v apk"', 5) ? 'apk'
		      : (sw__exec_quiet('sh -c "command -v opkg"', 5) ? 'opkg' : '')
	};

	if (D_FS != null) {
		try { sw_write_json('/var/run/smartwan/deps.json', out); } catch (e) { }
	}

	return out;
}

function d_deps_install_state() {
	if (D_FS == null) return null;

	let txt = '';
	try { txt = D_FS.readfile('/var/run/smartwan/deps-install.json'); } catch (e) { txt = ''; }

	if (type(txt) != 'string' || length(txt) == 0)
		return null;

	let o = null;
	try { o = json(txt); } catch (e) { o = null; }

	return (type(o) == 'object') ? o : null;
}

function d_deps_spawn() {
	let p = '/usr/sbin/smartwan-deps';
	let ok = false;

	if (D_FS != null) {
		try { ok = (type(D_FS.stat(p)) == 'object'); } catch (e) { ok = false; }
	}

	if (!ok)
		ok = sw__exec_quiet('test -x ' + p, 10);

	if (!ok) {
		d_logc("run", 'warn', '依赖安装跳过：不存在可执行的 ' + p);
		return false;
	}

	let h = null;
	try { h = D_FS.popen('setsid ' + p + ' --install >/dev/null 2>&1 &', 'r'); } catch (e) { h = null; }

	if (h == null) {
		d_logc("run", 'warn', '依赖安装启动失败：popen 失败');
		return false;
	}

	try { h.read('all'); } catch (e) { }
	try { h.close(); } catch (e) { }

	d_logc("run", 'notice', '已启动依赖一键安装（' + p + ' --install）');
	return true;
}

/* ---- GEO 数据就绪判断：没有数据就不允许启用插件 ---- */

function d_geo_ready(force) {
	let now2 = sw_mono();

	if (force != true && D.geo_ready_cache != null && (now2 - D.geo_ready_at) < 30)
		return D.geo_ready_cache;

	let __georesult = null;
	let g = null;

	if (!D_MODS.geo) {
		__georesult = { ready: false, has_manifest: false, missing: [],
		                errors: [ 'GEO 模块未载入（geo.uc）' ] };
	}
	else {
		try { g = sw_geo_status(); } catch (e) { g = null; }

		if (type(g) != 'object')
			__georesult = { ready: false, has_manifest: false, missing: [], errors: [ 'GEO 状态不可用' ] };
	}

	if (__georesult != null) {
		D.geo_ready_cache = __georesult;
		D.geo_ready_at = sw_mono();
		return __georesult;
	}

	let missing = (type(g.missing) == 'array') ? g.missing : [];
	let has_manifest = true;

	if (D_FS != null) {
		try { has_manifest = (type(D_FS.stat('/usr/share/smartwan/data/sets.json')) == 'object'); }
		catch (e) { has_manifest = false; }
	}

	let __geook = {
		ready: (has_manifest && length(missing) == 0),
		has_manifest: has_manifest,
		missing: missing,
		enabled: d_bool(g.enabled),
		last_update: (type(g.last_update) == 'string' && length(g.last_update) > 0)
		             ? g.last_update : null,
		errors: (type(g.errors) == 'array') ? g.errors : []
	};

	D.geo_ready_cache = __geook;
	D.geo_ready_at = sw_mono();

	return __geook;
}

function swd_method_deps_status(req, msg) {
	let r = d_deps_check();
	let inst = d_deps_install_state();

	return {
		ok: (r.ok == true),
		pkgmgr: r.pkgmgr,
		deps: r.deps,
		missing: r.missing,
		installing: (type(inst) == 'object' && inst.busy == true),
		install: inst
	};
}

function swd_method_deps_install(req, msg) {
	let r = d_deps_check();

	if (r.ok == true)
		return { ok: true, started: false, errors: [], note: '依赖已齐全，无需安装' };

	if (length(r.pkgmgr) == 0)
		return { ok: false, started: false,
		         errors: [ '本机既没有 opkg 也没有 apk，无法自动安装依赖' ] };

	let started = d_deps_spawn();

	if (!started)
		return { ok: false, started: false,
		         errors: [ '依赖安装未能启动（smartwan-deps 缺失或 popen 失败）' ] };

	return { ok: true, started: true, missing: r.missing };
}

/* ---- 插件版本 / 在线更新 ----
 *
 * 与 GEO 一样的异步模式：smartwan-update 脚本自己写 /var/run/smartwan/update.json，
 * 这里只负责“拉起脚本”和“读状态文件”，不在 ubus 回调里同步等网络/opkg。
 * 安装会覆盖 /usr/sbin/smartwand 并重启服务，所以脚本必须完全脱离守护进程。
 */

function d_update_script() {
	return '/usr/sbin/smartwan-update';
}

function d_update_script_ok() {
	if (D_FS == null) return false;

	let p = d_update_script();
	let ok = false;

	try { ok = (type(D_FS.stat(p)) == 'object'); } catch (e) { ok = false; }

	if (!ok) ok = sw__exec_quiet('test -x ' + p, 10);

	return ok;
}

function d_update_state() {
	if (D_FS == null) return null;

	let txt = '';

	try { txt = D_FS.readfile('/var/run/smartwan/update.json'); } catch (e) { txt = ''; }

	if (type(txt) != 'string' || length(txt) == 0)
		return null;

	let o = null;
	try { o = json(txt); } catch (e) { o = null; }

	return (type(o) == 'object') ? o : null;
}

/* mode: 'check' | 'install' */
function d_update_spawn(mode, why) {
	if (!d_update_script_ok()) {
		d_logc("balance", 'warn', '在线更新跳过：不存在可执行的 ' + d_update_script() + '（' + why + '）');
		return false;
	}

	let arg = (mode == 'install') ? '--install' : '--check';

	/* setsid + & 双重保证：安装会重启 smartwand，本进程必须脱离守护进程 */
	let cmd = 'setsid ' + d_update_script() + ' ' + arg + ' >/dev/null 2>&1 &';

	let p = null;
	try { p = D_FS.popen(cmd, 'r'); } catch (e) { p = null; }

	if (p == null) {
		d_logc("balance", 'warn', '在线更新启动失败：popen 失败（' + why + '）');
		return false;
	}

	try { p.read('all'); } catch (e) { }
	try { p.close(); } catch (e) { }

	d_logc("balance", 'notice', '已启动在线更新（' + arg + '，' + why + '）');
	return true;
}

/* 版本号：优先读包安装的 VERSION 文件，兜底用包管理器 */
function d_version() {
	let v = '';

	if (D_FS != null) {
		try { v = sw__trim(D_FS.readfile('/usr/share/smartwan/VERSION') ?? ''); } catch (e) { v = ''; }
	}

	if (length(v) == 0) {
		let r = null;
		try { r = sw_run("opkg status smartwan 2>/dev/null | sed -n 's/^Version: //p'", 10); }
		catch (e) { r = null; }

		if (type(r) == 'object' && type(r.out) == 'string')
			v = sw__trim(r.out);
	}

	return v;
}

/* LuCI 包版本：核心包与前端包各自独立打包，升级时可能一个成功一个失败，
   所以两个版本都要能读到，便于前端提示「界面与内核版本不一致」。 */
function d_ui_version() {
	let v = '';

	if (D_FS != null) {
		try { v = sw__trim(D_FS.readfile('/usr/share/smartwan/UI_VERSION') ?? ''); } catch (e) { v = ''; }
	}

	if (length(v) > 0)
		return v;

	for (let i = 0; i < 2; i++) {
		let cmd = (i == 0)
			? "opkg status luci-app-smartwan 2>/dev/null | sed -n 's/^Version: //p'"
			: "apk info -v luci-app-smartwan 2>/dev/null | sed -n 's/^luci-app-smartwan-//p'";

		let r = null;
		try { r = sw_run(cmd, 10); } catch (e) { r = null; }

		if (type(r) == 'object' && type(r.out) == 'string') {
			let o = sw__trim(r.out);

			if (length(o) > 0)
				return o;
		}
	}

	return null;
}

function swd_method_version(req, msg) {
	let st = d_update_state();

	return {
		version: d_version(),
		ui_version: d_ui_version(),
		running: true,
		uptime: sw_mono() - D.t0,
		generation: D.generation,
		geo_ready: d_geo_ready(),
		update: (type(st) == 'object') ? st : null
	};
}

function swd_method_update_check(req, msg) {
	let started = d_update_spawn('check', 'ubus update_check');

	if (!started) {
		return { ok: false, started: false,
		         errors: [ '检查更新未能启动（smartwan-update 缺失或 popen 失败）' ] };
	}

	return { ok: true, started: true };
}

function swd_method_update_status(req, msg) {
	let st = d_update_state();

	return {
		version: d_version(),
		state: (type(st) == 'object') ? st : null
	};
}

function swd_method_update_do(req, msg) {
	/* 只允许在“已检查到新版本且资产齐全”的前提下安装，避免盲装 */
	let st = d_update_state();

	if (type(st) != 'object') {
		return { ok: false, started: false,
		         errors: [ '请先执行「检查更新」，再执行安装' ] };
	}

	if (st.available != true) {
		return { ok: false, started: false,
		         errors: [ '当前没有可用更新（latest=' + '' + (st.latest ?? '?') + '）' ] };
	}

	let a = st.assets;
	if (type(a) != 'object' || a.smartwan == null || a.luci == null || a.sums == null) {
		return { ok: false, started: false,
		         errors: [ 'Release 缺少本机架构的包或 SHA256SUMS.txt，已拒绝安装' ] };
	}

	let started = d_update_spawn('install', 'ubus update_do');

	if (!started) {
		return { ok: false, started: false,
		         errors: [ '安装未能启动（smartwan-update 缺失或 popen 失败）' ] };
	}

	return { ok: true, started: true };
}

/* ---- v2: 代理兼容审计 ---- */

/* 后台审计子进程：重新审计并写 audit.json（跨进程缓存） */
function d_audit_child() {
	try {
		let m = null;

		try { m = sw_model_load(); } catch (e) { m = null; }

		sw_proxy_audit(m);
	}
	catch (e) { }
}

/* 审计缓存：60 秒内复用；失效时立即返回旧值并后台刷新，绝不阻塞页面 */
function d_audit_cached() {
	let now = sw_mono();

	if (D.audit_cache != null && (now - D.audit_at) < 60)
		return D.audit_cache;

	/* 读文件缓存（30 秒内，可能刚被后台子进程刷新过） */
	try {
		let ct = sw__fs_read("/var/run/smartwan/audit.json");

		if (type(ct) == "string" && length(ct) > 0) {
			let cj = null;

			try { cj = json(ct); } catch (e) { cj = null; }

			if (type(cj) == "object" && cj["at"] != null && (time() - int(cj["at"])) < 30
			    && type(cj["res"]) == "object") {
				D.audit_cache = cj["res"];
				D.audit_at = now;

				return cj["res"];
			}
		}
	}
	catch (e) { }

	/* 有旧缓存：立即返回 + 后台刷新（不阻塞） */
	if (D.audit_cache != null) {
		let p = null;

		try { p = D_FS.popen('/usr/bin/ucode /usr/sbin/smartwand --audit-refresh >/dev/null 2>&1 &', 'r'); } catch (e) { p = null; }

		if (p != null) {
			try { p.read('all'); } catch (e) { }
			try { p.close(); } catch (e) { }
		}

		D.audit_at = now;

		return D.audit_cache;
	}

	/* 首次：同步审计 */
	let r = D_MODS.proxy ? d_try1(sw_proxy_audit, D.model) : null;

	D.audit_cache = r;
	D.audit_at = now;

	return r;
}

function swd_method_audit(req, msg) {
	let r = d_audit_cached();

	if (type(r) != 'object') {
		return { ok: false, detected: [], conflicts: [], advice: [],
		         summary: {}, errors: [ 'proxy.uc 未载入或 sw_proxy_audit() 缺失' ] };
	}

	return r;
}

/* ---- v2: 快照 / 回滚 ---- */

function swd_method_snapshots(req, msg) {
	let list = D_MODS.snapshot ? d_try0(sw_snap_list) : null;
	let latest = D_MODS.snapshot ? d_try0(sw_snap_latest) : null;

	if (type(list) != 'array') {
		return { list: [], latest: null, errors: [ 'snapshot.uc 未载入或 sw_snap_list() 缺失' ] };
	}

	let out = [];
	for (let i = 0; i < length(list); i++) {
		let s = list[i];
		if (type(s) != 'object') continue;
		out[length(out)] = {
			ts: (s.ts == null) ? null : s.ts,
			id: (type(s.id) == 'string') ? s.id : null,
			reason: (type(s.reason) == 'string') ? s.reason : null,
			time_str: (type(s.time_str) == 'string') ? s.time_str : null,
			size: (s.size == null) ? 0 : s.size,
			valid: (s.valid == true),
			files: (type(s.files) == 'array') ? s.files : [],
			missing: (type(s.missing) == 'array') ? s.missing : []
		};
	}

	return { list: out, latest: (type(latest) == 'string') ? latest : null, count: length(out) };
}

function swd_method_snapshot(req, msg) {
	msg = (type(msg) == 'object') ? msg : {};
	let reason = (type(msg.reason) == 'string' && length(msg.reason) > 0) ? msg.reason : 'manual';

	let r = D_MODS.snapshot ? d_try1(sw_snap_take, reason) : null;

	if (type(r) != 'object') {
		return { ok: false, ts: null, id: null, errors: [ 'snapshot.uc 未载入或 sw_snap_take() 缺失' ] };
	}

	if (r.ok == true) {
		let pr = D_MODS.snapshot ? d_try1(sw_snap_prune, D_SNAP_KEEP) : null;
		let pruned = (type(pr) == 'object' && type(pr.removed) == 'array') ? pr.removed : [];
		d_logc("run", 'notice', '手动创建快照 ' + r.id + '（保留最近 ' + D_SNAP_KEEP + ' 份）');

		return { ok: true, ts: r.ts, id: r.id, size: (r.size == null) ? 0 : r.size,
		         pruned: pruned, warnings: (type(r.warnings) == 'array') ? r.warnings : [],
		         errors: [] };
	}

	return { ok: false, ts: null, id: null,
	         errors: (type(r.errors) == 'array') ? r.errors : [ '创建快照失败（原因见日志）' ] };
}

function swd_method_rollback(req, msg) {
	msg = (type(msg) == 'object') ? msg : {};
	let ts = null;

	if (type(msg.ts) == 'string' && length(msg.ts) > 0) ts = msg.ts;
	else if (type(msg.ts) == 'int' || type(msg.ts) == 'double') ts = sprintf('%d', int(msg.ts));

	if (D.busy) return { ok: false, ts: ts, restored: [], errors: [ '正在下发中，稍后再回滚' ] };

	let r = D_MODS.snapshot ? d_try1(sw_snap_rollback, ts) : null;

	if (type(r) != 'object') {
		return { ok: false, ts: ts, restored: [], errors: [ 'snapshot.uc 未载入或 sw_snap_rollback() 缺失' ] };
	}

	let errors = (type(r.errors) == 'array') ? r.errors : [];

	if (r.ok != true)
		return { ok: false, ts: (r.ts == null) ? ts : r.ts, id: r.id,
		         restored: (type(r.restored) == 'array') ? r.restored : [], errors: errors };

	// 配置已被恢复：必须重新下发，否则内核里还是旧规则
	D.override = null;
	let re = d_apply('rollback', { keep_override: true, no_watch: true });

	if (type(re.errors) == 'array') {
		for (let i = 0; i < length(re.errors); i++) errors[length(errors)] = '重下发: ' + re.errors[i];
	}

	d_logc("run", 'notice', '已回滚到快照 ' + r.id + (re.ok ? '，并完成重下发' : '，但重下发有问题'));

	return {
		ok: (re.ok == true),
		ts: (r.ts == null) ? ts : r.ts,
		id: r.id,
		restored: (type(r.restored) == 'array') ? r.restored : [],
		regenerated: true,
		warnings: (type(r.warnings) == 'array') ? r.warnings : [],
		errors: errors
	};
}

/* ---- v2: 诊断 ---- */

function swd_method_diag(req, msg) {
	if (!D_MODS.diag)
		return { text: '', errors: [ 'diag.uc 未载入（D_MODS.diag=false）' ] };

	/* 读后台子进程生成的结果文件；有就直接返回（极速） */
	let text = '';

	if (D_FS != null) {
		try { text = D_FS.readfile('/var/run/smartwan/diag.txt'); } catch (e) { text = ''; }
	}

	if (type(text) == 'string' && length(text) > 0)
		return { text: text, updated: d_now(), ready: true };

	/* 没有结果：触发后台生成（popen 子进程，主循环不阻塞） */
	let busy = '/var/run/smartwan/diag.busy';
	let running = false;

	try { running = sw__exec_quiet('test -f ' + busy, 3); } catch (e) { running = false; }

	if (!running) {
		let p = null;

		try { p = D_FS.popen('/usr/bin/ucode /usr/sbin/smartwand --diag >/dev/null 2>&1 &', 'r'); } catch (e) { p = null; }

		if (p != null) {
			try { p.read('all'); } catch (e) { }
			try { p.close(); } catch (e) { }
		}
	}

	return { text: '', errors: [], generating: true };
}

/* ubus.publish() 的方法表项必须是 { args: {...}, call: function(req, msg) {...} }。
   真机实测（Kwrt 25.12 / ucode b885dd0f）：写成纯函数会得到
   "Invalid argument: Method 'x' field 'call' is not a function value"。
   处理器本身是 return 风格（不调用 req.reply），这里统一封装：捕获异常 -> 统一 reply。

   关键：ucode 对自发布方法严格校验入参——任何没有在 args 里声明的字段都会让整个调用返回
   UBUS_STATUS_INVALID_ARGUMENT（code 2）。LuCI 的 HTTP /ubus 网关（nginx ngx_http_ubus /
   uhttpd）会自动注入 ubus_rpc_session，因此所有方法都必须声明这个字段，否则页面读写全挂。 */
function d_method_wrap(fn, name, args) {
	// 统一注入网关会话字段，避免每个方法重复声明。
	let policy = { ubus_rpc_session: 'string' };

	if (type(args) == 'object' && args != null)
		for (let k in args)
			policy[k] = args[k];

	return {
		args: policy,
		call: function(req, msg) {
			let a = null;

			if (type(req) == 'object' && type(req.args) == 'object' && req.args != null)
				a = req.args;
			else if (type(msg) == 'object' && msg != null)
				a = msg;

			if (a == null)
				a = {};

			let res = null;

			try {
				res = fn(req, a);
			}
			catch (e) {
				res = { ok: false, error: '处理异常（' + name + '）：' + '' + e };
				d_logc("run", 'err', 'ubus 方法 ' + name + ' 抛异常：' + '' + e);
			}

			if (res == null)
				res = { ok: true };
			else if (type(res) != 'object')
				res = { ok: true, value: res };

			try { req.reply(res); } catch (e) { }
		}
	};
}

function d_methods() {
	return {
		status: d_method_wrap(swd_method_status, 'status', {}),
		interfaces: d_method_wrap(swd_method_interfaces, 'interfaces', {}),
		reconfigure: d_method_wrap(swd_method_reconfigure, 'reconfigure', {}),
		switch: d_method_wrap(swd_method_switch, 'switch', { interface: 'string' }),
		flush: d_method_wrap(swd_method_flush, 'flush', { interface: 'string' }),
		probe: d_method_wrap(swd_method_probe, 'probe', { interface: 'string' }),
		notify: d_method_wrap(swd_method_notify, 'notify', { action: 'string', interface: 'string' }),
		/*
		 * 只声明 lines 一个字段：真机实测（Kwrt 25.12 / ucode b885dd0f）里，
		 * 一旦在这里多声明一个字符串字段（如 cat: 'string'），整次调用会直接被
		 * ubus 以 Invalid argument 拒掉；写成 cat: 0 又会被当成未声明字段丢掉。
		 * 所以分类筛选放在前端（log.js 本地筛选），这里仍兼容性地读 msg.cat。
		 */
		log: d_method_wrap(swd_method_log, 'log', { lines: 0 }),
		geo_status: d_method_wrap(swd_method_geo_status, 'geo_status', {}),
		// 注意：args 的值必须是 ucode 原生类型（true/false→INT8，整数→INT32），
		// 写字符串 'boolean'/'int' 会被当成 STRING 处理（见 ucode ubus.c 的 default 分支）。
		geo_update: d_method_wrap(swd_method_geo_update, 'geo_update', { force: true }),
		geo_reload: d_method_wrap(swd_method_geo_reload, 'geo_reload', {}),
		audit: d_method_wrap(swd_method_audit, 'audit', {}),
		snapshots: d_method_wrap(swd_method_snapshots, 'snapshots', {}),
		snapshot: d_method_wrap(swd_method_snapshot, 'snapshot', { reason: 'string' }),
		rollback: d_method_wrap(swd_method_rollback, 'rollback', { ts: 'string' }),
		dns_status: d_method_wrap(swd_method_dns_status, 'dns_status', {}),
	dns_resolve: d_method_wrap(swd_method_dns_resolve, 'dns_resolve', {}),
		dns_exclude_clear: d_method_wrap(swd_method_dns_exclude_clear, 'dns_exclude_clear', {}),
	diag: d_method_wrap(swd_method_diag, 'diag', {}),
		version: d_method_wrap(swd_method_version, 'version', {}),
		update_check: d_method_wrap(swd_method_update_check, 'update_check', {}),
		update_status: d_method_wrap(swd_method_update_status, 'update_status', {}),
		update_do: d_method_wrap(swd_method_update_do, 'update_do', {}),
		deps_status: d_method_wrap(swd_method_deps_status, 'deps_status', {}),
		deps_install: d_method_wrap(swd_method_deps_install, 'deps_install', {}),
		restart: d_method_wrap(swd_method_restart, 'restart', {}),
		reset_config: d_method_wrap(swd_method_reset_config, 'reset_config', {}),
		openbox_status: d_method_wrap(swd_method_openbox_status, 'openbox_status', {}),
		openbox_sync: d_method_wrap(swd_method_openbox_sync, 'openbox_sync', { force: true })
	};
}

// ---------------------------------------------------------------------------
// 订阅出口：Open-Box 配置读取（v3）
// ---------------------------------------------------------------------------

/*
 * 启动时先读一次：运行态在 /var/run（tmpfs），重启后为空；
 * 不先读的话首次 d_apply 会没有订阅策略。
 */
function d_openbox_initial() {
	let conf = null;

	try { conf = sw_ob_conf(); } catch (e) { conf = null; }

	if (type(conf) != 'object' || conf.enabled != true)
		return false;

	let r = null;

	try { r = sw_ob_sync(null, { force: true }); } catch (e) { r = null; }

	if (type(r) != 'object') {
		d_logc('policy', 'warn', 'Open-Box 订阅读取失败（初始化）');
		return false;
	}

	if (length(r.errors) > 0)
		d_logc('policy', 'warn', 'Open-Box 订阅读取：' + sw__join(r.errors, '；'));

	return (r.ok == true);
}

/* 心跳里每 60 秒检查一次：到点或配置文件变化才真正读 */
function d_openbox_tick() {
	let r = null;

	try { r = sw_ob_tick(); } catch (e) { r = null; }

	if (type(r) != 'object')
		return false;

	if (r.changed == true) {
		/* 订阅集合变了：允许下一次 DNS 解析后再补一次按目标 IP 的选路规则 */
		D.openbox_dns_reapplied = false;
		d_schedule_reconfigure(300, 'openbox-subscriptions');
	}

	return (r.changed == true);
}

/*
 * 订阅策略里的域名要等自建解析拿到真实 IP 后才能生成 `ip rule to`。
 * 首次下发时 route 先于 DNS 刷新执行，所以 DNS 解析成功后补一次 reconfigure；
 * 用进程级标志保证每次订阅变化/解析结果变化最多补一次，避免 reconfigure ↔ DNS 循环。
 */
function d_openbox_dns_observe(r) {
	if (type(r) != 'object' || type(r.domains) != 'array' || length(r.domains) == 0)
		return false;

	let m = D.model;

	if (type(m) != 'object')
		return false;

	/* 只看订阅策略的域名：用户策略自己也会解析，但不该触发订阅出口的 reconfigure */
	let wanted = {};
	let pols = [];

	try { pols = sw_model_openbox_policies(m); } catch (e) { pols = []; }

	for (let i = 0; i < length(pols); i++) {
		let doms = (type(pols[i]) == 'object' && type(pols[i].domain) == 'array') ? pols[i].domain : [];

		for (let k = 0; k < length(doms); k++)
			wanted[doms[k]] = true;
	}

	let n_wanted = 0;

	for (let k in wanted)
		n_wanted = n_wanted + 1;

	if (n_wanted == 0)
		return false;

	let arr = [];

	for (let i = 0; i < length(r.domains); i++) {
		let e = r.domains[i];

		if (type(e) != 'object' || wanted[e.domain] != true)
			continue;

		let v4 = (type(e.v4) == 'array') ? sort(e.v4) : [];
		let v6 = (type(e.v6) == 'array') ? sort(e.v6) : [];

		sw__push(arr, { domain: e.domain, v4: v4, v6: v6 });
	}

	let sig = null;

	try { sig = sprintf("%J", arr); } catch (e) { sig = null; }

	if (sig == null || sig == D.openbox_dns_sig)
		return false;

	D.openbox_dns_sig = sig;
	D.openbox_dns_reapplied = false;

	return true;
}

/*
 * DNS 变化触发的 reconfigure 冷却（秒）。
 *
 * 为什么必须有：
 *   reconfigure 是「重建整张 nft 表」，而域名集合的元素是 dns.uc 事后写进去的。
 *   CDN 类代理服务器域名每次解析出的 IP 都可能不同（真机实测 an7.ayrxbc.cn 在
 *   16.208.170.26 / 16.208.21.180 / 56.155.24.71 之间轮询），于是
 *   「解析 → 签名变化 → 重建表（集合清空） → 下一轮再解析」会形成死循环，
 *   真机跑到第 30 代，集合反复被清空、订阅出口策略长期不生效。
 *
 *   这里只做「防抖」：集合内容每轮都照常更新（那不需要重建表），
 *   只有新增的「ip rule to <服务器IP>」才需要重建。
 *
 *   冷却一度设成 600 秒，结果真机上订阅出口的 to-rule 迟迟补不上：
 *   reconfigure 时 DNS 缓存里还没有该域名的地址（解析发生在建表之后）→ 跳过，
 *   等解析完想补下发时又撞上冷却，于是 10 分钟内一条 to-rule 都没有。
 *   现在「集合被清空」已由 dns.uc 的 sds_restore_sets（表重建后按缓存毫秒级恢复）解决，
 *   所以冷却可以缩短到 30 秒，只用于防止签名抖动导致的频繁重建。
 */
const D_OB_DNS_REPLAN_COOLDOWN = 120;

function d_openbox_dns_replan() {
	if (D.openbox_dns_reapplied == true)
		return false;

	let now = time();
	let last = (type(D.openbox_dns_replan_at) == 'int') ? D.openbox_dns_replan_at : 0;

	if (last > 0 && (now - last) < D_OB_DNS_REPLAN_COOLDOWN)
		return false;

	let m = D.model;

	if (type(m) != 'object')
		return false;

	let pols = [];

	try { pols = sw_model_openbox_policies(m); } catch (e) { pols = []; }

	for (let i = 0; i < length(pols); i++) {
		let p = pols[i];
		let doms = (type(p) == 'object' && type(p.domain) == 'array') ? p.domain : [];

		if (length(doms) > 0) {
			D.openbox_dns_reapplied = true;
			D.openbox_dns_replan_at = now;
			d_schedule_reconfigure(800, 'openbox-dns-resolved');
			return true;
		}
	}

	/* 没有域名类服务器：不需要补 */
	D.openbox_dns_reapplied = true;
	return false;
}

/* 心跳里的周期解析：后台子进程完成后读缓存，订阅域名有新结果则补 to-rule */
function d_dns_tick_and_replan() {
	/* 直接读文件（后台子进程写 dns.json，主进程内存缓存不会更新） */
	let st = null;

	try { st = sw_read_json("/var/run/smartwan/dns.json"); } catch (e) { st = null; }

	if (type(st) == 'object' && type(st.domains) == 'object') {
		let arr = [];

		for (let k in st.domains) {
			let d = st.domains[k];

			if (type(d) == 'object')
				sw__push(arr, { domain: k,
				                v4: (type(d.v4) == 'array') ? d.v4 : [],
				                v6: (type(d.v6) == 'array') ? d.v6 : [] });
		}

		if (length(arr) > 0) {
			d_openbox_dns_observe({ domains: arr });
			d_openbox_dns_replan();
		}
	}

	/* 周期触发后台解析（未到刷新周期会跳过） */
	return d_dns_tick(null, false);
}

// ---------------------------------------------------------------------------
// 心跳：刷新锁心跳 + 周期性落盘 status.json
// ---------------------------------------------------------------------------

function d_heartbeat() {
	let t = D.hb_timer;
	if (t != null && type(t.set) == 'function') {
		try { t.set(1000); } catch (e) { }
	} else if (t != null) {
		// 一次性定时器实现：回调里重建
		D.hb_timer = null;
		d_heartbeat_start();
	}
	d_lock_beat();

	/*
	 * nft 表刚被重建（generation 增加）→ 表里的集合元素是空的。
	 *
	 * reconfigure 是「整表原子替换」，域名集合的元素全靠 dns.uc 事后写入；
	 * 80+ 个域名重新解析要 8~10 轮、每轮 30 秒续跑，等于重建后最长 5 分钟里
	 * 订阅出口策略对「域名类服务器」完全不生效（真机实测集合反复被清空）。
	 * 这里有 generation 变化就用 sds.last.bases 缓存一次性补回（毫秒级）。
	 */
	if (type(D.last_restored_gen) != 'int')
		D.last_restored_gen = -1;

	if (D.generation != D.last_restored_gen) {
		let first = (D.last_restored_gen < 0);

		D.last_restored_gen = D.generation;

		/* 首次启动时表是新搭的，元素由随后的 DNS 轮次正常写入，不必补 */
		if (first != true && D.generation > 0) {
			try { sds_restore_sets(); } catch (e) { }
		}
	}

	let now = sw_mono();

	/* 自建解析：每 30 秒探一次，是否真的解析由 settings.dns.refresh 决定 */
	/* 注意 sw_mono() 返回的是**秒**（clock(true)[0]），不是毫秒 */
	if ((now - D.last_dns_at) >= 30) {
		D.last_dns_at = now;
		d_try2(d_dns_tick_and_replan, null, null, 'dns-tick');
	}

	/* 代理出站按目标 IP 选路：每 30 秒扫一次 conntrack，首次有流量时记一条 */
	if ((now - D.last_proxy_routes_at) >= 30) {
		D.last_proxy_routes_at = now;
		d_try2(d_proxy_routes_tick, null, null, 'proxy-routes-tick');
	}

	/* 订阅出口：每 60 秒检查一次（真正读文件由配置文件 md5 哈希变化 / 失败重试决定） */
	if ((now - D.last_openbox_at) >= 60) {
		D.last_openbox_at = now;
		d_try0(d_openbox_tick, 'openbox-tick');
	}

	/* 策略命中：每 3 秒读一次 nft 计数器并记日志（实时性） */
	if ((now - D.last_counters_at) >= 3) {
		D.last_counters_at = now;
		d_try2(d_counters_tick, null, null, 'counters-tick');
	}

	if (D.dirty || (now - D.last_status_at) >= D_STATUS_EVERY) {
		D.dirty = false;
		d_write_status('tick');
	}
}

function d_heartbeat_start() {
	if (D_ULOOP == null) return false;
	let t = null;
	try { t = D_ULOOP.timer(1000, d_heartbeat); } catch (e) { t = null; }
	if (t == null) return false;
	D.hb_timer = t;
	if (type(t.set) == 'function') {
		try { t.set(1000); } catch (e) { return false; }
	}
	return true;
}

// ---------------------------------------------------------------------------
// 主流程
// ---------------------------------------------------------------------------

function d_main() {
	/* 子进程模式：--dns-refresh 只做一次解析后退出（后台解析，不阻塞主循环） */
	let argv0 = (type(ARGV) == 'array') ? ARGV : [];
	let dns_child = false;

	for (let ai = 0; ai < length(argv0); ai++) {
		if (argv0[ai] == '--dns-refresh') {
			dns_child = true;
			break;
		}
	}

	if (dns_child) {
		d_dns_child();
		return;
	}

	let diag_child = false;

	for (let ai2 = 0; ai2 < length(argv0); ai2++) {
		if (argv0[ai2] == '--diag') {
			diag_child = true;
			break;
		}
	}

	if (diag_child) {
		d_diag_child();
		return;
	}

	let audit_child = false;

	for (let ai3 = 0; ai3 < length(argv0); ai3++) {
		if (argv0[ai3] == '--audit-refresh') {
			audit_child = true;
			break;
		}
	}

	if (audit_child) {
		d_audit_child();
		return;
	}

	if (D_FS == null) die('smartwand: 缺少 ucode-mod-fs，无法运行');
	if (D_UBUS == null) die('smartwand: 缺少 ucode-mod-ubus，无法运行');
	if (D_ULOOP == null) die('smartwand: 缺少 ucode-mod-uloop，无法运行');

	try { D_FS.mkdir(D_RUN_DIR); } catch (e) { }

	if (!d_lock_acquire()) die('smartwand: 无法获取唯一写锁 ' + D_LOCK + '，退出');

	try { D_ULOOP.init(); } catch (e) { }

	let conn = null;
	try { conn = D_UBUS.connect(); } catch (e) { conn = null; }
	if (conn == null) {
		d_lock_release();
		die('smartwand: 无法连接 ubus（ubusd 未运行？）');
	}
	D.conn = conn;

	let obj = null;
	try { obj = conn.publish('smartwan', d_methods()); } catch (e) { obj = null; }
	if (obj == null) {
		d_lock_release();
		die('smartwand: 注册 ubus 对象 smartwan 失败');
	}
	D.obj = obj;

	d_logc("run", 'notice', 'smartwand 启动（配置 ' + D_CONF + '）');

	d_heartbeat_start();

	// 订阅出口：先读 Open-Box 配置，保证首次下发就带订阅策略
	d_try0(d_openbox_initial, 'openbox-initial');

	// 首次全量下发（走事务：预检 → 快照 → 应用 → 校验）
	d_apply('start', { keep_override: true });
	d_write_status('start');

	// GEO 自动更新定时器（config geo：enabled + auto_update + daily_time 每天几点）
	d_geo_timer_start();

	// 主循环
	try {
		D_ULOOP.run();
	} catch (e) {
		d_logc("run", 'err', 'uloop 主循环异常退出: ' + '' + e);
	}

	d_geo_timer_kill();
	d_watch_cancel();
	d_lock_release();
	d_logc("run", 'notice', 'smartwand 退出');
}

d_main();
