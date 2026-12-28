// SPDX-License-Identifier: GPL-2.0-or-later
//
// health.uc —— smartwan 线路健康检测（打分状态机 + uloop 定时器）
//
// 契约：docs/design.md 5.2（打分状态机）/ 6.3（导出函数）
//
// 导出（被 smartwand 以 include() 载入后即为全局函数，禁止用 require 加载本地文件）：
//   sw_health_start(m, on_change)   启动/续用健康检测；on_change(name, oldState, newState)
//   sw_health_probe_now(m, name)    立即探测一次，返回探测器明细（供 ubus probe / diag）
//   sw_health_status()              当前内存态快照（供写 status.json、ubus status）
//   sw_health_stop()                停止定时器并清空运行态
//
// 依赖（由 common.uc / model.uc / route.uc 提供，见 design.md 6.3）：
//   sw_logx(cat, level, msg) / sw_bool(v) / sw_run(cmd, timeout) / sw_mono() / sw_route_status(network)
//
// 依赖外部程序：/usr/sbin/smartwan-probe（CLI 与 JSON 见 design.md 5.1）
//
// 实现要点：
//   * 每 tick 只探测一条到期线路，round-robin 轮转，避免同步 popen 长时间阻塞 uloop
//   * score ∈ [0, down+up]，初始 down+up（在线）；只有"对外状态"变化才回调主进程重新下发
//   * quality_check=1 时用 latency_recover/loss_recover 与 latency_fail/loss_fail 做双阈值滞回：
//       优于 recover → 成功；劣于 fail → 失败；中间区间 → 保持可用性并中断连续计数
//   * connecting 是内部恢复相位，对外仍为 offline；上下线都要满足连续轮数

let SHF_FS = null;
let SHF_ULOOP = null;
try { SHF_FS = require('fs'); } catch (e) { SHF_FS = null; }
try { SHF_ULOOP = require('uloop'); } catch (e) { SHF_ULOOP = null; }

const SHF_PROBE_BIN = '/usr/sbin/smartwan-probe';
const SHF_TICK_MS = 1000;        // uloop 定时器节拍（毫秒）
const SHF_DISABLED_RECHECK = 3;  // disabled 线路复查路由状态的间隔（秒）

let SHF = {
	model: null,
	cb: null,
	timer: null,
	timer_broken: false,
	list: [],        // 有序运行态记录（保持 uci 顺序）
	byName: {},
	cursor: 0,       // round-robin 探测游标
	rounds: 0
};

// ---------------------------------------------------------------------------
// 基础小工具
// ---------------------------------------------------------------------------

function shf_is_num(v) {
	return (type(v) == 'int') || (type(v) == 'double');
}

// 宽松取整数（uci 值可能以字符串形式到达）
function shf_int(v, def) {
	let n = def;
	if (shf_is_num(v)) {
		n = v;
	} else if (type(v) == 'string' && length(v) > 0) {
		try { n = v * 1; } catch (e) { n = def; }
	}
	if (!shf_is_num(n)) return def;
	if (n < 0) n = 0;
	return n;
}

function shf_num(v, def) {
	let n = def;
	if (shf_is_num(v)) {
		n = v;
	} else if (type(v) == 'string' && length(v) > 0) {
		try { n = v * 1; } catch (e) { n = def; }
	}
	if (!shf_is_num(n)) return def;
	return n;
}

// 安全 token 校验：任何要拼进 shell 命令的字段都必须先过这里（防命令注入）
function shf_safe(s, maxlen) {
	if (type(s) != 'string') return false;
	if (length(s) == 0 || length(s) > maxlen) return false;
	return (match(s, /^[A-Za-z0-9_.:@%\/-]+$/) != null);
}

// 内部相位 → 对外状态（design.md 5.2 只暴露 online/degraded/offline/disabled）
function shf_phase_public(phase) {
	if (phase == 'online' || phase == 'degraded' || phase == 'offline' || phase == 'disabled')
		return phase;
	return 'offline';
}

// 线路当前对外状态（含 enabled / 路由可用性判定）
function shf_ext_state(rec) {
	if (!rec) return 'disabled';
	if (!rec.enabled) return 'disabled';
	if (!rec.routed) return 'disabled';
	if (!rec.managed) return 'online';        // 无探测目标 → 视为常在线
	return shf_phase_public(rec.phase);
}

function shf_mark_str(mark) {
	if (!shf_is_num(mark)) return null;
	let s = null;
	try { s = sw_hexstr(mark); } catch (e) { s = null; }
	if (type(s) == 'string' && length(s) > 0) return s;
	try { return sprintf('0x%x', mark); } catch (e) { return null; }
}

function shf_sys_read(path) {
	if (!SHF_FS) return null;
	let txt = null;
	try { txt = SHF_FS.readfile(path); } catch (e) { txt = null; }
	if (type(txt) != 'string' || length(txt) == 0) return null;
	let n = shf_int(trim(txt), null);
	return n;
}

// /sys/class/net/<dev>/statistics/ 累计字节数（UI 自行算速率，见 design.md 6.4）
function shf_sys_stats(dev) {
	let out = { rx: null, tx: null };
	if (!shf_safe(dev, 32)) return out;
	let base = '/sys/class/net/' + dev + '/statistics/';
	out.rx = shf_sys_read(base + 'rx_bytes');
	out.tx = shf_sys_read(base + 'tx_bytes');
	return out;
}

// ---------------------------------------------------------------------------
// 运行态记录
// ---------------------------------------------------------------------------

function shf_rec_params(rec, iface) {
	// 探测目标：只保留通过安全校验的字符串（会被拼进探测器命令行）
	let track = [];
	let raw = iface.track;
	if (type(raw) == 'string') raw = [ raw ];
	if (type(raw) == 'array') {
		for (let i = 0; i < length(raw); i++) {
			let t = raw[i];
			if (shf_safe(t, 64)) {
				track[length(track)] = t;
			} else {
				sw_logx("health", 'warn', '线路 ' + rec.name + ' 的探测目标非法，已忽略: ' + '' + t);
			}
		}
	}
	rec.track = track;

	let method = (type(iface.method) == 'string') ? iface.method : 'icmp';
	if (method != 'icmp' && method != 'tcp' && method != 'dns') {
		sw_logx("health", 'warn', '线路 ' + rec.name + ' 的探测方式非法（' + method + '），回落 icmp');
		method = 'icmp';
	}
	rec.method = method;

	let defport = (method == 'dns') ? 53 : 443;
	let port = shf_int(iface.port, defport);
	/* model.uc 的 port 来自 uci track_port（默认 443）；dns 方式没显式配端口时
	   要落到 53，否则会向 443 发 DNS 查询，永远探测失败 */
	if (method == 'dns' && port == 443) port = 53;
	if (port < 1 || port > 65535) port = defport;
	rec.port = port;

	let family = (type(iface.family) == 'string') ? iface.family : 'both';
	rec.family = (family == 'ipv4' || family == 'ipv6') ? family : 'both';
	rec.use6 = false;
	if (rec.family == 'ipv6') {
		rec.use6 = true;
	} else if (rec.family == 'both' && length(track) > 0) {
		// both 且目标全是 IPv6 字面量时才走 v6 探测
		// 注意：ucode 的 index() 未命中返回 -1（不是 null），必须用 < 0 判断
		let all6 = true;
		for (let i = 0; i < length(track); i++) {
			if (index(track[i], ':') < 0) { all6 = false; break; }
		}
		rec.use6 = all6;
	}

	rec.count = shf_int(iface.count, 1);
	if (rec.count < 1) rec.count = 1;
	if (rec.count > 10) rec.count = 10;

	rec.timeout = shf_int(iface.timeout, 2);
	if (rec.timeout < 1) rec.timeout = 1;
	if (rec.timeout > 30) rec.timeout = 30;

	rec.reliability = shf_int(iface.reliability, 1);
	if (rec.reliability < 1) rec.reliability = 1;

	let last_up = rec.up, last_down = rec.down;
	rec.up = shf_int(iface.up, 3);
	if (rec.up < 1) rec.up = 1;
	rec.down = shf_int(iface.down, 3);
	if (rec.down < 1) rec.down = 1;
	rec.max = rec.up + rec.down;
	// 保留同一组阈值下的连续轮数；修改阈值时只重置计数，不改变可用性。
	if (!shf_is_num(rec.score) || last_up != rec.up || last_down != rec.down) {
		if (rec.phase == 'connecting') rec.phase = 'offline';
		rec.score = (rec.phase == 'offline') ? 0 : rec.max;
	}

	rec.interval = shf_int(iface.interval, 10);
	if (rec.interval < 1) rec.interval = 1;
	rec.failure_interval = shf_int(iface.failure_interval, 3);
	if (rec.failure_interval < 1) rec.failure_interval = 1;
	rec.recovery_interval = shf_int(iface.recovery_interval, 5);
	if (rec.recovery_interval < 1) rec.recovery_interval = 1;

	rec.quality_check = sw_bool(iface.quality_check);
	rec.latency_fail = shf_int(iface.latency_fail, 300);
	rec.latency_recover = shf_int(iface.latency_recover, 150);
	rec.loss_fail = shf_int(iface.loss_fail, 40);
	rec.loss_recover = shf_int(iface.loss_recover, 10);
	rec.flush_conntrack = sw_bool(iface.flush_conntrack);

	rec.weight = shf_int(iface.weight, 1);
	rec.standby = sw_bool(iface.standby);
	rec.mark = shf_is_num(iface.mark) ? iface.mark : null;
	rec.table = shf_is_num(iface.table) ? iface.table : null;
	rec.network = (type(iface.network) == 'string') ? iface.network : null;
	rec.alpha = iface;
}

function shf_record_new(m, iface) {
	let rec = {
		name: iface.name,
		alpha: iface,
		network: null,
		mark: null,
		table: null,
		weight: 1,
		standby: false,
		enabled: true,
		family: 'both',
		use6: false,
		method: 'icmp',
		port: 443,
		track: [],
		count: 1,
		timeout: 2,
		reliability: 1,
		up: 3,
		down: 3,
		max: 6,
		score: null,
		interval: 10,
		failure_interval: 3,
		recovery_interval: 5,
		quality_check: false,
		latency_fail: 300,
		latency_recover: 150,
		loss_fail: 40,
		loss_recover: 10,
		flush_conntrack: true,
		phase: 'online',
		latency: null,
		loss: null,
		last_change: time(),
		sample_time: null,
		probes: [],
		dev: null,
		src: null,
		src4: null,
		gw4: null,
		src6: null,
		gw6: null,
		routed: false,
		managed: false,
		next_run: 0
	};
	rec.enabled = sw_bool(iface.enabled);
	shf_rec_params(rec, iface);
	return rec;
}

// 查询接口运行态（网关/源地址/设备），PPPoE 重拨后这些会变
function shf_refresh_route(rec) {
	if (type(rec.network) != 'string' || length(rec.network) == 0) {
		rec.routed = false;
		return false;
	}
	let st = null;
	try { st = sw_route_status(rec.network); } catch (e) { st = null; }

	if (type(st) != 'object') {
		rec.routed = false;
		rec.dev = null; rec.src = null; rec.src4 = null; rec.gw4 = null; rec.src6 = null; rec.gw6 = null;
		return false;
	}

	rec.dev = (type(st.dev) == 'string' && length(st.dev) > 0) ? st.dev : null;
	rec.src4 = (type(st.src4) == 'string' && length(st.src4) > 0) ? st.src4 : null;
	rec.gw4 = (type(st.gw4) == 'string' && length(st.gw4) > 0) ? st.gw4 : null;
	rec.src6 = (type(st.src6) == 'string' && length(st.src6) > 0) ? st.src6 : null;
	rec.gw6 = (type(st.gw6) == 'string' && length(st.gw6) > 0) ? st.gw6 : null;

	let up = (st.up == true);
	if (!up && rec.dev != null && rec.gw4 != null) up = true;   // 兼容只回填 dev/gw 的实现
	rec.routed = (up && rec.dev != null);
	rec.src = rec.use6 ? rec.src6 : rec.src4;
	return rec.routed;
}

// ---------------------------------------------------------------------------
// 探测器调用与结果聚合
// ---------------------------------------------------------------------------

/*
 * 单个探测目标的命令行。use6 决定 -4/-6，源地址也必须跟着族走
 * （IPv4 目标配 IPv6 源地址一定 bind 失败）。
 */
function shf_probe_cmd(rec, target, use6) {
	let argv = [];
	argv[length(argv)] = SHF_PROBE_BIN;
	argv[length(argv)] = use6 ? '-6' : '-4';

	if (shf_safe(rec.dev, 32)) {
		argv[length(argv)] = '-i';
		argv[length(argv)] = rec.dev;
	}
	let mark = shf_mark_str(rec.mark);
	if (mark != null) {
		argv[length(argv)] = '-m';
		argv[length(argv)] = mark;
	}
	let src = use6 ? rec.src6 : rec.src4;
	if (shf_safe(src, 64)) {
		argv[length(argv)] = '-s';
		argv[length(argv)] = src;
	}
	argv[length(argv)] = '-M';
	argv[length(argv)] = rec.method;
	argv[length(argv)] = '-p';
	argv[length(argv)] = '' + rec.port;
	argv[length(argv)] = '-c';
	argv[length(argv)] = '' + rec.count;
	argv[length(argv)] = '-t';
	argv[length(argv)] = '' + rec.timeout;
	argv[length(argv)] = '-J';
	argv[length(argv)] = target;

	return join(' ', argv);
}

/* 目标的地址族：4 / 6；域名返回 0（由线路的 family 决定，失败再换一族重试） */
function shf_target_family(t) {
	let v = null;

	try { v = sw__norm_v4(t); } catch (e) { v = null; }
	if (type(v) == 'string' && length(v) > 0) return 4;

	try { v = sw__norm_v6(t); } catch (e) { v = null; }
	if (type(v) == 'string' && length(v) > 0) return 6;

	return 0;
}

/*
 * sw_run() 会把 stderr 合并进 stdout，而探测器在「目标解析不了」时会把
 * "smartwan-probe: 无法解析目标 x" 写到 stderr —— 于是整段输出不再是合法 JSON，
 * 以前这里直接判成「输出无法解析」并记一条 warn，线路就被误判成离线。
 * 现在只截取首尾花括号之间的 JSON 主体来解析。
 */
function shf_json_obj(out) {
	if (type(out) != 'string') return null;

	let a = index(out, '{');
	let b = rindex(out, '}');

	if (a < 0 || b <= a) return null;

	let doc = null;

	try { doc = json(substr(out, a, b - a + 1)); } catch (e) { doc = null; }

	return (type(doc) == 'object') ? doc : null;
}

/* 这一轮是否等于「没打通」（没发出包 / 没成功） */
function shf_probe_unreachable(doc) {
	if (type(doc) != 'object' || type(doc.results) != 'array' || length(doc.results) == 0)
		return true;

	let r = doc.results[0];

	if (type(r) != 'object' || r.ok != true)
		return true;

	return (shf_int(r.sent, 0) <= 0);
}

/* 跑一个目标，返回解析后的 JSON 文档（失败返回 null） */
function shf_probe_one(rec, target, use6) {
	let cmd = shf_probe_cmd(rec, target, use6);
	let guard = 3 + rec.count * rec.timeout + 1;
	let raw = null;

	try { raw = sw_run(cmd, guard); } catch (e) { raw = null; }

	if (type(raw) != 'object')
		return null;

	return shf_json_obj((type(raw.out) == 'string') ? raw.out : '');
}

function shf_aggregate(results, rec) {
	let out = {
		results: [],
		ok_count: 0,
		sent: 0,
		recv: 0,
		loss: null,
		rtt_avg: null,
		rtt_min: null,
		rtt_max: null
	};
	let sent = 0, recv = 0, rtt_sum = 0, rtt_n = 0;

	for (let i = 0; i < length(results); i++) {
		let r = results[i];
		if (type(r) != 'object') continue;

		let target = (type(r.target) == 'string') ? r.target : '';
		let ok = (r.ok == true);
		let s = shf_int(r.sent, 0);
		let v = shf_int(r.recv, 0);
		let rtt = shf_num(r.rtt_avg, null);
		if (!shf_is_num(rtt)) rtt = shf_num(r.rtt, null);

		sent += s;
		recv += v;
		if (ok) {
			out.ok_count++;
			if (shf_is_num(rtt)) { rtt_sum += rtt; rtt_n++; }
		}

		out.results[length(out.results)] = {
			target: target,
			ok: ok,
			rtt: shf_is_num(rtt) ? rtt : null,
			loss: shf_int(r.loss, ok ? 0 : 100),
			sent: s,
			recv: v
		};
	}

	out.sent = sent;
	out.recv = recv;
	if (sent > 0) {
		let lost = sent - recv;
		if (lost < 0) lost = 0;
		// 丢包率取整数百分比（四舍五入），与 loss_fail / loss_recover 同量纲
		out.loss = (lost * 100 + sent / 2) / sent;
		if (out.loss < 0) out.loss = 0;
		if (out.loss > 100) out.loss = 100;
	} else if (out.ok_count == 0) {
		out.loss = 100;
	}
	if (rtt_n > 0) out.rtt_avg = rtt_sum / rtt_n;
	return out;
}

function shf_run_probe(rec) {
	let n = length(rec.track);
	if (n == 0) return null;

	let all = [];
	let bad = 0;

	/*
	 * 逐个目标探测：每个目标按自己的地址族选 -4/-6，并绑对应的源地址。
	 * 之前用一条命令带全部目标 + 固定 -6/-4，于是「IPv6 线路 + IPv4 探测目标」
	 * 必然报"无法解析目标"，线路被误判成 100% 丢包（用户看到的"探测目标不工作"）。
	 */
	for (let i = 0; i < n; i++) {
		let t = rec.track[i];
		let fam = shf_target_family(t);
		let use6 = (fam == 6) ? true : ((fam == 4) ? false : rec.use6);
		let doc = shf_probe_one(rec, t, use6);

		/* 域名在首选族没有地址（或没打通）时，换另一族再试一次 */
		if (fam == 0 && shf_probe_unreachable(doc)) {
			let d2 = shf_probe_one(rec, t, !use6);

			if (!shf_probe_unreachable(d2))
				doc = d2;
		}

		if (type(doc) != 'object' || type(doc.results) != 'array') {
			bad = bad + 1;
			all[length(all)] = { target: t, ok: false, sent: 0, recv: 0, loss: 100 };
			continue;
		}

		for (let k = 0; k < length(doc.results); k++) {
			let r = doc.results[k];

			if (type(r) == 'object')
				all[length(all)] = r;
		}
	}

	if (bad > 0)
		sw_logx("health", 'warn', '线路 ' + rec.name + ' 有 ' + bad + '/' + n
		        + ' 个探测目标没有拿到探测器输出（smartwan-probe 缺失或无权执行？）');

	let agg = shf_aggregate(all, rec);

	/* 详细探测日志：每个目标的成功/失败、延时、失败原因 */
	for (let i = 0; i < length(agg.results); i++) {
		let r = agg.results[i];

		if (r.ok == true) {
			sw_logx("balance", 'info', sprintf('线路 %s 探测 %s（%s:%d）成功，延时 %.1f ms，丢包 %d%%',
			                       rec.name, r.target, rec.method, rec.port,
			                       (type(r.rtt) == 'double' || type(r.rtt) == 'int') ? r.rtt : 0,
			                       shf_int(r.loss, 0)));
		}
		else {
			let reason = (shf_int(r.sent, 0) <= 0) ? '无法发送（接口无路由或绑定失败）'
			           : (shf_int(r.recv, 0) <= 0) ? '超时未响应（目标不可达或被防火墙丢弃）'
			           : sprintf('丢包 %d%%', shf_int(r.loss, 100));

			sw_logx("balance", 'warn', sprintf('线路 %s 探测 %s（%s:%d）失败：%s',
			                       rec.name, r.target, rec.method, rec.port, reason));
		}
	}

	return agg;
}

// ---------------------------------------------------------------------------
// 状态机（design.md 5.2）
// ---------------------------------------------------------------------------

function shf_interval(rec) {
	let secs;
	if (rec.phase == 'connecting') {
		secs = rec.recovery_interval;
	} else if (rec.phase == 'online' || rec.phase == 'degraded') {
		secs = rec.interval;
	} else if (rec.phase == 'disabled') {
		secs = SHF_DISABLED_RECHECK;
	} else {
		secs = rec.failure_interval;
	}
	if (!shf_is_num(secs) || secs < 1) secs = 10;
	if (secs > 3600) secs = 3600;
	return secs;
}

// 判定本轮属于 success / fail / hold（hold = 质量滞回区间，可用性不变）
function shf_verdict(rec, agg) {
	let ok = (type(agg) == 'object') && (agg.ok_count >= rec.reliability);
	if (!ok) return { verdict: 'fail', ok: false, bad_quality: false };
	if (!rec.quality_check) return { verdict: 'success', ok: true, bad_quality: false };

	let lat = (type(agg) == 'object') ? agg.rtt_avg : null;
	let loss = (type(agg) == 'object') ? agg.loss : null;
	let over = false, under = true;

	if (shf_is_num(lat)) {
		if (lat > rec.latency_fail) over = true;
		if (lat > rec.latency_recover) under = false;
	}
	if (shf_is_num(loss)) {
		if (loss > rec.loss_fail) over = true;
		if (loss > rec.loss_recover) under = false;
	}

	if (over) return { verdict: 'fail', ok: true, bad_quality: true };
	if (under) return { verdict: 'success', ok: true, bad_quality: false };
	return { verdict: 'hold', ok: true, bad_quality: true };
}

// 换算一轮结果：更新 score/相位，对外状态变化时回调智能主进程
function shf_apply_round(rec, agg) {
	let old = shf_ext_state(rec);
	let v = shf_verdict(rec, agg);

	rec.latency = (type(agg) == 'object' && shf_is_num(agg.rtt_avg)) ? agg.rtt_avg : null;
	rec.loss = (type(agg) == 'object' && shf_is_num(agg.loss)) ? agg.loss : null;
	rec.probes = (type(agg) == 'object' && type(agg.results) == 'array') ? agg.results : [];
	rec.sample_time = time();

	// 在线侧从满分累计连续失败，离线侧从零累计连续成功。
	// 每次切换都重置到另一端，防止短暂故障后一次成功就回切。
	if (old == 'offline') {
		rec.score = (v.verdict == 'success') ? rec.score + 1 : 0;
		if (rec.score >= rec.up) {
			rec.score = rec.max;
			rec.phase = 'online';
		} else {
			rec.phase = rec.score > 0 ? 'connecting' : 'offline';
		}
	} else {
		rec.score = (v.verdict == 'fail') ? rec.score - 1 : rec.max;
		if (rec.score <= rec.up) {
			rec.score = 0;
			rec.phase = 'offline';
		} else {
			rec.phase = v.bad_quality ? 'degraded' : 'online';
		}
	}

	let now = shf_ext_state(rec);
	if (now != old) {
		rec.last_change = time();
		shf_notify(rec.name, old, now);
	}
	rec.next_run = sw_mono() + shf_interval(rec);
	return now;
}

function shf_notify(name, old_state, new_state) {
	sw_logx("balance", 'notice', '线路 ' + name + ' 状态变化: ' + old_state + ' -> ' + new_state);
	if (SHF.cb == null) return;
	try {
		SHF.cb(name, old_state, new_state);
	} catch (e) {
		sw_logx("balance", 'err', '线路 ' + name + ' 状态回调异常: ' + '' + e);
	}
}

// 单条线路的一步：刷新路由态 → 判定可用性 → 探测 → 状态机
function shf_step(rec) {
	let old = shf_ext_state(rec);
	shf_refresh_route(rec);

	if (!rec.enabled || !rec.routed) {
		rec.managed = false;
		rec.phase = 'disabled';
		rec.score = rec.max;
		rec.probes = [];
		if (old != 'disabled') {
			rec.last_change = time();
			shf_notify(rec.name, old, 'disabled');
		}
		rec.next_run = sw_mono() + SHF_DISABLED_RECHECK;
		return 'disabled';
	}

	rec.managed = (length(rec.track) > 0);

	if (old == 'disabled') {
		// 从不可管理恢复：分数重置为满（在线）
		rec.score = rec.max;
		rec.phase = 'online';
		rec.last_change = time();
		shf_notify(rec.name, 'disabled', 'online');
	}

	if (!rec.managed) {
		// 无探测目标：视为常在线（design.md 3.2 track 可空）
		rec.phase = 'online';
		rec.next_run = sw_mono() + shf_interval(rec);
		return 'online';
	}

	let agg = shf_run_probe(rec);
	return shf_apply_round(rec, agg);
}

// ---------------------------------------------------------------------------
// uloop 定时器
// ---------------------------------------------------------------------------

function shf_timer_arm() {
	if (SHF.timer_broken) return false;
	if (SHF_ULOOP == null) {
		SHF.timer_broken = true;
		sw_logx("balance", 'warn', 'ucode-mod-uloop 不可用，健康检测降级为仅按需探测');
		return false;
	}
	if (SHF.timer == null) {
		let t = null;
		/* uloop.timer(timeout, callback)：callback 是必填参数，缺省时返回 null */
		try { t = SHF_ULOOP.timer(SHF_TICK_MS, shf_tick); } catch (e) { t = null; }
		if (t == null) {
			SHF.timer_broken = true;
			sw_logx("balance", 'warn', 'uloop.timer 创建失败，健康检测降级为仅按需探测');
			return false;
		}
		SHF.timer = t;
	}
	/* 兼容两种 uloop 实现：一种需要 set() 启动，另一种构造时已自动开始计时 */
	if (type(SHF.timer.set) == 'function') {
		try {
			SHF.timer.set(SHF_TICK_MS);
		} catch (e) {
			SHF.timer_broken = true;
			sw_logx("balance", 'warn', 'uloop 定时器启动失败: ' + '' + e);
			return false;
		}
	}
	return true;
}

function shf_timer_stop() {
	if (SHF.timer != null) {
		if (type(SHF.timer.cancel) == 'function') {
			try { SHF.timer.cancel(); } catch (e) { }
		}
	}
	SHF.timer = null;
	SHF.timer_broken = false;
}

function shf_tick() {
	// 先续期，保证周期运行；再干活（探测是同步 popen，可能占用较久）
	let t = SHF.timer;
	if (t != null && type(t.set) == 'function') {
		try { t.set(SHF_TICK_MS); } catch (e) { }
	} else if (t != null) {
		// 一次性定时器实现：在回调里重建一个
		SHF.timer = null;
		shf_timer_arm();
	}
	try {
		shf_tick_run();
	} catch (e) {
		sw_logx("balance", 'err', '健康检测 tick 异常: ' + '' + e);
	}
}

function shf_tick_run() {
	SHF.rounds++;
	let now = sw_mono();
	let n = length(SHF.list);
	if (n == 0) return 0;

	// round-robin：每 tick 至多探测一条，避免阻塞 uloop 与 ubus
	for (let k = 0; k < n; k++) {
		let idx = (SHF.cursor + k) % n;
		let rec = SHF.list[idx];
		if (rec == null) continue;
		if (now < rec.next_run) continue;
		SHF.cursor = (idx + 1) % n;
		shf_step(rec);
		return 1;
	}
	return 0;
}

// ---------------------------------------------------------------------------
// 导出函数（design.md 6.3）
// ---------------------------------------------------------------------------

function sw_health_start(m, on_change) {
	SHF.model = m;
	if (on_change != null) SHF.cb = on_change;

	let settings = (m != null && type(m.settings) == 'object') ? m.settings : {};
	let enabled = (m != null) && sw_bool(settings.enabled);
	let ifaces = (m != null && type(m.ifaces) == 'array') ? m.ifaces : [];

	let list = [];
	let byName = {};

	for (let i = 0; i < length(ifaces); i++) {
		let iface = ifaces[i];
		if (type(iface) != 'object' || type(iface.name) != 'string' || length(iface.name) == 0)
			continue;

		let name = iface.name;
		let rec = SHF.byName[name];

		if (rec != null) {
			// 重下发时沿用历史分数/相位，避免把抖动抑制清零
			shf_rec_params(rec, iface);
			rec.enabled = sw_bool(iface.enabled) && enabled;
		} else {
			rec = shf_record_new(m, iface);
			rec.enabled = rec.enabled && enabled;
		}

		// 立刻查一次路由态，保证首次下发就有正确的 dev/gw（而不是等第一个 tick）
		shf_refresh_route(rec);
		if (rec.enabled && rec.routed) rec.managed = (length(rec.track) > 0);

		list[length(list)] = rec;
		byName[name] = rec;
	}

	SHF.list = list;
	SHF.byName = byName;
	if (SHF.cursor >= length(list)) SHF.cursor = 0;

	if (!enabled || length(list) == 0) {
		shf_timer_stop();
		return false;
	}
	return shf_timer_arm();
}

function sw_health_probe_now(m, name) {
	if (type(name) != 'string' || length(name) == 0) return null;
	if (m != null && SHF.byName[name] == null) sw_health_start(m, SHF.cb);

	let rec = SHF.byName[name];
	if (rec == null) return null;

	shf_refresh_route(rec);
	let mark = shf_mark_str(rec.mark);

	if (!rec.enabled) {
		return { ifname: name, mark: mark, method: rec.method, results: [],
			 ok: false, error: '线路未启用', state: 'disabled' };
	}
	if (!rec.routed) {
		return { ifname: name, mark: mark, method: rec.method, results: [],
			 ok: false, error: '线路无默认路由（接口未拨通）', state: 'disabled',
			 dev: rec.dev, src4: rec.src4, gw4: rec.gw4 };
	}
	if (length(rec.track) == 0) {
		return { ifname: name, mark: mark, method: rec.method, results: [],
			 ok: true, error: '未配置探测目标（视为常在线）', state: 'online',
			 dev: rec.dev, src4: rec.src4, gw4: rec.gw4 };
	}

	let agg = shf_run_probe(rec);
	let state = shf_apply_round(rec, agg);
	let ok = (type(agg) == 'object') && (agg.ok_count >= rec.reliability);

	return {
		ifname: name,
		mark: mark,
		method: rec.method,
		port: rec.port,
		dev: rec.dev,
		src4: rec.src4,
		gw4: rec.gw4,
		src6: rec.src6,
		gw6: rec.gw6,
		ok: ok,
		sent: (type(agg) == 'object') ? shf_int(agg.sent, 0) : 0,
		recv: (type(agg) == 'object') ? shf_int(agg.recv, 0) : 0,
		loss: (type(agg) == 'object') ? agg.loss : null,
		rtt_avg: (type(agg) == 'object') ? agg.rtt_avg : null,
		results: (type(agg) == 'object' && type(agg.results) == 'array') ? agg.results : [],
		state: state,
		score: rec.score
	};
}

// ---------------------------------------------------------------------------
// 每条线路的会话数（conntrack）
// ---------------------------------------------------------------------------

let SHF_CONN_TTL = 10;                 // 秒：多条线路共享一次统计，避免频繁 fork
let SHF_CONN = { at: 0, data: null };

/* 统计用的掩码：settings.mark_mask（线路 mark = mark + i*0x1000） */
function shf_conn_mask() {
	let s = (SHF.model != null && type(SHF.model.settings) == 'object') ? SHF.model.settings : null;

	if (type(s) != 'object')
		return null;

	return shf_is_num(s['mark_mask']) ? s['mark_mask'] : null;
}

/*
 * 按 mark 统计 conntrack 会话数。
 *   /proc/net/nf_conntrack 每行一条会话，末尾有 mark=<十进制>；
 *   用 awk 只把 mark 列抽出来（几千条也只要 ~0.2s，且不必把整文件读进 ucode 堆）。
 * 返回 { total, by:{ "<掩码后的 mark>": 条数 } }；统计失败返回 null（不编数据）。
 */
function shf_conn_tally() {
	let now = sw_mono();

	if (SHF_CONN.at > 0 && (now - SHF_CONN.at) < SHF_CONN_TTL)
		return SHF_CONN.data;

	let cmd = "awk '{for(i=1;i<=NF;i++) if(substr($i,1,5)==\"mark=\"){print substr($i,6);break}}'"
	        + " /proc/net/nf_conntrack 2>/dev/null";

	let r = null;
	try { r = sw_run(cmd, 8); } catch (e) { r = null; }

	let data = null;

	if (type(r) == 'object' && type(r.out) == 'string' && r.code == 0) {
		let mask = shf_conn_mask();
		let lines = split(r.out, '\n');
		let by = {};
		let total = 0;

		for (let i = 0; i < length(lines); i++) {
			let v = +trim(lines[i]);

			if (type(v) != 'int' || v <= 0)
				continue;

			total = total + 1;

			let key = (mask != null) ? sw__model_and(v, mask) : v;

			if (by[key] == null)
				by[key] = 1;
			else
				by[key] = by[key] + 1;
		}

		data = { total: total, by: by };
	}

	SHF_CONN = { at: now, data: data };
	return data;
}

function shf_conn_of(tally, mark) {
	if (tally == null || !shf_is_num(mark))
		return null;

	let mask = shf_conn_mask();
	let key = (mask != null) ? sw__model_and(mark, mask) : mark;

	return (tally.by[key] != null) ? tally.by[key] : 0;
}

/* 把所有线路的会话数刷新到 rec 上（tick 与 status 共用，内部有 10s 缓存） */
function shf_conn_refresh() {
	let tally = shf_conn_tally();

	for (let i = 0; i < length(SHF.list); i++) {
		let rec = SHF.list[i];

		rec.conns = shf_conn_of(tally, rec.mark);
	}

	SHF.conn_total = (tally != null) ? tally.total : null;

	return tally;
}

function sw_health_status() {
	let out = { updated: time(), ifaces: {} };

	shf_conn_refresh();

	out.conns_total = (SHF.conn_total != null) ? SHF.conn_total : null;
	out.conns_available = (SHF.conn_total != null);

	for (let i = 0; i < length(SHF.list); i++) {
		let rec = SHF.list[i];
		let sys = shf_sys_stats(rec.dev);

		out.ifaces[rec.name] = {
			state: shf_ext_state(rec),
			score: rec.score,
			latency: rec.latency,
			loss: rec.loss,
			last_change: rec.last_change,
			probes: rec.probes,
			dev: rec.dev,
			src4: rec.src4,
			gw4: rec.gw4,
			src6: rec.src6,
			gw6: rec.gw6,
			rx_bytes: sys.rx,
			tx_bytes: sys.tx,
			sample_time: rec.sample_time,
			weight: rec.weight,
			standby: rec.standby,
			managed: rec.managed,
			conns: (rec.conns != null) ? rec.conns : null,
			scheduled: false
		};
	}

	return out;
}

function sw_health_stop() {
	shf_timer_stop();
	SHF.list = [];
	SHF.byName = {};
	SHF.model = null;
	SHF.cursor = 0;
	return true;
}
