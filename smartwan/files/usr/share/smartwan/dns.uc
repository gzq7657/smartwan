// SPDX-License-Identifier: GPL-2.0-or-later
//
// dns.uc —— 域名分流：把策略里的 dst_domain 同步为 dnsmasq 的 nftset 配置
//
// 契约：docs/design.md 4.4（域名分流）/ 6.3（导出函数）
//
// 重要（已按 lead 核实的 OpenWrt 25.12 dnsmasq 实现修正）：
//   OpenWrt 的 dnsmasq 配置由 /etc/init.d/dnsmasq 从 uci /etc/config/dhcp 生成到
//   /var/etc/dnsmasq.conf.*，conf-dir 指向 /tmp/dnsmasq.d —— 所以**不能**直接写
//   /etc/dnsmasq.d/*.conf。正确做法是写 dhcp 里的 `config ipset` 段，由 init 生成
//   `--nftset=/域名/4#inet#smartwan#d_<policy>_v4,6#inet#smartwan#d_<policy>_v6`。
//
// 段格式（与 dnsmasq.init 的 dnsmasq_ipset_add() 对齐）：
//   config ipset 'smartwan_d_p1'
//       option table 'smartwan'
//       option table_family 'inet'
//       list name 'd_p1_v4'
//       list name 'd_p1_v6'
//       list domain 'example.com'
//
// 导出：
//   sw_dns_sync(m)              按模型同步（内容变化才 commit + reload dnsmasq）
//   sw_dns_clear()              删除本包写入的全部 ipset 段并 reload
//   sw_dns_nftset_supported()   当前 dnsmasq 是否支持 nftset（dnsmasq-full）
//
// 依赖（common.uc）：sw_log / sw_bool / sw_run / sw_validate_domain
// 说明：nft 集合名必须保持 d_<policy>_v4 / d_<policy>_v6 命名（nft.uc 建集合、
//       dnsmasq init 靠后缀推断地址族）。

let SDF = {
	nftset: null,        // null = 未检测；true/false = 已检测
	last_sig: null,      // 上次成功同步的内容签名
	last_ok: null
};

const SDF_SECTION_PREFIX = 'smartwan_';
const SDF_TABLE = 'smartwan';
const SDF_FAMILY = 'inet';
const SDF_DHCP_INIT = '/etc/init.d/dnsmasq';

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------

function sdf_is_num(v) {
	return (type(v) == 'int') || (type(v) == 'double');
}

// 去掉 uci show 输出里的引号
function sdf_unquote(s) {
	if (type(s) != 'string') return '';
	let n = length(s);
	if (n >= 2) {
		let a = substr(s, 0, 1);
		let b = substr(s, n - 1, 1);
		if ((a == "'" && b == "'") || (a == '"' && b == '"')) return substr(s, 1, n - 2);
	}
	return s;
}

// 策略名 → nft 集合前缀（只允许 [A-Za-z0-9_]，与 nft.uc 保持同一规则）
function sdf_set_base(name) {
	let raw = (type(name) == 'string' && length(name) > 0) ? name : 'p';
	let s = '';
	for (let i = 0; i < length(raw); i++) {
		let c = substr(raw, i, 1);
		if (match(c, /^[A-Za-z0-9_]$/) != null) s = s + c;
		else s = s + '_';
	}
	if (length(s) == 0) s = 'p';
	if (length(s) > 40) s = substr(s, 0, 40);
	return 'd_' + s;
}

function sdf_section_name(set_base) {
	return SDF_SECTION_PREFIX + set_base;
}

// 解析 `uci -q show dhcp` 的输出
//   行格式：cfg.sec=type / cfg.sec.opt='value'
//   返回：{ order:[sec...], secs:{ sec: { type, opts:{ opt: [v...] } } } }
function sdf_parse_show(text) {
	let out = { order: [], secs: {} };
	if (type(text) != 'string') return out;

	let lines = split(text, '\n');
	for (let i = 0; i < length(lines); i++) {
		let line = trim(lines[i]);
		if (length(line) == 0) continue;

		let pos = index(line, '=');
		/* ucode 的 index() 未命中返回 -1（不是 null） */
		if (pos < 0) continue;

		let key = substr(line, 0, pos);
		let val = sdf_unquote(trim(substr(line, pos + 1)));

		let parts = split(key, '.');
		if (length(parts) < 2) continue;

		let sec = parts[1];

		if (length(parts) == 2) {
			if (out.secs[sec] == null) {
				out.secs[sec] = { type: val, opts: {} };
				out.order[length(out.order)] = sec;
			} else {
				out.secs[sec].type = val;
			}
			continue;
		}

		if (length(parts) < 3) continue;
		if (out.secs[sec] == null) {
			// 理论上不会出现（先有段头再有选项），容错处理
			out.secs[sec] = { type: null, opts: {} };
			out.order[length(out.order)] = sec;
		}
		let opt = parts[2];
		let bucket = out.secs[sec].opts[opt];
		if (type(bucket) != 'array') bucket = [];
		bucket[length(bucket)] = val;
		out.secs[sec].opts[opt] = bucket;
	}

	return out;
}

function sdf_dhcp_show() {
	let r = null;
	try { r = sw_run('uci -q show dhcp', 5); } catch (e) { r = null; }
	if (type(r) != 'object') return null;
	if (type(r.code) != 'number' && !sdf_is_num(r.code)) return null;
	if (r.code != 0) return null;
	if (type(r.out) != 'string') return null;
	return sdf_parse_show(r.out);
}

function sdf_opt_first(opts, key) {
	let bucket = (type(opts) == 'object') ? opts[key] : null;
	if (type(bucket) != 'array' || length(bucket) == 0) return null;
	return bucket[0];
}

// 当前本包写入的 ipset 段（段名以 smartwan_ 开头且类型为 ipset）
function sdf_current_sections(dump) {
	let list = [];
	if (dump == null || type(dump.order) != 'array') return list;
	for (let i = 0; i < length(dump.order); i++) {
		let name = dump.order[i];
		let sec = dump.secs[name];
		if (type(sec) != 'object') continue;
		if (sec.type != 'ipset') continue;
		if (substr(name, 0, length(SDF_SECTION_PREFIX)) != SDF_SECTION_PREFIX) continue;
		list[length(list)] = name;
	}
	return list;
}

// 段内容 → 归一化签名（用于"内容没变就不 commit/reload"）
function sdf_section_sig(dump, name) {
	let sec = dump.secs[name];
	if (type(sec) != 'object') return '';
	let o = sec.opts;
	let names = (type(o.name) == 'array') ? o.name : [];
	let domains = (type(o.domain) == 'array') ? o.domain : [];
	let ns = [];
	let ds = [];
	for (let i = 0; i < length(names); i++) ns[length(ns)] = '' + names[i];
	for (let i = 0; i < length(domains); i++) ds[length(ds)] = '' + domains[i];
	return name + '|table=' + (sdf_opt_first(o, 'table') != null ? sdf_opt_first(o, 'table') : '') +
	       '|family=' + (sdf_opt_first(o, 'table_family') != null ? sdf_opt_first(o, 'table_family') : '') +
	       '|name=' + join(',', sort(ns)) +
	       '|domain=' + join(',', sort(ds));
}

// ---------------------------------------------------------------------------
// 能力检测
// ---------------------------------------------------------------------------

function sw_dns_nftset_supported() {
	if (SDF.nftset != null) return SDF.nftset;

	let supported = false;
	let r = null;
	try { r = sw_run('dnsmasq --version 2>&1', 5); } catch (e) { r = null; }

	if (type(r) == 'object' && type(r.out) == 'string' && length(r.out) > 0) {
		// dnsmasq --version 会打印 "Compile time options: ... nftset ..."
		// ucode 的 index() 未命中返回 -1（不是 null），此处必须用 >= 0
		supported = (index(r.out, 'nftset') >= 0);
	}

	SDF.nftset = supported;
	if (!supported) {
		sw_logx("policy", 'warn', 'dnsmasq 不支持 nftset（需要 dnsmasq-full），域名分流策略已禁用');
	}
	return supported;
}

// ---------------------------------------------------------------------------
// 模型 → 期望的 ipset 段
// ---------------------------------------------------------------------------

// 返回 [{ sec, base, domains:[...] }]，按策略顺序；同一策略内域名去重排序
function sdf_desired(m) {
	let out = [];
	let policies = [];
	let seen = {};

	try { policies = sw_model_policy_targets(m); } catch (e) { policies = []; }

	/*
	 * mode=self/own 时本插件自己解析域名并填集合（见文件末尾「自建域名解析」），
	 * 这时不能再让 dnsmasq 写同一批域名的 nftset —— 代理在场时它填进去的是 FakeIP，
	 * 会把假地址混进同一个集合。返回空表后 sync 会顺手清掉旧段。
	 */
	if (sdf_self_owns_sets(m))
		return out;

	for (let i = 0; i < length(policies); i++) {
		let p = policies[i];
		if (type(p) != 'object') continue;

		let raw = p.domain;
		if (type(raw) == 'string') raw = [ raw ];
		if (type(raw) != 'array' || length(raw) == 0) continue;

		let base = sdf_set_base(p.name);
		if (seen[base] != null) {
			sw_logx("policy", 'warn', '策略 ' + p.name + ' 的域名集合名与其他策略冲突（' + base + '），已跳过');
			continue;
		}

		let domains = [];
		let dom_seen = {};
		for (let k = 0; k < length(raw); k++) {
			let d = raw[k];
			if (type(d) != 'string') continue;
			d = trim(lc(d));
			if (length(d) == 0) continue;
			if (dom_seen[d] != null) continue;
			let ok = false;
			try { ok = sw_validate_domain(d); } catch (e) { ok = false; }
			if (!ok) {
				sw_logx("policy", 'warn', '策略 ' + p.name + ' 的域名非法，已忽略: ' + d);
				continue;
			}
			dom_seen[d] = true;
			domains[length(domains)] = d;
		}
		if (length(domains) == 0) continue;
		domains = sort(domains);

		seen[base] = true;
		out[length(out)] = { sec: sdf_section_name(base), base: base, domains: domains };
	}

	return out;
}

// 期望态签名（与 sdf_section_sig 同格式，便于直接比较）
function sdf_desired_sig(m, desired, ipv6) {
	let lines = [];
	for (let i = 0; i < length(desired); i++) {
		let d = desired[i];
		let names = [ d.base + '_v4' ];
		if (ipv6) names[length(names)] = d.base + '_v6';
		lines[length(lines)] = d.sec + '|table=' + SDF_TABLE + '|family=' + SDF_FAMILY +
			'|name=' + join(',', sort(names)) +
			'|domain=' + join(',', sort(d.domains));
	}
	return join('\n', sort(lines));
}

function sdf_current_sig(dump) {
	let ours = sdf_current_sections(dump);
	let lines = [];
	for (let i = 0; i < length(ours); i++) lines[length(lines)] = sdf_section_sig(dump, ours[i]);
	return join('\n', sort(lines));
}

// ---------------------------------------------------------------------------
// uci 写入
// ---------------------------------------------------------------------------

function sdf_run_uci(args) {
	let cmd = 'uci -q ' + args;
	let r = null;
	try { r = sw_run(cmd, 10); } catch (e) { r = null; }
	if (type(r) != 'object') {
		sw_logx("run", 'err', '执行失败: uci -q ' + args);
		return false;
	}
	if (sdf_is_num(r.code) && r.code != 0) {
		let out = (type(r.out) == 'string') ? trim(r.out) : '';
		sw_logx("run", 'err', 'uci 返回非零（' + r.code + '）: uci -q ' + args + ' ' + out);
		return false;
	}
	return true;
}

function sdf_delete_sections(names) {
	let ok = true;
	for (let i = 0; i < length(names); i++) {
		if (!sdf_run_uci('delete dhcp.' + names[i])) ok = false;
	}
	return ok;
}

function sdf_write_section(entry, ipv6) {
	let sec = entry.sec;
	let ok = true;
	// uci set dhcp.<name>=ipset 可创建具名段（段名只含 [A-Za-z0-9_]）
	if (!sdf_run_uci('set dhcp.' + sec + '=' + 'ipset')) return false;
	if (!sdf_run_uci('set dhcp.' + sec + '.table=' + SDF_TABLE)) ok = false;
	if (!sdf_run_uci('set dhcp.' + sec + '.table_family=' + SDF_FAMILY)) ok = false;
	if (!sdf_run_uci('add_list dhcp.' + sec + '.name=' + entry.base + '_v4')) ok = false;
	if (ipv6) {
		if (!sdf_run_uci('add_list dhcp.' + sec + '.name=' + entry.base + '_v6')) ok = false;
	}
	for (let i = 0; i < length(entry.domains); i++) {
		if (!sdf_run_uci('add_list dhcp.' + sec + '.domain=' + entry.domains[i])) ok = false;
	}
	return ok;
}

function sdf_commit() {
	return sdf_run_uci('commit dhcp');
}

// /etc/init.d/dnsmasq reload —— 仅在 uci 内容真正变化时调用
function sdf_reload_dnsmasq(reason) {
	let exists = false;
	try { exists = (require('fs').stat(SDF_DHCP_INIT) != null); } catch (e) { exists = false; }
	if (!exists) {
		sw_logx("run", 'warn', '未找到 ' + SDF_DHCP_INIT + '，跳过 dnsmasq reload');
		return false;
	}
	let r = null;
	try { r = sw_run(SDF_DHCP_INIT + ' reload', 30); } catch (e) { r = null; }
	if (type(r) != 'object') {
		sw_logx("run", 'warn', 'dnsmasq reload 执行失败（' + reason + '）');
		return false;
	}
	if (sdf_is_num(r.code) && r.code != 0) {
		sw_logx("run", 'warn', 'dnsmasq reload 返回 ' + r.code + '（' + reason + '）');
		return false;
	}
	return true;
}

// ---------------------------------------------------------------------------
// 导出函数（design.md 6.3）
// ---------------------------------------------------------------------------

function sw_dns_sync(m) {
	let out = { ok: true, changed: false, supported: false, sections: 0, errors: [] };

	let ipv6 = true;
	if (m != null && type(m.settings) == 'object') {
		try { ipv6 = sw_bool(m.settings.ipv6); } catch (e) { ipv6 = true; }
	}

	// 1) 能力检测：不支持 nftset 时清掉本包旧段，避免留下失效配置
	if (!sw_dns_nftset_supported()) {
		out.supported = false;
		let dump0 = sdf_dhcp_show();
		if (dump0 != null) {
			let ours0 = sdf_current_sections(dump0);
			if (length(ours0) > 0) {
				if (sdf_delete_sections(ours0) && sdf_commit()) {
					out.changed = true;
					sdf_reload_dnsmasq('清理域名分流段');
				} else {
					out.ok = false;
					out.errors[length(out.errors)] = '清理 dnsmasq ipset 段失败';
				}
			}
		}
		return out;
	}
	out.supported = true;

	// 2) 期望内容
	let desired = sdf_desired(m);
	let want = sdf_desired_sig(m, desired, ipv6);
	out.sections = length(desired);

	// 3) 现状
	let dump = sdf_dhcp_show();
	if (dump == null) {
		out.ok = false;
		out.errors[length(out.errors)] = '读取 /etc/config/dhcp 失败（uci show dhcp）';
		return out;
	}
	let have = sdf_current_sig(dump);

	if (have == want) {
		// 内容一致：不 commit、不 reload（design.md 4.4 要求只在变化时 reload）
		SDF.last_sig = want;
		out.changed = false;
		return out;
	}

	// 4) 重建本包的段
	let ours = sdf_current_sections(dump);
	let ok = sdf_delete_sections(ours);
	for (let i = 0; i < length(desired); i++) {
		if (!sdf_write_section(desired[i], ipv6)) ok = false;
	}

	if (!ok) {
		out.ok = false;
		out.errors[length(out.errors)] = '写入 dnsmasq ipset 段失败（uci）';
		sw_logx("run", 'err', 'sw_dns_sync: 写入 uci 失败，已回滚为不 reload');
		// 尽力把 dhcp 配置提交为"删除旧段"后的状态，避免残留半截配置
		sdf_commit();
		return out;
	}

	if (!sdf_commit()) {
		out.ok = false;
		out.errors[length(out.errors)] = 'uci commit dhcp 失败';
		return out;
	}

	out.changed = true;
	SDF.last_sig = want;

	// 5) 只有内容变化才 reload dnsmasq
	if (!sdf_reload_dnsmasq('域名分流配置变化')) {
		out.errors[length(out.errors)] = 'dnsmasq reload 未成功（配置已提交，下次重载生效）';
	}

	let n = length(desired);
	sw_logx("policy", 'notice', '域名分流已更新：' + n + ' 条策略，nftset 集合 ' + (n * (ipv6 ? 2 : 1)) + ' 个');
	return out;
}

function sw_dns_clear() {
	let out = { ok: true, changed: false, errors: [] };

	let dump = sdf_dhcp_show();
	if (dump == null) {
		out.ok = false;
		out.errors[length(out.errors)] = '读取 /etc/config/dhcp 失败（uci show dhcp）';
		return out;
	}

	let ours = sdf_current_sections(dump);
	if (length(ours) == 0) return out;

	if (!sdf_delete_sections(ours)) {
		out.ok = false;
		out.errors[length(out.errors)] = '删除 dnsmasq ipset 段失败';
		return out;
	}
	if (!sdf_commit()) {
		out.ok = false;
		out.errors[length(out.errors)] = 'uci commit dhcp 失败';
		return out;
	}

	out.changed = true;
	sw_logx("policy", 'notice', '已清除域名分流配置（' + length(ours) + ' 个 ipset 段）');
	sdf_reload_dnsmasq('清除域名分流配置');
	return out;
}

// ===========================================================================
// 自建域名解析（不依赖代理插件，也不依赖 dnsmasq 的 nftset 视图）
// ===========================================================================
//
// 诉求：策略分流要在「代理之前」按域名选定线路，集合里就必须是**真实 IP**。
// 代理在场时 dnsmasq 对代理域名返回的是 FakeIP（198.18.0.0/15），nftset 填进去
// 毫无意义；而探测/分流都拿不到真实地址。所以这里自己查公共 DNS，自己把结果
// 写进 d_<策略>_v4 / d_<策略>_v6 集合，并按周期刷新。
//
// 查询实现用 busybox nslookup（设备必装），出接口由 nft.uc 的 dns guard 规则
// 打上线路 mark（见 sw__nft_dns_guard），所以查询走指定线路、不被代理的 DNS 劫持带走。
//
// 导出：
//   sw_dns_self_enabled(m)          是否启用自建解析
//   sw_dns_self_refresh(m, opts)    解析全部策略域名并写入集合（opts.force 忽略周期）
//   sw_dns_self_status()            读缓存（ubus/UI 用）
//   sw_dns_self_clear()             清空缓存与计时

let SDS = {
	at: 0,           // 上次刷新时间
	busy: false,
	last: null,      // 上次结果 { at, mode, domains:{ 域名: {v4,v6,server,at,ok,error,stale} }, sets:{}, errors:[] }
	last_sig: null,
	bad: { },        // 上游 DNS 连续失败次数：失败多的这轮排后面，免得每轮先等死上游超时
	bad_at: { },     // 上游最近一次失败的时间（epoch），用于退避
	line_ok: null,   // 上次解析成功的线路名（下次优先用这条）
	line_bad: { },   // 线路连续失败次数：{ 线路名: count }
	round_cache: null // 单轮解析缓存：同一域名被多个策略引用时只查一次 DNS
};

const SDS_CACHE_PATH = "/var/run/smartwan/dns.json";
const SDS_DEFAULT_SERVERS = [ "223.5.5.5", "119.29.29.29" ];

/* 注意：ucode 没有前向引用，常量必须声明在用到它的函数**之前**，否则函数里是 null
 * （真机踩过：SDS_NSLOOKUP 漏声明 -> 命令变成 "timeout 10 null" -> code=127）。 */
const SDS_NSLOOKUP = "nslookup";

/* 单次查询超时（秒）与整轮预算（秒）。
 * 真机踩过：上游不可达时 nslookup 会一直等到超时，6 个域名 x 2 种记录 x 10 秒 ≈ 2 分钟，
 * 守护进程是单线程 uloop，这段时间里 ubus（含 LuCI 页面）全部无响应。
 * 所以单次查询压到 3 秒，整轮超预算就停下、其余域名沿用上次结果。 */
/*
 * 解析轮转游标：域名数量（订阅 + 用户策略）可能远超单轮预算能覆盖的数量。
 *
 * 真机验证：5 个订阅 + 用户策略共 81 个域名，单轮 8 秒预算大约只够解析 8~10 个；
 * 固定「每轮从头遍历」会让第 10 个之后的域名**永远**拿到「预算已用完」，
 * 订阅策略的 ip rule 也就永远补不全。
 * 这里记录本轮断点，下一轮从断点继续，绕回开头 —— 几轮就能把整圈走完。
 */
let SDS_CURSOR = 0;

/* 批量并发解析（见 /usr/sbin/smartwan-dnsbatch） */
const SDS_BATCH_BIN = "/usr/sbin/smartwan-dnsbatch";
const SDS_BATCH_CONC = 16;      /* 并发进程数：低端路由器上 16 已经足够 */
const SDS_BATCH_TIMEOUT = 30;   /* 一次批量的整体超时（不是单域名） */
const SDS_BATCH_IN = "/tmp/sw_dns_batch.in";

/*
 * 批量并发解析之外的「逐个重试」额度（域名数）。
 *
 * 为什么必须有额度：逐个重试是「多上游 × A/AAAA × 换线路」，单个域名最坏能拖十几秒。
 * 批量失败几十个域名时若全部逐个重试，单轮会阻塞主循环几十秒 ——
 * 真机实测这期间 ubus（含 LuCI 页面）全部超时，守护进程看起来像挂了。
 * 批次已经用主上游查过一遍，这里只给少数「值得再试」的名额。
 */
const SDS_RETRY_BUDGET = 5;

/* 单次查询超时（秒）：上游不可达时 nslookup 会一直等到超时，必须硬限 */
const SDS_QUERY_TIMEOUT = 2;

/*
 * 单轮预算：用户要求不设预算 —— 一轮就把所有域名解析完。
 * 靠的是「批量并发」本身足够快（真机 77 个域名约 6 秒），
 * 以及 d_dns_tick 里的「正在解析」重叠保护（见 daemon.uc）。
 * 这里保留一个极大的安全值，仅用于防止异常情况（上游全黑洞时）永久卡住。
 */
const SDS_ROUND_BUDGET = 600;

/* 上游连续失败 SDS_BAD_LIMIT 次后进入退避：SDS_BAD_COOLDOWN 秒内不再尝试。
 * 否则上游全死时每轮都要把「域名 × 记录 × 超时」等一遍，守护进程会长时间不响应 ubus。 */
const SDS_BAD_LIMIT = 2;
const SDS_BAD_COOLDOWN = 120;

function sds_bad_count(srv) {
	let c = (type(SDS["bad"]) == "object") ? SDS["bad"][srv] : null;

	return (type(c) == "int") ? c : 0;
}

function sds_bad_mark(srv, ok) {
	if (type(SDS["bad"]) != "object")
		SDS["bad"] = { };

	if (type(SDS["bad_at"]) != "object")
		SDS["bad_at"] = { };

	if (ok == true) {
		SDS["bad"][srv] = 0;

		return;
	}

	SDS["bad"][srv] = sds_bad_count(srv) + 1;
	SDS["bad_at"][srv] = time();
}

/* 这个上游是否处于退避期（连续失败且还没到冷却时间） */
function sds_cooling(srv) {
	if (sds_bad_count(srv) < SDS_BAD_LIMIT)
		return false;

	let at = (type(SDS["bad_at"]) == "object") ? SDS["bad_at"][srv] : null;

	if (type(at) != "int")
		return false;

	return ((time() - at) < SDS_BAD_COOLDOWN);
}

/* 按「连续失败次数」升序排上游：健康的先试，死掉的最后试（仍保留兜底机会） */
function sds_servers_ordered(conf) {
	let src = (type(conf["servers"]) == "array") ? conf["servers"] : [];
	let out = [];

	for (let i = 0; i < length(src); i++)
		out[i] = src[i];

	/* 插入排序：上游通常只有 1~4 个 */
	for (let i = 1; i < length(out); i++) {
		let cur = out[i];
		let j = i - 1;

		while (j >= 0 && sds_bad_count(out[j]) > sds_bad_count(cur)) {
			out[j + 1] = out[j];
			j = j - 1;
		}

		out[j + 1] = cur;
	}

	return out;
}

/* 取数组前 n 个元素（common.uc 没有 slice 辅助） */
function sds_head(arr, n) {
	let out = [];

	for (let i = 0; i < length(arr) && i < n; i++)
		sw__push(out, arr[i]);

	return out;
}

function sds_v4_int(a) {
	let p = split(a, ".");

	if (length(p) != 4)
		return null;

	let n = 0;

	for (let i = 0; i < 4; i++) {
		let v = int(p[i], 10);

		if (v == null || v < 0 || v > 255)
			return null;

		n = n * 256 + v;
	}

	return n;
}

function sds_v6_groups(a) {
	let str = sw__norm_v6(a);

	if (str == null)
		return null;

	let parts = split(str, "::");
	let left = (length(parts[0]) > 0) ? split(parts[0], ":") : [];
	let right = (length(parts) > 1 && length(parts[1]) > 0) ? split(parts[1], ":") : [];
	let out = [];

	for (let i = 0; i < length(left); i++) {
		let v = int(left[i], 16);

		if (v == null)
			return null;

		sw__push(out, v);
	}

	if (length(parts) > 1) {
		let fill = 8 - length(left) - length(right);

		for (let i = 0; i < fill; i++)
			sw__push(out, 0);
	}

	for (let i = 0; i < length(right); i++) {
		let v = int(right[i], 16);

		if (v == null)
			return null;

		sw__push(out, v);
	}

	while (length(out) < 8)
		sw__push(out, 0);

	return out;
}

function sds_in_cidr(cidr_text, ip) {
	let cidr = null;

	try { cidr = sw__parse_cidr(cidr_text); } catch (e) { cidr = null; }

	if (type(cidr) != "object" || cidr["ok"] != true)
		return false;

	if (cidr["family"] == "v4") {
		let net = sds_v4_int(cidr["addr"]);
		let host = sds_v4_int(ip);

		if (net == null || host == null)
			return false;

		let div = 1;

		for (let i = 0; i < 32 - cidr["prefix"]; i++)
			div = div * 2;

		return (int(host / div) == int(net / div));
	}

	let a = sds_v6_groups(cidr["addr"]);
	let b = sds_v6_groups(ip);

	if (a == null || b == null)
		return false;

	let g = int(cidr["prefix"] / 16);
	let rem = cidr["prefix"] % 16;

	for (let i = 0; i < g && i < 8; i++)
		if (a[i] != b[i])
			return false;

	if (rem > 0 && g < 8) {
		let div = 1;

		for (let i = 0; i < 16 - rem; i++)
			div = div * 2;

		if (int(a[g] / div) != int(b[g] / div))
			return false;
	}

	return true;
}

/* settings.dns 归一化：任何异常都退化为「关闭」，绝不让解析影响主流程 */
function sds_conf(m) {
	let st = (m != null && type(m.settings) == "object") ? m.settings : {};
	let d = (type(st["dns"]) == "object") ? st["dns"] : {};
	let mode = (type(d["mode"]) == "string") ? d["mode"] : "off";
	let servers = (type(d["servers"]) == "array" && length(d["servers"]) > 0)
	              ? d["servers"] : SDS_DEFAULT_SERVERS;

	return {
		mode: mode,
		enabled: (mode == "self" || mode == "both" || mode == "own"),
		own_sets: (mode == "self" || mode == "own"),
		resolve_track: (mode == "own"),
		servers: servers,
		refresh: sdf_int_or(d["refresh"], 300, 60, 86400),
		ttl: sdf_int_or(d["ttl"], 600, 60, 86400),
		max_ips: sdf_int_or(d["max_ips"], 16, 1, 128),
		line: (type(d["line"]) == "string" && length(d["line"]) > 0) ? d["line"] : "auto"
	};
}

function sdf_int_or(v, dflt, min, max) {
	let n = (type(v) == "int" || type(v) == "double") ? int(v) : dflt;

	if (n < min) n = min;
	if (n > max) n = max;

	return n;
}

/* 模型里是否启用自建解析（供 dns.uc 自己的 sdf_desired 判断） */
function sdf_self_owns_sets(m) {
	let c = sds_conf(m);

	return (c.enabled == true && c.own_sets == true);
}

/* 供 diag/UI 读归一化后的解析配置 */
function sw_dns_self_conf(m) {
	return sds_conf(m);
}

function sw_dns_self_enabled(m) {
	return (sds_conf(m)["enabled"] == true);
}

/* "1.2.3.4:53" -> "1.2.3.4"；IPv6 地址原样返回（含多个冒号，不是端口后缀） */
function sds_strip_port(v) {
	if (type(v) != "string") return "";

	let s = trim(v);

	/* IPv6 地址含多个冒号，绝不能把最后一段当端口截掉。
	 * 真机踩过：2a12:a301:2002::1089 被截成 2a12:a301:2002: → norm_v6 失败 → 域名解析"没有返回地址"。
	 * 判断方法：冒号数量 >= 2 就是 IPv6（IPv4:port 只有一个冒号）。 */
	let colons = 0;

	for (let i = 0; i < length(s); i++)
		if (substr(s, i, 1) == ":")
			colons++;

	if (colons >= 2)
		return s;

	let c = rindex(s, ":");

	if (c <= 0 || (c + 1) >= length(s)) return s;

	let tail = substr(s, c + 1);

	if (length(tail) > 5) return s;

	for (let i = 0; i < length(tail); i++) {
		let ch = substr(tail, i, 1);

		if (index("0123456789", ch) < 0) return s;
	}

	return substr(s, 0, c);
}

/*
 * 用 nslookup 查一次；返回去重后的合法地址数组（顺序保持服务器返回顺序）。
 * nslookup 的输出形如：
 *   Server:		223.5.5.5
 *   Address:	223.5.5.5:53
 *
 *   Non-authoritative answer:
 *   Name:	taobao.com
 *   Address: 59.82.43.234
 * 带端口的那一行是服务器自身地址，必须跳过。
 */
function sds_nslookup(domain, server, want6) {
	let out = [];
	let cmd = SDS_NSLOOKUP + (want6 ? " -query=aaaa " : " ") + domain + " " + server;
	let r = null;

	try { r = sw_run(cmd, SDS_QUERY_TIMEOUT); } catch (e) { r = null; }

	if (type(r) != "object" || type(r.out) != "string")
		return out;

	let lines = split(r.out, "\n");
	let seen = {};

	for (let i = 0; i < length(lines); i++) {
		let l = trim(lines[i]);

		if (substr(l, 0, 8) != "Address:")
			continue;

		let raw = trim(substr(l, 8));

		/* 带端口 = 服务器自身地址（"223.5.5.5:53"），不是应答 */
		if (sds_strip_port(raw) != raw)
			continue;

		let ip = null;

		try {
			ip = want6 ? sw__norm_v6(raw) : sw__norm_v4(raw);
		} catch (e) { ip = null; }

		if (ip == null || seen[ip] == true)
			continue;

		seen[ip] = true;
		out[length(out)] = ip;
	}

	return out;
}

/* ------------------------------------------------------------------ 按策略出口分组 */

/* 读当前 dns_guard 实际用的线路 mark（切换前记下来，解析完要恢复） */
function sds_dns_guard_current_mark() {
	let r = null;

	try {
		r = sw_run("nft list chain inet smartwan out 2>/dev/null"
		           + " | grep 'sw_dns_guard' | grep -o 'mark set 0x[0-9a-fA-F]*' | head -1", 10);
	}
	catch (e) { r = null; }

	if (type(r) != "object" || type(r["out"]) != "string")
		return null;

	let t = sw__trim(r["out"]);

	if (length(t) == 0)
		return null;

	let pos = index(t, "0x");

	if (pos < 0)
		return null;

	let h = substr(t, pos);

	try { return int(hex(h)); } catch (e) { return null; }
}

/*
 * 策略 target → 线路 mark。
 *
 * 线路表在 m.byName（不是 m.ifaces，真机踩过：用 m.ifaces[tgt] 永远取不到，
 * 结果所有分组都退化成「默认出口」，等于按出口解析完全没生效）。
 *
 * balance / main / proxy / block / 未命中 → null（表示沿用默认 dns_guard）。
 */
function sds_mark_for_target(m, tgt) {
	if (type(tgt) != "string" || length(tgt) == 0)
		return null;

	if (type(m) != "object" || type(m["byName"]) != "object")
		return null;

	let rt = null;

	try { rt = sw__model_resolve_target(m["byName"], tgt); } catch (e) { rt = null; }

	if (type(rt) != "object" || rt["kind"] != "iface")
		return null;

	let ifc = rt["iface"];

	if (type(ifc) != "object" || ifc["enabled"] == false)
		return null;

	let mk = ifc["mark"];

	if (type(mk) != "int" && type(mk) != "double")
		return null;

	return int(mk);
}

/* 兜底：settings.dns.line 对应的 mark（读不到现网 guard 时用它恢复） */
function sds_dns_guard_default_mark(m, conf) {
	let line = (type(conf) == "object" && type(conf["line"]) == "string") ? conf["line"] : "auto";

	if (line == "none")
		return null;

	let mk = sds_mark_for_target(m, line);

	if (mk != null)
		return mk;

	/* auto：模型里的第一条启用线路 */
	if (type(m) != "object" || type(m["ifaces"]) != "object")
		return null;

	let best = null;

	for (let nm in m["ifaces"]) {
		let ifc = m["ifaces"][nm];

		if (type(ifc) != "object" || ifc["enabled"] == false)
			continue;

		let t = ifc["mark"];

		if (type(t) != "int" && type(t) != "double")
			continue;

		if (best == null || int(ifc["index"]) < int(m["ifaces"][best]["index"]))
			best = nm;
	}

	if (best == null)
		return null;

	return int(m["ifaces"][best]["mark"]);
}

/*
 * 按「策略出口线路」把域名分组。
 *
 * 返回 { v4: { "<mark>": [域名…] }, v6: { "<mark>": [域名…] } }
 *   mark 为 "0" 表示该策略没有指定线路（balance/main/未命中）→ 走默认 guard。
 *
 * 为什么要分 v4/v6 两套：一个订阅的两条策略出口可能不同（line4=wan、line6=wan16），
 * 而 A 与 AAAA 是两次独立查询，必须各自走对应线路的出口。
 */
function sds_group_by_egress(m) {
	let g4 = {}, g6 = {};
	let seen4 = {}, seen6 = {};

	let pols = [];

	try { pols = sw_model_policy_targets(m); } catch (e) { pols = []; }

	/*
	 * 优先级（用户明确）：策略路由规则 ＞ 订阅策略指定出口 ＞ proxy_line。
	 *
	 * sw_model_policy_targets 本来就按「用户策略在前、订阅策略在后」返回，
	 * 所以这里按自然顺序占位即可：同一域名若既属于某条用户策略、又是某订阅的
	 * 服务器域名，就按**用户策略的出口**解析 —— 与分流优先级保持一致。
	 */
	for (let i = 0; i < length(pols); i++) {
		let p = pols[i];

		if (type(p) != "object")
			continue;

		let doms = (type(p["domain"]) == "array") ? p["domain"] : [];

		if (length(doms) == 0)
			continue;

		let fam = (type(p["family"]) == "string") ? p["family"] : "both";
		let mk = sds_mark_for_target(m, p["target"]);
		let key = (mk == null) ? "0" : ("" + mk);

		if (fam != "ipv6") {
			if (type(g4[key]) != "array")
				g4[key] = [];

			for (let k = 0; k < length(doms); k++) {
				let d = trim(lc("" + doms[k]));

				if (length(d) == 0 || seen4[d] == true)
					continue;

				seen4[d] = true;
				sw__push(g4[key], d);
			}
		}

		if (fam != "ipv4") {
			if (type(g6[key]) != "array")
				g6[key] = [];

			for (let k = 0; k < length(doms); k++) {
				let d = trim(lc("" + doms[k]));

				if (length(d) == 0 || seen6[d] == true)
					continue;

				seen6[d] = true;
				sw__push(g6[key], d);
			}
		}
	}

	return { v4: g4, v6: g6 };
}

/* ------------------------------------------------------------------ 批量并发解析 */
/*
 * 一次调用 smartwan-dnsbatch，把整批域名并发查完，返回 { domain: {v4,v6,server,at,ok} }。
 *
 * 这是订阅场景的性能关键路径：5 个 Open-Box 订阅 + 用户策略共 80+ 个唯一域名，
 * 逐域名串行解析在单轮 8 秒预算里只能覆盖 8~10 个。批量并发后一轮就能覆盖全部，
 * 只有「批量也没拿到」的少数域名才落到下面的逐个重试（多上游 + 换线路）。
 */
function sds_batch_resolve(domains, conf, m) {
	let out = {};

	if (type(domains) != "array" || length(domains) == 0)
		return out;

	/* 只用第一个不在退避中的上游：批量阶段不做多上游重试，失败留给逐个重试 */
	let servers = sds_servers_ordered(conf);
	let srv = null;

	for (let i = 0; i < length(servers); i++) {
		if (sds_cooling(servers[i]) != true) {
			srv = servers[i];
			break;
		}
	}

	if (srv == null)
		return out;

	/* 去重后的待解析域名 */
	let uniq = [];
	let seen = {};

	for (let i = 0; i < length(domains); i++) {
		let d = trim("" + domains[i]);

		if (length(d) == 0 || seen[d] == true)
			continue;

		seen[d] = true;
		sw__push(uniq, d);
	}

	if (length(uniq) == 0)
		return out;

	/*
	 * 按策略出口分组：CDN 会按「查询来源的出口线路」返回最近 IP，
	 * 所以某个订阅的服务器域名必须从该订阅自己的出口线路查询。
	 */
	let g = sds_group_by_egress(m);
	let jobs = [];
	let covered = {};

	for (let k4 in g["v4"]) {
		let mk = (k4 == "0") ? null : int(k4);

		sw__push(jobs, { type: "a", mark: mk, names: g["v4"][k4] });

		for (let i = 0; i < length(g["v4"][k4]); i++)
			covered[g["v4"][k4][i]] = true;
	}

	for (let k6 in g["v6"]) {
		let mk = (k6 == "0") ? null : int(k6);

		sw__push(jobs, { type: "aaaa", mark: mk, names: g["v6"][k6] });

		for (let i = 0; i < length(g["v6"][k6]); i++)
			covered[g["v6"][k6][i]] = true;
	}

	/* 不属于任何策略的域名（线路探测目标等）走默认 guard，一次查完 A+AAAA */
	let rest = [];

	for (let i = 0; i < length(uniq); i++) {
		if (covered[uniq[i]] != true)
			sw__push(rest, uniq[i]);
	}

	if (length(rest) > 0)
		sw__push(jobs, { type: "both", mark: null, names: rest });

	if (length(jobs) == 0)
		return out;

	/* 记录原 guard mark，全部组解析完后恢复 */
	/*
	 * 解析完要恢复的 mark：用**配置推导**的默认值，而不是读现网规则。
	 * 读现网会「自我延续」：万一上次没恢复成功，这次就把错误的值当成基线再恢复回去。
	 */
	let orig_mark = sds_dns_guard_default_mark(m, conf);
	let switched = false;

	for (let ji = 0; ji < length(jobs); ji++) {
		let job = jobs[ji];
		let names = job["names"];

		if (type(names) != "array" || length(names) == 0)
			continue;

		/* 切到该组策略出口线路（mark=null 表示沿用默认） */
		if (job["mark"] != null) {
			let swres = null;

			try { swres = sw__nft_dns_guard_switch(conf, job["mark"]); } catch (e) { swres = null; }

			if (type(swres) == "object" && swres["ok"] == true)
				switched = true;
		}

		sw_logx("dns", "debug", sprintf("按出口解析第 %d/%d 组：%s，%d 个域名，出口 mark %s",
		                      ji + 1, length(jobs), job["type"], length(names),
		                      (job["mark"] != null) ? sw_hexstr(int(job["mark"])) : "默认"));

		let txt = "";

		for (let k = 0; k < length(names); k++)
			txt = txt + names[k] + "\n";

		try { sw__fs_write(SDS_BATCH_IN, txt); } catch (e) { continue; }

		let cmd = SDS_BATCH_BIN + " " + srv + " " + SDS_BATCH_CONC
		          + " --type=" + job["type"] + " < " + SDS_BATCH_IN;
		let r = null;

		try { r = sw_run(cmd, SDS_BATCH_TIMEOUT); } catch (e) { r = null; }

		if (type(r) != "object" || type(r["out"]) != "string")
			continue;

		/* 解析输出并合并（同一域名可能在 v4 组和 v6 组各出现一次） */
		let lines = split(r["out"], "\n");

		for (let li = 0; li < length(lines); li++) {
			let ln = trim(lines[li]);

			if (length(ln) == 0)
				continue;

			let parts = split(ln, "|");

			if (length(parts) < 3)
				continue;

			let d = trim(parts[0]);

			if (length(d) == 0)
				continue;

			let e = out[d];

			if (type(e) != "object")
				e = { domain: d, v4: [], v6: [], server: srv, at: time(), ok: true, error: null };

			let t4 = split("" + parts[1], " ");

			for (let k = 0; k < length(t4); k++) {
				let x = trim(t4[k]);

				if (length(x) == 0)
					continue;

				let n = null;

				try { n = sw__norm_v4(x); } catch (e2) { n = null; }

				if (n != null && index(join(" ", e["v4"]), n) < 0)
					sw__push(e["v4"], n);
			}

			let t6 = split("" + parts[2], " ");

			for (let k = 0; k < length(t6); k++) {
				let x = trim(t6[k]);

				if (length(x) == 0)
					continue;

				let n = null;

				try { n = sw__norm_v6(x); } catch (e2) { n = null; }

				if (n != null && index(join(" ", e["v6"]), n) < 0)
					sw__push(e["v6"], n);
			}

			if ((length(e["v4"]) + length(e["v6"])) == 0)
				continue;

			out[d] = e;
		}
	}

	/*
	 * 恢复 guard。
	 * 必须有兜底：真机出现过「读不到原 mark」导致 guard 停在最后一条线路上，
	 * 之后本机所有 DNS（含 dnsmasq 转发）都从那条线出去，很难察觉。
	 */
	if (switched == true) {
		let back = orig_mark;

		if (back == null)
			back = sds_dns_guard_default_mark(m, conf);

		if (back != null) {
			let rok = null;

			try { rok = sw__nft_dns_guard_switch(conf, back); } catch (e) { rok = null; }

			if (type(rok) != "object" || rok["ok"] != true)
				sw_logx("dns", "warn", "dns_guard 未能恢复原线路 mark（本机解析可能仍走临时线路），可执行 ubus call smartwan reconfigure 复位");
		}
	}

	return out;
}

/* 解析一个域名：依次尝试上游，A 与 AAAA 都要 */
function sds_resolve(domain, conf) {
	let res = { domain: domain, v4: [], v6: [], server: null, at: time(), ok: false, error: null };

	/* 同一轮里同一个域名被 v4/v6 两条订阅策略同时引用：只查一次 DNS */
	if (type(SDS["round_cache"]) == "object" && type(SDS["round_cache"][domain]) == "object") {
		let c = SDS["round_cache"][domain];

		return { domain: c["domain"], v4: c["v4"], v6: c["v6"], server: c["server"],
		         at: c["at"], ok: c["ok"], error: c["error"], stale: c["stale"] };
	}

	let servers = sds_servers_ordered(conf);
	let live = [];

	for (let i = 0; i < length(servers); i++) {
		if (sds_cooling(servers[i]) != true)
			sw__push(live, servers[i]);
	}

	if (length(live) == 0) {
		res["error"] = sprintf("全部上游都在退避中（连续失败 %d 次以上，%d 秒后重试）",
		                       SDS_BAD_LIMIT, SDS_BAD_COOLDOWN);

		return res;
	}

	for (let i = 0; i < length(live); i++) {
		let srv = live[i];
		let a = sds_nslookup(domain, srv, false);
		let b = sds_nslookup(domain, srv, true);

		if (length(a) == 0 && length(b) == 0) {
			sds_bad_mark(srv, false);
			res["error"] = "上游 " + srv + " 没有返回地址";
			continue;
		}

		sds_bad_mark(srv, true);

		res["v4"] = a;
		res["v6"] = b;
		res["server"] = srv;
		res["ok"] = true;
		res["error"] = null;

		break;
	}

	if (res["ok"] != true && res["error"] == null)
		res["error"] = "没有可用的上游 DNS";

	if (res["ok"] == true && type(SDS["round_cache"]) == "object") {
		SDS["round_cache"][domain] = {
			domain: domain, v4: res["v4"], v6: res["v6"], server: res["server"],
			at: res["at"], ok: res["ok"], error: res["error"], stale: res["stale"]
		};
	}

	return res;
}

/* ------------------------------------------------------------------ 故障转移 */
/*
 * 当所有上游在当前线路都解析失败时，自动换线路重试。
 *
 * 原理：nft guard 规则把发往上游 DNS 的 53 端口报文打上线路 mark，
 * 所以「换线路」= 把 guard 规则里的 mark 改成另一条线路的 mark。
 * 这里用 nft 命令直接替换 guard 规则（毫秒级），不需要全量 reconfigure。
 *
 * 线路选择顺序：
 *   ① 上次成功的线路（line_ok）
 *   ② 其余在线线路（按调度顺序）
 *   ③ 每条线路最多试一轮所有上游
 *
 * 整轮预算仍受 SDS_ROUND_BUDGET 限制；超预算立即停止。
 */

/* 拿当前在线线路列表（从模型的 eff.list 里取） */
function sds_online_lines(m) {
	let out = [];

	if (type(m) != "object")
		return out;

	let eff = null;

	try { eff = sw_model_effective(m, null); } catch (e) { eff = null; }

	if (type(eff) != "object" || type(eff["list"]) != "array")
		return out;

	for (let i = 0; i < length(eff["list"]); i++) {
		let l = eff["list"][i];

		if (type(l) != "object")
			continue;

		let mark = l["mark"];
		let name = l["name"];

		if (type(name) != "string" || length(name) == 0)
			continue;

		if (type(mark) != "int" && type(mark) != "double")
			continue;

		sw__push(out, { name: name, mark: int(mark), table: l["table"] });
	}

	return out;
}

/* 把 nft guard 规则的 mark 换成指定值（直接 nft 命令，不全量 reconfigure） */
function sds_switch_guard_mark(mark) {
	let markstr = sw_hexstr(int(mark));
	let head = "meta mark 0x0 meta l4proto { tcp, udp } th dport 53 ";

	/* 先删旧 guard，再加新 guard（同一事务） */
	let cmd = "nft delete rule inet smartwan out handle $(nft -a list chain inet smartwan out | grep sw_dns_guard | head -1 | sed 's/.*handle //') 2>/dev/null; ";

	/* 更稳妥的做法：用 nft -f 原子替换 */
	let conf = sds_conf(null);
	let servers = (SDS.last != null && type(SDS.last["servers"]) == "array")
	              ? SDS.last["servers"] : SDS_DEFAULT_SERVERS;
	let v4 = [], v6 = [];

	for (let i = 0; i < length(servers); i++) {
		let a = servers[i];
		let n = null;

		try { n = sw__norm_v4(a); } catch (e) { n = null; }

		if (n != null) { sw__push(v4, n); continue; }

		try { n = sw__norm_v6(a); } catch (e) { n = null; }

		if (n != null) sw__push(v6, n);
	}

	let lines = [];

	if (length(v4) > 0)
		sw__push(lines, "ip daddr { " + join(", ", v4) + " } " + head
		               + "meta mark set " + markstr + " return comment \"sw_dns_guard\"");

	if (length(v6) > 0)
		sw__push(lines, "ip6 daddr { " + join(", ", v6) + " } " + head
		               + "meta mark set " + markstr + " return comment \"sw_dns_guard\"");

	if (length(lines) == 0)
		return false;

	/* 用 flush + insert 的方式：先删所有带 sw_dns_guard 注释的规则，再插新的 */
	let script = "flush chain inet smartwan out\n";

	/* 不行，flush 会把所有规则都删掉。改用逐条删除 + 插入 */
	/* 最稳妥：读当前 out 链，找到 guard 规则的 handle，删掉，再在链首插入新规则 */
	let r = sw_run("nft -a list chain inet smartwan out", 10);

	if (type(r) != "object" || type(r["out"]) != "string")
		return false;

	let handles = [];
	let rlines = split(r["out"], "\n");

	for (let i = 0; i < length(rlines); i++) {
		if (index(rlines[i], "sw_dns_guard") >= 0) {
			/* 行尾形如 # handle 42 */
			let hi = index(rlines[i], "# handle ");

			if (hi >= 0) {
				let h = trim(substr(rlines[i], hi + 9));

				if (length(h) > 0)
					sw__push(handles, h);
			}
		}
	}

	let del_cmd = "";

	for (let i = 0; i < length(handles); i++)
		del_cmd = del_cmd + "nft delete rule inet smartwan out handle " + handles[i] + "; ";

	let add_cmd = "";

	for (let i = 0; i < length(lines); i++)
		add_cmd = add_cmd + "nft insert rule inet smartwan out " + lines[i] + "; ";

	let full = del_cmd + add_cmd;
	let r2 = sw_run(full, 10);

	return (type(r2) == "object" && r2["code"] == 0);
}

/*
 * 带故障转移的解析：先按当前线路试所有上游，全失败则换线路再试。
 * t0 是整轮开始时间，用于预算控制。
 */
function sds_resolve_failover(domain, conf, m, t0) {
	let res = sds_resolve(domain, conf);

	if (res["ok"] == true)
		return res;

	/* 预算已用完就不再换线路了 */
	if ((time() - t0) >= SDS_ROUND_BUDGET)
		return res;

	let lines = sds_online_lines(m);

	if (length(lines) <= 1)
		return res;

	/* 构造尝试顺序：上次成功的线路优先，其余按调度顺序 */
	let order = [];
	let cur_line = (type(conf["line"]) == "string") ? conf["line"] : "auto";

	/* 找到当前 guard 用的线路 */
	let cur_name = null;

	if (cur_line != "auto" && cur_line != "none") {
		cur_name = cur_line;
	}
	else if (SDS.line_ok != null) {
		cur_name = SDS.line_ok;
	}
	else if (length(lines) > 0) {
		cur_name = lines[0]["name"];
	}

	/* 上次成功的线路排第一 */
	if (SDS.line_ok != null) {
		for (let i = 0; i < length(lines); i++) {
			if (lines[i]["name"] == SDS.line_ok && lines[i]["name"] != cur_name) {
				sw__push(order, lines[i]);
				break;
			}
		}
	}

	/* 其余线路（跳过当前线路） */
	for (let i = 0; i < length(lines); i++) {
		if (lines[i]["name"] != cur_name) {
			let dup = false;

			for (let j = 0; j < length(order); j++)
				if (order[j]["name"] == lines[i]["name"])
					dup = true;

			if (!dup)
				sw__push(order, lines[i]);
		}
	}

	for (let i = 0; i < length(order); i++) {
		if ((time() - t0) >= SDS_ROUND_BUDGET)
			break;

		let ln = order[i];

		sw_logx("dns", "info", sprintf("自建解析故障转移：%s 在当前线路全部失败，尝试线路 %s（mark %s）",
		                       domain, ln["name"], sw_hexstr(ln["mark"])));

		if (sds_switch_guard_mark(ln["mark"]) != true) {
			sw_logx("dns", "warn", sprintf("自建解析故障转移：切换 guard 到线路 %s 失败", ln["name"]));
			continue;
		}

		/* 换线路后重置上游退避（不同线路可能通不同的上游） */
		let saved_bad = SDS.bad;
		let saved_bad_at = SDS.bad_at;

		SDS.bad = {};
		SDS.bad_at = {};

		let r2 = sds_resolve(domain, conf);

		/* 恢复退避状态（只保留新线路的结果） */
		if (r2["ok"] == true) {
			SDS.line_ok = ln["name"];
			SDS.line_bad[ln["name"]] = 0;

			sw_logx("dns", "notice", sprintf("自建解析故障转移成功：%s → 线路 %s，上游 %s",
			                       domain, ln["name"], (r2["server"] != null) ? r2["server"] : "?"));

			return r2;
		}

		/* 这条线路也失败了，恢复原来的退避状态 */
		SDS.bad = saved_bad;
		SDS.bad_at = saved_bad_at;

		let bc = (type(SDS.line_bad[ln["name"]]) == "int") ? SDS.line_bad[ln["name"]] : 0;

		SDS.line_bad[ln["name"]] = bc + 1;
	}

	/* 所有线路都失败了，恢复原来的 guard mark */
	if (cur_name != null) {
		for (let i = 0; i < length(lines); i++) {
			if (lines[i]["name"] == cur_name) {
				sds_switch_guard_mark(lines[i]["mark"]);
				break;
			}
		}
	}

	return res;
}

/*
 * 过滤掉不能作为分流目标的地址：
 *   - FakeIP 段（代理伪造的地址）
 *   - 私网 / 回环 / 链路本地 / 保留段
 * 只保留公网地址（含 CGNAT，运营商大内网也确实是可路由的真实目标）。
 */
function sds_filter_addrs(addrs, want6, m) {
	let out = [];
	let fakes = [];

	if (m != null && type(m.settings) == "object" && type(m.settings["fakeip_cidrs"]) == "array")
		fakes = m.settings["fakeip_cidrs"];

	for (let i = 0; i < length(addrs); i++) {
		let ip = addrs[i];
		let skip = false;

		for (let k = 0; k < length(fakes); k++) {
			if (sds_in_cidr(fakes[k], ip) == true) {
				skip = true;
				break;
			}
		}

		if (skip)
			continue;

		let pub = false;

		try { pub = (want6 ? (sw__v6_class(ip) == "public") : sw__is_public_ip(ip)); }
		catch (e) { pub = false; }

		if (pub == true)
			sw__push(out, ip);
	}

	return out;
}

/* 需要解析的域名：策略 dst_domain；mode=own 时加上线路探测目标里的域名 */
function sds_targets(m, conf) {
	let out = [];
	let seen = {};
	let plain = {};

	let policies = [];

	try { policies = sw_model_policy_targets(m); } catch (e) { policies = []; }

	for (let i = 0; i < length(policies); i++) {
		let p = policies[i];

		if (type(p) != "object")
			continue;

		let raw = p["domain"];

		if (type(raw) == "string")
			raw = [ raw ];

		if (type(raw) != "array")
			continue;

		let base = sdf_set_base(p["name"]);
		let agg = sw_bool(p["agg_only"]);

		for (let k = 0; k < length(raw); k++) {
			let d = (type(raw[k]) == "string") ? trim(lc(raw[k])) : "";

			if (length(d) == 0)
				continue;

			/* 同一域名可能同时出现在用户策略与订阅策略里：按「集合 + 域名」去重，
			 * 两个集合都要拿到解析结果（以前只按域名去重，后一个集合会永远空着）。 */
			let dk = base + "|" + d;

			if (seen[dk] != null)
				continue;

			seen[dk] = true;
			plain[d] = true;
			sw__push(out, { domain: d, base: base, policy: p["name"], agg_only: agg });
		}
	}

	/* 线路探测目标里的域名始终加入自建解析列表（不限 mode=own），
	 * 这样探测器可以优先使用插件自己解析出的真实 IP，而不依赖可能被代理污染的 dnsmasq。 */
	{
		let ifaces = (m != null && type(m.ifaces) == "array") ? m.ifaces : [];

		for (let i = 0; i < length(ifaces); i++) {
			let f = ifaces[i];

			if (type(f) != "object")
				continue;

			let track = f["track"];

			if (type(track) != "array")
				continue;

			for (let k = 0; k < length(track); k++) {
				let d = (type(track[k]) == "string") ? trim(lc(track[k])) : "";

				if (length(d) == 0 || plain[d] == true)
					continue;

				/* 只处理域名探测目标，字面 IP 不需要解析 */
				if (sdf_is_ip_literal(d))
					continue;

				plain[d] = true;
				sw__push(out, { domain: d, base: null, policy: null });
			}
		}
	}

	return out;
}

function sdf_is_ip_literal(s) {
	let v = null;

	try { v = sw__norm_v4(s); } catch (e) { v = null; }
	if (v != null) return true;

	try { v = sw__norm_v6(s); } catch (e) { v = null; }

	return (v != null);
}

/* 把解析结果写进策略集合（先 flush 再批量加，保证不残留过期地址） */
function sds_write_sets(m, results, conf) {
	let out = { sets: 0, elements: 0, errors: [], bases: {} };
	let bybase = {};

	/*
	 * 聚合集合里除了 DNS 解析出的地址，还要包含策略自带的**字面 IP**
	 * （订阅策略的 dst4/dst6 不再内联进 nft 规则，改由集合承载）。
	 * 这里先从模型取「集合基名 → 字面 IP」，写入时合并进去，
	 * 否则 sw__nft_set_replace 的 flush 会把它们冲掉。
	 */
	let litmap = {};

	try {
		let pols = sw_model_policy_targets(m);

		for (let i = 0; i < length(pols); i++) {
			let p = pols[i];

			if (type(p) != "object" || !sw_bool(p["agg_only"]))
				continue;

			let base = sdf_set_base(p["name"]);
			let l4 = (type(p["dst4"]) == "array") ? p["dst4"] : [];
			let l6 = (type(p["dst6"]) == "array") ? p["dst6"] : [];

			if ((length(l4) + length(l6)) == 0)
				continue;

			if (type(litmap[base]) != "object")
				litmap[base] = { v4: [], v6: [] };

			for (let k = 0; k < length(l4); k++)
				sw__push(litmap[base]["v4"], l4[k]);

			for (let k = 0; k < length(l6); k++)
				sw__push(litmap[base]["v6"], l6[k]);
		}
	}
	catch (e) { litmap = {}; }

	for (let i = 0; i < length(results); i++) {
		let r = results[i];

		if (type(r) != "object" || r["base"] == null)
			continue;

		let b = bybase[r["base"]];

		if (b == null) {
			b = { v4: [], v6: [] };
			bybase[r["base"]] = b;
		}

		let v4 = sds_filter_addrs(r["v4"], false, m);
		let v6 = sds_filter_addrs(r["v6"], true, m);

		if (length(v4) > conf["max_ips"]) v4 = sds_head(v4, conf["max_ips"]);
		if (length(v6) > conf["max_ips"]) v6 = sds_head(v6, conf["max_ips"]);

		for (let k = 0; k < length(v4); k++) sw__push(b["v4"], v4[k]);
		for (let k = 0; k < length(v6); k++) sw__push(b["v6"], v6[k]);

		r["used_v4"] = v4;
		r["used_v6"] = v6;
	}

	/* 把字面 IP 并进聚合集合（去重；顺序保持「解析结果在前、字面 IP 在后」） */
	for (let base in bybase) {
		let lit = litmap[base];

		if (type(lit) != "object")
			continue;

		let b = bybase[base];

		for (let fi = 0; fi < 2; fi++) {
			let key = (fi == 0) ? "v4" : "v6";
			let lit_arr = (type(lit[key]) == "array") ? lit[key] : [];
			let cur = b[key];
			let seen = {};

			for (let k = 0; k < length(cur); k++)
				seen["" + cur[k]] = true;

			for (let k = 0; k < length(lit_arr); k++) {
				let a = lit_arr[k];

				if (type(a) != "string" || seen[a] == true)
					continue;

				seen[a] = true;
				sw__push(cur, a);
			}
		}
	}

	for (let base in bybase) {
		let b = bybase[base];
		let names = [ [ base + "_v4", b["v4"] ], [ base + "_v6", b["v6"] ] ];

		for (let i = 0; i < length(names); i++) {
			let setname = names[i][0];
			let addrs = names[i][1];

			if (type(sw__nft_set_exists) != "function")
				break;

			if (sw__nft_set_exists(setname) != true)
				continue;

			let r = sw__nft_set_replace(setname, addrs);

			if (type(r) == "object" && r["ok"] == true) {
				out["sets"] = out["sets"] + 1;
				out["elements"] = out["elements"] + length(addrs);

				/* 同时把「聚合后的最终内容」记下来，供表重建后恢复 */
				if (i == 0)
					out["bases"][base] = { v4: addrs, v6: [] };
				else
					out["bases"][base]["v6"] = addrs;
			}
			else {
				sw__push(out["errors"], "写入集合 " + setname + " 失败："
				                          + ((type(r) == "object") ? r["error"] : "未知错误"));
			}
		}
	}

	/* 逐域名独立集合（供 nft 逐域名计数器）。
	 * 订阅策略（agg_only）不建逐域名集合：nft 只引用聚合集合，少 2×域名数 个 set。 */
	for (let i = 0; i < length(results); i++) {
		let r = results[i];

		if (type(r) != "object" || r["base"] == null)
			continue;

		if (r["agg_only"] == true)
			continue;

		let dsuf = sw__nft_domain_suffix(r["domain"]);
		let v4 = (type(r["used_v4"]) == "array") ? r["used_v4"] : [];
		let v6 = (type(r["used_v6"]) == "array") ? r["used_v6"] : [];
		let dnames = [ [ r["base"] + "_" + dsuf + "_v4", v4 ],
		               [ r["base"] + "_" + dsuf + "_v6", v6 ] ];

		for (let j = 0; j < length(dnames); j++) {
			let setname = dnames[j][0];
			let addrs = dnames[j][1];

			if (type(sw__nft_set_exists) != "function")
				break;

			if (sw__nft_set_exists(setname) != true)
				continue;

			sw__nft_set_replace(setname, addrs);
		}
	}

	return out;
}

/*
 * 从上次解析缓存恢复集合元素（表重建后立即调用）。
 *
 * 为什么需要：
 *   reconfigure 是「重建整张 nft 表」—— ruleset 里的集合是空的，元素完全靠
 *   DNS 解析事后写入。80+ 个域名的场景下，重新解析要 8~10 轮、每轮 30 秒续跑，
 *   也就是重建后最长 5 分钟里，订阅出口策略对「域名类服务器」完全不生效。
 *   有了 bases 缓存，重建后一次 nft 调用就能把元素补回去（毫秒级）。
 */
function sds_restore_sets() {
	let doc = sw_dns_self_status();

	if (type(doc) != "object")
		return 0;

	let bases = doc["bases"];

	if (type(bases) != "object")
		return 0;

	let n = 0;

	for (let base in bases) {
		let b = bases[base];

		if (type(b) != "object")
			continue;

		if (type(sw__nft_set_exists) != "function")
			break;

		if (sw__nft_set_exists(base + "_v4") == true) {
			sw__nft_set_replace(base + "_v4", (type(b["v4"]) == "array") ? b["v4"] : []);
			n++;
		}

		if (sw__nft_set_exists(base + "_v6") == true) {
			sw__nft_set_replace(base + "_v6", (type(b["v6"]) == "array") ? b["v6"] : []);
			n++;
		}
	}

	if (n > 0)
		sw_logx("dns", "debug", sprintf("表重建后从缓存恢复 %d 个集合的元素", n));

	return n;
}

/* 上一次解析成功的记录（用来在本轮失败时沿用地址） */
function sds_prev_domain(domain) {
	if (SDS.last == null || type(SDS.last) != "object")
		return null;

	let d = SDS.last["domains"];

	if (type(d) != "object")
		return null;

	let e = d[domain];

	return (type(e) == "object") ? e : null;
}

function sds_cache_write(doc) {
	try {
		let dir = "/var/run";

		sw__fs_write(SDS_CACHE_PATH, sprintf("%J", doc));
	} catch (e) { }
}

function sw_dns_self_status() {
	if (SDS.last != null)
		return SDS.last;

	let doc = null;

	try { doc = sw_read_json(SDS_CACHE_PATH); } catch (e) { doc = null; }

	if (type(doc) == "object") {
		SDS.last = doc;
		return doc;
	}

	return { at: 0, mode: "off", domains: {}, sets: 0, elements: 0, errors: [] };
}

function sw_dns_self_clear() {
	SDS.at = 0;
	SDS.last = null;
	SDS.last_sig = null;
}

/*
 * 主入口：解析全部策略域名并写集合。
 * opts.force = true 时忽略刷新周期（手动「立即解析」/配置变更时）。
 */
/*
 * 重入保护。
 *
 * 预算去掉后一轮解析可能要跑几十秒（域名极多、或上游很慢），而心跳每 30 秒
 * 就会调一次 —— 没有这层保护就会叠加多轮并发解析，抢 CPU、互相覆盖 SDS 状态。
 * 实现方式：导出的 sw_dns_self_refresh 只做壳，真正的逻辑在 sds_refresh_impl，
 * 用 SDS.busy 保证同一时刻只有一轮。
 */
function sw_dns_self_refresh(m, opts) {
	if (SDS.busy == true) {
		return { ok: true, skipped: true, busy: true,
		         reason: "上一轮自建解析还在进行中，本次跳过",
		         domains: [], sets: 0, elements: 0, errors: [] };
	}

	SDS.busy = true;

	let r = null;

	try {
		r = sds_refresh_impl(m, opts);
	}
	catch (e) {
		SDS.busy = false;
		try { sw_logx("dns", "err", "自建解析异常：" + ("" + e)); } catch (e2) { }
		return { ok: false, skipped: false, domains: [], sets: 0, elements: 0, errors: [ "" + e ] };
	}

	SDS.busy = false;

	return r;
}

function sds_refresh_impl(m, opts) {
	let o = (type(opts) == "object") ? opts : {};
	let conf = sds_conf(m);
	let res = { ok: true, skipped: false, reason: null, domains: [], sets: 0, elements: 0, errors: [] };

	if (conf["enabled"] != true) {
		res["skipped"] = true;
		res["reason"] = "settings.dns.mode=off，未启用自建解析";
		return res;
	}

	/* 第一次刷新前先把上次结果读回内存，否则重启后「沿用上次结果」没有依据 */
	if (SDS.last == null) {
		try { sw_dns_self_status(); } catch (e) { }
	}

	let targets = sds_targets(m, conf);

	if (length(targets) == 0) {
		res["skipped"] = true;
		res["reason"] = "没有需要解析的域名";
		return res;
	}

	let now = time();

	/*
	 * 上一轮超预算 = 还有域名没轮到解析。这时不能等满 refresh（默认 300 秒），
	 * 否则 80+ 个域名的订阅场景要几十分钟才能解析完。
	 * 用一个较短的「续跑间隔」，几轮就能把整圈走完。
	 */
	let pending = (SDS_CURSOR > 0);
	let wait = pending ? 30 : conf["refresh"];

	if (o["force"] != true && SDS.at > 0 && (now - SDS.at) < wait) {
		res["skipped"] = true;
		res["reason"] = pending
			? ("上一轮还有域名未解析，等 " + wait + " 秒续跑（已解析到第 " + SDS_CURSOR + " 个）")
			: ("未到刷新周期（" + conf["refresh"] + " 秒）");
		res["sets"] = (SDS.last != null) ? SDS.last["sets"] : 0;
		res["pending"] = pending;
		return res;
	}

	let results = [];
	let v4n = 0, v6n = 0;
	let t0 = time();
	let over_budget = false;
	let stale_n = 0;

	/* 同一轮里 v4/v6 订阅策略会引用同一批域名：只查一次 */
	SDS.round_cache = {};

	/*
	 * 按轮转顺序遍历：从上次断点开始，绕回到开头。
	 * 超预算后**立即停止尝试**，但 results 仍然补齐（用 stale 沿用或空结果），
	 * 这样 sds_write_sets 拿到的集合不会因为轮转而丢域名。
	 */
	/*
	 * 先批量并发解析整批：80+ 个域名大约 3~5 秒一次拿完，
	 * 只有「批量也没拿到」的少数域名才落到下面的逐个重试（多上游 + 换线路）。
	 */
	let batch = {};

	try {
		let names = [];

		for (let bi = 0; bi < length(targets); bi++)
			sw__push(names, targets[bi]["domain"]);

		batch = sds_batch_resolve(names, conf, m);
	}
	catch (e) { batch = {}; }

	let batch_n = 0;

	for (let bd in batch)
		batch_n = batch_n + 1;

	if (batch_n > 0)
		sw_logx("dns", "debug", sprintf("批量并发解析：%d/%d 个域名拿到地址", batch_n, length(targets)));

	let n_tgt = length(targets);
	let cursor0 = (n_tgt > 0 && SDS_CURSOR >= 0 && SDS_CURSOR < n_tgt) ? SDS_CURSOR : 0;
	let retry_n = 0;

	for (let oi = 0; oi < n_tgt; oi++) {
		let i = (cursor0 + oi) % n_tgt;
		let t = targets[i];
		let r = null;
		let got = (type(batch[t["domain"]]) == "object") ? batch[t["domain"]] : null;

		if (got != null) {
			/* 批量已拿到：直接采用，不占逐个重试的预算 */
			r = { domain: t["domain"], v4: got["v4"], v6: got["v6"], server: got["server"],
			      at: got["at"], ok: true, error: null };
		}
		else if (over_budget == true) {
			r = { domain: t["domain"], v4: [], v6: [], server: null, at: time(), ok: false,
			      error: "本轮解析预算（" + SDS_ROUND_BUDGET + " 秒）已用完，下次轮到时继续" };
		}
		else if (retry_n < SDS_RETRY_BUDGET) {
			retry_n = retry_n + 1;
			r = sds_resolve_failover(t["domain"], conf, m, t0);

			if ((time() - t0) >= SDS_ROUND_BUDGET) {
				over_budget = true;

				/* 下一轮从这里继续（跳过当前这个，它已经尝试过了） */
				SDS_CURSOR = (i + 1) % n_tgt;
			}
		}
		else {
			/* 超出重试额度：本轮判失败，下轮批量会再试一次 */
			r = { domain: t["domain"], v4: [], v6: [], server: null, at: time(), ok: false,
			      error: "批量未拿到，且超出本轮逐个重试额度（" + SDS_RETRY_BUDGET + " 个）" };
		}

		r["base"] = t["base"];
		r["policy"] = t["policy"];
		r["agg_only"] = (t["agg_only"] == true);

		/* 本轮失败时不要清空集合：沿用上次解析到的地址，否则上游抖动一下就会
		   把集合清空、域名策略瞬间失效（线路照旧，但分流目标丢了）。 */
		if (r["ok"] != true) {
			let prev = sds_prev_domain(t["domain"]);

			/* 注意：沿用上次结果的条目本身 ok=false（只带 stale=true），
			   这里必须把 stale 也算作可用，否则上游持续不通时第二轮会把集合清空。 */
			if (type(prev) == "object" && (prev["ok"] == true || prev["stale"] == true)
			    && (length(prev["v4"]) + length(prev["v6"])) > 0) {
				r["v4"] = prev["v4"];
				r["v6"] = prev["v6"];
				r["server"] = prev["server"];
				r["stale"] = true;

				stale_n = stale_n + 1;
			}
		}

		if (r["ok"] != true) {
			if (r["stale"] == true) {
				sw_logx("dns", "warn", sprintf("自建解析失败，沿用上次结果：%s（上游 %s）%s",
				                      t["domain"], join(",", conf["servers"]),
				                      (r["error"] != null) ? "：" + r["error"] : ""));
			}
			else {
				sw_logx("dns", "warn", sprintf("自建解析失败：%s（上游 %s）%s",
				                      t["domain"], join(",", conf["servers"]),
				                      (r["error"] != null) ? "：" + r["error"] : ""));
			}

			sw__push(res["errors"], t["domain"] + "：" + ((r["error"] != null) ? r["error"] : "失败"));
		}

		v4n = v4n + length(r["v4"]);
		v6n = v6n + length(r["v6"]);

		sw__push(results, r);
	}

	/* 整圈都在预算内走完 → 下轮从头开始 */
	if (over_budget != true)
		SDS_CURSOR = 0;

	res["stale"] = stale_n;
	res["over_budget"] = over_budget;
	res["cursor"] = SDS_CURSOR;

	let w = sds_write_sets(m, results, conf);

	SDS.round_cache = null;

	res["sets"] = w["sets"];
	res["elements"] = w["elements"];

	for (let i = 0; i < length(w["errors"]); i++)
		sw__push(res["errors"], w["errors"][i]);

	let domains_doc = {};

	for (let i = 0; i < length(results); i++) {
		let r = results[i];

		let prev = sds_prev_domain(r["domain"]);

		domains_doc[r["domain"]] = {
			v4: (type(r["used_v4"]) == "array") ? r["used_v4"] : r["v4"],
			v6: (type(r["used_v6"]) == "array") ? r["used_v6"] : r["v6"],
			server: r["server"],
			at: (r["stale"] == true && type(prev) == "object") ? prev["at"] : r["at"],
			ok: r["ok"],
			error: r["error"],
			stale: (r["stale"] == true),
			policy: r["policy"],
			base: r["base"]
		};

		sw__push(res["domains"], { domain: r["domain"], v4: domains_doc[r["domain"]]["v4"],
		                          v6: domains_doc[r["domain"]]["v6"], ok: r["ok"],
		                          server: r["server"], policy: r["policy"] });
	}

	SDS.at = now;

	let doc = {
		at: now,
		mode: conf["mode"],
		ttl: conf["ttl"],
		refresh: conf["refresh"],
		servers: conf["servers"],
		line: conf["line"],
		domains: domains_doc,
		bases: (type(w["bases"]) == "object") ? w["bases"] : {},
		sets: res["sets"],
		elements: res["elements"],
		stale: stale_n,
		over_budget: over_budget,
		errors: res["errors"]
	};

	SDS.last = doc;
	sds_cache_write(doc);

	if (length(res["errors"]) > 0)
		res["ok"] = false;

	let extra = "";

	if (stale_n > 0)
		extra = extra + sprintf("，%d 个域名沿用上次结果", stale_n);

	if (over_budget == true)
		extra = extra + "（本轮超出 " + SDS_ROUND_BUDGET + " 秒预算，其余域名下次再解析）";

	sw_logx("dns", (res["ok"] == true) ? "notice" : "warn",
	        sprintf("自建解析完成（%s）：%d 个域名，v4 %d 个地址 / v6 %d 个地址，写入 %d 个集合（%d 个元素），上游 %s%s",
	                conf["mode"], length(results), v4n, v6n, res["sets"], res["elements"],
	                join(",", conf["servers"]), extra));

	return res;
}
