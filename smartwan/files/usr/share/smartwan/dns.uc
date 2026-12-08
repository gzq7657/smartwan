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
		sw_log('warn', 'dnsmasq 不支持 nftset（需要 dnsmasq-full），域名分流策略已禁用');
	}
	return supported;
}

// ---------------------------------------------------------------------------
// 模型 → 期望的 ipset 段
// ---------------------------------------------------------------------------

// 返回 [{ sec, base, domains:[...] }]，按策略顺序；同一策略内域名去重排序
function sdf_desired(m) {
	let out = [];
	let policies = (m != null && type(m.policies) == 'array') ? m.policies : [];
	let seen = {};

	for (let i = 0; i < length(policies); i++) {
		let p = policies[i];
		if (type(p) != 'object') continue;
		if (!sw_bool(p.enabled)) continue;

		let raw = p.dst_domain;
		if (type(raw) == 'string') raw = [ raw ];
		if (type(raw) != 'array' || length(raw) == 0) continue;

		let base = sdf_set_base(p.name);
		if (seen[base] != null) {
			sw_log('warn', '策略 ' + p.name + ' 的域名集合名与其他策略冲突（' + base + '），已跳过');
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
				sw_log('warn', '策略 ' + p.name + ' 的域名非法，已忽略: ' + d);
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
		sw_log('err', '执行失败: uci -q ' + args);
		return false;
	}
	if (sdf_is_num(r.code) && r.code != 0) {
		let out = (type(r.out) == 'string') ? trim(r.out) : '';
		sw_log('err', 'uci 返回非零（' + r.code + '）: uci -q ' + args + ' ' + out);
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
		sw_log('warn', '未找到 ' + SDF_DHCP_INIT + '，跳过 dnsmasq reload');
		return false;
	}
	let r = null;
	try { r = sw_run(SDF_DHCP_INIT + ' reload', 30); } catch (e) { r = null; }
	if (type(r) != 'object') {
		sw_log('warn', 'dnsmasq reload 执行失败（' + reason + '）');
		return false;
	}
	if (sdf_is_num(r.code) && r.code != 0) {
		sw_log('warn', 'dnsmasq reload 返回 ' + r.code + '（' + reason + '）');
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
		sw_log('err', 'sw_dns_sync: 写入 uci 失败，已回滚为不 reload');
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
	sw_log('notice', '域名分流已更新：' + n + ' 条策略，nftset 集合 ' + (n * (ipv6 ? 2 : 1)) + ' 个');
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
	sw_log('notice', '已清除域名分流配置（' + length(ours) + ' 个 ipset 段）');
	sdf_reload_dnsmasq('清除域名分流配置');
	return out;
}
