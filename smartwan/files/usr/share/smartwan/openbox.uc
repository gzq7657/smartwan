// SPDX-License-Identifier: GPL-2.0-or-later
//
// openbox.uc —— smartwan 的 Open-Box 订阅发现与「订阅出口」策略
//
// 需求（v3）：
//   1) 定时读取 Open-Box 的全部订阅，默认 4 小时（可配），以及每个订阅内的
//      所有服务器地址（server 可能是域名，也可能是 IPv4/IPv6）；
//   2) 为每个订阅自动生成策略路由，策略的显示名 = 订阅名；
//   3) 每个订阅的出口线路默认取「非兜底线路」，并按地址族分别设置 IPv4/IPv6
//      出口，用户可在 LuCI「订阅出口」页修改。
//
// 为什么直接读配置文件，而不是查 SQLite / 调面板 API：
//   Open-Box 每次部署都会生成两份可直接读取的运行配置：
//     /opt/open-box/etc/config.json      sing-box 配置（outbounds[].server）
//     /opt/open-box/etc/mihomo.yaml      mihomo 配置（proxies[].server）
//   节点 tag 的约定是「订阅名 | 节点名」，因此订阅归属无需访问它的私有数据库
//   或面板密码，也不会因为 Open-Box 升级 / 面板重启而失效。
//   本模块只读这两个文件，绝不修改 /opt/open-box 下的任何内容。
//
// 导出：
//   sw_ob_conf()                 归一化后的 config openbox 设置
//   sw_ob_read_state()           读运行态 /var/run/smartwan/openbox.json
//   sw_ob_sync(m, opts)          立即读一次 Open-Box 配置并写运行态
//   sw_ob_tick()                 周期检查（到点 / 文件变化才真正 sync）
//   sw_ob_status()               给 ubus / LuCI 的只读摘要（含 UCI 覆盖值）
//   sw_ob_default_line(fam)      取默认「非兜底线路」（无状态版，供 UI 预览）
//   sw_ob_write_state(state)     原子写运行态（内部使用，导出便于测试/诊断）

/* ------------------------------------------------------------------ 常量 */

const SBO_STATE_PATH = "/var/run/smartwan/openbox.json";
const SBO_DEFAULT_CONFIG = "/opt/open-box/etc/config.json";
const SBO_DEFAULT_YAML = "/opt/open-box/etc/mihomo.yaml";
const SBO_MAX_DOMAINS = 256;             /* 单订阅最多保留多少个唯一域名 */
/*
 * 单订阅单地址族最多保留多少个地址。
 *
 * 真机数据（CF-All 订阅）：181 个节点 → 22 个域名 + 132 个唯一字面 IPv4。
 * 原来的 64 会把 2/3 的地址直接丢掉，而这些地址对应的节点出站就不会被策略覆盖。
 * nft 集合放几百个元素没有性能压力（真正受限制的是 ip rule 的 32 条，由 route.uc 管），
 * 所以这里放宽到 256。
 */
const SBO_MAX_ADDRS = 256;

/* 进程内的小状态：错误日志节流（Open-Box 未安装时不要每 5 分钟刷一次日志） */
let SBO = { err_at: 0, err_msg: null };

/* 这些 outbound 是内核自身的控制/策略组，不是可选的代理服务器 */
const SBO_SKIP_TYPES = [ "direct", "block", "dns", "selector", "urltest",
                         "loadbalance", "group", "endpoint", "reject", "tun" ];

/* ------------------------------------------------------------------ 小工具 */

function sbo_is_num(v) {
	return (type(v) == "int") || (type(v) == "double");
}

function sbo_trim(v) {
	return sw__trim((type(v) == "string") ? v : "");
}

function sbo_lc(v) {
	return sw__lc(sbo_trim(v));
}

/* 字符串是否在数组里（不区分大小写由调用方先 lc） */
function sbo_in_list(list, v) {
	if (type(list) != "array")
		return false;

	for (let i = 0; i < length(list); i++)
		if (list[i] == v)
			return true;

	return false;
}

/* 去掉字符串两端的单/双引号 */
function sbo_unquote(s) {
	let t = sbo_trim(s);
	let n = length(t);

	if (n >= 2) {
		let a = substr(t, 0, 1);
		let b = substr(t, n - 1, 1);

		if ((a == "'" && b == "'") || (a == "\"" && b == "\""))
			return substr(t, 1, n - 2);
	}

	return t;
}

/*
 * 配置文件哈希（md5）。读不到返回 "-"。
 * 哈希值与上次读取的不一致（或没有哈希记录）就重新读订阅配置，
 * 不再按固定周期读（interval 已删除）。
 */
function sbo_file_sig(path) {
	let r = null;

	try { r = sw_run("md5sum " + path + " 2>/dev/null", 10); } catch (e) { r = null; }

	if (type(r) != "object" || r["code"] != 0 || type(r["out"]) != "string")
		return "-";

	let out = sbo_trim(r["out"]);

	if (length(out) == 0)
		return "-";

	let parts = split(out, " ");

	return (length(parts) > 0) ? parts[0] : "-";
}

/* ------------------------------------------------------------------ 配置 */

/*
 * config openbox 'openbox'
 *   enabled      总开关（默认 1：默认启用订阅出口）
 *   config       sing-box 运行配置路径
 *   yaml         mihomo 运行配置路径
 *   auto_policy  是否自动生成订阅策略（默认 1）
 */
function sw_ob_conf() {
	let out = {
		enabled: true,
		config: SBO_DEFAULT_CONFIG,
		yaml: SBO_DEFAULT_YAML,
		auto_policy: true
	};

	let cur = null;

	try { cur = sw__uci_mod.cursor(); } catch (e) { cur = null; }

	if (cur == null)
		return out;

	let s = null;

	try { s = sw__uci_sec(cur, "openbox", "openbox"); } catch (e) { s = null; }

	if (type(s) != "object")
		return out;

	out["enabled"] = sw__uci_bool(s, "enabled", true);
	out["auto_policy"] = sw__uci_bool(s, "auto_policy", true);

	let cfg = sbo_trim(sw__uci_str(s, "config", ""));

	if (length(cfg) > 0)
		out["config"] = cfg;

	let yml = sbo_trim(sw__uci_str(s, "yaml", ""));

	if (length(yml) > 0)
		out["yaml"] = yml;

	return out;
}

/* ------------------------------------------------------------------ 订阅 key */

/* ASCII 字母数字 -> 小写；其余折叠为单个 "_"，最长 24 字符 */
function sbo_slug(name) {
	let raw = (type(name) == "string") ? name : "";
	let out = "";
	let prev_us = false;

	for (let i = 0; i < length(raw); i++) {
		let c = sw__lc(substr(raw, i, 1));

		if (sw__cs_alnum[c]) {
			out = out + c;
			prev_us = false;
		}
		else if (!prev_us) {
			out = out + "_";
			prev_us = true;
		}

		if (length(out) >= 24)
			break;
	}

	while (length(out) > 0 && substr(out, length(out) - 1, 1) == "_")
		out = substr(out, 0, length(out) - 1);

	while (length(out) > 0 && substr(out, 0, 1) == "_")
		out = substr(out, 1);

	if (length(out) == 0)
		out = "sub";

	return out;
}

/*
 * 稳定短哈希（4 位十六进制）。用 JSON 转义后的字符串做输入，
 * 这样中文/空格/emoji 都能变成稳定的 ASCII 字节序列，不需要 ord()。
 */
function sbo_hash(name) {
	let js = sprintf("%J", (type(name) == "string") ? name : "");
	let alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-. |:/\\\"{}[],";
	let h = 5381;

	for (let i = 0; i < length(js); i++) {
		let c = substr(js, i, 1);
		let v = index(alphabet, c);

		if (v < 0)
			v = 63;

		h = (h * 33 + v) % 65521;
	}

	return sprintf("%04x", h);
}

/* 订阅名 -> 稳定 key（用于运行态、策略名与 UCI 段名） */
function sw_ob_key(name) {
	return sbo_slug(name) + "_" + sbo_hash(name);
}

/* 策略名：nft 集合 / 计数器使用；显示名见 policy.label = 订阅名 */
function sw_ob_policy_name(key, fam) {
	return "ob_" + key + "_" + fam;
}

/* ------------------------------------------------------------------ 运行态 */

function sw_ob_read_state() {
	let doc = null;

	try { doc = sw_read_json(SBO_STATE_PATH); } catch (e) { doc = null; }

	if (type(doc) != "object")
		return null;

	if (type(doc["subscriptions"]) != "array")
		doc["subscriptions"] = [];

	return doc;
}

function sw_ob_write_state(state) {
	if (type(state) != "object")
		return false;

	return sw_write_json(SBO_STATE_PATH, state);
}

/* ------------------------------------------------------------------ 地址归一化 */

/* 去掉 [v6] 的括号、IPv4:port 的端口后缀 */
function sbo_strip_host(raw) {
	let s = sbo_unquote(raw);

	if (length(s) == 0)
		return "";

	if (substr(s, 0, 1) == "[" && substr(s, length(s) - 1, 1) == "]")
		s = substr(s, 1, length(s) - 2);

	/* 只有一个冒号且尾部是 1..5 位数字 -> IPv4:port（IPv6 有多个冒号，不截） */
	let colons = 0;
	let colon_at = -1;

	for (let i = 0; i < length(s); i++) {
		if (substr(s, i, 1) == ":") {
			colons++;
			colon_at = i;
		}
	}

	if (colons == 1 && colon_at > 0) {
		let tail = substr(s, colon_at + 1);
		let digits = length(tail) > 0 && length(tail) <= 5;

		for (let i = 0; i < length(tail); i++)
			if (index("0123456789", substr(tail, i, 1)) < 0)
				digits = false;

		if (digits)
			s = substr(s, 0, colon_at);
	}

	return s;
}

/*
 * server -> { kind: "v4"|"v6"|"domain", value } | { skip: true, reason }
 * 私网 / 回环 / 链路本地地址不作为选路目标（本地服务器不需要走 WAN）。
 */
function sw__ob_server(raw) {
	let host = sbo_strip_host(raw);

	if (length(host) == 0 || host == "*" || host == "0.0.0.0" || host == "::")
		return { skip: true, reason: "空地址或通配地址" };

	let ip = null;

	try { ip = sw__norm_v4(host); } catch (e) { ip = null; }

	if (ip != null) {
		let pub = false;

		try { pub = sw__is_public_ip(ip); } catch (e) { pub = false; }

		if (pub != true)
			return { skip: true, reason: "非公网 IPv4" };

		return { kind: "v4", value: ip };
	}

	try { ip = sw__norm_v6(host); } catch (e) { ip = null; }

	if (ip != null) {
		let cls = null;

		try { cls = sw__v6_class(ip); } catch (e) { cls = null; }

		if (cls != "public")
			return { skip: true, reason: "非公网 IPv6" };

		return { kind: "v6", value: ip };
	}

	let ok = false;

	try { ok = (sw_validate_domain(host) == true); } catch (e) { ok = false; }

	if (!ok)
		return { skip: true, reason: "不是合法域名/IP" };

	return { kind: "domain", value: sw__lc(sbo_trim(host)) };
}

/* 节点 tag -> { sub, node }。Open-Box 的约定是「<订阅名> | <节点名>」。 */
function sbo_split_tag(tag) {
	let t = sbo_trim(tag);

	if (length(t) == 0)
		return { sub: "未分组", node: "" };

	let seps = [ " | ", "｜" ];

	for (let i = 0; i < length(seps); i++) {
		let pos = index(t, seps[i]);

		if (pos > 0) {
			let sub = sbo_trim(substr(t, 0, pos));
			let node = sbo_trim(substr(t, pos + length(seps[i])));

			if (length(sub) > 0)
				return { sub: sub, node: (length(node) > 0) ? node : t };
		}
	}

	/* 容错：面板改名后可能变成 "订阅名|节点名" / 多个空格，仍按第一个 "|" 切 */
	let p = index(t, "|");

	if (p > 0) {
		let sub = sbo_trim(substr(t, 0, p));
		let node = sbo_trim(substr(t, p + 1));

		if (length(sub) > 0 && length(node) > 0)
			return { sub: sub, node: node };
	}

	return { sub: "未分组", node: t };
}

/* ------------------------------------------------------------------ 解析：sing-box config.json */

function sbo_new_sub(map, name) {
	let k = (length(name) > 0) ? name : "未分组";
	let s = map[k];

	if (type(s) == "object")
		return s;

	s = { name: k, nodes: 0, domains: [], dst4: [], dst6: [],
	      seen_dom: {}, seen4: {}, seen6: {}, sample: [] };

	map[k] = s;

	return s;
}

function sbo_add_addr(s, kind, value, stats) {
	if (kind == "v4") {
		if (s["seen4"][value] == true)
			return;

		if (length(s["dst4"]) >= SBO_MAX_ADDRS) {
			stats["truncated"] = stats["truncated"] + 1;
			return;
		}

		s["seen4"][value] = true;
		sw__push(s["dst4"], value);
		return;
	}

	if (kind == "v6") {
		if (s["seen6"][value] == true)
			return;

		if (length(s["dst6"]) >= SBO_MAX_ADDRS) {
			stats["truncated"] = stats["truncated"] + 1;
			return;
		}

		s["seen6"][value] = true;
		sw__push(s["dst6"], value);
		return;
	}

	if (s["seen_dom"][value] == true)
		return;

	if (length(s["domains"]) >= SBO_MAX_DOMAINS) {
		stats["truncated"] = stats["truncated"] + 1;
		return;
	}

	s["seen_dom"][value] = true;
	sw__push(s["domains"], value);
}

function sbo_add_node(map, tag, server, stats) {
	let parts = sbo_split_tag(tag);

	/* 没有「订阅名 | 节点名」前缀的条目不是订阅节点（可能是用户手工节点/面板自建项） */
	if (parts["sub"] == "未分组" || length(parts["sub"]) == 0) {
		stats["skipped"] = stats["skipped"] + 1;

		if (length(stats["skip_reason"]) < 3)
			sw__push(stats["skip_reason"], "节点 tag 缺少「订阅名 | 节点名」前缀");

		return;
	}

	let sub = sbo_new_sub(map, parts["sub"]);
	let srv = sw__ob_server(server);

	if (srv["skip"] == true) {
		stats["skipped"] = stats["skipped"] + 1;
		if (length(stats["skip_reason"]) < 3 && length(srv["reason"]) > 0)
			sw__push(stats["skip_reason"], srv["reason"]);
		return;
	}

	sub["nodes"] = sub["nodes"] + 1;
	if (length(sub["sample"]) < 3 && length(tag) > 0)
		sw__push(sub["sample"], tag);

	sbo_add_addr(sub, srv["kind"], srv["value"], stats);
}

function sw__ob_parse_config_json(doc, map, stats) {
	if (type(doc) != "object")
		return 0;

	let outs = doc["outbounds"];

	if (type(outs) != "array")
		return 0;

	let n = 0;

	for (let i = 0; i < length(outs); i++) {
		let o = outs[i];

		if (type(o) != "object")
			continue;

		let ty = sbo_lc(o["type"]);

		if (length(ty) == 0 || sbo_in_list(SBO_SKIP_TYPES, ty))
			continue;

		let tag = (type(o["tag"]) == "string") ? o["tag"] : "";
		let server = o["server"];

		if (type(server) != "string" || length(sbo_trim(server)) == 0)
			continue;

		sbo_add_node(map, tag, server, stats);
		n++;
	}

	return n;
}

/* ------------------------------------------------------------------ 解析：mihomo.yaml（JSON 形态） */

/*
 * Open-Box 实际写出的 mihomo.yaml 是**合法的单行 JSON**
 * （形如 {"allow-lan":false,...,"proxies":[{...}]}），不是按行缩进的常见 YAML。
 *
 * 真机验证（Open-Box v0.1.510）：`jsonfilter -i mihomo.yaml -e '$.proxies[*].name'`
 * 能取到全部 449 个节点，而按行解析器去找顶层 "proxies:" 会得到 0 个 ——
 * 因为整个文件只有 1 行，且行首是 "{"" 不是 "proxies:"。
 *
 * 所以先按 JSON 解析；失败再退回下面的轻量行解析（兼容用户手工编辑过的真 YAML）。
 */
function sw__ob_parse_mihomo_json(doc, map, stats) {
	if (type(doc) != "object")
		return 0;

	let px = doc["proxies"];

	if (type(px) != "array")
		return 0;

	let n = 0;

	for (let i = 0; i < length(px); i++) {
		let o = px[i];

		if (type(o) != "object")
			continue;

		let ty = sbo_lc(o["type"]);

		/* 策略组（selector / url-test / load-balance / fallback / relay）一般没有 server，
		   下面会被 server 判空挡掉；这里再按类型挡一遍，防止个别版本给组也写了 server */
		if (length(ty) > 0 && sbo_in_list(SBO_SKIP_TYPES, ty))
			continue;

		let name = (type(o["name"]) == "string") ? o["name"] : "";
		let server = o["server"];

		if (type(server) != "string" || length(sbo_trim(server)) == 0)
			continue;

		sbo_add_node(map, name, server, stats);
		n++;
	}

	return n;
}

/*
 * 当前正在运行的代理内核（决定优先采用哪份配置）。
 *
 * 为什么需要：Open-Box 切换内核后，**另一份配置会留在原地变成陈旧数据**。
 * 真机就遇到 config.json 是 03:37（sing-box 时代）而 mihomo.yaml 是 06:15，
 * 只按「节点更多」选会读到过期的那份。
 */
function sw_ob_kernel() {
	let r = null;

	try {
		r = sw_run("/bin/sh -c 'pidof mihomo >/dev/null 2>&1 && echo mihomo; pidof sing-box >/dev/null 2>&1 && echo sing-box'", 5);
	}
	catch (e) { r = null; }

	if (type(r) != "object" || type(r["out"]) != "string")
		return "";

	return sbo_trim(r["out"]);
}

/* ------------------------------------------------------------------ 解析：mihomo.yaml（轻量行解析） */

/* 从 "key: value" 或 "{name: x, server: y}" 中取 key 的值 */
function sbo_yaml_kv(line, key) {
	let s = sbo_trim(line);
	let pat = key + ":";
	let pos = index(s, pat);

	/* 只接受「词边界」上的 key：避免 server: 命中 server_name:，name: 命中 rename: */
	while (pos >= 0) {
		let before = (pos > 0) ? substr(s, pos - 1, 1) : "";
		let prev_ok = (pos == 0) || before == " " || before == "\t" || before == "{" || before == "," || before == "-";

		if (prev_ok)
			break;

		let nxt = index(substr(s, pos + 1), pat);

		pos = (nxt >= 0) ? pos + 1 + nxt : -1;
	}

	if (pos < 0)
		return null;

	let rest = substr(s, pos + length(pat));
	let out = "";
	let quote = null;
	let depth = 0;

	for (let i = 0; i < length(rest); i++) {
		let c = substr(rest, i, 1);

		if (quote != null) {
			if (c == quote)
				quote = null;
			else
				out = out + c;

			continue;
		}

		if (c == "'" || c == "\"") {
			quote = c;
			continue;
		}

		if (c == "{" || c == "[")
			depth++;
		else if ((c == "}" || c == "]") && depth > 0)
			depth--;

		if ((c == "," || c == "}") && depth == 0)
			break;

		out = out + c;
	}

	out = sbo_trim(out);

	if (length(out) == 0)
		return null;

	return sbo_unquote(out);
}

function sw__ob_parse_yaml(text, map, stats) {
	if (type(text) != "string" || length(text) == 0)
		return 0;

	let lines = split(text, "\n");
	let in_proxies = false;
	let cur = null;
	let n = 0;

	let flush = function() {
		if (type(cur) != "object")
			return;

		if (length(cur["name"]) > 0 && length(cur["server"]) > 0) {
			sbo_add_node(map, cur["name"], cur["server"], stats);
			n++;
		}

		cur = null;
	};

	for (let i = 0; i < length(lines); i++) {
		let raw = lines[i];
		let line = sbo_trim(raw);

		if (length(line) == 0 || substr(line, 0, 1) == "#")
			continue;

		/* 顶层键（无缩进）控制 proxies: 段的起止 */
		let indent = (length(raw) > 0 && substr(raw, 0, 1) != " " && substr(raw, 0, 1) != "\t") ? true : false;

		if (indent) {
			if (line == "proxies:" || substr(line, 0, 8) == "proxies:") {
				in_proxies = true;
				continue;
			}

			if (in_proxies) {
				flush();
				in_proxies = false;
			}

			continue;
		}

		if (!in_proxies)
			continue;

		if (substr(line, 0, 1) == "-") {
			flush();
			cur = { name: "", server: "" };

			/* 流式写法：- {name: "x", server: y} */
			let nm = sbo_yaml_kv(line, "name");
			let sv = sbo_yaml_kv(line, "server");

			if (nm != null) cur["name"] = nm;
			if (sv != null) cur["server"] = sv;
			continue;
		}

		if (type(cur) != "object")
			continue;

		let nm = sbo_yaml_kv(line, "name");
		let sv = sbo_yaml_kv(line, "server");

		if (nm != null) cur["name"] = nm;
		if (sv != null) cur["server"] = sv;
	}

	flush();

	return n;
}

/* ------------------------------------------------------------------ 读取与归一化 */

function sbo_subs_to_array(map) {
	let out = [];

	for (let k in map) {
		let s = map[k];

		if (type(s) != "object")
			continue;

		/* 去掉内部去重表，运行态只保留可展示/可下发的数据；地址排序让状态签名稳定 */
		let rec = {
			name: s["name"],
			key: sw_ob_key(s["name"]),
			nodes: int(s["nodes"]),
			domains: sort(s["domains"]),
			dst4: sort(s["dst4"]),
			dst6: sort(s["dst6"]),
			sample: s["sample"]
		};

		sw__push(out, rec);
	}

	/* 按订阅名排序：状态文件与策略顺序稳定 */
	for (let i = 1; i < length(out); i++) {
		let cur = out[i];
		let j = i - 1;

		while (j >= 0 && out[j]["name"] > cur["name"]) {
			out[j + 1] = out[j];
			j = j - 1;
		}

		out[j + 1] = cur;
	}

	/* key 去重：同名 sanitize 后相同则追加 _2/_3… */
	let seen = {};

	for (let i = 0; i < length(out); i++) {
		let base = out[i]["key"];
		let key = base;
		let n = 1;

		while (seen[key] == true) {
			n = n + 1;
			key = base + "_" + n;
		}

		seen[key] = true;
		out[i]["key"] = key;
	}

	return out;
}

function sbo_source_sig(conf) {
	return sbo_file_sig(conf["config"]) + "|" + sbo_file_sig(conf["yaml"]);
}

/*
 * 读两份运行配置，选节点更多的一份（sing-box 优先）。
 * 返回 { ok, source, sig, subscriptions, stats, errors }
 */
function sbo_load_source(conf) {
	let out = {
		ok: false,
		source: "",
		sig: sbo_source_sig(conf),
		subscriptions: [],
		stats: { nodes: 0, skipped: 0, truncated: 0, skip_reason: [] },
		errors: []
	};

	let best_map = null;
	let best_n = 0;
	let best_src = "";
	let any_read = false;

	/* ---- ① sing-box config.json ---- */
	let cfg_map = null;
	let cfg_stats = null;
	let cfg_n = 0;
	let cfg_ok = false;

	let doc = null;

	try { doc = sw_read_json(conf["config"]); } catch (e) { doc = null; }

	if (type(doc) == "object") {
		any_read = true;

		let map = {};
		let stats = { nodes: 0, skipped: 0, truncated: 0, skip_reason: [] };
		let n = sw__ob_parse_config_json(doc, map, stats);

		if (n > 0)
			cfg_ok = true;

		if (n > cfg_n) {
			cfg_map = map;
			cfg_stats = stats;
			cfg_n = n;
		}
	}

	/* ---- ② mihomo.yaml（先按 JSON 解析，失败再按行解析） ---- */
	let yml_map = null;
	let yml_stats = null;
	let yml_n = 0;
	let yml_ok = false;

	let txt = null;

	try { txt = sw__fs_read(conf["yaml"]); } catch (e) { txt = null; }

	if (type(txt) == "string" && length(txt) > 0) {
		any_read = true;

		let map = {};
		let stats = { nodes: 0, skipped: 0, truncated: 0, skip_reason: [] };

		/* Open-Box 写的是单行 JSON —— 这条路径才是真机上的常态 */
		let jdoc = null;

		try { jdoc = json(txt); } catch (e) { jdoc = null; }

		let n = 0;

		if (type(jdoc) == "object")
			n = sw__ob_parse_mihomo_json(jdoc, map, stats);

		/* 退回轻量行解析：用户手工编辑成真 YAML 时走这里 */
		if (n == 0) {
			map = {};
			stats = { nodes: 0, skipped: 0, truncated: 0, skip_reason: [] };
			n = sw__ob_parse_yaml(txt, map, stats);
		}

		if (n > 0)
			yml_ok = true;

		if (n > yml_n) {
			yml_map = map;
			yml_stats = stats;
			yml_n = n;
		}
	}

	/*
	 * 统一选择：优先「当前运行内核」对应的那份，其次才比节点数。
	 * 内核不在跑（面板未启动）时退回「节点更多」的旧行为。
	 */
	let kernel = sw_ob_kernel();

	if (kernel == "mihomo" && yml_ok) {
		best_map = yml_map;
		best_n = yml_n;
		best_src = conf["yaml"];
		out["stats"] = yml_stats;
	}
	else if (kernel == "sing-box" && cfg_ok) {
		best_map = cfg_map;
		best_n = cfg_n;
		best_src = conf["config"];
		out["stats"] = cfg_stats;
	}
	else if (cfg_n >= yml_n && cfg_ok) {
		best_map = cfg_map;
		best_n = cfg_n;
		best_src = conf["config"];
		out["stats"] = cfg_stats;
	}
	else if (yml_ok) {
		best_map = yml_map;
		best_n = yml_n;
		best_src = conf["yaml"];
		out["stats"] = yml_stats;
	}

	out["kernel"] = kernel;

	if (!cfg_ok)
		sw__push(out["errors"], "读不到 sing-box 配置：" + conf["config"]);

	if (!yml_ok)
		sw__push(out["errors"], "读不到 mihomo 配置：" + conf["yaml"]);

	/*
	 * 两份文件至少有一份可读、但没有任何节点：这是「Open-Box 已安装但还没有订阅」的
	 * 合法空状态，应当清空策略；与「文件读不到」区分开（后者保留上次订阅）。
	 */
	if (best_map == null || best_n == 0) {
		if (any_read) {
			out["ok"] = true;
			out["subscriptions"] = [];
			out["errors"] = [];

			return out;
		}

		sw__push(out["errors"], "两份 Open-Box 配置都没有解析到代理节点（确认已安装并至少有一个启用订阅）");
		return out;
	}

	/* 只要有一份可用就不算读取失败；另一份缺失只在 debug 里提示 */
	if (cfg_ok && !yml_ok)
		out["errors"] = [];
	else if (!cfg_ok && yml_ok)
		out["errors"] = [];

	out["ok"] = true;
	out["source"] = best_src;
	out["subscriptions"] = sbo_subs_to_array(best_map);

	let total_nodes = 0;

	for (let i = 0; i < length(out["subscriptions"]); i++)
		total_nodes = total_nodes + int(out["subscriptions"][i]["nodes"]);

	out["stats"]["nodes"] = total_nodes;

	if (length(out["subscriptions"]) == 0) {
		out["ok"] = false;
		sw__push(out["errors"], "解析到了节点，但没有识别出订阅（检查节点 tag 是否为「订阅名 | 节点名」）");
		return out;
	}

	return out;
}

/* ------------------------------------------------------------------ 同步 */

function sbo_state_subs_sig(subs) {
	if (type(subs) != "array")
		return "[]";

	let clean = [];

	for (let i = 0; i < length(subs); i++) {
		let s = subs[i];

		if (type(s) != "object")
			continue;

		sw__push(clean, {
			name: s["name"],
			key: s["key"],
			nodes: s["nodes"],
			domains: s["domains"],
			dst4: s["dst4"],
			dst6: s["dst6"]
		});
	}

	let txt = null;

	try { txt = sprintf("%J", clean); } catch (e) { txt = null; }

	return (txt == null) ? "[]" : txt;
}

/*
 * 立即读一次 Open-Box 配置并写运行态。
 *
 * opts.force 仅用于跳过 mtime 判断（sync 本身总是真的读文件）。
 * 返回 { ok, changed, skipped, source, subscriptions, errors, at }
 */
function sw_ob_sync(m, opts) {
	let o = (type(opts) == "object") ? opts : {};
	let conf = sw_ob_conf();
	let prev = sw_ob_read_state();
	let load = sbo_load_source(conf);
	let now = time();

	let state = {
		at: now,
		ok: (load["ok"] == true),
		source: load["source"],
		kernel: (type(load["kernel"]) == "string") ? load["kernel"] : "",
		sig: load["sig"],
		config: conf["config"],
		yaml: conf["yaml"],
		stats: load["stats"],
		errors: load["errors"],
		subscriptions: []
	};

	let changed = false;

	if (load["ok"] == true) {
		state["subscriptions"] = load["subscriptions"];

		let old_sig = (prev != null) ? sbo_state_subs_sig(prev["subscriptions"]) : "";
		let new_sig = sbo_state_subs_sig(state["subscriptions"]);

		changed = (old_sig != new_sig);
	}
	else if (prev != null && type(prev["subscriptions"]) == "array" && length(prev["subscriptions"]) > 0) {
		/*
		 * 读取失败（Open-Box 正在更新 / 文件暂时不在）时保留上一次的订阅，
		 * 避免策略路由瞬间全消失。sig 不更新，下一次 tick 会继续重试。
		 */
		state["subscriptions"] = prev["subscriptions"];
		state["source"] = prev["source"];
		state["sig"] = prev["sig"];
		state["errors"] = load["errors"];
	}

	if (!sw_ob_write_state(state))
		sw__push(state["errors"], "写入运行态失败：" + SBO_STATE_PATH);

	if (changed) {
		sw_logx("policy", "notice", sprintf("Open-Box 订阅已更新：%d 个订阅 / %d 个节点（来源 %s）",
		                       length(state["subscriptions"]),
		                       int(load["stats"]["nodes"]),
		                       (length(load["source"]) > 0) ? load["source"] : "?"));
	}
	else if (o["force"] != true) {
		sw_logx("policy", "debug", sprintf("Open-Box 订阅读取完成（无变化）：%d 个订阅",
		                       length(state["subscriptions"])));
	}

	if (length(state["errors"]) > 0 && load["ok"] != true) {
		let emsg = sw__join(state["errors"], "；");

		if (emsg != SBO.err_msg || (now - SBO.err_at) >= 3600) {
			SBO.err_msg = emsg;
			SBO.err_at = now;
			sw_logx("policy", "warn", "Open-Box 订阅读取错误：" + emsg);
		}
	}
	else {
		SBO.err_msg = null;
		SBO.err_at = 0;
	}

	return {
		ok: state["ok"],
		changed: changed,
		skipped: false,
		source: state["source"],
		kernel: state["kernel"],
		subscriptions: state["subscriptions"],
		stats: state["stats"],
		errors: state["errors"],
		at: now
	};
}

/*
 * 心跳周期调用：只有「到点」或「Open-Box 配置文件变了」才真正读。
 * 返回与 sw_ob_sync 同构；跳过时 { skipped: true, changed: false }。
 */
function sw_ob_tick() {
	let conf = sw_ob_conf();

	if (conf["enabled"] != true)
		return { ok: true, changed: false, skipped: true, reason: "openbox.enabled=0" };

	let st = sw_ob_read_state();
	let now = time();
	let sig = sbo_source_sig(conf);
	let due = false;

	if (st == null) {
		due = true;
	}
	else if (type(st["sig"]) == "string" && st["sig"] != sig && st["sig"] != "-|-" && sig != "-|-") {
		/* Open-Box 重新部署 / 订阅刷新后文件会变，立即跟上（不必等 4 小时） */
		due = true;
	}
	else if (st["ok"] != true && (now - int(st["at"])) >= 300) {
		/* 上次读取失败：5 分钟重试一次，不刷日志也不占满心跳 */
		due = true;
	}

	if (!due)
		return { ok: true, changed: false, skipped: true, reason: "未到读取周期且配置文件未变化" };

	return sw_ob_sync(null, { force: true });
}

/* ------------------------------------------------------------------ 线路目录 / 默认出口 */

function sw_ob_lines() {
	let out = [];
	let cur = null;

	try { cur = sw__uci_mod.cursor(); } catch (e) { cur = null; }

	if (cur == null)
		return out;

	let idx = 0;

	let cb = function(sec) {
		let order = idx;

		idx = idx + 1;

		let o = sw__sec_obj(cur, sec);

		if (type(o) != "object")
			return;

		let name = sw__sec_name(o);

		if (name == null || length(name) == 0)
			return;

		let fam = sbo_lc(sw__uci_str(o, "family", "both"));

		if (fam != "ipv4" && fam != "ipv6" && fam != "both")
			fam = "both";

		sw__push(out, {
			name: name,
			label: sw__uci_str(o, "label", ""),
			enabled: sw__uci_bool(o, "enabled", true),
			family: fam,
			standby: sw__uci_bool(o, "standby", false),
			index: order
		});
	};

	try { cur.foreach("smartwan", "interface", cb); } catch (e) { }

	return out;
}

/* 默认「非兜底线路」：第一条启用的非 standby 线路；没有则退到 standby；再没有就是 main */
function sw_ob_default_line(fam) {
	let lines = sw_ob_lines();
	let want = (fam == "ipv6") ? "ipv6" : "ipv4";
	let primary = "";
	let backup = "";

	for (let i = 0; i < length(lines); i++) {
		let l = lines[i];

		if (l["enabled"] != true)
			continue;

		if (l["family"] != "both" && l["family"] != want)
			continue;

		if (l["standby"] == true) {
			if (length(backup) == 0)
				backup = l["name"];
		}
		else {
			if (length(primary) == 0)
				primary = l["name"];
		}
	}

	if (length(primary) > 0)
		return primary;

	if (length(backup) > 0)
		return backup;

	return "main";
}

/* ------------------------------------------------------------------ UCI 覆盖值 */

function sw_ob_uci_subs() {
	let out = [];
	let by_name = {};
	let cur = sw__uci_new_cursor();

	if (cur == null)
		return { list: out, by_name: by_name };

	let cb = function(sec) {
		let o = sw__sec_obj(cur, sec);

		if (type(o) != "object")
			return;

		let section = sw__sec_name(o);
		let name = sbo_trim(sw__uci_str(o, "name", ""));

		if (section == null || length(name) == 0)
			return;

		let rec = {
			section: section,
			name: name,
			/* 空串 = 不设置（默认）：该地址族不生成订阅策略 */
			line4: sbo_trim(sw__uci_str(o, "line4", "")),
			line6: sbo_trim(sw__uci_str(o, "line6", "")),
			enabled: sw__uci_bool(o, "enabled", true),
			managed: sbo_trim(sw__uci_str(o, "managed", ""))
		};

		/* 保持空串：空 = 用户没设置出口，不要自动填 auto */

		sw__push(out, rec);
		by_name[name] = rec;
	};

	try { cur.foreach("smartwan", "subscription", cb); } catch (e) { }

	return { list: out, by_name: by_name };
}

/* ------------------------------------------------------------------ 对外摘要 */

function sw_ob_status() {
	let conf = sw_ob_conf();
	let st = sw_ob_read_state();
	let subs = (st != null && type(st["subscriptions"]) == "array") ? st["subscriptions"] : [];
	let uci = sw_ob_uci_subs();
	let lines = sw_ob_lines();
	let out_subs = [];
	let def4 = sw_ob_default_line("ipv4");
	let def6 = sw_ob_default_line("ipv6");

	for (let i = 0; i < length(subs); i++) {
		let s = subs[i];

		if (type(s) != "object")
			continue;

		let name = (type(s["name"]) == "string") ? s["name"] : "";
		let ov = uci["by_name"][name];

		sw__push(out_subs, {
			name: name,
			key: s["key"],
			section: (type(ov) == "object") ? ov["section"] : null,
			nodes: int(s["nodes"]),
			domains: (type(s["domains"]) == "array") ? length(s["domains"]) : 0,
			ipv4: (type(s["dst4"]) == "array") ? length(s["dst4"]) : 0,
			ipv6: (type(s["dst6"]) == "array") ? length(s["dst6"]) : 0,
			line4: (type(ov) == "object") ? ov["line4"] : "",
			line6: (type(ov) == "object") ? ov["line6"] : "",
			enabled: (type(ov) == "object") ? ov["enabled"] : true,
			default_line4: def4,
			default_line6: def6
		});
	}

	let errors = (st != null && type(st["errors"]) == "array") ? st["errors"] : [];

	return {
		enabled: conf["enabled"],
		config: conf["config"],
		yaml: conf["yaml"],
		auto_policy: conf["auto_policy"],
		ok: (st != null) ? (st["ok"] == true) : false,
		state: (st != null),
		at: (st != null) ? int(st["at"]) : 0,
		source: (st != null && type(st["source"]) == "string") ? st["source"] : "",
		kernel: (st != null && type(st["kernel"]) == "string") ? st["kernel"] : "",
		stats: (st != null && type(st["stats"]) == "object") ? st["stats"] : null,
		errors: errors,
		subscriptions: out_subs,
		lines: lines
	};
}
