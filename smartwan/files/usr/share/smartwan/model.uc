/*
 * -----------------------------------------------------------------------------
 * smartwan —— 配置模型（model.uc）
 * -----------------------------------------------------------------------------
 * 用途：
 *   把 /etc/config/smartwan（唯一配置源）读成内存模型，完成字段默认值填充、
 *   取值范围钳制、派生 mark/table 计算，并给 nft.uc / route.uc 提供
 *   “归一化 + 校验后”的线路与策略视图。所有非法项都在这里被丢弃并记 warn，
 *   保证下游生成器永远不会拿到半截配置。
 *
 * 载入方式（design.md 6.2）：
 *   由 smartwand 用 include("/usr/share/smartwan/model.uc") 载入（在 common.uc
 *   之后、route.uc/nft.uc 之前）。顶层 `function sw_xxx()` 即全局函数。
 *
 * 导出函数（design.md 6.3 契约，函数名/签名不得改动）：
 *   sw_model_load()            -> 完整模型（见下方结构）
 *   sw_model_load(status)     -> 同上，可选传入运行态（省掉一轮 ubus 查询）
 *   sw_model_iface(m, name)    -> 单条线路对象 | null
 *   sw_model_effective(m, status) -> 合并运行态后的调度视图
 *   sw_model_policy_targets(m) -> 校验/归一化后的策略数组（非法项丢弃并记日志）
 *   sw_model_operator_resolve(m, status) -> 就地补齐 ifaces[].operator_resolved
 *   sw_model_geo_split(m)      -> cn_direct=1 时生成的两条内置分流策略（供 UI 预览）
 *
 * 模型结构（design.md 6.3 + design-v2 第 2 节增量）：
 *   {
 *     settings: { enabled, ipv6, mark, mark_mask, table_start, switch_mode,
 *                 sticky, default_target,
 *                 mode, respect_foreign_mark, proxy_mark, auto_rollback,
 *                 rule_priority, reserved_marks:[int...], fakeip_cidrs:[...],
 *                 fakeip_cidr（已归一化的字符串，空则 null） },
 *     ifaces: [ { index, name, network, label, enabled, family, weight, standby,
 *                 track:[], method, port, interval, failure_interval,
 *                 recovery_interval, timeout, count, reliability, down, up,
 *                 latency_fail, latency_recover, loss_fail, loss_recover,
 *                 quality_check, flush_conntrack, mark, table,
 *                 operator, operator_resolved, operator_source } ],
 *     balance: { enabled, mode, members:[], sticky, operator_priority:[] },
 *     geo: { enabled, auto_update, update_interval, cn_direct,
 *            cn_target, cn_fallback_target, source:[], last_update },
 *     policies: [ { name, enabled, priority, seq, label, src_ip:[], src_mac:[],
 *                   src_port, dst_ip:[], dst_domain:[], dst_port, proto:[],
 *                   src_iface:[], match_geo, target, counter } ],
 *     byName: { name: iface }
 *   }
 *   注：iface 额外带 track_method/track_port 别名（与 design 3.2 的 uci 字段名
 *   一致），方便 health.uc 等模块直接取用。
 *   注：iface.operator_resolved 是派生字段（design-v2 2.2）：operator=auto 时
 *   经 geo.uc 的 sw_geo_operator() 用线路公网 IP（先 src4 后 src6）识别；识别
 *   失败或 geo 关闭时置 "unknown"，绝不中断模型加载。本文件只读取 design-v2
 *   第 2 节列出的 uci 字段，不引入任何新字段。
 *
 * 依赖：
 *   require("uci")（ucode-mod-uci）；common.uc 的 sw_log/sw_bool/sw_hex/sw__* 工具。
 *   本文件不 import/require 任何本地 .uc 文件。
 *
 * 跨模块调用约定（review m2，重要）：
 *   include 顺序是 common → model → geo → route → nft → …，所以本文件对 route.uc
 *   （sw_route_status）与 geo.uc（sw_geo_operator）的调用**只允许出现在函数体内**，
 *   且必须在 smartwand 完成全部 include 之后（即 sw_model_load() 执行时）才发生；
 *   绝不要在 model.uc 的顶层语句里调用它们（那会是 ReferenceError）。这类调用一律
 *   包在 try/catch 里，函数缺失时降级而不是崩溃。
 * -----------------------------------------------------------------------------
 */

let sw__uci_mod = null;

try { sw__uci_mod = require("uci"); } catch (e) { sw__uci_mod = null; }

/* 单条线路最大值（design.md 2：i = 0..15） */
let sw__model_max_ifaces = 16;

/* design-v2 2.2/2.3：可参与调度的运营商集合（顺序即规则生成顺序，集合互斥） */
let sw__model_isp_ops = ["telecom", "unicom", "mobile", "cernet"];

/* 运营商识别结果允许的取值：4 家 ISP + other（design-v2 2.2），auto 仅用于手填字段 */
let sw__model_op_values = ["telecom", "unicom", "mobile", "cernet", "other"];

function sw__model_op_known(s) {
	if (type(s) != "string")
		return false;

	for (let i = 0; i < length(sw__model_op_values); i++)
		if (sw__model_op_values[i] == s)
			return true;

	return false;
}

/* 取模型的线路数组（类型安全：永远返回数组） */
function sw__ifaces_of(m) {
	if (type(m) != "object")
		return [];

	let a = m["ifaces"];

	return (type(a) == "array") ? a : [];
}

/* ------------------------------------------------------------------ uci 辅助 */

/* foreach 回调拿到的可能是 section 对象，也可能只是段名，两种都兼容 */
function sw__sec_obj(cursor, sec) {
	if (type(sec) == "object")
		return sec;

	if (type(sec) == "string") {
		let o = null;

		try { o = cursor.get_all("smartwan", sec); } catch (e) { o = null; }

		return (type(o) == "object") ? o : null;
	}

	return null;
}

/* uci 段名：ucode-mod-uci 的 section 对象用 ".name"；这里再兼容 ".sid"/"name" 两种写法 */
function sw__sec_name(o) {
	if (type(o) != "object")
		return null;

	let keys = [".name", ".sid", "name"];

	for (let i = 0; i < length(keys); i++) {
		let v = o[keys[i]];

		if (type(v) == "string" && length(v) > 0)
			return v;
	}

	return null;
}

/* 具名段优先按名字找，找不到再按段类型找第一个 */
function sw__uci_sec(cursor, name, sectype) {
	let o = null;

	if (type(name) == "string") {
		try { o = cursor.get_all("smartwan", name); } catch (e) { o = null; }
	}

	if (type(o) != "object" && type(sectype) == "string") {
		try { o = cursor.get_all("smartwan", sectype); } catch (e) { o = null; }
	}

	return sw__obj(o);
}

function sw__uci_str(sec, key, dflt) {
	if (type(sec) != "object")
		return dflt;

	let v = sec[key];

	if (v == null)
		return dflt;

	if (type(v) == "string")
		return v;

	if (type(v) == "array")
		return (length(v) > 0) ? "" + v[0] : dflt;

	if (type(v) == "int" || type(v) == "double" || type(v) == "bool")
		return "" + v;

	return dflt;
}

function sw__uci_bool(sec, key, dflt) {
	let s = sw__uci_str(sec, key, null);

	if (s == null)
		return dflt;

	return sw_bool(s);
}

function sw__uci_int(sec, key, dflt, min, max) {
	let s = sw__uci_str(sec, key, null);
	let v = null;

	if (s != null) {
		let t = sw__trim(s);

		if (sw__is_digits(t))
			v = int(t, 10);
		else
			sw_log("warn", sprintf("字段 %s 的值 '%s' 不是整数，回退默认值 %d", key, s, dflt));
	}

	if (v == null)
		v = dflt;

	if (type(min) == "int" && v < min) {
		sw_log("warn", sprintf("字段 %s 的值 %d 小于下限 %d，已钳制", key, v, min));
		v = min;
	}

	if (type(max) == "int" && v > max) {
		sw_log("warn", sprintf("字段 %s 的值 %d 超过上限 %d，已钳制", key, v, max));
		v = max;
	}

	return v;
}

/* uci list -> 字符串数组；缺省返回 dflt 的副本 */
function sw__uci_list(sec, key, dflt) {
	let out = [];

	if (type(sec) != "object") {
		if (type(dflt) == "array") {
			for (let i = 0; i < length(dflt); i++)
				sw__push(out, dflt[i]);
		}

		return out;
	}

	let v = sec[key];

	if (v == null) {
		if (type(dflt) == "array") {
			for (let i = 0; i < length(dflt); i++)
				sw__push(out, dflt[i]);
		}

		return out;
	}

	if (type(v) == "array") {
		for (let i = 0; i < length(v); i++) {
			let s = sw__trim("" + v[i]);

			if (length(s) > 0)
				sw__push(out, s);
		}

		return out;
	}

	let sv = sw__trim("" + v);

	if (length(sv) > 0)
		sw__push(out, sv);

	return out;
}

/* mask 是否覆盖 mark 的全部置位（纯算术实现，不依赖 ucode 位运算符） */
function sw__model_mask_covers(mask, mark) {
	let bit = 1;
	let guard = 0;

	while (bit > 0 && bit <= 0x7fffffff && guard < 34) {
		guard = guard + 1;

		let m = mark % (bit * 2);
		let k = mask % (bit * 2);

		if (m >= bit && k < bit)
			return false;

		bit = bit * 2;
	}

	return true;
}

/* 两个整数的置位是否有交集（纯算术实现，不依赖 ucode 位运算符） */
function sw__model_bits_overlap(a, b) {
	let bit = 1;
	let guard = 0;

	while (bit > 0 && bit <= 0x7fffffff && guard < 34) {
		guard = guard + 1;

		if (a % (bit * 2) >= bit && b % (bit * 2) >= bit)
			return true;

		bit = bit * 2;
	}

	return false;
}

/*
 * 源接口/设备名（design-v2 2.5 的 policy.src_iface，nft 里是 iifname）：
 * 允许 [A-Za-z0-9._:@-]，长度 1..64（覆盖 br-lan / eth0.10 / pppoe-wan / wan@if 等写法）。
 * 非法项返回 null（由调用方记 warn 并丢弃该项），绝不把可疑字符串拼进规则。
 */
function sw__model_devname(s) {
	if (type(s) != "string")
		return null;

	let str = sw__trim(s);

	if (length(str) == 0 || length(str) > 64)
		return null;

	for (let i = 0; i < length(str); i++) {
		let c = substr(str, i, 1);

		if (sw__cs_alnum[c] || c == "." || c == "_" || c == ":" || c == "@" || c == "-")
			continue;

		return null;
	}

	return str;
}

/* ------------------------------------------------------------------ settings */

function sw__model_settings(m, cursor) {
	let s = sw__uci_sec(cursor, "settings", "settings");
	let st = m["settings"];

	st["enabled"] = sw__uci_bool(s, "enabled", true);
	st["ipv6"] = sw__uci_bool(s, "ipv6", true);

	let mark = sw_hex(sw__uci_str(s, "mark", "0x10000"));

	if (mark == null || mark <= 0) {
		sw_log("warn", "settings.mark 非法（期望十六进制，如 0x10000），回退 0x10000");
		mark = 0x10000;
	}

	let mask = sw_hex(sw__uci_str(s, "mark_mask", "0xff0000"));

	if (mask == null || mask <= 0) {
		sw_log("warn", "settings.mark_mask 非法，回退 0xff0000");
		mask = 0xff0000;
	}

	if (!sw__model_mask_covers(mask, mark)) {
		sw_log("warn", sprintf("settings.mark %s 的位不被 mark_mask %s 覆盖，nft 打标与 ip rule 可能不匹配",
		                       sw_hexstr(mark), sw_hexstr(mask)));
	}

	/* review m4：最后一条线路的 mark = mark + 15*0x1000 必须仍在 32 位内，
	 * 否则 fwmark 会被内核截断、ip rule 与 nft 打标对不上（表现为“某些线路永远走不通”）。 */
	if (mark + (sw__model_max_ifaces - 1) * 0x1000 > 0xffffffff)
		sw_log("warn", sprintf("settings.mark %s 过大：第 %d 条线路的 fwmark 会溢出 32 位（上限 0xffffffff）",
		                       sw_hexstr(mark), sw__model_max_ifaces));

	st["mark"] = mark;
	st["mark_mask"] = mask;
	st["table_start"] = sw__uci_int(s, "table_start", 100, 1, 2000000000);

	let sm = sw__lc(sw__trim(sw__uci_str(s, "switch_mode", "secured")));

	if (sm != "fast" && sm != "secured") {
		sw_log("warn", sprintf("settings.switch_mode '%s' 非法，回退 secured", sm));
		sm = "secured";
	}

	st["switch_mode"] = sm;
	st["sticky"] = sw__uci_int(s, "sticky", 600, 0, 86400);

	let dt = sw__lc(sw__trim(sw__uci_str(s, "default_target", "balance")));

	if (dt != "balance" && dt != "main") {
		sw_log("warn", sprintf("settings.default_target '%s' 非法，回退 balance", dt));
		dt = "balance";
	}

	st["default_target"] = dt;

	/* ---- design-v2 2.1：兼容/代理共存与事务回滚 ---- */

	/* mode：router=调度+分流；failover=只做多线故障切换（不生成 GEO 分流与 operator 调度） */
	let md = sw__lc(sw__trim(sw__uci_str(s, "mode", "router")));

	if (md != "router" && md != "failover") {
		sw_log("warn", sprintf("settings.mode '%s' 非法（仅 router/failover），回退 router", md));
		md = "router";
	}

	st["mode"] = md;

	/*
	 * respect_foreign_mark：包上已有“非本插件”的 mark 时是否一律 return。
	 * 默认 0（用户/团队拍板的共存策略：smartwan 先选线，代理只处理 smartwan 放行的流量）：
	 *   0 -> pre/out 链用 mangle - 190（在 fw4 与代理插件之前），不生成 `meta mark != 0x0 return`
	 *   1 -> pre/out 链用 mangle + 5（在所有代理插件之后），生成 `meta mark != 0x0 return`
	 * 由 nft.uc 落实；这里只做取值归一化。
	 */
	st["respect_foreign_mark"] = sw__uci_bool(s, "respect_foreign_mark", false);

	/* rule_priority：ip rule 优先级基数（priority = rule_priority + 线路序号），
	 * 默认 100（比代理插件常用的 1000+ 更靠前，保证“smartwan 先选线”）。route.uc 使用。 */
	st["rule_priority"] = sw__uci_int(s, "rule_priority", 100, 1, 32000);

	/* proxy_mark：target=proxy 时打的 mark；0x0 = 不打标（交给代理插件自己的规则） */
	let pm = sw_hex(sw__uci_str(s, "proxy_mark", "0x0"));

	if (pm == null || pm < 0) {
		sw_log("warn", "settings.proxy_mark 非法（期望十六进制，如 0x80000），回退 0x0（不打标）");
		pm = 0;
	}

	if (pm != 0 && sw__model_bits_overlap(pm, mask)) {
		sw_log("warn", sprintf("settings.proxy_mark %s 与 mark_mask %s 有重叠位，可能被本插件误判为线路 mark",
		                       sw_hexstr(pm), sw_hexstr(mask)));
	}

	st["proxy_mark"] = pm;

	st["auto_rollback"] = sw__uci_bool(s, "auto_rollback", true);

	/*
	 * design-v2 9.2-1：reserved_marks —— 代理内核（Open-Box/sing-box/mihomo）自己的
	 * 出站标记（默认 0x2024），本插件**绝不改写**，在 pre/out 最前面 `meta mark <M> return`。
	 * 列表按十六进制解析；非法项丢弃并记 warn；重复项去重。
	 */
	let marks_raw = sw__uci_list(s, "reserved_marks", ["0x2024"]);
	let rmarks = [];

	for (let i = 0; i < length(marks_raw); i++) {
		let v = sw_hex(marks_raw[i]);

		if (v == null || v <= 0) {
			sw_log("warn", sprintf("settings.reserved_marks 中的 '%s' 不是合法的十六进制 mark，已忽略", marks_raw[i]));
			continue;
		}

		let dup = false;

		for (let j = 0; j < length(rmarks); j++) {
			if (rmarks[j] == v)
				dup = true;
		}

		if (dup)
			continue;

		if (sw__model_bits_overlap(v, mask)) {
			sw_log("warn", sprintf("settings.reserved_marks 中的 %s 与 mark_mask %s 有重叠位，可能被本插件误判为线路 mark",
			                       sw_hexstr(v), sw_hexstr(mask)));
		}

		sw__push(rmarks, v);
	}

	st["reserved_marks"] = rmarks;

	/*
	 * design-v2 9.2-4：fakeip_cidr —— FakeIP 网段（默认 198.19.0.0/16），其目标一律让
	 * 内核/代理接管，本插件不打 mark。支持空格/逗号/分号分隔多个网段（v4 与 v6 可同时给）；
	 * 任一项非法则丢弃并 warn；全部为空 => null（不生成排除规则）。
	 */
	let fraw = sw__uci_str(s, "fakeip_cidr", "198.19.0.0/16");
	let ftoks = [];
	let cur = "";

	for (let i = 0; i < length(fraw); i++) {
		let c = substr(fraw, i, 1);

		if (c == " " || c == "\t" || c == "\n" || c == "\r" || c == "," || c == ";") {
			if (length(cur) > 0) {
				sw__push(ftoks, cur);
				cur = "";
			}
		}
		else {
			cur = cur + c;
		}
	}

	if (length(cur) > 0)
		sw__push(ftoks, cur);

	let fakes = [];

	for (let i = 0; i < length(ftoks); i++) {
		let cidr = sw__parse_cidr(ftoks[i]);

		if (cidr == null) {
			sw_log("warn", sprintf("settings.fakeip_cidr 中的 '%s' 不是合法网段，已忽略", ftoks[i]));
			continue;
		}

		sw__push(fakes, cidr["text"]);
	}

	st["fakeip_cidrs"] = fakes;
	st["fakeip_cidr"] = (length(fakes) > 0) ? fakes[0] : null;
}

/* ------------------------------------------------------------------ ifaces */

function sw__model_ifaces(m, cursor) {
	let st = m["settings"];
	let idx = 0;

	let cb = function(sec) {
		let order = idx;

		idx = idx + 1;

		let o = sw__sec_obj(cursor, sec);

		if (type(o) != "object") {
			sw_log("warn", sprintf("读取第 %d 条 interface 段失败，跳过", order));
			return;
		}

		let name = sw__sec_name(o);

		if (name == null || length(name) == 0) {
			name = sprintf("line%d", order);
			sw_log("warn", sprintf("第 %d 条 interface 段没有名字，临时命名为 %s", order, name));
		}

		/* design.md 3.2：逻辑名 ≤15 字符，[A-Za-z0-9_]；不合规仅告警，仍保留 index 稳定 */
		if (length(name) > 15 || !sw__all_in(name, sw__cs_name)) {
			sw_log("warn", sprintf("线路逻辑名 '%s' 不符合 [A-Za-z0-9_]{1,15}，策略引用与 nft 集合名可能异常", name));
		}

		if (order >= sw__model_max_ifaces) {
			sw_log("warn", sprintf("线路 %s 的序号 %d 超出 v1 上限 %d，忽略该线路",
			                       name, order, sw__model_max_ifaces));
			return;
		}

		let net = sw__trim(sw__uci_str(o, "network", ""));

		if (length(net) == 0) {
			sw_log("warn", sprintf("线路 %s 未配置 network，跳过", name));
			return;
		}

		let fam = sw__lc(sw__trim(sw__uci_str(o, "family", "both")));

		if (fam != "ipv4" && fam != "ipv6" && fam != "both") {
			sw_log("warn", sprintf("线路 %s 的 family '%s' 非法，回退 both", name, fam));
			fam = "both";
		}

		let method = sw__lc(sw__trim(sw__uci_str(o, "track_method", "icmp")));

		if (method != "icmp" && method != "tcp" && method != "dns") {
			sw_log("warn", sprintf("线路 %s 的 track_method '%s' 非法，回退 icmp", name, method));
			method = "icmp";
		}

		/* 探测目标必须是完整 IP（v4/v6），非法项丢弃 */
		let track_raw = sw__uci_list(o, "track", ["1.1.1.1", "223.5.5.5"]);
		let track = [];

		for (let i = 0; i < length(track_raw); i++) {
			let c = sw__parse_cidr(track_raw[i]);

			if (c == null || (c["family"] == "v4" && c["prefix"] != 32)
			    || (c["family"] == "v6" && c["prefix"] != 128)) {
				sw_log("warn", sprintf("线路 %s 的探测目标 '%s' 不是合法 IP，已忽略", name, track_raw[i]));
				continue;
			}

			sw__push(track, c["addr"]);
		}

		/* design-v2 2.2：运营商手填覆盖（auto = 由 geo.uc 自动识别） */
		let op = sw__lc(sw__trim(sw__uci_str(o, "operator", "auto")));

		if (op == "not_cn" || op == "cn")
			op = "other";

		if (op != "auto" && !sw__model_op_known(op)) {
			sw_log("warn", sprintf("线路 %s 的 operator '%s' 非法（auto/telecom/unicom/mobile/cernet/other），回退 auto",
			                       name, op));
			op = "auto";
		}

		let f = {
			index: order,
			name: name,
			network: net,
			label: sw__uci_str(o, "label", ""),
			enabled: sw__uci_bool(o, "enabled", true),
			family: fam,
			weight: sw__uci_int(o, "weight", 1, 1, 100),
			standby: sw__uci_bool(o, "standby", false),
			track: track,
			method: method,
			port: sw__uci_int(o, "track_port", 443, 1, 65535),
			interval: sw__uci_int(o, "interval", 10, 1, 86400),
			failure_interval: sw__uci_int(o, "failure_interval", 3, 1, 86400),
			recovery_interval: sw__uci_int(o, "recovery_interval", 5, 1, 86400),
			timeout: sw__uci_int(o, "timeout", 2, 1, 60),
			count: sw__uci_int(o, "count", 1, 1, 20),
			reliability: sw__uci_int(o, "reliability", 1, 1, 20),
			down: sw__uci_int(o, "down", 3, 1, 100),
			up: sw__uci_int(o, "up", 3, 1, 100),
			latency_fail: sw__uci_int(o, "latency_fail", 300, 1, 60000),
			latency_recover: sw__uci_int(o, "latency_recover", 150, 1, 60000),
			loss_fail: sw__uci_int(o, "loss_fail", 40, 1, 100),
			loss_recover: sw__uci_int(o, "loss_recover", 10, 0, 100),
			quality_check: sw__uci_bool(o, "quality_check", false),
			flush_conntrack: sw__uci_bool(o, "flush_conntrack", true),
			/* design-v2 2.2：operator 为手填值，operator_resolved 由
			 * sw_model_operator_resolve() 在模型加载末尾统一补齐（auto 时查 GEO 库） */
			operator: op,
			operator_resolved: (op == "auto") ? "unknown" : op,
			operator_source: (op == "auto") ? "pending" : "manual",
			/* design.md 2：线路 i 的 mark = base + i * 0x1000，表号 = table_start + i */
			mark: int(st["mark"]) + order * 0x1000,
			table: int(st["table_start"]) + order
		};

		/* 别名：与 design 3.2 的 uci 字段名保持一致，供 health.uc 等直接取用 */
		f["track_method"] = f["method"];
		f["track_port"] = f["port"];

		sw__push(m["ifaces"], f);
		m["byName"][name] = f;
	};

	try {
		cursor.foreach("smartwan", "interface", cb);
	} catch (e) {
		sw_log("err", "uci foreach(interface) 失败：" + sw__errstr(e));
	}
}

/* ------------------------------------------------------------------ balance */

function sw__model_balance(m, cursor) {
	let b = sw__uci_sec(cursor, "balance", "balance");
	let bal = m["balance"];

	bal["enabled"] = sw__uci_bool(b, "enabled", true);

	let mode = sw__lc(sw__trim(sw__uci_str(b, "mode", "weighted")));

	if (mode != "weighted" && mode != "failover" && mode != "hash" && mode != "operator") {
		sw_log("warn", sprintf("balance.mode '%s' 非法（weighted/failover/hash/operator），回退 weighted", mode));
		mode = "weighted";
	}

	bal["mode"] = mode;

	/* design-v2 2.3：operator 模式下参与的运营商（空 = 全部 4 家） */
	let ops_raw = sw__uci_list(b, "operator_priority", []);
	let ops = [];

	for (let i = 0; i < length(ops_raw); i++) {
		let x = sw__lc(sw__trim(ops_raw[i]));
		let known = false;

		for (let j = 0; j < length(sw__model_isp_ops); j++) {
			if (sw__model_isp_ops[j] == x)
				known = true;
		}

		if (!known) {
			sw_log("warn", sprintf("balance.operator_priority 中的 '%s' 不是 telecom/unicom/mobile/cernet，已忽略",
			                       ops_raw[i]));
			continue;
		}

		let dup = false;

		for (let k = 0; k < length(ops); k++) {
			if (ops[k] == x)
				dup = true;
		}

		if (!dup)
			sw__push(ops, x);
	}

	bal["operator_priority"] = ops;

	if (mode == "operator" && length(ops) == 0)
		sw_log("info", "balance.mode=operator：operator_priority 为空，按 telecom/unicom/mobile/cernet 全部参与调度");

	let members = sw__uci_list(b, "members", []);
	let keep = [];

	for (let i = 0; i < length(members); i++) {
		let nm = members[i];

		if (type(m["byName"][nm]) == "object")
			sw__push(keep, nm);
		else
			sw_log("warn", sprintf("balance.members 中的 '%s' 不是已定义线路，已忽略", nm));
	}

	bal["members"] = keep;
	bal["sticky"] = sw__uci_int(b, "sticky", 0, 0, 86400);
}

/* ------------------------------------------------------------------ geo */

/*
 * 目标值归一化（design-v2 2.4/2.5：target 取值 main / balance / proxy / block / <线路名>）
 *   返回 { kind, iface } 或 null（非法）。
 */
function sw__model_resolve_target(byName, target) {
	let t = (type(target) == "string") ? sw__trim(target) : "";

	if (length(t) == 0)
		return null;

	if (t == "balance")
		return { kind: "balance", iface: null };

	if (t == "block")
		return { kind: "block", iface: null };

	if (t == "main")
		return { kind: "main", iface: null };

	if (t == "proxy")
		return { kind: "proxy", iface: null };

	if (type(byName[t]) == "object")
		return { kind: "iface", iface: byName[t] };

	return null;
}

/* 带日志的封装：非法值回退默认值（仅用于 geo 段的 cn_target/cn_fallback_target） */
function sw__model_geo_target(m, target, dflt, field) {
	let byName = sw__obj(m["byName"]);
	let t = (type(target) == "string") ? sw__trim(target) : "";

	if (length(t) == 0)
		return dflt;

	if (sw__model_resolve_target(byName, t) != null)
		return t;

	sw_log("warn", sprintf("geo.%s '%s' 既不是 main/balance/proxy/block 也不是已定义线路，回退 %s",
	                       field, t, dflt));

	return dflt;
}

function sw__model_geo(m, cursor) {
	let g = sw__uci_sec(cursor, "geo", "geo");
	let geo = m["geo"];

	geo["enabled"] = sw__uci_bool(g, "enabled", true);
	geo["auto_update"] = sw__uci_bool(g, "auto_update", true);
	geo["update_interval"] = sw__uci_int(g, "update_interval", 24, 1, 8760);
	geo["cn_direct"] = sw__uci_bool(g, "cn_direct", false);

	/* 只读透传字段（由 smartwan-geo / daemon 维护，本文件不改写） */
	geo["source"] = sw__uci_list(g, "source", []);
	geo["last_update"] = sw__trim(sw__uci_str(g, "last_update", ""));

	geo["cn_target"] = sw__model_geo_target(m, sw__uci_str(g, "cn_target", "main"), "main", "cn_target");
	geo["cn_fallback_target"] = sw__model_geo_target(m, sw__uci_str(g, "cn_fallback_target", "balance"),
	                                                 "balance", "cn_fallback_target");

	if (sw_bool(geo["cn_direct"]) && !sw_bool(geo["enabled"])) {
		sw_log("warn", "geo.cn_direct=1 但 geo.enabled=0，国内分流规则不会生成");
	}
}

/* ------------------------------------------------------------------ 运营商识别 */

/* sw_geo_operator() 的返回值可能是 "telecom"，也可能是 { operator: "...", ... } */
function sw__model_operator_of(v) {
	if (type(v) == "string") {
		let s = sw__lc(sw__trim(v));

		return sw__model_op_known(s) ? s : null;
	}

	if (type(v) == "object") {
		let ks = ["operator", "isp", "name", "as", "matched"];

		for (let i = 0; i < length(ks); i++) {
			let x = v[ks[i]];
			let s = sw__model_operator_of(x);

			if (s != null)
				return s;
		}
	}

	return null;
}

/* 线路公网 IP 候选：优先运行态（status.ifaces[].src4/src6），其次 ubus 查询（每 network 只查一次） */
function sw__model_src_ips(iface, status, cache) {
	let out = [];
	let st = sw__status_find(status, iface["name"]);

	let add = function(v) {
		let c = sw__parse_cidr(v);

		if (c == null || (c["family"] == "v4" && c["prefix"] != 32)
		    || (c["family"] == "v6" && c["prefix"] != 128))
			return;

		for (let i = 0; i < length(out); i++)
			if (out[i] == c["addr"])
				return;

		sw__push(out, c["addr"]);
	};

	if (type(st) == "object") {
		add(st["src4"]);
		add(st["src6"]);
	}

	if (length(out) > 0)
		return out;

	let net = iface["network"];

	if (type(net) != "string" || length(net) == 0)
		return out;

	if (cache[net] == null) {
		let q = null;

		try { q = sw_route_status(net); } catch (e) { q = null; }

		cache[net] = (type(q) == "object") ? q : {};
	}

	add(cache[net]["src4"]);
	add(cache[net]["src6"]);

	return out;
}

/*
 * sw_model_operator_resolve(m, status) —— 就地把 ifaces[].operator_resolved 补齐
 *   operator 手填（telecom/unicom/mobile/cernet/other）→ 直接采用（source=manual）
 *   operator=auto → 依次用 src4/src6 调 geo.uc 的 sw_geo_operator(m, ip)，命中即用（source=geo）
 *   其余情况（geo 关闭 / geo.uc 未装 / 无公网 IP / 未命中）→ "unknown"
 * 任何异常都不抛出：识别失败只降级，不阻断数据面。
 */
function sw_model_operator_resolve(m, status) {
	if (type(m) != "object")
		return m;

	let ifaces = sw__ifaces_of(m);

	if (type(ifaces) != "array")
		return m;

	let geo = sw__obj(m["geo"]);
	let geo_on = sw_bool(geo["enabled"]);
	let have_geo = false;

	if (geo_on) {
		/* geo.uc 在模型加载时可能尚未被 include（或根本未安装），必须容错探测 */
		try { have_geo = (type(sw_geo_operator) == "function"); } catch (e) { have_geo = false; }
	}

	if (geo_on && !have_geo)
		sw_log("debug", "geo.uc 未提供 sw_geo_operator()，运营商自动识别降级为 unknown");

	let cache = {};

	for (let i = 0; i < length(ifaces); i++) {
		let iface = ifaces[i];

		if (type(iface) != "object")
			continue;

		let manual = (type(iface["operator"]) == "string") ? iface["operator"] : "auto";

		if (manual != "auto") {
			iface["operator_resolved"] = manual;
			iface["operator_source"] = "manual";
			continue;
		}

		if (!geo_on) {
			iface["operator_resolved"] = "unknown";
			iface["operator_source"] = "geo_disabled";
			continue;
		}

		if (!have_geo) {
			iface["operator_resolved"] = "unknown";
			iface["operator_source"] = "geo_missing";
			continue;
		}

		let ips = sw__model_src_ips(iface, status, cache);
		let got = null;

		for (let j = 0; j < length(ips); j++) {
			let r = null;

			/* geo.uc 的函数可能尚不存在（未安装/未 include）：直接调用并兜住异常，
			 * 与 route.uc / nft.uc 里跨文件调用其它模块的写法保持一致 */
			try { r = sw_geo_operator(m, ips[j]); } catch (e) { r = null; }

			let op = sw__model_operator_of(r);

			if (op != null) {
				got = op;
				break;
			}
		}

		if (got != null) {
			iface["operator_resolved"] = got;
			iface["operator_source"] = "geo";
		}
		else {
			iface["operator_resolved"] = "unknown";
			iface["operator_source"] = "geo_miss";
		}
	}

	return m;
}

/* ------------------------------------------------------------------ policies */

/* 稳定插入排序：先 priority 升序，同 priority 按 uci 顺序（seq） */
function sw__sort_by_priority(arr) {
	let out = [];

	for (let i = 0; i < length(arr); i++) {
		let item = arr[i];
		let pos = length(out);

		while (pos > 0) {
			let prev = out[pos - 1];
			let before = false;

			if (int(item["priority"]) < int(prev["priority"]))
				before = true;
			else if (int(item["priority"]) == int(prev["priority"]) && int(item["seq"]) < int(prev["seq"]))
				before = true;

			if (!before)
				break;

			out[pos] = prev;
			pos = pos - 1;
		}

		out[pos] = item;
	}

	return out;
}

function sw__model_policies(m, cursor) {
	let seq = 0;
	let raw = [];

	let cb = function(sec) {
		let order = seq;

		seq = seq + 1;

		let o = sw__sec_obj(cursor, sec);

		if (type(o) != "object") {
			sw_log("warn", sprintf("读取第 %d 条 policy 段失败，跳过", order));
			return;
		}

		let name = sw__sec_name(o);

		if (name == null || length(name) == 0) {
			name = sprintf("policy%d", order);
			sw_log("warn", sprintf("第 %d 条 policy 段没有名字，临时命名为 %s", order, name));
		}

		let p = {
			name: name,
			seq: order,
			enabled: sw__uci_bool(o, "enabled", true),
			priority: sw__uci_int(o, "priority", 100, 1, 9999),
			label: sw__uci_str(o, "label", ""),
			src_ip: sw__uci_list(o, "src_ip", []),
			src_mac: sw__uci_list(o, "src_mac", []),
			src_port: sw__uci_str(o, "src_port", ""),
			dst_ip: sw__uci_list(o, "dst_ip", []),
			dst_domain: sw__uci_list(o, "dst_domain", []),
			dst_port: sw__uci_str(o, "dst_port", ""),
			proto: sw__uci_list(o, "proto", []),
			/* design-v2 2.5：源接口/设备（nft iifname）与 GEO 匹配 */
			src_iface: sw__uci_list(o, "src_iface", []),
			match_geo: sw__trim(sw__uci_str(o, "match_geo", "")),
			target: sw__trim(sw__uci_str(o, "target", "balance")),
			counter: sw__uci_bool(o, "counter", true)
			/* schedule（design 3.4）：v1 预留字段，读取时直接忽略 */
		};

		sw__push(raw, p);
	};

	try {
		cursor.foreach("smartwan", "policy", cb);
	} catch (e) {
		sw_log("err", "uci foreach(policy) 失败：" + sw__errstr(e));
	}

	m["policies"] = sw__sort_by_priority(raw);
}

/* ------------------------------------------------------------------ 导出 */

function sw_model_load(status) {
	let m = {
		settings: {
			enabled: true,
			ipv6: true,
			mark: 0x10000,
			mark_mask: 0xff0000,
			table_start: 100,
			switch_mode: "secured",
			sticky: 600,
			default_target: "balance",
			/* design-v2 2.1 */
			mode: "router",
			respect_foreign_mark: false,
			proxy_mark: 0,
			auto_rollback: true,
			rule_priority: 100,
			/* design-v2 9.2：与 Open-Box/sing-box 共存的保留 mark 与 FakeIP 排除网段 */
			reserved_marks: [0x2024],
			fakeip_cidrs: ["198.19.0.0/16"],
			fakeip_cidr: "198.19.0.0/16"
		},
		ifaces: [],
		balance: { enabled: true, mode: "weighted", members: [], sticky: 0, operator_priority: [] },
		/* design-v2 2.4 */
		geo: {
			enabled: true,
			auto_update: true,
			update_interval: 24,
			cn_direct: false,
			cn_target: "main",
			cn_fallback_target: "balance",
			source: [],
			last_update: ""
		},
		policies: [],
		byName: {}
	};

	let cursor = null;
	let cerr = null;

	if (sw__uci_mod == null) {
		sw_log("err", "ucode-mod-uci 不可用，无法读取 /etc/config/smartwan，使用内置默认值");
		sw_model_operator_resolve(m, status);
		return m;
	}

	try {
		cursor = sw__uci_mod.cursor();
	} catch (e) {
		cursor = null;
		cerr = sw__errstr(e);
	}

	if (cursor == null) {
		sw_log("err", "创建 uci 游标失败，使用内置默认值：" + ((cerr == null) ? "未知原因" : cerr));
		sw_model_operator_resolve(m, status);
		return m;
	}

	sw__model_settings(m, cursor);
	sw__model_ifaces(m, cursor);
	sw__model_balance(m, cursor);
	/* geo 段依赖 byName 校验 cn_target，必须排在 ifaces 之后 */
	sw__model_geo(m, cursor);
	sw__model_policies(m, cursor);

	/* design-v2 2.2：运营商识别（auto 时查 GEO 库）——放在最后，确保所有线路已就绪 */
	sw_model_operator_resolve(m, status);

	return m;
}

function sw_model_iface(m, name) {
	if (type(m) != "object" || type(name) != "string")
		return null;

	let by = m["byName"];

	if (type(by) != "object")
		return null;

	let f = by[name];

	return (type(f) == "object") ? f : null;
}

/*
 * sw_model_effective(m, status)
 *   status 可以是 { name: {...} } 也可以是 { ifaces: { name: {...} } }。
 *   返回：
 *   {
 *     scheduled: [线路逻辑名...],   // 参与调度，顺序 = index（uci 顺序）
 *     list:      [iface 对象...],   // 同上，对象形式（带 state/scheduled 字段）
 *     all:       [iface 对象...],   // 全部线路（含离线/备用/未启用），带 state/scheduled
 *     byName:    { name: iface },   // 合并 state 后的线路表
 *     states:    { name: state },
 *     standby_used: bool,           // 是否因为主线路全挂而启用备用线路
 *     none:      bool,              // 没有可调度线路（nft 将 return 走主表）
 *     mode:      "weighted"|"failover"|"hash"|"operator",   // settings.mode=failover 时恒为 failover
 *     enabled:   bool               // settings.enabled
 *   }
 */
function sw_model_effective(m, status) {
	let res = {
		scheduled: [],
		list: [],
		all: [],
		byName: {},
		states: {},
		standby_used: false,
		none: true,
		mode: "weighted",
		enabled: true
	};

	if (type(m) != "object")
		return res;

	let ifaces = m["ifaces"];

	if (type(ifaces) != "array")
		return res;

	let settings = sw__obj(m["settings"]);
	let bal = sw__obj(m["balance"]);
	let global_on = sw_bool(settings["enabled"]);

	res["enabled"] = global_on;

	/* settings.mode=failover（design-v2 2.1/3.5）优先：此时无论 balance.mode 是什么，
	 * 调度都退化为“只按 primary→backup 取当前最优线路” */
	if (settings["mode"] == "failover")
		res["mode"] = "failover";
	else
		res["mode"] = (type(bal["mode"]) == "string") ? bal["mode"] : "weighted";

	let members = bal["members"];
	let has_members = (type(members) == "array" && length(members) > 0);

	let cand = [];
	let prim = [];
	let stb = [];

	for (let i = 0; i < length(ifaces); i++) {
		let iface = ifaces[i];

		if (type(iface) != "object")
			continue;

		let name = iface["name"];
		let st = sw__state_of(status, name);

		/* 逐字段显式复制，避免把运行态写回配置模型，也不依赖对象遍历语义 */
		let rec = {
			index: iface["index"],
			name: name,
			network: iface["network"],
			label: iface["label"],
			enabled: iface["enabled"],
			family: iface["family"],
			weight: iface["weight"],
			standby: iface["standby"],
			track: iface["track"],
			method: iface["method"],
			port: iface["port"],
			interval: iface["interval"],
			failure_interval: iface["failure_interval"],
			recovery_interval: iface["recovery_interval"],
			timeout: iface["timeout"],
			count: iface["count"],
			reliability: iface["reliability"],
			down: iface["down"],
			up: iface["up"],
			latency_fail: iface["latency_fail"],
			latency_recover: iface["latency_recover"],
			loss_fail: iface["loss_fail"],
			loss_recover: iface["loss_recover"],
			quality_check: iface["quality_check"],
			flush_conntrack: iface["flush_conntrack"],
			operator: iface["operator"],
			operator_resolved: (type(iface["operator_resolved"]) == "string")
			                   ? iface["operator_resolved"] : "unknown",
			operator_source: iface["operator_source"],
			mark: iface["mark"],
			table: iface["table"],
			track_method: iface["method"],
			track_port: iface["port"],
			state: st,
			scheduled: false
		};

		sw__push(res["all"], rec);
		res["byName"][name] = rec;
		res["states"][name] = st;

		if (!global_on)
			continue;

		if (!sw_bool(rec["enabled"]))
			continue;

		if (st == "offline" || st == "disabled")
			continue;

		if (has_members) {
			let found = false;

			for (let j = 0; j < length(members); j++) {
				if (members[j] == name) {
					found = true;
					break;
				}
			}

			if (!found)
				continue;
		}

		sw__push(cand, rec);

		if (sw_bool(rec["standby"]))
			sw__push(stb, rec);
		else
			sw__push(prim, rec);
	}

	/* design 4.2：standby 仅在所有主线路都不可用时参与 */
	let use = prim;

	if (length(prim) == 0 && length(stb) > 0) {
		use = stb;
		res["standby_used"] = true;

		sw_log("notice", "所有主线路均不可用，启用备用线路参与调度");
	}

	for (let i = 0; i < length(use); i++) {
		use[i]["scheduled"] = true;
		sw__push(res["list"], use[i]);
		sw__push(res["scheduled"], use[i]["name"]);
	}

	res["none"] = (length(use) == 0);

	return res;
}

/*
 * sw_model_policy_targets(m)
 *   返回归一化后的策略数组（按 priority 升序、同优先级按 uci 顺序）：
 *   [ { name, priority, seq, label, target, kind, iface, counter,
 *       src4:[], src6:[], dst4:[], dst6:[], mac:[], domain:[],
 *       src_iface:[], match_geo, protos:[], sport, dport, synthetic } ]
 *   kind: "iface" | "balance" | "block" | "main" | "proxy"（design-v2 2.5）
 *   match_geo: "" | "cn" | "not_cn" | "telecom" | "unicom" | "mobile" | "cernet"
 *   synthetic: true 表示 geo.cn_direct=1 时自动生成的内置分流规则（priority 50/60）
 *   任一字段非法 -> 整条策略丢弃并记 warn（design 4.1：绝不生成半截规则）。
 */
function sw_model_policy_targets(m) {
	let out = [];

	if (type(m) != "object")
		return out;

	let pols = m["policies"];

	if (type(pols) != "array")
		return out;

	let byName = sw__obj(m["byName"]);

	for (let i = 0; i < length(pols); i++) {
		let p = pols[i];

		if (type(p) != "object")
			continue;

		let name = (type(p["name"]) == "string") ? p["name"] : sprintf("policy%d", i);

		if (!sw_bool(p["enabled"]))
			continue;

		/* target 归一化 */
		let target = (type(p["target"]) == "string") ? p["target"] : "balance";
		let rt = sw__model_resolve_target(byName, target);

		if (rt == null) {
			sw_log("warn", sprintf("策略 %s 的 target '%s' 既不是已定义线路名也不是 balance/main/block/proxy，跳过该策略",
			                       name, target));
			continue;
		}

		let kind = rt["kind"];
		let iface = rt["iface"];

		let bad = [];

		/* design-v2 2.5：源接口/设备（非法项丢弃并记 warn，不影响其它条件） */
		let srcif = [];
		let sif_list = p["src_iface"];

		if (type(sif_list) == "array") {
			for (let j = 0; j < length(sif_list); j++) {
				let dev = sw__model_devname(sif_list[j]);

				if (dev == null) {
					sw_log("warn", sprintf("策略 %s 的 src_iface '%s' 不是合法的设备名，已忽略",
					                       name, sif_list[j]));
					continue;
				}

				sw__push(srcif, dev);
			}
		}

		/* design-v2 2.5：match_geo（空=不限制；非法值回退空并记 warn） */
		let geoq = "";
		let graw = (type(p["match_geo"]) == "string") ? sw__lc(sw__trim(p["match_geo"])) : "";
		let gl = "";

		for (let j = 0; j < length(graw); j++) {
			let c = substr(graw, j, 1);

			gl = gl + ((c == "-") ? "_" : c);
		}

		if (length(gl) > 0) {
			if (gl == "cn" || gl == "not_cn")
				geoq = gl;
			else if (gl == "telecom" || gl == "unicom" || gl == "mobile" || gl == "cernet")
				geoq = gl;
			else if (gl == "none" || gl == "any" || gl == "off")
				geoq = "";
			else
				sw_log("warn", sprintf("策略 %s 的 match_geo '%s' 非法（cn/not_cn/telecom/unicom/mobile/cernet），按不限制处理",
				                       name, p["match_geo"]));
		}

		/* 源/目的地址：按地址族分流 */
		let src4 = [];
		let src6 = [];
		let dst4 = [];
		let dst6 = [];

		let src_list = p["src_ip"];

		if (type(src_list) == "array") {
			for (let j = 0; j < length(src_list); j++) {
				let c = sw__parse_cidr(src_list[j]);

				if (c == null) {
					sw__push(bad, sprintf("src_ip '%s' 非法", src_list[j]));
					continue;
				}

				sw__push((c["family"] == "v4") ? src4 : src6, c["text"]);
			}
		}

		let dst_list = p["dst_ip"];

		if (type(dst_list) == "array") {
			for (let j = 0; j < length(dst_list); j++) {
				let c = sw__parse_cidr(dst_list[j]);

				if (c == null) {
					sw__push(bad, sprintf("dst_ip '%s' 非法", dst_list[j]));
					continue;
				}

				sw__push((c["family"] == "v4") ? dst4 : dst6, c["text"]);
			}
		}

		/* 源 MAC：统一小写冒号格式 */
		let macs = [];
		let mac_list = p["src_mac"];

		if (type(mac_list) == "array") {
			for (let j = 0; j < length(mac_list); j++) {
				let nm = sw__norm_mac(mac_list[j]);

				if (nm == null) {
					sw__push(bad, sprintf("src_mac '%s' 非法", mac_list[j]));
					continue;
				}

				sw__push(macs, nm);
			}
		}

		/* 域名 */
		let domains = [];
		let dom_list = p["dst_domain"];

		if (type(dom_list) == "array") {
			for (let j = 0; j < length(dom_list); j++) {
				if (!sw_validate_domain(dom_list[j])) {
					sw__push(bad, sprintf("dst_domain '%s' 非法", dom_list[j]));
					continue;
				}

				sw__push(domains, sw__lc(sw__trim(dom_list[j])));
			}
		}

		/* 端口集合 */
		let sport = sw__parse_ports_ex(p["src_port"]);
		let dport = sw__parse_ports_ex(p["dst_port"]);

		if (!sport["ok"])
			sw__push(bad, sprintf("src_port '%s' 非法", p["src_port"]));

		if (!dport["ok"])
			sw__push(bad, sprintf("dst_port '%s' 非法", p["dst_port"]));

		/* 协议 */
		let protos = [];
		let proto_list = p["proto"];

		if (type(proto_list) == "array") {
			for (let j = 0; j < length(proto_list); j++) {
				let pr = sw__lc(sw__trim("" + proto_list[j]));

				if (pr == "tcp" || pr == "udp" || pr == "icmp" || pr == "icmpv6") {
					sw__push(protos, pr);
				}
				else {
					sw__push(bad, sprintf("proto '%s' 非法（仅支持 tcp/udp/icmp/icmpv6）", proto_list[j]));
				}
			}
		}

		if (length(bad) > 0) {
			sw_log("warn", sprintf("策略 %s 存在非法字段，整条丢弃：%s", name, sw__join(bad, "; ")));
			continue;
		}

		/* 混合地址族导致永不命中：提前告警（生成端仍按族分别出规则） */
		if (length(src4) > 0 && length(src6) > 0 && length(dst4) > 0 && length(dst6) == 0)
			sw_log("notice", sprintf("策略 %s 同时含 v4/v6 源地址但目标地址只有 v4，IPv6 侧不会命中", name));

		if (length(dst4) > 0 && length(dst6) > 0 && length(src4) > 0 && length(src6) == 0)
			sw_log("notice", sprintf("策略 %s 同时含 v4/v6 目标地址但源地址只有 v4，IPv6 侧不会命中", name));

		let np = {
			name: name,
			priority: int(p["priority"]),
			seq: int(p["seq"]),
			label: (type(p["label"]) == "string") ? p["label"] : "",
			target: target,
			kind: kind,
			iface: iface,
			counter: sw_bool(p["counter"]),
			src4: src4,
			src6: src6,
			dst4: dst4,
			dst6: dst6,
			mac: macs,
			domain: domains,
			src_iface: srcif,
			match_geo: geoq,
			protos: protos,
			sport: sport["literal"],
			dport: dport["literal"],
			synthetic: false
		};

		sw__push(out, np);
	}

	/* design-v2 2.5/3.4：cn_direct=1 时插入两条内置分流规则（priority 50/60），
	 * 排在用户默认 priority=100 之前，用户可用更小的 priority 覆盖。 */
	let extra = sw_model_geo_split(m);

	for (let i = 0; i < length(extra); i++)
		sw__push(out, extra[i]);

	return sw__sort_by_priority(out);
}

/*
 * 内置分流规则（design-v2 3.4）：
 *   priority 50：match_geo=cn        -> geo.cn_target（默认 main = counter return）
 *   priority 60：match_geo=not_cn    -> geo.cn_fallback_target（默认 balance，接代理时设 proxy）
 * 仅当 geo.enabled && geo.cn_direct && settings.mode=router 时生成；
 * failover 模式不生成任何 GEO 分流（design-v2 3.5）。
 * 返回的条目与 sw_model_policy_targets() 的元素同构（多一个 synthetic:true）。
 */
function sw_model_geo_split(m) {
	let out = [];

	if (type(m) != "object")
		return out;

	let geo = sw__obj(m["geo"]);
	let settings = sw__obj(m["settings"]);

	if (!sw_bool(geo["enabled"]) || !sw_bool(geo["cn_direct"]))
		return out;

	if (settings["mode"] == "failover")
		return out;

	let byName = sw__obj(m["byName"]);

	let mk = function(name, prio, sq, label, geoq, tgt) {
		let t = (type(tgt) == "string" && length(tgt) > 0) ? tgt : "balance";
		let rt = sw__model_resolve_target(byName, t);

		if (rt == null) {
			sw_log("warn", sprintf("内置分流规则 %s 的目标 '%s' 非法，跳过该规则", name, t));
			return null;
		}

		/* target=balance 时该方向本来就由默认调度处理，生成规则反而会以 priority 50/60
		 * 抢在用户策略之前（误伤），因此不生成该条（与 geo.uc 的约定一致）。 */
		if (rt["kind"] == "balance") {
			sw_log("debug", sprintf("内置分流规则 %s 的目标是 balance（已由默认调度覆盖），不单独生成规则", name));
			return null;
		}

		return {
			name: name,
			priority: prio,
			seq: sq,
			label: label,
			target: t,
			kind: rt["kind"],
			iface: rt["iface"],
			counter: true,
			src4: [], src6: [], dst4: [], dst6: [],
			mac: [], domain: [],
			src_iface: [],
			match_geo: geoq,
			protos: [],
			sport: null,
			dport: null,
			synthetic: true
		};
	};

	let a = mk("geo_cn", 50, -2, "内置：国内直连", "cn", geo["cn_target"]);

	if (type(a) == "object")
		sw__push(out, a);

	let b = mk("geo_not_cn", 60, -1, "内置：非国内分流", "not_cn", geo["cn_fallback_target"]);

	if (type(b) == "object")
		sw__push(out, b);

	return sw__sort_by_priority(out);
}
