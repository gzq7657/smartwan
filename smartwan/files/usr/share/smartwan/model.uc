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
 *     openbox: { enabled, interval, config, yaml, auto_policy,
 *                subscriptions: [ { name, key, nodes, domains:[], dst4:[], dst6:[],
 *                                   line4, line6, target4, target6,
 *                                   default4, default6, enabled } ] },   // v3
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
			sw_logx("run", "warn", sprintf("字段 %s 的值 '%s' 不是整数，回退默认值 %d", key, s, dflt));
	}

	if (v == null)
		v = dflt;

	if (type(min) == "int" && v < min) {
		sw_logx("run", "warn", sprintf("字段 %s 的值 %d 小于下限 %d，已钳制", key, v, min));
		v = min;
	}

	if (type(max) == "int" && v > max) {
		sw_logx("run", "warn", sprintf("字段 %s 的值 %d 超过上限 %d，已钳制", key, v, max));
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

/* 两个整数的按位置与 / 或（纯算术实现，不依赖 ucode 位运算符） */
function sw__model_and(a, b) {
	let out = 0;
	let bit = 1;
	let guard = 0;

	while (bit > 0 && bit <= 0x7fffffff && guard < 34) {
		guard = guard + 1;

		if (a % (bit * 2) >= bit && b % (bit * 2) >= bit)
			out = out + bit;

		bit = bit * 2;
	}

	return out;
}

function sw__model_or(a, b) {
	let out = 0;
	let bit = 1;
	let guard = 0;

	while (bit > 0 && bit <= 0x7fffffff && guard < 34) {
		guard = guard + 1;

		if (a % (bit * 2) >= bit || b % (bit * 2) >= bit)
			out = out + bit;

		bit = bit * 2;
	}

	return out;
}

/*
 * 自动推导 mark_mask。
 *
 * 线路 mark = base + i*0x1000（design.md 2），所以「能区分不同线路」的掩码必须覆盖
 * base 与 base+(n-1)*0x1000 之间所有会变化的位。
 * 默认配置曾写 0xff0000：它只保留了高 8 位，而线路 mark 的差异全在 0x1000~0xf000，
 * 于是 base+i*0x1000 掩码后**完全一样**，ip rule 无法区分线路 —— 所有打标流量
 * 都会命中优先级最小的那条规则，表现为「负载均衡/多线路」其实只有一条在跑。
 */
function sw__model_mask_auto(base) {
	let width = 1;

	while (width < sw__model_max_ifaces)
		width = width * 2;

	return sw__model_or(base, (width - 1) * 0x1000);
}

/* 掩码后各线路的 mark 是否两两不同（不同 -> ip rule 才能各走各的表） */
function sw__model_mask_ok(base, mask) {
	let seen = {};

	for (let i = 0; i < sw__model_max_ifaces; i++) {
		let v = sw__model_and(base + i * 0x1000, mask);

		if (seen[v] == true)
			return false;

		seen[v] = true;
	}

	return true;
}

/* 某个 mark 掩码后是否等于某条线路的 mark（会被误判为线路流量） */
function sw__model_mark_is_line(v, base, mask) {
	let m = sw__model_and(v, mask);

	for (let i = 0; i < sw__model_max_ifaces; i++)
		if (sw__model_and(base + i * 0x1000, mask) == m)
			return true;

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

/*
 * 探测目标用的域名（health/ssh 探测目标允许写域名，由 smartwan-probe 解析）：
 *   - 只允许 [A-Za-z0-9.-]（下划线也放过，部分内网域名带它），长度 1..253；
 *   - 至少要有一个点，且不以点/横线开头结尾（避免把 "abc" 这种拼写错误当域名）；
 *   - 每个 label 1..63 字符。
 * 返回归一化后的字符串（小写、去空白），非法返回 null。
 */
function sw__model_is_hostname(s) {
	if (type(s) != "string")
		return null;

	let str = sw__lc(sw__trim(s));

	if (length(str) < 3 || length(str) > 253)
		return null;

	if (sw__index_of(str, ".") < 0)
		return null;

	if (substr(str, 0, 1) == "." || substr(str, length(str) - 1, 1) == ".")
		return null;

	let labels = sw__split(str, ".");

	for (let i = 0; i < length(labels); i++) {
		let lb = labels[i];

		if (length(lb) == 0 || length(lb) > 63)
			return null;

		if (substr(lb, 0, 1) == "-" || substr(lb, length(lb) - 1, 1) == "-")
			return null;

		for (let j = 0; j < length(lb); j++) {
			let c = substr(lb, j, 1);

			if (sw__cs_alnum[c] || c == "-" || c == "_")
				continue;

			return null;
		}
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
		sw_logx("run", "warn", "settings.mark 非法（期望十六进制，如 0x10000），回退 0x10000");
		mark = 0x10000;
	}

	let mask = sw_hex(sw__uci_str(s, "mark_mask", "0x1f000"));
	let auto_mask = sw__model_mask_auto(mark);

	if (mask == null || mask <= 0) {
		sw_logx("run", "warn", sprintf("settings.mark_mask 非法，回退自动推导值 %s", sw_hexstr(auto_mask)));
		mask = auto_mask;
	}

	if (!sw__model_mask_covers(mask, mark)) {
		sw_logx("policy", "warn", sprintf("settings.mark %s 的位不被 mark_mask %s 覆盖，nft 打标与 ip rule 可能不匹配",
		                       sw_hexstr(mark), sw_hexstr(mask)));
	}

	/*
	 * 掩码必须能区分「线路 mark = base + i*0x1000」。不满足时 ip rule 会退化：
	 * 所有线路的 fwmark 掩码后相同 -> 只有优先级最小的那条规则命中 -> 多线路失效。
	 * 这里直接纠正为自动推导值，并把原因写进日志（旧版本默认 0xff0000 必然触发）。
	 */
	if (!sw__model_mask_ok(mark, mask)) {
		sw_logx("policy", "warn", sprintf("settings.mark_mask %s 无法区分线路 mark（%s + i*0x%x 掩码后全部相同，"
		                       + "ip rule 会把所有线路的流量送进同一条表），已自动改用 %s",
		                       sw_hexstr(mask), sw_hexstr(mark), 0x1000, sw_hexstr(auto_mask)));
		mask = auto_mask;

		st["mark_mask_corrected"] = true;
	}

	/* review m4：最后一条线路的 mark = mark + 15*0x1000 必须仍在 32 位内，
	 * 否则 fwmark 会被内核截断、ip rule 与 nft 打标对不上（表现为“某些线路永远走不通”）。 */
	if (mark + (sw__model_max_ifaces - 1) * 0x1000 > 0xffffffff)
		sw_logx("balance", "warn", sprintf("settings.mark %s 过大：第 %d 条线路的 fwmark 会溢出 32 位（上限 0xffffffff）",
		                       sw_hexstr(mark), sw__model_max_ifaces));

	st["mark"] = mark;
	st["mark_mask"] = mask;
	st["table_start"] = sw__uci_int(s, "table_start", 100, 1, 2000000000);

	let sm = sw__lc(sw__trim(sw__uci_str(s, "switch_mode", "secured")));

	if (sm != "fast" && sm != "secured") {
		sw_logx("run", "warn", sprintf("settings.switch_mode '%s' 非法，回退 secured", sm));
		sm = "secured";
	}

	st["switch_mode"] = sm;
	st["sticky"] = sw__uci_int(s, "sticky", 600, 0, 86400);

	let dt = sw__lc(sw__trim(sw__uci_str(s, "default_target", "balance")));

	if (dt != "balance" && dt != "main") {
		sw_logx("run", "warn", sprintf("settings.default_target '%s' 非法，回退 balance", dt));
		dt = "balance";
	}

	st["default_target"] = dt;

	/* ---- design-v2 2.1：兼容/代理共存与事务回滚 ---- */

	/* mode：router=调度+分流；failover=只做多线故障切换（不生成 GEO 分流与 operator 调度） */
	let md = sw__lc(sw__trim(sw__uci_str(s, "mode", "router")));

	if (md != "router" && md != "failover") {
		sw_logx("run", "warn", sprintf("settings.mode '%s' 非法（仅 router/failover），回退 router", md));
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
	st["respect_foreign_mark"] = sw__uci_bool(s, "respect_foreign_mark", true);

	/* rule_priority：ip rule 优先级基数（priority = rule_priority + 线路序号），
	 * 默认 100（比代理插件常用的 1000+ 更靠前，保证“smartwan 先选线”）。route.uc 使用。 */
	st["rule_priority"] = sw__uci_int(s, "rule_priority", 1000, 1, 32000);

	/* proxy_mark：target=proxy 时打的 mark；0x0 = 不打标（交给代理插件自己的规则） */
	let pm = sw_hex(sw__uci_str(s, "proxy_mark", "0x0"));

	if (pm == null || pm < 0) {
		sw_logx("run", "warn", "settings.proxy_mark 非法（期望十六进制，如 0x80000），回退 0x0（不打标）");
		pm = 0;
	}

	/* 这个 mark 掩码后会不会正好等于某条线路的 mark（那才会被误判成线路流量） */
	if (pm != 0 && sw__model_mark_is_line(pm, mark, mask)) {
		sw_logx("balance", "warn", sprintf("settings.proxy_mark %s 与某条线路的 mark 在掩码 %s 下相同，可能被本插件误判为线路 mark",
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
			sw_logx("run", "warn", sprintf("settings.reserved_marks 中的 '%s' 不是合法的十六进制 mark，已忽略", marks_raw[i]));
			continue;
		}

		let dup = false;

		for (let j = 0; j < length(rmarks); j++) {
			if (rmarks[j] == v)
				dup = true;
		}

		if (dup)
			continue;

		if (sw__model_mark_is_line(v, mark, mask)) {
			sw_logx("balance", "warn", sprintf("settings.reserved_marks 中的 %s 与某条线路的 mark 在掩码 %s 下相同，可能被本插件误判为线路 mark",
			                       sw_hexstr(v), sw_hexstr(mask)));
		}

		sw__push(rmarks, v);
	}

	st["reserved_marks"] = rmarks;

	/*
	 * settings.proxy_line：代理内核的**出站连接**固定走哪条线路（空 = 不干预，走主路由）。
	 *
	 * 代理内核（Open-Box/mihomo）给自己的出站套接字打 reserved_marks，
	 * nft 的 pre/out 链对它们直接 return（绝不改写 mark），于是这些连接只走主路由表 ——
	 * 多线环境下意味着「代理服务器连接」永远只压在那一条默认线路上。
	 *
	 * 这里不改 mark，只在 route.uc 里为这些 mark 额外加一条**优先级更高**的
	 * `ip rule fwmark <mark>/0xffffffff lookup <线路表>`，让它们直接进 smartwan 的路由表。
	 * 代理自己的 mark 与路由逻辑完全不受影响。
	 */
	let pline = sw__trim(sw__uci_str(s, "proxy_line", ""));

	st["proxy_line"] = (length(pline) > 0) ? pline : "";

	/* IPv6 单独指定：PPPoE 双栈的 v4/v6 常常挂在不同的逻辑线路上
	   （例如 wan=移动V4、wan6=移动V6），所以不能共用一个字段。 */
	let pline6 = sw__trim(sw__uci_str(s, "proxy_line6", ""));

	st["proxy_line6"] = (length(pline6) > 0) ? pline6 : "";

	/*
	 * settings.proxy_follow_policy：让代理内核的出站连接**按目标 IP 分别选线**。
	 *
	 * proxy_line 只能把全部代理流量固定到一条线上，但多个代理服务器（节点）
	 * 往往希望各走各的线路。开启本项后，route.uc 会为每条
	 * 「目标地址明确、且没有源条件」的策略生成一条 ip rule：
	 *     ip rule add to <目标 CIDR> lookup <该策略目标线路的表> priority <rule_base - 10 + i>
	 * 优先级高于 proxy_line 与 Open-Box 自己的 9000，且**不改写 mark**。
	 */
	st["proxy_follow_policy"] = sw__uci_bool(s, "proxy_follow_policy", true);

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
			sw_logx("run", "warn", sprintf("settings.fakeip_cidr 中的 '%s' 不是合法网段，已忽略", ftoks[i]));
			continue;
		}

		sw__push(fakes, cidr["text"]);
	}

	st["fakeip_cidrs"] = fakes;
	st["fakeip_cidr"] = (length(fakes) > 0) ? fakes[0] : null;

	/*
	 * ---------------------------------------------------------------- 域名解析
	 *
	 * 用户诉求：策略分流要「在代理之前」就按域名选定线路，就不能只靠 dnsmasq 的
	 * nftset —— 那只视图会被代理的 FakeIP/劫持污染（集合里填的是 198.18.x.x）。
	 * 所以 smartwan 自己要做域名解析：自己查公共 DNS、自己把真实 IP 写进策略集合。
	 *
	 * settings.dns.mode：
	 *   off  = 只用 dnsmasq nftset（老行为，不启用自建解析）
	 *   self = 自建解析优先，并且不再让 dnsmasq 为这些域名写 nftset
	 *   both = 两套并存（dnsmasq nftset 与自建解析都写同一集合）
	 *   own  = self + 顺带解析缓存线路探测目标域名（完全自给自足，不依赖 dnsmasq）
	 *
	 * servers  : 上游 DNS（默认 223.5.5.5 / 119.29.29.29）
	 * refresh  : 刷新周期秒（默认 300）
	 * ttl      : 结果缓存秒（默认 600）
	 * line     : 解析请求从哪条线路出去（auto = 第一条在线线路；none = 不打标）
	 * max_ips  : 单个域名最多写入集合的地址数（默认 16）
	 */
	let dns = {};

	let dm = sw__lc(sw__trim(sw__uci_str(s, "dns_mode", "self")));

	if (dm != "off" && dm != "self" && dm != "both" && dm != "own") {
		sw_logx("run", "warn", sprintf("settings.dns_mode '%s' 非法（应为 off/self/both/own），回退 self", dm));
		dm = "self";
	}

	dns["mode"] = dm;

	let servers = sw__uci_list(s, "dns_servers", [
		"https://doh.pub/dns-query",
		"https://dns.alidns.com/resolve"
	]);
	let srv = [];

	for (let i = 0; i < length(servers); i++) {
		let one = sw__trim(servers[i]);

		if (length(one) == 0)
			continue;

		/* DoH 端点：必须是 https:// 开头的 URL 前缀（不含 ?name/type 参数） */
		if (substr(one, 0, 8) != "https://") {
			sw_logx("dns", "warn", sprintf("settings.dns_servers 里的 '%s' 不是 https:// 开头的 DoH 端点，已忽略", one));
			continue;
		}

		sw__push(srv, one);
	}

	if (length(srv) == 0) {
		sw__push(srv, "https://doh.pub/dns-query");
		sw__push(srv, "https://dns.alidns.com/resolve");
	}

	dns["servers"] = srv;
	dns["refresh"] = sw__uci_int(s, "dns_refresh", 300, 60, 86400);
	dns["ttl"] = sw__uci_int(s, "dns_ttl", 600, 60, 86400);
	dns["max_ips"] = sw__uci_int(s, "dns_max_ips", 16, 1, 128);

	let dl = sw__trim(sw__uci_str(s, "dns_line", "auto"));

	if (length(dl) == 0)
		dl = "auto";

	dns["line"] = dl;
	dns["enabled"] = (dm != "off");
	/* self/own 都由本插件自己填集合，dnsmasq 那边就别再写这些域名的 nftset 了 */
	dns["own_sets"] = (dm == "self" || dm == "own");
	dns["resolve_track"] = (dm == "own");

	st["dns"] = dns;
}

/* ------------------------------------------------------------------ ifaces */

/*
 * 从 OpenWrt 防火墙区域自动发现外网接口。
 *
 * 为什么需要：手工维护 config interface 很麻烦，而防火墙本来就列全了所有外网接口
 * （真机 wan 区域就是 network = 'wan' 'wan6' 'wan1' 'wan16'）。这里读**除 lan 以外**
 * 的所有 zone，收集其中的 netifd 接口名，供模型自动补成线路。
 *
 * 落盘策略：自动发现的线路只进内存模型（auto=true），**不写 /etc/config/smartwan**。
 * 这样开箱即用，又不会让守护进程擅自改用户配置；需要持久化时在「线路」页点「固化」。
 */
function sw__model_fw_nets(cursor) {
	let out = [];
	let seen = { };

	/*
	 * 必须**自己新建一个 cursor**，不能复用传进来的那个。
	 * 调用点 sw__model_ifaces 已经在这个 cursor 上 foreach("smartwan","interface") 过，
	 * 同一个 cursor 再 foreach 另一个 section type（firewall/zone）会拿不到任何段 ——
	 * 真机现象就是「自动发现完全不生效、也没有任何日志」。
	 * （这个坑在 openbox.uc 的订阅覆盖上已经踩过一次，这里是第三次。）
	 */
	let cur = sw__uci_new_cursor();

	if (cur == null) {
		if (type(cursor) == "object")
			cur = cursor;
		else
			return out;
	}

	let cb = function(sec) {
		let o = sw__sec_obj(cur, sec);

		if (type(o) != "object")
			return;

		let zname = sw__lc(sw__trim(sw__uci_str(o, "name", "")));

		if (length(zname) == 0 || zname == "lan" || zname == "loopback")
			return;

		let nets = o["network"];

		if (type(nets) != "array")
			nets = (type(nets) == "string") ? [ nets ] : [];

		for (let i = 0; i < length(nets); i++) {
			let raw = (type(nets[i]) == "string") ? nets[i] : "";

			/* 有的固件写成 option network 'wan wan6'（空格分隔的单值） */
			let parts = split(raw, " ");

			for (let k = 0; k < length(parts); k++) {
				let nm = sw__trim(parts[k]);

				if (length(nm) == 0 || seen[nm] == true)
					continue;

				seen[nm] = true;
				sw__push(out, nm);
			}
		}
	};

	try { cur.foreach("firewall", "zone", cb); } catch (e) { }

	return out;
}

/*
 * netifd 接口状态（一次 dump 拿全部）：返回 { name: { up, v4, v6 } }。
 * 用来判断自动发现接口的能力：有全局 v4 地址 → 支持 ipv4；有全局 v6（非 fe80::/10）→ 支持 ipv6。
 */
function sw__model_netifd_status() {
	let out = { };
	let r = null;

	try { r = sw_run("ubus call network.interface dump 2>/dev/null", 8); } catch (e) { r = null; }

	if (type(r) != "object" || type(r["out"]) != "string" || length(r["out"]) == 0)
		return out;

	let doc = null;

	try { doc = json(r["out"]); } catch (e) { doc = null; }

	if (type(doc) != "object" || type(doc["interface"]) != "array")
		return out;

	for (let i = 0; i < length(doc["interface"]); i++) {
		let it = doc["interface"][i];

		if (type(it) != "object")
			continue;

		let nm = it["interface"];

		if (type(nm) != "string" || length(nm) == 0)
			continue;

		let v4 = false;
		let v6 = false;
		let src4 = null;
		let src6 = null;

		let adds4 = (type(it["ipv4-address"]) == "array") ? it["ipv4-address"] : [];

		for (let k = 0; k < length(adds4); k++) {
			let a = (type(adds4[k]) == "object") ? adds4[k]["address"] : null;

			if (type(a) != "string" || length(a) == 0)
				continue;

			v4 = true;

			if (src4 == null)
				src4 = a;
		}

		let adds6 = (type(it["ipv6-address"]) == "array") ? it["ipv6-address"] : [];

		for (let k = 0; k < length(adds6); k++) {
			let a = (type(adds6[k]) == "object") ? adds6[k]["address"] : null;

			if (type(a) != "string" || length(a) == 0)
				continue;

			if (substr(a, 0, 4) == "fe80")
				continue;

			v6 = true;

			if (src6 == null)
				src6 = a;
		}

		out[nm] = { up: (it["up"] == true), v4: v4, v6: v6, src4: src4, src6: src6 };
	}

	return out;
}

/*
 * 运营商英文名 → 中文显示名（与 LuCI 界面的文案保持一致）。
 * 用于自动固化线路时生成显示名（label）。
 */
let sw__model_op_cn_map = {
	telecom: "电信",
	unicom: "联通",
	mobile: "移动",
	cernet: "教育网",
	other: "其他"
};

/*
 * 自动发现线路的显示名：运营商中文名 + IP 栈，如「移动-V4」「联通-V6」。
 *
 * 运营商用 GEO 库本地查公网 IP（sw_geo_operator 在 geo.uc，调用必须发生在
 * sw_model_load() 执行时——本函数正是在 sw__model_ifaces 里被调用，满足要求，且包 try/catch）。
 * 查不到（GEO 未启用/无数据/地址不在库内）就退化为「接口名-V4」，至少保留 IP 栈信息。
 */
function sw__model_auto_label(m, net, fam, info) {
	let suffix = (fam == "ipv4") ? "V4" : (fam == "ipv6") ? "V6" : "双栈";
	let ip = null;

	if (type(info) == "object") {
		if ((fam == "ipv4" || fam == "both") && type(info["src4"]) == "string" && length(info["src4"]) > 0)
			ip = info["src4"];
		else if ((fam == "ipv6" || fam == "both") && type(info["src6"]) == "string" && length(info["src6"]) > 0)
			ip = info["src6"];
	}

	let op = null;

	if (ip != null) {
		try { op = sw_geo_operator(m, ip); } catch (e) { op = null; }
	}

	let cn = (type(op) == "string") ? sw__model_op_cn_map[op] : null;

	if (cn != null)
		return cn + "-" + suffix;

	return net + "-" + suffix;
}

/* 批量写回线路 label（用于自动固化后、运营商识别完成时的 label 补全） */
function sw__model_write_labels(list) {
	if (type(list) != "array" || length(list) == 0)
		return;

	if (sw__uci_mod == null)
		return;

	let cur = sw__uci_new_cursor();

	if (cur == null)
		return;

	try {
		for (let i = 0; i < length(list); i++) {
			let it = list[i];

			if (type(it) != "object" || type(it["name"]) != "string" || type(it["label"]) != "string")
				continue;

			cur.set("smartwan", it["name"], "label", it["label"]);
		}

		cur.commit("smartwan");
	}
	catch (e) {
		sw_logx("balance", "warn", "写回自动固化线路 label 失败：" + sw__errstr(e));
	}
}

/*
 * 把自动发现的线路**写入 uci**（首次自动固化）。
 *
 * 触发条件：配置里一条线路段都没有（config interface = 0），即「插件第一次发现线路」。
 * 此时直接把防火墙外网接口固化进 /etc/config/smartwan，开箱即用、无需用户点按钮；
 * 之后（已有线路）再发现新接口，只标 auto，交给用户在「线路」页手动点「固化」。
 *
 * 用独立 cursor 写（与读分开），写完 commit；不触发 reconfigure（由调用方统一重下发）。
 */
/*
 * 「首次自动固化」的持久化标记。
 *
 * 为什么需要标记：不能只靠「config interface 数量 == 0」判断首次 ——
 * reset（恢复默认）和用户在 UI 里删光所有线路，都会让 interface 归零，
 * 若此时还当「首次」自动固化，用户刚清空的线路又会立刻被写回来（真机已踩到）。
 *
 * 所以用 /etc/smartwan/auto_persist.done 标记「已经做过首次固化」：
 *   - 无标记 且 interface=0  → 真·首次 → 自动固化 + 写标记
 *   - 有标记（哪怕 interface=0）→ 不自动固化，只标 auto 等用户手动点
 *
 * 标记文件放在 /etc/smartwan（不在 /etc/config/smartwan 里），
 * 因此 reset_config 覆盖 uci 不会清掉它；重启也保留。
 * 想重新触发首次固化：删掉这个文件（rm /etc/smartwan/auto_persist.done）。
 */
const D_FIRST_PERSIST_MARK = "/etc/smartwan/auto_persist.done";

function sw__model_first_persist_done() {
	let r = null;

	try { r = sw_run("test -f " + D_FIRST_PERSIST_MARK, 8); } catch (e) { r = null; }

	return (type(r) == "object" && r["code"] == 0);
}

function sw__model_mark_first_persist() {
	try { sw_run("mkdir -p /etc/smartwan && touch " + D_FIRST_PERSIST_MARK, 8); } catch (e) { }
}

function sw__model_persist_ifaces(list) {
	if (type(list) != "array" || length(list) == 0)
		return false;

	if (sw__uci_mod == null)
		return false;

	let cur = sw__uci_new_cursor();

	if (cur == null)
		return false;

	try {
		for (let i = 0; i < length(list); i++) {
			let f = list[i];

			if (type(f) != "object")
				continue;

			let name = f["name"];

			cur.set("smartwan", name, "interface");
			cur.set("smartwan", name, "network", f["network"]);
			cur.set("smartwan", name, "label", (type(f["label"]) == "string" && length(f["label"]) > 0) ? f["label"] : name);
			cur.set("smartwan", name, "family", f["family"]);
			cur.set("smartwan", name, "enabled", "1");
			cur.set("smartwan", name, "weight", "1");
			cur.set("smartwan", name, "track_method", "tcp");
			cur.set("smartwan", name, "track_port", "443");
			cur.set("smartwan", name, "track", [ "baidu.com", "163.com" ]);
		}

		cur.commit("smartwan");

		return true;
	}
	catch (e) {
		sw_logx("balance", "warn", "首次自动固化线路失败：" + sw__errstr(e));

		return false;
	}
}

function sw__model_ifaces(m, cursor) {
	let st = m["settings"];
	let idx = 0;

	let cb = function(sec) {
		let order = idx;

		idx = idx + 1;

		let o = sw__sec_obj(cursor, sec);

		if (type(o) != "object") {
			sw_logx("run", "warn", sprintf("读取第 %d 条 interface 段失败，跳过", order));
			return;
		}

		let name = sw__sec_name(o);

		if (name == null || length(name) == 0) {
			name = sprintf("line%d", order);
			sw_logx("run", "warn", sprintf("第 %d 条 interface 段没有名字，临时命名为 %s", order, name));
		}

		/* design.md 3.2：逻辑名 ≤15 字符，[A-Za-z0-9_]；不合规仅告警，仍保留 index 稳定 */
		if (length(name) > 15 || !sw__all_in(name, sw__cs_name)) {
			sw_logx("policy", "warn", sprintf("线路逻辑名 '%s' 不符合 [A-Za-z0-9_]{1,15}，策略引用与 nft 集合名可能异常", name));
		}

		if (order >= sw__model_max_ifaces) {
			sw_logx("balance", "warn", sprintf("线路 %s 的序号 %d 超出 v1 上限 %d，忽略该线路",
			                       name, order, sw__model_max_ifaces));
			return;
		}

		let net = sw__trim(sw__uci_str(o, "network", ""));

		if (length(net) == 0) {
			sw_logx("balance", "warn", sprintf("线路 %s 未配置 network，跳过", name));
			return;
		}

		let fam = sw__lc(sw__trim(sw__uci_str(o, "family", "both")));

		if (fam != "ipv4" && fam != "ipv6" && fam != "both") {
			sw_logx("balance", "warn", sprintf("线路 %s 的 family '%s' 非法，回退 both", name, fam));
			fam = "both";
		}

		let method = sw__lc(sw__trim(sw__uci_str(o, "track_method", "tcp")));

		if (method != "icmp" && method != "tcp" && method != "dns") {
			sw_logx("balance", "warn", sprintf("线路 %s 的 track_method '%s' 非法，回退 tcp", name, method));
			method = "tcp";
		}

		/*
		 * 探测目标：完整 IP（v4/v6）或域名。
		 * smartwan-probe 会用 getaddrinfo 解析域名（-4/-6 决定族），所以域名是合法的；
		 * 以前这里只认 IP，写域名的线路会被全部丢弃 -> track=[] -> 健康检测认为
		 * 「没有探测目标 = 常在线」，表现为线路永远在线、没有延迟/丢包、探测不工作。
		 */
		let track_raw = sw__uci_list(o, "track", ["baidu.com", "163.com"]);
		let track = [];
		let hosts = [];

		for (let i = 0; i < length(track_raw); i++) {
			let raw = sw__trim(track_raw[i]);

			if (length(raw) == 0)
				continue;

			let c = sw__parse_cidr(raw);

			if (c != null) {
				if ((c["family"] == "v4" && c["prefix"] != 32)
				    || (c["family"] == "v6" && c["prefix"] != 128)) {
					sw_logx("balance", "warn", sprintf("线路 %s 的探测目标 '%s' 是网段而非单个地址，已忽略", name, raw));
					continue;
				}

				sw__push(track, c["addr"]);
				continue;
			}

			if (sw__model_is_hostname(raw)) {
				sw__push(track, raw);
				sw__push(hosts, raw);
				continue;
			}

			sw_logx("balance", "warn", sprintf("线路 %s 的探测目标 '%s' 既不是合法 IP 也不是合法域名，已忽略", name, raw));
		}

		/* 域名目标要靠本机 DNS 解析：给出一次提示，避免开了 FakeIP 时探测结果让人误解 */
		if (length(hosts) > 0) {
			sw_logx("balance", "info", sprintf("线路 %s 的探测目标含域名（%s）：将经本机 DNS 解析后探测；"
			                       + "若该域名被代理/FakeIP 接走，解析结果可能不是真实可达地址，建议改填固定 IP",
			                       name, sw__join(hosts, ", ")));
		}

		/* design-v2 2.2：运营商手填覆盖（auto = 由 geo.uc 自动识别） */
		let op = sw__lc(sw__trim(sw__uci_str(o, "operator", "auto")));

		if (op == "not_cn" || op == "cn")
			op = "other";

		if (op != "auto" && !sw__model_op_known(op)) {
			sw_logx("balance", "warn", sprintf("线路 %s 的 operator '%s' 非法（auto/telecom/unicom/mobile/cernet/other），回退 auto",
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
		sw_logx("run", "err", "uci foreach(interface) 失败：" + sw__errstr(e));
	}

	/* ---- 自动发现：防火墙非 lan 区域里、配置还没覆盖到的接口 ---- */
	let fw_nets = sw__model_fw_nets(cursor);

	if (length(fw_nets) == 0)
		return;

	let netmap = { };

	for (let i = 0; i < length(m["ifaces"]); i++)
		netmap[m["ifaces"][i]["network"]] = true;

	/*
	 * 「首次」= 配置里没有任何线路段，**且**还没做过首次固化（无持久化标记）。
	 * 首次 → 自动固化进 uci（开箱即用）；其余（reset/删光线路/已有线路）→ 只标 auto。
	 */
	let first_run = (length(m["ifaces"]) == 0) && !sw__model_first_persist_done();

	let fdump = null;
	let added = [];
	let persist = [];

	for (let i = 0; i < length(fw_nets); i++) {
		let net = fw_nets[i];

		if (netmap[net] == true)
			continue;

		/* 逻辑名要合规：后续会用在 nft 集合名与策略引用上 */
		if (length(net) > 15 || !sw__all_in(net, sw__cs_name)) {
			sw_logx("balance", "warn", sprintf("防火墙接口 %s 的名字不符合 [A-Za-z0-9_]{1,15}，无法自动纳入线路", net));
			continue;
		}

		if (idx >= sw__model_max_ifaces) {
			sw_logx("balance", "warn", sprintf("自动发现接口 %s 时线路数量已达上限 %d，忽略", net, sw__model_max_ifaces));
			continue;
		}

		if (fdump == null)
			fdump = sw__model_netifd_status();

		let info = fdump[net];
		let fam = "both";

		if (type(info) == "object") {
			if (info["v4"] == true && info["v6"] != true)
				fam = "ipv4";
			else if (info["v6"] == true && info["v4"] != true)
				fam = "ipv6";
		}

		let f = {
			index: idx,
			name: net,
			network: net,
			label: sw__model_auto_label(m, net, fam, info),
			enabled: true,
			family: fam,
			weight: 1,
			standby: false,
			track: [ "baidu.com", "163.com" ],
			method: "tcp",
			port: 443,
			interval: 10,
			failure_interval: 3,
			recovery_interval: 5,
			timeout: 2,
			count: 1,
			reliability: 1,
			down: 3,
			up: 3,
			latency_fail: 300,
			latency_recover: 150,
			loss_fail: 40,
			loss_recover: 10,
			quality_check: false,
			flush_conntrack: true,
			operator: "auto",
			operator_resolved: "unknown",
			operator_source: "pending",
			mark: int(st["mark"]) + idx * 0x1000,
			table: int(st["table_start"]) + idx,
			/* 首次：直接固化（auto=false）；非首次：标 auto，UI 显示「自动发现」面板供手动固化 */
			auto: !first_run,
			/* 标记「本次是自动固化的线路」：operator_resolve 识别出运营商后，把 label
			   从「接口名-V4」升级为「移动-V4」（CGNAT 的 IPv4 只有 ipip 能识别） */
			auto_persisted: first_run
		};

		f["track_method"] = f["method"];
		f["track_port"] = f["port"];

		sw__push(m["ifaces"], f);
		m["byName"][net] = f;

		if (first_run)
			sw__push(persist, f);

		sw__push(added, sprintf("%s(%s)", net, fam));
		idx = idx + 1;
	}

	if (first_run && length(persist) > 0) {
		if (sw__model_persist_ifaces(persist)) {
			sw__model_mark_first_persist();
			/* 标记「本次是首次固化」：sw_model_load 末尾据此自动生成运营商分流策略 */
			m["first_persist"] = true;
			sw_logx("balance", "notice", sprintf(
				"首次发现线路，已自动固化 %d 条到配置：%s",
				length(persist), sw__join(added, ", ")));
		}
	}
	else if (length(added) > 0) {
		sw_logx("balance", "notice", sprintf(
			"从防火墙外网区域自动纳入 %d 条新线路：%s（未写入配置；可在「线路」页点「固化」持久化）",
			length(added), sw__join(added, ", ")));
	}
}

/* ------------------------------------------------------------------ balance */

function sw__model_balance(m, cursor) {
	let b = sw__uci_sec(cursor, "balance", "balance");
	let bal = m["balance"];

	bal["enabled"] = sw__uci_bool(b, "enabled", true);

	let mode = sw__lc(sw__trim(sw__uci_str(b, "mode", "hash")));

	if (mode != "weighted" && mode != "failover" && mode != "hash" && mode != "operator") {
		sw_logx("run", "warn", sprintf("balance.mode '%s' 非法（weighted/failover/hash/operator），回退 hash", mode));
		mode = "hash";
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
			sw_logx("run", "warn", sprintf("balance.operator_priority 中的 '%s' 不是 telecom/unicom/mobile/cernet，已忽略",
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
		sw_logx("balance", "info", "balance.mode=operator：operator_priority 为空，按 telecom/unicom/mobile/cernet 全部参与调度");

	let members = sw__uci_list(b, "members", []);
	let keep = [];

	for (let i = 0; i < length(members); i++) {
		let nm = members[i];

		if (type(m["byName"][nm]) == "object")
			sw__push(keep, nm);
		else
			sw_logx("balance", "warn", sprintf("balance.members 中的 '%s' 不是已定义线路，已忽略", nm));
	}

	bal["members"] = keep;
	bal["sticky"] = sw__uci_int(b, "sticky", 0, 0, 86400);
}

/* ------------------------------------------------------------------ openbox */

/*
 * 订阅出口（v3）：
 *   - 订阅列表 / 服务器地址来自 openbox.uc 的运行态（/var/run/smartwan/openbox.json）；
 *   - 每个订阅的 IPv4 / IPv6 出口来自 config subscription 段；
 *   - 未设置（auto）时默认取「非兜底线路」：第一条启用的非 standby 线路；
 *     standby 只有在没有主线路时才用；完全没有可用线路则回退 main（不干预）。
 */
function sw__model_ob_family_ok(fam, want) {
	if (fam == "both")
		return true;

	return (fam == want);
}

function sw__model_ob_default_line(m, fam, status) {
	let want = (fam == "ipv6") ? "ipv6" : "ipv4";
	let ifaces = sw__ifaces_of(m);
	let primary = "";
	let backup = "";

	for (let i = 0; i < length(ifaces); i++) {
		let f = ifaces[i];

		if (type(f) != "object" || !sw_bool(f["enabled"]))
			continue;

		if (!sw__model_ob_family_ok(f["family"], want))
			continue;

		let st = sw__state_of(status, f["name"]);

		if (st == "offline" || st == "disabled")
			continue;

		if (sw_bool(f["standby"])) {
			if (length(backup) == 0)
				backup = f["name"];
		}
		else {
			if (length(primary) == 0)
				primary = f["name"];
		}
	}

	if (length(primary) > 0)
		return primary;

	if (length(backup) > 0)
		return backup;

	return "";
}

/* 订阅出口值归一化：auto/空 -> 默认线；balance/main/已定义线路名才接受 */
function sw__model_ob_pick_target(byName, raw, dflt, sub, fam) {
	let v = sw__lc(sw__trim((type(raw) == "string") ? raw : ""));

	/* 空串 = 用户没为该地址族设置出口 → 不生成策略（默认值，不干扰既有部署） */
	if (length(v) == 0)
		return "";

	if (v == "auto")
		return (length(dflt) > 0) ? dflt : "main";

	if (v == "balance" || v == "main")
		return v;

	if (type(byName[v]) == "object") {
		let f = byName[v];
		let famv = (type(f["family"]) == "string") ? f["family"] : "both";

		if (!sw_bool(f["enabled"])) {
			sw_logx("policy", "warn", sprintf("订阅 %s 的 %s 出口 '%s' 已禁用，回退默认线路 %s",
			                       sub, (fam == "ipv6") ? "IPv6" : "IPv4", raw,
			                       (length(dflt) > 0) ? dflt : "main"));

			return (length(dflt) > 0) ? dflt : "main";
		}

		if ((fam == "ipv4" && famv == "ipv6") || (fam == "ipv6" && famv == "ipv4")) {
			sw_logx("policy", "warn", sprintf("订阅 %s 的 %s 出口 '%s' 不支持该地址族，回退默认线路 %s",
			                       sub, (fam == "ipv6") ? "IPv6" : "IPv4", raw,
			                       (length(dflt) > 0) ? dflt : "main"));

			return (length(dflt) > 0) ? dflt : "main";
		}

		return v;
	}

	sw_logx("policy", "warn", sprintf("订阅 %s 的 %s 出口 '%s' 不是已定义线路，回退默认线路 %s",
	                       sub, (fam == "ipv6") ? "IPv6" : "IPv4", raw,
	                       (length(dflt) > 0) ? dflt : "main"));

	return (length(dflt) > 0) ? dflt : "main";
}

function sw__model_openbox(m, cursor, status) {
	let s = sw__uci_sec(cursor, "openbox", "openbox");
	let o = {
		enabled: false,
		interval: 4,
		config: "/opt/open-box/etc/config.json",
		yaml: "/opt/open-box/etc/mihomo.yaml",
		auto_policy: true,
		state: null,
		subscriptions: [],
		byName: {}
	};

	if (type(s) == "object") {
		o["enabled"] = sw__uci_bool(s, "enabled", false);
		o["auto_policy"] = sw__uci_bool(s, "auto_policy", true);
		o["interval"] = sw__uci_int(s, "interval", 4, 1, 168);

		let cfg = sw__trim(sw__uci_str(s, "config", ""));

		if (length(cfg) > 0)
			o["config"] = cfg;

		let yml = sw__trim(sw__uci_str(s, "yaml", ""));

		if (length(yml) > 0)
			o["yaml"] = yml;
	}

	let state = null;

	if (o["enabled"]) {
		try { state = sw_ob_read_state(); } catch (e) { state = null; }
	}

	o["state"] = state;

	/*
	 * UCI 覆盖值：按订阅名匹配，段名可以是任意合法 uci 段名。
	 *
	 * 这里刻意复用 openbox.uc 的 sw_ob_uci_subs()，而不是拿共享 cursor 再 foreach 一遍：
	 * 真机验证过，sw_model_load 里那个共享 cursor 在 sw__model_ifaces 的 foreach 之后
	 * 再 foreach 另一个 section type 会拿不到任何段，于是所有订阅都静默回退到默认线路
	 * （uci 里明明写了 line4=wan1，nft 规则却全是首条线路的 mark，且没有任何日志）。
	 * sw_ob_uci_subs 自己新建 cursor，已在「订阅出口」界面验证可靠。
	 */
	let ov = {};

	try {
		let us = sw_ob_uci_subs();

		if (type(us) == "object" && type(us["by_name"]) == "object")
			ov = us["by_name"];
	}
	catch (e) { ov = {}; }

	let subs = (state != null && type(state["subscriptions"]) == "array") ? state["subscriptions"] : [];
	let d4 = sw__model_ob_default_line(m, "ipv4", status);
	let d6 = sw__model_ob_default_line(m, "ipv6", status);
	let list = [];

	for (let i = 0; i < length(subs); i++) {
		let one = subs[i];

		if (type(one) != "object")
			continue;

		let name = (type(one["name"]) == "string") ? one["name"] : "";

		if (length(name) == 0)
			continue;

		let u = (type(ov[name]) == "object") ? ov[name] : null;
		let line4 = (u != null && type(u["line4"]) == "string") ? sw__trim(u["line4"]) : "";
		let line6 = (u != null && type(u["line6"]) == "string") ? sw__trim(u["line6"]) : "";

		let rec = {
			name: name,
			key: (type(one["key"]) == "string" && length(one["key"]) > 0)
			     ? one["key"] : sw_ob_key(name),
			nodes: (type(one["nodes"]) == "int") ? one["nodes"] : 0,
			domains: (type(one["domains"]) == "array") ? one["domains"] : [],
			dst4: (type(one["dst4"]) == "array") ? one["dst4"] : [],
			dst6: (type(one["dst6"]) == "array") ? one["dst6"] : [],
			enabled: (u != null) ? u["enabled"] : true,
			section: (u != null) ? u["section"] : null,
			line4: line4,
			line6: line6,
			default4: d4,
			default6: d6,
			target4: sw__model_ob_pick_target(m["byName"], line4, d4, name, "ipv4"),
			target6: sw__model_ob_pick_target(m["byName"], line6, d6, name, "ipv6")
		};

		sw__push(list, rec);
		o["byName"][name] = rec;
	}

	o["subscriptions"] = list;
	m["openbox"] = o;
}

/*
 * 订阅策略（与 sw_model_policy_targets 元素同构，额外标记 openbox/agg_only）。
 *
 * 每个订阅最多两条：v4 / v6 各一条，各自匹配该订阅服务器地址的对应地址族；
 * 域名类服务器统一进聚合集合（agg_only），避免 500 节点产生上千条 nft 规则。
 * 策略显示名 label = 订阅名，nft 内部名用稳定 key（避免中文/空格/重名）。
 */
function sw_model_openbox_policies(m) {
	let out = [];

	if (type(m) != "object")
		return out;

	let o = sw__obj(m["openbox"]);

	if (!sw_bool(o["enabled"]) || !sw_bool(o["auto_policy"]))
		return out;

	let byName = sw__obj(m["byName"]);
	let subs = o["subscriptions"];

	if (type(subs) != "array")
		return out;

	let seq = 100000;

	for (let i = 0; i < length(subs); i++) {
		let s = subs[i];

		if (type(s) != "object" || !sw_bool(s["enabled"]))
			continue;

		let name = (type(s["name"]) == "string") ? s["name"] : "";
		let key = (type(s["key"]) == "string" && length(s["key"]) > 0)
		          ? s["key"] : sw_ob_key(name);

		if (length(name) == 0)
			continue;

		let domains = (type(s["domains"]) == "array") ? s["domains"] : [];
		let dst4 = (type(s["dst4"]) == "array") ? s["dst4"] : [];
		let dst6 = (type(s["dst6"]) == "array") ? s["dst6"] : [];

		let fams = [];

		/* 出口没设置（空串）就不为该地址族生成策略 —— 默认完全不干扰 */
		if (length(s["target4"]) > 0 && (length(dst4) > 0 || length(domains) > 0))
			sw__push(fams, { fam: "v4", family: "ipv4", dst: dst4,
			                 target: s["target4"], raw: s["line4"] });

		if (length(s["target6"]) > 0 && (length(dst6) > 0 || length(domains) > 0))
			sw__push(fams, { fam: "v6", family: "ipv6", dst: dst6,
			                 target: s["target6"], raw: s["line6"] });

		for (let k = 0; k < length(fams); k++) {
			let f = fams[k];
			let tgt = (type(f["target"]) == "string" && length(f["target"]) > 0)
			          ? f["target"] : "main";
			let rt = sw__model_resolve_target(byName, tgt);

			if (rt == null) {
				sw_logx("policy", "warn", sprintf("订阅 %s 的 %s 出口 '%s' 无法解析，跳过该地址族",
				                       name, f["family"], tgt));
				continue;
			}

			/* 订阅出口只允许具体线路 / 负载均衡 / 主路由；block/proxy 不适合代理服务器目标 */
			if (rt["kind"] != "iface" && rt["kind"] != "balance" && rt["kind"] != "main") {
				sw_logx("policy", "warn", sprintf("订阅 %s 的 %s 出口类型 %s 不受支持，按 main 处理",
				                       name, f["family"], rt["kind"]));
				tgt = "main";
				rt = sw__model_resolve_target(byName, "main");
			}

			seq = seq + 1;

			sw__push(out, {
				name: sw_ob_policy_name(key, f["fam"]),
				priority: 5000 + i * 2 + (k == 0 ? 0 : 1),
				seq: seq,
				label: name,
				family: f["family"],
				target: tgt,
				kind: rt["kind"],
				iface: rt["iface"],
				counter: true,
				src4: [],
				src6: [],
				dst4: (f["fam"] == "v4") ? f["dst"] : [],
				dst6: (f["fam"] == "v6") ? f["dst"] : [],
				mac: [],
				domain: domains,
				src_iface: [],
				match_geo: "",
				protos: [],
				sport: null,
				dport: null,
				synthetic: true,
				openbox: true,
				agg_only: true
			});
		}
	}

	return out;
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

	sw_logx("geo", "warn", sprintf("geo.%s '%s' 既不是 main/balance/proxy/block 也不是已定义线路，回退 %s",
	                       field, t, dflt));

	return dflt;
}

function sw__model_geo(m, cursor) {
	let g = sw__uci_sec(cursor, "geo", "geo");
	let geo = m["geo"];

	geo["enabled"] = sw__uci_bool(g, "enabled", true);
	geo["auto_update"] = sw__uci_bool(g, "auto_update", true);
	geo["daily_time"] = sw__uci_str(g, "daily_time", "04:00");
	geo["cn_direct"] = sw__uci_bool(g, "cn_direct", false);

	/* 只读透传字段（由 smartwan-geo / daemon 维护，本文件不改写） */
	geo["source"] = sw__uci_list(g, "source", []);
	geo["last_update"] = sw__trim(sw__uci_str(g, "last_update", ""));

	geo["cn_target"] = sw__model_geo_target(m, sw__uci_str(g, "cn_target", "main"), "main", "cn_target");
	geo["cn_fallback_target"] = sw__model_geo_target(m, sw__uci_str(g, "cn_fallback_target", "balance"),
	                                                 "balance", "cn_fallback_target");
	geo["cn_fallback_target6"] = sw__model_geo_target(m, sw__uci_str(g, "cn_fallback_target6", "balance"),
	                                                  "balance", "cn_fallback_target6");

	if (sw_bool(geo["cn_direct"]) && !sw_bool(geo["enabled"])) {
		sw_logx("geo", "warn", "geo.cn_direct=1 但 geo.enabled=0，国内分流规则不会生成");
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
 * sw_model_operator_resolve(m, status) —— 就地把 ifaces[].operator 相关字段补齐
 *   operator 手填（telecom/unicom/mobile/cernet/other）→ 直接采用（source=manual）
 *   operator=auto → 用本线路的公网地址调 geo.uc 的 sw_geo_operator(m, ip)，命中即用（source=geo）
 *   其余情况（geo 关闭 / geo.uc 未装 / 无公网 IP / 未命中）→ "unknown"
 *
 * 三条关键规则（都来自实际踩坑）：
 *   1) 只用**公网**地址查库。CGNAT（100.64/10）、私网、fe80:: 链路本地都不在运营商库里，
 *      拿去查必然落空；以前还会把「查不到」当成「其他」。
 *   2) 同一个 dev 上的地址互为补充：PPPoE 线路的 IPv4 常常是运营商大内网，
 *      但同一个 pppoe-wan 上的 IPv6 是公网段（2409:… 属移动），
 *      所以 v4 查不到时用同 dev 的 v6 再查，反过来也一样。
 *   3) "other"（查到了但不属于四大）只作兜底：继续试其它地址，别一条就 break。
 *
 * 任何异常都不抛出：识别失败只降级，不阻断数据面。
 */
/* ------------------------------------------------------ 运营商识别（IPv4 直连 ipip） */
/*
 * IPv4 线路的运营商不再靠 GEO 库猜，而是**走这条线路**访问
 * https://myip.ipip.net/json，用返回的出口 IP 与归属运营商定案。
 *
 * 为什么必须这么做：CGNAT（100.64/10）线路的接口地址是运营商大内网地址，
 * GEO 库对它永远查不出运营商（真机：两条 100.x 线路都是 operator=unknown /
 * source=no_public_ip）；而这个接口返回的是这条线路真正的出口公网 IP + 运营商。
 *
 * IPv6 线路保持原样（仍用 GEO 库），因为很多 v6 出口没有可用的这类探测服务。
 *
 * 出口线路的强制方式（优先用前面的）：
 *   ① curl --interface <dev>（SO_BINDTODEVICE，不动全局路由）
 *   ② 临时给接口域名的 /32 加一条 `ip rule ... lookup <线路表>`，curl 之后立刻删掉
 *
 * 结果按线路缓存：成功 SWO_TTL（6 小时，运营商基本不变），失败 SWO_FAIL_TTL（10 分钟，
 * 免得网络还没起来时每次下发都白等一轮 curl）。
 */
const SWO_HOST = "myip.ipip.net";
const SWO_URL_PATH = "/json";
const SWO_CACHE_PATH = "/var/run/smartwan/operator.json";
const SWO_TTL = 21600;
const SWO_FAIL_TTL = 600;

let SWO = { loaded: false, data: {} };

function swo_cache() {
	if (SWO["loaded"] == true)
		return SWO["data"];

	SWO["loaded"] = true;
	SWO["data"] = {};

	let doc = null;

	try { doc = sw_read_json(SWO_CACHE_PATH); } catch (e) { doc = null; }

	if (type(doc) == "object")
		SWO["data"] = doc;

	return SWO["data"];
}

function swo_save() {
	try { sw_write_json(SWO_CACHE_PATH, SWO["data"]); } catch (e) { }
}

/* ipip 返回的运营商名字（"电信"/"联通"/"移动"/"教育网"/"广电网"…）→ 本插件的枚举 */
function swo_org_code(txt) {
	if (type(txt) != "string")
		return null;

	let t = sw__lc(txt);

	if (length(t) == 0)
		return null;

	if (sw__index_of(t, "电信") != -1 || sw__index_of(t, "天翼") != -1)
		return "telecom";

	if (sw__index_of(t, "联通") != -1 || sw__index_of(t, "网通") != -1)
		return "unicom";

	/* 铁通是中移铁通，归到移动 */
	if (sw__index_of(t, "移动") != -1 || sw__index_of(t, "铁通") != -1)
		return "mobile";

	if (sw__index_of(t, "教育") != -1 || sw__index_of(t, "赛尔") != -1)
		return "cernet";

	return "other";
}

/* 解析探测接口的 A 记录：用自建解析的上游（settings.dns.servers），不经过可能被污染的 dnsmasq */
function swo_resolve4(m) {
	let srv = "https://doh.pub/dns-query";

	if (type(m) == "object" && type(m["settings"]) == "object" && type(m["settings"]["dns"]) == "object") {
		let sv = m["settings"]["dns"]["servers"];

		if (type(sv) == "array" && length(sv) > 0 && type(sv[0]) == "string" && length(sv[0]) > 0)
			srv = sv[0];
	}

	let got = [];

	try { got = sds_doh_query(SWO_HOST, srv, false); } catch (e) { got = []; }

	if (type(got) != "array")
		return null;

	for (let i = 0; i < length(got); i++) {
		let v = null;

		try { v = sw__norm_v4(got[i]); } catch (e) { v = null; }

		if (type(v) == "string" && length(v) > 0)
			return v;
	}

	return null;
}

/* 解析 curl 的输出（-s 模式下只有 JSON；万一有杂音就截取首尾花括号） */
function swo_parse(txt) {
	if (type(txt) != "string")
		return null;

	let a = index(txt, "{");
	let b = rindex(txt, "}");

	if (a < 0 || b <= a)
		return null;

	let doc = null;

	try { doc = json(substr(txt, a, b - a + 1)); } catch (e) { doc = null; }

	if (type(doc) != "object")
		return null;

	let data = doc["data"];

	if (type(data) != "object")
		return null;

	let org = null;

	if (type(data["location"]) == "array") {
		let loc = data["location"];

		for (let i = length(loc) - 1; i >= 0; i--) {
			if (type(loc[i]) != "string")
				continue;

			let t = sw__trim(loc[i]);

			if (length(t) > 0) {
				org = t;
				break;
			}
		}
	}

	let ip = (type(data["ip"]) == "string") ? sw__trim(data["ip"]) : null;

	if (ip == null && org == null)
		return null;

	return { ip: ip, org: org, operator: swo_org_code(org) };
}

/* 设备名会拼进 shell 命令：白名单校验（同 health.uc 的 shf_safe 思路） */
function swo_safe_dev(s) {
	if (type(s) != "string")
		return false;

	if (length(s) == 0 || length(s) > 32)
		return false;

	return (match(s, /^[A-Za-z0-9_.:@%\/-]+$/) != null);
}

/* 跑一次 curl 并解析；失败返回 null（不抛异常） */
function swo_try(cmd) {
	let r = null;

	try { r = sw_run(cmd, 10); } catch (e) { r = null; }

	if (type(r) != "object" || type(r["out"]) != "string")
		return null;

	return swo_parse(r["out"]);
}

function swo_quiet(cmd) {
	try { sw_run(cmd, 6); } catch (e) { }
}

/*
 * 走指定线路请求 ipip：
 *   ① curl --interface <dev>（SO_BINDTODEVICE，不动全局路由）—— 本机实测可用
 *   ② 兜底：临时给该 /32 加一条 `ip rule ... lookup <线路表>`，请求完立刻删掉
 * 每条命令都是无元字符的，sw_run() 会套上 timeout，不会把守护进程卡住。
 */
function swo_curl(dev, table, ip4) {
	let base = "curl -4 -s -m 5 --connect-timeout 2 --resolve " + SWO_HOST + ":443:" + ip4
	         + " https://" + SWO_HOST + SWO_URL_PATH;

	if (swo_safe_dev(dev)) {
		let got = swo_try(base + " --interface " + dev);

		if (got != null)
			return got;
	}

	if (type(table) == "int" && table > 0) {
		let spec = "to " + ip4 + "/32 lookup " + table + " priority 1";
		let got = null;

		/* 先清一次，避免上次异常退出留下同优先级的规则 */
		swo_quiet("ip rule del " + spec);

		let add = null;

		try { add = sw_run("ip rule add " + spec, 6); } catch (e) { add = null; }

		if (type(add) == "object" && (add["code"] == null || add["code"] == 0)) {
			got = swo_try(base);
			swo_quiet("ip rule del " + spec);
		}

		if (got != null)
			return got;
	}

	return null;
}

/*
 * 识别一条 IPv4 线路的运营商；返回
 *   { ok, at, ip, org, operator, error }
 * 命中缓存时不再发起请求。
 */
function sw_model_operator_ipip(m, iface, dev, force) {
	let name = (type(iface) == "object" && type(iface["name"]) == "string") ? iface["name"] : null;

	if (name == null)
		return null;

	let c = swo_cache();
	let e = c[name];
	let now = time();

	if (force != true && type(e) == "object" && type(e["at"]) == "int") {
		let ttl = (e["ok"] == true) ? SWO_TTL : SWO_FAIL_TTL;

		if ((now - e["at"]) < ttl)
			return { ok: (e["ok"] == true), at: e["at"], ip: e["ip"], org: e["org"],
			         operator: e["operator"], error: e["error"], cached: true };
	}

	let ip4 = swo_resolve4(m);
	let got = null;

	if (ip4 != null) {
		let table = (type(iface["table"]) == "int") ? iface["table"] : null;

		got = swo_curl(dev, table, ip4);
	}

	let rec = {
		at: now,
		ok: (got != null),
		ip: (got != null) ? got["ip"] : null,
		org: (got != null) ? got["org"] : null,
		operator: (got != null) ? got["operator"] : null,
		error: (got != null) ? null : "访问 " + SWO_HOST + " 失败"
	};

	c[name] = rec;
	swo_save();

	if (rec["ok"] == true) {
		sw_logx("policy", "info", sprintf("运营商识别（IPv4 走本线路访问 ipip）：线路 %s 出口 %s → %s（%s）",
		                       name, (rec["ip"] != null) ? "" + rec["ip"] : "?",
		                       (rec["org"] != null) ? rec["org"] : "?",
		                       (rec["operator"] != null) ? "" + rec["operator"] : "?"));
	}
	else {
		sw_logx("policy", "warn", sprintf("运营商识别（IPv4 走本线路访问 ipip）：线路 %s 失败（%s），回退 GEO 库",
		                       name, (ip4 == null) ? "解析不了 " + SWO_HOST : "请求无响应"));
	}

	return rec;
}

/*
 * 取一条线路的出口设备与 IPv4 地址。
 * 注意 sw_model_load() 在 apply 路径上是**不带 status** 调用的（daemon: sw_model_load()），
 * 所以这里不能只读 status，要回落到 ubus network.interface（与 sw__model_src_ips 共用 cache）。
 * 线路 family=ipv6 或确实没有 IPv4 地址时返回 null（这类线路继续走 GEO 库，行为不变）。
 */
function sw_model_operator_line4(iface, status, cache) {
	if (type(iface) != "object" || iface["family"] == "ipv6")
		return null;

	let st = sw__status_find(status, iface["name"]);
	let dev = (type(st) == "object" && type(st["dev"]) == "string" && length(st["dev"]) > 0)
	          ? st["dev"] : null;
	let src4 = (type(st) == "object" && type(st["src4"]) == "string" && length(st["src4"]) > 0)
	           ? st["src4"] : null;

	if (dev == null || src4 == null) {
		let net = (type(iface["network"]) == "string") ? iface["network"] : null;

		if (net != null) {
			if (cache[net] == null) {
				let q = null;

				try { q = sw_route_status(net); } catch (e) { q = null; }

				cache[net] = (type(q) == "object") ? q : {};
			}

			if (dev == null && type(cache[net]["dev"]) == "string" && length(cache[net]["dev"]) > 0)
				dev = cache[net]["dev"];

			if (src4 == null && type(cache[net]["src4"]) == "string" && length(cache[net]["src4"]) > 0)
				src4 = cache[net]["src4"];
		}
	}

	if (dev == null || src4 == null)
		return null;

	return { dev: dev, src4: src4 };
}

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
		sw_logx("geo", "debug", "geo.uc 未提供 sw_geo_operator()，运营商自动识别降级为 unknown");

	let cache = {};

	/* 同一个 dev 下的公网地址池：{ dev: [addr...] }（含各线路自己的地址） */
	let pool = {};
	let devs = {};
	let geo_hit = {};

	for (let i = 0; i < length(ifaces); i++) {
		let iface = ifaces[i];

		if (type(iface) != "object")
			continue;

		let st = sw__status_find(status, iface["name"]);
		let dev = (type(st) == "object" && type(st["dev"]) == "string" && length(st["dev"]) > 0)
		          ? st["dev"] : null;

		devs[iface["name"]] = dev;

		if (dev == null)
			continue;

		if (type(pool[dev]) != "array")
			pool[dev] = [];

		let ips = sw__model_src_ips(iface, status, cache);

		for (let j = 0; j < length(ips); j++) {
			if (!sw__is_public_ip(ips[j]))
				continue;

			let dup = false;

			for (let k = 0; k < length(pool[dev]); k++)
				if (pool[dev][k] == ips[j])
					dup = true;

			if (!dup)
				sw__push(pool[dev], ips[j]);
		}
	}

	/* 一次查询 + 缓存：同一个地址不重复跑 smartwan-cidr */
	let lookup = function(ip) {
		if (geo_hit[ip] != null)
			return geo_hit[ip];

		let r = null;

		/* geo.uc 的函数可能尚不存在（未安装/未 include）：直接调用并兜住异常，
		 * 与 route.uc / nft.uc 里跨文件调用其它模块的写法保持一致 */
		try { r = sw_geo_operator(m, ip); } catch (e) { r = null; }

		let op = sw__model_operator_of(r);

		geo_hit[ip] = op;

		return op;
	};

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

		/*
		 * ① IPv4 线路：走这条线路访问 myip.ipip.net 实测运营商。
		 *    CGNAT 大内网线路只有这条路能识别出运营商，GEO 库永远查不到。
		 *    实测失败才往下走原来的 GEO 流程（IPv6 线路直接走 GEO，行为不变）。
		 */
		let info4 = sw_model_operator_line4(iface, status, cache);

		if (type(info4) == "object") {
			let ipip = sw_model_operator_ipip(m, iface, info4["dev"], false);

			if (type(ipip) == "object" && ipip["ok"] == true && type(ipip["operator"]) == "string") {
				iface["operator_resolved"] = ipip["operator"];
				iface["operator_source"] = "ipip";
				iface["operator_ipip_ip"] = ipip["ip"];
				iface["operator_ipip_org"] = ipip["org"];
				iface["operator_cgnat"] = sw__is_cgnat(info4["src4"]);
				continue;
			}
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

		/* 候选顺序：本线路自己的公网地址 → 同 dev 上其它线路的公网地址 */
		let cands = [];
		let own = sw__model_src_ips(iface, status, cache);
		let dev = devs[iface["name"]];
		let seen = {};

		let push_cand = function(a) {
			if (type(a) != "string" || seen[a] == true)
				return;

			seen[a] = true;
			sw__push(cands, a);
		};

		for (let j = 0; j < length(own); j++)
			if (sw__is_public_ip(own[j]))
				push_cand(own[j]);

		if (dev != null && type(pool[dev]) == "array")
			for (let j = 0; j < length(pool[dev]); j++)
				push_cand(pool[dev][j]);

		let got = null;
		let weak = null;

		for (let j = 0; j < length(cands); j++) {
			let op = lookup(cands[j]);

			if (op == null)
				continue;

			if (op == "other") {
				/* 「查到了但不在四大里」：先记下，继续找更明确的结果 */
				if (weak == null)
					weak = op;

				continue;
			}

			got = op;
			break;
		}

		if (got == null)
			got = weak;

		if (got != null) {
			iface["operator_resolved"] = got;
			iface["operator_source"] = "geo";
		}
		else {
			iface["operator_resolved"] = "unknown";
			iface["operator_source"] = (length(cands) == 0) ? "no_public_ip" : "geo_miss";
		}

		/* 供 UI 说明为什么没识别出来：整条线路只有运营商大内网地址 */
		let st2 = sw__status_find(status, iface["name"]);

		iface["operator_cgnat"] = (type(st2) == "object") ? sw__is_cgnat(st2["src4"]) : false;
	}

	/*
	 * 自动固化线路的 label 补全：识别到运营商后，把「接口名-V4」升级为「移动-V4」。
	 *
	 * 为什么在这里做：首次固化发生在 sw__model_ifaces（模型加载早期），那时 IPv4 线路
	 * 的运营商只能用 GEO 库本地查；而 CGNAT 大内网线路（wan=100.92.x.x）GEO 库永远查不到，
	 * 必须等这里的 ipip 实测（sw_model_operator_ipip，curl 本线路出口）才拿得到。
	 * 这里已经在同一次模型加载的末尾、operator_resolved 已就绪，所以一次性写回。
	 */
	let relabel = [];

	for (let i = 0; i < length(ifaces); i++) {
		let iface = ifaces[i];

		if (type(iface) != "object" || iface["auto_persisted"] != true)
			continue;

		let op = iface["operator_resolved"];
		let cn = (type(op) == "string") ? sw__model_op_cn_map[op] : null;

		if (cn == null)
			continue;

		let fam = iface["family"];
		let suffix = (fam == "ipv4") ? "V4" : (fam == "ipv6") ? "V6" : "双栈";
		let newlabel = cn + "-" + suffix;

		if (iface["label"] == newlabel)
			continue;

		iface["label"] = newlabel;
		sw__push(relabel, { name: iface["name"], label: newlabel });
	}

	if (length(relabel) > 0)
		sw__model_write_labels(relabel);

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

/*
 * 策略的地址族归一化：ipv4 / ipv6 / both 三选一，默认 ipv4。
 *
 * both 是合法的：目标为 balance（调度器自动按 nfproto 分族）或 main 时，一条策略即可
 * 同时管 v4/v6；目标为**具体单栈线路**时，nft.uc 会剔除该线路不支持的地址族并记 warn，
 * 不会再把 v6 流量打上纯 IPv4 线路的 mark（那个「v6 静默失效」的坑已在 nft.uc 修掉）。
 *
 * 兼容：简写(v4,v6) 归一化；空 / 乱填 归 ipv4 并记 warn。
 */
function sw__model_family_norm(o, name) {
	let fam = sw__lc(sw__trim(sw__uci_str(o, "family", "ipv4")));

	if (fam == "ipv4" || fam == "ipv6" || fam == "both")
		return fam;

	if (fam == "v4")
		return "ipv4";

	if (fam == "v6")
		return "ipv6";

	if (length(fam) == 0)
		return "ipv4";

	sw_logx("policy", "warn", sprintf("策略 %s 的地址族「%s」非法，已按 IPv4 处理", name, fam));

	return "ipv4";
}

function sw__model_policies(m, cursor) {
	let seq = 0;
	let raw = [];

	let cb = function(sec) {
		let order = seq;

		seq = seq + 1;

		let o = sw__sec_obj(cursor, sec);

		if (type(o) != "object") {
			sw_logx("run", "warn", sprintf("读取第 %d 条 policy 段失败，跳过", order));
			return;
		}

		let name = sw__sec_name(o);

		if (name == null || length(name) == 0) {
			name = sprintf("policy%d", order);
			sw_logx("run", "warn", sprintf("第 %d 条 policy 段没有名字，临时命名为 %s", order, name));
		}

		let p = {
			name: name,
			seq: order,
			enabled: sw__uci_bool(o, "enabled", true),
			priority: sw__uci_int(o, "priority", 100, 1, 9999),
			label: sw__uci_str(o, "label", ""),
			/* 地址族必选二选一；both 已废弃（一条策略只有一个 target，双栈必须拆两条） */
			family: sw__model_family_norm(o, name),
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
		sw_logx("run", "err", "uci foreach(policy) 失败：" + sw__errstr(e));
	}

	m["policies"] = sw__sort_by_priority(raw);
}

/* ------------------------------------------------------------------ 导出 */

/*
 * 第一条「非主路由表」线路（index>0 且该地址族可用）。
 * 供 proxy_line / proxy_line6 空值的「自动选线」展示；实际下发仍由 route.uc
 * 校验在线状态后再生成 ip rule。找不到返回 null。
 */
function sw__model_first_non_main(m, fam) {
	let best = null;
	let best_idx = 1 << 30;
	let ifaces = sw__ifaces_of(m);

	for (let i = 0; i < length(ifaces); i++) {
		let f = ifaces[i];

		if (type(f) != "object")
			continue;

		if (!sw_bool(f["enabled"]))
			continue;

		if (int(f["index"]) <= 0)
			continue;

		let ffam = (type(f["family"]) == "string") ? f["family"] : "both";

		if (fam == "v4" && !(ffam == "both" || ffam == "ipv4"))
			continue;

		if (fam == "v6" && !(ffam == "both" || ffam == "ipv6"))
			continue;

		if (int(f["index"]) < best_idx) {
			best_idx = int(f["index"]);
			best = f["name"];
		}
	}

	return best;
}

/*
 * 首次自动固化后，自动生成运营商分流 + 国内负载均衡策略。
 *
 * 触发条件：本次是首次固化（m.first_persist=true）且识别出的运营商数量 > 1。
 * 规则（N = 运营商数量，N>1 才生成，N×2+1 条）：
 *   每个运营商 2 条：目的运营商 v4→该运营商 v4 线路、v6→该运营商 v6 线路；
 *   +1 条：国内负载均衡（family=both, match_geo=cn, target=balance）。
 * 备注：运营商规则 =「线路label走线路label」（如 移动-V4走移动-V4）；国内 = 国内-负载均衡。
 */
function sw__model_auto_policies(m) {
	if (type(m) != "object")
		return;

	let ifaces = sw__ifaces_of(m);
	let ops = {};
	let order = [];

	for (let i = 0; i < length(ifaces); i++) {
		let f = ifaces[i];

		if (type(f) != "object")
			continue;

		let op = f["operator_resolved"];

		if (type(op) != "string" || op == "unknown" || op == "other")
			continue;

		if (op != "telecom" && op != "unicom" && op != "mobile" && op != "cernet")
			continue;

		let fam = (type(f["family"]) == "string") ? f["family"] : "both";
		let lbl = (type(f["label"]) == "string" && length(f["label"]) > 0) ? f["label"] : f["name"];

		if (ops[op] == null) {
			ops[op] = {};
			sw__push(order, op);
		}

		if (fam == "both" || fam == "ipv4") {
			ops[op]["v4"] = f["name"];
			ops[op]["v4l"] = lbl;
		}

		if (fam == "both" || fam == "ipv6") {
			ops[op]["v6"] = f["name"];
			ops[op]["v6l"] = lbl;
		}
	}

	if (length(order) <= 1) {
		sw_logx("policy", "info", sprintf("首次固化识别到 %d 个运营商（不足 2 个），不自动生成运营商分流策略", length(order)));
		return;
	}

	let pols = [];
	let prio = 100;

	for (let i = 0; i < length(order); i++) {
		let op = order[i];
		let o = ops[op];

		if (type(o["v4"]) == "string") {
			sw__push(pols, { match_geo: op, family: "ipv4", target: o["v4"],
			                 label: o["v4l"] + "走" + o["v4l"], priority: prio });
			prio = prio + 100;
		}

		if (type(o["v6"]) == "string") {
			sw__push(pols, { match_geo: op, family: "ipv6", target: o["v6"],
			                 label: o["v6l"] + "走" + o["v6l"], priority: prio });
			prio = prio + 100;
		}
	}

	sw__push(pols, { match_geo: "cn", family: "both", target: "balance",
	                 label: "国内-负载均衡", priority: prio });

	if (sw__model_write_policies(pols))
		sw_logx("policy", "notice", sprintf("首次固化后自动生成 %d 条策略：%d 个运营商分流 + 1 条国内负载均衡",
		                                    length(pols), length(order)));
}

/* 把自动生成的策略写回 uci（独立 cursor；段名 auto_<op>_v4/v6、auto_cn_balance，冲突加后缀） */
function sw__model_write_policies(list) {
	if (type(list) != "array" || length(list) == 0)
		return false;

	if (sw__uci_mod == null)
		return false;

	let cur = sw__uci_new_cursor();

	if (cur == null)
		return false;

	try {
		for (let i = 0; i < length(list); i++) {
			let p = list[i];
			let base = (p["match_geo"] == "cn")
			           ? "auto_cn_balance"
			           : sprintf("auto_%s_%s", p["match_geo"], (p["family"] == "ipv6") ? "v6" : "v4");
			let name = base;
			let n = 2;

			while (cur.get_all("smartwan", name) != null) {
				name = base + "_" + n;
				n = n + 1;
			}

			cur.set("smartwan", name, "policy");
			cur.set("smartwan", name, "enabled", "1");
			cur.set("smartwan", name, "priority", sprintf("%d", p["priority"]));
			cur.set("smartwan", name, "family", p["family"]);
			cur.set("smartwan", name, "target", p["target"]);
			cur.set("smartwan", name, "match_geo", p["match_geo"]);
			cur.set("smartwan", name, "label", p["label"]);
		}

		cur.commit("smartwan");
		return true;
	}
	catch (e) {
		sw_logx("policy", "warn", "自动生成策略写回失败：" + sw__errstr(e));
		return false;
	}
}

/*
 * 找「与 ref_name 线路同运营商」的 fam 线路（index>0、非主路由）。
 * 用于 proxy_line6 默认值 = 与 proxy_line(v4) 同运营商的 v6 线路。
 * 找不到（参考线路无运营商 / 无同运营商线路）返回 null。
 */
function sw__model_same_op_line(m, ref_name, fam, allow_main) {
	if (type(ref_name) != "string" || length(ref_name) == 0)
		return null;

	let ref = m["byName"][ref_name];

	if (type(ref) != "object")
		return null;

	let ref_op = ref["operator_resolved"];

	if (type(ref_op) != "string" || ref_op == "unknown" || ref_op == "other")
		return null;

	let best = null;
	let best_idx = 1 << 30;
	let ifaces = sw__ifaces_of(m);

	for (let i = 0; i < length(ifaces); i++) {
		let f = ifaces[i];

		if (type(f) != "object")
			continue;

		if (f["name"] == ref_name)
			continue;

		if (!sw_bool(f["enabled"]))
			continue;

		if (int(f["index"]) <= 0 && !sw_bool(allow_main))
			continue;

		let ffam = (type(f["family"]) == "string") ? f["family"] : "both";

		if (fam == "v4" && !(ffam == "both" || ffam == "ipv4"))
			continue;

		if (fam == "v6" && !(ffam == "both" || ffam == "ipv6"))
			continue;

		if (f["operator_resolved"] != ref_op)
			continue;

		if (int(f["index"]) < best_idx) {
			best_idx = int(f["index"]);
			best = f["name"];
		}
	}

	return best;
}

function sw_model_load(status) {
	let m = {
		settings: {
			enabled: true,
			ipv6: true,
			mark: 0x10000,
			mark_mask: 0x1f000,
			table_start: 100,
			switch_mode: "secured",
			sticky: 600,
			default_target: "balance",
			/* design-v2 2.1 */
			mode: "router",
			respect_foreign_mark: true,
			proxy_mark: 0,
			auto_rollback: true,
			rule_priority: 1000,
			/* design-v2 9.2：与 Open-Box/sing-box 共存的保留 mark 与 FakeIP 排除网段 */
			reserved_marks: [0x2024],
			fakeip_cidrs: ["198.19.0.0/16"],
			fakeip_cidr: "198.19.0.0/16"
		},
		ifaces: [],
		balance: { enabled: true, mode: "hash", members: [], sticky: 0, operator_priority: [] },
		/* design-v2 2.4 */
		geo: {
			enabled: true,
			auto_update: true,
			daily_time: "04:00",
			cn_direct: false,
			cn_target: "main",
			cn_fallback_target: "balance",
			cn_fallback_target6: "balance",
			source: [],
			last_update: ""
		},
		policies: [],
		byName: {}
	};

	let cursor = null;
	let cerr = null;

	if (sw__uci_mod == null) {
		sw_logx("run", "err", "ucode-mod-uci 不可用，无法读取 /etc/config/smartwan，使用内置默认值");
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
		sw_logx("run", "err", "创建 uci 游标失败，使用内置默认值：" + ((cerr == null) ? "未知原因" : cerr));
		sw_model_operator_resolve(m, status);
		return m;
	}

	sw__model_settings(m, cursor);
	sw__model_ifaces(m, cursor);
	sw__model_balance(m, cursor);
	/* v3 订阅出口：依赖 ifaces（默认线路）与运行态 openbox.json */
	sw__model_openbox(m, cursor, status);
	/* geo 段依赖 byName 校验 cn_target，必须排在 ifaces 之后 */
	sw__model_geo(m, cursor);
	sw__model_policies(m, cursor);

	/* design-v2 2.2：运营商识别（auto 时查 GEO 库）——放在最后，确保所有线路已就绪 */
	sw_model_operator_resolve(m, status);

	/*
	 * proxy_line / proxy_line6 空值 = 自动选「第一条非主路由线路」，并**写回 uci**：
	 * 用户在 uci / LuCI 里直接看到选中的实际线路名（不再是一团「空 = 自动」）。
	 * 幂等：写回后下次加载读到非空值，不会再自动改写。
	 * （route.uc 仍保留空值兜底解析，写回失败也不影响数据面。）
	 */
	let pline = m["settings"]["proxy_line"];
	let pline6 = m["settings"]["proxy_line6"];
	let auto_commit = false;
	let ref4 = (type(pline) == "string") ? pline : "";

	/* 1) proxy_line（v4）空 → 自动选第一条非主路由 v4 线路 */
	if (type(pline) != "string" || length(pline) == 0) {
		let auto4 = sw__model_first_non_main(m, "v4");

		if (auto4 != null) {
			m["settings"]["proxy_line"] = auto4;
			m["settings"]["proxy_line_resolved"] = auto4;
			try { sw_run("uci set smartwan.settings.proxy_line='" + auto4 + "'", 10); auto_commit = true; } catch (e) { }
			ref4 = auto4;
		}
	}

	/* 2) proxy_line6（v6）空 → 自动选「与 v4 参考线路同运营商」的 v6 线路；找不到则退化第一条非主路由 v6 */
	if (type(pline6) != "string" || length(pline6) == 0) {
		let auto6 = sw__model_same_op_line(m, ref4, "v6");

		if (auto6 == null)
			auto6 = sw__model_first_non_main(m, "v6");

		if (auto6 != null) {
			m["settings"]["proxy_line6"] = auto6;
			m["settings"]["proxy_line6_resolved"] = auto6;
			try { sw_run("uci set smartwan.settings.proxy_line6='" + auto6 + "'", 10); auto_commit = true; } catch (e) { }
		}
	}

	if (auto_commit) {
		try { sw_run("uci commit smartwan", 10); } catch (e) { }
	}

	/* 首次固化后：若识别出多个运营商，自动生成运营商分流 + 国内负载均衡策略 */
	if (m["first_persist"] == true) {
		try { sw__model_auto_policies(m); }
		catch (e) { sw_logx("policy", "warn", "自动生成策略异常：" + sw__errstr(e)); }
	}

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
		mode: "hash",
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
		res["mode"] = (type(bal["mode"]) == "string") ? bal["mode"] : "hash";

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
			operator_ipip_ip: iface["operator_ipip_ip"],
			operator_ipip_org: iface["operator_ipip_org"],
			operator_cgnat: (type(iface["operator_cgnat"]) == "bool") ? iface["operator_cgnat"] : false,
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

		sw_logx("balance", "notice", "所有主线路均不可用，启用备用线路参与调度");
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
 *   synthetic: true 表示 geo.cn_direct=1 时自动生成的内置分流规则（固定排在最后）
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
			sw_logx("policy", "warn", sprintf("策略 %s 的 target '%s' 既不是已定义线路名也不是 balance/main/block/proxy，跳过该策略",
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
					sw_logx("policy", "warn", sprintf("策略 %s 的 src_iface '%s' 不是合法的设备名，已忽略",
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
				sw_logx("geo", "warn", sprintf("策略 %s 的 match_geo '%s' 非法（cn/not_cn/telecom/unicom/mobile/cernet），按不限制处理",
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
			sw_logx("policy", "warn", sprintf("策略 %s 存在非法字段，整条丢弃：%s", name, sw__join(bad, "; ")));
			continue;
		}

		/* 混合地址族导致永不命中：提前告警（生成端仍按族分别出规则） */
		if (length(src4) > 0 && length(src6) > 0 && length(dst4) > 0 && length(dst6) == 0)
			sw_logx("policy", "notice", sprintf("策略 %s 同时含 v4/v6 源地址但目标地址只有 v4，IPv6 侧不会命中", name));

		if (length(dst4) > 0 && length(dst6) > 0 && length(src4) > 0 && length(src6) == 0)
			sw_logx("policy", "notice", sprintf("策略 %s 同时含 v4/v6 目标地址但源地址只有 v4，IPv6 侧不会命中", name));

		let np = {
			name: name,
			priority: int(p["priority"]),
			seq: int(p["seq"]),
			label: (type(p["label"]) == "string") ? p["label"] : "",
			family: (type(p["family"]) == "string") ? p["family"] : "both",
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

	/*
	 * design-v2 2.5/3.4：cn_direct=1 时生成两条内置分流规则。
	 *
	 * 顺序很关键：内置规则永远排在**所有用户策略之后**。
	 * 它们是「其余流量怎么处置」的兜底（国内直连 / 非国内走代理），不是门禁：
	 * 以前按 priority 50/60 混排，而用户策略默认 priority=100，于是
	 * `geo.cn_fallback_target` 生成的 `非国内 → counter return` 会先命中，
	 * 用户写的「某域名/某 IP 走某条线」永远轮不到 —— 域名的线路分配看起来完全不生效。
	 */
	let user = sw__sort_by_priority(out);

	/* v3：订阅策略排在所有用户策略之后、内置 GEO 兜底之前。
	 * 用户手写的同名目标策略优先；订阅策略只是把代理服务器地址固定到所选出口。 */
	let obs = sw_model_openbox_policies(m);

	for (let oi = 0; oi < length(obs); oi++)
		sw__push(user, obs[oi]);

	let extra = sw__sort_by_priority(sw_model_geo_split(m));

	for (let i = 0; i < length(extra); i++)
		sw__push(user, extra[i]);

	return user;
}

/*
 * 内置分流规则（design-v2 3.4）：
 *   match_geo=cn     -> geo.cn_target（默认 main = counter return）
 *   match_geo=not_cn -> geo.cn_fallback_target（默认 balance，接代理时设 proxy）
 * 仅当 geo.enabled && geo.cn_direct && settings.mode=router 时生成；
 * failover 模式不生成任何 GEO 分流（design-v2 3.5）。
 *
 * **排序**：sw__model_policies() 会把这两条固定排在所有用户策略之后，
 * 它们是「其余流量」的兜底处置，不是门禁（详见那里的注释）。
 * priority 字段仅用于 UI 展示，不参与它们与用户策略的先后。
 * 返回的条目与 sw_model_policy_targets() 的元素同构（多一个 synthetic:true）。
 */
function sw_model_geo_split(m) {
	let out = [];

	if (type(m) != "object")
		return out;

	let geo = sw__obj(m["geo"]);
	let settings = sw__obj(m["settings"]);

	/* 非国内分流独立生效：不再依赖 cn_direct（国内直连分流已移除，避免抢占策略路由）。
	 * 只要 GEO 启用且非 failover 模式，就按 cn_fallback_target / cn_fallback_target6 生成规则。 */
	if (!sw_bool(geo["enabled"]))
		return out;

	if (settings["mode"] == "failover")
		return out;

	let byName = sw__obj(m["byName"]);

	let mk = function(name, prio, sq, label, geoq, tgt, fam) {
		let t = (type(tgt) == "string" && length(tgt) > 0) ? tgt : "balance";
		let rt = sw__model_resolve_target(byName, t);

		if (rt == null) {
			sw_logx("policy", "warn", sprintf("内置分流规则 %s 的目标 '%s' 非法，跳过该规则", name, t));
			return null;
		}

		/* target=balance 时该方向本来就由默认调度处理，再生成规则只是多一条永不生效的
		 * 兜底（且会干扰 counters/诊断的可读性），因此不生成该条（与 geo.uc 的约定一致）。 */
		if (rt["kind"] == "balance") {
			sw_logx("policy", "debug", sprintf("内置分流规则 %s 的目标是 balance（已由默认调度覆盖），不单独生成规则", name));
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
			family: fam,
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

	/* 国内直连分流（cn_target）已移除：国内流量交回策略路由（运营商分流/负载均衡），
	 * 不再生成 auto_cn 抢占。只保留「非国内」分流，拆双栈，接口按族过滤。 */
	let b4 = mk("geo_not_cn", 60, -1, "内置：非国内分流", "not_cn", geo["cn_fallback_target"], "ipv4");

	if (type(b4) == "object")
		sw__push(out, b4);

	let b6 = mk("geo_not_cn6", 60, -1, "内置：非国内分流（IPv6）", "not_cn", geo["cn_fallback_target6"], "ipv6");

	if (type(b6) == "object")
		sw__push(out, b6);

	return sw__sort_by_priority(out);
}
