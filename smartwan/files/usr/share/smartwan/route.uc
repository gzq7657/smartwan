/*
 * -----------------------------------------------------------------------------
 * smartwan —— 路由 / 策略路由下发（route.uc）
 * -----------------------------------------------------------------------------
 * 用途：
 *   按 design.md 4.3 为每条线路维护「独立路由表 + ip rule」：
 *     ip  route replace default via <gw4> dev <dev> src <src4> table <T>
 *     ip -6 route replace default via <gw6> dev <dev> src <src6> table <T>
 *     ip    rule add fwmark <mark>/<mask> table <T> priority <rule_priority + index>
 *     ip -6 rule add fwmark <mark>/<mask> table <T> priority <rule_priority + index>
 *   全部操作幂等；旧状态记在 /var/run/smartwan/applied.json，配置变更后能清理
 *   已删除线路的 rule 与表。网关/设备/源地址来自
 *   `ubus call network.interface.<network> status`（ucode ubus 模块，失败兜底）。
 *
 * 载入方式（design.md 6.2）：
 *   由 smartwand 用 include("/usr/share/smartwan/route.uc") 载入（在 common.uc、
 *   model.uc 之后，nft.uc 之前）。顶层 `function sw_xxx()` 即全局函数。
 *
 * 导出函数（design.md 6.3 契约，函数名/签名不得改动）：
 *   sw_route_status(network)      -> { up, dev, src4, gw4, src6, gw6 }
 *   sw_route_apply(m, status)     -> { applied:[record...], errors:[...], rule_priority:N }
 *   sw_route_cleanup(applied)     -> { removed:[...], errors:[...] }
 *   sw_route_flush_conntrack(mark)-> { ok, mode:"mark"|"all", errors:[...] }
 *
 * applied 记录形状（同时也是 applied.json.ifaces 的值）：
 *   { name, network, index, mark:"0x10000", mask:"0xff0000", table:100, prio:100,
 *     rule_base:100, state:"online"|"down", v4:{gw,src,dev}|null, v6:{gw,src,dev}|null }
 *   注：prio = rule_base + index；rule_base 是「ip rule 优先级避让」后的最终基数
 *   （design-v2 9.2-3，避免与 Open-Box/sing-box 手工/内核规则同优先级）。
 *
 * 依赖：
 *   ip（busybox/iproute2）、conntrack（可选，缺失只影响 flush）；common.uc 的
 *   sw_run / sw_hex / sw_hexstr / sw_log / ubus 封装 / 地址校验工具。
 *   不 import/require 任何本地 .uc 文件。
 * -----------------------------------------------------------------------------
 */

/* ------------------------------------------------------------------ ip rule 优先级避让 */

/*
 * 判断一条 `ip rule show` 行是否属于本插件：
 *   ① 本插件规则形如 `100: from all fwmark 0x11000/0xff0000 lookup 100`，
 *      fwmark 的**掩码部分**等于 settings.mark_mask；或
 *   ② 它的 lookup 表号落在本插件表号区间 [table_start, table_start+15]（配置改了 mask 时
 *      旧规则仍能被正确识别，不至于把自己的规则当成占用导致 base 一路漂移）。
 * 只有本插件规则参与避让计算时被排除。
 */
function sw__route_rule_is_ours(ln, maskstr, tstart) {
	let k = sw__index_of(ln, "fwmark");

	if (k >= 0) {
		let rest = sw__trim(substr(ln, k + 6));

		if (length(rest) > 0) {
			let sp = sw__index_of(rest, " ");
			let tok = (sp < 0) ? rest : substr(rest, 0, sp);
			let slash = sw__index_of(tok, "/");

			if (slash >= 0 && sw__lc(substr(tok, slash + 1)) == sw__lc(maskstr))
				return true;
		}
	}

	let lk = sw__index_of(ln, "lookup ");

	if (lk >= 0) {
		let rest = sw__trim(substr(ln, lk + 7));

		if (length(rest) > 0) {
			let sp = sw__index_of(rest, " ");
			let tok = (sp < 0) ? rest : substr(rest, 0, sp);

			if (sw__is_digits(tok)) {
				let t = int(tok, 10);

				if (tstart > 0 && t >= tstart && t < tstart + 16)
					return true;
			}
		}
	}

	return false;
}

/* 收集 `ip rule show` / `ip -6 rule show` 输出里的优先级占用（本插件规则不算占用） */
function sw__route_prio_collect(text, maskstr, tstart, out) {
	if (type(text) != "string")
		return;

	let lines = sw__split(text, "\n");

	for (let i = 0; i < length(lines); i++) {
		let ln = sw__trim(lines[i]);

		if (length(ln) == 0)
			continue;

		/* 行首是 "<priority>:" */
		let colon = sw__index_of(ln, ":");

		if (colon <= 0 || colon > 6)
			continue;

		let num = substr(ln, 0, colon);

		if (!sw__is_digits(num))
			continue;

		let prio = int(num, 10);

		if (sw__route_rule_is_ours(ln, maskstr, tstart)) {
			out["ours"] = out["ours"] + 1;
			continue;
		}

		out["occupied"][prio] = true;
		out["foreign"] = out["foreign"] + 1;

		if (out["first"] < 0 || prio < out["first"])
			out["first"] = prio;
	}
}

function sw__route_prio_scan(maskstr, tstart) {
	let out = { occupied: {}, ours: 0, foreign: 0, first: -1 };

	let r = sw_run("ip rule show", 15);

	sw__route_prio_collect(r["out"], maskstr, tstart, out);

	let r6 = sw_run("ip -6 rule show", 15);

	sw__route_prio_collect(r6["out"], maskstr, tstart, out);

	return out;
}

/*
 * 选一个空闲的 16 宽优先级窗口：从 base0 开始，每次 +50，最多试 20 次。
 * 命中占用就继续往低优先级（数值更大）方向顺延；全被占则回退原 base（失败）。
 */
function sw__route_prio_pick(base0, span, occupied) {
	let tries = 20;

	for (let k = 0; k < tries; k++) {
		let cand = base0 + k * 50;
		let free = true;

		if (cand > 32000)
			break;

		for (let p = cand; p < cand + span; p++) {
			if (occupied[p]) {
				free = false;
				break;
			}
		}

		if (free)
			return { base: cand, tried: k, failed: false };
	}

	return { base: base0, tried: tries, failed: true };
}

/* ------------------------------------------------------------------ 状态查询 */

function sw__ubus_addr4(v, dflt) {
	let n = sw__norm_v4(v);

	return (n != null) ? n : dflt;
}

function sw__ubus_addr6(v, dflt) {
	let n = sw__norm_v6(v);

	return (n != null) ? n : dflt;
}

function sw__ubus__mask_is_zero(mask) {
	if (type(mask) == "int")
		return mask == 0;

	if (type(mask) == "string")
		return sw__trim(mask) == "0";

	return false;
}

/*
 * 从 ubus 的 ipv6-address 列表里挑一个可用的源地址：
 *   全局单播 > ULA > （链路本地 / 回环一律不要）。都没有返回 null。
 * PPPoE/LTE 口的 ipv6-address 经常只有一条 fe80::/128，绝不能把它当公网 IPv6 用。
 */
function sw__ubus_pick_v6(arr) {
	let fallback = null;

	if (type(arr) != "array")
		return null;

	for (let i = 0; i < length(arr); i++) {
		let e = arr[i];

		if (type(e) != "object")
			continue;

		let a = sw__ubus_addr6(e["address"], null);

		if (a == null)
			continue;

		let cls = sw__v6_class(a);

		if (cls == "public")
			return a;

		if (cls == "ula" && fallback == null)
			fallback = a;
	}

	return fallback;
}

/* 接口未就绪的日志去重表（每条线路只记一次状态变化） */
let sw__rt_down_logged = {};

/*
 * sw_route_status(network)
 *   ubus 查询单条逻辑接口的 L3 信息。任一步失败都返回“未就绪”的空结构，
 *   绝不抛异常（design 4.3：无默认路由 -> 不下发、state=down）。
 */
function sw_route_status(network) {
	let out = { up: false, dev: null, src4: null, gw4: null, src6: null, gw6: null };

	if (type(network) != "string" || length(network) == 0) {
		sw_logx("balance", "warn", "sw_route_status: network 为空");
		return out;
	}

	let obj = "network.interface." + network;
	let reply = sw__ubus_call(obj, "status", {});

	if (type(reply) != "object") {
		sw_logx("balance", "notice", sprintf("ubus 查询 %s 失败（接口不存在或 ubus 不可用），按未就绪处理", obj));
		return out;
	}

	out["up"] = sw_bool(reply["up"]);

	let dev = reply["l3_device"];

	if (type(dev) != "string" || length(dev) == 0)
		dev = reply["device"];

	/* 设备名要拼进 shell 命令，先做白名单校验 */
	if (!sw__is_token(dev)) {
		if (dev != null)
			sw_logx("balance", "warn", sprintf("接口 %s 的 l3_device '%s' 含不安全字符，忽略", network, dev));

		dev = null;
	}

	out["dev"] = dev;

	/* ---- IPv4 默认路由 ---- */
	let rt4 = reply["route"];

	if (type(rt4) == "array") {
		for (let i = 0; i < length(rt4); i++) {
			let r = rt4[i];

			if (type(r) != "object")
				continue;

			if (r["target"] != "0.0.0.0" || !sw__ubus__mask_is_zero(r["mask"]))
				continue;

			let gw = sw__ubus_addr4(r["nexthop"], null);

			if (gw == null)
				continue;

			out["gw4"] = gw;
			out["src4"] = sw__ubus_addr4(r["source"], null);
			break;
		}
	}

	if (out["src4"] == null) {
		let a4 = reply["ipv4-address"];

		if (type(a4) == "array") {
			for (let i = 0; i < length(a4); i++) {
				if (type(a4[i]) != "object")
					continue;

				let a = sw__ubus_addr4(a4[i]["address"], null);

				if (a == null)
					continue;

				/* 回环/链路本地不是可用的出口源地址 */
				if (sw__is_link_local(a) || sw__v4_class(a) == "loopback")
					continue;

				out["src4"] = a;
				break;
			}
		}
	}

	/*
	 * ---- IPv6 默认路由 ----
	 * netifd 把 **v4 与 v6 的默认路由都放在 status.route 里**（v6 的 target 是 "::"），
	 * 只有部分实现/旧版本才单列出 `ipv6-route`。以前只扫 ipv6-route，于是 gw6 恒为 null，
	 * 表现为「线路接口没有获取到网关」，IPv6 侧永远不下发默认路由。
	 * 两个键都扫，顺序不重要（同一个 status 里不会重复给出默认路由）。
	 */
	let rt6lists = [reply["ipv6-route"], reply["route"]];

	for (let k = 0; k < length(rt6lists); k++) {
		let rt6 = rt6lists[k];

		if (out["gw6"] != null)
			break;

		if (type(rt6) != "array")
			continue;

		for (let i = 0; i < length(rt6); i++) {
			let r = rt6[i];

			if (type(r) != "object")
				continue;

			if (r["target"] != "::" || !sw__ubus__mask_is_zero(r["mask"]))
				continue;

			let gw = sw__ubus_addr6(r["nexthop"], null);

			if (gw == null)
				continue;

			out["gw6"] = gw;

			/* route.source 通常是 「<前缀>/<len>」，不是单个地址 —— 别当 src6 用 */
			let src = sw__ubus_addr6(r["source"], null);

			if (src != null && !sw__is_link_local(src))
				out["src6"] = src;

			break;
		}
	}

	/*
	 * src6 兜底：只从「非链路本地」地址里挑（全局单播优先，ULA 次之）。
	 * 以前直接取 ipv6-address[0]，PPPoE 口第一个恰好是 fe80::，于是 IPv4-only 线路
	 * 的「公网 IP」栏里会多出一个局域网 IPv6 地址。
	 */
	if (out["src6"] == null)
		out["src6"] = sw__ubus_pick_v6(reply["ipv6-address"]);

	/* 同一条禁用线路每 3 秒查一次，日志只记一次状态变化，避免刷屏 */
	let key = "rt:" + network;

	if (!out["up"]) {
		if (sw__rt_down_logged[key] != true) {
			sw__rt_down_logged[key] = true;
			sw_logx("balance", "info", sprintf("接口 %s 当前未就绪（up=false dev=%s gw4=%s gw6=%s）",
			                       network, out["dev"] == null ? "-" : out["dev"],
			                       out["gw4"] == null ? "-" : out["gw4"],
			                       out["gw6"] == null ? "-" : out["gw6"]));
		}
	}
	else {
		sw__rt_down_logged[key] = false;
	}

	return out;
}

/* ------------------------------------------------------------------ L3 汇总 */

/* status 里已带 dev/gw4/src4 时直接用，缺失再走 ubus 查询 */
function sw__route_l3(iface, status) {
	let l3 = { up: false, dev: null, gw4: null, src4: null, gw6: null, gw6ok: false,
	           gw6src: null, source: "ubus" };
	let st = sw__status_find(status, iface["name"]);
	let have_status = false;

	if (type(st) == "object") {
		let dev = st["dev"];

		if (type(dev) == "string" && sw__is_token(dev)) {
			l3["dev"] = dev;
			have_status = true;
		}

		let gw4 = sw__norm_v4(st["gw4"]);

		if (gw4 != null) {
			l3["gw4"] = gw4;
			l3["src4"] = sw__norm_v4(st["src4"]);
			have_status = true;
		}

		let gw6 = sw__norm_v6(st["gw6"]);

		if (gw6 != null) {
			l3["gw6"] = gw6;
			l3["gw6src"] = sw__norm_v6(st["src6"]);
			have_status = true;
		}

		if (have_status)
			l3["source"] = "status";
	}

	if (l3["dev"] == null || (l3["gw4"] == null && l3["gw6"] == null)) {
		let q = null;

		try { q = sw_route_status(iface["network"]); } catch (e) { q = null; }

		if (type(q) == "object") {
			if (l3["dev"] == null && type(q["dev"]) == "string" && sw__is_token(q["dev"]))
				l3["dev"] = q["dev"];

			if (l3["gw4"] == null)
				l3["gw4"] = sw__norm_v4(q["gw4"]);

			if (l3["src4"] == null)
				l3["src4"] = sw__norm_v4(q["src4"]);

			if (l3["gw6"] == null)
				l3["gw6"] = sw__norm_v6(q["gw6"]);

			if (l3["gw6src"] == null)
				l3["gw6src"] = sw__norm_v6(q["src6"]);

			l3["up"] = sw_bool(q["up"]);
		}
	}

	return l3;
}

/* ------------------------------------------------------------------ 命令拼装 */

function sw__route_cmd_v4(gw, dev, src, table) {
	let cmd = "ip route replace default via " + gw + " dev " + dev;

	if (type(src) == "string" && length(src) > 0)
		cmd = cmd + " src " + src;

	return cmd + " table " + table;
}

function sw__route_cmd_v6(gw, dev, src, table) {
	let cmd = "ip -6 route replace default via " + gw + " dev " + dev;

	if (type(src) == "string" && length(src) > 0)
		cmd = cmd + " src " + src;

	return cmd + " table " + table;
}

function sw__route_cmd_rule(fam, markstr, maskstr, table, prio) {
	let pre = (fam == "v6") ? "ip -6" : "ip";
	let p = int(prio);

	if (!(p > 0))
		p = table;

	return sprintf("%s rule add fwmark %s/%s table %d priority %d", pre, markstr, maskstr, table, p);
}

/* ------------------------------------------------------------------ 下发 */

/* 从 applied.json / 参数归一化出 { name: record } */
function sw__route_records(applied) {
	let map = {};

	if (type(applied) == "array") {
		for (let i = 0; i < length(applied); i++) {
			let r = applied[i];

			if (type(r) != "object")
				continue;

			let nm = r["name"];

			if (type(nm) == "string" && length(nm) > 0)
				map[nm] = r;
		}

		return map;
	}

	if (type(applied) == "object") {
		let inner = (type(applied["ifaces"]) == "object") ? applied["ifaces"] : applied;
		let ks = sw__keys(inner);

		for (let i = 0; i < length(ks); i++) {
			let k = ks[i];
			let r = inner[k];

			if (type(r) != "object")
				continue;

			if (type(r["name"]) != "string")
				r["name"] = "" + k;

			map[r["name"]] = r;
		}
	}

	return map;
}

/* 清掉一条历史记录对应的 rule 与路由表（各地址族独立，失败忽略） */
function sw__route_drop_record(rec, errors, removed) {
	let table = int(rec["table"]);
	let markstr = sw_hexstr(sw_hex(rec["mark"]));
	let maskstr = sw_hexstr(sw_hex(rec["mask"]));
	let name = (type(rec["name"]) == "string") ? rec["name"] : "?";
	let prio = int(rec["prio"]);

	if (!(prio > 0))
		prio = table;

	if (table <= 0) {
		sw_logx("balance", "warn", sprintf("历史记录 %s 没有有效表号，跳过清理", name));
		return;
	}

	sw_logx("balance", "info", sprintf("清理线路 %s 的历史路由状态：table %d mark %s/%s priority %d",
	                       name, table, markstr, maskstr, prio));

	/* priority 优先用记录里的 prio（v2 起 = rule_priority + index）；
	   老记录（v1 写入）没有 prio，退回用表号（等价于默认 rule_priority=100）。 */
	sw__exec_quiet(sprintf("ip rule del fwmark %s/%s table %d priority %d", markstr, maskstr, table, prio), 10);
	sw__exec_quiet(sprintf("ip -6 rule del fwmark %s/%s table %d priority %d", markstr, maskstr, table, prio), 10);
	sw__exec_quiet(sprintf("ip route flush table %d", table), 10);
	sw__exec_quiet(sprintf("ip -6 route flush table %d", table), 10);

	if (type(removed) == "array")
		sw__push(removed, name);
}

/* 按空白（空格/制表符）切词：ip rule show 的 "102:\tfrom all ..." 里是制表符 */
function sw__route_tokens(ln) {
	return sw__split_ws(ln);
}

/*
 * 回收「表号落在本插件段内、但不是本次计划里的规则」。
 *
 * 精确删除是按当前 settings.mark_mask 拼命令的，所以一旦 mask 被改（例如老版本默认
 * 0xff0000 不可用、现在纠正为 0x1f000），旧 mask 的规则就再也删不掉了 —— 它们优先级
 * 更靠前，会把所有打标流量仍然送进旧表（实测：所有线路流量都被送进 wan1 的表）。
 * 这里不依赖 mask，凡是 lookup 到 table_start..table_start+15 的 fwmark 规则一律先清掉，
 * 之后按计划重建。
 */
function sw__route_gc_rules(tstart, count, removed_hint) {
	let fams = [ '', '-6 ' ];
	let removed = 0;

	if (!(tstart > 0))
		return 0;

	for (let f = 0; f < length(fams); f++) {
		let r = null;

		try { r = sw_run("ip " + fams[f] + "rule show", 10); } catch (e) { r = null; }

		if (type(r) != 'object' || type(r.out) != 'string')
			continue;

		let lines = split(r.out, "\n");

		for (let i = 0; i < length(lines); i++) {
			let ln = trim(lines[i]);

			if (length(ln) == 0)
				continue;

			let toks = sw__route_tokens(ln);
			let spec = null;
			let table = -1;

			for (let k = 0; k < length(toks); k++) {
				if (toks[k] == "fwmark" && (k + 1) < length(toks))
					spec = toks[k + 1];

				if ((toks[k] == "lookup" || toks[k] == "table") && (k + 1) < length(toks))
					table = int(toks[k + 1]);
			}

			if (spec == null || table < tstart || table >= (tstart + count))
				continue;

			/* toks[0] 形如 "102:" */
			let p0 = toks[0];
			let prio = 0;

			if (substr(p0, length(p0) - 1, 1) == ":")
				prio = int(substr(p0, 0, length(p0) - 1));

			if (!(prio > 0))
				continue;

			let cmd = sprintf("ip %srule del fwmark %s table %d priority %d", fams[f], spec, table, prio);

			if (sw__exec_quiet(cmd, 10))
				removed = removed + 1;
		}
	}

	if (removed > 0) {
		sw_logx("policy", "info", sprintf("已回收 %d 条遗留 ip rule（表号在本插件段 %d-%d 内、mask 或优先级已变）",
		                       removed, tstart, tstart + count - 1));

		if (type(removed_hint) == "array")
			sw__push(removed_hint, "gc:" + removed);
	}

	return removed;
}

/*
 * sw_route_apply(m, status)
 *   幂等下发；返回 { applied:[...], errors:[...], rule_priority:<最终基数> }。
 *   流程：① 汇总 L3 信息算计划 → ② 清理与计划不一致的历史记录 →
 *        ③ 下发 route/rule → ④ 原子写 applied.json。
 *   任何命令失败都记入 errors 并记日志，绝不抛异常。
 *
 *   design-v2 9.2-3（ip rule 优先避让）：下发前扫 `ip rule show` / `ip -6 rule show`，
 *   若 [rule_priority, rule_priority+15] 与**非本插件**规则的优先级重叠，则 +50 顺延重试
 *   （最多 20 次）；仍找不到就用原 base 并 warn。最终 base 记入 applied 每条记录的
 *   rule_base，并体现在 prio（= rule_base + index）上。
 */
function sw_route_apply(m, status) {
	let res = { applied: [], errors: [], rule_priority: 0 };

	if (type(m) != "object") {
		sw_logx("run", "err", "sw_route_apply: 模型为空，拒绝下发");
		sw__push(res["errors"], "模型为空");
		return res;
	}

	let settings = sw__obj(m["settings"]);
	let enabled = sw_bool(settings["enabled"]);
	let ipv6_on = sw_bool(settings["ipv6"]);
	let maskstr = sw_hexstr(sw_hex(settings["mark_mask"]));
	/* ip rule 优先级基数：第 i 条线路用 rule_priority + i（默认 100）。
	   必须小于代理插件常用优先级（1000+），才能保证「smartwan 先选线」。 */
	let prio_base = int(settings["rule_priority"]);

	if (!(prio_base > 0))
		prio_base = 100;

	/* ---- ① 前置：ip rule 优先级避让（design-v2 9.2-3） ---- */
	let tstart = int(settings["table_start"]);

	if (!(tstart > 0))
		tstart = 100;

	/* 先回收本表段内的遗留规则，否则旧 mask 的规则会继续抢在计划前面命中；
	   同时它必须在优先级扫描之前跑，否则本插件自己的老规则会被当成"别人占用"而让基数漂移 */
	sw__route_gc_rules(tstart, 16, null);

	let scan = sw__route_prio_scan(maskstr, tstart);
	let pick = sw__route_prio_pick(prio_base, 16, scan["occupied"]);
	let rule_base = int(pick["base"]);

	if (sw_bool(pick["failed"])) {
		sw_logx("policy", "warn", sprintf("ip rule 优先级 %d-%d 及其后的 %d 个窗口均被占用，回退原基数 %d（可能与其它插件同优先级）",
		                       prio_base, prio_base + 15, int(pick["tried"]), prio_base));
	}
	else if (rule_base != prio_base) {
		sw_logx("policy", "info", sprintf("检测到 ip rule 优先级 %d-%d 被占用（本插件之外共 %d 条规则），改用 %d-%d",
		                       prio_base, prio_base + 15, int(scan["foreign"]), rule_base, rule_base + 15));
	}

	res["rule_priority"] = rule_base;

	let path = sw_state_dir() + "/applied.json";
	let oldmap = sw__route_records(sw_read_json(path));
	let ifaces = m["ifaces"];

	if (type(ifaces) != "array")
		ifaces = [];

	/* ---- ① 计划 ---- */
	let plan = {};

	for (let i = 0; i < length(ifaces); i++) {
		let f = ifaces[i];

		if (type(f) != "object")
			continue;

		if (!enabled || !sw_bool(f["enabled"]))
			continue;

		let name = f["name"];
		let l3 = sw__route_l3(f, status);
		let fam = f["family"];
		let want4 = (fam == "both" || fam == "ipv4");
		let want6 = ((fam == "both" || fam == "ipv6") && ipv6_on);
		let table = int(f["table"]);
		let mark = int(f["mark"]);
		let entry = {
			name: name,
			network: f["network"],
			index: int(f["index"]),
			mark: sw_hexstr(mark),
			mask: maskstr,
			table: table,
			prio: rule_base + int(f["index"]),
			rule_base: rule_base,
			state: "down",
			v4: null,
			v6: null
		};

		if (l3["dev"] == null) {
			sw_logx("balance", "notice", sprintf("线路 %s（network %s）没有可用设备，不下发路由", name, f["network"]));
		}
		else if (want4 && l3["gw4"] == null && (!want6 || l3["gw6"] == null)) {
			sw_logx("balance", "notice", sprintf("线路 %s 未取得默认网关（可能未拨号/未就绪），不下发路由", name));
		}
		else {
			if (want4 && l3["gw4"] != null) {
				entry["v4"] = { gw: l3["gw4"], src: l3["src4"], dev: l3["dev"] };
			}
			else if (want4) {
				sw_logx("balance", "notice", sprintf("线路 %s 缺少 IPv4 默认网关，仅下发 IPv6", name));
			}

			if (want6 && l3["gw6"] != null) {
				entry["v6"] = { gw: l3["gw6"], src: l3["gw6src"], dev: l3["dev"] };
			}
			else if (want6) {
				sw_logx("balance", "debug", sprintf("线路 %s 缺少 IPv6 默认网关，仅下发 IPv4", name));
			}
		}

		if (entry["v4"] != null || entry["v6"] != null)
			entry["state"] = "online";

		plan[name] = entry;
	}

	/* ---- ② 清理与计划不一致的历史记录（先清后建，避免表号复用被误清） ---- */
	let old_names = sw__keys(oldmap);

	for (let i = 0; i < length(old_names); i++) {
		let k = old_names[i];
		let o = oldmap[k];
		let n = plan[k];

		if (type(n) == "object"
		    && int(n["table"]) == int(o["table"])
		    && sw_hex(n["mark"]) == sw_hex(o["mark"])
		    /* base 因避让而漂移时，旧 prio 的 rule 必须清掉，否则会留下重复规则 */
		    && int(n["prio"]) == int(o["prio"])
		    && ((n["v4"] != null) == (o["v4"] != null))
		    && ((n["v6"] != null) == (o["v6"] != null)))
			continue;

		sw__route_drop_record(o, res["errors"], null);
	}

	/* ---- ③ 下发 ---- */
	let plan_names = sw__keys(plan);

	for (let i = 0; i < length(plan_names); i++) {
		let k = plan_names[i];
		let e = plan[k];
		let name = e["name"];
		let dev = null;

		if (e["v4"] != null)
			dev = e["v4"]["dev"];
		else if (e["v6"] != null)
			dev = e["v6"]["dev"];

		if (dev == null)
			continue;

		if (e["v4"] != null) {
			let cmd = sw__route_cmd_v4(e["v4"]["gw"], e["v4"]["dev"], e["v4"]["src"], e["table"]);

			if (sw__exec_ok(cmd, res["errors"], sprintf("线路 %s IPv4 默认路由", name), 15)) {
				sw__exec_rule(sw__route_cmd_rule("v4", e["mark"], e["mask"], e["table"], e["prio"]),
				              res["errors"], sprintf("线路 %s IPv4 策略规则", name));
			}
			else {
				e["v4"] = null;
			}
		}

		if (e["v6"] != null) {
			let cmd = sw__route_cmd_v6(e["v6"]["gw"], e["v6"]["dev"], e["v6"]["src"], e["table"]);

			if (sw__exec_ok(cmd, res["errors"], sprintf("线路 %s IPv6 默认路由", name), 15)) {
				sw__exec_rule(sw__route_cmd_rule("v6", e["mark"], e["mask"], e["table"], e["prio"]),
				              res["errors"], sprintf("线路 %s IPv6 策略规则", name));
			}
			else {
				e["v6"] = null;
			}
		}

		if (e["v4"] == null && e["v6"] == null)
			e["state"] = "down";

		sw__push(res["applied"], e);
	}

	/* ---- ④ 落盘 ---- */
	let state = { updated: sw_mono(), settings: { mark_mask: maskstr, ipv6: ipv6_on, rule_priority: rule_base }, ifaces: {} };

	for (let i = 0; i < length(plan_names); i++) {
		let k = plan_names[i];

		state["ifaces"][k] = plan[k];
	}

	if (!sw_write_json(path, state))
		sw__push(res["errors"], "写入 " + path + " 失败");

	sw_logx("balance", "notice", sprintf("路由下发完成：%d 条线路，%d 个错误",
	                         length(res["applied"]), length(res["errors"])));

	return res;
}

/*
 * sw_route_cleanup(applied)
 *   applied 可为：sw_route_apply 返回的数组 / {ifaces:{...}} / null（读 applied.json）。
 *   删除对应 rule 与路由表，并（当输入为 null 时）清空 applied.json。
 */
function sw_route_cleanup(applied) {
	let res = { removed: [], errors: [] };
	let path = sw_state_dir() + "/applied.json";
	let from_file = false;
	let map = null;

	if (applied == null) {
		from_file = true;
		map = sw__route_records(sw_read_json(path));
	}
	else {
		map = sw__route_records(applied);
	}

	let rec_names = sw__keys(map);

	for (let i = 0; i < length(rec_names); i++)
		sw__route_drop_record(map[rec_names[i]], res["errors"], res["removed"]);

	if (from_file) {
		let empty = { updated: sw_mono(), ifaces: {} };

		if (!sw_write_json(path, empty))
			sw__push(res["errors"], "写入 " + path + " 失败");
	}

	if (length(res["removed"]) > 0)
		sw_logx("balance", "notice", sprintf("清理完成：%d 条历史线路状态", length(res["removed"])));

	return res;
}

/* ------------------------------------------------------------------ conntrack */

/*
 * sw_route_flush_conntrack(mark)
 *   design 4.3：switch_mode=fast 时按 mark 清会话，失败回退全清。
 *   mark 可为整数或 "0x11000"；为空/0 时直接全清。
 */
function sw_route_flush_conntrack(mark) {
	let res = { ok: false, mode: null, errors: [] };
	let val = sw_hex(mark);
	let markstr = null;

	if (val != null && val > 0)
		markstr = sw_hexstr(val);

	if (markstr != null) {
		let r = sw_run("conntrack -D --mark " + markstr, 20);

		if (r["code"] == 0) {
			res["ok"] = true;
			res["mode"] = "mark";

			sw_logx("balance", "info", "已清理 mark " + markstr + " 的会话");

			return res;
		}

		sw_logx("balance", "warn", sprintf("按 mark %s 清理会话失败(code %d)：%s，回退全清",
		                       markstr, r["code"], sw__trim(r["out"])));
	}

	let r2 = sw_run("conntrack -F", 30);

	if (r2["code"] == 0) {
		res["ok"] = true;
		res["mode"] = "all";

		sw_logx("balance", "notice", "已全量清理 conntrack 会话");

		return res;
	}

	let msg = sprintf("清理会话失败(code %d)：%s", r2["code"], sw__trim(r2["out"]));

	sw_logx("policy", "err", msg);
	sw__push(res["errors"], msg);

	return res;
}
