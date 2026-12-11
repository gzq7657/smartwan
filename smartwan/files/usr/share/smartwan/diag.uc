/*
 * -----------------------------------------------------------------------------
 * smartwan —— 诊断报告（diag.uc）
 * -----------------------------------------------------------------------------
 * 契约：docs/design-v2.md 第 4 节（diag.uc 一行）与第 5 节（ubus `diag` -> { text }）。
 *
 * 导出：
 *   sw_diag() -> string        纯文本诊断报告（多段落，可直接下载成 .txt 发给别人看）
 *
 * 报告包含（对应契约里点名的每一项）：
 *   [1] 守护进程与状态文件概要（/var/run/smartwan/status.json）
 *   [2] 本插件 nft 表内容（nft list table inet smartwan，超长自动截断）
 *   [3] 系统 nft 表清单（nft list tables，看有没有外部插件共存）
 *   [4] ip rule / ip -6 rule
 *   [5] 本插件各路由表内容（按 applied.json 里的表号逐张看）
 *   [6] conntrack（**只**按本插件 mark 过滤，避免把用户隐私会话全打出来）
 *   [7] 本插件最近日志（logread，最多 30 行）
 *   [8] GEO 库状态（geo.uc 存在则调 sw_geo_status()，否则只看 /usr/share/smartwan/data）
 *   [9] 快照列表（snapshot.uc）
 *  [10] 代理兼容审计摘要（proxy.uc，只列检出/冲突条数与前几条原因）
 *  [11] 自建域名解析（策略域名现在解析到哪些真实 IP、集合里有没有元素）
 *  注：[1] 里还有每条线路的运营商 / 识别来源（ipip 实测 或 geo 库）/ 实测出口地址
 *
 * 只读约束：本文件只执行查询命令（nft list / ip rule show / ip route show /
 * conntrack -L / logread / ls），不修改任何运行状态。
 *
 * 载入方式（design.md 6.2）：smartwand 最后 include 本文件（在 proxy.uc 之后），
 * 顶层 function 即全局函数。内部符号统一加 sw__diag_ 前缀。
 * -----------------------------------------------------------------------------
 */

/* 报告里每类输出的最大行数（防止把整个 GEO 大集合打出来） */
let sw__diag_max_rules = 320;
let sw__diag_max_nft = 200;
let sw__diag_max_ct = 40;
let sw__diag_max_log = 30;

/* ------------------------------------------------------------------ 小工具 */

/*
 * geo.uc / snapshot.uc / proxy.uc 都是**可选**模块（可能没装或载入失败）。
 * 这里统一用"在 try/catch 里直接调用"的包装：函数不存在时得到可捕获的错误 -> 返回 null，
 * 报告里对应段落降级为"该模块不可用"，绝不影响其它段落。
 */
function sw__diag_geo_status() {
	let r = null;

	try { r = sw_geo_status(); } catch (e) { r = null; }

	return (type(r) == "object") ? r : null;
}

function sw__diag_snap_list() {
	let r = null;

	try { r = sw_snap_list(); } catch (e) { r = null; }

	return (type(r) == "array") ? r : null;
}

function sw__diag_proxy_audit(m) {
	let r = null;

	try { r = sw_proxy_audit(m); } catch (e) { r = null; }

	return (type(r) == "object") ? r : null;
}

/* 秒级时间戳 -> HH:MM:SS（诊断报告里显示「最近一次解析」时间用） */
function sw__diag_hms(t) {
	if (type(t) != "int" && type(t) != "double")
		return "?";

	try {
		let lt = localtime(int(t));

		if (type(lt) == "object")
			return sprintf("%02d:%02d:%02d", lt.hour, lt.min, lt.sec);
	} catch (e) { }

	return "?";
}

/* 时间字符串（报告头用） */
function sw__diag_now_str() {
	let t = null;

	try { t = time(); } catch (e) { t = null; }

	if (type(t) != "int" && type(t) != "double")
		return "?";

	try {
		let lt = localtime(int(t));

		if (type(lt) == "object")
			return sprintf("%04d-%02d-%02d %02d:%02d:%02d",
			               lt.year, lt.mon, lt.mday, lt.hour, lt.min, lt.sec);
	} catch (e) { }

	return sprintf("%d", int(t));
}

/* 执行查询命令并把输出按行追加进 out；maxlines <= 0 表示不截断 */
function sw__diag_append(out, cmd, maxlines, timeout) {
	let r = null;

	try { r = sw_run(cmd, (timeout == null) ? 20 : timeout); } catch (e) { r = null; }

	if (type(r) != "object") {
		sw__push(out, "  （命令无法执行：" + cmd + "）");
		return;
	}

	let txt = (type(r["out"]) == "string") ? r["out"] : "";
	let lines = sw__split(txt, "\n");
	let shown = 0;
	let total = 0;

	for (let i = 0; i < length(lines); i++) {
		let l = lines[i];

		if (length(sw__trim(l)) == 0)
			continue;

		total++;

		if (maxlines > 0 && shown >= maxlines)
			continue;

		sw__push(out, "  " + l);
		shown++;
	}

	if (total == 0) {
		sw__push(out, "  （无输出，退出码 " + r["code"] + "）");

		if (type(r["out"]) == "string" && length(r["out"]) > 0)
			sw__push(out, "  " + sw__trim(r["out"]));
	}
	else if (maxlines > 0 && total > shown) {
		sw__push(out, sprintf("  …（共 %d 行，已截断到前 %d 行）", total, shown));
	}
}

/* ---- 段 ---- */

function sw__diag_head(out, num, title) {
	sw__push(out, "");
	sw__push(out, "[" + num + "] " + title);
}

/* ------------------------------------------------------------------ 各段 */

/* [1] 状态文件概要 */
function sw__diag_status(out) {
	sw__diag_head(out, 1, "守护进程状态");

	let st = sw_read_json(sw_state_dir() + "/status.json");

	if (type(st) != "object") {
		sw__push(out, "  status.json 不存在（smartwand 可能没运行或刚启动）");
	}
	else {
		sw__push(out, sprintf("  generation=%s updated=%s override=%s",
		                      (st["generation"] == null) ? "-" : "" + st["generation"],
		                      (st["updated"] == null) ? "-" : "" + st["updated"],
		                      (st["override"] == null) ? "无" : "" + st["override"]));

		let ifs = (type(st["ifaces"]) == "object") ? st["ifaces"] : {};
		let names = sw__keys(ifs);

		if (length(names) == 0) {
			sw__push(out, "  没有任何线路的运行态记录");
		}
		else {
			for (let i = 0; i < length(names); i++) {
				let nm = names[i];
				let s = ifs[nm];

				if (type(s) != "object")
					continue;

				sw__push(out, sprintf("  %-12s state=%s score=%s latency=%s loss=%s dev=%s src4=%s gw4=%s",
				                      nm,
				                      (s["state"] == null) ? "-" : "" + s["state"],
				                      (s["score"] == null) ? "-" : "" + s["score"],
				                      (s["latency"] == null) ? "-" : "" + s["latency"],
				                      (s["loss"] == null) ? "-" : "" + s["loss"],
				                      (s["dev"] == null) ? "-" : "" + s["dev"],
				                      (s["src4"] == null) ? "-" : "" + s["src4"],
				                      (s["gw4"] == null) ? "-" : "" + s["gw4"]));
			}

			/* 运营商识别方式：IPv4 线路走本线路实测 myip.ipip.net，IPv6 线路仍用 GEO 库 */
			let ocache = sw_read_json(sw_state_dir() + "/operator.json");

			if (type(ocache) != "object")
				ocache = {};

			for (let i = 0; i < length(names); i++) {
				let nm = names[i];
				let s = ifs[nm];

				if (type(s) != "object")
					continue;

				let e = (type(ocache[nm]) == "object") ? ocache[nm] : null;
				let extra;

				if (e != null) {
					if (e["ok"] == true)
						extra = sprintf("实测出口=%s（%s）",
						                (e["ip"] == null) ? "-" : "" + e["ip"],
						                (e["org"] == null) ? "-" : "" + e["org"]);
					else
						extra = "实测失败：" + ((e["error"] == null) ? "-" : "" + e["error"]);
				}
				else {
					extra = "尚无实测记录（下次下发时测）";
				}

				sw__push(out, sprintf("  %-12s 运营商=%s 来源=%s %s",
				                      nm,
				                      (s["operator"] == null) ? "-" : "" + s["operator"],
				                      (s["operator_source"] == null) ? "-" : "" + s["operator_source"],
				                      extra));
			}
		}
	}

	/* applied.json：本插件下发的表号/规则 */
	let ap = sw_read_json(sw_state_dir() + "/applied.json");

	if (type(ap) == "object" && type(ap["ifaces"]) == "object") {
		let names = sw__keys(ap["ifaces"]);

		sw__push(out, sprintf("  applied.json：%d 条线路记录", length(names)));

		for (let i = 0; i < length(names); i++) {
			let r = ap["ifaces"][names[i]];

			if (type(r) != "object")
				continue;

			sw__push(out, sprintf("  %-12s table=%s mark=%s state=%s v4=%s v6=%s",
			                      names[i],
			                      (r["table"] == null) ? "-" : "" + r["table"],
			                      (r["mark"] == null) ? "-" : "" + r["mark"],
			                      (r["state"] == null) ? "-" : "" + r["state"],
			                      (type(r["v4"]) == "object") ? "有" : "无",
			                      (type(r["v6"]) == "object") ? "有" : "无"));
		}
	}
	else {
		sw__push(out, "  applied.json 不存在（尚未下发过路由）");
	}
}

/* [2] 本插件 nft 表 */
function sw__diag_nft_own(out) {
	sw__diag_head(out, 2, "nft 表 inet smartwan");

	let r = null;

	try { r = sw_run("nft list table inet smartwan", 25); } catch (e) { r = null; }

	if (type(r) != "object" || r["code"] != 0) {
		sw__push(out, "  表不存在（总开关关闭 / 未下发 / nft 不可用）");

		if (type(r) == "object" && type(r["out"]) == "string" && length(sw__trim(r["out"])) > 0)
			sw__push(out, "  " + sw__trim(r["out"]));

		return;
	}

	sw__diag_append(out, "nft list table inet smartwan", sw__diag_max_nft, 25);
}

/* [3] 系统 nft 表清单 */
function sw__diag_nft_all(out, audit) {
	sw__diag_head(out, 3, "系统 nft 表清单");

	sw__diag_append(out, "nft list tables", 80, 20);

	if (length(audit["detected"]) > 0) {
		sw__push(out, "  检测到的外部代理插件表：");

		for (let i = 0; i < length(audit["detected"]); i++) {
			let d = audit["detected"][i];

			sw__push(out, sprintf("    - %s  table=%s  mark=%s  来源=%s",
			                      d["name"],
			                      (d["table"] == null) ? "-" : d["table"],
			                      (d["mark"] == null) ? "-" : d["mark"],
			                      (d["source"] == null) ? "-" : d["source"]));
		}
	}
}

/* [4] ip rule */
function sw__diag_rules(out) {
	sw__diag_head(out, 4, "策略路由规则");

	sw__push(out, "  IPv4 ip rule：");
	sw__diag_append(out, "ip rule show", sw__diag_max_rules, 20);

	sw__push(out, "  IPv6 ip -6 rule：");
	sw__diag_append(out, "ip -6 rule show", sw__diag_max_rules, 20);

	/* 代理出站选路：解释这些规则从哪来、当前有没有流量 */
	let ap = sw_read_json(sw_state_dir() + "/applied.json");

	if (type(ap) != "object")
		return;

	let pr = (type(ap["proxy_rules"]) == "array") ? ap["proxy_rules"] : [];
	let por = (type(ap["policy_rules"]) == "array") ? ap["policy_rules"] : [];

	if (length(pr) == 0 && length(por) == 0)
		return;

	sw__push(out, "");
	sw__push(out, "  代理出站选路（不改写代理的 mark，只按 ip rule 选路由表；ip rule 无计数器，");
	sw__push(out, "  因此「命中次数」看不到，这里用 conntrack 的活跃会话数作旁证）：");

	/* 统计每个目标地址的活跃会话数（按原始方向的 dst） */
	let act = {};
	let ct = sw_run("cat /proc/net/nf_conntrack 2>/dev/null", 5);

	if (type(ct) == "object" && type(ct["out"]) == "string") {
		let lines = split(ct["out"], "\n");

		for (let i = 0; i < length(lines); i++) {
			let ln = sw__trim(lines[i]);

			if (length(ln) == 0)
				continue;

			let toks = sw__split_ws(ln);
			let dst = null;

			for (let k = 0; k < length(toks); k++) {
				if (substr(toks[k], 0, 4) == "dst=") {
					dst = substr(toks[k], 4);
					break;
				}
			}

			if (dst == null)
				continue;

			let nrm = null;

			try { nrm = sw__norm_v6(dst); } catch (e) { nrm = null; }

			let key = (nrm != null) ? nrm : dst;

			act[key] = ((type(act[key]) == "int") ? act[key] : 0) + 1;
		}
	}

	for (let i = 0; i < length(pr); i++) {
		let r = pr[i];

		if (type(r) != "object")
			continue;

		sw__push(out, sprintf("    固定：mark %s（%s）→ table %d，priority %d",
		                      r["mark"], (r["fam"] == "v6") ? "IPv6" : "IPv4",
		                      int(r["table"]), int(r["prio"])));
	}

	/* 用 conntrack 回查「实际」走了哪条线，并与配置对照 */
	let detail = [];

	if (type(d_proxy_routes) == "function") {
		try { detail = d_proxy_routes(); } catch (e) { detail = []; }
	}

	if (length(detail) == 0) {
		for (let i = 0; i < length(pr); i++) {
			let r = pr[i];

			if (type(r) != "object")
				continue;

			sw__push(out, sprintf("    固定：mark %s（%s）→ table %d，priority %d",
			                      r["mark"], (r["fam"] == "v6") ? "IPv6" : "IPv4",
			                      int(r["table"]), int(r["prio"])));
		}

		return;
	}

	for (let i = 0; i < length(detail); i++) {
		let r = detail[i];

		if (type(r) != "object")
			continue;

		let act = [];

		for (let j = 0; j < length(r["actual"]); j++) {
			let a = r["actual"][j];
			let nm = (type(a["label"]) == "string" && length(a["label"]) > 0) ? a["label"]
			         : ((type(a["line"]) == "string") ? a["line"] : a["src"]);

			sw__push(act, nm + "×" + int(a["sessions"]));
		}

		let plan_txt = "兜底";

		if (type(r["planned"]) == "object") {
			plan_txt = ((type(r["planned"]["label"]) == "string" && length(r["planned"]["label"]) > 0)
			            ? r["planned"]["label"] : ("" + r["planned"]["line"]))
			           + sprintf("（table %d，priority %d）", r["planned"]["table"], r["planned"]["prio"]);
		}

		let flag = "";

		if (r["match"] == true)
			flag = "  ✓ 一致";
		else if (r["match"] == false)
			flag = "  ⚠ 不一致（策略被绕过）";

		sw__push(out, sprintf("    %s（%s）配置 %s / 实际 %s，%d 条会话%s",
		                      r["dst"], r["fam"], plan_txt,
		                      (length(act) > 0) ? join(" + ", act) : "（无流量）",
		                      int(r["sessions"]), flag));
	}
}

/* [5] 本插件的路由表 */
function sw__diag_routes(out) {
	sw__diag_head(out, 5, "本插件路由表内容");

	let ap = sw_read_json(sw_state_dir() + "/applied.json");
	let tables = [];

	if (type(ap) == "object" && type(ap["ifaces"]) == "object") {
		let names = sw__keys(ap["ifaces"]);

		for (let i = 0; i < length(names); i++) {
			let r = ap["ifaces"][names[i]];
			let t = (type(r) == "object") ? r["table"] : null;

			if (type(t) != "int" && type(t) != "double")
				continue;

			let seen = false;

			for (let j = 0; j < length(tables); j++)
				if (tables[j] == int(t))
					seen = true;

			if (!seen)
				sw__push(tables, int(t));
		}
	}

	if (length(tables) == 0) {
		sw__push(out, "  applied.json 里没有表号（尚未下发）");
		return;
	}

	for (let i = 0; i < length(tables); i++) {
		let t = tables[i];

		sw__push(out, "  table " + t + "（IPv4）：");
		sw__diag_append(out, "ip route show table " + t, 20, 15);

		sw__push(out, "  table " + t + "（IPv6）：");
		sw__diag_append(out, "ip -6 route show table " + t, 20, 15);
	}
}

/* [6] conntrack：只按本插件 mark 过滤 */
function sw__diag_conntrack(out, markstr, maskstr) {
	sw__diag_head(out, 6, "conntrack（只列本插件 mark 的会话）");

	let cmd = "conntrack -L --mark " + markstr + "/" + maskstr;

	let r = null;

	try { r = sw_run(cmd, 25); } catch (e) { r = null; }

	if (type(r) != "object") {
		sw__push(out, "  （无法执行 conntrack，可能没装 conntrack-tools）");
		return;
	}

	if (r["code"] != 0 && type(r["out"]) == "string" && sw__contains(r["out"], "not found")) {
		sw__push(out, "  （系统里没有 conntrack 命令，跳过）");
		return;
	}

	let lines = sw__split((type(r["out"]) == "string") ? r["out"] : "", "\n");
	let shown = 0;
	let total = 0;

	for (let i = 0; i < length(lines); i++) {
		let l = lines[i];

		if (length(sw__trim(l)) == 0)
			continue;

		/* conntrack-tools 结尾会打一行 "conntrack vX.Y.Z (conntrack-tools)"，过滤掉 */
		if (sw__index_of(l, "conntrack-tools") >= 0)
			continue;

		total++;

		if (shown >= sw__diag_max_ct)
			continue;

		sw__push(out, "  " + l);
		shown++;
	}

	if (total == 0)
		sw__push(out, "  当前没有 mark 落在 " + markstr + "/" + maskstr + " 段的会话（可能是全新建的连接或 mark 未生效）");
	else if (total > shown)
		sw__push(out, sprintf("  …（共 %d 条，已截断到前 %d 条）", total, shown));
}

/* [7] 日志 */
function sw__diag_log(out) {
	sw__diag_head(out, 7, "最近日志（tag=smartwan）");

	/* logread -e 是 OpenWrt busybox 支持的按正则过滤；失败则退化为全量过滤 */
	let r = null;

	try { r = sw_run("logread -e smartwan", 20); } catch (e) { r = null; }

	let raw = (type(r) == "object" && r["code"] == 0 && type(r["out"]) == "string") ? r["out"] : null;

	if (raw == null) {
		let r2 = null;

		try { r2 = sw_run("logread", 20); } catch (e) { r2 = null; }

		raw = (type(r2) == "object" && type(r2["out"]) == "string") ? r2["out"] : "";
	}

	let lines = sw__split((raw == null) ? "" : raw, "\n");
	let keep = [];

	for (let i = 0; i < length(lines); i++) {
		let l = sw__trim(lines[i]);

		if (length(l) == 0)
			continue;

		if (sw__index_of(l, "smartwan") < 0)
			continue;

		sw__push(keep, l);
	}

	if (length(keep) == 0) {
		sw__push(out, "  logread 里没有 smartwan 的日志（procd 未接管或日志被截断）");
		return;
	}

	let start = length(keep) - sw__diag_max_log;

	if (start < 0)
		start = 0;

	for (let i = start; i < length(keep); i++)
		sw__push(out, "  " + keep[i]);

	if (length(keep) > sw__diag_max_log)
		sw__push(out, sprintf("  …（共 %d 行，只显示最后 %d 行）", length(keep), sw__diag_max_log));
}

/* [8] GEO 状态 */
function sw__diag_geo(out) {
	sw__diag_head(out, 8, "GEO 库状态");

	let g = sw__diag_geo_status();

	if (type(g) == "object") {
		sw__push(out, sprintf("  enabled=%s auto_update=%s last_update=%s",
		                      (g["enabled"] == null) ? "-" : "" + g["enabled"],
		                      (g["auto_update"] == null) ? "-" : "" + g["auto_update"],
		                      (g["last_update"] == null) ? "-" : "" + g["last_update"]));

		let sets = (type(g["sets"]) == "object") ? g["sets"] : {};
		let names = sw__keys(sets);

		for (let i = 0; i < length(names); i++) {
			let s = sets[names[i]];

			if (type(s) != "object") {
				sw__push(out, "  " + names[i] + " = " + ((type(s) == "string") ? s : "-"));
				continue;
			}

			sw__push(out, sprintf("  %-20s count=%s updated=%s file=%s",
			                      names[i],
			                      (s["count"] == null) ? "-" : "" + s["count"],
			                      (s["updated"] == null) ? "-" : "" + s["updated"],
			                      (s["file"] == null) ? "-" : "" + s["file"]));
		}
	}
	else {
		sw__push(out, "  geo.uc 未提供 sw_geo_status()（GEO 功能未安装/未启用）");
	}

	/* 无论 geo.uc 在不在，都把数据目录列一下（离线排查最有用） */
	let ls = null;

	try { ls = sw_run("ls -1 /usr/share/smartwan/data", 15); } catch (e) { ls = null; }

	if (type(ls) == "object" && ls["code"] == 0 && type(ls["out"]) == "string") {
		let lines = sw__split(ls["out"], "\n");
		let files = [];

		for (let i = 0; i < length(lines); i++) {
			let n = sw__trim(lines[i]);

			if (length(n) > 0)
				sw__push(files, n);
		}

		sw__push(out, "  数据文件（/usr/share/smartwan/data）：" +
		         ((length(files) == 0) ? "空（还没跑过 smartwan-geo）" : sw__join(files, ", ")));
	}
	else {
		sw__push(out, "  /usr/share/smartwan/data 目录不存在或不可读");
	}
}

/* [9] 快照列表 */
function sw__diag_snaps(out) {
	sw__diag_head(out, 9, "快照列表（/etc/smartwan/snapshots）");

	let list = sw__diag_snap_list();

	if (type(list) != "array") {
		sw__push(out, "  snapshot.uc 未提供 sw_snap_list()");
		return;
	}

	if (length(list) == 0) {
		sw__push(out, "  还没有任何快照");
		return;
	}

	for (let i = 0; i < length(list); i++) {
		let s = list[i];

		sw__push(out, sprintf("  %-28s %s  %8s 字节  %s%s",
		                      (s["id"] == null) ? "-" : "" + s["id"],
		                      (s["time_str"] == null) ? "-" : s["time_str"],
		                      (s["size"] == null) ? "-" : "" + s["size"],
		                      (s["reason"] == null) ? "-" : s["reason"],
		                      ((s["valid"] == true) ? "" : "  [不可回滚：缺 smartwan.uci]")));
	}
}

/* [10] 代理兼容审计摘要 */
function sw__diag_audit(out, audit) {
	sw__diag_head(out, 10, "代理兼容审计摘要");

	if (type(audit) != "object") {
		sw__push(out, "  审计未执行（proxy.uc 不可用）");
		return;
	}

	let sm = (type(audit["summary"]) == "object") ? audit["summary"] : {};

	sw__push(out, sprintf("  检出插件 %d 个，冲突 %d 条，建议 %d 条",
	                      length(audit["detected"]), length(audit["conflicts"]),
	                      length(audit["advice"])));

	/* Open-Box 共存摘要（design-v2 第 9 节） */
	let obox = (sm["openbox"] == true);
	let dns_mode = (type(sm["openbox_dns_mode"]) == "string") ? sm["openbox_dns_mode"] : "unknown";
	let dns_cn = (dns_mode == "hijack") ? "防火墙劫持（域名分流不可靠）"
	            : ((dns_mode == "dnsmasq") ? "dnsmasq 转发（域名分流可用）" : "未知");

	sw__push(out, sprintf("  Open-Box: %s   DNS 模式: %s", (obox ? "在场" : "未检出"), dns_cn));
	sw__push(out, sprintf("  reserved_marks: %s   fakeip_cidr: %s",
	                      (type(sm["reserved_marks"]) == "array" && length(sm["reserved_marks"]) > 0)
	                      ? sw__join(sm["reserved_marks"], ",") : "-",
	                      (type(sm["fakeip_cidr"]) == "string") ? sm["fakeip_cidr"] : "-"));
	sw__push(out, sprintf("  ip rule 优先级: 配置基数 %s / 生效基数 %s   窗口占用: %s",
	                      (sm["rule_priority_configured"] == null) ? "-" : "" + sm["rule_priority_configured"],
	                      (sm["rule_priority_effective"] == null) ? "-" : "" + sm["rule_priority_effective"],
	                      ((sm["rule_window_occupied"] == true)
	                       ? ((sm["rule_window_avoided"] == true) ? "已自动避让" : "冲突未避让")
	                       : "未占用")));

	let cf = (type(audit["conflicts"]) == "array") ? audit["conflicts"] : [];
	let show = (length(cf) > 8) ? 8 : length(cf);

	for (let i = 0; i < show; i++) {
		let c = cf[i];

		sw__push(out, sprintf("  - [%s/%s] %s",
		                      (c["severity"] == null) ? "-" : c["severity"],
		                      (c["type"] == null) ? "-" : c["type"],
		                      (c["detail"] == null) ? "-" : c["detail"]));
	}

	if (length(cf) > show)
		sw__push(out, sprintf("  …（还有 %d 条冲突，执行 smartwan audit 看完整结果）", length(cf) - show));
}

/* ------------------------------------------------------------------ 主入口 */

/*
 * sw_diag()
 *   把上面各段拼成一份纯文本。任何一段出错都不影响其它段（逐段 try/catch），
 *   保证"诊断工具本身不会因为某条命令缺失而整体失败"。
 */
function sw_diag(m) {
	let out = [];

	/* 身份信息：mark/mask（来自 uci 模型，失败用 design.md 默认值）。
	 * 优先用调用方传入的 model（daemon 缓存的 D.model），避免每次重新识别运营商（ipip curl 很慢）。 */
	if (type(m) != "object") {
		try { m = sw_model_load(); } catch (e) { m = null; }
	}

	let settings = (type(m) == "object" && type(m["settings"]) == "object") ? m["settings"] : {};
	let base = sw_hex(settings["mark"]);
	let mask = sw_hex(settings["mark_mask"]);

	if (base == null || base <= 0)
		base = 0x10000;

	if (mask == null || mask <= 0)
		mask = 0x1f000;

	let markstr = sw_hexstr(base);
	let maskstr = sw_hexstr(mask);

	sw__push(out, "== smartwan 诊断报告 ==");
	sw__push(out, "生成时间: " + sw__diag_now_str());
	sw__push(out, sprintf("主机: %s   本插件 mark 段: %s/%s", sw__snap_host(), markstr, maskstr));
	sw__push(out, "说明: 本报告只读采集，不含任何隐私会话（conntrack 仅按本插件 mark 过滤）");

	/* 审计结果复用到 [3] 与 [10]（proxy.uc 缺失时 audit 为 null，对应段落会降级） */
	let audit = sw__diag_proxy_audit(m);

	let sections = [
		function() { sw__diag_status(out); },
		function() { sw__diag_nft_own(out); },
		function() { sw__diag_nft_all(out, (type(audit) == "object") ? audit : { detected: [], conflicts: [], advice: [] }); },
		function() { sw__diag_rules(out); },
		function() { sw__diag_routes(out); },
		function() { sw__diag_conntrack(out, markstr, maskstr); },
		function() { sw__diag_log(out); },
		function() { sw__diag_geo(out); },
		function() { sw__diag_snaps(out); },
		function() { sw__diag_audit(out, audit); },
		function() { sw__diag_dns(out, m); }
	];

	for (let i = 0; i < length(sections); i++) {
		let sec = sections[i];

		try {
			sec();
		} catch (e) {
			sw__push(out, "");
			sw__push(out, "  （本段采集异常：" + sw__errstr(e) + "）");
		}
	}

	sw__push(out, "");
	sw__push(out, "== 报告结束 ==");

	return sw__join(out, "\n") + "\n";
}

/* [11] 自建域名解析：策略域名现在解析到哪些真实 IP、集合里到底有没有元素 */
function sw__diag_dns(out, m) {
	sw__diag_head(out, 11, "自建域名解析（不依赖代理插件）");

	let conf = null;

	try { conf = sw_dns_self_conf(m); } catch (e) { conf = null; }

	if (type(conf) != "object") {
		sw__push(out, "  （dns.uc 未载入或缺少自建解析实现）");

		return;
	}

	if (conf["enabled"] != true) {
		sw__push(out, sprintf("  模式: %s（未启用自建解析，域名集合由 dnsmasq nftset 填充）", conf["mode"]));

		return;
	}

	sw__push(out, sprintf("  模式: %s   上游: %s   刷新: %d 秒   出接口: %s",
	                      conf["mode"], join(", ", conf["servers"]), conf["refresh"], conf["line"]));

	let st = null;

	try { st = sw_dns_self_status(); } catch (e) { st = null; }

	if (type(st) != "object" || type(st["domains"]) != "object") {
		sw__push(out, "  还没有解析结果（尚未执行过自建解析）");

		return;
	}

	let names = sw__keys(st["domains"]);

	if (length(names) == 0) {
		sw__push(out, "  还没有解析结果（模型里没有待解析域名）");

		return;
	}

	names = sort(names);

	let at = (type(st["at"]) == "int") ? st["at"] : 0;

	let stale = (type(st["stale"]) == "int") ? st["stale"] : 0;

	sw__push(out, sprintf("  最近一次解析: %s   集合 %d 个 / 元素 %d 个%s",
	                      (at > 0) ? sw__diag_hms(at) : "未知",
	                      (type(st["sets"]) == "int") ? st["sets"] : 0,
	                      (type(st["elements"]) == "int") ? st["elements"] : 0,
	                      (stale > 0) ? sprintf("（%d 个域名沿用上次结果）", stale) : ""));

	for (let i = 0; i < length(names); i++) {
		let d = st["domains"][names[i]];

		if (type(d) != "object")
			continue;

		let v4 = (type(d["v4"]) == "array") ? d["v4"] : [];
		let v6 = (type(d["v6"]) == "array") ? d["v6"] : [];

		sw__push(out, sprintf("  %s -> v4 %s%s%s%s", names[i],
		                      (length(v4) > 0) ? join(", ", v4) : "（无）",
		                      (length(v6) > 0) ? "  v6 " + join(", ", v6) : "",
		                      (d["stale"] == true) ? "（沿用上次结果）" : "",
		                      (d["ok"] == true) ? "" : "  [失败: " + ("" + d["error"]) + "]"));
	}

	/* 集合实际内容（解析结果写过之后，集合里应该有元素） */
	let policies = (type(m) == "object" && type(m["policies"]) == "array") ? m["policies"] : [];

	for (let i = 0; i < length(policies); i++) {
		let p = policies[i];

		if (type(p) != "object")
			continue;

		/* 只列真的有域名策略的集合（空的 dst_domain 是数组，不能用 == null 判断） */
		let dom = p["dst_domain"];

		if (type(dom) == "string")
			dom = [ dom ];

		if (type(dom) != "array" || length(dom) == 0)
			continue;

		let base = null;

		try { base = sw__nft_setbase(p["name"]); } catch (e) { base = null; }

		if (base == null)
			continue;

		for (let k = 0; k < 2; k++) {
			let sn = base + ((k == 0) ? "_v4" : "_v6");
			let els = [];

			try { els = sw__nft_set_elements(sn); } catch (e) { els = []; }

			sw__push(out, sprintf("  集合 %s: %d 个元素%s", sn, length(els),
			                      (length(els) > 0) ? "  " + join(", ", els) : ""));
		}
	}
}
