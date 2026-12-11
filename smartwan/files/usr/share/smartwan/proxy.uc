/*
 * -----------------------------------------------------------------------------
 * smartwan —— 外部代理插件兼容性审计（proxy.uc）
 * -----------------------------------------------------------------------------
 * 契约：docs/design-v2.md 第 4 节（proxy.uc 一行）、第 5 节（ubus `audit`）、
 *       第 9 节（与 Open-Box 共存的实现事实与审计要求），对应"17 项需求"第 14 项
 *       （与 OpenClash / OpenBox / sing-box / PassWall / mihomo / clash 共存）。
 *
 * 导出：
 *   sw_proxy_audit(model?) -> {
 *       ok:        bool,
 *       detected:  [ { name, table, mark, source } ],
 *                  name   : openclash | mihomo | clash | sing-box | passwall | openbox | **open-box**
 *                  table  : "inet openclash" 这样的 nft 表标识，没有表（只有 init/acl）为 null
 *                  mark   : 该插件使用到的、落在本插件 mark 段里的 mark（"0x…"），无则 null
 *                  source : "nft" | "init" | "acl" | "rule" | **"dir"** | **"link"**
 *                  （name="open-box" 是 design-v2 第 9 节的专项合成条目，额外带
 *                    tables[] / dns_mode / evidence{dir,cli,init,panel,rc,link,tables}）
 *       conflicts: [ { type, severity, detail, plugin } ],
 *                  type   : "mark-overlap" | "mark-mask" | "rule-table" | "hook-order" | "dns-name"
 *                           | **"reserved-mark"**（与保留 mark 0x2024 冲突）
 *                           | **"rule-priority"**（ip rule 优先级窗口冲突 / 已自动避让）
 *                           | **"openbox-dns"**（DNS 劫持导致域名分流失效）
 *                           | **"openbox-coexist"**（推荐组合提示，medium/low）
 *                  severity: "high" | "medium" | "low"
 *       advice:    [ "中文建议…" ],
 *       summary:   { our_mark, our_mask, our_prio, respect_foreign_mark,
 *                    our_tables:[], our_marks:[], tables, rules4, rules6, ipset_sections,
 *                    ours_rules,
 *                    **openbox:bool**, **openbox_dns_mode:"dnsmasq"|"hijack"|"unknown"**,
 *                    **openbox_evidence:{...}**, **reserved_marks:["0x2024"]**,
 *                    **fakeip_cidr:"198.19.0.0/16"**,
 *                    **rule_priority_configured**, **rule_priority_effective**,
 *                    **rule_window_occupied:bool**, **rule_window_avoided:bool**,
 *                    **dns_nftset_reliable:bool|null** },
 *       errors:    [ ... ]
 *   }
 *
 *   model 可省略：省略时内部调用 sw_model_load() 读一份 uci 模型（只读）。
 *
 * Open-Box 专项（docs/design-v2.md 第 9 节）：
 *   * 存在性：/opt/open-box 目录、/usr/bin/open-box、/etc/init.d/openbox{,-panel}、
 *     /etc/rc.d 里的开机脚本、openbox-tun 接口、nft 表名含 openbox|sing-box|mihomo；
 *   * 保留 mark 0x2024（内核出站旁路）：与本插件 mark/mask 段相交即 high；
 *   * ip rule：报告 [rule_priority, rule_priority+15] 窗口是否被外部规则占用，
 *     并区分"已冲突"与"已自动避让"（后者要求实际生效基数 > 配置基数）；
 *   * DNS 模式：nft 是否把 53 劫持到 :7853（hijack） / 是否只有 7853 在监听（dnsmasq
 *     转发） / /opt/open-box/etc/config.json 关键字，判不出就说 unknown；
 *   * 推荐组合：mode=failover + respect_foreign_mark=1 + cn_direct=0。
 *
 * 只读约束（重要）：
 *   本文件只执行这些**纯查询**命令：
 *     nft list tables / nft list table <fam> <name> / nft list ruleset（配合 grep 统计）
 *     ip rule show / ip -6 rule show / ip -o link show <ifname>
 *     ss -ltnp（回退 netstat -ltnp）/ ls -1 <dir>
 *   并读取 /etc/config/dhcp、/opt/open-box/etc/config.json 文本，fs.stat 若干固定路径。
 *   **绝不**修改任何外部表、规则、TUN 路由、DNS 配置或代理插件文件（含 /opt/open-box）；
 *   即使审计发现冲突也只给建议，真正改动必须由用户手工完成。
 *
 * 载入方式（design.md 6.2）：smartwand 在 txn.uc 之后用 include() 载入本文件，
 * 顶层 function 即为全局函数；可直接用 common.uc 的 sw__* 工具与 model.uc 的导出。
 *
 * 内部符号统一加 `sw__pxy_` 前缀，避免与 nft.uc / model.uc 的同名工具冲突。
 * -----------------------------------------------------------------------------
 */

/*
 * 本插件 nft 链的 hook 优先级（纯整数，与 nft.uc 保持一致）：
 *   settings.respect_foreign_mark=0 -> -190（smartwan 先选线，外部插件后看到 mark）
 *   settings.respect_foreign_mark=1 -> -145（代理优先，智能分流会让位给已打标的包）
 * 这两个值是 nft.uc 的硬约束（不允许按符号名 mangle 推导），审计时必须用真实配置值比较，
 * 否则给出的"hook 顺序"结论就是错的。
 */
let sw__pxy_prio_normal = -190;
let sw__pxy_prio_compat = -145;

/* 代理插件识别表：**顺序敏感**（openclash 必须排在 clash 前，mihomo 也要在 clash 前） */
let sw__pxy_plugins = [
	{ name: "openclash", keys: [ "openclash" ] },
	{ name: "mihomo", keys: [ "mihomo" ] },
	{ name: "sing-box", keys: [ "sing-box", "singbox", "sing_box" ] },
	{ name: "passwall", keys: [ "passwall", "psw" ] },
	{ name: "openbox", keys: [ "openbox" ] },
	{ name: "clash", keys: [ "clash" ] }
];

/* 已知的 nft hook 优先级名字 -> 数值（nft list 输出通常是数值，这里兜底兼容符号写法） */
let sw__pxy_prio_names = {
	"raw": -300,
	"mangle": -150,
	"dstnat": -100,
	"filter": 0,
	"security": 50,
	"srcnat": 100,
	"out": 100
};

/* ------------------------------------------------------------------ 小工具 */

/* 判断 needle 是否出现在 hay 中（不区分位置，只要包含） */
function sw__pxy_has(hay, needle) {
	return sw__contains("" + hay, "" + needle);
}

/* 从 pos 开始解析一个 0x 十六进制字面量，返回 { value, end } 或 null */
function sw__pxy_hex_at(s, pos) {
	let str = "" + s;

	if (substr(str, pos, 2) != "0x" && substr(str, pos, 2) != "0X")
		return null;

	let digits = "";
	let i = pos + 2;

	while (i < length(str) && sw__cs_hex[substr(str, i, 1)]) {
		digits = digits + substr(str, i, 1);
		i++;
	}

	if (length(digits) == 0)
		return null;

	let v = sw_hex("0x" + digits);

	if (v == null)
		return null;

	return { value: v, end: i };
}

/* 从 pos 开始解析一个十进制整数（可带负号与 +/- 前缀），返回 { value, end } 或 null */
function sw__pxy_int_at(s, pos) {
	let str = "" + s;
	let i = pos;
	let sign = 1;

	while (i < length(str) && substr(str, i, 1) == " ") i++;

	if (substr(str, i, 1) == "-") {
		sign = -1;
		i++;
	}
	else if (substr(str, i, 1) == "+") {
		i++;
	}

	let digits = "";

	while (i < length(str) && sw__cs_digit[substr(str, i, 1)]) {
		digits = digits + substr(str, i, 1);
		i++;
	}

	if (length(digits) == 0)
		return null;

	return { value: sign * int(digits, 10), end: i };
}

/*
 * 判断 pos 处的数是否处于"掩码位置"——即前面紧邻的是 `and` / `&`。
 * nft list 的输出形如：`meta mark and 0x0000ff00 != 0x0`、`(meta mark & 0xff0000) != 0x0`。
 */
function sw__pxy_is_mask_pos(line, pos) {
	let i = pos - 1;

	while (i >= 0 && (substr(line, i, 1) == " " || substr(line, i, 1) == "\t"))
		i--;

	if (i < 0)
		return false;

	if (substr(line, i, 1) == "&")
		return true;

	/* 回看 3 个字符是否为 "and" */
	if (i >= 2 && sw__pxy_lower3(line, i - 2) == "and")
		return true;

	return false;
}

/* 取 line 中 [from, i] 三个字符的小写形式（避免引入字符串库） */
function sw__pxy_lower3(line, from) {
	let out = "";

	for (let k = from; k <= from + 2; k++) {
		if (k < 0 || k >= length(line))
			return "";

		let c = substr(line, k, 1);
		let up = sw__index_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ", c);

		out = out + ((up < 0) ? c : substr("abcdefghijklmnopqrstuvwxyz", up, 1));
	}

	return out;
}

/* ------------------------------------------------------------------ 采集 */

/* 解析 `nft list tables` 输出 -> [ { family, name, id:"inet openclash", text } ] */
function sw__pxy_tables() {
	let out = [];
	let r = null;

	try { r = sw_run("nft list tables", 20); } catch (e) { r = null; }

	if (type(r) != "object" || r["code"] != 0 || type(r["out"]) != "string")
		return out;

	let lines = sw__split(r["out"], "\n");

	for (let i = 0; i < length(lines); i++) {
		let l = sw__trim(lines[i]);

		if (length(l) == 0)
			continue;

		/* 形如 "table inet fw4"（nft 也可能输出 "table ip6 nat"） */
		let parts = [];

		let cur = "";

		for (let j = 0; j < length(l); j++) {
			let c = substr(l, j, 1);

			if (c == " " || c == "\t") {
				if (length(cur) > 0) {
					sw__push(parts, cur);
					cur = "";
				}
			}
			else {
				cur = cur + c;
			}
		}

		if (length(cur) > 0)
			sw__push(parts, cur);

		if (length(parts) != 3 || parts[0] != "table")
			continue;

		let fam = parts[1];
		let nm = parts[2];

		/* 表名要拼进 shell 命令：只允许安全字符 */
		if (!sw__is_token(fam) || !sw__is_token(nm))
			continue;

		sw__push(out, { family: fam, name: nm, id: fam + " " + nm, text: l });
	}

	return out;
}

/* 读取某张表的完整内容（只读）；失败返回空串 */
function sw__pxy_table_text(family, name) {
	if (!sw__is_token(family) || !sw__is_token(name))
		return "";

	let r = null;

	try { r = sw_run("nft list table " + family + " " + name, 25); } catch (e) { r = null; }

	if (type(r) != "object" || r["code"] != 0 || type(r["out"]) != "string")
		return "";

	return r["out"];
}

/* 在表内容里扫描 mark 相关取值：返回 { values:[], masks:[] } */
function sw__pxy_scan_marks(text) {
	let out = { values: [], masks: [] };

	if (type(text) != "string" || length(text) == 0)
		return out;

	let lines = sw__split(text, "\n");

	for (let i = 0; i < length(lines); i++) {
		let l = lines[i];

		if (sw__index_of(l, "mark") < 0)
			continue;

		let pos = 0;

		while (pos < length(l)) {
			let h = sw__pxy_hex_at(l, pos);

			if (h == null) {
				pos++;
				continue;
			}

			let bucket = sw__pxy_is_mask_pos(l, pos) ? out["masks"] : out["values"];
			let v = h["value"];

			/* 去重 */
			let dup = false;

			for (let k = 0; k < length(bucket); k++) {
				if (bucket[k] == v) {
					dup = true;
					break;
				}
			}

			if (!dup)
				sw__push(bucket, v);

			pos = h["end"];
		}
	}

	return out;
}

/*
 * 解析单行 `ip rule show` 输出 -> { prio, mark, mask, table, fam, text }
 *   mark/mask 为 null 表示该行没有 fwmark（例如手工加的 `from all lookup 100`）。
 *   prio 由调用方从行首 "100:" 取出后传入；取不到时这里再尝试解析一次。
 */
function sw__pxy_parse_rule(l, fam, prio) {
	let line = sw__trim(l);
	let out = { prio: prio, mark: null, mask: null, table: null, fam: fam, text: line };

	if (out["prio"] == null) {
		let tok = "";
		let j = 0;

		while (j < length(line) && !sw__cs_ws[substr(line, j, 1)]) {
			tok = tok + substr(line, j, 1);
			j++;
		}

		if (substr(tok, length(tok) - 1, 1) == ":") {
			let pn = substr(tok, 0, length(tok) - 1);

			if (sw__is_digits(pn))
				out["prio"] = int(pn, 10);
		}
	}

	/* fwmark <值>/<掩码> */
	let p = sw__index_of(line, "fwmark ");

	if (p >= 0) {
		let rest = substr(line, p + 7);
		let h = sw__pxy_hex_at(rest, 0);

		if (h != null) {
			out["mark"] = h["value"];

			let i2 = h["end"];

			if (substr(rest, i2, 1) == "/") {
				let h2 = sw__pxy_hex_at(rest, i2 + 1);

				if (h2 != null)
					out["mask"] = h2["value"];
			}
		}
	}

	/* table：`lookup 101` / `lookup main` */
	let lk = sw__index_of(line, "lookup ");

	if (lk >= 0) {
		let tail = substr(line, lk + 7);
		let tk = "";
		let ti = 0;

		while (ti < length(tail) && !sw__cs_ws[substr(tail, ti, 1)]) {
			tk = tk + substr(tail, ti, 1);
			ti++;
		}

		out["table"] = (sw__is_digits(tk)) ? int(tk, 10) : tk;
	}

	return out;
}

/* 解析 `ip rule show` 输出 -> [ { mark, mask, table, prio, text } ]（只取带 fwmark 的行） */
function sw__pxy_rules(fam) {
	let out = [];
	let all = sw__pxy_rules_all(fam);

	for (let i = 0; i < length(all); i++) {
		if (all[i]["mark"] != null)
			sw__push(out, all[i]);
	}

	return out;
}

/*
 * 解析 `ip rule show` 的**全部**规则（含没有 fwmark 的），返回
 *   [ { prio, mark, mask, table, fam, text } ]
 * 用途：Open-Box 共存审计要判断 `[rule_priority, rule_priority+15]` 这个优先级窗口
 * 是否已被"非本插件规则"占用（design-v2 9.2 第 3 条 ip rule 避让）。
 */
function sw__pxy_rules_all(fam) {
	let out = [];
	let cmd = (fam == "v6") ? "ip -6 rule show" : "ip rule show";
	let r = null;

	try { r = sw_run(cmd, 20); } catch (e) { r = null; }

	if (type(r) != "object" || r["code"] != 0 || type(r["out"]) != "string")
		return out;

	let lines = sw__split(r["out"], "\n");

	for (let i = 0; i < length(lines); i++) {
		let l = sw__trim(lines[i]);

		if (length(l) == 0)
			continue;

		let rule = sw__pxy_parse_rule(l, fam, null);

		if (rule["prio"] == null)
			continue;

		sw__push(out, rule);
	}

	return out;
}

/* 解析表内容里的 hook 优先级：返回 [ { hook, priority } ] */
function sw__pxy_hooks(text) {
	let out = [];

	if (type(text) != "string" || length(text) == 0)
		return out;

	let lines = sw__split(text, "\n");

	for (let i = 0; i < length(lines); i++) {
		let l = lines[i];

		if (sw__index_of(l, "hook ") < 0)
			continue;

		/* hook 名 */
		let hp = sw__index_of(l, "hook ");
		let rest = substr(l, hp + 5);
		let hook = "";
		let k = 0;

		while (k < length(rest) && !sw__cs_ws[substr(rest, k, 1)]) {
			hook = hook + substr(rest, k, 1);
			k++;
		}

		/* priority 值 */
		let pp = sw__index_of(rest, "priority ");

		if (pp < 0 || length(hook) == 0)
			continue;

		let after = substr(rest, pp + 9);
		let n = sw__pxy_int_at(after, 0);
		let prio = null;

		if (n != null) {
			prio = n["value"];
		}
		else {
			/* 符号写法：mangle / filter … 后面可能再跟 " - 5" */
			let word = "";
			let wi = 0;

			while (wi < length(after) && !sw__cs_ws[substr(after, wi, 1)]) {
				word = word + substr(after, wi, 1);
				wi++;
			}

			let base = sw__pxy_prio_names[word];

			if (base == null)
				continue;

			prio = base;

			/* 处理 "mangle - 5" */
			let tail = substr(after, wi);
			let t = sw__pxy_int_at(tail, 0);

			if (t != null)
				prio = prio + t["value"];
		}

		sw__push(out, { hook: hook, priority: prio });
	}

	return out;
}

/*
 * 解析 /etc/config/dhcp 的 `config ipset` 段（只读文本解析，不依赖 uci 模块）：
 *   -> [ { section, table, names:[] } ]
 * dnsmasq nftset 通道是 design.md 4.4 明确使用的机制，代理插件也会写同名段，所以要查冲突。
 */
function sw__pxy_dhcp_ipsets() {
	let out = [];
	let txt = sw__fs_read("/etc/config/dhcp");

	if (type(txt) != "string" || length(txt) == 0)
		return out;

	let lines = sw__split(txt, "\n");
	let cur = null;

	for (let i = 0; i < length(lines); i++) {
		let l = sw__trim(lines[i]);

		if (length(l) == 0 || substr(l, 0, 1) == "#")
			continue;

		if (substr(l, 0, 6) == "config") {
			/* 结束上一个段 */
			if (type(cur) == "object")
				sw__push(out, cur);

			cur = null;

			/* 只关心 config ipset */
			let rest = sw__trim(substr(l, 6));
			let typ = "";
			let k = 0;

			while (k < length(rest) && !sw__cs_ws[substr(rest, k, 1)]) {
				typ = typ + substr(rest, k, 1);
				k++;
			}

			if (typ != "ipset")
				continue;

			/* 段名：'name' 或 "name" */
			let nm = sw__trim(substr(rest, k));
			let q1 = substr(nm, 0, 1);

			if ((q1 == "'" || q1 == "\"") && length(nm) >= 2)
				nm = substr(nm, 1, length(nm) - 2);

			cur = { section: nm, table: null, names: [] };
			continue;
		}

		if (type(cur) != "object")
			continue;

		let opt = null;
		let val = null;

		if (substr(l, 0, 7) == "option ")
			opt = "option";
		else if (substr(l, 0, 5) == "list ")
			opt = "list";

		if (opt == null)
			continue;

		let rest = sw__trim(substr(l, length(opt) + 1));
		let key = "";
		let k = 0;

		while (k < length(rest) && !sw__cs_ws[substr(rest, k, 1)]) {
			key = key + substr(rest, k, 1);
			k++;
		}

		val = sw__trim(substr(rest, k));

		let q = substr(val, 0, 1);

		if ((q == "'" || q == "\"") && length(val) >= 2)
			val = substr(val, 1, length(val) - 2);

		if (opt == "option" && (key == "table" || key == "table_family")) {
			if (key == "table")
				cur["table"] = val;
		}
		else if (opt == "list" && key == "name") {
			sw__push(cur["names"], val);
		}
	}

	if (type(cur) == "object")
		sw__push(out, cur);

	return out;
}

/* 目录清单（只 ls，不改任何东西） */
function sw__pxy_ls(dir) {
	let out = [];
	let r = null;

	try { r = sw_run("ls -1 " + dir, 15); } catch (e) { r = null; }

	if (type(r) != "object" || r["code"] != 0 || type(r["out"]) != "string")
		return out;

	let lines = sw__split(r["out"], "\n");

	for (let i = 0; i < length(lines); i++) {
		let n = sw__trim(lines[i]);

		if (length(n) > 0)
			sw__push(out, n);
	}

	return out;
}

/* 用识别表匹配一个名字 -> 插件名 或 null */
function sw__pxy_match_plugin(name) {
	let n = "" + name;

	for (let i = 0; i < length(sw__pxy_plugins); i++) {
		let p = sw__pxy_plugins[i];

		for (let j = 0; j < length(p["keys"]); j++) {
			if (sw__contains(n, p["keys"][j]))
				return p["name"];
		}
	}

	return null;
}

/* 域名集合名（与 nft.uc 的 setbase 规则一致：非 [A-Za-z0-9_] -> "_"，截断 40，空用 "p"） */
function sw__pxy_setbase(name) {
	let s = (type(name) == "string" && length(name) > 0) ? name : "p";
	let out = "";

	for (let i = 0; i < length(s); i++) {
		let c = substr(s, i, 1);

		out = out + (sw__cs_name[c] ? c : "_");
	}

	if (length(out) == 0)
		out = "p";

	if (length(out) > 40)
		out = substr(out, 0, 40);

	return "d_" + out;
}

/* ================================================================== Open-Box */
/*
 * Open-Box（liandu2024/Open-Box）专项检测。
 * 事实依据：docs/design-v2.md 第 9 节（2026-12 核实的实现事实）。
 * 关键点：
 *   * 装在 /opt/open-box，服务 openbox / openbox-panel，CLI /usr/bin/open-box，
 *     双内核（sing-box / mihomo）→ nft 表名可能叫 openbox / sing-box / mihomo；
 *   * TUN 接口 openbox-tun（172.19.0.1/30），FakeIP 默认 198.19.0.0/16；
 *   * 内核出站套接字带 mark **0x2024**（auto_redirect 见到它 return）——本插件绝不能改写它；
 *   * DNS 三种模式：dnsmasq 转发（dnsmasq → 7853）/ 防火墙劫持（nft redirect 53）/
 *     关闭。**只有 dnsmasq 转发模式下本插件的域名分流（dnsmasq nftset）才可靠**；
 *   * ip rule：用户/内核可能手工占用 priority 100 附近 → 本插件默认 [rule_priority, +15]
 *     窗口需要避让（避让由 route.uc 实施，本文件只如实报告"已冲突 / 已自动避让"）。
 *
 * 本段全部只读：只做 fs.stat / ls / test -d / ss|netstat / nft list / ip rule show /
 * grep 统计，**绝不修改** /opt/open-box、它的服务、nft 表、TUN 路由或 DNS 配置。
 */

let sw__pxy_obox_dir = "/opt/open-box";
let sw__pxy_obox_cli = "/usr/bin/open-box";
let sw__pxy_obox_init = "/etc/init.d/openbox";
let sw__pxy_obox_panel = "/etc/init.d/openbox-panel";
let sw__pxy_obox_rcdir = "/etc/rc.d";
let sw__pxy_obox_link = "openbox-tun";
let sw__pxy_obox_mark = 0x2024;                 /* 内核出站旁路 mark（文档事实） */
let sw__pxy_obox_fakeip = "198.19.0.0/16";      /* FakeIP 默认段（文档事实） */
let sw__pxy_obox_dns_port = 7853;               /* Open-Box DNS 入站 */
let sw__pxy_obox_cfg = "/opt/open-box/etc/config.json";
let sw__pxy_obox_win = 16;                      /* ip rule 窗口宽度 [base, base+15] */
let sw__pxy_obox_table_keys = [ "openbox", "sing-box", "singbox", "mihomo" ];
let sw__pxy_obox_proc_keys = [ "sing-box", "singbox", "openbox", "mihomo" ];

/* ---- 存在性（fs.stat 优先，取不到再退 external ls） ---- */

function sw__pxy_stat_mode(path) {
	try {
		let st = sw__fs.stat(path);

		if (type(st) == "object" && type(st["mode"]) == "int")
			return st["mode"];
	} catch (e) { }

	return null;
}

/* S_IFMT：0x4000 = 目录，0x8000 = 普通文件 */
function sw__pxy_is_dir(path) {
	let mode = sw__pxy_stat_mode(path);

	if (mode != null)
		return (mode & 0xF000) == 0x4000;

	return sw__exec_quiet("ls -1d " + sw__sh_quote(path), 10);
}

function sw__pxy_is_file(path) {
	let mode = sw__pxy_stat_mode(path);

	if (mode != null)
		return (mode & 0xF000) == 0x8000;

	return sw__exec_quiet("ls -1d " + sw__sh_quote(path), 10);
}

/* ---- 设置项：reserved_marks / fakeip_cidr / rule_priority（model 优先，缺失回读 uci） ---- */

function sw__pxy_uci_get(sec, opt) {
	let uci = null;

	try { uci = require("uci"); } catch (e) { uci = null; }

	if (uci == null)
		return null;

	let c = null;

	try { c = uci.cursor(); } catch (e) { c = null; }

	if (c == null)
		return null;

	let v = null;

	try { v = c.get("smartwan", sec, opt); } catch (e) { v = null; }

	return v;
}

/* reserved_marks：design-v2 9.2 第 1 条，默认 0x2024；返回规范化的 "0x…" 字符串数组 */
function sw__pxy_reserved_marks(settings) {
	let out = [];
	let src = null;

	if (type(settings) == "object") {
		src = settings["reserved_marks"];

		if (src == null)
			src = settings["reserved_mark"];
	}

	if (src == null)
		src = sw__pxy_uci_get("settings", "reserved_marks");

	let list = [];

	if (type(src) == "array")
		list = src;
	else if (type(src) == "string" && length(sw__trim(src)) > 0)
		sw__push(list, sw__trim(src));

	for (let i = 0; i < length(list); i++) {
		if (type(list[i]) != "string")
			continue;

		/* uci 的 list 可能是空格分隔的多值 */
		let parts = sw__split(sw__trim(list[i]), " ");

		for (let j = 0; j < length(parts); j++) {
			let v = sw_hex(parts[j]);

			if (v == null || v <= 0)
				continue;

			let s = sw_hexstr(v);
			let dup = false;

			for (let k = 0; k < length(out); k++)
				if (out[k] == s)
					dup = true;

			if (!dup)
				sw__push(out, s);
		}
	}

	if (length(out) == 0)
		sw__push(out, sw_hexstr(sw__pxy_obox_mark));

	return out;
}

function sw__pxy_fakeip(settings) {
	let v = (type(settings) == "object" && type(settings["fakeip_cidr"]) == "string")
	        ? sw__trim(settings["fakeip_cidr"]) : "";

	if (length(v) == 0) {
		let u = sw__pxy_uci_get("settings", "fakeip_cidr");

		if (type(u) == "string")
			v = sw__trim(u);
	}

	if (length(v) == 0)
		v = sw__pxy_obox_fakeip;

	return v;
}

/* ---- 端口监听 / nft 劫持 探测 ---- */

/* 一行里是否出现 ":<port>"（后接非数字），用于 ss/netstat 的 Local Address 列 */
function sw__pxy_line_has_port(line, port) {
	let s = "" + port;
	let i = 0;

	while (i < length(line)) {
		if (substr(line, i, 1) != ":") {
			i++;
			continue;
		}

		let d = "";
		let j = i + 1;

		while (j < length(line) && sw__cs_digit[substr(line, j, 1)]) {
			d = d + substr(line, j, 1);
			j++;
		}

		if (d == s)
			return true;

		i = (j > i + 1) ? j : i + 1;
	}

	return false;
}

/* ss -ltnp（回退 netstat -ltnp）的合并输出；取不到返回空串 */
function sw__pxy_listen_text() {
	let r = null;

	try { r = sw_run("ss -ltnp", 20); } catch (e) { r = null; }

	if (type(r) == "object" && r["code"] == 0 && type(r["out"]) == "string" && length(sw__trim(r["out"])) > 0)
		return r["out"];

	try { r = sw_run("netstat -ltnp", 20); } catch (e) { r = null; }

	if (type(r) == "object" && r["code"] == 0 && type(r["out"]) == "string")
		return r["out"];

	return "";
}

/* 统计 nft ruleset 里 "把 53 劫持到 :<port>" 的规则条数（取不到返回 -1） */
function sw__pxy_redirect_hits(port) {
	let r = null;

	try {
		r = sw_run("nft list ruleset | grep -E 'redirect to [^ ]*:" + port +
		           "|dnat to [^ ]*:" + port + "' | wc -l", 30);
	} catch (e) {
		r = null;
	}

	if (type(r) == "object" && type(r["code"]) == 0 && type(r["out"]) == "string") {
		let t = sw__trim(r["out"]);

		if (sw__is_digits(t))
			return int(t, 10);
	}

	/* 退化：只数包含该端口字面量的行（可能包含非劫持引用） */
	try { r = sw_run("nft list ruleset | grep -c ':" + port + "'", 30); } catch (e) { r = null; }

	if (type(r) == "object" && type(r["out"]) == "string") {
		let t = sw__trim(r["out"]);

		if (sw__is_digits(t))
			return int(t, 10);
	}

	return -1;
}

/* 读 /opt/open-box/etc/config.json 猜 DNS 模式（可读才猜，失败返回 null） */
function sw__pxy_obox_cfg_dns_hint() {
	let txt = sw__fs_read(sw__pxy_obox_cfg);

	if (type(txt) != "string" || length(txt) == 0)
		return null;

	if (sw__contains(txt, "hijack"))
		return "hijack";

	if (sw__contains(txt, "dnsmasq"))
		return "dnsmasq";

	return null;
}

/*
 * DNS 模式判定 -> { mode:"dnsmasq"|"hijack"|"unknown", evidence:{p7853,p53,p53_by,redirect,hint} }
 * 证据优先级：nft 劫持规则 > config.json 关键字 > 端口监听推断 > unknown
 */
function sw__pxy_obox_dns_mode() {
	let ev = { p7853: false, p53: false, p53_by: null, redirect: -1, hint: null, source: null };
	let txt = sw__pxy_listen_text();

	if (length(txt) > 0) {
		let lines = sw__split(txt, "\n");

		for (let i = 0; i < length(lines); i++) {
			let l = lines[i];

			if (sw__pxy_line_has_port(l, sw__pxy_obox_dns_port))
				ev["p7853"] = true;

			if (sw__pxy_line_has_port(l, 53)) {
				ev["p53"] = true;

				for (let k = 0; k < length(sw__pxy_obox_proc_keys); k++) {
					if (sw__contains(l, sw__pxy_obox_proc_keys[k])) {
						ev["p53_by"] = "open-box";
						break;
					}
				}

				if (ev["p53_by"] == null && sw__contains(l, "dnsmasq"))
					ev["p53_by"] = "dnsmasq";
			}
		}
	}

	ev["redirect"] = sw__pxy_redirect_hits(sw__pxy_obox_dns_port);
	ev["hint"] = sw__pxy_obox_cfg_dns_hint();

	let mode = "unknown";

	if (ev["redirect"] > 0) {
		mode = "hijack";
		ev["source"] = "nft-redirect";
	}
	else if (ev["hint"] != null) {
		mode = ev["hint"];
		ev["source"] = "config.json";
	}
	else if (ev["p7853"]) {
		/* 7853 在听但没有任何 53→7853 的劫持规则 -> 只能是 dnsmasq 转发（含 #7853） */
		mode = "dnsmasq";
		ev["source"] = "port-listen";
	}

	return { mode: mode, evidence: ev };
}

/* ---- Open-Box 存在性合成 ---- */

/*
 * 汇总安装证据：
 *   dir(/opt/open-box) / cli(/usr/bin/open-box) / init(openbox,openbox-panel)
 *   rc(已启用的开机脚本) / link(openbox-tun) / nft(表名含 openbox|sing-box|mihomo)
 * 返回 { found, source, evidence, table, tables:[] }
 */
function sw__pxy_obox_presence(tables) {
	let ev = {
		dir: sw__pxy_is_dir(sw__pxy_obox_dir),
		cli: sw__pxy_is_file(sw__pxy_obox_cli),
		init: false,
		panel: false,
		rc: [],
		link: false,
		tables: []
	};

	if (sw__pxy_is_file(sw__pxy_obox_init))
		ev["init"] = true;

	if (sw__pxy_is_file(sw__pxy_obox_panel))
		ev["panel"] = true;

	let rc = sw__pxy_ls(sw__pxy_obox_rcdir);

	for (let i = 0; i < length(rc); i++) {
		if (sw__contains(rc[i], "openbox"))
			sw__push(ev["rc"], rc[i]);
	}

	/* openbox-tun：ip -o link show 只读 */
	let lr = null;

	try { lr = sw_run("ip -o link show " + sw__pxy_obox_link, 15); } catch (e) { lr = null; }

	if (type(lr) == "object" && lr["code"] == 0 && type(lr["out"]) == "string"
	    && sw__contains(lr["out"], sw__pxy_obox_link))
		ev["link"] = true;

	/* nft 表名匹配（openbox / sing-box / mihomo）——排除本插件自己的表 */
	for (let i = 0; i < length(tables); i++) {
		let t = tables[i];

		if (t["id"] == "inet smartwan")
			continue;

		for (let k = 0; k < length(sw__pxy_obox_table_keys); k++) {
			if (sw__contains(t["name"], sw__pxy_obox_table_keys[k])) {
				sw__push(ev["tables"], t["id"]);
				break;
			}
		}
	}

	let found = ev["dir"] || ev["cli"] || ev["init"] || ev["panel"]
	            || ev["link"] || length(ev["tables"]) > 0;

	let source = null;

	if (ev["dir"])
		source = "dir";
	else if (ev["init"] || ev["panel"] || ev["cli"])
		source = "init";
	else if (length(ev["tables"]) > 0)
		source = "nft";
	else if (ev["link"])
		source = "link";

	return {
		found: found,
		source: source,
		evidence: ev,
		table: (length(ev["tables"]) > 0) ? ev["tables"][0] : null,
		tables: ev["tables"]
	};
}

/* 在给定 nft 表里找 0x2024（Open-Box 内核旁路 mark）是否出现，返回第一个命中的 "0x2024" 或 null */
function sw__pxy_obox_mark_in_tables(presence) {
	for (let i = 0; i < length(presence["tables"]); i++) {
		let id = presence["tables"][i];
		let parts = sw__split(id, " ");

		if (length(parts) != 2)
			continue;

		let text = sw__pxy_table_text(parts[0], parts[1]);
		let marks = sw__pxy_scan_marks(text);

		for (let j = 0; j < length(marks["values"]); j++)
			if (marks["values"][j] == sw__pxy_obox_mark)
				return sw_hexstr(sw__pxy_obox_mark);

		for (let j = 0; j < length(marks["masks"]); j++)
			if (marks["masks"][j] == sw__pxy_obox_mark)
				return sw_hexstr(sw__pxy_obox_mark);
	}

	return null;
}

/*
 * Open-Box 共存分析（供 sw_proxy_audit 调用）：
 *   ① 存在性 -> detected 一条合成条目（name="open-box"）
 *   ② mark 冲突：reserved_marks（默认 0x2024）与本插件 mark/mask 段是否重叠
 *   ③ ip rule 窗口冲突：[rule_priority, +15] 是否被非本插件规则占用；报告"已冲突/已自动避让"
 *   ④ DNS 模式 -> advice（域名分流是否可靠）
 *   ⑤ 推荐组合：mode=failover + respect_foreign_mark=1 + cn_direct=0
 * 返回 { detected, conflicts:[], advice:[], summary:{...} }
 */
function sw__pxy_obox_analyze(settings, our_mask, our_mask_str, ours_values, tables) {
	let out = {
		detected: null,
		conflicts: [],
		advice: [],
		summary: {
			openbox: false,
			openbox_dns_mode: "unknown",
			openbox_evidence: null,
			rule_priority_configured: 0,
			rule_priority_effective: 0,
			rule_window_occupied: false,
			rule_window_avoided: false,
			dns_nftset_reliable: null
		}
	};

	let presence = sw__pxy_obox_presence(tables);

	/* DNS 模式探测要跑 ss/netstat + nft list ruleset，只在确实有 Open-Box 时才做 */
	let dns = presence["found"]
	          ? sw__pxy_obox_dns_mode()
	          : { mode: "unknown",
	              evidence: { p7853: false, p53: false, p53_by: null,
	                          redirect: -1, hint: null, source: null } };

	let reserved = sw__pxy_reserved_marks(settings);
	let fakeip = sw__pxy_fakeip(settings);

	out["summary"]["openbox"] = presence["found"];
	/* 没装/没探到 Open-Box 时 DNS 模式没有意义，统一报 unknown，避免误导向 */
	out["summary"]["openbox_dns_mode"] = presence["found"] ? dns["mode"] : "unknown";
	out["summary"]["fakeip_cidr"] = fakeip;

	/* ---- ① 存在性 ---- */
	if (presence["found"]) {
		let mark = sw__pxy_obox_mark_in_tables(presence);

		out["detected"] = {
			name: "open-box",
			table: presence["table"],
			mark: mark,
			source: presence["source"],
			tables: presence["tables"],
			dns_mode: dns["mode"],
			evidence: presence["evidence"]
		};
	}

	/* ---- ② mark 段冲突（reserved_marks，默认 0x2024） ---- */
	for (let i = 0; i < length(reserved); i++) {
		let rm = sw_hex(reserved[i]);

		if (rm == null)
			continue;

		/* 与我们的 mask 段相交 -> 我们可能改写/误判对方的 mark */
		if ((rm & our_mask) != 0) {
			sw__push(out["conflicts"], {
				type: "reserved-mark",
				severity: "high",
				plugin: "open-box",
				detail: sprintf("保留 mark %s 落在本插件掩码段 %s 内：%s 若被本插件改写，" +
				                "Open-Box 内核出站会被重新劫持",
				                sw_hexstr(rm), our_mask_str, sw_hexstr(rm))
			});

			continue;
		}

		/* 与某条线路的具体 mark 值相同 -> 同样致命 */
		if (ours_values["" + rm] != null) {
			sw__push(out["conflicts"], {
				type: "reserved-mark",
				severity: "high",
				plugin: "open-box",
				detail: sprintf("保留 mark %s 与线路 %s 的 fwmark 完全相同，必须改线路 mark 基址",
				                sw_hexstr(rm), ours_values["" + rm])
			});
		}
	}

	/* ---- ③ ip rule 优先级窗口 ---- */
	let base_cfg = 100;

	if (type(settings) == "object") {
		let rp = settings["rule_priority"];

		if (type(rp) == "int" || type(rp) == "double")
			base_cfg = int(rp);
		else if (type(rp) == "string" && sw__is_digits(sw__trim(rp)))
			base_cfg = int(sw__trim(rp), 10);
	}

	if (base_cfg < 1)
		base_cfg = 100;

	let lo = base_cfg;
	let hi = base_cfg + sw__pxy_obox_win - 1;

	let all_rules = sw__pxy_rules_all("v4");
	let all6 = sw__pxy_rules_all("v6");

	for (let i = 0; i < length(all6); i++)
		sw__push(all_rules, all6[i]);

	let ours_prios = [];
	let occupied = [];

	for (let i = 0; i < length(all_rules); i++) {
		let r = all_rules[i];
		let is_ours = (r["mark"] != null && ours_values["" + r["mark"]] != null);

		if (is_ours) {
			sw__push(ours_prios, r["prio"]);
			continue;
		}

		if (r["prio"] >= lo && r["prio"] <= hi)
			sw__push(occupied, r);
	}

	/* 生效基数：优先用我们实际下发的 ip rule 优先级，其次是 applied.json 里的 prio，最后回落配置值 */
	let effective = base_cfg;

	if (length(ours_prios) > 0) {
		effective = ours_prios[0];

		for (let i = 1; i < length(ours_prios); i++)
			if (ours_prios[i] < effective)
				effective = ours_prios[i];
	}
	else {
		let ap = sw_read_json(sw_state_dir() + "/applied.json");
		let ifs = (type(ap) == "object" && type(ap["ifaces"]) == "object") ? ap["ifaces"] : {};
		let ks = sw__keys(ifs);

		for (let i = 0; i < length(ks); i++) {
			let rec = ifs[ks[i]];
			let pr = (type(rec) == "object") ? rec["prio"] : null;

			if (type(pr) == "int" || type(pr) == "double") {
				if (effective == base_cfg || int(pr) < effective)
					effective = int(pr);
			}
		}
	}

	out["summary"]["rule_priority_configured"] = base_cfg;
	out["summary"]["rule_priority_effective"] = effective;
	out["summary"]["rule_window_occupied"] = (length(occupied) > 0);
	out["summary"]["rule_window_avoided"] = (length(occupied) > 0 && effective > base_cfg);

	if (length(occupied) > 0) {
		let texts = [];

		for (let i = 0; i < length(occupied) && i < 3; i++)
			sw__push(texts, sprintf("%d(%s)", occupied[i]["prio"], occupied[i]["text"]));

		if (effective > base_cfg) {
			/* 已经自动避让：既然外部占用了配置基数窗口，实际用了更大的基数 */
			sw__push(out["conflicts"], {
				type: "rule-priority",
				severity: "low",
				plugin: (presence["found"]) ? "open-box" : null,
				detail: sprintf("ip rule 优先级窗口 [%d, %d] 已被外部规则占用（%s）；" +
				                "本插件已自动避让到基数 %d（实际优先级 %d 起）",
				                lo, hi, sw__join(texts, "; "), effective, effective)
			});

			sw__push(out["advice"], sprintf(
				"ip rule 优先级已自动避让：配置基数 %d 的窗口被占用，本插件实际使用 %d 起。" +
				"若之后代理插件改了自己的规则优先级，重新执行一次 smartwan apply 会再避让一次。",
				base_cfg, effective));
		}
		else {
			sw__push(out["conflicts"], {
				type: "rule-priority",
				severity: "medium",
				plugin: (presence["found"]) ? "open-box" : null,
				detail: sprintf("ip rule 优先级窗口 [%d, %d] 已被外部规则占用（%s），" +
				                "而本插件当前仍在使用基数 %d —— 同优先级规则会互相遮蔽",
				                lo, hi, sw__join(texts, "; "), effective)
			});

			sw__push(out["advice"], sprintf(
				"ip rule 优先级冲突：外部规则占用了 [%d, %d]。两条解法：① 把 settings.rule_priority " +
				"改成这段之外的基数（如 %d）后 smartwan apply；② 等 route.uc 的自动避让生效后重下发，" +
				"最终基数会记在 status.applied.rule_priority。",
				lo, hi, hi + 1));
		}
	}

	/* ---- ④ DNS 模式 -> advice（只在确实检测到 Open-Box 时才下结论） ---- */
	let mode = dns["mode"];

	out["summary"]["dns_nftset_reliable"] = presence["found"] ? (mode == "dnsmasq") : null;

	if (presence["found"]) {
		if (mode == "hijack") {
			sw__push(out["conflicts"], {
				type: "openbox-dns",
				severity: "medium",
				plugin: "open-box",
				detail: "Open-Box 的 DNS 为「防火墙劫持」模式（nft 把 53 重定向到 :" +
				        sw__pxy_obox_dns_port + "）：dnsmasq 不在解析链路上，" +
				        "本插件的域名分流（dnsmasq nftset）收不到元素，dst_domain 策略不可靠"
			});

			sw__push(out["advice"],
				"【重要】Open-Box 用的是「防火墙劫持」DNS 模式：本插件的域名分流（dnsmasq nftset）" +
				"在该模式下不可靠（dnsmasq 不在解析链路上，域名集合永远不会被填充）。两种解法：" +
				"① 在 Open-Box 面板把 DNS 模式改成「dnsmasq 转发」（dnsmasq → :" +
				sw__pxy_obox_dns_port + "），改完执行 smartwan apply；" +
				"② 本插件只用 IP/端口/网段策略（不要依赖 dst_domain 与 GEO 的域名集合），" +
				"并把 status.dns.nftset 视为 false。");
		}
		else if (mode == "dnsmasq") {
		sw__push(out["advice"],
			"Open-Box 的 DNS 为「dnsmasq 转发」模式：本插件的域名分流（dnsmasq nftset）可用，" +
			"dst_domain 策略与 GEO 分流都能正常收元素；前提是装了 dnsmasq-full（nftset 支持）。");
	}
	else {
		sw__push(out["advice"],
			"没能判定 Open-Box 的 DNS 模式（未探到 :" + sw__pxy_obox_dns_port + " 监听，" +
			"也没探到 53→该端口的 nft 劫持规则）。若 DNS 实际由 nft 劫持给代理，本插件的域名分流会失效；" +
			"请手工确认 Open-Box 面板的 DNS 设置，必要时改为「dnsmasq 转发」。");
	}
	}

	/* ---- ⑤ 推荐组合 ---- */
	if (presence["found"]) {
		let mode_cfg = (type(settings) == "object" && type(settings["mode"]) == "string")
		               ? settings["mode"] : "router";
		let respect = (type(settings) == "object" && settings["respect_foreign_mark"] != null)
		              ? sw_bool(settings["respect_foreign_mark"]) : false;

		let reserved_ok = false;

		for (let i = 0; i < length(reserved); i++)
			if (sw_hex(reserved[i]) == sw__pxy_obox_mark)
				reserved_ok = true;

		let fakeip_ok = (fakeip == sw__pxy_obox_fakeip);
		let rule_ok = (length(occupied) == 0) || (effective > base_cfg);

		if (mode_cfg != "failover" || respect != true) {
			/* 三条兜底都满足时降为 low（信息级），否则 medium（需要用户确认） */
			let fallback_ok = (reserved_ok && fakeip_ok && rule_ok);

			sw__push(out["conflicts"], {
				type: "openbox-coexist",
				severity: fallback_ok ? "low" : "medium",
				plugin: "open-box",
				detail: sprintf("当前 settings.mode=%s、respect_foreign_mark=%s；" +
				                "与 Open-Box 共存最稳的组合是 mode=failover + respect_foreign_mark=1 + cn_direct=0 " +
				                "(reserved_marks %s 0x2024, fakeip_cidr %s, ip rule %s)",
				                mode_cfg, (respect ? "1" : "0"),
				                (reserved_ok ? "含" : "缺"),
				                (fakeip_ok ? fakeip : fakeip + "（非默认）"),
				                ((length(occupied) == 0) ? "未冲突"
				                 : ((effective > base_cfg) ? "已自动避让" : "冲突")))
			});

			if (fallback_ok) {
				sw__push(out["advice"], sprintf(
					"Open-Box 共存提示（信息级）：当前 mode=%s + respect_foreign_mark=%s 属于" +
					"“smartwan 先选线”方案，三条兜底已满足（reserved_marks 含 0x2024、fakeip_cidr=" +
					sw__pxy_obox_fakeip + "、ip rule 未冲突）。若想更省心，可改用" +
					" mode=failover + respect_foreign_mark=1 + cn_direct=0（Open-Box 管分流、smartwan 管多线）。",
					mode_cfg, (respect ? "1" : "0")));
			}
			else {
				sw__push(out["advice"], sprintf(
					"【共存建议】检测到 Open-Box，当前 mode=%s + respect_foreign_mark=%s。" +
					"与 Open-Box 共存最稳的组合是：settings.mode=failover + respect_foreign_mark=1 + " +
					"cn_direct=0（Open-Box 决定走不走代理，smartwan 只决定直连/代理出口走哪条 WAN）。" +
					"如果确实要让 smartwan 先选线，请确认三条兜底：① settings.reserved_marks 含 0x2024" +
					"（当前 %s）；② settings.fakeip_cidr = %s（当前 %s）；③ ip rule 的 [%d, %d] 窗口未被" +
					"外部规则占用或已自动避让（当前 %s）。",
					mode_cfg, (respect ? "1" : "0"),
					sw__join(reserved, ","),
					sw__pxy_obox_fakeip, fakeip,
					lo, hi,
					((length(occupied) == 0) ? "未冲突"
					 : ((effective > base_cfg) ? "已自动避让到 " + effective : "冲突未处理"))));
			}
		}
		else {
			/* 已经是推荐组合：不再造"冲突"，只给一条信息级建议 */
			sw__push(out["advice"],
				"已是与 Open-Box 共存的最稳组合：mode=failover（只做多线故障切换）+ " +
				"respect_foreign_mark=1（外部 mark 一律不碰）。注意 cn_direct 应为 0，" +
				"GEO 分流交给 Open-Box，本插件不要再生成 cn_direct 规则。");
		}
	}

	out["summary"]["openbox_evidence"] = presence["evidence"];

	return out;
}

/* ------------------------------------------------------------------ 主入口 */

/*
 * sw_proxy_audit(model)
 *   只读审计：识别外部代理插件、检测 mark 段重叠 / 路由表号占用 / hook 顺序 /
 *   dnsmasq ipset 段名冲突，并给出中文建议。
 */
function sw_proxy_audit(model) {
	/* 文件缓存：30 秒内复用（daemon 的 audit 方法与 diag 子进程共享，避免重复审计） */
	try {
		let ct = sw__fs_read("/var/run/smartwan/audit.json");

		if (type(ct) == "string" && length(ct) > 0) {
			let cj = null;

			try { cj = json(ct); } catch (e) { cj = null; }

			if (type(cj) == "object" && cj["at"] != null && (time() - int(cj["at"])) < 30
			    && type(cj["res"]) == "object")
				return cj["res"];
		}
	}
	catch (e) { }

	let res = {
		ok: true,
		detected: [],
		conflicts: [],
		advice: [],
		summary: {
			our_mark: null, our_mask: null, our_tables: [], our_marks: [],
			tables: 0, rules4: 0, rules6: 0, ipset_sections: 0, ours_rules: 0,
			/* design-v2 第 9 节：Open-Box 共存相关字段 */
			openbox: false,
			openbox_dns_mode: "unknown",
			reserved_marks: [],
			fakeip_cidr: null,
			rule_priority_configured: 0,
			rule_priority_effective: 0,
			rule_window_occupied: false,
			dns_nftset_reliable: null
		},
		errors: []
	};

	/* ---- ① 我们自己的身份（mark / mask / 表号 / 集合名） ---- */
	let m = model;

	if (type(m) != "object") {
		try { m = sw_model_load(); } catch (e) { m = null; }
	}

	let settings = (type(m) == "object" && type(m["settings"]) == "object") ? m["settings"] : {};
	let our_base = sw_hex(settings["mark"]);
	let our_mask = sw_hex(settings["mark_mask"]);

	if (our_base == null || our_base <= 0)
		our_base = 0x10000;

	if (our_mask == null || our_mask <= 0)
		our_mask = 0x1f000;

	let our_mark_str = sw_hexstr(our_base);
	let our_mask_str = sw_hexstr(our_mask);
	let mode = (type(settings["mode"]) == "string") ? settings["mode"] : "router";
	let respect_foreign = (settings["respect_foreign_mark"] == null)
	                      ? false : sw_bool(settings["respect_foreign_mark"]);

	/* 本插件链优先级跟着 respect_foreign_mark 走（与 nft.uc 生成的 chain 头一致） */
	let our_prio = respect_foreign ? sw__pxy_prio_compat : sw__pxy_prio_normal;

	res["summary"]["our_mark"] = our_mark_str;
	res["summary"]["our_mask"] = our_mask_str;
	res["summary"]["our_prio"] = our_prio;
	res["summary"]["respect_foreign_mark"] = respect_foreign;

	/* 我们的 mark -> 表号 映射（用于区分"我们的 ip rule"与别人的） */
	let ours_values = {};
	let ours_tables = {};
	let our_ifaces = (type(m) == "object" && type(m["ifaces"]) == "array") ? m["ifaces"] : [];

	for (let i = 0; i < length(our_ifaces); i++) {
		let f = our_ifaces[i];

		if (type(f) != "object")
			continue;

		let mk = sw_hex(f["mark"]);
		let tb = f["table"];
		let nm = (type(f["name"]) == "string") ? f["name"] : "?";

		if (mk != null && mk > 0) {
			ours_values["" + mk] = nm;
			sw__push(res["summary"]["our_marks"], sw_hexstr(mk));
		}

		if (type(tb) == "int" || type(tb) == "double") {
			ours_tables["" + int(tb)] = nm;
			sw__push(res["summary"]["our_tables"], int(tb));
		}
	}

	/* 我们占用的域名集合名（策略 dst_domain + GEO 集合） */
	let our_sets = {};
	let geo_sets = [ "cn_v4", "cn_v6", "isp_telecom_v4", "isp_telecom_v6",
	                 "isp_unicom_v4", "isp_unicom_v6", "isp_mobile_v4", "isp_mobile_v6",
	                 "isp_cernet_v4", "isp_cernet_v6" ];

	for (let i = 0; i < length(geo_sets); i++)
		our_sets[geo_sets[i]] = true;

	let pols = (type(m) == "object" && type(m["policies"]) == "array") ? m["policies"] : [];

	for (let i = 0; i < length(pols); i++) {
		let p = pols[i];
		let dom = (type(p) == "object") ? p["dst_domain"] : null;

		if (type(dom) == "array" && length(dom) > 0 && type(p["name"]) == "string") {
			let base = sw__pxy_setbase(p["name"]);

			our_sets[base + "_v4"] = true;
			our_sets[base + "_v6"] = true;
		}
	}

	/* ---- ② nft 表扫描 ---- */
	let tables = sw__pxy_tables();

	res["summary"]["tables"] = length(tables);

	let seen_detect = {};

	for (let i = 0; i < length(tables); i++) {
		let t = tables[i];

		if (t["id"] == "inet smartwan")
			continue;

		let plugin = sw__pxy_match_plugin(t["name"]);

		if (plugin == null)
			continue;

		let text = sw__pxy_table_text(t["family"], t["name"]);
		let marks = sw__pxy_scan_marks(text);
		let hit_mark = null;

		for (let j = 0; j < length(marks["values"]); j++) {
			let v = marks["values"][j];

			if ((v & our_mask) != 0) {
				hit_mark = v;
				break;
			}
		}

		let key = plugin + "|nft|" + t["id"];

		if (seen_detect[key] != true) {
			seen_detect[key] = true;
			sw__push(res["detected"], {
				name: plugin,
				table: t["id"],
				mark: (hit_mark == null) ? null : sw_hexstr(hit_mark),
				source: "nft"
			});
		}

		/* mark 值与本插件掩码段重叠 -> high */
		for (let j = 0; j < length(marks["values"]); j++) {
			let v = marks["values"][j];

			if ((v & our_mask) == 0)
				continue;

			sw__push(res["conflicts"], {
				type: "mark-overlap",
				severity: "high",
				plugin: plugin,
				detail: sprintf("%s 在表的规则里使用 mark %s，落在本插件 mark 段 %s/%s 内",
				                t["id"], sw_hexstr(v), our_mark_str, our_mask_str)
			});
		}

		/* 掩码与本插件掩码段相交 -> medium（它会对我们的 mark 做判断/清零） */
		for (let j = 0; j < length(marks["masks"]); j++) {
			let v = marks["masks"][j];

			if ((v & our_mask) == 0)
				continue;

			sw__push(res["conflicts"], {
				type: "mark-mask",
				severity: "medium",
				plugin: plugin,
				detail: sprintf("%s 使用 mark 掩码 %s，与本插件掩码 %s 有交集",
				                t["id"], sw_hexstr(v), our_mask_str)
			});
		}

		/* hook 优先级顺序 */
		let hooks = sw__pxy_hooks(text);

		for (let j = 0; j < length(hooks); j++) {
			let h = hooks[j];

			if (h["hook"] != "prerouting" && h["hook"] != "output")
				continue;

			let prio = h["priority"];

			if (type(prio) != "int")
				continue;

			/* nft 中优先级越小越先执行 */
			if (prio > our_prio) {
				sw__push(res["conflicts"], {
					type: "hook-order",
					severity: "medium",
					plugin: plugin,
					detail: sprintf("%s 的 %s 链优先级 %d 在本插件 %d 之后执行：它会看到本插件已打的 mark",
					                t["id"], h["hook"], prio, our_prio)
				});
			}
			else if (prio < our_prio) {
				sw__push(res["conflicts"], {
					type: "hook-order",
					severity: "low",
					plugin: plugin,
					detail: sprintf("%s 的 %s 链优先级 %d 在本插件 %d 之前执行：它可能先给包打上 mark，本插件需 respect_foreign_mark=1 才不会抢包",
					                t["id"], h["hook"], prio, our_prio)
				});
			}
		}
	}

	/* ---- ③ /etc/init.d 与 rpcd ACL 里的插件痕迹（没有 nft 表也算"装了"） ---- */
	let init_names = sw__pxy_ls("/etc/init.d");
	let acl_names = sw__pxy_ls("/usr/share/rpcd/acl.d");

	let sides = [
		{ source: "init", list: init_names },
		{ source: "acl", list: acl_names }
	];

	for (let s = 0; s < length(sides); s++) {
		let src = sides[s]["source"];

		for (let i = 0; i < length(sides[s]["list"]); i++) {
			let nm = sides[s]["list"][i];
			let plugin = sw__pxy_match_plugin(nm);

			if (plugin == null)
				continue;

			let key = plugin + "|" + src + "|" + nm;

			if (seen_detect[key] == true)
				continue;

			seen_detect[key] = true;
			sw__push(res["detected"], {
				name: plugin,
				table: null,
				mark: null,
				source: src,
				file: (src == "init") ? ("/etc/init.d/" + nm) : ("/usr/share/rpcd/acl.d/" + nm)
			});
		}
	}

	/* ---- ④ ip rule / ip -6 rule 扫描 ---- */
	let r4 = sw__pxy_rules("v4");
	let r6 = sw__pxy_rules("v6");

	res["summary"]["rules4"] = length(r4);
	res["summary"]["rules6"] = length(r6);

	let rules = r4;

	for (let i = 0; i < length(r6); i++)
		sw__push(rules, r6[i]);

	for (let i = 0; i < length(rules); i++) {
		let r = rules[i];

		/* 我们的规则：mark 命中我们算出来的 mark 表 */
		if (ours_values["" + r["mark"]] != null) {
			res["summary"]["ours_rules"] = res["summary"]["ours_rules"] + 1;

			continue;
		}

		/* 别人的规则落在我们的掩码段内 */
		if (r["mask"] != null && (r["mask"] & our_mask) != 0) {
			sw__push(res["conflicts"], {
				type: "mark-overlap",
				severity: "high",
				plugin: null,
				detail: sprintf("%s 规则 %s 的 fwmark 段与本插件掩码 %s 重叠",
				                (r["fam"] == "v6") ? "ip -6 rule" : "ip rule",
				                r["text"], our_mask_str)
			});

			continue;
		}

		/* 别人的规则占用了我们的表号 */
		if (type(r["table"]) == "int" && ours_tables["" + r["table"]] != null) {
			sw__push(res["conflicts"], {
				type: "rule-table",
				severity: "high",
				plugin: null,
				detail: sprintf("%s 规则 %s 使用了本插件的路由表 %d（线路 %s）",
				                (r["fam"] == "v6") ? "ip -6 rule" : "ip rule",
				                r["text"], r["table"], ours_tables["" + r["table"]])
			});
		}
	}

	/* ---- ④b Open-Box 专项（design-v2 第 9 节） ----
	 * 合成一条 name='open-box' 的 detected 条目，并给出 mark 段 / ip rule 窗口 /
	 * DNS 模式 / 推荐组合四类结论。**只读**：不动 /opt/open-box、它的服务、nft 表、
	 * TUN 路由与 DNS 配置。 */
	let obox = sw__pxy_obox_analyze(settings, our_mask, our_mask_str, ours_values, tables);

	if (type(obox) == "object") {
		if (type(obox["detected"]) == "object")
			sw__push(res["detected"], obox["detected"]);

		let oc = (type(obox["conflicts"]) == "array") ? obox["conflicts"] : [];

		for (let i = 0; i < length(oc); i++)
			sw__push(res["conflicts"], oc[i]);

		let oa = (type(obox["advice"]) == "array") ? obox["advice"] : [];

		for (let i = 0; i < length(oa); i++)
			sw__push(res["advice"], oa[i]);

		let os = (type(obox["summary"]) == "object") ? obox["summary"] : {};
		let okeys = [ "openbox", "openbox_dns_mode", "openbox_evidence",
		              "rule_priority_configured", "rule_priority_effective",
		              "rule_window_occupied", "rule_window_avoided", "dns_nftset_reliable" ];

		for (let i = 0; i < length(okeys); i++) {
			let k = okeys[i];

			if (os[k] != null)
				res["summary"][k] = os[k];
		}
	}

	/* reserved_marks / fakeip_cidr 是通用设置（即使没装 Open-Box 也要报出来） */
	res["summary"]["reserved_marks"] = sw__pxy_reserved_marks(settings);
	res["summary"]["fakeip_cidr"] = sw__pxy_fakeip(settings);

	/* ---- ⑤ dnsmasq ipset 段名冲突 ---- */
	let ipsets = sw__pxy_dhcp_ipsets();

	res["summary"]["ipset_sections"] = length(ipsets);

	for (let i = 0; i < length(ipsets); i++) {
		let s = ipsets[i];
		let sec = (type(s["section"]) == "string") ? s["section"] : "";
		let tbl = (type(s["table"]) == "string") ? s["table"] : "";
		let ours = (substr(sec, 0, 9) == "smartwan_") || (tbl == "smartwan");

		if (substr(sec, 0, 9) == "smartwan_" && tbl != "smartwan") {
			sw__push(res["conflicts"], {
				type: "dns-name",
				severity: "medium",
				plugin: null,
				detail: sprintf("dhcp 里的 ipset 段 '%s' 用了本插件前缀但 table='%s'（应为 smartwan）", sec, tbl)
			});
		}

		if (substr(sec, 0, 9) != "smartwan_" && tbl == "smartwan") {
			sw__push(res["conflicts"], {
				type: "dns-name",
				severity: "high",
				plugin: null,
				detail: sprintf("外部 ipset 段 '%s' 向本插件的 table 'smartwan' 写入集合（域名分流可能被污染）", sec)
			});
		}

		if (ours)
			continue;

		for (let j = 0; j < length(s["names"]); j++) {
			let sn = s["names"][j];

			if (type(sn) != "string" || our_sets[sn] != true)
				continue;

			sw__push(res["conflicts"], {
				type: "dns-name",
				severity: "high",
				plugin: sw__pxy_match_plugin(sec),
				detail: sprintf("ipset 段 '%s' 使用集合名 '%s'，与本插件域名集合同名（dnsmasq 会同时写入两边）", sec, sn)
			});
		}
	}

	/* ---- ⑥ 建议 ---- */
	let seen_conflict = {};

	for (let i = 0; i < length(res["conflicts"]); i++) {
		let c = res["conflicts"][i];
		let key = c["type"];

		/* Open-Box 专项（mark 保留位 / ip rule 窗口 / DNS 模式 / 推荐组合）的文案
		   已经由上面 ④b 段按证据逐条生成，这里不再给通用版，避免重复与误导向。 */
		if (key == "reserved-mark" || key == "rule-priority"
		    || key == "openbox-dns" || key == "openbox-coexist")
			continue;

		if (seen_conflict[key] == true)
			continue;

		seen_conflict[key] = true;

		if (c["type"] == "mark-overlap") {
			sw__push(res["advice"], sprintf(
				"检测到 mark 段重叠：请把外部代理插件的 mark 段与本插件分开（本插件当前 %s/%s）。" +
				"最省事的做法是改 /etc/config/smartwan 的 mark/mark_mask（例如 0x100000/0xf00000），" +
				"或把代理插件的 mark 挪到 bit16 以外。",
				our_mark_str, our_mask_str));
		}
		else if (c["type"] == "mark-mask") {
			sw__push(res["advice"], sprintf(
				"外部插件对本插件掩码段 %s 做了掩码判断/清零：若它在我们之后执行，会破坏选线；" +
				"建议让本插件保持 respect_foreign_mark=1，并把 settings.mode 设为 failover（只做故障切换）。",
				our_mask_str));
		}
		else if (c["type"] == "rule-table") {
			sw__push(res["advice"], "外部 ip rule 占用了本插件的路由表号：请修改 settings.table_start，" +
			                        "把表号段让开（本插件默认 100 起，每条线路 +1）。");
		}
		else if (c["type"] == "hook-order") {
			sw__push(res["advice"], sprintf(
				"存在 hook 优先级顺序问题（本插件链优先级 %d）：代理插件的 prerouting/output 链若比本插件晚执行，" +
				"会在本插件已打 mark 的包上再做判断；建议把代理链优先级调到比 %d 更小（更早），" +
				"或启用 respect_foreign_mark=1 并让代理插件先打 mark。", our_prio, our_prio));
		}
		else if (c["type"] == "dns-name") {
			sw__push(res["advice"], "dnsmasq 的 ipset 段存在命名/表名冲突：外部插件不要使用 table 'smartwan'，" +
			                        "也不要使用与本插件 d_<策略名>_v4/_v6 相同的集合名；改名前先备份 /etc/config/dhcp。");
		}
	}

	if (length(res["detected"]) > 0) {
		/* Open-Box 在场时，respect_foreign_mark / mode 的建议由 ④b 段按
		   mode + 三条兜底状态给出（更精确），这里只对"其它代理插件"给通用建议。 */
		if (!respect_foreign && res["summary"]["openbox"] != true)
			sw__push(res["advice"], "检测到代理插件，但 settings.respect_foreign_mark 当前是关闭的（0）。" +
			                        "强烈建议改成 1：外部已打 mark 的包一律 return，避免抢包断代理。");

		if (mode != "failover" && res["summary"]["openbox"] != true)
			sw__push(res["advice"], "检测到代理插件：如果只想做多线故障切换（不参与分流），" +
			                        "建议 settings.mode='failover'；需要分流时用 policy 的 target='proxy' " +
			                        "配合 geo.cn_fallback_target='proxy'。");

		if (settings["proxy_mark"] != null && sw_hex(settings["proxy_mark"]) == 0)
			sw__push(res["advice"], "settings.proxy_mark=0x0：target='proxy' 的规则只 counter/return，" +
			                        "不打 mark，交给代理插件自己的规则匹配（这是最安全的默认值，不建议随意改）。");
	}
	else {
		sw__push(res["advice"], "未检测到已知代理插件，dataplane 与会话分流可正常使用（默认 mode=router 即可）。");
	}

	if (length(res["conflicts"]) > 0)
		sw_logx("run", "warn", sprintf("代理兼容审计：检出 %d 个插件、%d 个冲突（只读审计，未做任何修改）%s",
		                       length(res["detected"]), length(res["conflicts"]),
		                       (res["summary"]["openbox"] == true)
		                       ? "；Open-Box 在场，DNS 模式=" + res["summary"]["openbox_dns_mode"] : ""));
	else
		sw_logx("run", "info", sprintf("代理兼容审计：检出 %d 个插件，未发现冲突%s",
		                       length(res["detected"]),
		                       (res["summary"]["openbox"] == true)
		                       ? "；Open-Box 在场，DNS 模式=" + res["summary"]["openbox_dns_mode"] : ""));

		/* 写文件缓存（30 秒内复用） */
	try {
		let cj = { at: time(), res: res };

		sw__fs_write("/var/run/smartwan/audit.json", sprintf("%J", cj));
	}
	catch (e) { }

	return res;
}
