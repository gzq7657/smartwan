/*
 * -----------------------------------------------------------------------------
 * smartwan —— nftables 数据面生成（nft.uc）
 * -----------------------------------------------------------------------------
 * 用途：
 *   生成自有的 `table inet smartwan`，全量重生成后用单次 `nft -f` 原子替换。
 *   结构（design.md 4.1 + design-v2 第 3 节 + 共存策略修正）：
 *
 *     table inet smartwan
 *       set d_<policy>_v4 / d_<policy>_v6       域名分流集合（flags interval）
 *       set cn_v4 / cn_v6                       国内地址集合（interval + auto-merge）
 *       set isp_{telecom,unicom,mobile,cernet}_v4/_v6   运营商集合（同上）
 *       include "/usr/share/smartwan/data/<set>.nft"   元素文件（不存在则跳过，不报错）
 *       chain pre   : type filter hook prerouting priority <链优先级>; policy accept;
 *       chain out   : type route  hook output    priority <链优先级>; policy accept;
 *       chain sched : 无 hook，仅被 pre/out 跳转（增量更新用，design-v2 3.2）
 *
 *   ★ 链优先级由 settings.respect_foreign_mark 决定（用户拍板的共存策略，
 *     覆盖 design-v2 3.3 的默认值语义：默认「smartwan 先选线，代理只处理
 *     smartwan 放行的流量」）。**必须写纯整数**（不要写 `mangle - N`：
 *     `mangle` 本身即 -150，`mangle - 190` 会被算成 -340，跑到 conntrack(-200)
 *     之前，`ct mark` 直接不可读，规则全废）：
 *       respect_foreign_mark=0（默认）-> `priority -190`：
 *          在 conntrack(-200) 之后、fw4(-150) 与代理插件(-100/-150) 之前，
 *          保证新连接先由 smartwan 选线打标；此时**不生成** `meta mark != 0x0 return`。
 *       respect_foreign_mark=1（兼容模式，代理优先）-> `priority -145`：
 *          在 fw4/代理插件(-150) 之后，并且生成 `meta mark != 0x0 return`，
 *          只处理“没有任何插件认领”的流量。
 *
 *   ★ 路由层约定（route.uc 负责，sched/nft 侧不实现，仅供集成核对）：
 *      `settings.rule_priority`（默认 100）是 ip rule 的优先级基数，
 *      `ip rule ... priority <rule_priority + 线路序号>`；代理插件一般用 1000+，
 *      因此本插件规则更靠前 —— 这是「smartwan 先选线」在路由层的保证。
 *
 *   pre / out 的规则顺序（下列 0/1/2 三条永远最先执行）：
 *     0) design-v2 9.2 与 Open-Box/sing-box 共存的前置保护（先于 ct mark 恢复）：
 *        meta mark <reserved_marks 每项> return      —— 代理内核自身出站标记，绝不改写
 *        ip daddr <fakeip_cidr> return               —— FakeIP 交给内核（v6 网段给 ip6 daddr）
 *     1) 已建会话恢复 mark： <masktest(ct mark)> != 0x0 meta mark set ct mark return
 *     2) 本插件 mark 判断：  <masktest(meta mark)> != 0x0 return
 *     3) respect_foreign_mark=1 时：meta mark != 0x0 return（保护 OpenClash/sing-box/PassWall 等）
 *     4) out 链额外跳过“成员线路设备”上的控制面出向流量
 *     5) 策略规则（priority 升序），动作见 sw__nft_target_stmts()
 *        目标线路不可用（enabled=0 / state=offline|disabled）时**降级为 `counter return`**
 *        （走主路由表），绝不硬打一个没有默认路由的 mark 造成黑洞（review M8 / 决策 D1）
 *     6) 默认分支：mode=router -> `jump sched`；mode=failover -> 内联 primary→backup 固定规则
 *
 *   sched 链内容（mode=router 时）：
 *     balance.mode=weighted  -> meta mark set numgen random mod N map { 精确数值键... } ct mark set meta mark
 *     balance.mode=hash      -> jhash ... mod N map { ... }（按族各一条）
 *     balance.mode=operator  -> 先按目标地址运营商集合（@isp_<op>_v4/_v6）调度到该运营商线路，
 *                               未命中任何运营商集合再回落 weighted（design-v2 3.4/需求 9）
 *     balance.mode=failover（或 settings.mode=failover）-> 只取“当前最优线路”的 mark
 *     没有可用线路 / default_target=main / balance.enabled=0 -> 该链只写 `return`
 *
 * 载入方式（design.md 6.2）：
 *   由 smartwand 用 include("/usr/share/smartwan/nft.uc") 载入（位于 route.uc 之后、
 *   dns.uc 之前）。顶层 `function sw_xxx()` 即全局函数。
 *
 * 导出函数（design.md 6.3 契约 + v2 增量，函数名/签名不得改动）：
 *   sw_nft_apply(m, status)            -> { ok, errors:[...], path, variant }（= 全量，兼容旧调用）
 *   sw_nft_apply(m, status, opts)      -> 同上；opts.full=false 时只刷新 sched 链
 *   sw_nft_render(m, status, opts)     -> 规则脚本文本（默认变体；供 txn.uc 的 nft -c -f 预检/快照）
 *   sw_nft_render_variants(m, status, opts) -> [{ id, text }] 全部变体候选（txn.uc 逐个预检、取首个通过者）
 *   sw_nft_counters()                  -> { "<policy 段名>": <命中包数 number> }
 *   sw_nft_clear()                     -> { ok, errors:[...] }
 *
 * 失败语义（review M3）：
 *   全量下发失败 -> 只留档 ruleset.last.nft 并换下一个语法变体，**不会**自己删表重试；
 *   只有所有变体都失败才进入“删表 + 立即重下发”的最后兜底，日志明确写「已进入空窗期」，
 *   删表前旧规则文本已同时保存在内存与 ruleset.prev.nft 中可重放。
 *
 * 生成物：
 *   /var/run/smartwan/ruleset.nft        最后一次（成功或当前尝试）的全量规则脚本
 *   /var/run/smartwan/ruleset.last.nft   nft -f 失败时的脚本快照（排障用，硬要求：保留）
 *   /var/run/smartwan/ruleset.prev.nft   下发前的旧规则集快照（空窗期兜底/回滚用）
 *   /var/run/smartwan/ruleset.bootstrap.nft  空窗期兜底时实际 nft -f 的脚本（无 delete 头）
 *   /var/run/smartwan/sched.nft          最近一次 sched 链增量更新的脚本
 *
 * 依赖：
 *   nft（nftables）、common.uc 与 model.uc 的全局函数；不 import/require 本地 .uc。
 * -----------------------------------------------------------------------------
 */

let sw__nft_comment_prefix = "sw_p_";

/* design-v2 3.1：GEO 元素文件目录与集合命名 */
let sw__nft_data_dir = "/usr/share/smartwan/data";
let sw__nft_isp_ops = ["telecom", "unicom", "mobile", "cernet"];

/*
 * 链优先级常量（**纯整数**，不要写成 `mangle ± N`）：
 *   -200 = conntrack，-150 = mangle（fw4 与多数代理插件的基准），-100 = 代理插件常用值。
 *   sw__nft_prio_self_first = -190：默认共存策略（smartwan 先选线）
 *       必须落在 conntrack 之后（否则 ct mark 读不到），且早于 fw4/代理插件，
 *       这样新连接先由本插件决定线路并写入 ct mark，代理只处理本插件放行的流量。
 *   sw__nft_prio_after_proxy = -145：compat 模式（respect_foreign_mark=1，代理优先）
 *       落在 fw4/代理插件(-150) 之后，只处理没被它们打标的流量。
 */
let sw__nft_prio_self_first = "-190";
let sw__nft_prio_after_proxy = "-145";

/* fs 只用于“元素文件是否存在”的探测（design-v2 3.1：不存在则跳过 include，不报错） */
let sw__nft_nfs = null;

try { sw__nft_nfs = require("fs"); } catch (e) { sw__nft_nfs = null; }

/* 进程内“只告警/只记录一次”去重表：状态抖动/多轮重算时不刷屏（key 里带原因，原因变了才重新记录） */
let sw__nft_warned_once = {};

function sw__nft_log_once(key, level, msg, cat) {
	if (sw__nft_warned_once[key])
		return false;

	sw__nft_warned_once[key] = true;

	sw_logx((type(cat) == "string") ? cat : "run", (type(level) == "string") ? level : "info", msg);

	return true;
}

function sw__nft_warn_once(key, msg, cat) {
	return sw__nft_log_once(key, "warn", msg, cat);
}

/* ------------------------------------------------------------------ 路径 */

function sw__nft_path() {
	return sw_state_dir() + "/ruleset.nft";
}

function sw__nft_last_path() {
	return sw_state_dir() + "/ruleset.last.nft";
}

function sw__nft_prev_path() {
	return sw_state_dir() + "/ruleset.prev.nft";
}

function sw__nft_sched_path() {
	return sw_state_dir() + "/sched.nft";
}

/* ------------------------------------------------------------------ 小工具 */

function sw__nft_exists() {
	return sw__exec_quiet("nft list table inet smartwan", 15);
}

/* 文件存在且是普通文件？任何异常都当“不存在”（include 必须安静跳过） */
function sw__nft_file_exists(path) {
	if (sw__nft_nfs == null || type(path) != "string")
		return false;

	let st = null;

	try { st = sw__nft_nfs.stat(path); } catch (e) { st = null; }

	if (type(st) != "object")
		return false;

	if (type(st["type"]) == "string" && st["type"] != "file")
		return false;

	return true;
}

/* 域名 -> 集合名后缀（非字母数字下划线替换为 _，截断到 30 字符） */
function sw__nft_domain_suffix(domain) {
	let s = (type(domain) == "string") ? domain : "x";
	let out = "";

	for (let i = 0; i < length(s); i++) {
		let c = substr(s, i, 1);

		if ((c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") || c == "_")
			out = out + c;
		else
			out = out + "_";
	}

	if (length(out) > 30)
		out = substr(out, 0, 30);

	if (length(out) == 0)
		out = "x";

	return out;
}

/* 策略名 -> 域名集合名（与 dns.uc 的 sdf_set_base 完全同一规则：
 * 非 [A-Za-z0-9_] 字符替换为 "_"，截断到 40 字符，空名用 "p"） */
function sw__nft_setbase(name) {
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

/* 规则注释：保留段名原样，仅转义会破坏 nft 字符串的字符（UI 用它归并计数器） */
function sw__nft_comment(name) {
	let s = (type(name) == "string") ? name : "p";
	let out = "";

	for (let i = 0; i < length(s); i++) {
		let c = substr(s, i, 1);

		if (c == "\"" || c == "\\" || c == "\n" || c == "\r")
			out = out + "_";
		else
			out = out + c;
	}

	return "\"" + sw__nft_comment_prefix + out + "\"";
}

/*
 * 从 nft 规则注释还原策略名（供计数器归并）。
 * 严格匹配：注释必须整体就是 `sw_p_<name>`（允许两侧带引号），name 之后**不允许**
 * 再有任何字符（含空格）——否则 “p1” 与 “p10” 这类互为前缀的策略名会串号（review m6）。
 */
function sw__nft_policy_from_comment(c) {
	if (type(c) != "string")
		return null;

	let t = sw__trim(c);
	let pre = sw__nft_comment_prefix;
	let plen = length(pre);

	if (length(t) >= 2 && substr(t, 0, 1) == "\"" && substr(t, length(t) - 1, 1) == "\"")
		t = substr(t, 1, length(t) - 2);

	if (length(t) <= plen)
		return null;

	if (substr(t, 0, plen) != pre)
		return null;

	let name = substr(t, plen);

	for (let i = 0; i < length(name); i++) {
		let ch = substr(name, i, 1);

		if (ch == " " || ch == "\t" || ch == "\n" || ch == "\r" || ch == "\"" || ch == "{")
			return null;
	}

	return name;
}

function sw__nft_addrset(list) {
	return "{ " + sw__join(list, ", ") + " }";
}

/* 设备名集合字面量：iifname { "br-lan", "eth2" } / oifname { ... } */
function sw__nft_devset(list) {
	let q = [];

	for (let i = 0; i < length(list); i++)
		sw__push(q, "\"" + list[i] + "\"");

	return "{ " + sw__join(q, ", ") + " }";
}

/* 掩码判断表达式：
 *   首选关键字 `and`（design.md 4.2 硬要求，xtables-nft 的翻译输出即用此写法）；
 *   兼容变体改写成带括号的 `&`，避免运算符优先级坑。 */
function sw__nft_mask_expr(ctx, lhs) {
	let maskstr = ctx["maskstr"];

	if (ctx["opts"]["ops"] == "amp")
		return "(" + lhs + " & " + maskstr + ")";

	return lhs + " and " + maskstr;
}

/* ------------------------------------------------------------------ 加权映射 */

function sw__nft_gcd(a, b) {
	let x = (a < 0) ? -a : a;
	let y = (b < 0) ? -b : b;

	while (y != 0) {
		let t = x % y;

		x = y;
		y = t;
	}

	return x;
}

/*
 * 权重 -> { mod, counts[] }
 *   design.md 4.2 的“按权重比例切段”改成**精确键**映射（不依赖 interval map）：
 *   mod = Σcount_i，每条线路占 counts_i 个连续整数键。
 *   Σweight > 64 时先按最大公约数约简，仍 > 64 再等比缩放到 64 份（每条至少 1 份，
 *   用最大余数法分配，保证总和不超 64 且权重关系不变）。
 */
function sw__nft_weight_plan(list) {
	let n = length(list);

	if (n == 0)
		return { mod: 0, counts: [] };

	let w = [];
	let total = 0;

	for (let i = 0; i < n; i++) {
		let x = int(list[i]["weight"]);

		if (x < 1)
			x = 1;

		if (x > 100)
			x = 100;

		w[i] = x;
		total = total + x;
	}

	let counts = [];

	if (total <= 64) {
		for (let i = 0; i < n; i++)
			counts[i] = w[i];
	}
	else {
		/* 先约分 */
		let g = w[0];

		for (let i = 1; i < n; i++)
			g = sw__nft_gcd(g, w[i]);

		if (g > 1) {
			let t2 = 0;

			for (let i = 0; i < n; i++) {
				w[i] = int(w[i] / g);
				t2 = t2 + w[i];
			}

			total = t2;
		}

		if (total <= 64) {
			for (let i = 0; i < n; i++)
				counts[i] = w[i];
		}
		else {
			/* 等比缩放到 64 份：每线路先取 1 份，剩余按权重用最大余数法分配 */
			let target = 64;

			if (target < n)
				target = n;

			let rem = target - n;
			let base = [];
			let frac = [];
			let used = 0;

			for (let i = 0; i < n; i++) {
				let q = (rem * w[i]) / total;
				let b = int(q);

				base[i] = b;
				frac[i] = q - b;
				used = used + b;
			}

			let left = rem - used;

			for (let k = 0; k < left; k++) {
				let best = -1;
				let bestf = -1.0;

				for (let i = 0; i < n; i++) {
					if (frac[i] > bestf) {
						bestf = frac[i];
						best = i;
					}
				}

				if (best < 0)
					break;

				base[best] = base[best] + 1;
				frac[best] = -1.0;
			}

			for (let i = 0; i < n; i++)
				counts[i] = 1 + base[i];
		}
	}

	let mod = 0;

	for (let i = 0; i < n; i++)
		mod = mod + counts[i];

	return { mod: mod, counts: counts };
}

/* 精确键映射字面量：{ 0 : 0x11000, 1 : 0x11000, 2 : 0x12000, ... }
 * （design.md 4.2：不使用区间键，兼容性最好） */
function sw__nft_map_literal(list, plan) {
	let parts = [];
	let key = 0;

	for (let i = 0; i < length(list); i++) {
		let markstr = sw_hexstr(int(list[i]["mark"]));
		let c = int(plan["counts"][i]);
		let j = 0;

		for (; j < c; j = j + 1) {
			sw__push(parts, sprintf("%d : %s", key, markstr));
			key = key + 1;
		}
	}

	return "{ " + sw__join(parts, ", ") + " }";
}

/* jhash 表达式：只用“4 字节整数倍”的字段（v1 踩坑复盘）——
 *   IPv4: jhash ip saddr . ip daddr mod N（8 字节）
 *   IPv6: jhash ip6 saddr . ip6 daddr mod N（32 字节）
 * 不要拼 meta l4proto / th sport|dport：拼接长度不是 4 的倍数时部分 nft 版本会解析失败。
 * 会话级粘滞本来就由 conntrack 保证，hash 模式只要“同源+同目的”稳定落同一线路。 */
function sw__nft_hash_expr(f, mod) {
	let addr = (f == "v4") ? "ip saddr . ip daddr" : "ip6 saddr . ip6 daddr";

	return sprintf("jhash %s mod %d", addr, mod);
}

/* ------------------------------------------------------------------ 上下文 */

function sw__nft_op_priority(m) {
	let bal = sw__obj(m["balance"]);
	let raw = bal["operator_priority"];
	let out = [];

	if (type(raw) == "array") {
		for (let i = 0; i < length(raw); i++) {
			let x = raw[i];
			let known = false;

			for (let j = 0; j < length(sw__nft_isp_ops); j++) {
				if (sw__nft_isp_ops[j] == x)
					known = true;
			}

			if (known)
				sw__push(out, x);
		}
	}

	/* design-v2 2.3：operator_priority 为空 = 全部 4 家运营商 */
	if (length(out) == 0) {
		for (let i = 0; i < length(sw__nft_isp_ops); i++)
			sw__push(out, sw__nft_isp_ops[i]);
	}

	return out;
}

/*
 * 一次性构建生成上下文（全量与“只刷 sched”共用，保证两条路径规则一致）
 *   opts 允许覆盖语法变体（ops/inc/am），缺省用 design-v2 的字面写法。
 */
function sw__nft_build_ctx(m, status, opts) {
	let settings = sw__obj(m["settings"]);
	let bal = sw__obj(m["balance"]);
	let geoc = sw__obj(m["geo"]);

	let mask = sw_hex(settings["mark_mask"]);

	if (mask == null || mask <= 0)
		mask = 0x1f000;

	let pm = sw_hex(settings["proxy_mark"]);

	if (pm == null || pm < 0)
		pm = 0;

	let eff = sw_model_effective(m, status);
	let ipv6 = sw_bool(settings["ipv6"]);
	let router = (settings["mode"] != "failover");

	/* design-v2 9.2-1/9.2-4：与 Open-Box/sing-box 共存的保留 mark 与 FakeIP 网段 */
	let rmarks = [];
	let mraw = settings["reserved_marks"];

	if (type(mraw) == "array") {
		for (let i = 0; i < length(mraw); i++) {
			let v = sw_hex(mraw[i]);

			if (v != null && v > 0)
				sw__push(rmarks, v);
		}
	}

	let fakes = [];
	let fraw = settings["fakeip_cidrs"];

	if (type(fraw) == "array") {
		for (let i = 0; i < length(fraw); i++) {
			let c = sw__parse_cidr(fraw[i]);

			if (c != null)
				sw__push(fakes, c);
		}
	}

	let o = (type(opts) == "object") ? opts : {};

	let ctx = {
		m: m,
		settings: settings,
		eff: eff,
		policies: sw_model_policy_targets(m),
		maskstr: sw_hexstr(mask),
		proxy_mark: pm,
		ipv6: ipv6,
		router: router,
		mode: router ? ((type(bal["mode"]) == "string") ? bal["mode"] : "hash") : "failover",
		balance_enabled: sw_bool(bal["enabled"]),
		default_balance: (settings["default_target"] == "balance"),
		respect_foreign_mark: sw_bool(settings["respect_foreign_mark"]),
		op_priority: sw__nft_op_priority(m),
		geo: {
			enabled: sw_bool(geoc["enabled"]),
			cn_direct: sw_bool(geoc["cn_direct"]),
			cn_target: geoc["cn_target"],
			cn_fallback_target: geoc["cn_fallback_target"],
			data: {}
		},
		geo_sets: [],
		geo_sets_map: {},
		member_devs: [],
		reserved_marks: rmarks,
		fakeip: fakes,
		opts: {
			ops: (o["ops"] == "amp") ? "amp" : "and",
			inc: (o["inc"] == "top") ? "top" : "table",
			am: (o["am"] == null) ? true : sw_bool(o["am"])
		},
		inline: { any: [], v4: [], v6: [] },
		warned: {}
	};

	ctx["member_devs"] = sw__nft_member_devs(m, eff, status);

	/* design-v2 3.1：GEO 集合声明 + 元素文件探测（缺失就安静跳过 include） */
	if (ctx["geo"]["enabled"]) {
		let add = function(name, t) {
			sw__push(ctx["geo_sets"], { name: name, type: t });
			ctx["geo_sets_map"][name] = true;
			ctx["geo"]["data"][name] = sw__nft_file_exists(sw__nft_data_dir + "/" + name + ".nft");
		};

		add("cn_v4", "ipv4_addr");

		if (ipv6)
			add("cn_v6", "ipv6_addr");

		for (let i = 0; i < length(sw__nft_isp_ops); i++) {
			add("isp_" + sw__nft_isp_ops[i] + "_v4", "ipv4_addr");

			if (ipv6)
				add("isp_" + sw__nft_isp_ops[i] + "_v6", "ipv6_addr");
		}
	}

	/* mode=failover：没有 sched 链跳转，调度规则内联在 pre/out（design-v2 3.5） */
	if (!router)
		ctx["inline"] = sw__nft_failover_lines(ctx);

	return ctx;
}

/* ------------------------------------------------------------------ 集合 */

function sw__nft_sets(ctx) {
	let out = [];
	let pols = ctx["policies"];

	if (type(pols) != "array")
		return out;

	for (let i = 0; i < length(pols); i++) {
		let p = pols[i];
		let dom = (type(p["domain"]) == "array") ? p["domain"] : [];
		let agg = sw_bool(p["agg_only"]);
		let lit4 = (type(p["dst4"]) == "array") ? p["dst4"] : [];
		let lit6 = (type(p["dst6"]) == "array") ? p["dst6"] : [];

		/*
		 * 订阅策略（agg_only）的字面 IP 也并入聚合集合（规则不再内联 dst），
		 * 所以即使没有域名，只要存在字面 IP 也必须建集合，否则规则会引用不存在的集合。
		 */
		if (length(dom) == 0 && !(agg && (length(lit4) + length(lit6)) > 0))
			continue;

		/* 注意：target=main / proxy 的策略同样会引用域名集合（规则体只是 return），
		   所以这里必须无条件下发集合声明，否则 @d_<name>_v4 未定义会导致整份 ruleset 失败。 */

		let base = sw__nft_setbase(p["name"]);

		/* 聚合集合（兼容旧逻辑 / dnsmasq nftset 通道） */
		sw__push(out, { name: base + "_v4", type: "ipv4_addr" });
		sw__push(out, { name: base + "_v6", type: "ipv6_addr" });

		/* 订阅策略（agg_only）：所有订阅域名共用一个聚合集合。
		 * 500 个节点若逐域名建集合/规则会产生上千个 set + rule，低端路由器扛不住；
		 * 订阅出口只需要「这些服务器地址走哪条线」，聚合完全够用。 */
		if (sw_bool(p["agg_only"]))
			continue;

		/* 每个域名独立集合（供逐域名计数器） */
		for (let di = 0; di < length(dom); di++) {
			let dsuf = sw__nft_domain_suffix(dom[di]);
			sw__push(out, { name: base + "_" + dsuf + "_v4", type: "ipv4_addr" });
			sw__push(out, { name: base + "_" + dsuf + "_v6", type: "ipv6_addr" });
		}
	}

	return out;
}

/* design-v2 3.1：元素文件 include 行（文件不存在则不生成，绝不报错） */
function sw__nft_include_lines(ctx) {
	let out = [];
	let gs = ctx["geo_sets"];

	for (let i = 0; i < length(gs); i++) {
		let name = gs[i]["name"];

		if (!sw_bool(ctx["geo"]["data"][name]))
			continue;

		sw__push(out, sw__nft_data_dir + "/" + name + ".nft");
	}

	return out;
}

/* out 链需要跳过的“成员线路设备”（路由器自身控制面流量不出本表，design 10） */
function sw__nft_member_devs(m, eff, status) {
	let devs = [];
	let seen = {};
	let list = eff["list"];

	if (type(list) != "array")
		return devs;

	for (let i = 0; i < length(list); i++) {
		let f = list[i];
		let dev = null;
		let st = sw__status_find(status, f["name"]);

		if (type(st) == "object" && type(st["dev"]) == "string")
			dev = st["dev"];

		if (dev == null || !sw__is_token(dev)) {
			let q = null;

			try { q = sw_route_status(f["network"]); } catch (e) { q = null; }

			if (type(q) == "object" && type(q["dev"]) == "string")
				dev = q["dev"];
		}

		if (type(dev) != "string" || length(dev) == 0 || !sw__is_token(dev) || seen[dev])
			continue;

		seen[dev] = true;
		sw__push(devs, "\"" + dev + "\"");
	}

	return devs;
}

/* ------------------------------------------------------------------ 调度规则 */

/* 单组线路的加权/哈希调度规则（挑一条线路打 mark 并粘住会话） */
function sw__nft_weight_lines(ctx, list, flavor) {
	let out = { any: [], v4: [], v6: [] };

	if (type(list) != "array" || length(list) == 0) {
		sw__push(out["any"], "return");
		return out;
	}

	/*
	 * 按地址族拆分：IPv4 流量只能调度到 IPv4 线路，IPv6 只能调度到 IPv6 线路。
	 *
	 * 真机踩到：以前 weighted 用「所有线路」的 map（numgen mod N），IPv4 流量
	 * 有 50% 概率被打上 IPv6 线路的 mark，而 IPv4 的 ip rule 里没有那个 fwmark
	 * 映射 → 落主表（等于没均衡）。hash 模式虽然加了 meta nfproto 前缀，但 map
	 * 仍含全部线路，同样会打错。所以两族必须各自拆线路、各自算 plan/map。
	 */
	let v4l = [];
	let v6l = [];

	for (let i = 0; i < length(list); i++) {
		let f = list[i];

		if (type(f) != "object")
			continue;

		if (f["family"] == "ipv6")
			sw__push(v6l, f);
		else
			sw__push(v4l, f);
	}

	let emit = function(dst, nfproto, sub) {
		if (length(sub) == 0)
			return;

		let p = sw__nft_weight_plan(sub);
		let m = sw__nft_map_literal(sub, p);

		/* 单线路/权重约简为 1：直接赋 mark，避免 numgen/jhash mod 1 被 nft 拒绝 */
		if (int(p["mod"]) <= 1) {
			sw__push(dst, sprintf("meta nfproto %s meta mark set %s ct mark set meta mark return",
			                      nfproto, sw_hexstr(int(sub[0]["mark"]))));
			return;
		}

		if (flavor == "hash") {
			sw__push(dst, sprintf("meta nfproto %s meta mark set %s map %s ct mark set meta mark return",
			                      nfproto, sw__nft_hash_expr((nfproto == "ipv6") ? "v6" : "v4", int(p["mod"])), m));
		}
		else {
			sw__push(dst, sprintf("meta nfproto %s meta mark set numgen random mod %d map %s ct mark set meta mark return",
			                      nfproto, int(p["mod"]), m));
		}
	};

	emit(out["v4"], "ipv4", v4l);

	if (ctx["ipv6"])
		emit(out["v6"], "ipv6", v6l);

	return out;
}

/*
 * design-v2 3.4 / 需求 9：balance.mode=operator
 *   目标地址属于某运营商（@isp_<op>_v4/_v6）→ 调度到该运营商的线路（多线路时按权重随机）；
 *   未命中任何运营商集合时由调用方追加 weighted 回落规则。
 */
function sw__nft_operator_lines(ctx) {
	let lines = [];
	let list = ctx["eff"]["list"];

	if (type(list) != "array" || length(list) == 0)
		return lines;

	if (!sw_bool(ctx["geo"]["enabled"])) {
		if (!ctx["warned"]["op_geo_off"]) {
			ctx["warned"]["op_geo_off"] = true;
			sw_logx("balance", "warn", "balance.mode=operator 但 geo.enabled=0（GEO 集合未声明），退化为加权调度");
		}

		return lines;
	}

	let ops = ctx["op_priority"];
	let hit = 0;

	for (let i = 0; i < length(ops); i++) {
		let op = ops[i];
		let members = [];

		for (let j = 0; j < length(list); j++) {
			let ifc = list[j];

			if (type(ifc) != "object")
				continue;

			if (ifc["operator_resolved"] != op)
				continue;

			sw__push(members, ifc);
		}

		if (length(members) == 0)
			continue;

		hit = hit + 1;

		if (length(members) == 1) {
			let markstr = sw_hexstr(int(members[0]["mark"]));
			let body = "meta mark set " + markstr + " ct mark set meta mark return";
			let c4 = "ip daddr @isp_" + op + "_v4";

			sw__push(lines, c4 + " " + body);

			if (ctx["ipv6"] && sw_bool(ctx["geo_sets_map"]["isp_" + op + "_v6"]))
				sw__push(lines, "ip6 daddr @isp_" + op + "_v6 " + body);

			continue;
		}

		let plan = sw__nft_weight_plan(members);
		let mapstr = sw__nft_map_literal(members, plan);
		let body = sprintf("meta mark set numgen random mod %d map %s ct mark set meta mark return",
		                   plan["mod"], mapstr);

		sw__push(lines, "ip daddr @isp_" + op + "_v4 " + body);

		if (ctx["ipv6"] && sw_bool(ctx["geo_sets_map"]["isp_" + op + "_v6"]))
			sw__push(lines, "ip6 daddr @isp_" + op + "_v6 " + body);
	}

	if (hit == 0 && !ctx["warned"]["op_no_line"]) {
		ctx["warned"]["op_no_line"] = true;
		sw_logx("balance", "warn", "balance.mode=operator：没有任何调度线路的运营商已识别（operator_resolved=unknown），"
		               + "全部流量按加权回落；可在接口段手填 operator 或先更新 GEO 库");
	}

	return lines;
}

/* mode=failover：只按 primary→backup 生成固定规则（design-v2 3.5）
 * 注意：这里只返回“可执行规则”，注释行由调用方（sw__nft_chain_lines）单独插入，
 * 因为本函数的规则也会被 target=balance 的策略规则内联复用，内联时不能带注释。 */
function sw__nft_failover_lines(ctx) {
	let out = { any: [], v4: [], v6: [] };
	let list = ctx["eff"]["list"];

	if (!ctx["balance_enabled"] || !ctx["default_balance"]) {
		sw__push(out["any"], "return");
		return out;
	}

	if (type(list) != "array" || length(list) == 0) {
		sw__push(out["any"], "return");
		return out;
	}

	/* 可用线路按 index 排序（model.uc 保证），第一条即“当前最优”，其后为 backup 次序 */
	sw__push(out["any"], "meta mark set " + sw_hexstr(int(list[0]["mark"]))
	                     + " ct mark set meta mark return");

	return out;
}

/* failover 模式的 primary→backup 次序（只用于生成一行可读注释） */
function sw__nft_failover_comment(ctx) {
	let list = ctx["eff"]["list"];
	let names = [];

	if (type(list) != "array")
		return null;

	for (let i = 0; i < length(list); i++)
		sw__push(names, "" + list[i]["name"]);

	if (length(names) == 0)
		return null;

	return "# failover primary>backup: " + sw__join(names, " > ");
}

/* sched 链正文（无 hook，仅被 pre/out 跳转；健康变化时只重填这一条链） */
function sw__nft_sched_lines(ctx) {
	let lines = [];

	if (!ctx["router"]) {
		sw__push(lines, "# mode=failover：按 design-v2 3.5 不生成 GEO 分流与 operator 调度，"
		                + "调度规则内联在 pre/out，不使用本链");
		return lines;
	}

	let list = ctx["eff"]["list"];

	if (!ctx["balance_enabled"] || !ctx["default_balance"] || type(list) != "array"
	    || length(list) == 0) {
		sw__push(lines, "return");
		return lines;
	}

	if (ctx["mode"] == "operator") {
		let ol = sw__nft_operator_lines(ctx);

		for (let i = 0; i < length(ol); i++)
			sw__push(lines, ol[i]);

		if (length(ol) > 0)
			sw__push(lines, "# 未命中任何运营商集合：回落加权调度（design-v2 3.4 零命中回落）");

		let wl = sw__nft_weight_lines(ctx, list, "weighted");

		for (let i = 0; i < length(wl["any"]); i++)
			sw__push(lines, wl["any"][i]);

		for (let i = 0; i < length(wl["v4"]); i++)
			sw__push(lines, wl["v4"][i]);

		for (let i = 0; i < length(wl["v6"]); i++)
			sw__push(lines, wl["v6"][i]);

		return lines;
	}

	let flavor = (ctx["mode"] == "hash") ? "hash" : "weighted";
	let d = sw__nft_weight_lines(ctx, list, flavor);

	for (let i = 0; i < length(d["any"]); i++)
		sw__push(lines, d["any"][i]);

	for (let i = 0; i < length(d["v4"]); i++)
		sw__push(lines, d["v4"][i]);

	if (ctx["ipv6"]) {
		for (let i = 0; i < length(d["v6"]); i++)
			sw__push(lines, d["v6"][i]);
	}

	return lines;
}

/* ------------------------------------------------------------------ 策略规则 */

/* match_geo -> 集合名（design-v2 3.1 命名：cn_<fam> / isp_<op>_<fam>） */
function sw__nft_geo_setname(geoq, fam) {
	if (geoq == "cn" || geoq == "not_cn")
		return "cn_" + fam;

	return "isp_" + geoq + "_" + fam;
}

/* 目标动作（counter 由上层放在最前面）：
 *   main    -> return（不进本插件选线，走主路由表）
 *   block   -> drop
 *   proxy   -> proxy_mark 为 0 时只 return（交给代理插件自己的规则）；
 *              否则打 proxy_mark（design-v2 2.1 / 3.4）
 *   <线路>  -> meta mark set <mark> ct mark set meta mark return
 *   balance -> mode=router 时 jump sched；failover 时内联固定调度规则
 */
function sw__nft_target_stmts(ctx, p, fam, markstr) {
	let kind = p["kind"];
	let stmts = [];

	/* 双保险（review M9）：内置分流规则（synthetic）不允许 block 目标——
	 * cn_direct 的模板只有 main/proxy/balance/<线路>，模型侧已拒绝，这里再兜一层，
	 * 避免以后有人把 cn_target 配成 block 时内置规则直接 drop 掉整片流量。 */
	if (kind == "block" && sw_bool(p["synthetic"])) {
		sw__nft_warn_once("synthetic_block|" + p["name"],
		                  sprintf("内置分流规则 %s 的 target=block 不被支持，已降级为 counter return（不阻断）", p["name"]));
		return ["return"];
	}

	if (kind == "block") {
		sw__push(stmts, "drop");
		return stmts;
	}

	if (kind == "main") {
		sw__push(stmts, "return");
		return stmts;
	}

	if (kind == "proxy") {
		let pm = int(ctx["proxy_mark"]);

		if (pm == 0) {
			sw__push(stmts, "return");
			return stmts;
		}

		sw__push(stmts, "meta mark set " + sw_hexstr(pm));
		sw__push(stmts, "ct mark set meta mark");
		sw__push(stmts, "return");
		return stmts;
	}

	if (kind == "iface") {
		if (markstr == null) {
			sw__push(stmts, "return");
			return stmts;
		}

		sw__push(stmts, "meta mark set " + markstr);
		sw__push(stmts, "ct mark set meta mark");
		sw__push(stmts, "return");
		return stmts;
	}

	/* balance */
	if (ctx["router"]) {
		/*
		 * jump 是终结语句：后面**不能**再跟 return。
		 * 真机踩到：nft 报 "Statement after terminal statement has no effect"，
		 * 整个 ruleset 应用失败 —— 结果是这条 balance 策略的集合与规则全都没建起来，
		 * 而且其它策略看起来也一起失效（因为事务整体失败并回滚）。
		 */
		sw__push(stmts, "jump sched");
		return stmts;
	}

	let il = ctx["inline"];
	let pick = (ctx["mode"] == "hash") ? sw__obj(il[fam]) : il["any"];

	if (type(pick) == "array" && length(pick) > 0) {
		for (let i = 0; i < length(pick); i++)
			sw__push(stmts, pick[i]);
	}
	else {
		sw__push(stmts, "return");
	}

	if (length(stmts) == 0)
		sw__push(stmts, "return");
	else if (sw__trim(stmts[length(stmts) - 1]) != "return")
		sw__push(stmts, "return");

	return stmts;
}

function sw__nft_policy_lines(ctx, p, chain) {
	let out = [];
	let kind = p["kind"];
	let settings = ctx["settings"];
	let geo = ctx["geo"];

	let markstr = null;

	if (kind == "iface") {
		let iface = p["iface"];

		if (type(iface) != "object") {
			sw_logx("policy", "warn", sprintf("策略 %s 的目标线路不存在，跳过该策略", p["name"]));
			return out;
		}

		/*
		 * M8 / 决策 D1：目标线路不可用时**绝不能**硬打它的 mark —— 该线路的路由表
		 * 没有默认路由（或 rule 已撤），命中即进黑洞。这里降级为 `counter return`
		 * （走主路由表，等于直连），并对“同策略同原因”只记一条 warn，避免每轮刷屏。
		 * 只作用于 target=<具体线路>（含 match_geo 指向离线线路的情况）；
		 * target=balance / proxy / block / main 不受影响。
		 */
		let live = ctx["eff"]["byName"][iface["name"]];
		let state = (type(live) == "object" && type(live["state"]) == "string") ? live["state"] : null;
		let down = null;

		if (!sw_bool(iface["enabled"]))
			down = "已禁用（enabled=0）";
		else if (state == "offline")
			down = "离线（state=offline）";
		else if (state == "disabled")
			down = "不可用（state=disabled：无默认路由/接口不存在）";

		if (down != null) {
			/* 进程内同策略/同线路/同原因只告警一次：健康状态抖动时不刷屏 */
			sw__nft_warn_once("down|" + p["name"] + "|" + iface["name"] + "|" + down,
			                  sprintf("策略 %s 的目标线路 %s %s，规则降级为 counter return（走主路由表，避免黑洞）",
			                          p["name"], iface["name"], down));

			markstr = null;
		}
		else {
			markstr = sw_hexstr(int(iface["mark"]));
		}
	}

	let src4 = (type(p["src4"]) == "array") ? p["src4"] : [];
	let src6 = (type(p["src6"]) == "array") ? p["src6"] : [];
	let dst4 = (type(p["dst4"]) == "array") ? p["dst4"] : [];
	let dst6 = (type(p["dst6"]) == "array") ? p["dst6"] : [];
	let domains = (type(p["domain"]) == "array") ? p["domain"] : [];
	let protos = (type(p["protos"]) == "array") ? p["protos"] : [];
	let macs = (type(p["mac"]) == "array") ? p["mac"] : [];
	let srcif = (type(p["src_iface"]) == "array") ? p["src_iface"] : [];
	let geoq = (type(p["match_geo"]) == "string") ? p["match_geo"] : "";
	let sport = p["sport"];
	let dport = p["dport"];

	/* design-v2 2.5：match_geo 依赖 GEO 集合；geo 关闭时集合未声明，规则无法生成 */
	if (length(geoq) > 0 && !sw_bool(geo["enabled"])) {
		sw_logx("policy", "warn", sprintf("策略 %s 使用 match_geo=%s，但 geo.enabled=0（GEO 集合未声明），跳过该策略",
		                       p["name"], geoq));
		return out;
	}

	/* 地址族可用性：某族地址列表为空而另一族非空 -> 该族规则永不命中，跳过 */
	let v4_ok = true;
	let v6_ok = true;

	/* design-v2：策略级 family 字段（both/ipv4/ipv6）显式限制地址族 */
	let pfam = (type(p["family"]) == "string") ? p["family"] : "both";

	if (pfam == "ipv4")
		v6_ok = false;
	else if (pfam == "ipv6")
		v4_ok = false;

	if (length(src4) == 0 && length(src6) > 0)
		v4_ok = false;

	if (length(dst4) == 0 && length(dst6) > 0)
		v4_ok = false;

	if (length(src6) == 0 && length(src4) > 0)
		v6_ok = false;

	if (length(dst6) == 0 && length(dst4) > 0)
		v6_ok = false;

	if (!v4_ok && !v6_ok) {
		sw_logx("policy", "warn", sprintf("策略 %s 的源/目的地址族互相排斥，规则不会命中，跳过", p["name"]));
		return out;
	}

	/* output 链没有链路层头/meta iifname：MAC 与 iifname 条件无法使用 */
	if (chain == "out") {
		if (length(macs) > 0) {
			let other = (length(src4) + length(src6) + length(dst4) + length(dst6)
			             + length(domains) + length(protos) + length(srcif)) > 0
			            || length(geoq) > 0 || sport != null || dport != null;

			if (!other)
				return out;

			macs = [];
		}

		if (length(srcif) > 0) {
			let other = (length(src4) + length(src6) + length(dst4) + length(dst6)
			             + length(domains) + length(protos) + length(macs)) > 0
			            || length(geoq) > 0 || sport != null || dport != null;

			if (!other)
				return out;

			srcif = [];
		}
	}

	/*
	 * 安全门禁：没有任何匹配条件的策略会退化成「全匹配」（例如只剩 meta nfproto ipv4），
	 * 等于把整片流量导到某条线，极易造成断网。
	 *
	 * 真机踩到：uci 里把域名写进了 `domain` 而不是 `dst_domain`，模型读不到，
	 * 策略就变成零条件，nft 里真的下发了一条「所有 IPv4 → 某线路」的规则。
	 */
	let n_cond = length(src4) + length(src6) + length(dst4) + length(dst6)
	             + length(domains) + length(macs) + length(srcif) + length(protos);

	if (n_cond == 0 && length(geoq) == 0 && sport == null && dport == null) {
		sw__nft_warn_once("nocond|" + p["name"],
		                  sprintf("策略 %s 没有任何匹配条件（src/dst/域名/端口/GEO 全为空），已跳过以免匹配全部流量",
		                          p["name"]));
		return out;
	}

	let fams = [];

	if (v4_ok)
		sw__push(fams, "v4");

	if (v6_ok && sw_bool(settings["ipv6"]))
		sw__push(fams, "v6");

	/*
	 * 目标线路可能只支持单栈（PPPoE 双栈里 wan=移动V4、wan16=联通V6 很常见）。
	 *
	 * 真机踩到：family=both 的策略 target=wan1（纯 IPv4 线路）会生成 v6 规则并打上
	 * wan1 的 mark —— 而 wan1 没有 v6 路由表，`ip -6 rule` 里也没有对应的 fwmark 映射，
	 * 那个 mark 只会让流量落到「非代理 mark → openbox-tun」的规则上：
	 * 策略对 v6 完全失效，看起来却像「已经按策略走了」。
	 *
	 * 正确做法：剔除目标线路不支持的地址族，并明确告诉用户该族的策略未生效。
	 */
	let tifc = (type(p["iface"]) == "object") ? p["iface"] : null;

	if (kind == "iface" && tifc != null) {
		let ifam = (type(tifc["family"]) == "string") ? tifc["family"] : "both";
		let keep = [];

		for (let fi = 0; fi < length(fams); fi++) {
			let f = fams[fi];

			if (f == "v6" && ifam == "ipv4") {
				sw__nft_warn_once("famskip|" + p["name"] + "|v6",
				                  sprintf("策略 %s 的目标线路 %s 只支持 IPv4，IPv6 部分的规则已跳过（该策略对 IPv6 不生效；"
				                          + "如需按策略走 IPv6，请把地址族改成 IPv4 或另建一条指向 IPv6 线路的策略）",
				                          p["name"], tifc["name"]));
				continue;
			}

			if (f == "v4" && ifam == "ipv6") {
				sw__nft_warn_once("famskip|" + p["name"] + "|v4",
				                  sprintf("策略 %s 的目标线路 %s 只支持 IPv6，IPv4 部分的规则已跳过",
				                          p["name"], tifc["name"]));
				continue;
			}

			sw__push(keep, f);
		}

		fams = keep;
	}

	if (length(fams) == 0)
		return out;

	/* 协议展开：有端口且未指定协议时，分别对 tcp/udp 各生成一条 */
	let protos_eff = [];
	let need_ports = (sport != null || dport != null);

	if (length(protos) == 0) {
		if (need_ports) {
			sw__push(protos_eff, "tcp");
			sw__push(protos_eff, "udp");
		}
		else {
			sw__push(protos_eff, null);
		}
	}
	else {
		for (let i = 0; i < length(protos); i++)
			sw__push(protos_eff, protos[i]);
	}

	for (let fi = 0; fi < length(fams); fi++) {
		let f = fams[fi];
		let srcF = (f == "v4") ? src4 : src6;
		let dstF = (f == "v4") ? dst4 : dst6;
		/* match_geo：集合必须已声明；not_cn 是“取反”条件，元素缺失会导致全量命中，
		 * 因此要求对应族的元素文件已就绪，否则跳过该族（宁可漏判，不可误判）。 */
		let geocond = null;

		if (length(geoq) > 0) {
			let sn = sw__nft_geo_setname(geoq, f);

			if (!sw_bool(ctx["geo_sets_map"][sn])) {
				if (!ctx["warned"]["geo_set_" + sn]) {
					ctx["warned"]["geo_set_" + sn] = true;
					sw_logx("policy", "warn", sprintf("策略 %s 需要的 GEO 集合 %s 未声明（geo.enabled/ipv6 设置？），跳过 %s 侧规则",
					                       p["name"], sn, f));
				}

				continue;
			}

			if (geoq == "not_cn" && !sw_bool(ctx["geo"]["data"][sn])) {
				if (!ctx["warned"]["geo_data_" + sn]) {
					ctx["warned"]["geo_data_" + sn] = true;
					sw_logx("geo", "warn", sprintf("GEO 国内数据 %s 缺失（%s/%s.nft），为避免 not_cn 变成“全部命中”而跳过该侧规则；"
					                       + "请先执行 smartwan geo update", sn, sw__nft_data_dir, sn));
				}

				continue;
			}

			geocond = ((f == "v4") ? "ip" : "ip6") + " daddr "
			          + ((geoq == "not_cn") ? "!= " : "") + "@" + sn;
		}

		/* dst_ip 与 dst_domain 之间是“或”关系：必须拆成多条规则，不能堆在一起变成“与” */
		let dvars = [];

		if (sw_bool(p["agg_only"])) {
			/*
			 * 订阅策略：字面 IP 已并入聚合集合（见 sw__nft_sets 的注释），
			 * 规则只引用集合。这样 132 个字面 IP 不再拼成一条 2000+ 字符的规则。
			 */
			sw__push(dvars, "domain");
		}
		else {
			if (length(dstF) > 0)
				sw__push(dvars, "ip");

			if (length(domains) > 0)
				sw__push(dvars, "domain");
		}

		if (length(dvars) == 0)
			sw__push(dvars, null);

		for (let di = 0; di < length(dvars); di++) {
			let dv = dvars[di];

			for (let pi = 0; pi < length(protos_eff); pi++) {
				let pr = protos_eff[pi];

				if (pr == "icmp" && f != "v4")
					continue;

				if (pr == "icmpv6" && f != "v6")
					continue;

				let conds = [];

				sw__push(conds, (f == "v4") ? "meta nfproto ipv4" : "meta nfproto ipv6");

				/* design-v2 2.5：源接口（iifname 只在 prerouting 可用） */
				if (chain != "out" && length(srcif) > 0)
					sw__push(conds, "iifname " + sw__nft_devset(srcif));

				if (length(srcF) > 0)
					sw__push(conds, ((f == "v4") ? "ip saddr " : "ip6 saddr ") + sw__nft_addrset(srcF));

				if (dv == "ip")
					sw__push(conds, ((f == "v4") ? "ip daddr " : "ip6 daddr ") + sw__nft_addrset(dstF));

				if (dv == "domain") {
					/* 订阅策略：一个订阅的域名共用一个聚合集合，只出一条规则 */
					if (sw_bool(p["agg_only"])) {
						let dconds = [];

						for (let ci = 0; ci < length(conds); ci++)
							sw__push(dconds, conds[ci]);

						sw__push(dconds, sprintf("%s daddr @%s_%s",
						                        (f == "v4") ? "ip" : "ip6",
						                        sw__nft_setbase(p["name"]), f));

						if (geocond != null)
							sw__push(dconds, geocond);

						if (length(macs) > 0)
							sw__push(dconds, "ether saddr " + sw__nft_addrset(macs));

						if (pr == "tcp" || pr == "udp") {
							if (sport != null)
								sw__push(dconds, pr + " sport " + sport);
							if (dport != null)
								sw__push(dconds, pr + " dport " + dport);
							if (sport == null && dport == null)
								sw__push(dconds, "meta l4proto " + pr);
						}
						else if (pr == "icmp") {
							sw__push(dconds, "meta l4proto 1");
						}
						else if (pr == "icmpv6") {
							sw__push(dconds, "meta l4proto 58");
						}

						let astmts = [];

						if (sw_bool(p["counter"]))
							sw__push(astmts, "counter");

						let aact = sw__nft_target_stmts(ctx, p, f, markstr);

						for (let k = 0; k < length(aact); k++)
							sw__push(astmts, aact[k]);

						sw__push(astmts, "comment " + sw__nft_comment(p["name"] + ":domains"));
						sw__push(out, sw__join(dconds, " ") + " " + sw__join(astmts, " "));
						continue;
					}

					/* 每个域名独立一条规则（各自带计数器），日志可逐域名输出 */
					for (let dmi = 0; dmi < length(domains); dmi++) {
						let dconds = [];

						for (let ci = 0; ci < length(conds); ci++)
							sw__push(dconds, conds[ci]);

						let dsuf = sw__nft_domain_suffix(domains[dmi]);
						sw__push(dconds, sprintf("%s daddr @%s_%s_%s",
						                        (f == "v4") ? "ip" : "ip6",
						                        sw__nft_setbase(p["name"]), dsuf, f));

						if (geocond != null)
							sw__push(dconds, geocond);

						if (length(macs) > 0)
							sw__push(dconds, "ether saddr " + sw__nft_addrset(macs));

						if (pr == "tcp" || pr == "udp") {
							if (sport != null)
								sw__push(dconds, pr + " sport " + sport);
							if (dport != null)
								sw__push(dconds, pr + " dport " + dport);
							if (sport == null && dport == null)
								sw__push(dconds, "meta l4proto " + pr);
						}
						else if (pr == "icmp") {
							sw__push(dconds, "meta l4proto 1");
						}
						else if (pr == "icmpv6") {
							sw__push(dconds, "meta l4proto 58");
						}

						let dstmts = [];
						if (sw_bool(p["counter"]))
							sw__push(dstmts, "counter");
						let dact = sw__nft_target_stmts(ctx, p, f, markstr);
						for (let k = 0; k < length(dact); k++)
							sw__push(dstmts, dact[k]);
						sw__push(dstmts, "comment " + sw__nft_comment(p["name"] + ":" + domains[dmi]));
						sw__push(out, sw__join(dconds, " ") + " " + sw__join(dstmts, " "));
					}
					continue;
				}

				if (geocond != null)
					sw__push(conds, geocond);

				if (length(macs) > 0)
					sw__push(conds, "ether saddr " + sw__nft_addrset(macs));

				if (pr == "tcp" || pr == "udp") {
					if (sport != null)
						sw__push(conds, pr + " sport " + sport);

					if (dport != null)
						sw__push(conds, pr + " dport " + dport);

					if (sport == null && dport == null)
						sw__push(conds, "meta l4proto " + pr);
				}
				else if (pr == "icmp") {
					sw__push(conds, "meta l4proto 1");
				}
				else if (pr == "icmpv6") {
					sw__push(conds, "meta l4proto 58");
				}

				/* 动作：counter 必须在最前面（UI 才能读到命中数） */
				let stmts = [];

				if (sw_bool(p["counter"]))
					sw__push(stmts, "counter");

				let act = sw__nft_target_stmts(ctx, p, f, markstr);

				for (let k = 0; k < length(act); k++)
					sw__push(stmts, act[k]);

				sw__push(stmts, "comment " + sw__nft_comment(p["name"]));
				sw__push(out, sw__join(conds, " ") + " " + sw__join(stmts, " "));
			}
		}
	}

	return out;
}

/*
 * 把「分流规则自上而下的顺序」写进日志。
 * 用户排查「我的域名到底走了哪条线」时，第一现场就是这条日志：规则顺序错了，
 * 域名策略就永远不会命中（内置的「非国内 → return」曾经抢在最前面，正是如此）。
 */
/* 最近一次生成规则时的上下文：txn.uc 自己 nft -f 下发（mode=file）时不会走
   sw_nft_apply 的成功分支，也就没人公告规则顺序，所以留一份给 sw__nft_announce_last()。 */
let sw__nft_ctx_last = null;
let sw__nft_announce_sig = null;

function sw__nft_announce_policies(ctx) {
	let pols = ctx["policies"];

	if (type(pols) != "array" || length(pols) == 0)
		return;

	let parts = [];

	for (let i = 0; i < length(pols); i++) {
		let p = pols[i];

		if (type(p) != "object")
			continue;

		let tgt = "";

		if (p["kind"] == "iface" && type(p["iface"]) == "object") {
			let lb = p["iface"]["label"];
			tgt = (type(lb) == "string" && length(lb) > 0) ? lb : ("" + p["iface"]["name"]);
		}
		else {
			tgt = (type(p["target"]) == "string") ? p["target"] : "?";
		}

		let what = [];

		if (type(p["domain"]) == "array" && length(p["domain"]) > 0)
			sw__push(what, sprintf("域名 %d", length(p["domain"])));

		if (type(p["dst4"]) == "array" && length(p["dst4"]) > 0)
			sw__push(what, sprintf("目标IP %d", length(p["dst4"])));

		if (type(p["dst6"]) == "array" && length(p["dst6"]) > 0)
			sw__push(what, sprintf("目标IPv6 %d", length(p["dst6"])));

		if (type(p["match_geo"]) == "string" && length(p["match_geo"]) > 0)
			sw__push(what, "GEO=" + p["match_geo"]);

		if (p["synthetic"] == true)
			sw__push(what, "内置兜底");

		sw__push(parts, sprintf("%d) %s%s → %s", i + 1, p["name"],
		                        (length(what) > 0) ? "（" + sw__join(what, "/") + "）" : "", tgt));
	}

	sw_logx("policy", "notice", "分流规则顺序（自上而下，先命中先返回）：" + sw__join(parts, "；"));
}

/* 供 txn.uc 在 nft -f 成功后调用；同一份顺序只公告一次，避免健康检查反复下发时刷屏 */
function sw__nft_announce_last() {
	let ctx = sw__nft_ctx_last;

	if (type(ctx) != "object" || type(ctx["policies"]) != "array")
		return false;

	let sig = "";

	for (let i = 0; i < length(ctx["policies"]); i++) {
		let p = ctx["policies"][i];

		if (type(p) != "object")
			continue;

		sig = sig + ("" + p["name"]) + ">" + ("" + p["target"]) + ";";
	}

	if (sig == sw__nft_announce_sig)
		return false;

	sw__nft_announce_sig = sig;
	sw__nft_announce_policies(ctx);

	return true;
}

/* ------------------------------------------------------------------ 链 */
/*
 * design-v2 9.2：与 Open-Box / sing-box 共存的前置保护规则。
 * 必须放在 pre/out 链**最前面**（在 ct mark 恢复规则之前），否则会先给这些包打上
 * 本插件的 mark 再排除，等于没排除。两类：
 *   1) settings.reserved_marks（默认 0x2024）：代理内核（sing-box/mihomo 的 auto_redirect）
 *      用它标记**自己的出站套接字**，本插件绝不改写，直接 `meta mark <M> return`。
 *   2) settings.fakeip_cidr（默认 198.19.0.0/16）：FakeIP 目标一律交给代理内核的 TUN，
 *      本插件选线对它没有意义 —— `ip daddr <cidr> return`，v6 网段给 `ip6 daddr <cidr> return`
 *      （settings.ipv6=0 时跳过 v6 网段并记 info）。
 */
/*
 * 自建域名解析的「出接口守卫」。
 *
 * 为什么需要：解析请求是本机 nslookup 发出去的，如果不打 mark，它会走主路由表，
 * 而代理插件（Open-Box/sing-box 之类）通常把 53 端口整个劫持掉 —— 于是我们查到的
 * 还是 FakeIP，等于白干。这里给「发往自建解析上游 DNS 的 53 端口报文」打上目标线路
 * 的 mark，让它从指定线路出去，绕过代理的 DNS 劫持。
 *
 * 只在 mark 还是 0 的报文上生效：代理自己打的保留 mark（0x2023/0x2024）不能覆盖。
 */
function sw__nft_dns_guard(ctx) {
	let out = [];
	let st = (type(ctx["settings"]) == "object") ? ctx["settings"] : {};
	let d = (type(st["dns"]) == "object") ? st["dns"] : {};
	let mode = (type(d["mode"]) == "string") ? d["mode"] : "off";

	if (mode != "self" && mode != "own" && mode != "both")
		return out;

	let servers = (type(d["servers"]) == "array") ? d["servers"] : [];
	let v4 = [], v6 = [];

	for (let i = 0; i < length(servers); i++) {
		let a = servers[i];
		let n = null;

		try { n = sw__norm_v4(a); } catch (e) { n = null; }

		if (n != null) {
			sw__push(v4, n);
			continue;
		}

		try { n = sw__norm_v6(a); } catch (e) { n = null; }

		if (n != null)
			sw__push(v6, n);
	}

	if (length(v4) == 0 && length(v6) == 0)
		return out;

	let mark = sw__nft_dns_guard_mark(ctx, d);

	if (mark == null) {
		sw_logx("dns", "warn", "自建解析没有可用线路（settings.dns.line 未命中在线线路），解析请求将走主路由表");

		return out;
	}

	let markstr = sw_hexstr(int(mark));
	let head = "meta mark 0x0 meta l4proto { tcp, udp } th dport 53 ";

	if (length(v4) > 0)
		sw__push(out, "ip daddr { " + sw__join(v4, ", ") + " } " + head
		               + "meta mark set " + markstr + " return comment \"sw_dns_guard\"");

	if (length(v6) > 0)
		sw__push(out, "ip6 daddr { " + sw__join(v6, ", ") + " } " + head
		               + "meta mark set " + markstr + " return comment \"sw_dns_guard\"");

	return out;
}

/* 解析请求该打哪条线路的 mark：settings.dns.line = auto/线路名/none */
function sw__nft_dns_guard_mark(ctx, d) {
	let line = (type(d["line"]) == "string") ? d["line"] : "auto";

	if (line == "none")
		return null;

	let eff = ctx["eff"];
	let list = (type(eff) == "object" && type(eff["list"]) == "array") ? eff["list"] : [];

	if (length(list) == 0)
		return null;

	if (line == "auto" || length(line) == 0) {
		let m = list[0]["mark"];

		return (type(m) == "int" || type(m) == "double") ? int(m) : null;
	}

	for (let i = 0; i < length(list); i++)
		if (list[i]["name"] == line)
			return int(list[i]["mark"]);

	/* 指定线路不在调度集合里（离线/禁用）时退回第一条，且只警告一次 */
	sw__nft_warn_once("dns_line|" + line,
		sprintf("settings.dns.line=%s 不在可调度线路里，解析请求改走 %s",
		        line, ("" + list[0]["name"])), "dns");

	return int(list[0]["mark"]);
}

/*
 * 运行时把 dns_guard 的线路 mark 切到指定线路。
 *
 * 为什么需要：
 *   CDN（尤其是 Cloudflare 优选）会按「查询来源的出口线路」返回最近/最快的 IP。
 *   所以解析某个订阅的服务器域名时，DNS 查询必须从**该订阅自己的出口线路**发出，
 *   否则拿到的是别的线路的最优 IP，实际连过去绕远。
 *
 * 为什么只能「整条规则换 mark」而不做精细分流：
 *   DNS 查询包的目的地址是 DNS 服务器，域名在载荷里，nft 看不到 ——
 *   无法按「查的是哪个域名」分流。所以只能按时间窗口：先把 mark 切成线路 A，
 *   并发解析 A 组域名；再切成 B，解析 B 组。组内并发是安全的（mark 相同）。
 *
 * 实现要点：
 *   * 用 `nft insert rule` 插到链首 —— `add rule` 会追加到链尾，
 *     那样查询会先被 reserved_marks / fakeip 等前置规则吃掉，guard 失效。
 *   * 先删掉现有 sw_dns_guard（按 handle），再插入新的，保证幂等、不重复堆叠。
 *
 * 返回 { ok, mark, rules }
 */
function sw__nft_dns_guard_switch(conf, mark) {
	let out = { ok: false, mark: null, rules: 0, error: null };

	let d = (type(conf) == "object") ? conf : null;

	if (d == null || type(d["servers"]) != "array")
		return out;

	let v4 = [], v6 = [];

	for (let i = 0; i < length(d["servers"]); i++) {
		let a = d["servers"][i];
		let n = null;

		try { n = sw__norm_v4(a); } catch (e) { n = null; }

		if (n != null) {
			sw__push(v4, n);
			continue;
		}

		try { n = sw__norm_v6(a); } catch (e) { n = null; }

		if (n != null)
			sw__push(v6, n);
	}

	if (length(v4) == 0 && length(v6) == 0)
		return out;

	let mk = int(mark);
	let markstr = sw_hexstr(mk);

	/* ① 删掉现有 guard（v4/v6 各一条，按 handle 精确删除） */
	let r = sw_run("nft -a list chain inet smartwan out 2>/dev/null"
	               + " | grep 'sw_dns_guard' | grep -o 'handle [0-9]*' | awk '{print $2}'", 10);

	if (type(r) == "object" && type(r["out"]) == "string" && length(sw__trim(r["out"])) > 0) {
		let hs = split(sw__trim(r["out"]), "\n");

		for (let i = 0; i < length(hs); i++) {
			let h = sw__trim(hs[i]);

			if (length(h) == 0)
				continue;

			sw_run("nft delete rule inet smartwan out handle " + h, 10);
		}
	}

	/* ② 插到链首 */
	let head = "meta mark 0x0 meta l4proto { tcp, udp } th dport 53 ";
	let nadded = 0;

	if (length(v4) > 0) {
		let rr = sw_run("nft insert rule inet smartwan out ip daddr { " + sw__join(v4, ", ") + " } "
		                + head + "meta mark set " + markstr + " return comment \"sw_dns_guard\"", 10);

		if (type(rr) == "object" && rr["code"] == 0)
			nadded++;
		else
			out["error"] = sw__trim((type(rr) == "object" && type(rr["out"]) == "string") ? rr["out"] : "nft insert 失败");
	}

	if (length(v6) > 0) {
		let rr = sw_run("nft insert rule inet smartwan out ip6 daddr { " + sw__join(v6, ", ") + " } "
		                + head + "meta mark set " + markstr + " return comment \"sw_dns_guard\"", 10);

		if (type(rr) == "object" && rr["code"] == 0)
			nadded++;
	}

	out["ok"] = (nadded > 0);
	out["mark"] = mk;
	out["rules"] = nadded;

	return out;
}

function sw__nft_protect_lines(ctx) {
	let lines = [];
	let rmarks = ctx["reserved_marks"];

	for (let i = 0; i < length(rmarks); i++)
		sw__push(lines, "meta mark " + sw_hexstr(int(rmarks[i])) + " return");

	if (length(rmarks) > 0) {
		let names = [];

		for (let i = 0; i < length(rmarks); i++)
			sw__push(names, sw_hexstr(int(rmarks[i])));

		sw__nft_log_once("reserved_marks", "info",
		                 sprintf("已跳过 %d 个保留 mark：%s（代理内核自身出站标记，不参与选线、绝不改写）",
		                         length(rmarks), sw__join(names, ", ")));
	}

	let fakes = ctx["fakeip"];
	let emitted = [];
	let skipped6 = [];

	for (let i = 0; i < length(fakes); i++) {
		let c = fakes[i];

		if (c["family"] == "v4") {
			sw__push(lines, "ip daddr " + c["text"] + " return");
			sw__push(emitted, c["text"]);
		}
		else if (ctx["ipv6"]) {
			sw__push(lines, "ip6 daddr " + c["text"] + " return");
			sw__push(emitted, c["text"]);
		}
		else {
			sw__push(skipped6, c["text"]);
		}
	}

	if (length(emitted) > 0) {
		sw__nft_log_once("fakeip", "info",
		                 sprintf("已跳过 FakeIP 网段 %s（交给代理内核，不打 mark）", sw__join(emitted, ", ")));
	}

	if (length(skipped6) > 0) {
		sw__nft_log_once("fakeip6", "info",
		                 sprintf("settings.ipv6=0：跳过 FakeIP 的 IPv6 网段 %s", sw__join(skipped6, ", ")));
	}

	return lines;
}

function sw__nft_chain_lines(ctx, chain) {
	let lines = [];
	let settings = ctx["settings"];

	/* 0) design-v2 9.2：保留 mark / FakeIP 前置保护（最前，先于 ct mark 恢复） */
	let protect = sw__nft_protect_lines(ctx);

	for (let i = 0; i < length(protect); i++)
		sw__push(lines, protect[i]);

	/* 0.1) 管理面保护：发往本机地址的包绝不能参与选线。
	 * LAN 客户端访问路由器 Web/SSH/DNS 时，请求包在 pre 链若被打上 mark，
	 * conntrack 会记住它；路由器回包在 out 链经下面的 ct mark 恢复规则打上
	 * 同一个 mark 后，ip rule 会把回包甩进 WAN 路由表（从 WAN 口出去、源地址
	 * 也变成 WAN IP），表现为「LAN 访问 Web 不通、WAN/公网访问正常」。
	 * 本机地址位于 local 表（priority 0），这里在 pre 链最前面直接 return，
	 * 让整条本机会话不带 smartwan mark，回包自然走主表从 br-lan 回到 LAN。 */
	if (chain == "pre")
		sw__push(lines, "fib daddr type local return");

	/* 0.2) out 链：非成员线路设备发出的包（LAN / loopback / docker 等）也不参与选线。
	 * 路由器回给 LAN 客户端的应答 oif 是 br-lan，不在 member_devs 里，必须在此
	 * return（放在 ct mark 恢复之前，连旧会话残留的 mark 一起跳过），否则下面的
	 * jump sched 会给它打 mark 并按策略路由从 WAN 口发出，导致 LAN Web 立刻失联。
	 * 仅当确实有成员线路时才需要这条保护（无成员线路时 sched 恒为 return）。 */
	if (chain == "out") {
		let devs = ctx["member_devs"];

		if (type(devs) == "array" && length(devs) > 0)
			sw__push(lines, "oifname != { " + sw__join(devs, ", ") + " } return");
	}

	/* 1) 已建会话：从 conntrack 恢复 mark（含回程包） */
	sw__push(lines, sw__nft_mask_expr(ctx, "ct mark") + " != 0x0 meta mark set ct mark return");

	/* 2) 已打过本插件 mark 的包不重复处理 */
	sw__push(lines, sw__nft_mask_expr(ctx, "meta mark") + " != 0x0 return");

	/* 3) design-v2 3.3：别人的 mark（respect_foreign_mark=1）一律不碰，保护代理插件 */
	if (ctx["respect_foreign_mark"])
		sw__push(lines, "meta mark != 0x0 return");

	/* out 链：路由器自身从成员线路设备直接发出的控制面流量不参与选线 */
	if (chain == "out") {
		let devs = ctx["member_devs"];

		if (type(devs) == "array" && length(devs) > 0)
			sw__push(lines, "oifname { " + sw__join(devs, ", ") + " } return");
	}

	/* 4) 策略规则（model.uc 已按 priority 升序排好，含 cn_direct 的内置分流规则） */
	let pols = ctx["policies"];

	for (let i = 0; i < length(pols); i++) {
		let pl = sw__nft_policy_lines(ctx, pols[i], chain);

		for (let j = 0; j < length(pl); j++)
			sw__push(lines, pl[j]);
	}

	/* 5) 默认分支 */
	if (ctx["router"]) {
		sw__push(lines, "jump sched");
	}
	else {
		let d = ctx["inline"];
		let fc = sw__nft_failover_comment(ctx);

		if (fc != null)
			sw__push(lines, fc);

		for (let i = 0; i < length(d["any"]); i++)
			sw__push(lines, d["any"][i]);

		for (let i = 0; i < length(d["v4"]); i++)
			sw__push(lines, d["v4"][i]);

		if (sw_bool(settings["ipv6"])) {
			for (let i = 0; i < length(d["v6"]); i++)
				sw__push(lines, d["v6"][i]);
		}
	}

	return lines;
}

/* base chain 头优先级（纯整数，见文件头 sw__nft_prio_* 常量说明）：
 *   respect_foreign_mark=0（默认，smartwan 先选线）-> -190
 *   respect_foreign_mark=1（代理优先，兼容模式）  -> -145 */
function sw__nft_chain_prio(ctx) {
	return ctx["respect_foreign_mark"] ? sw__nft_prio_after_proxy : sw__nft_prio_self_first;
}

/* ------------------------------------------------------------------ 规则集文本 */

function sw__nft_generate(ctx) {
	let lines = [];
	let eff = ctx["eff"];
	let geo = ctx["geo"];

	sw__nft_ctx_last = ctx;

	sw__push(lines, "# smartwan nftables 规则集 —— 由 nft.uc 自动生成，请勿手工修改");
	sw__push(lines, sprintf("# settings.mode=%s balance.mode=%s 调度线路=%d 策略=%d cn_direct=%d",
	                        ctx["router"] ? "router" : "failover", ctx["mode"],
	                        length(eff["list"]), length(ctx["policies"]),
	                        sw_bool(geo["cn_direct"]) ? 1 : 0));
	sw__push(lines, sprintf("# respect_foreign_mark=%d 链优先级=%s 变体=%s/inc=%s/auto-merge=%s mark_mask=%s",
	                        ctx["respect_foreign_mark"] ? 1 : 0, sw__nft_chain_prio(ctx),
	                        ctx["opts"]["ops"], ctx["opts"]["inc"],
	                        ctx["opts"]["am"] ? "on" : "off", ctx["maskstr"]));
	sw__push(lines, "table inet smartwan {");

	/* 域名集合（dns.uc 的 dnsmasq nftset 目标，必须先建） */
	let sets = sw__nft_sets(ctx);

	for (let i = 0; i < length(sets); i++) {
		sw__push(lines, "\tset " + sets[i]["name"] + " {");
		sw__push(lines, "\t\ttype " + sets[i]["type"] + ";");
		sw__push(lines, "\t\tflags interval;");
		sw__push(lines, "\t}");
	}

	/* design-v2 3.1：GEO 集合（interval + auto-merge） */
	let gs = ctx["geo_sets"];

	for (let i = 0; i < length(gs); i++) {
		sw__push(lines, "\tset " + gs[i]["name"] + " {");
		sw__push(lines, "\t\ttype " + gs[i]["type"] + ";");
		sw__push(lines, "\t\tflags interval;");

		if (ctx["opts"]["am"])
			sw__push(lines, "\t\tauto-merge;");

		sw__push(lines, "\t}");
	}

	/* design-v2 3.1：元素文件 include（集合声明之后、规则之前；文件不存在已过滤） */
	let incs = sw__nft_include_lines(ctx);
	let inc_top = (ctx["opts"]["inc"] == "top");

	if (!inc_top) {
		for (let i = 0; i < length(incs); i++)
			sw__push(lines, "\tinclude \"" + incs[i] + "\"");
	}

	let pre = sw__nft_chain_lines(ctx, "pre");
	let out = sw__nft_chain_lines(ctx, "out");
	let sched = sw__nft_sched_lines(ctx);
	let prio = sw__nft_chain_prio(ctx);

	sw__push(lines, "\tchain pre {");
	sw__push(lines, "\t\ttype filter hook prerouting priority " + prio + "; policy accept;");

	for (let i = 0; i < length(pre); i++)
		sw__push(lines, "\t\t" + pre[i]);

	sw__push(lines, "\t}");

	sw__push(lines, "\tchain out {");
	sw__push(lines, "\t\ttype route hook output priority " + prio + "; policy accept;");

	/* 自建解析的 DNS 出接口守卫必须排在最前面（先打标再谈其它处置） */
	let dguard = sw__nft_dns_guard(ctx);

	for (let i = 0; i < length(dguard); i++)
		sw__push(lines, "\t\t" + dguard[i]);

	for (let i = 0; i < length(out); i++)
		sw__push(lines, "\t\t" + out[i]);

	sw__push(lines, "\t}");

	sw__push(lines, "\tchain sched {");

	for (let i = 0; i < length(sched); i++)
		sw__push(lines, "\t\t" + sched[i]);

	sw__push(lines, "\t}");

	sw__push(lines, "}");

	/* 兜底变体：把 include 移到表块之后（同一 nft -f 事务内仍原子）
	 * —— 某些 nft 版本不接受表块内的 `add element` 顶层语句 */
	if (inc_top) {
		sw__push(lines, "");

		for (let i = 0; i < length(incs); i++)
			sw__push(lines, "include \"" + incs[i] + "\"");
	}

	return sw__join(lines, "\n") + "\n";
}

/* sched 链增量文本：flush + 重填放在同一个 nft -f 文件里（单事务，毫秒级）
   注意：flush chain 只清规则不删链，这里**不能**再声明 chain（重复声明会 EEXIST 中止整批），
   所以用 add rule 逐条追加。 */
function sw__nft_generate_sched(ctx) {
	let lines = [];
	let eff = ctx["eff"];

	sw__push(lines, "# smartwan sched 链增量更新 —— 健康状态变化时只刷新调度规则，不触碰 GEO 集合");
	sw__push(lines, sprintf("# balance.mode=%s 调度线路=%d 变体=%s/inc=%s",
	                        ctx["mode"], length(eff["list"]), ctx["opts"]["ops"], ctx["opts"]["inc"]));
	sw__push(lines, "flush chain inet smartwan sched");

	let sched = sw__nft_sched_lines(ctx);

	for (let i = 0; i < length(sched); i++) {
		let l = sched[i];

		if (length(l) == 0)
			continue;

		/* 注释行（# 开头）保留为注释，不进 add rule */
		if (substr(trim(l), 0, 1) == "#") {
			sw__push(lines, trim(l));
			continue;
		}

		sw__push(lines, "add rule inet smartwan sched " + trim(l));
	}

	return sw__join(lines, "\n") + "\n";
}

/* ------------------------------------------------------------------ 事务 */

function sw__nft_snapshot() {
	let r = sw_run("nft list table inet smartwan", 15);

	if (r["code"] != 0)
		return null;

	let txt = r["out"];

	if (type(txt) != "string" || length(txt) == 0)
		return null;

	return txt;
}

/* ------------------------------------------------------ 域名集合保活（重下发不丢元素） */

/*
 * 域名策略靠两条腿走路：dnsmasq 通过 nftset 把解析结果灌进 d_<策略>_v4/v6，
 * nft 规则再去匹配这些集合。而本插件的下发方式是「delete table + 重建」，
 * 元素会随表一起消失，要等客户端重新解析一次才会回来 —— 这中间策略完全不命中，
 * 表现就是「域名分流没生效」。所以重建前备份元素，重建成功后原样灌回去。
 */

/* 取出待下发文本里所有域名集合名（命名约定 d_xxx，见 sw__nft_setbase） */
function sw__nft_dns_setnames(text) {
	let out = [];

	if (type(text) != "string")
		return out;

	let lines = sw__split(text, "\n");

	for (let i = 0; i < length(lines); i++) {
		let ln = sw__trim(lines[i]);

		if (substr(ln, 0, 4) != "set ")
			continue;

		let rest = sw__trim(substr(ln, 4));
		let cut = length(rest);

		for (let j = 0; j < length(rest); j++) {
			let c = substr(rest, j, 1);

			if (c == " " || c == "{" || c == "\t") {
				cut = j;
				break;
			}
		}

		let nm = substr(rest, 0, cut);

		if (length(nm) < 3 || substr(nm, 0, 2) != "d_")
			continue;

		let dup = false;

		for (let k = 0; k < length(out); k++)
			if (out[k] == nm)
				dup = true;

		if (!dup)
			sw__push(out, nm);
	}

	return out;
}

/* 集合是否存在（自建解析写集合前必须先确认，nft add element 对不存在的集合会整批失败） */
function sw__nft_set_exists(name) {
	if (!sw__is_token(name))
		return false;

	let r = sw_run("nft list set inet smartwan " + name, 15);

	return (type(r) == "object" && r["code"] == 0);
}

/*
 * 用一个地址列表「整体替换」集合内容（flush + add 放在同一次 nft 调用里）。
 * 域名解析结果是会变的（CDN 轮换、TTL 到期），只增不删会让集合无限膨胀、
 * 而且过期地址会一直把流量导到已经不通的线路，所以这里必须整体替换。
 */
function sw__nft_set_replace(name, addrs) {
	let res = { ok: false, error: null, count: 0 };

	if (!sw__is_token(name)) {
		res["error"] = "非法集合名: " + ("" + name);
		return res;
	}

	let list = [];

	for (let i = 0; addrs != null && i < length(addrs); i++) {
		let a = addrs[i];

		if (type(a) != "string" || length(sw__trim(a)) == 0)
			continue;

		sw__push(list, sw__trim(a));
	}

	let cmd = "nft flush set inet smartwan " + name;

	if (length(list) > 0)
		cmd = cmd + "; nft add element inet smartwan " + name + " { " + sw__join(list, ", ") + " }";

	let r = sw_run(cmd, 20);

	if (type(r) != "object" || r["code"] != 0) {
		res["error"] = sw__trim((type(r) == "object" && type(r["out"]) == "string") ? r["out"] : "nft 执行失败");
		return res;
	}

	res["ok"] = true;
	res["count"] = length(list);

	return res;
}

/* 读一个集合的现有元素（nft list set 的文本里只有 elements = { a, b } 一行/一块） */
function sw__nft_set_elements(name) {
	let out = [];

	if (!sw__is_token(name))
		return out;

	let r = sw_run("nft list set inet smartwan " + name, 15);

	if (type(r) != "object" || r["code"] != 0 || type(r["out"]) != "string")
		return out;

	let txt = r["out"];
	let k = sw__index_of(txt, "elements = {");

	if (k < 0)
		return out;

	let body = substr(txt, k + 12, length(txt) - k - 12);
	let end = sw__index_of(body, "}");

	if (end < 0)
		return out;

	body = substr(body, 0, end);

	let items = sw__split(body, ",");

	for (let i = 0; i < length(items); i++) {
		let it = sw__trim(items[i]);

		if (length(it) > 0)
			sw__push(out, it);
	}

	return out;
}

/* 备份：{ 集合名: [元素...] }（只记非空集合） */
function sw__nft_dns_snapshot(names) {
	let out = {};

	for (let i = 0; i < length(names); i++) {
		let el = sw__nft_set_elements(names[i]);

		if (length(el) > 0)
			out[names[i]] = el;
	}

	return out;
}

/* 回灌：失败只记 debug（集合暂时为空不影响数据面，等 DNS 解析再灌回来） */
function sw__nft_dns_restore(snap) {
	let total = 0;

	if (type(snap) != "object")
		return 0;

	let names = sw__keys(snap);

	for (let i = 0; i < length(names); i++) {
		let name = names[i];
		let el = snap[name];

		if (type(el) != "array" || length(el) == 0 || !sw__is_token(name))
			continue;

		let ok_all = true;

		for (let off = 0; off < length(el); off = off + 200) {
			let chunk = [];

			for (let j = off; j < off + 200 && j < length(el); j++)
				sw__push(chunk, el[j]);

			let cmd = sprintf("nft add element inet smartwan %s { %s }", name, sw__join(chunk, ", "));
			let r = sw_run(cmd, 15);

			if (type(r) != "object" || r["code"] != 0) {
				ok_all = false;
				break;
			}
		}

		if (ok_all)
			total = total + length(el);
	}

	if (total > 0)
		sw_logx("policy", "info", sprintf("域名集合元素已保留：%d 条（重下发不再清空域名分流结果）", total));

	return total;
}

/*
 * 单次事务下发（M3）：存在旧表时脚本头加 `delete table inet smartwan`，与表定义放在
 * **同一个 nft -f 事务**里，原子替换，不会出现“无规则可匹配”的空窗。
 * 失败时只做两件事：
 *   ① 失败脚本留档 ruleset.last.nft（排障/硬要求）；
 *   ② 把下发前的规则快照（prev，内存 + ruleset.prev.nft）返回给调用方，
 *      由 sw_nft_apply 在“所有语法变体都失败”时做最后兜底。
 * 这里**不再**自己“先删表再下发”：那会撕出一个真实的空窗期（全量回落主表）。
 */
function sw__nft_commit(text) {
	let dir = sw_state_dir();

	sw__ensure_dir(dir);

	let path = sw__nft_path();
	let exists = sw__nft_exists();
	let prev = exists ? sw__nft_snapshot() : null;

	/* 域名集合里的元素是 dnsmasq 一点点灌进来的，删表会一起带走 —— 先备份 */
	let dns_snap = exists ? sw__nft_dns_snapshot(sw__nft_dns_setnames(text)) : {};

	/* 先把旧规则文本落到磁盘，确保删表前随时可重放（M3 要求） */
	if (type(prev) == "string" && length(prev) > 0)
		sw__fs_write(sw__nft_prev_path(), "delete table inet smartwan\n" + prev);

	let full = (exists ? "delete table inet smartwan\n" : "") + text;

	if (!sw__fs_write(path, full))
		return { ok: false, path: path, error: "无法写入 " + path, prev: prev, existed: exists };

	let r = sw_run("nft -f " + sw__sh_quote(path), 30);

	if (r["code"] == 0) {
		sw__nft_dns_restore(dns_snap);

		return { ok: true, path: path, error: null, prev: prev, existed: exists };
	}

	sw__fs_write(sw__nft_last_path(), full);

	return { ok: false, path: path, error: sw__trim(r["out"]), prev: prev, existed: exists };
}

/*
 * 最后兜底（仅当所有语法变体都失败时由 sw_nft_apply 调用）：
 *   删表 → 立即 `nft -f`（同一进程内，窗口最小），并**明确记日志**说明已进入空窗期。
 * 删表前已确保旧规则文本在内存与 ruleset.prev.nft 双份可重放；若删表后仍下发失败，
 * 立刻重放旧规则把网络救回来。
 */
function sw__nft_last_resort(text, prev, errors) {
	let dir = sw_state_dir();

	sw__ensure_dir(dir);

	if (type(prev) == "string" && length(prev) > 0)
		sw__fs_write(sw__nft_prev_path(), "delete table inet smartwan\n" + prev);

	sw_logx("run", "warn", "所有 nft 语法变体均失败，已进入空窗期：删除 inet smartwan 表后立即重下发"
	               + "（旧规则已存 " + sw__nft_prev_path() + " 可回滚）："
	               + ((type(errors) == "array") ? sw__join(errors, " | ") : ""));

	sw__exec_quiet("nft delete table inet smartwan", 15);

	let wrapper = dir + "/ruleset.bootstrap.nft";

	if (!sw__fs_write(wrapper, text))
		return { ok: false, error: "无法写入 " + wrapper };

	let r = sw_run("nft -f " + sw__sh_quote(wrapper), 30);

	if (r["code"] == 0) {
		sw_logx("run", "notice", "空窗期结束：删表后立即重下发成功");
		return { ok: true, error: null };
	}

	let msg = sw__trim(r["out"]);

	sw__fs_write(sw__nft_last_path(), text);

	/* 重放旧规则，尽量把网络恢复（宁可回到旧规则，也不要空表） */
	if (type(prev) == "string" && length(prev) > 0) {
		let prevpath = sw__nft_prev_path();
		let r2 = sw_run("nft -f " + sw__sh_quote(prevpath), 30);

		if (r2["code"] == 0)
			sw_logx("run", "notice", "空窗期兜底：已重放上一份规则集");
		else
			sw_logx("run", "err", "空窗期兜底失败，重放旧规则也失败：" + sw__trim(r2["out"]));
	}

	return { ok: false, error: msg };
}

/* sched 链增量下发（design-v2 3.2） */
function sw__nft_apply_sched(ctx) {
	let dir = sw_state_dir();

	sw__ensure_dir(dir);

	let path = sw__nft_sched_path();
	let text = sw__nft_generate_sched(ctx);

	if (!sw__fs_write(path, text))
		return { ok: false, path: path, error: "无法写入 " + path };

	if (!sw__nft_exists())
		return { ok: false, path: path, error: "nft 表 inet smartwan 不存在，无法增量刷新 sched 链" };

	let r = sw_run("nft -f " + sw__sh_quote(path), 20);

	if (r["code"] == 0)
		return { ok: true, path: path, error: null };

	/* 增量文本本身就是失败脚本（path 即 sched.nft）；不覆盖 ruleset.last.nft，
	 * 那个位置保留“全量规则集”的失败快照，排障时才有意义 */
	return { ok: false, path: path, error: sw__trim(r["out"]) };
}

/* ------------------------------------------------------------------ 变体 */

/*
 * 语法兼容变体（按顺序尝试，首选即 design-v2 的字面写法）：
 *   ops=and      位运算用关键字 and（design 4.2 硬要求）
 *   inc=table    include 放在表块内、规则之前（design-v2 3.1）
 *   am=on        集合带 auto-merge（design-v2 3.1）
 * 注：链优先级恒为纯整数（-190 / -145，见文件头），hash 恒用 4 字节整数倍字段，
 * 这两项**不再做变体**（都是硬要求，不是版本差异）。
 */
function sw__nft_variants(mode) {
	let out = [];
	let seen = {};

	let add = function(v) {
		let key = v["ops"] + "/" + v["inc"] + "/" + v["am"];

		if (seen[key])
			return;

		seen[key] = true;
		sw__push(out, v);
	};

	add({ ops: "and", inc: "table", am: true });
	add({ ops: "and", inc: "table", am: false });
	add({ ops: "and", inc: "top", am: true });
	add({ ops: "and", inc: "top", am: false });
	add({ ops: "amp", inc: "top", am: false });

	return out;
}

/* ------------------------------------------------------------------ 导出 */

/*
 * sw_nft_render(m, status, opts) -> 规则脚本文本 | null
 *   只生成、不执行（供 txn.uc 的 `nft -c -f` 预检 / 快照 / 复用已有文件）。
 *   opts（全部可选）：
 *     full:   false 时返回“只刷新 sched 链”的增量文本（默认 true = 全量规则集）
 *     delete: true 时在文本头加 `delete table inet smartwan`（表不存在时不要用！）
 *     variant: 1..N，直接取 sw__nft_variants() 的第 N 个语法变体（默认 1）
 *     ops/inc/am: 单独覆盖变体的某一维
 *   注：链优先级（-190 / -145）由 settings.respect_foreign_mark 决定、hash 恒用
 *   4 字节整数倍字段，两者都不接受外部覆盖（属于硬要求）。
 */
function sw_nft_render(m, status, opts) {
	if (type(m) != "object") {
		sw_logx("run", "err", "sw_nft_render: 模型为空，拒绝生成");
		return null;
	}

	let settings = sw__obj(m["settings"]);

	if (!sw_bool(settings["enabled"])) {
		sw_logx("run", "warn", "sw_nft_render: settings.enabled=0，没有规则集可生成");
		return null;
	}

	let o = (type(opts) == "object") ? opts : {};
	let ctx = sw__nft_build_ctx(m, status, o);
	let variants = sw__nft_variants(ctx["mode"]);

	if (o["variant"] != null) {
		let n = int(o["variant"]);

		if (n >= 1 && n <= length(variants))
			ctx["opts"] = variants[n - 1];
	}

	if (o["full"] != null && !sw_bool(o["full"]))
		return sw__nft_generate_sched(ctx);

	let text = sw__nft_generate(ctx);

	if (o["delete"] != null && sw_bool(o["delete"]))
		text = "delete table inet smartwan\n" + text;

	return text;
}

/*
 * sw_nft_render_variants(m, status, opts) -> [ { id:1..N, text:"..." }, ... ]
 *   供 txn.uc 的“变体候选”入口（review M2）：txn 逐个做 `nft -c -f` 预检，
 *   取第一个通过预检的变体下发。顺序与 sw__nft_variants() 一致（1 = design 首选写法）。
 *   opts 同 sw_nft_render（full / delete / ops / inc / am；variant 被忽略）。
 *   `delete:true` 时每个变体文本都带 `delete table inet smartwan` 头（表不存在时不要传）。
 */
function sw_nft_render_variants(m, status, opts) {
	let out = [];

	if (type(m) != "object") {
		sw_logx("run", "err", "sw_nft_render_variants: 模型为空，拒绝生成");
		return out;
	}

	let settings = sw__obj(m["settings"]);

	if (!sw_bool(settings["enabled"])) {
		sw_logx("run", "warn", "sw_nft_render_variants: settings.enabled=0，没有规则集可生成");
		return out;
	}

	let o = (type(opts) == "object") ? opts : {};
	let ctx = sw__nft_build_ctx(m, status, o);
	let variants = sw__nft_variants(ctx["mode"]);
	let with_del = (o["delete"] != null) && sw_bool(o["delete"]);
	let sched_only = (o["full"] != null) && !sw_bool(o["full"]);

	for (let i = 0; i < length(variants); i++) {
		ctx["opts"] = variants[i];

		let text = sched_only ? sw__nft_generate_sched(ctx) : sw__nft_generate(ctx);

		if (with_del)
			text = "delete table inet smartwan\n" + text;

		sw__push(out, { id: i + 1, text: text });
	}

	return out;
}

/*
 * sw_nft_apply(m, status) / sw_nft_apply(m, status, opts)
 *   opts 缺省或 opts.full != false -> 全量 nft -f（含 GEO include）
 *   opts.full == false            -> 只 flush chain sched + 重填调度规则（健康变化走这条）
 *   opts.fallback == false        -> 所有变体失败后不再做“删表+重下发”的兜底
 *                                    （txn.uc 自己已有快照回滚时用，避免双重窗口）
 * 返回 { ok, errors:[...], path, variant, full, sched_only, window }
 *   window=true 表示“所有变体都失败、走过删表空窗期后才成功”，供更高层告警/回滚参考。
 */
function sw_nft_apply(m, status, opts) {
	let res = {
		ok: false,
		errors: [],
		path: sw__nft_path(),
		variant: null,
		full: true,
		sched_only: false
	};

	if (type(m) != "object") {
		sw_logx("run", "err", "sw_nft_apply: 模型为空，拒绝下发");
		sw__push(res["errors"], "模型为空");
		return res;
	}

	let settings = sw__obj(m["settings"]);

	if (!sw_bool(settings["enabled"])) {
		let c = sw_nft_clear();

		res["ok"] = sw_bool(c["ok"]);

		for (let i = 0; i < length(c["errors"]); i++)
			sw__push(res["errors"], c["errors"][i]);

		return res;
	}

	let o = (type(opts) == "object") ? opts : {};
	let want_full = true;

	if (o["full"] != null)
		want_full = sw_bool(o["full"]);

	let ctx = sw__nft_build_ctx(m, status, o);
	let variants = sw__nft_variants(ctx["mode"]);

	if (!ctx["router"] && !want_full) {
		sw_logx("balance", "notice", "settings.mode=failover 没有 sched 增量路径（调度规则内联在 pre/out），改为全量下发");
		want_full = true;
	}

	if (!want_full) {
		ctx["opts"] = variants[0];

		let s = sw__nft_apply_sched(ctx);

		if (sw_bool(s["ok"])) {
			res["ok"] = true;
			res["full"] = false;
			res["sched_only"] = true;
			res["path"] = s["path"];
			res["variant"] = 1;

			sw_logx("geo", "notice", sprintf("sched 链增量更新成功：调度线路 %d 条（未触碰 GEO 集合）",
			                         length(ctx["eff"]["list"])));

			sw__nft_announce_last();

			return res;
		}

		sw_logx("run", "warn", "sched 链增量更新失败，回退全量下发：" + s["error"]);
		sw__push(res["errors"], "sched 增量: " + s["error"]);
	}

	if (ctx["eff"]["none"])
		sw_logx("policy", "warn", "当前没有可用调度线路，nft 默认动作为 return（回落主路由表）");

	let last_text = null;
	let last_prev = null;

	for (let i = 0; i < length(variants); i++) {
		ctx["opts"] = variants[i];

		let text = sw__nft_generate(ctx);
		let commit = sw__nft_commit(text);

		last_text = text;
		last_prev = commit["prev"];

		if (sw_bool(commit["ok"])) {
			res["ok"] = true;
			res["path"] = commit["path"];
			res["variant"] = i + 1;

			if (i > 0)
				sw_logx("run", "warn", sprintf("nft 规则以兼容变体 %d/%d 下发成功（ops=%s inc=%s am=%s），首选语法未被当前 nft 接受",
				                       i + 1, length(variants), variants[i]["ops"],
				                       variants[i]["inc"], variants[i]["am"] ? "on" : "off"));
			else
				sw_logx("geo", "notice", sprintf("nft 下发成功（变体 1/%d）：策略 %d 条，参与调度线路 %d 条，"
				                         + "域名集合 %d 个，GEO 集合 %d 个（元素文件 %d 个）",
				                         length(variants), length(ctx["policies"]),
				                         length(ctx["eff"]["list"]), length(sw__nft_sets(ctx)),
				                         length(ctx["geo_sets"]), length(sw__nft_include_lines(ctx))));

			sw__nft_announce_last();

			return res;
		}

		let msg = commit["error"];

		sw__push(res["errors"], msg);
		sw_logx("run", "err", sprintf("nft 下发失败（变体 %d/%d）：%s；失败脚本见 %s",
		                      i + 1, length(variants), msg, sw__nft_last_path()));
	}

	/*
	 * 所有语法变体都失败 → 最后兜底（M3）：只有走到这里才删表并立即重下发。
	 * 删表前旧规则文本已在内存（last_prev）与 ruleset.prev.nft 里可重放。
	 * txn.uc 若自己已有快照回滚，可传 opts.fallback=false 关掉这一层，避免双重窗口。
	 */
	let allow_fallback = true;

	if (o["fallback"] != null)
		allow_fallback = sw_bool(o["fallback"]);

	if (last_text != null && allow_fallback) {
		let lr = sw__nft_last_resort(last_text, last_prev, res["errors"]);

		if (sw_bool(lr["ok"])) {
			res["ok"] = true;
			res["path"] = sw__nft_path();
			res["variant"] = length(variants);
			res["window"] = true;

			return res;
		}

		sw__push(res["errors"], "空窗期兜底: " + lr["error"]);
		sw_logx("run", "err", "nft 空窗期兜底也失败，规则集可能为空表；请检查 " + sw__nft_last_path());
	}

	return res;
}

/*
 * sw_nft_counters()
 *   返回 { "<policy 段名>": <命中包数> }，数字类型（UI 直接读 status.counters[name]）。
 *   一条策略可能被拆成多条规则（v4/v6、多协议、dst_ip 与域名“或”），这里按注释归并求和。
 */
function sw_nft_counters() {
	let res = {};
	let r = sw_run("nft -j list table inet smartwan", 20);

	if (r["code"] != 0) {
		sw_logx("run", "debug", "读取 nft 计数器失败（表不存在？）：" + sw__trim(r["out"]));
		return res;
	}

	let data = null;

	try { data = json(r["out"]); } catch (e) { data = null; }

	if (type(data) != "object")
		return res;

	let items = data["nftables"];

	if (type(items) != "array")
		return res;

	for (let i = 0; i < length(items); i++) {
		let it = items[i];

		if (type(it) != "object")
			continue;

		let rule = it["rule"];

		if (type(rule) != "object")
			continue;

		let name = sw__nft_policy_from_comment(rule["comment"]);

		if (name == null)
			continue;

		let exprs = rule["expr"];

		if (type(exprs) != "array")
			continue;

		let pkts = 0;
		let found = false;

		for (let j = 0; j < length(exprs); j++) {
			let e = exprs[j];

			if (type(e) != "object")
				continue;

			let c = e["counter"];

			if (type(c) != "object")
				continue;

			found = true;

			if (type(c["packets"]) == "int")
				pkts = pkts + c["packets"];
			else if (type(c["packets"]) == "double")
				pkts = pkts + int(c["packets"]);
		}

		if (!found)
			continue;

		/* 注释可能是 "policy5:domain" 格式，归并到策略名 */
		let pname = name;
		let colon = index(name, ":");

		if (colon > 0)
			pname = substr(name, 0, colon);

		let cur = res[pname];

		if (type(cur) != "int")
			cur = 0;

		res[pname] = cur + pkts;
	}

	return res;
}

/*
 * sw_nft_counters_detail()
 *   返回 [ { name, family, proto, dport, sport, match, packets } ]
 *   每条 nft 规则一行（不合并），供命中日志输出具体协议/端口/匹配目标。
 */
function sw_nft_counters_detail() {
	let res = [];
	let r = sw_run("nft -j list table inet smartwan", 20);

	if (r["code"] != 0)
		return res;

	let data = null;

	try { data = json(r["out"]); } catch (e) { data = null; }

	if (type(data) != "object")
		return res;

	let items = data["nftables"];

	if (type(items) != "array")
		return res;

	for (let i = 0; i < length(items); i++) {
		let it = items[i];

		if (type(it) != "object")
			continue;

		let rule = it["rule"];

		if (type(rule) != "object")
			continue;

		let name = sw__nft_policy_from_comment(rule["comment"]);

		if (name == null)
			continue;

		/* 注释可能是 "policy5:us.203050.dpdns.org"（逐域名规则），拆成策略名与域名 */
		let pname = name;
		let dname = "";
		let colon = index(name, ":");

		if (colon > 0) {
			pname = substr(name, 0, colon);
			dname = substr(name, colon + 1);
		}

		let exprs = rule["expr"];

		if (type(exprs) != "array")
			continue;

		let pkts = 0;
		let found = false;
		let family = (rule["family"] == "ip") ? "IPv4" : (rule["family"] == "ip6") ? "IPv6" : "";
		let proto = "";
		let dport = "";
		let sport = "";
		let match = "";
		let mark = null;

		for (let j = 0; j < length(exprs); j++) {
			let e = exprs[j];

			if (type(e) != "object")
				continue;

			if (type(e["counter"]) == "object") {
				found = true;
				let c = e["counter"];
				pkts += (type(c["packets"]) == "int") ? c["packets"] : int(c["packets"] || 0);
			}

			/* meta nfproto / l4proto */
			/* 规则打的 fwmark（用于回查 conntrack 实际协议/端口） */
			if (type(e["mangle"]) == "object") {
				let mg = e["mangle"];

				if (type(mg["key"]) == "object" && type(mg["key"]["meta"]) == "object"
				    && mg["key"]["meta"]["key"] == "mark"
				    && (type(mg["value"]) == "int" || type(mg["value"]) == "double"))
					mark = int(mg["value"]);
			}

			if (type(e["match"]) == "object") {
				let m = e["match"];
				let left = m["left"];
				let right = m["right"];

				if (type(left) == "object" && type(left["meta"]) == "object") {
					if (left["meta"]["key"] == "nfproto")
						family = (right == "ipv4") ? "IPv4" : (right == "ipv6") ? "IPv6" : "";

					if (left["meta"]["key"] == "l4proto")
						proto = "" + right;
				}

				if (type(left) == "object" && type(left["payload"]) == "object") {
					let pl = left["payload"];

					/* 从 payload protocol 推断地址族（inet 表的 rule.family 恒为 inet） */
					if (pl["protocol"] == "ip" && length(family) == 0)
						family = "IPv4";
					else if (pl["protocol"] == "ip6" && length(family) == 0)
						family = "IPv6";

					if (pl["field"] == "daddr") {
						if (type(right) == "string")
							match = right;
						else if (type(right) == "object" && type(right["prefix"]) == "object")
							match = right["prefix"]["addr"] + "/" + right["prefix"]["len"];
						else if (type(right) == "object" && type(right["set"]) != null)
							match = "@" + right["set"];
					}

					if (pl["field"] == "dport") {
						dport = "" + right;

						if (length(proto) == 0)
							proto = pl["protocol"];
					}

					if (pl["field"] == "sport") {
						sport = "" + right;

						if (length(proto) == 0)
							proto = pl["protocol"];
					}
				}
			}
		}

		if (!found)
			continue;

		sw__push(res, {
			name: pname, domain: dname, family: family, proto: proto,
			dport: dport, sport: sport, match: match, packets: pkts,
			mark: mark,
			setname: (length(match) > 0 && substr(match, 0, 1) == "@") ? substr(match, 1) : ""
		});
	}

	return res;
}

function sw_nft_clear() {
	let res = { ok: true, errors: [] };

	if (!sw__nft_exists())
		return res;

	let r = sw_run("nft delete table inet smartwan", 20);

	if (r["code"] == 0) {
		sw_logx("run", "notice", "已删除 nft 表 inet smartwan");
		return res;
	}

	let msg = sw__trim(r["out"]);

	res["ok"] = false;
	sw__push(res["errors"], msg);
	sw_logx("run", "err", "删除 nft 表失败：" + msg);

	return res;
}
