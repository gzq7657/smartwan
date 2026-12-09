/*
 * -----------------------------------------------------------------------------
 * smartwan —— 下发事务（txn.uc）
 * -----------------------------------------------------------------------------
 * 契约：docs/design-v2.md 第 4 节（txn.uc 一行）与第 16 项需求（持久化/事务更新/回滚）。
 *
 * 导出：
 *   sw_txn_apply(model, status, opts?) -> {
 *       ok:        bool,
 *       errors:    [ "中文原因…" ],      // 失败路径必须有明确原因
 *       warnings:  [ … ],
 *       reason:    "reconfigure" | "hotplug …" | …,
 *       snapshot:  { ok, id, ts, dir } | null,
 *       applied:   [ route.uc 的 applied 记录 ],
 *       precheck:  { ran, ok, text },     // nft -c -f 的结果
 *       nft:       { ok, mode:"file"|"sw_nft_apply", path },
 *       verify:    { ran, nft, rule },    // 应用后的校验结论
 *       rolled_back: bool                 // 是否执行了快照回滚
 *   }
 *
 *   opts 可选：
 *     reason       事务原因（进快照目录名与日志）
 *     incremental  true 时只做 sched 链增量（健康状态变化用，不建快照、不动路由）
 *
 * 事务流程（与 design-v2 第 4 节逐条对应）：
 *   ① 生成阶段：优先调用 nft.uc 的纯渲染函数 sw_nft_render(m, status, opts) 拿到全量脚本，
 *      结果写 /var/run/smartwan/ruleset.pending.nft；渲染函数不可用时退化为
 *      "复用已生成的 ruleset.nft"，再不行就交给 sw_nft_apply 自己边生成边下发。
 *   ② `nft -c -f <pending>` 预检（**不改变运行中的表**）。预检失败 -> 直接把错误返回，
 *      此时数据面一个字节没动，无需回滚。
 *   ③ 快照：sw_snap_take(reason)（含 smartwan.uci / dhcp.uci / ruleset.nft / applied.json）。
 *   ④ 路由：清掉"不再需要"的历史表号（sw_route_cleanup(旧)）+ sw_route_apply。
 *   ⑤ 全量 nft 应用（单次 nft -f，原子替换整表）。
 *   ⑥ 校验：`nft list table inet smartwan` 成功 + `ip rule` / `ip -6 rule` 里能找到
 *      本插件各线路的 fwmark。
 *   ⑦ 任一环节（④⑤⑥）失败：sw_snap_restore(本次快照) + 尽力把外部多出来的路由表清掉
 *      + 返回 { ok:false, errors }，并把过程写 syslog（tag=smartwan）。
 *
 * 载入方式（design.md 6.2）：smartwand 在 snapshot.uc 之后用 include() 载入本文件，
 * 顶层 function 即为全局函数。依赖 common.uc / snapshot.uc / route.uc / nft.uc 的导出。
 *
 * 内部符号统一加 sw__txn_ 前缀。本文件不直接改 uci，也不碰外部插件的对象。
 * -----------------------------------------------------------------------------
 */

/* 事务生成物（都在 /var/run/smartwan 下，重启即失效） */
function sw__txn_pending_path() {
	return sw_state_dir() + "/ruleset.pending.nft";
}

function sw__txn_ruleset_path() {
	return sw_state_dir() + "/ruleset.nft";
}

/* 运行中的表是否存在（用 nft list 判断，只读） */
function sw__txn_nft_exists() {
	let r = null;

	try { r = sw_run("nft list table inet smartwan", 20); } catch (e) { r = null; }

	return (type(r) == "object" && r["code"] == 0);
}

/*
 * nft.uc 的"纯渲染"与"应用"两个入口都是**可选**的：
 *   * sw_nft_render 是 design-v2 新增的，旧版本 nft.uc 没有；
 *   * sw_nft_apply 是 v1 就有的，但也不能假设一定存在。
 * ucode 里对被 include 文件导出的全局函数只能在**运行时**解析，所以统一用
 * "在 try/catch 里直接调用"的写法（与 model.uc 探测 sw_geo_operator 的手法一致）：
 * 函数不存在时得到一个可捕获的错误，事务自动退化为"复用已有脚本 / 直接下发"。
 */
function sw__txn_render(m, status, opts) {
	let r = null;

	try { r = sw_nft_render(m, status, opts); } catch (e) { r = null; }

	return (type(r) == "string") ? r : null;
}

function sw__txn_nft_apply_fn(m, status, opts) {
	let r = null;

	try { r = sw_nft_apply(m, status, opts); } catch (e) { r = null; }

	return (type(r) == "object") ? r : null;
}

/* 规则脚本是否是一份"全量"脚本（表定义 + 至少一条链） */
function sw__txn_is_full(text) {
	if (type(text) != "string" || length(text) == 0)
		return false;

	if (sw__index_of(text, "table inet smartwan") < 0)
		return false;

	if (sw__index_of(text, "chain pre") < 0)
		return false;

	return true;
}

/*
 * 统一脚本头：需要整表替换时首行必须是 `delete table inet smartwan`；
 * 表不存在时必须去掉该行（否则预检会报 "No such file or directory"）。
 * —— 这一点与 nft.uc 的 sw_nft_render(opts.delete) 语义一致，这里再兜一层。
 */
function sw__txn_prepare_text(text, table_exists) {
	if (type(text) != "string")
		return null;

	let t = "" + text;
	let lines = sw__split(t, "\n");
	let out = [];
	let seen_delete = false;

	for (let i = 0; i < length(lines); i++) {
		let l = lines[i];
		let tl = sw__trim(l);

		if (tl == "delete table inet smartwan" || tl == "delete table inet smartwan;") {
			seen_delete = true;

			if (table_exists)
				sw__push(out, "delete table inet smartwan");

			continue;
		}

		sw__push(out, l);
	}

	if (table_exists && !seen_delete) {
		let head = [ "delete table inet smartwan" ];

		for (let i = 0; i < length(out); i++)
			sw__push(head, out[i]);

		out = head;
	}

	return sw__join(out, "\n");
}

/* 生成阶段：返回 { text, source, prepared, variants:[{id,text}], warnings:[] } */
function sw__txn_generate(m, status, opts, res) {
	let out = { text: null, source: null, prepared: null, variants: [], warnings: [] };
	let exists = sw__txn_nft_exists();

	/* 变体候选：nft.uc 提供 sw_nft_render_variants() 时，把全部语法变体交给预检挑选
	   （某些 nft 版本不接受 and/& 、auto-merge 或 include 位置，见 nft.uc 的 5 个变体） */
	if (type(sw_nft_render_variants) == "function") {
		let vs = null;

		try { vs = sw_nft_render_variants(m, status, { delete: exists, full: true }); } catch (e) { vs = null; }

		if (type(vs) == "array") {
			for (let i = 0; i < length(vs); i++) {
				let v = vs[i];

				if (type(v) != "object")
					continue;

				if (!sw__txn_is_full(v["text"]))
					continue;

				sw__push(out["variants"], { id: (type(v["id"]) == "int") ? v["id"] : i + 1, text: v["text"] });
			}
		}
	}

	/* ① 首选 nft.uc 的纯渲染函数（与 nft.uc 生成逻辑完全一致，且能配合 nft -c 预检） */
	let text = null;

	if (length(out["variants"]) > 0) {
		text = out["variants"][0]["text"];

		if (sw__txn_is_full(text)) {
			out["text"] = text;
			out["source"] = "nft.uc:sw_nft_render_variants#" + out["variants"][0]["id"];
			out["prepared"] = sw__txn_prepare_text(text, exists);

			return out;
		}
	}

	text = sw__txn_render(m, status, { delete: exists, full: true });

	if (sw__txn_is_full(text)) {
		out["text"] = text;
		out["source"] = "nft.uc:sw_nft_render";
		out["prepared"] = sw__txn_prepare_text(text, exists);

		return out;
	}

	sw__push(out["warnings"], "nft.uc 未提供可用的 sw_nft_render()（旧版本或返回空），退化为复用已生成脚本 / 一次性下发");

	/* ② 次选：复用上次生成好的全量脚本（预检仍有效；nft 表状态不变，脚本照样能跑） */
	let txt = sw__fs_read(sw__txn_ruleset_path());

	if (sw__txn_is_full(txt)) {
		out["text"] = txt;
		out["source"] = "file:" + sw__txn_ruleset_path();
		out["prepared"] = sw__txn_prepare_text(txt, exists);

		return out;
	}

	/* ③ 都不可用：交给 sw_nft_apply（它自己生成 + 下发，但没有独立的 nft -c 预检） */
	out["source"] = null;

	return out;
}

/* ------------------------------------------------------------------ 校验 */

/* 期望存在的 fwmark（来自本次 applied 记录；只有真正下发过路由/规则才检查） */
function sw__txn_expect(applied, settings) {
	let out = [];
	let maskstr = sw_hexstr((sw_hex(settings["mark_mask"]) == null || sw_hex(settings["mark_mask"]) <= 0)
	                        ? 0x1f000 : sw_hex(settings["mark_mask"]));

	if (type(applied) != "array")
		return out;

	for (let i = 0; i < length(applied); i++) {
		let r = applied[i];

		if (type(r) != "object")
			continue;

		let has4 = (type(r["v4"]) == "object");
		let has6 = (type(r["v6"]) == "object");

		if (!has4 && !has6)
			continue;

		let mark = sw_hex(r["mark"]);

		if (mark == null || mark <= 0)
			continue;

		sw__push(out, {
			name: (type(r["name"]) == "string") ? r["name"] : "?",
			markstr: sw_hexstr(mark),
			maskstr: (type(r["mask"]) == "string" && length(r["mask"]) > 0) ? r["mask"] : maskstr,
			v4: has4,
			v6: has6
		});
	}

	return out;
}

/* 在 ip rule / ip -6 rule 的输出里找 "fwmark <mark>/<mask>" */
function sw__txn_rule_in(text, markstr, maskstr) {
	if (type(text) != "string" || length(text) == 0)
		return false;

	let lines = sw__split(text, "\n");

	for (let i = 0; i < length(lines); i++) {
		let l = lines[i];

		if (sw__index_of(l, "fwmark ") < 0)
			continue;

		if (sw__index_of(l, markstr) >= 0 && sw__index_of(l, maskstr) >= 0)
			return true;
	}

	return false;
}

function sw__txn_rules(fam) {
	let r = null;

	try {
		r = sw_run((fam == "v6") ? "ip -6 rule show" : "ip rule show", 20);
	} catch (e) {
		r = null;
	}

	return (type(r) == "object" && r["code"] == 0 && type(r["out"]) == "string") ? r["out"] : "";
}

/*
 * 应用后校验：nft 表在 + 本插件 mark 的 ip rule 在。
 * 返回 { ran, nft:bool|null, rule:bool|null, errors:[] }
 */
function sw__txn_verify(m, applied, settings, res) {
	let v = { ran: true, nft: null, rule: null, errors: [] };

	v["nft"] = sw__txn_nft_exists();

	if (!v["nft"]) {
		sw__push(v["errors"], "校验失败：nft 表 inet smartwan 不存在（nft -f 未生效）");
	}
	else {
		let r = null;

		try { r = sw_run("nft list chain inet smartwan pre", 20); } catch (e) { r = null; }

		if (type(r) != "object" || r["code"] != 0)
			sw__push(v["errors"], "校验失败：nft 表里没有可用的 pre 链");
	}

	let expect = sw__txn_expect(applied, settings);

	if (length(expect) == 0) {
		/* 没有可用线路时本来就不会有 ip rule，跳过该检查（避免误判回滚） */
		v["rule"] = null;
	}
	else {
		let txt4 = sw__txn_rules("v4");
		let txt6 = sw__txn_rules("v6");
		let missing = [];
		let ok_any = false;

		for (let i = 0; i < length(expect); i++) {
			let e = expect[i];
			let ok = false;

			if (e["v4"] && sw__txn_rule_in(txt4, e["markstr"], e["maskstr"]))
				ok = true;

			if (!ok && e["v6"] && sw__txn_rule_in(txt6, e["markstr"], e["maskstr"]))
				ok = true;

			if (ok)
				ok_any = true;
			else
				sw__push(missing, e["name"] + "(" + e["markstr"] + "/" + e["maskstr"] + ")");
		}

		v["rule"] = ok_any;

		if (length(missing) > 0)
			sw__push(v["errors"], "校验失败：ip rule 里找不到这些线路的 fwmark：" + sw__join(missing, ", "));
	}

	return v;
}

/* ------------------------------------------------------------------ 路由清理辅助 */

/* 从 applied 参数里取 { name: record }（route.uc 内部同名工具的轻量复刻） */
function sw__txn_applied_map(applied) {
	let out = {};
	let list = null;

	if (type(applied) == "array") {
		list = applied;
	}
	else if (type(applied) == "object" && type(applied["ifaces"]) == "object") {
		let ks = sw__keys(applied["ifaces"]);

		for (let i = 0; i < length(ks); i++) {
			let rec = applied["ifaces"][ks[i]];

			if (type(rec) == "object") {
				if (type(rec["name"]) != "string")
					rec["name"] = ks[i];

				out[rec["name"]] = rec;
			}
		}

		return out;
	}

	if (type(list) == "array") {
		for (let i = 0; i < length(list); i++) {
			let rec = list[i];

			if (type(rec) == "object" && type(rec["name"]) == "string")
				out[rec["name"]] = rec;
		}
	}

	return out;
}

/* 当前 dataplane 有、快照里没有的 applied 记录（回滚后需要清掉的多余表号） */
function sw__txn_route_extras(cur_applied, snap_applied) {
	let extras = [];
	let cur = sw__txn_applied_map(cur_applied);
	let old = sw__txn_applied_map(snap_applied);
	let names = sw__keys(cur);

	for (let i = 0; i < length(names); i++) {
		let nm = names[i];
		let o = old[nm];

		if (type(o) == "object") {
			/* 表号与 mark 都没变 -> 不算多余 */
			if (int(o["table"]) == int(cur[nm]["table"]) && sw_hex(o["mark"]) == sw_hex(cur[nm]["mark"]))
				continue;
		}

		sw__push(extras, cur[nm]);
	}

	return extras;
}

/* 需要清理的历史记录：applied 里有、但本轮模型已不再使用的表号 */
function sw__txn_stale(cur_applied, m) {
	let stale = [];
	let want = {};
	let ifl = (type(m) == "object" && type(m["ifaces"]) == "array") ? m["ifaces"] : [];

	for (let i = 0; i < length(ifl); i++) {
		let t = (type(ifl[i]) == "object") ? ifl[i]["table"] : null;

		if (type(t) == "int" || type(t) == "double")
			want["" + int(t)] = true;
	}

	if (type(cur_applied) != "array")
		return stale;

	for (let i = 0; i < length(cur_applied); i++) {
		let rec = cur_applied[i];
		let t = (type(rec) == "object") ? rec["table"] : null;

		if (type(t) != "int" && type(t) != "double")
			sw__push(stale, rec);
		else if (want["" + int(t)] != true)
			sw__push(stale, rec);
	}

	return stale;
}

/* ------------------------------------------------------------------ 主入口 */

/*
 * sw_txn_apply(model, status, opts)
 *   见文件头的流程说明。所有失败路径都返回明确 errors，且写日志。
 */
function sw_txn_apply(model, status, opts) {
	let o = (type(opts) == "object") ? opts : {};
	let reason = (type(o["reason"]) == "string" && length(o["reason"]) > 0) ? o["reason"] : "txn";

	let res = {
		ok: false,
		errors: [],
		warnings: [],
		reason: reason,
		snapshot: null,
		applied: [],
		precheck: { ran: false, ok: null, text: null },
		nft: { ok: false, mode: null, path: null },
		verify: { ran: false, nft: null, rule: null },
		rolled_back: false,
		generation: null
	};

	if (type(model) != "object") {
		sw__push(res["errors"], "模型为空，拒绝下发");
		sw_logx("run", "err", "事务下发失败：模型为空（" + reason + "）");

		return res;
	}

	let m = model;
	let settings = (type(m["settings"]) == "object") ? m["settings"] : {};

	if (!sw_bool(settings["enabled"])) {
		sw__push(res["errors"], "settings.enabled 已关闭：请走 teardown 流程（sw_nft_clear + sw_route_cleanup），" +
		                        "事务下发不处理总开关关闭场景");
		sw_logx("run", "warn", "事务下发被拒绝：总开关关闭（" + reason + "）");

		return res;
	}

	/* ---- 增量模式：只动 sched 链（健康状态变化用；不建快照、不动路由） ---- */
	if (o["incremental"] == true) {
		let r = sw__txn_nft_apply_fn(m, status, { full: false });

		if (type(r) == "object" && sw_bool(r["ok"])) {
			res["ok"] = true;
			res["nft"] = { ok: true, mode: "incremental", path: sw__txn_ruleset_path() };

			return res;
		}

		if (type(r) == "object" && type(r["errors"]) == "array") {
			for (let i = 0; i < length(r["errors"]); i++)
				sw__push(res["errors"], "sched 增量: " + r["errors"][i]);
		}

		if (length(res["errors"]) == 0)
			sw__push(res["errors"], "sched 增量下发失败（nft.uc 未提供 sw_nft_apply 或返回异常）");

		sw_logx("run", "warn", "sched 增量下发失败，交由调用方退化到全量事务");

		return res;
	}

	/* ---- ① 生成 ---- */
	let gen = sw__txn_generate(m, status, o, res);

	for (let i = 0; i < length(gen["warnings"]); i++)
		sw__push(res["warnings"], gen["warnings"][i]);

	let text = gen["prepared"];
	let pend = sw__txn_pending_path();

	/* ---- ①b 变体挑选：逐个 nft -c 预检，取第一个能通过的变体 ---- */
	if (text != null && type(gen["variants"]) == "array" && length(gen["variants"]) > 1) {
		let chosen = null;
		let lastmsg = null;

		for (let i = 0; i < length(gen["variants"]); i++) {
			let v = gen["variants"][i];
			let pt = sw__txn_prepare_text(v["text"], sw__txn_nft_exists());

			if (pt == null)
				continue;

			if (!sw__fs_write(pend, pt))
				continue;

			let pc = null;

			try { pc = sw_run("nft -c -f " + sw__sh_quote(pend), 30); } catch (e) { pc = null; }

			if (type(pc) == "object" && pc["code"] == 0) {
				chosen = { id: v["id"], text: pt };
				break;
			}

			if (type(pc) == "object")
				lastmsg = sw__trim(pc["out"]);
		}

		if (chosen != null) {
			text = chosen["text"];
			res["precheck"] = { ran: true, ok: true, text: "nft 语法变体 #" + chosen["id"] + " 预检通过" };
			sw__push(res["warnings"], "已选用 nft 语法变体 #" + chosen["id"] + "（其余变体预检未过）");
			res["variant"] = chosen["id"];
		}
		else if (lastmsg != null) {
			res["precheck"] = { ran: true, ok: false, text: lastmsg };
			sw__push(res["errors"], "全部 nft 语法变体预检失败：" + lastmsg);
			sw_logx("run", "err", "事务下发中止（" + reason + "）：所有 nft 语法变体都过不了 nft -c 预检");

			try { sw__fs_write(sw_state_dir() + "/ruleset.reject.nft", gen["variants"][0]["text"]); } catch (e) { }

			return res;
		}
	}

	if (text != null) {
		/* ---- ② 预检（不动运行中的表） ---- */
		if (!sw__fs_write(pend, text)) {
			sw__push(res["errors"], "写入预检脚本失败：" + pend);
			return res;
		}

		let pc = null;

		try { pc = sw_run("nft -c -f " + sw__sh_quote(pend), 30); } catch (e) { pc = null; }

		if (type(pc) != "object") {
			res["precheck"] = { ran: true, ok: null, text: "nft -c 无法执行（nft 不可用？）" };
			sw__push(res["warnings"], "无法执行 nft -c 预检，直接进入下发");
		}
		else if (pc["code"] != 0) {
			let msg = sw__trim(pc["out"]);

			res["precheck"] = { ran: true, ok: false, text: msg };
			sw__push(res["errors"], "nft 预检失败：规则脚本不合法（沙箱内未做任何修改）：" + msg);
			sw_logx("run", "err", "事务下发中止（" + reason + "）：nft -c 预检失败：" + msg);

			/* 预检失败时把候选脚本留档排障（正式 ruleset.nft 保持上一次的可用版本） */
			sw__fs_write(sw_state_dir() + "/ruleset.reject.nft", text);

			return res;
		}
		else {
			res["precheck"] = { ran: true, ok: true, text: (gen["source"] == null) ? null : gen["source"] };
		}
	}
	else {
		res["precheck"] = { ran: false, ok: null, text: "nft.uc 未提供生成阶段，跳预检" };
		sw__push(res["warnings"], "没有可预检的脚本：本次下发将直接交给 sw_nft_apply 生成并应用");
	}

	/* ---- ③ 快照（失败不阻断下发，但要明确告警：没有快照就没有自动回滚） ---- */
	let snap = null;

	try { snap = sw_snap_take(reason); } catch (e) { snap = null; }

	if (type(snap) == "object" && sw_bool(snap["ok"])) {
		res["snapshot"] = { ok: true, id: snap["id"], ts: snap["ts"], dir: snap["dir"] };

		if (type(snap["warnings"]) == "array") {
			for (let i = 0; i < length(snap["warnings"]); i++)
				sw__push(res["warnings"], "快照: " + snap["warnings"][i]);
		}
	}
	else {
		res["snapshot"] = { ok: false, id: null, ts: null, dir: null };
		sw__push(res["warnings"], "生成快照失败：本次下发失败后将无法自动回滚（详见日志）");

		if (type(snap) == "object" && type(snap["errors"]) == "array") {
			for (let i = 0; i < length(snap["errors"]); i++)
				sw__push(res["warnings"], "快照: " + snap["errors"][i]);
		}
	}

	/* 记录下发前的 applied（回滚时要对比出"多出来的表号"） */
	let applied_path = sw_state_dir() + "/applied.json";
	let applied_before = sw_read_json(applied_path);

	/* ---- ③b 落定候选脚本 ---- */
	/* 注意顺序：预检通过的脚本必须**在快照之后**才顶替 /var/run/smartwan/ruleset.nft。
	   否则快照里存的就是"这次的新脚本"，回滚时会把新规则当旧规则灌回内核。 */
	if (text != null && res["precheck"]["ran"] == true && res["precheck"]["ok"] == true) {
		if (!sw__fs_rename(pend, sw__txn_ruleset_path())) {
			sw__push(res["errors"], "无法把预检通过脚本替换为 " + sw__txn_ruleset_path());

			return sw__txn_fail(res, reason, applied_before, m);
		}
	}

	/* ---- ④ 路由：先清不再需要的旧表号，再幂等下发 ---- */
	/* stale 用"下发前"的 applied.json 计算（快照里的 applied.json 与它等价，
	   都是本次事务开始时的 dataplane 记录），避免把仍然有效的 rule/table 先删后建。 */
	let stale = sw__txn_stale(sw__txn_applied_map_list(applied_before), m);

	if (length(stale) > 0) {
		try {
			let c = sw_route_cleanup(stale);

			if (type(c) == "object" && type(c["errors"]) == "array") {
				for (let i = 0; i < length(c["errors"]); i++)
					sw__push(res["warnings"], "清理旧路由: " + c["errors"][i]);
			}
		} catch (e) {
			sw__push(res["warnings"], "清理旧路由异常：" + sw__errstr(e));
		}
	}

	let rres = null;

	try { rres = sw_route_apply(m, status); } catch (e) { rres = null; }

	if (type(rres) != "object") {
		sw__push(res["errors"], "路由下发失败：sw_route_apply 异常或返回空");

		return sw__txn_fail(res, reason, applied_before, m);
	}

	res["applied"] = (type(rres["applied"]) == "array") ? rres["applied"] : [];

	if (type(rres["errors"]) == "array") {
		for (let i = 0; i < length(rres["errors"]); i++)
			sw__push(res["errors"], "路由: " + rres["errors"][i]);
	}

	/* ---- ⑤ nft 全量应用 ---- */
	if (text != null) {
		let r = null;

		try { r = sw_run("nft -f " + sw__sh_quote(sw__txn_ruleset_path()), 40); } catch (e) { r = null; }

		if (type(r) == "object" && r["code"] == 0) {
			res["nft"] = { ok: true, mode: "file", path: sw__txn_ruleset_path() };
		}
		else {
			sw__push(res["warnings"], "预检通过的脚本执行失败，改用 sw_nft_apply（含兼容变体重试）");

			let done = sw__txn_apply_via_nft_uc(m, status, res);

			if (!done)
				res["nft"] = { ok: false, mode: "file", path: sw__txn_ruleset_path() };
		}
	}
	else {
		let done = sw__txn_apply_via_nft_uc(m, status, res);

		if (!done) {
			sw__push(res["errors"], "nft 下发失败：nft.uc 未提供 sw_nft_apply 且没有可复用脚本");
			res["nft"] = { ok: false, mode: null, path: null };
		}
	}

	if (type(res["nft"]) != "object" || res["nft"]["ok"] != true)
		return sw__txn_fail(res, reason, applied_before, m);

	/* 规则顺序公告：本条路径（nft -f）不走 sw_nft_apply 的成功分支，得自己叫一声。
	   sw__nft_announce_last() 内部按顺序签名去重，健康检查反复下发不会刷屏。 */
	if (type(sw__nft_announce_last) == "function") {
		try { sw__nft_announce_last(); } catch (e) { }
	}

	/* ---- ⑥ 校验 ---- */
	let ver = sw__txn_verify(m, res["applied"], settings, res);

	res["verify"] = { ran: ver["ran"], nft: ver["nft"], rule: ver["rule"] };

	for (let i = 0; i < length(ver["errors"]); i++)
		sw__push(res["errors"], ver["errors"][i]);

	if (length(ver["errors"]) > 0)
		return sw__txn_fail(res, reason, applied_before, m);

	/* ---- ⑦ 成功 ---- */
	sw__exec_quiet("rm -f " + sw__sh_quote(sw__txn_pending_path()), 10);

	res["ok"] = (length(res["errors"]) == 0);

	sw_logx("run", "notice", sprintf("事务下发完成（%s）：预检=%s 快照=%s 路由=%d 条 nft=%s 校验=%s",
	                         reason,
	                         (res["precheck"]["ran"] == true) ? ((res["precheck"]["ok"] == true) ? "通过" : "未通过") : "跳过",
	                         (type(res["snapshot"]) == "object" && res["snapshot"]["ok"] == true) ? res["snapshot"]["id"] : "无",
	                         length(res["applied"]),
	                         (res["nft"]["mode"] == null) ? "-" : res["nft"]["mode"],
	                         (res["verify"]["rule"] == null) ? "表在/规则跳过" : ((res["verify"]["rule"] == true) ? "表+规则都在" : "规则缺失")));

	return res;
}

/* applied 归一化成数组（route.uc 的 applied.json 是 {ifaces:{...}}） */
function sw__txn_applied_map_list(applied) {
	let out = [];
	let map = sw__txn_applied_map(applied);
	let names = sw__keys(map);

	for (let i = 0; i < length(names); i++)
		sw__push(out, map[names[i]]);

	return out;
}

/* 用 nft.uc 的 sw_nft_apply 下发（含它自己的兼容变体重试）；返回是否成功 */
function sw__txn_apply_via_nft_uc(m, status, res) {
	let r = sw__txn_nft_apply_fn(m, status, { full: true });

	if (type(r) != "object") {
		sw__push(res["errors"], "nft: sw_nft_apply 不可用或返回异常");

		res["nft"] = { ok: false, mode: "sw_nft_apply", path: null };

		return false;
	}

	if (sw_bool(r["ok"])) {
		res["nft"] = { ok: true, mode: "sw_nft_apply", path: (type(r["path"]) == "string") ? r["path"] : sw__txn_ruleset_path() };
		return true;
	}

	if (type(r["errors"]) == "array") {
		for (let i = 0; i < length(r["errors"]); i++)
			sw__push(res["errors"], "nft: " + r["errors"][i]);
	}

	res["nft"] = { ok: false, mode: "sw_nft_apply", path: null };

	return false;
}

/*
 * 事务失败收尾：回滚到本次快照 + 清掉"这次多出来的"路由表 + 返回 { ok:false, errors }。
 * 注意：只能回滚到本次事务开始时生成的快照（res.snapshot），不回滚到更早的快照，
 * 否则会把用户更早的有效配置也冲掉。
 */
function sw__txn_fail(res, reason, applied_before, m) {
	res["ok"] = false;

	sw_logx("run", "err", sprintf("事务下发失败（%s）：%d 个错误，开始回滚", reason, length(res["errors"])));

	if (type(res["snapshot"]) != "object" || res["snapshot"]["ok"] != true
	    || type(res["snapshot"]["id"]) != "string") {
		sw__push(res["errors"], "回滚跳过：本次事务没有可用快照（下发前数据面保持不变，请人工检查）");

		return res;
	}

	let rb = null;

	try { rb = sw_snap_restore(res["snapshot"]["id"]); } catch (e) { rb = null; }

	if (type(rb) != "object" || sw_bool(rb["ok"]) != true) {
		sw__push(res["errors"], "回滚失败：无法恢复快照 " + res["snapshot"]["id"] +
		                        ((type(rb) == "object" && type(rb["errors"]) == "array")
		                         ? "（" + sw__join(rb["errors"], "; ") + "）" : ""));

		return res;
	}

	res["rolled_back"] = true;

	if (type(rb["warnings"]) == "array") {
		for (let i = 0; i < length(rb["warnings"]); i++)
			sw__push(res["warnings"], "回滚: " + rb["warnings"][i]);
	}

	/* 尽力把这次多下发出来的路由表清掉（回滚后配置里已经没有它们了） */
	try {
		let snap_applied = sw_read_json(res["snapshot"]["dir"] + "/applied.json");
		let cur = sw_read_json(sw_state_dir() + "/applied.json");
		let extras = sw__txn_route_extras(cur, snap_applied);

		if (length(extras) > 0) {
			let c = sw_route_cleanup(extras);

			if (type(c) == "object" && type(c["errors"]) == "array") {
				for (let i = 0; i < length(c["errors"]); i++)
					sw__push(res["warnings"], "回滚时清理多余路由: " + c["errors"][i]);
			}
		}

		/* 尽力把回滚后的规则脚本重新灌回内核（快照里有 ruleset.nft 时） */
		let rb_ruleset = sw__txn_ruleset_path();

		if (sw__txn_is_full(sw__fs_read(rb_ruleset))) {
			let exists = sw__txn_nft_exists();
			let txt = sw__fs_read(rb_ruleset);

			if (exists) {
				let fc = sw__txn_prepare_text(txt, true);

				if (type(fc) == "string" && sw__fs_write(rb_ruleset + ".rb", fc)) {
					if (!sw__exec_quiet("nft -f " + sw__sh_quote(rb_ruleset + ".rb"), 40))
						sw__push(res["warnings"], "回滚后重灌 nft 规则失败（下一次下发会重新生成）");

					sw__exec_quiet("rm -f " + sw__sh_quote(rb_ruleset + ".rb"), 10);
				}
			}
		}
	} catch (e) {
		sw__push(res["warnings"], "回滚收尾异常：" + sw__errstr(e));
	}

	sw_logx("run", "notice", sprintf("已回滚到快照 %s（%s）", res["snapshot"]["id"], reason));

	return res;
}
