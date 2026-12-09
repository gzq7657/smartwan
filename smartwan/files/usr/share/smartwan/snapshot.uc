/*
 * -----------------------------------------------------------------------------
 * smartwan —— 配置与数据面快照 / 回滚（snapshot.uc）
 * -----------------------------------------------------------------------------
 * 契约来源：docs/design-v2.md 第 4 节（snapshot.uc 一行契约）与第 5 节
 * （ubus 方法 snapshots / snapshot / rollback），以及"17 项需求"第 16 项
 * （持久化 / 事务更新 / 回滚）。
 *
 * 快照目录结构（固定，不得随意改动 —— txn.uc、diag.uc、LuCI tools.js 都依赖它）：
 *
 *   /etc/smartwan/snapshots/<unixts>[-reason]/
 *       meta.json       元信息：时间/原因/版本/摘要/文件清单/缺失项
 *       smartwan.uci    /etc/config/smartwan 的副本（**必需**，缺了不允许回滚）
 *       dhcp.uci        /etc/config/dhcp 的副本（含 smartwan_* ipset 段）—— **仅诊断留档**，
 *                       回滚时不整文件写回（决策 D2）：回滚后由 dns.uc 按恢复的配置重建这些段，
 *                       避免冲掉用户期间对 DHCP/DNS 的其它修改
 *       ruleset.nft     本插件最后一次生成/下发的 nft 规则脚本（源文件缺失时用
 *                       `nft list table inet smartwan` 的输出来落档）
 *       applied.json    /var/run/smartwan/applied.json 的副本（路由表号 / ip rule 记录）
 *
 * 导出函数（签名与 design-v2 第 4 节一致；函数名/参数不得改动）：
 *   sw_snap_take(reason)          -> { ok, ts, id, dir, files:[], warnings:[], errors:[] }
 *   sw_snap_list()                -> [ { ts, id, reason, time, size, files:[], ... } ]（新 -> 旧）
 *   sw_snap_latest()              -> 最新快照 id（目录名）或 null
 *   sw_snap_restore(ts)           -> { ok, ts, id, restored:[], warnings:[], errors:[] }
 *   sw_snap_rollback(ts)          -> 同 sw_snap_restore；ts 缺省取"次新"快照（latest-1）
 *   sw_snap_prune(keep)           -> { ok, removed:[], kept, errors:[] }（keep 缺省 10）
 *
 * 附带的辅助导出（供 smartwand / diag.uc 用）：
 *   sw_snap_resolve(target)       -> 把 ubus/CLI 传入的 ts（数字或目录名）解析成目录名
 *   sw_snap_names()               -> 快照 id 数组（旧 -> 新）
 *
 * 设计约束：
 *   1) **先校验后恢复**：restore 先把要写的内容全部读进内存并校验必需文件，
 *      再逐个原子写（同目录 tmp + rename）。任一步校验失败 -> 一个字节都不动。
 *   2) 只操作下面这几个文件：/etc/config/smartwan、/etc/config/dhcp、
 *      /var/run/smartwan/{ruleset.nft,applied.json} 与快照目录本身。
 *      **不碰** nft / ip / 其它插件文件；恢复后的数据面重下发由 txn.uc 负责。
 *   3) 目录 id 只允许 [A-Za-z0-9_-] 且必须以数字开头（sw__snap_valid_id），
 *      任何来自 ubus/CLI 的 ts 都要先过这层校验，杜绝路径穿越。
 *   4) 失败一律返回 { ok:false, errors:[...] } 并写 syslog（tag=smartwan），不抛异常。
 *
 * 载入方式（design.md 6.2）：
 *   由 smartwand 用 include("/usr/share/smartwan/snapshot.uc") 载入，位于 health.uc 之后、
 *   txn.uc 之前。顶层 function 即为全局函数，可直接复用 common.uc 的 sw__* 内部工具
 *   （同一作用域，且它们只做纯 I/O/字符串处理，不涉及数据面）。
 * -----------------------------------------------------------------------------
 */

/* 快照根目录与默认保留份数（design-v2：keep=10） */
let sw__snap_root_path = "/etc/smartwan/snapshots";
let sw__snap_keep_default = 10;

/* 单个快照里出现过的文件名（固定清单：列表/统计/校验都用它，避免遍历目录） */
let sw__snap_files = [ "meta.json", "smartwan.uci", "dhcp.uci", "ruleset.nft", "applied.json" ];

/* 插件版本号候选路径（meta.json 的 version 字段；都读不到就写 null） */
let sw__snap_version_paths = [ "/usr/share/smartwan/VERSION", "/etc/smartwan/version" ];

/* ------------------------------------------------------------------ 基础工具 */

/* 快照根目录 */
function sw__snap_root() {
	return sw__snap_root_path;
}

/* 当前时间（unixts）。time() 不可用时退化为 monotonic，保证目录名仍单调递增 */
function sw__snap_now() {
	let t = null;

	try { t = time(); } catch (e) { t = null; }

	if (type(t) == "int" || type(t) == "double")
		return int(t);

	let m = sw_mono();

	return (m > 0) ? m : 0;
}

/* 秒 -> "2026-12-09 00:16:30"（仅供 meta.json / 列表展示，失败返回空串） */
function sw__snap_time_str(t) {
	try {
		let lt = localtime(t);

		if (type(lt) == "object")
			return sprintf("%04d-%02d-%02d %02d:%02d:%02d",
			               lt.year, lt.mon, lt.mday, lt.hour, lt.min, lt.sec);
	} catch (e) { }

	return "";
}

/* 目录 id 的安全字符集：[A-Za-z0-9_-]，长度 <= 64 */
function sw__snap_safe(s) {
	if (type(s) != "string" || length(s) == 0 || length(s) > 64)
		return false;

	for (let i = 0; i < length(s); i++) {
		let c = substr(s, i, 1);

		if (sw__cs_name[c] || c == "-")
			continue;

		return false;
	}

	return true;
}

/* 合法快照 id：全部安全字符，且首字符是数字（unixts），杜绝 ".." / "/" 等穿越写法 */
function sw__snap_valid_id(id) {
	if (!sw__snap_safe(id))
		return false;

	return sw__is_digits(substr(id, 0, 1));
}

/* 原因 -> 目录名后缀：非 [A-Za-z0-9_-] 字符折叠成 "_"，纯符号的结果用 "snap" 兜底 */
function sw__snap_slug(reason) {
	let s = (type(reason) == "string") ? reason : "";
	let out = "";
	let has_alnum = false;

	for (let i = 0; i < length(s); i++) {
		let c = substr(s, i, 1);

		if (sw__cs_alnum[c]) {
			has_alnum = true;
			out = out + c;
		}
		else if (c == "-" || c == "_") {
			out = out + c;
		}
		else {
			out = out + "_";
		}
	}

	if (!has_alnum)
		return "snap";

	while (length(out) > 0 && substr(out, 0, 1) == "_")
		out = substr(out, 1);

	while (length(out) > 0 && substr(out, length(out) - 1, 1) == "_")
		out = substr(out, 0, length(out) - 1);

	if (length(out) == 0)
		return "snap";

	if (length(out) > 24)
		out = substr(out, 0, 24);

	return out;
}

/* id 里前导数字部分（unixts）；取不到返回 0 */
function sw__snap_ts_of(id) {
	let s = "" + id;
	let digits = "";
	let i = 0;

	while (i < length(s) && sw__cs_digit[substr(s, i, 1)]) {
		digits = digits + substr(s, i, 1);
		i++;
	}

	if (length(digits) == 0)
		return 0;

	return int(digits, 10);
}

/* id 里最后一个 "-" 之后若全是数字，视为同一秒内的序号（0 = 无） */
function sw__snap_seq_of(id) {
	let s = "" + id;
	let idx = -1;

	for (let i = 0; i < length(s); i++) {
		if (substr(s, i, 1) == "-")
			idx = i;
	}

	if (idx < 0 || idx + 1 >= length(s))
		return 0;

	let tail = substr(s, idx + 1);

	if (!sw__is_digits(tail))
		return 0;

	return int(tail, 10);
}

/* id -> 绝对目录 */
function sw__snap_dir(id) {
	return sw__snap_root() + "/" + id;
}

/* 文件/目录是否存在（fs.stat 优先，失败退化为 test -e） */
function sw__snap_exists(path) {
	try {
		let st = sw__fs.stat(path);

		if (type(st) == "object")
			return true;
	} catch (e) { }

	return sw__exec_quiet("test -e " + sw__sh_quote(path), 10);
}

/* 单个文件字节数（取不到返回 0：size 只用于展示与排序参考，不作为校验依据） */
function sw__snap_fsize(path) {
	try {
		let st = sw__fs.stat(path);

		if (type(st) == "object") {
			if (type(st["size"]) == "int")
				return st["size"];

			if (type(st["size"]) == "double")
				return int(st["size"]);
		}
	} catch (e) { }

	return 0;
}

/* 快照目录总占用字节数（固定文件清单求和，避免遍历目录） */
function sw__snap_size(dir) {
	let total = 0;

	for (let i = 0; i < length(sw__snap_files); i++)
		total = total + sw__snap_fsize(dir + "/" + sw__snap_files[i]);

	return total;
}

/* 插件版本（可选信息，读不到就 null） */
function sw__snap_version() {
	for (let i = 0; i < length(sw__snap_version_paths); i++) {
		let txt = sw__fs_read(sw__snap_version_paths[i]);

		if (type(txt) == "string" && length(sw__trim(txt)) > 0)
			return sw__trim(txt);
	}

	return null;
}

/* 统计字符串里某子串出现次数（用于 meta.summary，不追求精确） */
function sw__snap_count(hay, needle) {
	let h = "" + hay;
	let n = "" + needle;
	let cnt = 0;

	if (length(n) == 0 || length(h) < length(n))
		return 0;

	for (let i = 0; i + length(n) <= length(h); i++) {
		if (substr(h, i, length(n)) == n)
			cnt++;
	}

	return cnt;
}

/* ------------------------------------------------------------------ 目录枚举 */

/* 快照 id 列表：过滤非法名（隐藏文件、别的插件残留），按 (ts, 序号) 升序 = 旧 -> 新 */
function sw_snap_names() {
	let out = [];
	let root = sw__snap_root();
	let r = null;

	if (!sw__snap_exists(root))
		return out;

	try { r = sw_run("ls -1 " + sw__sh_quote(root), 15); } catch (e) { r = null; }

	if (type(r) != "object" || r["code"] != 0)
		return out;

	let lines = sw__split((type(r["out"]) == "string") ? r["out"] : "", "\n");

	for (let i = 0; i < length(lines); i++) {
		let n = sw__trim(lines[i]);

		if (length(n) == 0)
			continue;

		if (!sw__snap_valid_id(n))
			continue;

		sw__push(out, n);
	}

	/* 插入排序：先比 ts，再比同秒序号（数量 <= 几十，简单即可） */
	for (let i = 1; i < length(out); i++) {
		let v = out[i];
		let vts = sw__snap_ts_of(v);
		let vseq = sw__snap_seq_of(v);
		let j = i - 1;

		while (j >= 0) {
			let uts = sw__snap_ts_of(out[j]);
			let useq = sw__snap_seq_of(out[j]);
			let greater = (uts > vts) || (uts == vts && useq > vseq);

			if (!greater)
				break;

			out[j + 1] = out[j];
			j--;
		}

		out[j + 1] = v;
	}

	return out;
}

/* ------------------------------------------------------------------ 生成快照 */

/*
 * 快照目录名冲突处理：同一秒内多次快照 -> <ts>-<reason>-2 / -3 ...
 * 返回可用的目录名（不含路径）。
 */
function sw__snap_pick_id(base) {
	let id = base;
	let n = 2;

	while (sw__snap_exists(sw__snap_dir(id))) {
		id = base + "-" + n;
		n++;

		if (n > 99)
			break;
	}

	return id;
}

/* 把 /var/run/smartwan/ruleset.nft 落档；源文件不存在时用当前运行中的表内容兜底 */
function sw__snap_ruleset_text() {
	let txt = sw__fs_read(sw_state_dir() + "/ruleset.nft");

	if (type(txt) == "string" && length(sw__trim(txt)) > 0)
		return { text: txt, source: "ruleset.nft" };

	let r = null;

	try { r = sw_run("nft list table inet smartwan", 20); } catch (e) { r = null; }

	if (type(r) == "object" && r["code"] == 0 && type(r["out"]) == "string"
	    && length(sw__trim(r["out"])) > 0)
		return { text: r["out"], source: "nft-list" };

	return { text: null, source: null };
}

/*
 * sw_snap_take(reason)
 *   生成一份快照。reason 会进目录名后缀与 meta.json 的 reason 字段。
 *   返回 { ok, ts:<int>, id, dir, files:[], warnings:[], errors:[] }
 *   调用方（txn.uc / smartwand）拿到 ts 后应把它记进运行态，用于失败回滚与看门狗。
 */
/* 主机名：ucode 没有 gethostname() 内置函数，改读 /proc 并回退到 hostname 命令 */
function sw__snap_host() {
	let host = null;

	try {
		let text = sw__fs_read("/proc/sys/kernel/hostname");
		if (type(text) == "string")
			host = trim(text);
	}
	catch (e) { host = null; }

	if (type(host) != "string" || length(host) == 0) {
		try {
			let r = sw_run("hostname 2>/dev/null", 3);
			if (type(r) == "object" && int(r["code"]) == 0 && type(r["out"]) == "string")
				host = trim(r["out"]);
		}
		catch (e) { host = null; }
	}

	if (type(host) != "string" || length(host) == 0)
		host = "unknown";

	return host;
}

function sw_snap_take(reason) {
	let res = { ok: false, ts: null, id: null, dir: null, files: [], warnings: [], errors: [] };
	let root = sw__snap_root();

	if (!sw__ensure_dir(root)) {
		sw__push(res["errors"], "无法创建快照根目录 " + root);
		sw_logx("run", "err", "快照失败：无法创建目录 " + root);

		return res;
	}

	/* ---- ① 先读必需文件：读不到就别创建半成品目录 ---- */
	let cfg = sw__fs_read("/etc/config/smartwan");

	if (type(cfg) != "string" || length(sw__trim(cfg)) == 0) {
		sw__push(res["errors"], "读取 /etc/config/smartwan 失败（文件缺失或为空），拒绝生成快照");
		sw_logx("run", "err", "快照失败：/etc/config/smartwan 缺失或为空");

		return res;
	}

	/* ---- ② 目录名 ---- */
	let now = sw__snap_now();
	let slug = sw__snap_slug(reason);
	let base = sprintf("%d", now);

	if (length(slug) > 0)
		base = base + "-" + slug;

	let id = sw__snap_pick_id(base);
	let dir = sw__snap_dir(id);

	if (!sw__ensure_dir(dir)) {
		sw__push(res["errors"], "无法创建快照目录 " + dir);
		sw_logx("run", "err", "快照失败：无法创建 " + dir);

		return res;
	}

	res["id"] = id;
	res["dir"] = dir;
	res["ts"] = sw__snap_ts_of(id);

	/* ---- ③ 逐项落档（除 smartwan.uci 外都可缺，缺了只记 warnings） ---- */
	let items = [
		{ name: "smartwan.uci", text: cfg, required: true },
		{ name: "dhcp.uci", text: sw__fs_read("/etc/config/dhcp"), required: false }
	];

	let ruleset = sw__snap_ruleset_text();

	if (ruleset["text"] != null)
		sw__push(items, { name: "ruleset.nft", text: ruleset["text"], required: false });
	else
		sw__push(res["warnings"], "既没有 " + sw_state_dir() + "/ruleset.nft 也没有运行中的表，ruleset.nft 未落档");

	let applied_txt = sw__fs_read(sw_state_dir() + "/applied.json");

	if (type(applied_txt) == "string" && length(sw__trim(applied_txt)) > 0)
		sw__push(items, { name: "applied.json", text: applied_txt, required: false });
	else
		sw__push(res["warnings"], "applied.json 不存在（尚未下发过路由），已跳过");

	for (let i = 0; i < length(items); i++) {
		let it = items[i];
		let path = dir + "/" + it["name"];

		if (type(it["text"]) != "string" || length(it["text"]) == 0) {
			if (it["required"] == true) {
				sw__push(res["errors"], "必需文件 " + it["name"] + " 内容为空");
			}
			else {
				sw__push(res["warnings"], it["name"] + " 源文件不存在，未落档");
			}

			continue;
		}

		/* 同步写盘（快照不是热路径，宁可简单；写完再看 stat 复核一次大小） */
		if (!sw__fs_write(path, it["text"])) {
			sw__push(res["errors"], "写入快照文件失败：" + path);
			sw_logx("run", "err", "快照失败：写入 " + path);

			continue;
		}

		if (sw__snap_fsize(path) <= 0)
			sw__push(res["warnings"], it["name"] + " 写入后大小为 0");

		sw__push(res["files"], it["name"]);
	}

	if (length(res["errors"]) > 0) {
		/* 必需项失败 -> 清掉半成品目录，避免列表里出现不可回滚的"快照" */
		sw__exec_quiet("rm -rf " + sw__sh_quote(dir), 20);
		sw_logx("run", "err", "快照失败（" + id + "）：已清理半成品目录");

		return res;
	}

	/* ---- ④ meta.json ---- */
	let applied = sw_read_json(sw_state_dir() + "/applied.json");
	let applied_n = 0;

	if (type(applied) == "object" && type(applied["ifaces"]) == "object")
		applied_n = length(sw__keys(applied["ifaces"]));

	let meta = {
		id: id,
		ts: res["ts"],
		time: now,
		time_str: sw__snap_time_str(now),
		reason: (type(reason) == "string" && length(reason) > 0) ? reason : null,
		version: sw__snap_version(),
		host: sw__snap_host(),
		files: res["files"]
	};

	/* missing：清单里没有落档的文件名 */
	let missing = [];

	for (let i = 0; i < length(sw__snap_files); i++) {
		let n = sw__snap_files[i];
		let found = false;

		for (let j = 0; j < length(res["files"]); j++) {
			if (res["files"][j] == n) {
				found = true;
				break;
			}
		}

		if (!found && n != "meta.json")
			sw__push(missing, n);
	}

	meta["missing"] = missing;
	meta["summary"] = {
		ifaces: applied_n,
		policies: sw__snap_count(cfg, "config policy"),
		policy_ifaces: sw__snap_count(cfg, "config interface"),
		ruleset_lines: sw__snap_count((ruleset["text"] == null) ? "" : ruleset["text"], "\n"),
		bytes: sw__snap_size(dir)
	};

	if (!sw_write_json(dir + "/meta.json", meta)) {
		sw__push(res["warnings"], "写入 meta.json 失败（快照内容仍可用，但缺少元信息）");
		sw_logx("run", "warn", "快照 " + id + "：写入 meta.json 失败");
	}
	else {
		sw__push(res["files"], "meta.json");
	}

	res["size"] = sw__snap_size(dir);
	res["ok"] = true;

	sw_logx("run", "notice", sprintf("已生成快照 %s（%d 个文件，%d 字节%s）",
	                         id, length(res["files"]), res["size"],
	                         (length(res["warnings"]) > 0) ? "，" + length(res["warnings"]) + " 项告警" : ""));

	return res;
}

/* ------------------------------------------------------------------ 列表 */

/*
 * sw_snap_list()
 *   返回快照数组，**新 -> 旧**（第一个就是最新）。
 *   每项：{ ts, id, reason, time, time_str, size, files:[], missing:[], version, valid }
 *   valid=false 表示 smartwan.uci 缺失 —— 这种快照不能回滚（UI 应置灰）。
 */
function sw_snap_list() {
	let out = [];
	let names = sw_snap_names();

	for (let i = length(names) - 1; i >= 0; i--) {
		let id = names[i];
		let dir = sw__snap_dir(id);
		let meta = sw_read_json(dir + "/meta.json");
		let m = (type(meta) == "object") ? meta : {};

		let files = [];
		let missing = [];

		for (let j = 0; j < length(sw__snap_files); j++) {
			let n = sw__snap_files[j];

			if (sw__snap_exists(dir + "/" + n))
				sw__push(files, n);
			else
				sw__push(missing, n);
		}

		let reason = (type(m["reason"]) == "string" && length(m["reason"]) > 0) ? m["reason"] : null;
		let entry = {
			ts: sw__snap_ts_of(id),
			id: id,
			reason: reason,
			time: (type(m["time"]) == "int") ? m["time"] : sw__snap_ts_of(id),
			time_str: (type(m["time_str"]) == "string") ? m["time_str"] : sw__snap_time_str(sw__snap_ts_of(id)),
			size: sw__snap_size(dir),
			files: files,
			missing: missing,
			version: (type(m["version"]) == "string") ? m["version"] : null,
			valid: (sw__snap_exists(dir + "/smartwan.uci") == true)
		};

		sw__push(out, entry);
	}

	return out;
}

/* 最新快照 id；没有快照返回 null */
function sw_snap_latest() {
	let names = sw_snap_names();

	if (length(names) == 0)
		return null;

	return names[length(names) - 1];
}

/* ------------------------------------------------------------------ ts 解析 */

/*
 * sw_snap_resolve(target)
 *   target 可以是：数字 unixts（1765000000）、快照目录名（1765000000-manual）。
 *   返回实际目录名；找不到返回 null。**所有外部输入都必须经这里**。
 */
function sw_snap_resolve(target) {
	if (type(target) == "int" || type(target) == "double")
		target = sprintf("%d", int(target));

	if (type(target) != "string")
		return null;

	let t = sw__trim(target);

	if (length(t) == 0)
		return null;

	let names = sw_snap_names();

	/* ① 完整目录名匹配 */
	for (let i = 0; i < length(names); i++) {
		if (names[i] == t)
			return names[i];
	}

	/* ② 纯数字：取该秒内最新的一个（同秒多次快照时 -2 / -3 取最后一个） */
	if (sw__is_digits(t)) {
		let want = int(t, 10);
		let hit = null;

		for (let i = 0; i < length(names); i++) {
			if (sw__snap_ts_of(names[i]) == want)
				hit = names[i];
		}

		return hit;
	}

	return null;
}

/* ------------------------------------------------------------------ 原子写 */

/* 同目录 tmp + rename 原子替换（跨文件系统不会发生：全部写在同一分区） */
function sw__snap_write_atomic(path, text) {
	if (type(path) != "string" || length(path) == 0 || type(text) != "string")
		return false;

	let dir = sw__dirname(path);

	if (!sw__ensure_dir(dir))
		return false;

	let tmp = path + ".snap.tmp";

	if (!sw__fs_write(tmp, text)) {
		sw__exec_quiet("rm -f " + sw__sh_quote(tmp), 10);

		return false;
	}

	if (!sw__fs_rename(tmp, path)) {
		sw__exec_quiet("rm -f " + sw__sh_quote(tmp), 10);

		return false;
	}

	return true;
}

/* ------------------------------------------------------------------ 恢复 */

/*
 * sw_snap_restore(ts)
 *   ts = 数字 unixts 或快照目录名。
 *   流程：解析 id -> 读 meta/各文件到内存 -> 校验必需项 -> 写盘前 uci commit（把
 *   /tmp/.uci 里未提交的增量先落盘，避免被我们覆盖丢数据）-> 逐个原子写 ->
 *   （恢复了 dhcp.uci 时）reload dnsmasq。
 *   校验不通过时**一个字节都不写**，返回 errors。
 *   注意：本函数只恢复文件；nft / ip 的重下发由调用方（txn.uc / smartwand）随后执行。
 */
function sw_snap_restore(ts) {
	let res = { ok: false, ts: null, id: null, restored: [], warnings: [], errors: [] };

	let id = sw_snap_resolve(ts);

	if (id == null) {
		sw__push(res["errors"], "快照不存在或 id 非法：" + ((type(ts) == "string") ? ts : "" + ts));
		sw_logx("run", "err", "回滚失败：找不到快照 " + ((type(ts) == "string") ? ts : "" + ts));

		return res;
	}

	res["id"] = id;
	res["ts"] = sw__snap_ts_of(id);

	let dir = sw__snap_dir(id);

	if (!sw__snap_exists(dir)) {
		sw__push(res["errors"], "快照目录不存在：" + dir);

		return res;
	}

	/* ---- ① 一次性读进内存（恢复途中源文件被 prune 掉也不会写一半） ---- */
	/* 注意（决策 D2）：**不整文件恢复** /etc/config/dhcp。
	   快照里的 dhcp.uci 只作诊断留档；其中属于本插件的 smartwan_* ipset 段是派生状态，
	   回滚后由 dns.uc 的 sw_dns_sync() 按恢复后的配置重新生成 —— 这样不会冲掉用户
	   在此期间对 DHCP/DNS 的其它修改。 */
	let want = [
		{ name: "smartwan.uci", dest: "/etc/config/smartwan", required: true },
		{ name: "ruleset.nft", dest: sw_state_dir() + "/ruleset.nft", required: false },
		{ name: "applied.json", dest: sw_state_dir() + "/applied.json", required: false }
	];

	let bufs = {};
	let missing_required = [];

	for (let i = 0; i < length(want); i++) {
		let w = want[i];
		let txt = sw__fs_read(dir + "/" + w["name"]);

		if (type(txt) != "string" || length(txt) == 0) {
			if (w["required"] == true)
				sw__push(missing_required, w["name"]);
			else
				sw__push(res["warnings"], "快照里没有 " + w["name"] + "，跳过该项");

			continue;
		}

		bufs[w["name"]] = txt;
	}

	/* ---- ② 校验：必需项齐全，且 smartwan.uci 看起来是 uci 文件 ---- */
	if (length(missing_required) > 0) {
		sw__push(res["errors"], "快照不完整，缺少必需文件：" + sw__join(missing_required, ", "));
		sw_logx("run", "err", "回滚失败：快照 " + id + " 缺少 " + sw__join(missing_required, ", "));

		return res;
	}

	if (sw__index_of(bufs["smartwan.uci"], "config") < 0) {
		sw__push(res["errors"], "快照里的 smartwan.uci 内容异常（没有任何 config 段），拒绝恢复");
		sw_logx("run", "err", "回滚失败：快照 " + id + " 的 smartwan.uci 内容异常");

		return res;
	}

	/* dhcp.uci 只作留档，不参与恢复（决策 D2），这里不做内容校验 */

	/* ---- ③ 写入前先把 /tmp/.uci 的未提交增量落盘（尽力而为，失败只记日志） ---- */
	sw__exec_quiet("uci commit smartwan", 15);

	/* ---- ④ 逐个原子写 ---- */
	for (let i = 0; i < length(want); i++) {
		let w = want[i];
		let txt = bufs[w["name"]];

		if (type(txt) != "string" || length(txt) == 0)
			continue;

		if (!sw__snap_write_atomic(w["dest"], txt)) {
			sw__push(res["errors"], "写入失败：" + w["dest"]);
			sw_logx("run", "err", "回滚失败：无法写入 " + w["dest"]);

			/* 已经写成功的项无法自动撤销（备份内容已在 bufs 里，调用方可重试） */
			break;
		}

		sw__push(res["restored"], w["dest"]);
	}

	if (length(res["errors"]) > 0)
		return res;

	/* ---- ⑤ 派生状态重算：smartwan_* ipset 段由 dns.uc 按新配置重新生成 ---- */
	if (sw__index_of(bufs["smartwan.uci"], "config") >= 0) {
		let synced = false;

		if (type(sw_dns_sync) == "function") {
			try {
				let m = (type(sw_model_load) == "function") ? sw_model_load() : null;

				if (m != null) {
					let r = sw_dns_sync(m);

					synced = (type(r) == "object") ? (r["ok"] != false) : true;
				}
			}
			catch (e) {
				synced = false;
				sw__push(res["warnings"], "回滚后重建 dnsmasq nftset 段失败：" + "" + e);
			}
		}

		if (!synced)
			sw__push(res["warnings"], "未能重建 dnsmasq nftset 段（dns.uc 不可用或失败），域名分流可能暂时失效");

		if (!sw__exec_quiet("/etc/init.d/dnsmasq reload", 40) && synced)
			sw__push(res["warnings"], "dnsmasq reload 失败，nftset 段可能未生效");
	}

	res["ok"] = true;

	sw_logx("run", "notice", sprintf("已回滚到快照 %s（恢复 %d 个文件）", id, length(res["restored"])));

	return res;
}

/*
 * sw_snap_rollback(ts)
 *   ts 缺省时按 design-v2 第 5 节取"latest-1"（次新那一份）：
 *     快照是"每次下发之前"拍的，所以
 *       latest   = 最近一次下发**之前**的状态（= 撤销最近一次下发想回到的状态）
 *       latest-1 = 再往前一次下发之前的状态（契约给的默认值，更保守）
 *   只有一份快照时就用那一份。
 *   想精确回滚到"最近一次下发之前"，请显式传 ts（CLI: smartwan rollback <id>）。
 */
function sw_snap_rollback(ts) {
	let target = ts;

	if (target == null || (type(target) == "string" && length(sw__trim(target)) == 0)) {
		let names = sw_snap_names();

		if (length(names) == 0) {
			sw_logx("run", "err", "回滚失败：没有任何快照");

			return { ok: false, ts: null, id: null, restored: [], warnings: [],
			         errors: [ "没有任何快照可回滚（先执行一次下发或手动创建快照）" ] };
		}

		target = (length(names) >= 2) ? names[length(names) - 2] : names[length(names) - 1];
	}

	let res = sw_snap_restore(target);

	if (type(res) != "object")
		res = { ok: false, ts: null, id: null, restored: [], warnings: [],
		        errors: [ "回滚失败：回滚实现返回异常值" ] };

	return res;
}

/* ------------------------------------------------------------------ 清理 */

/*
 * sw_snap_prune(keep)
 *   只保留最近 keep 份（缺省 10），返回 { ok, removed:[], kept, errors:[] }。
 *   删除前逐个复核目录名合法性，绝不执行未校验的 rm -rf。
 */
function sw_snap_prune(keep) {
	let res = { ok: true, removed: [], kept: 0, errors: [] };
	let k = sw__snap_keep_default;

	if (type(keep) == "int" || type(keep) == "double") {
		let v = int(keep);

		if (v >= 1 && v <= 500)
			k = v;
	}

	let names = sw_snap_names();

	if (length(names) <= k) {
		res["kept"] = length(names);
		return res;
	}

	let drop = length(names) - k;

	for (let i = 0; i < drop; i++) {
		let id = names[i];

		if (!sw__snap_valid_id(id)) {
			sw__push(res["errors"], "跳过非法快照目录名：" + id);
			continue;
		}

		if (sw__exec_quiet("rm -rf " + sw__sh_quote(sw__snap_dir(id)), 30))
			sw__push(res["removed"], id);
		else
			sw__push(res["errors"], "删除快照失败：" + id);
	}

	res["kept"] = length(names) - length(res["removed"]);

	if (length(res["removed"]) > 0)
		sw_logx("run", "notice", sprintf("已清理 %d 份旧快照（保留最近 %d 份）", length(res["removed"]), k));

	if (length(res["errors"]) > 0)
		res["ok"] = false;

	return res;
}
