/*
 * -----------------------------------------------------------------------------
 * smartwan —— GEO 引擎（geo.uc）
 * -----------------------------------------------------------------------------
 * 用途：
 *   GEO 库的“运行时门面”：把 /usr/share/smartwan/data/ 下的数据集（由
 *   /usr/sbin/smartwan-geo 更新、smartwan-cidr 生成）暴露给数据面与控制面：
 *     - 运营商识别        ：按线路公网 IP 在 isp_telecom/unicom/mobile/cernet
 *                           库中查询（顺序 telecom→unicom→mobile→cernet）
 *     - GEO 集合声明/包含  ：给 nft.uc 提供集合名、元素文件、include 行
 *     - 国内直连分流规则    ：cn_direct=1 时生成 design-v2 3.4 的内置规则文本
 *     - 更新决策          ：sw_geo_update_needed() 供 smartwand 定时器判断
 *     - 状态汇总          ：sw_geo_status() 供 ubus geo_status / LuCI / diag
 *
 * 导出函数（契约见 docs/design-v2.md 第 4 节，函数名与签名不得改动）：
 *   sw_geo_status()                  -> {
 *       enabled, auto_update, update_interval, cn_direct, cn_target,
 *       cn_fallback_target, last_update, dir, updated_ts,
 *       sets: { "<集合名>": { count, updated, updated_ts, exists, file, family, bytes } },
 *       list: [ "<集合名>"... ], missing: [ "<集合名>"... ], sources: int, errors: [ ... ]
 *     }
 *   sw_geo_operator(model, ip)       -> "telecom"|"unicom"|"mobile"|"cernet"|"other"|null
 *                                       （null = geo 禁用 / IP 非法 / 库缺失 / 查询失败）
 *   sw_geo_sets(model)               -> [
 *       { name, family, type, rel, file, exists, count, updated, updated_ts, bytes }, ...
 *     ]  （geo.enabled=0 时返回空数组；数组顺序 = 每个数据源先 v4 后 v6）
 *   sw_geo_update_needed()           -> bool
 *   （注意：分流规则的唯一来源是 model.uc 的 sw_model_geo_split() + nft.uc 的生成器，
 *     本文件只负责「数据/集合/运营商识别」，不产出 nft 规则，避免双实现分叉。）
 *
 * 集合名映射（与 /usr/sbin/smartwan-geo 保持一致，务必同步修改）：
 *   源名 cn                           -> cn_v4 / cn_v6
 *   源名 telecom|unicom|mobile|cernet  -> isp_<源名>_v4 / isp_<源名>_v6
 *   其他源名 <name>                   -> <name>_v4 / <name>_v6
 *
 * 载入方式：
 *   smartwand 用 include("/usr/share/smartwan/geo.uc") 载入（顺序：common →
 *   model → geo → route → nft → ...）。本文件**不** include / import 任何
 *   smartwan 模块，顶层 function 即全局函数；内部实现一律 sw__geo_* 前缀。
 *
 * 依赖：
 *   require("fs")   读 sets.json / .nft 头部、判断元素文件是否存在（ucode-mod-fs）
 *   require("uci")  读 config geo（ucode-mod-uci）；缺失时全部退回内置默认值
 *   common.uc       的 sw_log / sw_run / sw_read_json / sw_hex / sw_hexstr
 *   /usr/sbin/smartwan-cidr  查询（match 子命令；失败时回退 check）
 * -----------------------------------------------------------------------------
 */

let sw__geo_fs = null;
let sw__geo_uci = null;

try { sw__geo_fs = require("fs"); } catch (e) { sw__geo_fs = null; }
try { sw__geo_uci = require("uci"); } catch (e) { sw__geo_uci = null; }

const SW__GEO_DATA_DIR = "/usr/share/smartwan/data";
const SW__GEO_MANIFEST = "sets.json";
const SW__GEO_CIDR_BIN = "/usr/sbin/smartwan-cidr";
const SW__GEO_OPERATORS = ["telecom", "unicom", "mobile", "cernet"];

/* design-v2 2.4 的 5 条默认数据源（uci 里没配 source 时使用） */
const SW__GEO_DEFAULT_SOURCES = [
	"cn:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china46.txt",
	"telecom:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/chinanet46.txt",
	"unicom:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/unicom46.txt",
	"mobile:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/cmcc46.txt",
	"cernet:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/cernet46.txt"
];

/* 运营商识别结果缓存：key = "v4:1.2.3.4"，随数据集版本自动失效 */
let sw__geo_op_cache = {};
let sw__geo_op_stamp = "\u0000";

/* ------------------------------------------------------------------ 字符串工具 */

function sw__geo_in(hay, ch)
{
	let h = sw__geo_str(hay, "");

	for (let i = 0; i < length(h); i++)
		if (substr(h, i, 1) == ch)
			return true;

	return false;
}

function sw__geo_index(hay, needle)
{
	let h = sw__geo_str(hay, "");
	let n = sw__geo_str(needle, "");
	let hl = length(h);
	let nl = length(n);

	if (nl == 0)
		return 0;

	for (let i = 0; i + nl <= hl; i++)
		if (substr(h, i, nl) == n)
			return i;

	return -1;
}

function sw__geo_split(s, sep)
{
	let str = sw__geo_str(s, "");
	let sp = sw__geo_str(sep, "");
	let out = [];
	let cur = "";

	if (length(sp) == 0) {
		out[0] = str;
		return out;
	}

	for (let i = 0; i < length(str); i++) {
		if (substr(str, i, length(sp)) == sp) {
			out[length(out)] = cur;
			cur = "";
			i = i + length(sp) - 1;
		}
		else {
			cur = cur + substr(str, i, 1);
		}
	}

	out[length(out)] = cur;

	return out;
}

function sw__geo_trim(s)
{
	if (type(s) != "string")
		return "";

	let ws = " \t\r\n";
	let b = 0;
	let e = length(s);

	while (b < e && sw__geo_in(ws, substr(s, b, 1)))
		b++;

	while (e > b && sw__geo_in(ws, substr(s, e - 1, 1)))
		e--;

	return substr(s, b, e - b);
}

function sw__geo_lower(s)
{
	let str = sw__geo_str(s, "");
	let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
	let lower = "abcdefghijklmnopqrstuvwxyz";
	let out = "";

	for (let i = 0; i < length(str); i++) {
		let c = substr(str, i, 1);
		let p = sw__geo_index(upper, c);

		out = out + ((p < 0) ? c : substr(lower, p, 1));
	}

	return out;
}

function sw__geo_is_digits(s)
{
	let v = sw__geo_str(s, "");

	if (length(v) == 0)
		return false;

	for (let i = 0; i < length(v); i++) {
		let c = substr(v, i, 1);

		if (c < "0" || c > "9")
			return false;
	}

	return true;
}

function sw__geo_is_name(s)
{
	let v = sw__geo_str(s, "");

	if (length(v) == 0 || length(v) > 32)
		return false;

	for (let i = 0; i < length(v); i++) {
		let c = substr(v, i, 1);

		if ((c >= "a" && c <= "z") || (c >= "0" && c <= "9") || c == "_")
			continue;

		return false;
	}

	return true;
}

/* shell 单引号转义（拼 smartwan-cidr 命令行用，防注入） */
function sw__geo_shq(s)
{
	let str = sw__geo_str(s, "");
	let out = "'";

	for (let i = 0; i < length(str); i++) {
		let c = substr(str, i, 1);

		if (c == "'")
			out = out + "'\\''";
		else
			out = out + c;
	}

	return out + "'";
}

/* ------------------------------------------------------------------ 类型转换 */

function sw__geo_str(v, dflt)
{
	if (type(v) == "string")
		return v;

	if (type(v) == "int" || type(v) == "double")
		return "" + v;

	if (type(v) == "bool")
		return v ? "1" : "0";

	if (type(v) == "array")
		return (length(v) > 0) ? sw__geo_str(v[0], dflt) : dflt;

	return dflt;
}

function sw__geo_int(v, dflt)
{
	if (type(v) == "int")
		return v;

	if (type(v) == "double")
		return int(v);

	if (type(v) == "string") {
		let t = sw__geo_trim(v);

		if (sw__geo_is_digits(t))
			return int(t, 10);
	}

	return dflt;
}

function sw__geo_bool(v, dflt)
{
	if (type(v) == "bool")
		return v;

	if (type(v) == "int")
		return v != 0;

	if (type(v) != "string")
		return dflt;

	let s = sw__geo_lower(sw__geo_trim(v));

	if (s == "1" || s == "true" || s == "yes" || s == "on" || s == "enabled")
		return true;

	if (s == "0" || s == "false" || s == "no" || s == "off" || s == "disabled")
		return false;

	return dflt;
}

function sw__geo_str_list(v)
{
	let out = [];

	if (type(v) == "array") {
		for (let i = 0; i < length(v); i++) {
			let s = sw__geo_trim(sw__geo_str(v[i], ""));

			if (length(s) > 0)
				out[length(out)] = s;
		}

		return out;
	}

	if (type(v) == "string") {
		let s = sw__geo_trim(v);

		if (length(s) > 0)
			out[0] = s;
	}

	return out;
}

/* ------------------------------------------------------------------ 配置 */

function sw__geo_set_base(name)
{
	let n = sw__geo_lower(sw__geo_str(name, ""));

	if (n == "cn")
		return "cn";

	if (n == "telecom" || n == "unicom" || n == "mobile" || n == "cernet")
		return "isp_" + n;

	return n;
}

/* 读 uci config geo（段名任意，类型必须是 geo）；失败返回 null */
function sw__geo_uci_section()
{
	if (sw__geo_uci == null)
		return null;

	let cursor = null;

	try { cursor = sw__geo_uci.cursor(); } catch (e) { cursor = null; }

	if (cursor == null)
		return null;

	let sec = null;

	try { sec = cursor.get_all("smartwan", "geo"); } catch (e) { sec = null; }

	if (type(sec) == "object")
		return sec;

	/* 段名不是 'geo' 时按类型找第一个 geo 段 */
	let found = null;

	try {
		cursor.foreach("smartwan", "geo", function (s) {
			if (found != null || type(s) != "object")
				return;

			let nm = s[".name"];

			if (type(nm) == "string") {
				let o = null;

				try { o = cursor.get_all("smartwan", nm); } catch (e) { o = null; }

				if (type(o) == "object") {
					found = o;
					return;
				}
			}

			found = s;
		});
	}
	catch (e) {
		/* 忽略：按默认值继续 */
	}

	return (type(found) == "object") ? found : null;
}

/*
 * sw__geo_conf(model)
 *   读取 config geo 并填好默认值。
 *   - uci 是权威来源；
 *   - 若传入的 model 里已有归一化的 model.geo（model.uc 产出），用它覆盖同名字段，
 *     保证本文件的判断与 nft.uc 实际生成的规则一致；
 *   - 两者都不可用时退回 design-v2 2.4 的内置默认值。
 */
function sw__geo_conf(model)
{
	let c = {
		enabled: true,
		auto_update: true,
		daily_time: "04:00",
		cn_direct: false,
		cn_target: "main",
		cn_fallback_target: "balance",
		cn_fallback_target6: "balance",
		last_update: "",
		source: [],
		errors: []
	};

	let sec = sw__geo_uci_section();

	/*
	 * model.geo 是 model.uc 归一化后的结果（其中 cn_target / cn_fallback_target
	 * 已按线路表校验过）。有就优先用它的值，缺项再由 uci 原值补齐——两者同源，
	 * 取 model 版本能保证本文件的判断与 nft.uc 实际生成的规则完全一致。
	 */
	if (type(model) == "object" && type(model["geo"]) == "object") {
		let mg = model["geo"];
		let merged = {};

		if (type(sec) == "object") {
			let sk = keys(sec);

			for (let i = 0; i < length(sk); i++)
				merged[sk[i]] = sec[sk[i]];
		}

		let mk = keys(mg);

		for (let i = 0; i < length(mk); i++)
			merged[mk[i]] = mg[mk[i]];

		sec = merged;
	}

	if (type(sec) != "object") {
		c["errors"][length(c["errors"])] = "无法读取 /etc/config/smartwan 的 config geo（uci 不可用或段缺失），使用内置默认值";
		sw_logx("geo", "warn", c["errors"][0]);
	}
	else {
		c["enabled"] = sw__geo_bool(sec["enabled"], c["enabled"]);
		c["auto_update"] = sw__geo_bool(sec["auto_update"], c["auto_update"]);

		c["daily_time"] = sw__geo_trim(sw__geo_str(sec["daily_time"], c["daily_time"]));
		c["cn_direct"] = sw__geo_bool(sec["cn_direct"], c["cn_direct"]);

		let t = sw__geo_trim(sw__geo_str(sec["cn_target"], ""));

		if (length(t) > 0)
			c["cn_target"] = sw__geo_lower(t);

		let ft = sw__geo_trim(sw__geo_str(sec["cn_fallback_target"], ""));

		if (length(ft) > 0)
			c["cn_fallback_target"] = sw__geo_lower(ft);

		let ft6 = sw__geo_trim(sw__geo_str(sec["cn_fallback_target6"], ""));

		if (length(ft6) > 0)
			c["cn_fallback_target6"] = sw__geo_lower(ft6);

		let lu = sw__geo_trim(sw__geo_str(sec["last_update"], ""));

		if (length(lu) > 0)
			c["last_update"] = lu;

		c["source"] = sw__geo_str_list(sec["source"]);
	}

	if (length(c["source"]) == 0)
		c["source"] = sw__geo_str_list(SW__GEO_DEFAULT_SOURCES);

	return c;
}

/* 解析 "名字:类型:URL"（URL 里的 ':' 不影响：只切前两个） */
function sw__geo_parse_source(entry)
{
	let s = sw__geo_trim(entry);

	if (length(s) == 0)
		return null;

	let i1 = sw__geo_index(s, ":");

	if (i1 < 0)
		return null;

	let name = sw__geo_lower(sw__geo_trim(substr(s, 0, i1)));
	let rest = substr(s, i1 + 1, length(s) - i1 - 1);
	let i2 = sw__geo_index(rest, ":");

	if (i2 < 0)
		return null;

	let stype = sw__geo_lower(sw__geo_trim(substr(rest, 0, i2)));
	let url = sw__geo_trim(substr(rest, i2 + 1, length(rest) - i2 - 1));

	if (length(url) == 0 || !sw__geo_is_name(name))
		return null;

	if (stype != "cidr" && stype != "apnic")
		return null;

	return {
		name: name,
		type: stype,
		url: url,
		base: sw__geo_set_base(name)
	};
}

function sw__geo_sources(conf)
{
	let out = [];
	let raw = (type(conf) == "object" && type(conf["source"]) == "array") ? conf["source"] : [];

	for (let i = 0; i < length(raw); i++) {
		let p = sw__geo_parse_source(raw[i]);

		if (p == null) {
			sw_logx("geo", "warn", "config geo 的 source 条目非法（应为 名字:类型:URL），已忽略：" + sw__geo_str(raw[i], "?"));
			continue;
		}

		let dup = false;

		for (let j = 0; j < length(out); j++)
			if (out[j]["name"] == p["name"])
				dup = true;

		if (dup) {
			sw_logx("geo", "warn", "config geo 的 source 名字重复，已忽略后一项：" + p["name"]);
			continue;
		}

		out[length(out)] = p;
	}

	if (length(out) == 0) {
		let defs = sw__geo_str_list(SW__GEO_DEFAULT_SOURCES);

		for (let i = 0; i < length(defs); i++) {
			let p = sw__geo_parse_source(defs[i]);

			if (p != null)
				out[length(out)] = p;
		}
	}

	return out;
}

/* ------------------------------------------------------------------ 数据集元信息 */

function sw__geo_exists(path)
{
	if (sw__geo_fs == null)
		return false;

	let st = null;

	try { st = sw__geo_fs.stat(path); } catch (e) { st = null; }

	if (type(st) != "object")
		return false;

	let t = st["type"];

	if (type(t) == "string" && t != "file")
		return false;

	return true;
}

/*
 * 没有 sets.json 时的兜底：数 .nft 元素文件里的元素个数
 * （每个 `add element ... { a, b, c }` 块的元素数 = 逗号数 + 1）。
 * 只在降级路径使用，代价是整文件读取。
 */
function sw__geo_count_elements(path)
{
	if (sw__geo_fs == null)
		return null;

	let f = null;
	let data = null;

	try {
		f = sw__geo_fs.open(path, "r");

		if (f == null)
			return null;

		data = f.read("all");
		f.close();
	}
	catch (e) {
		if (f != null) {
			try { f.close(); } catch (e2) { }
		}

		return null;
	}

	if (type(data) != "string")
		return null;

	let total = 0;
	let inbrace = false;
	let commas = 0;
	let seen = false;

	for (let i = 0; i < length(data); i++) {
		let c = substr(data, i, 1);

		if (c == "{") {
			inbrace = true;
			commas = 0;
			seen = true;
		}
		else if (c == "}") {
			if (inbrace)
				total += commas + 1;

			inbrace = false;
			commas = 0;
		}
		else if (inbrace && c == ",") {
			commas++;
		}
	}

	return seen ? total : null;
}

/* Howard Hinnant 的 days_from_civil：公历 -> 1970-01-01 起的天数 */
function sw__geo_days_from_civil(y, m, d)
{
	let yy = (m <= 2) ? (y - 1) : y;
	let era = int(yy / 400);
	let yoe = yy - era * 400;
	let mp = (m + 9) % 12;
	let doy = int((153 * mp + 2) / 5) + d - 1;
	let doe = yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy;

	return era * 146097 + doe - 719468;
}

/* "2026-12-09T00:00:00Z" -> epoch 秒；解析失败返回 null */
function sw__geo_iso_to_ts(s)
{
	let v = sw__geo_trim(sw__geo_str(s, ""));

	if (length(v) < 19)
		return null;

	let y = sw__geo_int(substr(v, 0, 4), null);
	let mo = sw__geo_int(substr(v, 5, 2), null);
	let d = sw__geo_int(substr(v, 8, 2), null);
	let hh = sw__geo_int(substr(v, 11, 2), null);
	let mm = sw__geo_int(substr(v, 14, 2), null);
	let ss = sw__geo_int(substr(v, 17, 2), null);

	if (y == null || mo == null || d == null || hh == null || mm == null || ss == null)
		return null;

	if (y < 1970 || y > 2200)
		return null;

	if (mo < 1 || mo > 12 || d < 1 || d > 31)
		return null;

	if (hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 60)
		return null;

	return sw__geo_days_from_civil(y, mo, d) * 86400 + hh * 3600 + mm * 60 + ss;
}

/* 读 sets.json（smartwan-geo 成功更新时写入）；不存在返回 null */
function sw__geo_manifest()
{
	let obj = sw_read_json(SW__GEO_DATA_DIR + "/" + SW__GEO_MANIFEST);

	if (type(obj) != "object" || type(obj["sets"]) != "object")
		return null;

	return obj;
}

function sw__geo_set_info(name, family)
{
	let rel = name + ".nft";
	let path = SW__GEO_DATA_DIR + "/" + rel;
	let info = {
		name: name,
		family: family,
		type: (family == 4) ? "ipv4_addr" : "ipv6_addr",
		rel: rel,
		file: path,
		exists: false,
		count: null,
		updated: "",
		updated_ts: null,
		bytes: null
	};

	let man = sw__geo_manifest();

	if (type(man) == "object") {
		let e = man["sets"][name];

		if (type(e) == "object") {
			info["exists"] = sw__geo_exists(path);
			info["count"] = sw__geo_int(e["elements"], null);
			info["bytes"] = sw__geo_int(e["bytes"], null);
			info["updated"] = sw__geo_trim(sw__geo_str(man["updated"], ""));
			info["updated_ts"] = sw__geo_int(man["updated_ts"], null);

			if (info["updated_ts"] == null)
				info["updated_ts"] = sw__geo_iso_to_ts(info["updated"]);

			return info;
		}
	}

	/* 没有 sets.json（例如离线手工导入）：退化为“文件存在 + 现数元素个数” */
	if (sw__geo_exists(path)) {
		info["exists"] = true;
		info["count"] = sw__geo_count_elements(path);
	}

	return info;
}

function sw__geo_expected(conf)
{
	let srcs = sw__geo_sources(conf);
	let out = [];

	for (let i = 0; i < length(srcs); i++) {
		let base = srcs[i]["base"];

		out[length(out)] = sw__geo_set_info(base + "_v4", 4);
		out[length(out)] = sw__geo_set_info(base + "_v6", 6);
	}

	return out;
}

/* ------------------------------------------------------------------ smartwan-cidr 查询 */

function sw__geo_first_int(text)
{
	let lines = sw__geo_split(sw__geo_str(text, ""), "\n");

	for (let i = 0; i < length(lines); i++) {
		let t = sw__geo_trim(lines[i]);

		if (length(t) == 0)
			continue;

		let neg = false;
		let body = t;

		if (substr(t, 0, 1) == "-") {
			neg = true;
			body = substr(t, 1, length(t) - 1);
		}

		if (!sw__geo_is_digits(body))
			continue;

		let n = int(body, 10);

		return neg ? -n : n;
	}

	return null;
}

/*
 * 一次查询多个库：返回第一个命中的库序号（0 起），都不命中返回 -1，
 * 查询失败（binary 缺失/参数不支持）返回 null。
 */
function sw__geo_cidr_match(paths, ip)
{
	let cmd = SW__GEO_CIDR_BIN + " match";

	for (let i = 0; i < length(paths); i++)
		cmd = cmd + " --db " + sw__geo_shq(paths[i]);

	cmd = cmd + " --ip " + sw__geo_shq(ip);

	let r = sw_run(cmd, 30);

	if (type(r) == "object" && r["code"] == 0) {
		let n = sw__geo_first_int(r["out"]);

		if (n != null)
			return n;
	}

	/* 回退：老版本 smartwan-cidr 没有 match 子命令，逐个 check */
	let any = false;

	for (let i = 0; i < length(paths); i++) {
		let r2 = sw_run(SW__GEO_CIDR_BIN + " check --db " + sw__geo_shq(paths[i])
		                + " --ip " + sw__geo_shq(ip), 30);

		if (type(r2) != "object" || r2["code"] != 0) {
			any = true;
			continue;
		}

		if (sw__geo_first_int(r2["out"]) == 1)
			return i;
	}

	if (any)
		sw_logx("geo", "warn", "smartwan-cidr 查询失败（" + SW__GEO_CIDR_BIN + "），运营商识别降级");

	return any ? null : -1;
}

/* 数据集版本变化后清空运营商缓存 */
function sw__geo_op_cache_check()
{
	let man = sw__geo_manifest();
	let stamp = (type(man) == "object") ? sw__geo_trim(sw__geo_str(man["updated"], "")) : "";

	if (stamp != sw__geo_op_stamp) {
		sw__geo_op_stamp = stamp;
		sw__geo_op_cache = {};
	}
}

/* ------------------------------------------------------------------ 导出：状态 */

function sw_geo_status()
{
	let conf = sw__geo_conf(null);
	let res = {
		enabled: conf["enabled"],
		auto_update: conf["auto_update"],
		daily_time: conf["daily_time"],
		cn_direct: conf["cn_direct"],
		cn_target: conf["cn_target"],
		cn_fallback_target: conf["cn_fallback_target"],
		cn_fallback_target6: conf["cn_fallback_target6"],
		last_update: conf["last_update"],
		dir: SW__GEO_DATA_DIR,
		updated_ts: null,
		sets: {},
		list: [],
		missing: [],
		sources: 0,
		errors: type(conf["errors"]) == "array" ? conf["errors"] : []
	};

	let man = sw__geo_manifest();

	if (type(man) == "object") {
		res["updated_ts"] = sw__geo_int(man["updated_ts"], null);

		if (length(res["last_update"]) == 0)
			res["last_update"] = sw__geo_trim(sw__geo_str(man["updated"], ""));
	}
	else {
		res["errors"][length(res["errors"])] =
			"缺少 " + SW__GEO_DATA_DIR + "/" + SW__GEO_MANIFEST + "（尚未执行 smartwan-geo 更新？）";
	}

	let sets = sw__geo_expected(conf);

	for (let i = 0; i < length(sets); i++) {
		let s = sets[i];

		res["sets"][s["name"]] = {
			count: s["count"],
			updated: s["updated"],
			updated_ts: s["updated_ts"],
			exists: s["exists"],
			file: s["file"],
			family: s["family"],
			bytes: s["bytes"]
		};

		res["list"][length(res["list"])] = s["name"];

		if (!s["exists"])
			res["missing"][length(res["missing"])] = s["name"];
	}

	res["sources"] = length(sw__geo_sources(conf));

	if (!res["enabled"])
		res["errors"][length(res["errors"])] = "GEO 库已禁用（config geo enabled=0）";
	else if (length(res["missing"]) > 0)
		res["errors"][length(res["errors"])] =
			"缺少集合数据：" + sw__geo_str(res["missing"][0], "?");

	return res;
}

/* ------------------------------------------------------------------ 导出：集合列表 */

function sw_geo_sets(model)
{
	let conf = sw__geo_conf(model);

	if (!conf["enabled"])
		return [];

	return sw__geo_expected(conf);
}

/* ------------------------------------------------------------------ 导出：运营商识别 */

function sw_geo_operator(model, ip)
{
	let conf = sw__geo_conf(model);

	if (!conf["enabled"])
		return null;

	let addr = sw__geo_trim(sw__geo_str(ip, ""));

	if (length(addr) == 0)
		return null;

	/* 允许传入带前缀的地址：只看网络起始地址 */
	let slash = sw__geo_index(addr, "/");

	if (slash >= 0)
		addr = substr(addr, 0, slash);

	addr = sw__geo_trim(addr);

	let fam = (sw__geo_index(addr, ":") >= 0) ? 6 : 4;

	if (length(addr) == 0 || length(addr) > 45)
		return null;

	sw__geo_op_cache_check();

	let key = "v" + fam + ":" + addr;

	if (sw__geo_op_cache[key] != null)
		return sw__geo_op_cache[key];

	let paths = [];
	let names = [];

	for (let i = 0; i < length(SW__GEO_OPERATORS); i++) {
		let op = SW__GEO_OPERATORS[i];
		let sname = "isp_" + op + "_v" + fam;
		let path = SW__GEO_DATA_DIR + "/" + sname + ".nft";

		if (!sw__geo_exists(path))
			continue;

		paths[length(paths)] = path;
		names[length(names)] = op;
	}

	if (length(paths) == 0) {
		sw__geo_op_cache[key] = null;
		return null;
	}

	let hit = sw__geo_cidr_match(paths, addr);

	/* null = 查询本身失败（smartwan-cidr 缺失/报错）；-1 = 查询成功但不在任何库里 */
	if (hit == null) {
		sw__geo_op_cache[key] = null;
		return null;
	}

	/*
	 * 不在任何运营商库里时返回 null（未识别），**不要**伪造 "other"：
	 * 以前这里把 -1 映射成 "other"，于是 CGNAT/私网地址（运营商库里当然没有）
	 * 被当成「运营商=其他」，看起来像识别错了。
	 * 真正的 "other" 语义是「在国内库里、但不属于四大运营商」，由用户在 UI 手动指定。
	 */
	if (hit < 0 || hit >= length(names)) {
		sw__geo_op_cache[key] = null;
		return null;
	}

	let out = names[hit];

	sw__geo_op_cache[key] = out;

	return out;
}

/* ------------------------------------------------------------------ 导出：是否需要更新 */

function sw_geo_update_needed()
{
	let conf = sw__geo_conf(null);

	if (!conf["enabled"] || !conf["auto_update"])
		return false;

	let st = sw_geo_status();

	if (type(st["missing"]) == "array" && length(st["missing"]) > 0)
		return true;

	let ts = null;

	if (type(st["updated_ts"]) == "int")
		ts = st["updated_ts"];
	else if (type(st["last_update"]) == "string" && length(st["last_update"]) > 0)
		ts = sw__geo_iso_to_ts(st["last_update"]);

	if (ts == null)
		return true;

	let now = time();
	let dt = sw__geo_parse_daily_time(conf["daily_time"]);

	if (dt < 0)
		dt = 4 * 60;

	let lt = localtime(int(now));
	let now_day = int(lt.year) * 10000 + int(lt.mon) * 100 + int(lt.mday);
	let now_hm = int(lt.hour) * 60 + int(lt.min);
	let last_lt = localtime(int(ts));
	let last_day = int(last_lt.year) * 10000 + int(last_lt.mon) * 100 + int(last_lt.mday);

	/* 每天 daily_time 点更新：上次更新在今天之前，且当前时间已到点 */
	if (now_day > last_day && now_hm >= dt)
		return true;

	/* 时间戳远在未来（时钟回退/时区事故）：也重建一次，避免永远不更新 */
	if (ts - now > 86400 * 7)
		return true;

	return false;
}

/* 解析「每天几点更新」的 "HH:MM"，返回当天分钟数（0..1439）；非法返回 -1 */
function sw__geo_parse_daily_time(s) {
	if (type(s) != "string")
		return -1;

	let parts = split(s, ":");

	if (length(parts) != 2)
		return -1;

	let h = int(sw__geo_trim(parts[0]));
	let m = int(sw__geo_trim(parts[1]));

	if (h < 0 || h > 23 || m < 0 || m > 59)
		return -1;

	return h * 60 + m;
}

