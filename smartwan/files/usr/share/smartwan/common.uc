/*
 * -----------------------------------------------------------------------------
 * smartwan —— 数据面公共工具（common.uc）
 * -----------------------------------------------------------------------------
 * 用途：
 *   为 model.uc / route.uc / nft.uc（以及 smartwand、health.uc、dns.uc）提供
 *   日志、命令执行（popen）、JSON 读写、十六进制换算、端口集合解析、
 *   地址/域名/MAC 校验等基础能力。
 *
 * 载入方式（见 design.md 6.2）：
 *   本文件**不**会被 require()/import 载入。smartwand 按固定顺序用
 *   include("/usr/share/smartwan/common.uc") 载入，因此本文件顶层定义的
 *   `function sw_xxx()` 即为全局函数，四个数据面文件共享同一作用域。
 *   所有内部符号统一加 `sw__` 前缀，避免与其它被 include 的文件重名。
 *
 * 导出函数（与 design.md 6.3 契约一一对应，函数名/签名不得改动）：
 *   sw_log(level, msg)                       日志（syslog tag=smartwan，失败回退 stderr）
 *   sw_bool(v)                               uci 字符串 -> bool
 *   sw_state_dir()                           "/var/run/smartwan"
 *   sw_run(cmd, timeout)                     -> { code, out }，基于 fs.popen()
 *   sw_read_json(path)                       失败返回 null
 *   sw_write_json(path, obj)                 原子写（tmp + rename），成功返回 true
 *   sw_mono()                                monotonic 秒（整数）
 *   sw_hex(v)                                十六进制字符串/整数 -> 整数（失败 null）
 *   sw_hexstr(n)                             整数 -> "0x10000"
 *   sw_parse_ports(str)                      "80 443 8000-8100" -> "{ 80, 443, 8000-8100 }"（空/非法 -> null）
 *   sw_validate_cidr(s) / sw_validate_mac(s) / sw_validate_domain(s)  -> bool
 *
 * 依赖：
 *   require("fs")    ucode-mod-fs（必需）
 *   require("log")   ucode-mod-log（ulog/syslog，tag=smartwan；缺失时回退 stderr）
 *   require("ubus")  ucode-mod-ubus（延迟加载，失败仅降级不致命）
 * -----------------------------------------------------------------------------
 */

let sw__fs = require("fs");
let sw__log_mod = null;

try {
	sw__log_mod = require("log");
} catch (e) {
	sw__log_mod = null;
}

/*
 * uci 模块（ucode-mod-uci）。
 *
 * 必须放在 common.uc：本文件的 sw__uci_new_cursor() 会引用它，而 ucode **没有前向引用**
 * —— 顶层 let 若被「前面定义的函数」引用，即使函数调用时变量早已赋值，取的仍是 null。
 * 这个变量原来定义在 model.uc（common.uc 之后），导致 sw__uci_new_cursor 拿到 null，
 * 防火墙自动发现 / 订阅覆盖读不到任何段（真机现象：0 条线路、零日志）。
 */
let sw__uci_mod = null;

try { sw__uci_mod = require("uci"); } catch (e) { sw__uci_mod = null; }

/* ------------------------------------------------------------------ 字符集合 */

function sw__make_set(chars) {
	let o = {};
	let s = "" + chars;

	for (let i = 0; i < length(s); i++)
		o[substr(s, i, 1)] = true;

	return o;
}

let sw__upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
let sw__lower = "abcdefghijklmnopqrstuvwxyz";
let sw__cs_digit = sw__make_set("0123456789");
let sw__cs_hex = sw__make_set("0123456789abcdefABCDEF");
let sw__cs_alnum = sw__make_set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
let sw__cs_ws = sw__make_set(" \t\r\n");
let sw__cs_token = sw__make_set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-");
let sw__cs_name = sw__make_set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_");

/* ------------------------------------------------------------------ 字符串工具 */

/*
 * 子串查找：返回 needle 在 hay 中首次出现的下标，找不到返回 -1。
 *
 * 注意（历史坑）：早期版本这里只比较**单个字符**，于是
 * `sw__index_of(line, "fwmark ")` 这种多字符调用永远返回 -1，
 * 导致 ip rule 校验一直判「规则不存在」、快照校验一直判「没有 config 段」。
 * 现在按完整 needle 匹配，单字符调用的语义完全不变。
 */
function sw__index_of(hay, ch) {
	let h = "" + hay;
	let n = "" + ch;
	let hl = length(h);
	let nl = length(n);

	if (nl == 0)
		return 0;

	if (nl > hl)
		return -1;

	for (let i = 0; i + nl <= hl; i++)
		if (substr(h, i, nl) == n)
			return i;

	return -1;
}

function sw__lc(s) {
	let str = "" + s;
	let out = "";

	for (let i = 0; i < length(str); i++) {
		let c = substr(str, i, 1);
		let p = sw__index_of(sw__upper, c);

		out = out + ((p < 0) ? c : substr(sw__lower, p, 1));
	}

	return out;
}

function sw__trim(s) {
	if (type(s) != "string")
		return "";

	let str = s;
	let b = 0;
	let e = length(str);

	while (b < e && sw__cs_ws[substr(str, b, 1)])
		b++;

	while (e > b && sw__cs_ws[substr(str, e - 1, 1)])
		e--;

	return substr(str, b, e - b);
}

function sw__contains(hay, needle) {
	let h = "" + hay;
	let n = "" + needle;
	let hl = length(h);
	let nl = length(n);

	if (nl == 0)
		return true;

	if (nl > hl)
		return false;

	for (let i = 0; i + nl <= hl; i++)
		if (substr(h, i, nl) == n)
			return true;

	return false;
}

function sw__split(s, sep) {
	let str = "" + s;
	let sp = "" + sep;
	let out = [];
	let cur = "";

	if (length(sp) == 0) {
		sw__push(out, str);
		return out;
	}

	for (let i = 0; i < length(str); i++) {
		if (substr(str, i, length(sp)) == sp) {
			sw__push(out, cur);
			cur = "";
			i = i + length(sp) - 1;
		}
		else {
			cur = cur + substr(str, i, 1);
		}
	}

	sw__push(out, cur);

	return out;
}

function sw__join(arr, sep) {
	if (type(arr) != "array")
		return "";

	let out = "";
	let sp = (type(sep) == "string") ? sep : "";

	for (let i = 0; i < length(arr); i++) {
		if (i > 0)
			out = out + sp;
		out = out + "" + arr[i];
	}

	return out;
}

function sw__is_digits(s) {
	if (type(s) != "string" || length(s) == 0)
		return false;

	for (let i = 0; i < length(s); i++)
		if (!sw__cs_digit[substr(s, i, 1)])
			return false;

	return true;
}

function sw__all_in(s, set) {
	if (type(s) != "string" || length(s) == 0)
		return false;

	for (let i = 0; i < length(s); i++)
		if (!set[substr(s, i, 1)])
			return false;

	return true;
}

/* 只允许安全字符（用于把 ubus 取回的网关/设备名拼进 shell 命令前做白名单校验） */
function sw__is_token(s) {
	if (type(s) != "string" || length(s) == 0 || length(s) > 128)
		return false;

	return sw__all_in(s, sw__cs_token);
}

function sw__sh_quote(s) {
	let str = "" + s;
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

function sw__obj(v) {
	return (type(v) == "object") ? v : {};
}

function sw__push(arr, v) {
	if (type(arr) != "array")
		return arr;

	arr[length(arr)] = v;

	return arr;
}

/* 对象键列表（统一封装 keys()，避免各文件对 for-in 语义的依赖） */
function sw__keys(o) {
	let out = [];

	if (type(o) != "object")
		return out;

	let ks = keys(o);

	for (let i = 0; i < length(ks); i++)
		sw__push(out, ks[i]);

	return out;
}

function sw__errstr(e) {	if (type(e) == "string")
		return e;

	if (type(e) == "object") {
		let msg = e["message"];

		if (type(msg) == "string")
			return msg;

		let s = null;
		try { s = sprintf("%J", e); } catch (err) { s = null; }

		if (type(s) == "string")
			return s;
	}

	let t = null;
	try { t = "" + e; } catch (err) { t = null; }

	return (type(t) == "string") ? t : "unknown error";
}

function sw__dirname(p) {
	let s = "" + p;

	for (let i = length(s) - 1; i >= 0; i--) {
		if (substr(s, i, 1) == "/")
			return (i == 0) ? "/" : substr(s, 0, i);
	}

	return ".";
}

/* ------------------------------------------------------------------ 日志 */

let sw__log_handle = null;
let sw__log_opened = false;

let sw__loglevels = {
	"emerg": "emerg", "alert": "alert", "crit": "crit", "err": "err", "error": "err",
	"warn": "warn", "warning": "warn", "notice": "notice", "info": "info", "debug": "debug"
};

function sw__log_open() {
	if (sw__log_opened)
		return;

	sw__log_opened = true;

	if (sw__log_mod == null)
		return;

	try {
		/* 两种可能的 ucode-mod-log 形态：
		 *   a) log.open(ident) 返回句柄对象（方法挂在句柄上）
		 *   b) log.open(ident) 只登记 ident，方法挂在模块上
		 * 这里都兼容：优先句柄，其次模块。 */
		if (type(sw__log_mod["open"]) == "function") {
			let h = sw__log_mod.open("smartwan");

			sw__log_handle = (type(h) == "object") ? h : sw__log_mod;
		}
		else {
			sw__log_handle = sw__log_mod;
		}
	} catch (e) {
		sw__log_handle = null;
	}
}

function sw__log_emit(level, msg) {
	sw__log_open();

	let lv = sw__loglevels[level];

	if (lv == null)
		lv = "info";

	let cands = [];

	if (sw__log_handle != null)
		sw__push(cands, sw__log_handle);

	if (sw__log_mod != null && sw__log_mod != sw__log_handle)
		sw__push(cands, sw__log_mod);

	for (let i = 0; i < length(cands); i++) {
		let c = cands[i];

		if (type(c) != "object" && type(c) != "function")
			continue;

		if (type(c[lv]) != "function")
			continue;

		try {
			/* 保留接收者调用，避免日志方法内部依赖 this */
			c[lv](msg);
			return;
		} catch (e) {
			/* 换下一个候选 */
		}
	}

	/* 兜底：logger 直接写 syslog（子进程没连 ubus 时也能进 logread），同时 printf 到 stderr */
	try {
		let tag = "smartwan";
		let esc = msg;
		let tmp = "";

		for (let i = 0; i < length(esc); i++) {
			let ch = substr(esc, i, 1);

			if (ch == "'")
				tmp = tmp + "'\\''";
			else
				tmp = tmp + ch;
		}

		esc = tmp;
		sw_run("logger -t " + tag + " -p daemon." + lv + " '" + esc + "'", 5);
	} catch (e) { }

	try { printf("[smartwan] %s: %s\n", lv, msg); } catch (e) { }
}

function sw_log(level, msg) {
	sw_logx("run", level, msg);
}

/*
 * 带分类的日志。分类同时写进文本（logread 里一眼可辨、可直接 grep），
 * 并随守护进程的内存环形缓冲结构化保存，日志页据此分「错误 / 运行 / 负载均衡 / 策略路由」筛选。
 *
 *   run     插件运行（启动、下发、快照、GEO 更新、依赖安装……）
 *   balance 负载均衡（调度成员、线路上下线、健康探测、临时切换线路）
 *   policy  策略路由（分流规则生成顺序、策略命中、路由表与 ip rule 下发）
 *   health  健康探测细节（探测器缺失、输出解析失败等）
 *   geo     GEO 数据（下载/校验/集合就绪）
 */
let sw__log_cat_names = {
	run: "运行",
	balance: "负载",
	policy: "策略",
	health: "健康",
	geo: "GEO",
	dns: "解析"
};

function sw_logx(cat, level, msg) {
	let m = msg;

	if (type(m) != "string") {
		let s = null;
		try { s = sprintf("%J", m); } catch (e) { s = null; }

		if (type(s) != "string") {
			try { s = "" + m; } catch (e) { s = null; }
		}

		m = (type(s) == "string") ? s : "?";
	}

	let c = sw__log_cat_names[cat];

	if (c != null)
		m = "[" + c + "] " + m;

	sw__log_emit((type(level) == "string") ? level : "info", m);
}

/* 按空白（空格/制表符/回车）切词，空段丢弃：解析 ip rule show / logread 输出用 */
function sw__split_ws(ln) {
	let out = [];
	let cur = '';
	let n = length(ln);

	for (let i = 0; i < n; i++) {
		let ch = substr(ln, i, 1);

		if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
			if (length(cur) > 0) {
				sw__push(out, cur);
				cur = '';
			}
			continue;
		}

		cur = cur + ch;
	}

	if (length(cur) > 0)
		sw__push(out, cur);

	return out;
}

/* ------------------------------------------------------------------ 通用转换 */

function sw_bool(v) {
	if (v == null)
		return false;

	let t = type(v);

	if (t == "bool")
		return v;

	if (t == "int")
		return v != 0;

	if (t == "double")
		return v != 0.0;

	if (t != "string")
		return false;

	let s = sw__lc(sw__trim(v));

	return (s == "1" || s == "true" || s == "yes" || s == "on" || s == "enabled");
}

function sw_state_dir() {
	return "/var/run/smartwan";
}

/* 单调时钟（秒）：uloop 定时、评分衰减、快照去抖都用它。
   ucode 的 clock(monotonic) 返回 [秒, 纳秒] 数组（见官方手册），
   所以必须按数组取值；取不到再退回 time()（墙钟，NTP 跳变会有偏差）。 */
function sw_mono() {
	let t = null;

	try { t = clock(true); } catch (e) { t = null; }

	if (type(t) == "array" && length(t) >= 1) {
		let s = int(t[0]);

		if (s >= 0)
			return s;
	}

	if (type(t) == "int" || type(t) == "double")
		return int(t);

	try { t = time(); } catch (e) { t = null; }

	if (type(t) == "int" || type(t) == "double")
		return int(t);

	return 0;
}

function sw__hexval(c) {
	if (type(c) != "string" || length(c) != 1)
		return -1;

	return sw__index_of("0123456789abcdef", sw__lc(c));
}

function sw__parse_hex(s) {
	let v = 0;

	for (let i = 0; i < length(s); i++) {
		let d = sw__hexval(substr(s, i, 1));

		if (d < 0)
			return null;

		v = v * 16 + d;

		if (v > 4294967295)
			return null;
	}

	return v;
}

function sw_hex(v) {
	let t = type(v);

	if (t == "int")
		return v;

	if (t == "double")
		return int(v);

	if (t != "string")
		return null;

	let s = sw__trim(v);

	if (length(s) == 0)
		return null;

	let pre = (length(s) > 1) ? substr(s, 0, 2) : "";
	let body = s;

	if (pre == "0x" || pre == "0X")
		body = substr(s, 2);

	if (length(body) == 0)
		return null;

	if (pre == "0x" || pre == "0X")
		return sw__parse_hex(body);

	if (!sw__is_digits(body))
		return null;

	return int(body, 10);
}

function sw_hexstr(n) {
	let v = 0;
	let t = type(n);

	if (t == "int")
		v = n;
	else if (t == "double")
		v = int(n);
	else if (t == "string") {
		let p = sw_hex(n);

		if (p == null)
			return "0x0";

		v = p;
	}

	if (v < 0)
		v = 0;

	if (v == 0)
		return "0x0";

	let digits = "0123456789abcdef";
	let out = "";

	while (v > 0) {
		let d = v % 16;

		out = substr(digits, d, 1) + out;
		v = int(v / 16);
	}

	return "0x" + out;
}

/* ------------------------------------------------------------------ 文件 / JSON */

function sw__ensure_dir(dir) {
	if (type(dir) != "string" || length(dir) == 0 || dir == ".")
		return true;

	if (!sw__exec_quiet("mkdir -p " + sw__sh_quote(dir), 10))
		return false;

	return true;
}

/*
 * 新建一个**独立**的 uci cursor。
 *
 * 为什么需要这个函数（真机踩过三次，都是「完全不生效且没有任何日志」）：
 *   同一个 cursor 在 `foreach(config, typeA, cb)` 之后再 `foreach(config, typeB, cb)`
 *   有可能**一个段都遍历不到**。已知会触发的场景：
 *     * 跨配置文件（在 smartwan 的 cursor 上再读 firewall 的 zone）；
 *     * 同配置文件但换 section type（读 smartwan/interface 之后再读 smartwan/subscription）。
 *   而 smartwan/interface → smartwan/policy 这种组合又是正常的 —— 规律不可靠，
 *   所以约定：**凡是要遍历第二种 section type，一律新建 cursor**。
 *
 * 具体表现（两次都是先排查很久）：
 *   1) Open-Box 订阅覆盖（`line4`/`line6`）全被当成空 → 所有订阅静默回退默认线路；
 *   2) 防火墙外网接口自动发现完全不生效 → 没有任何 auto 线路、日志里也没有「自动纳入」。
 *
 * 返回 cursor；失败返回 null（调用方自行判空）。
 */
function sw__uci_new_cursor() {
	let c = null;

	try { c = sw__uci_mod.cursor(); } catch (e) { c = null; }

	return c;
}

function sw__fs_read(path) {
	if (type(path) != "string")
		return null;

	let data = null;

	try {
		let f = sw__fs.open(path, "r");

		if (f == null)
			return null;

		data = f.read("all");
		f.close();
	} catch (e) {
		return null;
	}

	return (type(data) == "string") ? data : null;
}

function sw__fs_write(path, text) {
	if (type(path) != "string" || type(text) != "string")
		return false;

	try {
		let f = sw__fs.open(path, "w");

		if (f == null) {
			sw_log("err", "无法写入文件：" + path);
			return false;
		}

		let rc = f.write(text);

		f.close();

		if (rc == null) {
			sw_log("err", "写入文件失败：" + path);
			return false;
		}
	} catch (e) {
		sw_log("err", "写入文件异常：" + path + " (" + sw__errstr(e) + ")");
		return false;
	}

	return true;
}

function sw__fs_rename(from, to) {
	try {
		if (type(sw__fs["rename"]) == "function") {
			let r = sw__fs.rename(from, to);

			if (r != null)
				return true;
		}
	} catch (e) {
		/* 回退到 mv */
	}

	return sw__exec_quiet("mv -f " + sw__sh_quote(from) + " " + sw__sh_quote(to), 10);
}

function sw_read_json(path) {
	let txt = sw__fs_read(path);

	if (txt == null || length(txt) == 0)
		return null;

	let v = null;

	try { v = json(txt); } catch (e) { v = null; }

	if (type(v) != "object" && type(v) != "array")
		return null;

	return v;
}

function sw_write_json(path, obj) {
	if (type(path) != "string" || length(path) == 0)
		return false;

	if (type(obj) != "object" && type(obj) != "array") {
		sw_log("err", "sw_write_json: 期望 object/array，实际 " + type(obj));
		return false;
	}

	let txt = null;

	try { txt = sprintf("%J", obj); } catch (e) { txt = null; }

	if (type(txt) != "string")
		return false;

	txt = txt + "\n";

	if (!sw__ensure_dir(sw__dirname(path)))
		return false;

	let tmp = path + ".tmp";

	if (!sw__fs_write(tmp, txt)) {
		sw__exec_quiet("rm -f " + sw__sh_quote(tmp), 5);
		return false;
	}

	if (!sw__fs_rename(tmp, path)) {
		sw__exec_quiet("rm -f " + sw__sh_quote(tmp), 5);
		sw_log("err", "原子替换失败：" + path);
		return false;
	}

	return true;
}

/* ------------------------------------------------------------------ 命令执行 */

let sw__have_timeout = null;

function sw__timeout_available() {
	if (sw__have_timeout != null)
		return sw__have_timeout;

	/* 先置哨兵再探测：探测本身会走 sw_run()，否则会无限递归 */
	sw__have_timeout = false;

	let r = sw_run("command -v timeout >/dev/null", 0);

	sw__have_timeout = (r["code"] == 0);

	return sw__have_timeout;
}

function sw_run(cmd, timeout) {
	let res = { code: -1, out: "" };

	if (type(cmd) != "string" || length(cmd) == 0)
		return res;

	let full = cmd;
	let wait = 0;

	if (type(timeout) == "int")
		wait = timeout;
	else if (type(timeout) == "double")
		wait = int(timeout);

	/* 只有“简单命令”（不含 shell 元字符）才包 timeout，避免改变管道/重定向语义 */
	if (wait > 0 && sw__timeout_available()
	    && !sw__contains(full, ";") && !sw__contains(full, "|")
	    && !sw__contains(full, "&") && !sw__contains(full, ">")
	    && !sw__contains(full, "<") && !sw__contains(full, "`")
	    && !sw__contains(full, "$") && !sw__contains(full, "\n"))
		full = "timeout " + wait + " " + full;

	/* 收集 stderr，nft -f / ip 的错误都走 stderr，便于写日志 */
	if (!sw__contains(full, "2>&1"))
		full = full + " 2>&1";

	let p = null;

	try { p = sw__fs.popen(full, "r"); } catch (e) { p = null; }

	if (p == null) {
		sw__log_emit("err", "popen 失败，无法执行命令：" + cmd);
		return res;
	}

	try {
		let data = p.read("all");

		if (type(data) == "string")
			res.out = data;

		let rc = p.close();

		res.code = (rc == null) ? -1 : int(rc);
	} catch (e) {
		try { p.close(); } catch (e2) { }

		res.code = -1;
		sw__log_emit("err", "读取命令输出失败：" + cmd + " (" + sw__errstr(e) + ")");
	}

	return res;
}

/* 失败即记日志并入 errors；返回 true/false */
function sw__exec_ok(cmd, errors, label, timeout) {
	let r = sw_run(cmd, (timeout == null) ? 20 : timeout);

	if (r["code"] == 0)
		return true;

	let msg = sprintf("%s：命令失败(code %d) `%s` %s",
	                  (label == null) ? "执行" : label, r["code"], cmd, sw__trim(r["out"]));

	sw_log("err", msg);

	if (type(errors) == "array")
		sw__push(errors, msg);

	return false;
}

/* 忽略失败（清理旧状态时用） */
function sw__exec_quiet(cmd, timeout) {
	let r = sw_run(cmd, (timeout == null) ? 20 : timeout);

	return r["code"] == 0;
}

/* `ip rule add` 幂等：规则已存在视为成功 */
function sw__exec_rule(cmd, errors, label) {
	let r = sw_run(cmd, 20);

	if (r["code"] == 0)
		return true;

	let out = sw__trim(r["out"]);

	if (sw__contains(out, "File exists") || sw__contains(out, "EEXIST")
	    || sw__contains(out, "already exists"))
		return true;

	let msg = sprintf("%s：命令失败(code %d) `%s` %s",
	                  (label == null) ? "规则" : label, r["code"], cmd, out);

	sw_log("err", msg);

	if (type(errors) == "array")
		sw__push(errors, msg);

	return false;
}

/* ------------------------------------------------------------------ 端口集合 */

/* 内部版本：区分“空”（无端口条件）与“非法”，供 model.uc 决定是否整条策略丢弃 */
function sw__parse_ports_ex(str) {
	let res = { ok: false, empty: false, literal: null, tokens: [] };
	let raw = [];

	if (str == null) {
		res.ok = true;
		res.empty = true;
		return res;
	}

	if (type(str) == "array")
		raw = str;
	else if (type(str) == "string")
		raw = [str];
	else
		return res;

	let toks = [];

	for (let i = 0; i < length(raw); i++) {
		let s = "" + raw[i];
		let cur = "";

		for (let j = 0; j < length(s); j++) {
			let c = substr(s, j, 1);

			if (sw__cs_ws[c]) {
				if (length(cur) > 0) {
					sw__push(toks, cur);
					cur = "";
				}
			}
			else {
				cur = cur + c;
			}
		}

		if (length(cur) > 0)
			sw__push(toks, cur);
	}

	if (length(toks) == 0) {
		res.ok = true;
		res.empty = true;
		return res;
	}

	let parts = [];
	let seen = {};

	for (let i = 0; i < length(toks); i++) {
		let t = toks[i];
		let lo = null;
		let hi = null;
		let dash = sw__index_of(t, "-");

		if (dash >= 0) {
			let a = substr(t, 0, dash);
			let b = substr(t, dash + 1);

			if (!sw__is_digits(a) || !sw__is_digits(b))
				return res;

			lo = int(a, 10);
			hi = int(b, 10);

			if (lo > 65535 || hi > 65535 || lo > hi)
				return res;
		}
		else {
			if (!sw__is_digits(t))
				return res;

			lo = int(t, 10);
			hi = lo;

			if (lo > 65535)
				return res;
		}

		let key = sprintf("%d-%d", lo, hi);

		if (seen[key])
			continue;

		seen[key] = true;

		if (lo == hi)
			sw__push(parts, sprintf("%d", lo));
		else
			sw__push(parts, sprintf("%d-%d", lo, hi));
	}

	res.ok = true;
	res.tokens = parts;

	if (length(parts) > 0)
		res.literal = "{ " + sw__join(parts, ", ") + " }";

	return res;
}

function sw_parse_ports(str) {
	let r = sw__parse_ports_ex(str);

	if (!r["ok"] || r["empty"] || r["literal"] == null) {
		if (!r["ok"])
			sw_log("warn", "端口集合非法：" + sw__join((type(str) == "array") ? str : [str], " "));

		return null;
	}

	return r["literal"];
}

/* ------------------------------------------------------------------ 地址校验 */

function sw__norm_v4(addr) {
	if (type(addr) != "string")
		return null;

	let s = sw__trim(addr);

	if (length(s) == 0)
		return null;

	let parts = sw__split(s, ".");

	if (length(parts) != 4)
		return null;

	let out = [];

	for (let i = 0; i < 4; i++) {
		let p = parts[i];

		if (!sw__is_digits(p))
			return null;

		/* 拒绝前导零：nft / inet_pton 不接受 010.1.1.1 这类写法 */
		if (length(p) > 1 && substr(p, 0, 1) == "0")
			return null;

		let v = int(p, 10);

		if (v > 255)
			return null;

		sw__push(out, sprintf("%d", v));
	}

	return sw__join(out, ".");
}

function sw__is_hexgroup(g) {
	if (type(g) != "string" || length(g) < 1 || length(g) > 4)
		return false;

	for (let i = 0; i < length(g); i++)
		if (sw__hexval(substr(g, i, 1)) < 0)
			return false;

	return true;
}

function sw__norm_v6(addr) {
	if (type(addr) != "string")
		return null;

	let a = sw__lc(sw__trim(addr));

	if (length(a) < 2 || length(a) > 45)
		return null;

	/* 不支持 zone id（fe80::1%eth0），nft 也不接受 */
	if (sw__index_of(a, "%") >= 0)
		return null;

	let has_dbl = false;
	let head = a;
	let tail = null;
	let dbl = sw__index_of(a, "::");

	if (dbl >= 0) {
		has_dbl = true;

		if (sw__index_of(substr(a, dbl + 2, length(a) - dbl - 2), "::") >= 0)
			return null;

		head = substr(a, 0, dbl);
		tail = substr(a, dbl + 2, length(a) - dbl - 2);
	}

	let hg = (length(head) > 0) ? sw__split(head, ":") : [];
	let tg = (tail != null && length(tail) > 0) ? sw__split(tail, ":") : [];
	let count = 0;

	for (let i = 0; i < length(hg); i++) {
		if (!sw__is_hexgroup(hg[i]))
			return null;

		count = count + 1;
	}

	for (let i = 0; i < length(tg); i++) {
		let g = tg[i];

		if (sw__is_hexgroup(g)) {
			count = count + 1;
			continue;
		}

		/* 末组允许内嵌 IPv4（::ffff:1.2.3.4） */
		if (i == length(tg) - 1 && sw__norm_v4(g) != null) {
			count = count + 2;
			continue;
		}

		return null;
	}

	if (has_dbl) {
		if (count > 7)
			return null;
	}
	else {
		if (count != 8)
			return null;
	}

	if (sw__contains(a, ":::"))
		return null;

	return a;
}

/* ------------------------------------------------------------------ 地址分类

 * 为什么需要：运营商 GEO 库里只有**公网**段。拿 CGNAT（100.64.0.0/10）、私网、
 * 链路本地地址去查必然查不到，而「查不到」和「运营商是其他」是两件事 ——
 * 前者是地址本身不可查（尤其 PPPoE 大内网），后者是查到了但不在四大运营商里。
 * 以前两者混为一谈，导致大内网线路一直显示「其他」，看起来像识别失败。
 */

/* 返回 "loopback" / "linklocal" / "private" / "cgnat" / "reserved" / "public" */
function sw__v4_class(addr) {
	let s = sw__norm_v4(addr);

	if (s == null)
		return null;

	let p = sw__split(s, ".");
	let a = int(p[0], 10);
	let b = int(p[1], 10);
	let c = int(p[2], 10);

	if (a == 127)
		return "loopback";

	if (a == 0)
		return "reserved";

	if (a == 10)
		return "private";

	if (a == 172 && b >= 16 && b <= 31)
		return "private";

	if (a == 192 && b == 168)
		return "private";

	if (a == 169 && b == 254)
		return "linklocal";

	if (a == 100 && b >= 64 && b <= 127)
		return "cgnat";          /* 运营商级 NAT（大内网），最常见的「假公网 IP」 */

	if (a >= 224)
		return "reserved";       /* 组播 / 保留段 */

	if (a == 198 && (b == 18 || b == 19))
		return "reserved";       /* 代理插件 FakeIP 常用段 */

	/* 文档/测试网段，出现在真实出口上说明取错了地址 */
	if ((a == 192 && b == 0 && c == 0) || (a == 198 && b == 51 && c == 100)
	    || (a == 203 && b == 0 && c == 113) || (a == 192 && b == 0 && c == 2))
		return "reserved";

	return "public";
}

/* 返回 "loopback" / "linklocal" / "ula" / "reserved" / "public" */
function sw__v6_class(addr) {
	let s = sw__norm_v6(addr);

	if (s == null)
		return null;

	if (s == "::" || s == "::1")
		return "loopback";

	let c = sw__index_of(s, ":");
	let g = (c > 0) ? substr(s, 0, c) : "";

	if (length(g) == 0)
		return "reserved";       /* ::x 形式（含 ::ffff:v4），不参与运营商识别 */

	let n = int(g, 16);

	if (n < 0)
		return null;

	if (n >= 0xfe80 && n <= 0xfebf)
		return "linklocal";

	if (n >= 0xfc00 && n <= 0xfdff)
		return "ula";

	if (n >= 0xff00)
		return "reserved";       /* 组播 */

	return "public";
}

/* 是否公网单播地址（只有公网地址才值得拿去 GEO 库查运营商） */
function sw__is_public_ip(addr) {
	let c4 = sw__v4_class(addr);

	if (c4 != null)
		return c4 == "public";

	return sw__v6_class(addr) == "public";
}

/* 是否运营商大内网（CGNAT）：地址本身不是真公网，查不到运营商属正常 */
function sw__is_cgnat(addr) {
	return sw__v4_class(addr) == "cgnat";
}

/* 是否链路本地：这类地址永远不该当作「公网 IP」展示或拿去查询 */
function sw__is_link_local(addr) {
	let c4 = sw__v4_class(addr);

	if (c4 != null)
		return c4 == "linklocal";

	let c6 = sw__v6_class(addr);

	return c6 == "linklocal";
}

function sw__parse_cidr(s) {
	if (type(s) != "string")
		return null;

	let str = sw__trim(s);

	if (length(str) == 0)
		return null;

	let slash = sw__index_of(str, "/");
	let addr = str;
	let prefix = null;

	if (slash >= 0) {
		addr = substr(str, 0, slash);

		let ps = substr(str, slash + 1);

		if (!sw__is_digits(ps))
			return null;

		prefix = int(ps, 10);
	}

	let fam = (sw__index_of(addr, ":") >= 0) ? "v6" : "v4";

	if (fam == "v4") {
		let nb = sw__norm_v4(addr);

		if (nb == null)
			return null;

		if (prefix == null)
			prefix = 32;

		if (prefix > 32)
			return null;

		return {
			ok: true, family: "v4", addr: nb, prefix: prefix,
			text: (prefix == 32) ? nb : sprintf("%s/%d", nb, prefix)
		};
	}

	let nb6 = sw__norm_v6(addr);

	if (nb6 == null)
		return null;

	if (prefix == null)
		prefix = 128;

	if (prefix > 128)
		return null;

	return {
		ok: true, family: "v6", addr: nb6, prefix: prefix,
		text: (prefix == 128) ? nb6 : sprintf("%s/%d", nb6, prefix)
	};
}

function sw_validate_cidr(s) {
	let r = sw__parse_cidr(s);

	return (r != null && r["ok"] == true);
}

function sw__norm_mac(s) {
	if (type(s) != "string")
		return null;

	let str = sw__trim(s);

	if (length(str) == 0)
		return null;

	let sep = null;

	if (sw__index_of(str, ":") >= 0)
		sep = ":";
	else if (sw__index_of(str, "-") >= 0)
		sep = "-";
	else
		return null;

	let parts = sw__split(str, sep);

	if (length(parts) != 6)
		return null;

	let out = [];

	for (let i = 0; i < 6; i++) {
		let p = sw__lc(parts[i]);

		if (length(p) != 2)
			return null;

		if (sw__hexval(substr(p, 0, 1)) < 0 || sw__hexval(substr(p, 1, 1)) < 0)
			return null;

		sw__push(out, p);
	}

	return sw__join(out, ":");
}

function sw_validate_mac(s) {
	return sw__norm_mac(s) != null;
}

function sw_validate_domain(s) {
	if (type(s) != "string")
		return false;

	let d = sw__lc(sw__trim(s));

	if (length(d) < 1 || length(d) > 253)
		return false;

	if (substr(d, 0, 1) == "." || substr(d, length(d) - 1, 1) == ".")
		return false;

	if (sw__contains(d, ".."))
		return false;

	/* dst_domain 里混入 IP 字面量属于配置错误，交给 dst_ip 处理 */
	if (sw__norm_v4(d) != null)
		return false;

	let labels = sw__split(d, ".");

	for (let i = 0; i < length(labels); i++) {
		let l = labels[i];

		if (length(l) < 1 || length(l) > 63)
			return false;

		for (let j = 0; j < length(l); j++) {
			let c = substr(l, j, 1);

			if (sw__cs_alnum[c] || c == "-")
				continue;

			return false;
		}

		if (substr(l, 0, 1) == "-" || substr(l, length(l) - 1, 1) == "-")
			return false;
	}

	return true;
}

/* ------------------------------------------------------------------ ubus */

let sw__ubus_lib = null;
let sw__ubus_lib_tried = false;
let sw__ubus_conn = null;

function sw__ubus_module() {
	if (!sw__ubus_lib_tried) {
		sw__ubus_lib_tried = true;

		try { sw__ubus_lib = require("ubus"); } catch (e) { sw__ubus_lib = null; }
	}

	return sw__ubus_lib;
}

/* 失败返回 null（不抛异常）：ubus 不可用只降级，不中断数据面 */
function sw__ubus_call(obj, method, args) {
	let lib = sw__ubus_module();

	if (lib == null || type(lib["connect"]) != "function") {
		sw_log("warn", "ubus 模块不可用，无法查询 " + obj);
		return null;
	}

	for (let attempt = 0; attempt < 2; attempt++) {
		if (sw__ubus_conn == null) {
			let c = null;

			try { c = lib.connect(); } catch (e) { c = null; }

			if (c == null) {
				sw_log("warn", "ubus 连接失败（/var/run/ubus/ubus.sock）");
				return null;
			}

			sw__ubus_conn = c;
		}

		let r = null;

		try {
			r = sw__ubus_conn.call(obj, method, (type(args) == "object") ? args : {});
		} catch (e) {
			r = null;
		}

		if (type(r) == "object")
			return r;

		/* 连接可能已失效：丢弃后重试一次 */
		try { sw__ubus_conn.disconnect(); } catch (e) { }

		sw__ubus_conn = null;
	}

	return null;
}

/* ------------------------------------------------------------------ 运行态辅助 */

/* 状态快照既可能是 { name: {...} } 也可能是 { ifaces: { name: {...} } }，两种都支持 */
function sw__status_find(status, name) {
	if (type(status) != "object" || type(name) != "string")
		return null;

	let st = status;

	if (type(st["ifaces"]) == "object")
		st = st["ifaces"];

	let e = st[name];

	return (type(e) == "object") ? e : null;
}

/* 无运行态信息时按 online 处理，避免一上线就把线路排除出调度 */
function sw__state_of(status, name) {
	let st = sw__status_find(status, name);

	if (type(st) == "object") {
		let s = st["state"];

		if (type(s) == "string" && length(s) > 0)
			return s;
	}

	return "online";
}
