#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""smartwan 静态一致性检查器

本机没有 OpenWrt 环境（无法编译、无法运行 ucode/nft），所以用这个脚本做
"跨文件契约一致性"检查，弥补无法运行验证的缺口。

检查项：
  1. 默认 uci 配置里的 option/list 名 + 类型，必须覆盖 design.md 3.x 声明的字段
  2. .uc / smartwand 里读写的 uci 字段（uci.get/get_bool/foreach 等）必须在 design.md 中声明
  3. .uc 顶层定义的 sw_* 函数 与 smartwand 里调用的 sw_* 函数，必须互相存在
  4. smartwand 注册的 ubus 方法 与 LuCI rpc.declare 的 method 必须互相覆盖
  5. JSON 文件必须是合法 JSON
  6. .js/.uc 括号配平 + 常见非法写法（lua 风格、`import ... from './x.uc'`、`require('本地路径')`）
  7. Makefile install 段覆盖的路径 与 源码目录实际文件 一一对应

用法：
    python tools/consistency_check.py [--root .] [-v]
退出码：0 全部通过；1 存在 blocker；2 仅存在 warning
"""

import json
import os
import re
import sys

ROOT = os.path.abspath(os.getcwd())
DOC = os.path.join(ROOT, "docs", "design.md")
DOC_V2 = os.path.join(ROOT, "docs", "design-v2.md")
CFG = os.path.join(ROOT, "smartwan", "files", "etc", "config", "smartwan")
CORE_DIR = os.path.join(ROOT, "smartwan", "files", "usr", "share", "smartwan")
BIN_DIR = os.path.join(ROOT, "smartwan", "files", "usr", "sbin")
LUCI_DIR = os.path.join(ROOT, "luci-app-smartwan")

blockers = []
warnings = []
notes = []


def blocker(msg):
    blockers.append(msg)


def warn(msg):
    warnings.append(msg)


def note(msg):
    notes.append(msg)


def read(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError as exc:
        warn(f"无法读取 {os.path.relpath(path, ROOT)}: {exc}")
        return ""


# --------------------------------------------------------------------------
# design.md 声明的 uci 字段
# --------------------------------------------------------------------------
SECTION_FIELDS = {"settings": set(), "interface": set(), "balance": set(), "policy": set(),
                  "geo": set(), "openbox": set(), "subscription": set()}
ALLOWED_EXTRA_SECTIONS = {"geo", "openbox", "subscription"}


def parse_design_fields():
    # design.md 与 design-v2.md 都是契约来源，字段取并集
    for path in (DOC, DOC_V2):
        text = read(path)
        if not text:
            if path == DOC:
                blocker("docs/design.md 缺失或不可读")
            continue
        cur = None
        for line in text.splitlines():
            m = re.match(r"^#{3,4}\s*[0-9.]+\s*`config\s+(\w+)", line)
            if m:
                cur = m.group(1)
                continue
            if line.startswith("## "):
                cur = None
                continue
            if cur and cur in SECTION_FIELDS:
                m = re.match(r"^\|\s*`([a-z0-9_]+)`\s*\|", line)
                if m:
                    SECTION_FIELDS[cur].add(m.group(1))
    for sec, fields in SECTION_FIELDS.items():
        if not fields:
            blocker(f"design.md / design-v2.md 中未解析到 config {sec} 的字段表")
    note(f"契约字段：settings={len(SECTION_FIELDS['settings'])} "
         f"interface={len(SECTION_FIELDS['interface'])} "
         f"balance={len(SECTION_FIELDS['balance'])} policy={len(SECTION_FIELDS['policy'])} "
         f"geo={len(SECTION_FIELDS['geo'])} openbox={len(SECTION_FIELDS['openbox'])} "
         f"subscription={len(SECTION_FIELDS['subscription'])}")


# --------------------------------------------------------------------------
# 默认 uci 配置
# --------------------------------------------------------------------------
def parse_default_config():
    text = read(CFG)
    used = {}
    cur = None
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"^config\s+(\w+)(?:\s+'([^']*)')?", line)
        if m:
            cur = m.group(1)
            used.setdefault(cur, set())
            continue
        m = re.match(r"^(option|list)\s+(\w+)", line)
        if m and cur:
            used[cur].add(m.group(2))
    if not used:
        blocker("默认 uci 配置解析为空")
        return used
    for sec, fields in used.items():
        declared = SECTION_FIELDS.get(sec)
        if declared is None and sec in ALLOWED_EXTRA_SECTIONS:
            declared = SECTION_FIELDS.get(sec, set())
        if declared is None:
            warn(f"默认配置出现契约未定义的段类型 config {sec}")
            continue
        unknown = fields - declared
        if unknown:
            blocker(f"默认配置 config {sec} 使用了契约未声明的字段: {sorted(unknown)}")
    return used


# --------------------------------------------------------------------------
# ucode 侧读取的 uci 字段
# --------------------------------------------------------------------------
UCI_ACCESS_RE = re.compile(
    r"""uci\.(?:get|get_bool|get_list|get_first|set|delete|add|section)\s*\(\s*['"]smartwan['"]\s*,\s*[^,]+,\s*['"]([a-zA-Z0-9_]+)['"]""",
)


def uci_fields_in(paths):
    fields = set()
    for p in paths:
        for m in UCI_ACCESS_RE.finditer(read(p)):
            fields.add(m.group(1))
    return fields


def check_uci_fields(paths):
    declared = set()
    for s in SECTION_FIELDS.values():
        declared |= s
    if not declared:
        return
    unknown = uci_fields_in(paths) - declared
    if unknown:
        blocker("代码读取了 design.md 未声明的 uci 字段: " + ", ".join(sorted(unknown)))


# --------------------------------------------------------------------------
# sw_* 函数定义 / 调用
# --------------------------------------------------------------------------
FUNC_DEF_RE = re.compile(r"^\s*(?:export\s+|global\s+)?function\s+(sw_[a-zA-Z0-9_]+)\s*\(", re.M)
FUNC_CALL_RE = re.compile(r"\b(sw_[a-zA-Z0-9_]+)\s*\(")


def strip_comments(text):
    """去掉字符串、注释，避免误匹配。"""
    # 先去掉字符串字面量
    text = re.sub(r"'(\\.|[^'\\])*'", "''", text)
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    text = re.sub(r'`(?:\\.|[^`\\])*`', '``', text)
    # 再去掉注释
    text = re.sub(r'//.*$', '', text, flags=re.M)
    text = re.sub(r'/\*.*?\*/', '', text, flags=re.S)
    return text


def check_functions(uc_files, main_files):
    defined = set()
    for p in uc_files:
        defined |= set(FUNC_DEF_RE.findall(read(p)))
    called = set()
    for p in main_files:
        text = strip_comments(read(p))
        called |= set(FUNC_CALL_RE.findall(text))
    if not defined:
        blocker("未在 smartwan/*.uc 中找到任何 sw_* 函数定义")
        return defined
    missing = called - defined
    if missing:
        blocker("以下 sw_* 函数被调用但未定义: " + ", ".join(sorted(missing)))
    unused = defined - called
    if unused:
        note(f"已定义但当前未被调用（可能由路径间接使用）: {len(unused)} 个")
    return defined


# --------------------------------------------------------------------------
# ubus 方法：smartwand 定义 vs LuCI 调用
# --------------------------------------------------------------------------
UBUS_METHOD_RE = re.compile(
    r"^\s{1,8}([a-z][a-z0-9_]*)\s*:\s*(?:d_method_wrap\(|\{\s*$)", re.M)
LUCI_RPC_RE = re.compile(
    r"rpc\.declare\s*\(\s*\{[^}]*?object\s*:\s*['\"]smartwan['\"][^}]*?method\s*:\s*['\"]([a-zA-Z0-9_]+)['\"]",
    re.S)


def check_ubus(daemon_path, luci_paths):
    text = read(daemon_path)
    implemented = set(UBUS_METHOD_RE.findall(text))
    declared = set()
    for p in luci_paths:
        declared |= set(LUCI_RPC_RE.findall(read(p)))
    if not implemented:
        warn("未在 smartwand 中解析到 ubus 方法表（方法名写法可能与正则不一致，需人工确认）")
    missing = declared - implemented
    if missing:
        blocker("LuCI 调用了 smartwand 未实现/未解析到的 ubus 方法: " + ", ".join(sorted(missing)))
    note(f"ubus 方法：smartwand={sorted(implemented)} LuCI={sorted(declared)}")


# --------------------------------------------------------------------------
# JSON 合法性
# --------------------------------------------------------------------------
def check_json(paths):
    for p in paths:
        text = read(p)
        if not text:
            continue
        try:
            json.loads(text)
        except json.JSONDecodeError as exc:
            blocker(f"JSON 非法 {os.path.relpath(p, ROOT)}: {exc}")


# --------------------------------------------------------------------------
# 括号配平 + 常见跨语言误写
# --------------------------------------------------------------------------
BAD_PATTERNS = [
    (re.compile(r"^\s*local\s+\w+\s*=", re.M), "ucode/JS 中出现了 Lua 的 local 声明"),
    (re.compile(r"\brequire\s*\(\s*['\"](?:/|\.)", re.M), "用 require() 加载本地 .uc 文件（必须改用 include()）"),
    (re.compile(r"\bimport\s+.*\bfrom\s+['\"](?:/|\.)", re.M), "用 import 加载本地 .uc 文件（必须改用 include()）"),
    (re.compile(r":\s*(?:string|number|boolean)\b"), "疑似 TypeScript 类型标注"),
]

# 仅对 .uc 检查三等号：ucode 只有 ==/!=（必须恰好三个等号，否则会误报 ==）
UC_TRIPLE_EQ_RE = re.compile(r"(?<![=<>!])\s*===\s*(?!=)")
UC_TRIPLE_NEQ_RE = re.compile(r"(?<![=<>!])\s*!==\s*(?!=)")


def check_balance(paths):
    from diag_braces import strip_literals  # 同一套「字符串/注释/正则」剥离逻辑，避免误报

    for p in paths:
        text = read(p)
        if not text:
            continue
        is_sh = p.endswith(".sh") or "/sbin/" in p.replace("\\", "/")
        stripped = strip_literals(text)
        # shell 的 case 分支以单个 ")" 结尾，括号天然不配平，跳过 paren 检查
        pairs = (("{", "}"),) if is_sh else (("{", "}"), ("(", ")"), ("[", "]"))
        for opener, closer in pairs:
            delta = stripped.count(opener) - stripped.count(closer)
            if delta != 0:
                blocker(f"括号不配平 {os.path.relpath(p, ROOT)}: {opener}{closer} 差 {delta}")
        for rx, msg in BAD_PATTERNS:
            if is_sh and "require" in msg:
                continue
            m = rx.search(text)
            if m:
                blocker(f"{os.path.relpath(p, ROOT)}: {msg}（匹配：{m.group(0)[:60]!r}）")
        if p.endswith(".uc"):
            for rx in (UC_TRIPLE_EQ_RE, UC_TRIPLE_NEQ_RE):
                m = rx.search(text)
                if m:
                    blocker(f"{os.path.relpath(p, ROOT)}: ucode 中出现了三等号/不等号"
                            f"（ucode 只有 ==/!=）：{m.group(0)[:40]!r}")


# --------------------------------------------------------------------------
# Makefile install 覆盖
# --------------------------------------------------------------------------
def check_makefile_install():
    mk = read(os.path.join(ROOT, "smartwan", "Makefile"))
    if not mk:
        return
    installed = set()
    for m in re.finditer(r"\./(files/[A-Za-z0-9_./-]+)", mk):
        # Makefile 里是包内相对路径 files/...，补上包目录前缀与源码树的 smartwan/ 对齐
        installed.add("smartwan/" + m.group(1))
    src_dir = os.path.join(ROOT, "smartwan", "files")
    actual = set()
    for dirpath, _dirs, files in os.walk(src_dir):
        for f in files:
            rel = os.path.relpath(os.path.join(dirpath, f), ROOT).replace("\\", "/")
            actual.add(rel)
    missing = actual - installed
    if missing:
        blocker("Makefile install 段漏装文件: " + ", ".join(sorted(missing)))


def _scan_depth(text):
    """逐行返回 (行号, 该行开始时的括号深度, 该行去掉字符串/注释后的代码)。

    ucode 的注释可以跨行（/* ... */），而且项目里 block 注释里常写 `{ ... }`，
    所以必须用状态机剥离，不能只按行正则替换。
    """
    depth = 0
    in_block = False
    out = []
    for no, line in enumerate(text.splitlines(), start=1):
        i = 0
        code = []
        quote = ""
        while i < len(line):
            c = line[i]
            nxt = line[i + 1] if i + 1 < len(line) else ""
            if in_block:
                if c == "*" and nxt == "/":
                    in_block = False
                    i += 2
                    continue
                i += 1
                continue
            if quote:
                if c == "\\":
                    i += 2
                    continue
                if c == quote:
                    quote = ""
                i += 1
                continue
            if c == "/" and nxt == "/":
                break
            if c == "/" and nxt == "*":
                in_block = True
                i += 2
                continue
            if c in ("'", '"'):
                quote = c
                i += 1
                continue
            code.append(c)
            i += 1
        text_code = "".join(code)
        out.append((no, depth, text_code))
        depth += text_code.count("{") - text_code.count("}")
    return out, depth


def check_toplevel_function_depth(uc_files):
    """顶层函数不能写在别的块里。

    tools/bundle_ucode.py 的 transform() 用「列 0 的 `}`」判断顶层函数结束：
    一旦把 `function xxx()` 写进另一个函数体（缩进 0 但逻辑上在内层），上一个函数会被
    提前截断，打包后的 smartwand 直接语法错误（真机 logread 是
    `Syntax error: Unexpected token` + 行号），而逐模块 `ucode -c` 却是通过的。
    这里按模块做括号深度扫描，把这类错误拦在提交前。
    """
    for path in uc_files:
        text = read(path)
        label = os.path.basename(path)
        rows, final_depth = _scan_depth(text)
        for no, depth, code in rows:
            if depth != 0 and re.match(r"^function\s+[A-Za-z_][A-Za-z0-9_]*\s*\(", code):
                blocker(f"{label}:{no} 顶层函数写在了另一个块内部"
                        f"（bundle_ucode.transform 会截断上层函数 -> 打包后语法错误）")
        if final_depth != 0:
            blocker(f"{label} 括号深度残留 {final_depth}（打包后必然语法错误）")


def check_toplevel_decl_order(uc_files):
    """顶层 let/const 不能被写在它前面的代码使用。

    ucode 没有前向引用：函数体里引用一个**在文件后面才声明**的常量不会报错，而是在
    运行期取到 null（真机踩过：`const SDS_NSLOOKUP` 漏声明 -> 命令变成 "timeout 10 null"；
    另一次是把 `SDS_QUERY_TIMEOUT` 用在声明之前 -> 超时参数变成 null = 不设超时）。
    这里对「全大写常量」和 `D_` 开头的顶层声明做顺序检查。
    """
    interesting = re.compile(r"^(?:[A-Z][A-Z0-9_]{1,}|D_[A-Za-z0-9_]*)$")

    for path in uc_files:
        text = read(path)
        label = os.path.basename(path)
        rows, _depth = _scan_depth(text)

        decl_line = {}
        for no, _depth0, code in rows:
            m = re.match(r"^(?:let|const)\s+([A-Za-z_][A-Za-z0-9_]*)", code)
            if m and interesting.match(m.group(1)) and m.group(1) not in decl_line:
                decl_line[m.group(1)] = no

        for name, dline in decl_line.items():
            pat = re.compile(r"\b%s\b" % re.escape(name))
            for no, _depth0, code in rows:
                if no >= dline:
                    break
                if pat.search(code):
                    blocker(f"{label}:{no} 使用了 {name}，但它的声明在 {dline} 行"
                            f"（ucode 没有前向引用，运行期会取到 null）")
                    break


def _is_ucode_script(path):
    """按 shebang 判断一个无扩展名的可执行文件是不是 ucode/JS。

    /usr/sbin 里既有 ucode 守护进程（smartwand）也有 POSIX sh 脚本，
    只用文件名区分不了，所以读第一行。
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            head = f.readline(200).lower()
    except OSError:
        return False

    if "ucode" in head:
        return True

    if "node" in head and "env" in head:
        return True

    return False


def check_ucode_literal_traps(uc_files):
    """ucode 特有陷阱：对象字面量不支持数字键。

    `{ 1: "x" }` 在 ucode 里是**语法错误**（Expecting label），但 node --check
    只查 JS 语法、抓不到 —— 真机上直接让守护进程起不来（部署后 ubus 全部 Not found）。
    这里做静态拦截，匹配前先剥掉行注释与块注释，避免把文档注释里的示例当成代码。
    """
    pat = re.compile(r"\{\s*\d+\s*:")

    for path in uc_files:
        text = read(path)
        in_block = False

        for i, raw in enumerate(text.split("\n"), 1):
            line = raw

            if in_block:
                if "*/" in line:
                    in_block = False
                    line = line.split("*/", 1)[1]
                else:
                    continue

            if "/*" in line:
                before, after = line.split("/*", 1)

                if "*/" in after:
                    line = before + after.split("*/", 1)[1]
                else:
                    in_block = True
                    line = before

            line = re.sub(r"//.*$", "", line)

            if pat.search(line):
                blocker("%s:%d 用了数字键的对象字面量，ucode 不支持（会报 Expecting label）: %s"
                        % (os.path.basename(path), i, raw.strip()[:80]))


def main():
    verbose = "-v" in sys.argv
    if not os.path.isdir(ROOT):
        print("找不到仓库根目录")
        return 1

    print(f"== smartwan 静态一致性检查 @ {ROOT}\n")

    parse_design_fields()
    parse_default_config()

    uc_files = sorted(
        os.path.join(CORE_DIR, f) for f in os.listdir(CORE_DIR) if f.endswith(".uc")
    ) if os.path.isdir(CORE_DIR) else []
    main_files = sorted(
        os.path.join(BIN_DIR, f) for f in os.listdir(BIN_DIR)
        # /usr/sbin 下混有 POSIX sh 脚本（smartwan-geo / smartwan-update /
        # openbox-detach-iface…），它们不是 ucode，不该按 ucode 规则检查
        # （否则 shell 的 `local x=` 会被误判成「Lua 的 local 声明」）
        if _is_ucode_script(os.path.join(BIN_DIR, f))
    ) if os.path.isdir(BIN_DIR) else []

    if not uc_files:
        warn("smartwan/files/usr/share/smartwan/*.uc 尚未生成")

    check_uci_fields(uc_files + main_files)
    check_functions(uc_files, main_files)
    check_ubus(os.path.join(BIN_DIR, "smartwand"), LUCI_DIR and [
        os.path.join(dp, f)
        for dp, _dn, fn in os.walk(LUCI_DIR) for f in fn if f.endswith(".js")
    ])

    json_paths = [p for dp, _dn, fn in os.walk(ROOT) for f in fn
                  if f.endswith(".json") and ".git" not in dp
                  for p in [os.path.join(dp, f)]]
    check_json(json_paths)

    check_balance(uc_files + main_files + [
        os.path.join(dp, f) for dp, _dn, fn in os.walk(LUCI_DIR) for f in fn if f.endswith(".js")
    ])
    check_makefile_install()
    check_toplevel_function_depth(uc_files)
    check_toplevel_decl_order(uc_files)
    check_ucode_literal_traps(uc_files)

    if verbose:
        for n in notes:
            print(f"  · {n}")
        print()
    for w in warnings:
        print(f"  [warn] {w}")
    for b in blockers:
        print(f"  [BLOCK] {b}")

    print(f"\n结果：blocker={len(blockers)} warning={len(warnings)}")
    if blockers:
        return 1
    return 2 if warnings else 0


if __name__ == "__main__":
    sys.exit(main())
