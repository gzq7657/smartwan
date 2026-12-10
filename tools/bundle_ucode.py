#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 smartwan 的 ucode 模块打包成单文件守护进程。

为什么需要：
    真机实测（Kwrt 25.12 / ucode 6.x）确认 `include()` 把被包含文件放进**子作用域**，
    顶层 function/let 不会泄漏；`include(path, scope)` 也不往 scope 上挂；`require()`
    只认已安装模块；`import` 需要显式 `export`。因此把 common/model/geo/... 拼成一个
    文件是最小改动、行为最可预测的方案。

用法：
    python tools/bundle_ucode.py          # 生成 smartwan/files/usr/sbin/smartwand
    python tools/bundle_ucode.py --check   # 只校验已提交的产物是否最新（CI 用）
"""

import io
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHARE = os.path.join(ROOT, "smartwan", "files", "usr", "share", "smartwan")
OUT = os.path.join(ROOT, "smartwan", "files", "usr", "sbin", "smartwand")

# 依赖顺序：被依赖者在前。模块之间没有顶层重名（脚本已校验）。
MODULES = [
    "common.uc",
    "model.uc",
    "openbox.uc",
    "geo.uc",
    "route.uc",
    "nft.uc",
    "dns.uc",
    "health.uc",
    "snapshot.uc",
    "txn.uc",
    "proxy.uc",
    "diag.uc",
    "daemon.uc",
]

BANNER = """#!/usr/bin/ucode
// ============================================================================
//  自动生成文件，请勿手改。
//  源码：smartwan/files/usr/share/smartwan/{modules}
//  生成：python tools/bundle_ucode.py
//
//  为什么打成一个文件：真机实测 ucode 的 include() 会把被包含文件放进子作用域，
//  顶层 function/let 不会泄漏给调用方；include(path, scope) 也不往 scope 挂；
//  require() 只认已安装模块、import 需要显式 export。拼成单文件即可共享顶层作用域。
// ============================================================================
"""


def collect_functions():
    """收集所有模块的**顶层**函数名（ucode 不支持前向引用，必须预声明）。"""
    names = []
    for name in MODULES:
        text = io.open(os.path.join(SHARE, name), encoding="utf-8").read()
        names += re.findall(r"^function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", text, re.M)
    dup = [n for n in set(names) if names.count(n) > 1]
    if dup:
        raise SystemExit(f"顶层函数重名，无法打包：{dup}")
    return names


def collect_toplevel_lets():
    names = set()
    for name in MODULES:
        text = io.open(os.path.join(SHARE, name), encoding="utf-8").read()
        names |= set(re.findall(r"^(?:let|const)\s+([A-Za-z_][A-Za-z0-9_]*)", text, re.M))
    return names


def _strip_for_count(line):
    """去掉字符串与注释，仅用于大括号计数。"""
    line = re.sub(r"//.*$", "", line)
    line = re.sub(r"'(\\.|[^'\\])*'", "''", line)
    line = re.sub(r'"(\\.|[^"\\])*"', '""', line)
    return line


def transform(text):
    """把顶层 `function f(...)` 改成 `f = function(...);`。

    两个必须：① ucode 不支持前向引用（所以要预声明 + 赋值，而不是 function 声明）；
    ② ucode 没有 JS 的自动分号插入，函数**表达式**赋值必须以 `;` 收尾。

    块边界用「列 0 的 `}`」识别 —— 本项目所有顶层函数都以行首 `}` 结束，
    嵌套块都是缩进的；这样不会被 nft 规则字符串里的 `{...}` 干扰。
    """
    lines = text.split("\n")
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", line)
        if not m:
            out.append(line)
            i += 1
            continue

        out.append(re.sub(r"^function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                          r"\1 = function(", line))
        i += 1
        # 找到下一个列 0 的 "}"
        while i < len(lines):
            cur = lines[i]
            if cur.rstrip() == "}":
                out.append("};")
                i += 1
                break
            out.append(cur)
            i += 1
        else:
            raise SystemExit(f"函数 {m.group(1)} 没有找到列 0 的结束 `}}`")
    return "\n".join(out)


def prelude(function_names):
    lines = [
        "// 前向引用预声明：真机实测 ucode 不支持「先调用后声明」（报 left-hand side is not a function），",
        "// 因此所有顶层函数先声明为 null，随后按模块顺序赋成函数对象。",
    ]
    chunk = []
    for name in function_names:
        chunk.append(f"{name} = null")
        if len(chunk) >= 6:
            lines.append("let " + ", ".join(chunk) + ";")
            chunk = []
    if chunk:
        lines.append("let " + ", ".join(chunk) + ";")
    return "\n".join(lines) + "\n"


def build():
    funcs = collect_functions()
    clash = sorted(set(funcs) & collect_toplevel_lets())
    if clash:
        raise SystemExit(f"函数名与顶层 let 撞名：{clash}")

    parts = [BANNER.replace("{modules}", " / ".join(MODULES)), prelude(funcs)]
    for name in MODULES:
        path = os.path.join(SHARE, name)
        if not os.path.isfile(path):
            raise SystemExit(f"缺少模块 {name}")
        text = transform(io.open(path, encoding="utf-8").read().rstrip("\n"))
        parts.append(f"\n// ===== {name} " + "=" * max(3, 66 - len(name)) + "\n" + text + "\n")
    return "".join(parts)


def main():
    generated = build()
    if "--check" in sys.argv:
        if not os.path.isfile(OUT):
            print("❌ 缺少生成产物 smartwand，请运行 python tools/bundle_ucode.py")
            return 1
        current = io.open(OUT, encoding="utf-8").read()
        if current != generated:
            print("❌ smartwand 与模块源码不一致（改了 .uc 但没重新打包）")
            return 1
        print("✅ smartwand 产物与模块源码一致")
        return 0

    io.open(OUT, "w", encoding="utf-8", newline="\n").write(generated)
    print(f"已生成 {os.path.relpath(OUT, ROOT)}：{len(generated)} 字节 / {len(MODULES)} 个模块")
    return 0


if __name__ == "__main__":
    sys.exit(main())
