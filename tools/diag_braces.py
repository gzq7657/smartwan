#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""括号配平诊断：剥离字符串/注释/正则字面量后逐行给出深度与不平衡位置。

用法：python tools/diag_braces.py <file> [more files...]
"""
import re
import sys


def strip_literals(src):
    out = []
    i, n = 0, len(src)
    while i < n:
        ch = src[i]
        if ch in "'\"`":
            quote = ch
            i += 1
            while i < n:
                if src[i] == "\\":
                    i += 2
                    continue
                if src[i] == quote:
                    i += 1
                    break
                i += 1
            out.append(" ")
            continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
            out.append(" ")
            continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def diag(path, kinds=None, quiet=False):
    src = open(path, encoding="utf-8").read()
    stripped = strip_literals(src)
    pairs = {"{": "}", "(": ")", "[": "]"}
    if kinds:
        pairs = {k: pairs[k] for k in kinds if k in pairs}
    depth = {k: 0 for k in pairs}
    if not quiet:
        print(f"== {path}")
    for no, line in enumerate(stripped.splitlines(), 1):
        for ch in line:
            if ch in pairs:
                depth[ch] += 1
            elif ch in pairs.values():
                for opener in pairs:
                    if pairs[opener] == ch:
                        depth[opener] -= 1
        if not quiet and any(v < 0 for v in depth.values()):
            print(f"  line {no}: 深度变负 {depth} -> {src.splitlines()[no-1].strip()[:100]}")
    if not quiet:
        print(f"  最终深度 {depth}")
    total = sum(abs(v) for v in depth.values())
    if not quiet:
        print(f"  结论: {'配平' if total == 0 else '不配平'}")
    return total


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    bad = sum(diag(p) for p in sys.argv[1:])
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
