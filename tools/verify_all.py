#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""smartwan 全量静态验证（本机没有 OpenWrt 环境时的替代手段）

依次执行：
  1. 契约一致性检查（复用 tools/consistency_check.py）
  2. 括号配平诊断（tools/diag_braces.py）
  3. ucode / LuCI JS 语法检查（用 Node --check；ucode 语法与 ES 高度相近，可作代理验证）
  4. 所有 JSON 可解析
  5. CI YAML 可解析（若装了 PyYAML）
  6. gettext po/pot 条目配平

用法：
    python tools/verify_all.py [-v]
退出码：0 全通过；1 有失败项
"""

import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.abspath(os.getcwd())
sys.path.insert(0, os.path.join(ROOT, "tools"))

RESULTS = []  # (name, ok, detail)


def record(name, ok, detail=""):
    RESULTS.append((name, ok, detail))


def run_step(name, fn):
    try:
        ok, detail = fn()
    except Exception as exc:  # noqa: BLE001
        ok, detail = False, f"异常: {exc}"
    record(name, ok, detail)


# ---------------------------------------------------------------- 1. 契约一致性
def step_consistency():
    import contextlib
    import importlib
    import io

    import consistency_check as cc

    importlib.reload(cc)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = cc.main()
    detail = f"blocker={len(cc.blockers)} warning={len(cc.warnings)}"
    if cc.blockers:
        detail += "；" + " | ".join(cc.blockers[:4])
    return code in (0, 2), detail


# ---------------------------------------------------------------- 2. 括号配平
def step_braces():
    from diag_braces import diag

    bad = []
    for dirpath, _dirs, files in os.walk(ROOT):
        if ".git" in dirpath or "node_modules" in dirpath:
            continue
        for f in files:
            if not (f.endswith((".uc", ".js")) or f in ("smartwand", "smartwan")):
                continue
            p = os.path.join(dirpath, f)
            # shell 的 case 分支以单个 ) 结尾，只看花括号
            is_sh = f in ("smartwan",) or f.endswith(".sh")
            kinds = ("{",) if is_sh else None
            if diag(p, kinds=kinds, quiet=True) != 0:
                bad.append(os.path.relpath(p, ROOT))
    return not bad, ("全部配平" if not bad else "不配平: " + ", ".join(bad))


# ---------------------------------------------------------------- 3. JS/ucode 语法
def find_node():
    cand = shutil.which("node")
    if cand:
        return cand
    base = os.path.expanduser("~/.dsh/dsh-runtimes")
    for dirpath, _dirs, files in os.walk(base):
        if os.path.basename(dirpath) == "bin" and "node.exe" in files:
            return os.path.join(dirpath, "node.exe")
    return None


def step_syntax():
    node = find_node()
    if not node:
        return None, "未找到 node，跳过（在 CI 里请用 node --check 兜底）"
    targets = []
    for dirpath, _dirs, files in os.walk(ROOT):
        if ".git" in dirpath or "node_modules" in dirpath:
            continue
        for f in files:
            if f.endswith((".uc", ".js")):
                targets.append(os.path.join(dirpath, f))
    sbin = os.path.join(ROOT, "smartwan", "files", "usr", "sbin", "smartwand")
    if os.path.exists(sbin):
        targets.append(sbin)

    tmpdir = os.path.join(ROOT, "tools", ".syntax-tmp")
    os.makedirs(tmpdir, exist_ok=True)
    fails = []
    for p in targets:
        tmp = os.path.join(tmpdir, os.path.basename(p).replace(".", "_") + ".js")
        with open(p, "r", encoding="utf-8") as src, open(tmp, "w", encoding="utf-8") as dst:
            data = src.read()
            dst.write(data)
        proc = subprocess.run([node, "--check", tmp], capture_output=True, text=True)
        if proc.returncode != 0:
            first = (proc.stderr or "").strip().splitlines()
            fails.append(f"{os.path.relpath(p, ROOT)}: {first[-1] if first else '?'}")
    # 清理要容错：本地沙箱里可能有别的进程/测试留下的子目录，
    # os.remove 遇到目录会抛异常，把整个静态验证误判成失败。
    for f in os.listdir(tmpdir):
        p = os.path.join(tmpdir, f)
        if os.path.isdir(p):
            shutil.rmtree(p, ignore_errors=True)
        else:
            try:
                os.remove(p)
            except OSError:
                pass
    try:
        os.rmdir(tmpdir)
    except OSError:
        pass
    return not fails, ("全部通过" if not fails else "；".join(fails[:6]))


# ---------------------------------------------------------------- 4. JSON
def step_json():
    bad = []
    for dirpath, _dirs, files in os.walk(ROOT):
        if ".git" in dirpath or "node_modules" in dirpath:
            continue
        for f in files:
            if not f.endswith(".json"):
                continue
            p = os.path.join(dirpath, f)
            try:
                json.load(open(p, encoding="utf-8"))
            except Exception as exc:  # noqa: BLE001
                bad.append(f"{os.path.relpath(p, ROOT)}: {exc}")
    return not bad, ("全部可解析" if not bad else "；".join(bad))


# ---------------------------------------------------------------- 5. YAML
def step_yaml():
    try:
        import yaml  # type: ignore
    except ImportError:
        return None, "未安装 PyYAML，跳过"
    p = os.path.join(ROOT, ".github", "workflows", "build.yml")
    if not os.path.exists(p):
        return False, "build.yml 不存在"
    try:
        doc = yaml.safe_load(open(p, encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return False, f"YAML 非法: {exc}"
    jobs = list((doc or {}).get("jobs", {}).keys())
    return True, f"合法，jobs={jobs}"


# ---------------------------------------------------------------- 6. po/pot
def step_gettext():
    bad = []
    for dirpath, _dirs, files in os.walk(ROOT):
        for f in files:
            if not f.endswith((".po", ".pot")):
                continue
            p = os.path.join(dirpath, f)
            text = open(p, encoding="utf-8").read()
            ids = len(re.findall(r"^msgid ", text, re.M))
            strs = len(re.findall(r"^msgstr ", text, re.M))
            if ids != strs:
                bad.append(f"{os.path.relpath(p, ROOT)}: msgid={ids} msgstr={strs}")
            if "\r" in text:
                bad.append(f"{os.path.relpath(p, ROOT)}: 含 CRLF")
    return not bad, ("条目配平" if not bad else "；".join(bad))


# ---------------------------------------------------------------- 7. 契约回归测试
def step_unittest():
    tests = os.path.join(ROOT, "tests")
    if not os.path.isdir(tests):
        return None, "没有 tests/ 目录，跳过"
    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"],
                          cwd=ROOT, capture_output=True, text=True)
    tail = (proc.stderr or proc.stdout or "").strip().splitlines()
    summary = tail[-1] if tail else ""
    if proc.returncode != 0:
        fails = [ln for ln in tail if ln.startswith(("FAIL:", "ERROR:"))]
        return False, (summary + "；" + " | ".join(fails[:4]))
    return True, summary or "全部通过"


def main():
    verbose = "-v" in sys.argv
    print(f"== smartwan 静态验证 @ {ROOT}\n")

    run_step("契约一致性", step_consistency)
    run_step("括号配平", step_braces)
    run_step("JS/ucode 语法", step_syntax)
    run_step("JSON", step_json)
    run_step("YAML", step_yaml)
    run_step("gettext", step_gettext)
    run_step("契约回归(unittest)", step_unittest)

    failed = 0
    for name, ok, detail in RESULTS:
        if ok is True:
            print(f"[PASS] {name}: {detail}")
        elif ok is None:
            print(f"[SKIP] {name}: {detail}")
        else:
            failed += 1
            print(f"[FAIL] {name}: {detail}")
            if verbose:
                print()
    print(f"\n结论：{len(RESULTS) - failed}/{len(RESULTS)} 通过，failed={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
