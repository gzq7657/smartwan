#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把仓库打成一个可上传的源码包（不需要 git）

用途：没有 git / 无法直接 push 时，生成 dist/smartwan-src-<日期>.tar.gz，
解压后就是完整工作目录（含 README、docs、Makefile、tests、tools）。

用法：python tools/make_tarball.py [--out dist] [--name smartwan-src]
"""

import argparse
import os
import tarfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "__pycache__", "node_modules", "dist", ".syntax-tmp"}
SKIP_SUFFIX = (".pyc", ".pyo", ".ipk", ".apk", ".tar.gz")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="dist")
    ap.add_argument("--name", default="smartwan-src")
    args = ap.parse_args()

    outdir = os.path.join(ROOT, args.out)
    os.makedirs(outdir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M")
    path = os.path.join(outdir, f"{args.name}-{stamp}.tar.gz")

    count = 0
    with tarfile.open(path, "w:gz") as tar:
        for dirpath, dirnames, filenames in os.walk(ROOT):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in sorted(filenames):
                if name.endswith(SKIP_SUFFIX):
                    continue
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, ROOT)
                tar.add(full, arcname=os.path.join("smartwan", rel))
                count += 1

    size = os.path.getsize(path)
    print(f"已生成：{os.path.relpath(path, ROOT)}")
    print(f"文件数：{count}  大小：{size / 1024:.1f} KB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
