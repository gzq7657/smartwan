#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CI：核对 smartwan 包产物「真的带上了该带的文件」，与包封装格式解耦。

用法：
    python3 scripts/ci-verify-pkg.py --sdk sdk --fmt ipk
    python3 scripts/ci-verify-pkg.py --sdk sdk            # 不校验格式

退出码：0 通过 / 1 失败。

---------------------------------------------------------------------------
为什么用 Python 而不是 sh（都是踩出来的）
---------------------------------------------------------------------------
1. `.apk` 是 apk-tools v3 的 **ADB 二进制封装**（首 4 字节 "ADBd"）。实测下载
   官方 25.12.6 的包做字节分析：全文没有任何明文路径，载荷块是压缩/加密的 ——
   tar 类工具一律列不出内容，所以 apk 的内容核不了（只能靠 smoke job 的
   QEMU 安装做端到端验证）。
2. `.ipk` 在 25.12 是 **gzip 外层 tar**（`scripts/ipkg-build` 原文）：
       ( cd tmp && tar -cf - ./debian-binary ./data.tar.gz ./control.tar.gz | gzip -n - > x.ipk )
   也就是外层 gzip tar 里含 debian-binary / data.tar.gz / control.tar.gz 三个成员
   （25.12 已从传统的 `ar` 归档改成 tar 外层）；传统 ipk 仍是 ar + data.tar.gz。
   所以 ipk **可以**做文件级断言。
   用 sh 解这层嵌套（`--wildcards` / `-O` 组合）在 GNU tar 上实测取不到内层，
   且 sh 版本没法在本机（Windows）真跑 —— 换成 Python 的 tarfile 一步到位，
   还能在本地用构造出来的假 ipk 做单元测试（见 tests/test_ci_and_packaging.py）。
3. 打包暂存目录（`apk mkpkg --files` 指向的 ipkg-*/smartwan）与 `PKG_BUILD_DIR`
   都会在 `make package/…/compile` 结束时被清掉 —— 都不能当判据，
   只能作「还在就顺带看一眼」的加分项。
---------------------------------------------------------------------------
"""

import argparse
import io
import os
import sys
import tarfile

# 必需文件（相对包根）。少任何一个，装上去都是坏的：
#   smartwand        守护进程（bundle_ucode.py 拼出的单文件）
#   smartwan-cidr    GEO 合并工具（C）
#   smartwan-probe   探测器（C，健康检测 / 时延测量）
#   smartwan-geo     GEO 拉取 / 原子替换（sh）
#   /etc/config/smartwan  默认配置（conffile）
REQUIRED = [
    "/usr/sbin/smartwand",
    "/usr/sbin/smartwan-cidr",
    "/usr/sbin/smartwan-probe",
    "/usr/sbin/smartwan-geo",
    "/etc/config/smartwan",
]

# 体积下限（字节）：smartwand 单文件就有 200KB+（ucode 拼包），
# 远低于这个数说明包基本是空的。luci 界面包（all）不适用此判据。
MIN_PKG_SIZE = 51200

# 认得的封装魔数
MAGIC_AR = "213c617263683e"        # "!<arch>"
MAGIC_ADB = "41444264"             # "ADBd"（apk-tools v3 ADB 封装）
MAGIC_GZIP = "1f8b"                # gzip（25.12 的 ipk 外层 / 旧 apk）


def _ar_member(path, want):
    """从 ar 归档里取出某个成员（传统 ipk 的 data.tar.gz）。取不到返回 None。"""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if not data.startswith(b"!<arch>\n"):
        return None
    off = 8
    while off + 60 <= len(data):
        hdr = data[off:off + 60]
        try:
            name = hdr[0:16].decode("utf-8", "replace").strip()
            size = int(hdr[48:58].decode("ascii", "replace").strip() or "0")
        except (ValueError, UnicodeDecodeError):
            return None
        body = data[off + 60: off + 60 + size]
        if name.split("/")[0] == want:
            return body
        off += 60 + size + (size & 1)
    return None


def _norm_entry(name):
    """把包内条目名归一成 `/a/b` 形式。

    tar 出来的条目是 `usr/sbin/smartwand` 或 `./usr/sbin/smartwand`，
    而 REQUIRED 写的是 `/usr/sbin/smartwand` —— 不归一就永远对不上
    （这正是上一版 sh 校验器把所有文件都判成「缺少」的原因，已被单元测试抓出）。
    """
    n = name.strip()
    while n.startswith("./"):
        n = n[2:]
    if not n.startswith("/"):
        n = "/" + n
    return n.rstrip("/")


def _entry_matches(required, entries):
    """required 是 `/usr/sbin/smartwand`；entries 是归一后的条目集合。"""
    want = _norm_entry(required)
    for e in entries:
        if e == want or e.endswith(want):
            return True
    return False


def ipk_payload_names(path):
    """返回 .ipk 里「真实文件树」的条目名列表；拿不到内容返回 []。"""
    # ① 外层 tar（25.12 的 gzip tar；也可能是未压缩 tar）
    try:
        with tarfile.open(path, "r:*") as outer:
            names = outer.getnames()
            target = None
            for n in names:
                base = os.path.basename(n.rstrip("/"))
                if base in ("data.tar.gz", "data.tar.zst", "data.tar.xz",
                            "data.tar.bz2", "data.tar"):
                    target = n
                    break
            if target is not None:
                fobj = outer.extractfile(target)
                if fobj is not None:
                    with tarfile.open(fileobj=io.BytesIO(fobj.read())) as inner:
                        return inner.getnames()
            # 外层没有 data.tar.*：外层本身就是文件树（个别变体）
            return names
    except (tarfile.TarError, OSError):
        pass

    # ② 传统 ipk：ar + data.tar.gz
    body = _ar_member(path, "data.tar.gz")
    if body:
        try:
            with tarfile.open(fileobj=io.BytesIO(body)) as inner:
                return inner.getnames()
        except tarfile.TarError:
            return []
    return []


def find_packages(pkgs_dir):
    """所有 smartwan 相关包（主包 + luci 界面包），按路径排序。"""
    out = []
    for dirpath, _dirs, names in os.walk(pkgs_dir):
        for n in sorted(names):
            if not n.endswith((".apk", ".ipk")):
                continue
            if "smartwan" not in n:
                continue
            out.append(os.path.join(dirpath, n))
    return sorted(out)


def magic_of(path):
    with open(path, "rb") as fh:
        head = fh.read(8)
    return head.hex()


def main(argv=None):
    ap = argparse.ArgumentParser(description="核对 smartwan 包产物")
    ap.add_argument("--sdk", default="sdk", help="SDK 根目录（默认 sdk）")
    ap.add_argument("--fmt", default="", help="本次请求的包格式 apk|ipk（不传则不校验格式）")
    args = ap.parse_args(argv)

    pkgs_dir = os.path.join(args.sdk, "bin", "packages")
    build_dir = os.path.join(args.sdk, "build_dir")
    fail = False

    print("== 1) 包文件（请求格式: %s）" % (args.fmt or "未指定"))
    packages = find_packages(pkgs_dir) if os.path.isdir(pkgs_dir) else []
    if not packages:
        print("::error::%s 下没有任何 smartwan 包（构建没有产出产物）" % pkgs_dir)
        return 1

    apk_n = ipk_n = 0
    for p in packages:
        size = os.path.getsize(p)
        magic = magic_of(p)
        print("  %s  %d 字节  魔数=%s" % (p, size, magic))
        if p.endswith(".apk"):
            apk_n += 1
        else:
            ipk_n += 1

        if "luci-app-smartwan" in os.path.basename(p):
            print("  （luci 界面包，只做格式计数）")
            continue

        if size < MIN_PKG_SIZE:
            print("::error::%s 体积异常（%d 字节；smartwand 单文件就 200KB+，包不可能这么小）"
                  % (p, size))
            fail = True

        if p.endswith(".ipk"):
            # 25.12 是 gzip 外层 tar；传统是 ar
            if not (magic.startswith(MAGIC_GZIP) or magic.startswith(MAGIC_AR)):
                print("::warning::%s 魔数既不是 gzip 也不是 ar（%s）" % (p, magic))
        else:
            if not (magic.startswith(MAGIC_ADB) or magic.startswith(MAGIC_GZIP)):
                print("::warning::%s 魔数不是 ADBd/gzip（%s），apk 封装可能又变了" % (p, magic))

    print("  小结：共 %d 个包（apk=%d ipk=%d）" % (len(packages), apk_n, ipk_n))

    # ---------------- 2) 格式必须与请求一致 ----------------
    # 专抓一个真实 bug：SDK 会在每次 make 前按默认值重算 .config，
    # 导致 fmt=ipk 的 job 实际产出 .apk（名字叫 ipk、内容是 apk 的假产物）。
    if args.fmt:
        print("== 2) 包格式校验")
        if args.fmt == "ipk":
            if ipk_n == 0:
                print("::error::请求 ipk，但产物里没有 .ipk（只有 apk=%d）" % apk_n)
                print("::error::CONFIG_USE_APK 没被关掉：见 scripts/ci-build.sh 里「冻结 .config」那段")
                fail = True
            else:
                print("  OK  有 %d 个 .ipk" % ipk_n)
        elif args.fmt == "apk":
            if apk_n == 0:
                print("::error::请求 apk，但产物里没有 .apk（只有 ipk=%d）" % ipk_n)
                fail = True
            else:
                print("  OK  有 %d 个 .apk" % apk_n)

    # ---------------- 3) 内容核对 ----------------
    print("== 3) 包内容核对")
    checked = 0
    for p in packages:
        if not p.endswith(".ipk"):
            continue
        if "luci-app-smartwan" in os.path.basename(p):
            continue
        print("  --- %s" % p)
        names = [_norm_entry(n) for n in ipk_payload_names(p)]
        if not names:
            print("::warning::无法列出 %s 的内容（封装又变了？），跳过文件级核对" % p)
            continue
        checked += 1
        missing = []
        for req in REQUIRED:
            if _entry_matches(req, names):
                print("    OK   %s" % req)
            else:
                print("::error::   缺少 %s" % req)
                missing.append(req)
                fail = True
        if missing:
            print("::error::%s 缺少必需文件: %s" % (p, " ".join(missing)))
            print("---- 包里实际的条目（前 60 行，用于排障）----")
            for n in names[:60]:
                print("    " + n)
            print("---- 完 ----")

    if apk_n and not checked:
        # 明确说明交给谁验证，避免被误解成「没校验」
        print("  notice：.apk 是 ADB 二进制封装（内容压缩，无法离线列清单），")
        print("          其内容由 smoke job 的 QEMU 安装做端到端验证。")

    # ---------------- 4) 加分项 ----------------
    print("== 4) 附加核对（存在才看，属加分项）")
    extra = 0
    for dirpath, dirs, _names in os.walk(build_dir):
        for d in list(dirs):
            base = d
            parent = os.path.basename(dirpath)
            if base != "smartwan":
                continue
            if not (parent.startswith("apk-") or parent.startswith("ipkg-")
                    or parent.startswith("ipk-")):
                continue
            extra += 1
            full = os.path.join(dirpath, d)
            missing = [r for r in REQUIRED if not os.path.exists(full + r)]
            if missing:
                print("::error::%s 缺少必需文件: %s" % (full, " ".join(missing)))
                fail = True
            else:
                print("  OK   %s" % full)
    for d in sorted(os.listdir(build_dir)) if os.path.isdir(build_dir) else []:
        full = os.path.join(build_dir, d)
        if not (os.path.isdir(full) and d.startswith("smartwan-")):
            continue
        extra += 1
        for b in ("smartwan-probe", "smartwan-cidr"):
            binp = os.path.join(full, b)
            if os.access(binp, os.X_OK):
                print("  OK   %s" % binp)
            else:
                print("  notice：%s 不在（打包完成后构建目录会被清理，属正常）" % binp)
    if extra == 0:
        print("  notice：暂存目录/构建目录都已被清理（正常现象），本项跳过。")

    if fail:
        print("::error::产物核对失败")
        return 1
    print("OK: 产物核对通过（包已生成、格式正确%s）"
          % ("、ipk 已做文件级核对" if checked else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
