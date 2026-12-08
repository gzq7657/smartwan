#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`scripts/ci_verify_pkg.py` 的单元测试（**真的跑**，不联网、不需要 SDK）。

为什么要专门测这个脚本：
    它是 CI 唯一的产物把关点，历史上因为「假定包封装格式」误判过好几次
    （.apk 是 ADB 二进制封装 → 解不开；.ipk 是 gzip 外层 tar 套 data.tar.gz
    → sh 版本取不到内层）。这些都能在这里用构造出来的假包复现，
    不必等 20 分钟的 CI 才知道校验器本身对不对。

构造的假包结构与 OpenWrt 25.12 的真实产物一致：
    .ipk  = gzip 外层 tar { ./debian-binary, ./data.tar.gz, ./control.tar.gz }
    其中 data.tar.gz 里是真正的文件树。
"""

import contextlib
import gzip
import io
import os
import sys
import tarfile
import shutil
import tempfile
import unittest
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import ci_verify_pkg as V  # noqa: E402

REQ = V.REQUIRED


def _tmpdir():
    """挑一个**真的可写**的临时目录。

    注意：本机会话的沙箱里，`tempfile.mkdtemp()` 建出来的目录反而写不进文件
    （实测 PermissionError），所以退回到「在仓库里已被 .gitignore 忽略的
    tests/.tmp-work/ 下手动建目录」（.gitignore 已忽略）。
    """
    def writable(d):
        try:
            probe = os.path.join(d, ".write-probe")
            with open(probe, "wb") as fh:
                fh.write(b"x")
            os.unlink(probe)
            return True
        except OSError:
            return False

    cands = []
    try:
        cands.append(tempfile.mkdtemp())
    except OSError:
        pass
    base = os.path.join(ROOT, "tests", ".tmp-work")
    try:
        os.makedirs(base, exist_ok=True)
        cands.append(os.path.join(base, "t-%d-%s" % (os.getpid(), uuid.uuid4().hex[:8])))
        os.makedirs(cands[-1], exist_ok=True)
    except OSError:
        pass

    for d in cands:
        if writable(d):
            return d
        shutil.rmtree(d, ignore_errors=True)
    raise RuntimeError("找不到可写的临时目录")


def _tar_bytes(members):
    """members: [(name, bytes)] -> 未压缩 tar 字节"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def make_ipk(path, files, *, with_control=True):
    """按 25.12 的真实封装造一个 ipk。files: {包内路径: bytes}"""
    members = [("./" + p.lstrip("./"), d) for p, d in files.items()]
    data_tgz = gzip.compress(_tar_bytes(members), mtime=0)
    control_tgz = gzip.compress(
        _tar_bytes([("./control", b"Package: smartwan\n"), ("./conffiles", b"")]), mtime=0)
    outer = [("./debian-binary", b"2.0\n")]
    if with_control:
        outer.append(("./control.tar.gz", control_tgz))
    outer.append(("./data.tar.gz", data_tgz))
    with open(path, "wb") as fh:
        fh.write(gzip.compress(_tar_bytes(outer), mtime=0))


def make_ar_ipk(path, files):
    """传统 ipk：ar 归档 + data.tar.gz（三成员）。"""
    data_tgz = gzip.compress(_tar_bytes([("./" + p.lstrip("./"), d) for p, d in files.items()]),
                             mtime=0)
    control_tgz = gzip.compress(_tar_bytes([("./control", b"Package: smartwan\n")]), mtime=0)

    def ar_member(name, body):
        hdr = ("%-16s%-12s%-6s%-6s%-8s%-10d`\n" % (name, "0", "0", "0", "100644", len(body)))
        hdr = hdr.encode("ascii")[:60]
        pad = b"\n" if len(body) % 2 else b""
        return hdr + body + pad

    with open(path, "wb") as fh:
        fh.write(b"!<arch>\n")
        fh.write(ar_member("debian-binary", b"2.0\n"))
        fh.write(ar_member("control.tar.gz", control_tgz))
        fh.write(ar_member("data.tar.gz", data_tgz))


# 用不可压缩内容：gzip 后体积才接近真实包（体积判据要求 >= 50KB）
_RND = os.urandom(200_000)
FULL = {
    "/usr/sbin/smartwand": b"#!/usr/bin/ucode\n" + _RND,
    "/usr/sbin/smartwan-cidr": b"\x7fELF" + _RND[:40_000],
    "/usr/sbin/smartwan-probe": b"\x7fELF" + _RND[:20_000],
    "/usr/sbin/smartwan-geo": b"#!/bin/sh\n" + _RND[:10_000],
    "/etc/config/smartwan": b"config settings 'settings'\n",
}


class TestPayloadListing(unittest.TestCase):
    def setUp(self):
        self.tmp = _tmpdir()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_gzip_outer_tar_ipk_2512_style(self):
        """25.12 封装：gzip 外层 tar + data.tar.gz 内层。"""
        p = os.path.join(self.tmp, "a.ipk")
        make_ipk(p, FULL)
        names = [V._norm_entry(n) for n in V.ipk_payload_names(p)]
        for req in REQ:
            self.assertTrue(V._entry_matches(req, names),
                            "%s 不在解出的条目里：%s" % (req, names[:10]))

    def test_traditional_ar_ipk(self):
        """传统封装：ar + data.tar.gz 也必须能解。"""
        p = os.path.join(self.tmp, "b.ipk")
        make_ar_ipk(p, FULL)
        names = [V._norm_entry(n) for n in V.ipk_payload_names(p)]
        for req in REQ:
            self.assertTrue(V._entry_matches(req, names), "%s 缺失" % req)

    def test_apk_adb_is_unreadable(self):
        """ADB 封装（.apk）内容列不出来 —— 必须返回 []，不能假装读到。"""
        p = os.path.join(self.tmp, "c.apk")
        with open(p, "wb") as fh:
            fh.write(bytes.fromhex("41444264") + b"\x00\x01\x02" * 100)
        self.assertEqual(V.ipk_payload_names(p), [])


class TestVerifyCli(unittest.TestCase):
    def setUp(self):
        self.tmp = _tmpdir()
        self.sdk = os.path.join(self.tmp, "sdk")
        self.pkgdir = os.path.join(self.sdk, "bin", "packages", "x86_64", "smartwan")
        os.makedirs(self.pkgdir)
        os.makedirs(os.path.join(self.sdk, "build_dir"))

    def _run(self, *args):
        """跑校验器，吞掉它打到 stdout 的报告（测试只需要退出码）。"""
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = V.main(["--sdk", self.sdk] + list(args))
        self.last_report = buf.getvalue()
        return rc

    def test_full_ipk_passes_and_checks_format(self):
        make_ipk(os.path.join(self.pkgdir, "smartwan_1.0-r1_x86_64.ipk"), FULL)
        self.assertEqual(self._run("--fmt", "ipk"), 0)

    def test_missing_file_fails(self):
        broken = dict(FULL)
        del broken["/usr/sbin/smartwan-cidr"]
        make_ipk(os.path.join(self.pkgdir, "smartwan_1.0-r1_x86_64.ipk"), broken)
        self.assertEqual(self._run("--fmt", "ipk"), 1, "缺 smartwan-cidr 必须判失败")

    def test_format_mismatch_fails(self):
        """请求 ipk 但只有 .apk —— 就是「ipk job 产出 apk」那个假产物 bug。"""
        with open(os.path.join(self.pkgdir, "smartwan_1.0-r1_x86_64.apk"), "wb") as fh:
            fh.write(bytes.fromhex("41444264") + b"\x00" * (60 * 1024))
        self.assertEqual(self._run("--fmt", "ipk"), 1)

    def test_no_package_fails(self):
        self.assertEqual(self._run("--fmt", "apk"), 1)

    def test_tiny_package_fails(self):
        make_ipk(os.path.join(self.pkgdir, "smartwan_1.0-r1_x86_64.ipk"),
                 {"/usr/sbin/smartwand": b"x"})
        self.assertEqual(self._run("--fmt", "ipk"), 1, "体积过小必须判失败")


if __name__ == "__main__":
    unittest.main()
