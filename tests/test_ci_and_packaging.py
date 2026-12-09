#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CI 与打包布局的离线校验（不联网、不需要 GitHub / SDK）

覆盖两件「一旦写错就要等 CI 跑 20 分钟才发现」的事：
  1. `.github/workflows/build.yml` 的结构与引用（job/needs/matrix/脚本路径/动作版本）
  2. 两个 Makefile 的安装清单与仓库实际文件是否对得上（漏装 = 装上去跑不起来）

运行：python -m unittest discover -s tests -v
"""

import fnmatch
import os
import re
import unittest

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WF = os.path.join(ROOT, ".github", "workflows", "build.yml")
MK = os.path.join(ROOT, "smartwan", "Makefile")
LUCI_MK = os.path.join(ROOT, "luci-app-smartwan", "Makefile")
FILES_DIR = os.path.join(ROOT, "smartwan", "files")
LUCI_DIR = os.path.join(ROOT, "luci-app-smartwan")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class TestWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = read(WF)
        cls.wf = yaml.safe_load(cls.raw)
        cls.jobs = cls.wf.get("jobs", {})

    def test_triggers(self):
        # YAML 1.1 会把裸 on 解析成 True，两种写法都兜住
        trig = self.wf.get("on") or self.wf.get(True)
        self.assertIsInstance(trig, dict, "workflow 缺少 on 触发定义")
        self.assertIn("push", trig, "缺少 push 触发（推送后应自动构建）")
        self.assertIn("workflow_dispatch", trig, "缺少手动触发（便于重跑）")

    def test_expected_jobs(self):
        self.assertEqual(sorted(self.jobs),
                         ["build-primary", "build-rest", "cidr-unit", "release", "smoke"])

    # 两种包名约定并存（实测）：
    #   apk：smartwan-1.0.4-r1.apk / luci-app-smartwan-1.0.4-r1.apk        ← 连字符
    #   ipk：smartwan_1.0.4-r1_x86_64.ipk / luci-app-smartwan_1.0.4-r1_all.ipk ← 下划线
    PKG_NAMES = [
        "smartwan-1.0.4-r1.apk",
        "smartwan_1.0.4-r1_x86_64.ipk",
        "luci-app-smartwan-1.0.4-r1.apk",
        "luci-app-smartwan_1.0.4-r1_all.ipk",
    ]

    def test_artifact_globs_match_both_naming_conventions(self):
        """artifact 的 glob 必须同时命中 apk（连字符）与 ipk（下划线）。

        踩过两次：
          ① 通配 `sdk/bin/packages/**/*.apk` → 把全部依赖包（libc/nftables/ucode/
             libncurses…）也收进来，smoke 拷进 QEMU 镜像把 ext4 撑爆
             （`cp: No space left on device`），Release 也会混进依赖包；
          ② 改成 `smartwan_*.apk` → **漏掉 apk**（包名是 `smartwan-1.0.4-r1.apk`），
             3 个 apk job 全在 upload-artifact 步骤报 `No files were found`。
        """
        for name in ("build-primary", "build-rest"):
            steps = self.jobs[name]["steps"]
            uploads = [s for s in steps
                       if str(s.get("uses", "")).startswith("actions/upload-artifact")]
            self.assertTrue(uploads, f"{name} 缺少 upload-artifact")
            path = str(uploads[0].get("with", {}).get("path", ""))
            globs = [ln.strip().split("/")[-1] for ln in path.splitlines() if ln.strip()]
            for sample in self.PKG_NAMES:
                self.assertTrue(
                    any(fnmatch.fnmatch(sample, g) for g in globs),
                    f"{name} 的 artifact glob {globs} 匹配不到真实包名 {sample}")
            # 不能是「通配全部包」——那会把依赖包也收进来
            for g in globs:
                self.assertNotEqual(g, "*.apk", f"{name} 的 glob 不能通配全部 apk")
                self.assertNotEqual(g, "*.ipk", f"{name} 的 glob 不能通配全部 ipk")

    def test_release_only_on_tags_and_needs_verified_builds(self):
        """Release 只在推 v* tag 时发，且必须等三个 build/smoke job 全绿。

        设计取舍：push 到 main 只产 7 天过期的 artifact，不产生版本记录 ——
        否则每次提交都是一个「版本」，tag 就没意义了；宁可没有 Release，
        也不要发一个没被 build/smoke 验过的包。
        """
        rel = self.jobs["release"]
        # 只在 tag 上触发
        self.assertIn("refs/tags/", str(rel.get("if")), "release 必须限定在 tag 上触发")
        need = rel.get("needs")
        need = [need] if isinstance(need, str) else list(need or [])
        self.assertEqual(sorted(need), ["build-primary", "build-rest", "smoke"],
                         "release 必须等三个 job 全绿")
        # 顶层是 contents: read，Release 需要 job 级提权
        self.assertEqual((rel.get("permissions") or {}).get("contents"), "write",
                         "release job 需要 contents: write")
        raw = str(rel)
        self.assertIn("softprops/action-gh-release@v2", raw, "缺少创建 Release 的 action")
        # 预发布判定不能用「含 -」——版本约定 v1.0.4-r1 永远带 -rN，会被误标成 prerelease
        self.assertIn("-rc", raw, "prerelease 判定应认 -rc/-beta/-alpha/-pre 这类明确标记")
        self.assertIn("SHA256SUMS", raw, "Release 资产应带校验和")

    def test_needs_are_valid(self):
        for name, job in self.jobs.items():
            need = job.get("needs") or []
            if isinstance(need, str):
                need = [need]
            for n in need:
                self.assertIn(n, self.jobs, f"job {name} 的 needs 指向不存在的 {n}")

    def test_every_step_has_run_or_uses(self):
        for name, job in self.jobs.items():
            steps = job.get("steps") or []
            self.assertTrue(steps, f"job {name} 没有 steps")
            for idx, step in enumerate(steps):
                has_run = "run" in step
                has_uses = "uses" in step
                self.assertEqual(has_run, not has_uses,
                                 f"job {name} 第 {idx + 1} 步必须二选一（run / uses）：{step}")

    def test_action_versions_pinned(self):
        for m in re.finditer(r"uses:\s*([A-Za-z0-9_.-]+)@(\S+)", self.raw):
            action, ver = m.group(1), m.group(2)
            self.assertRegex(ver, r"^v\d+(\.\d+)*$", f"动作 {action} 的版本应固定为主版本，实际 {ver}")

    def test_primary_builds_first_then_the_rest(self):
        """两阶段构建：x86_64/ipk 先单跑（探针），绿了才并行其余 5 个组合。

        6 个组合同时开跑时，一个共同错误会一次烧掉 6 份 20 分钟 runner 时间，
        而且 6 条红叉会把真正原因埋掉（实测踩过：产物校验误判全矩阵失败）。
        """
        primary = self.jobs["build-primary"]
        rest = self.jobs["build-rest"]

        # 探针只编一个组合，且必须是 x86_64 + ipk（官方包与自制固件都要，先验最典型的一个）
        penv = primary.get("env") or {}
        self.assertEqual(penv.get("ARCH"), "x86_64", "探针必须是 x86_64")
        self.assertEqual(penv.get("FMT"), "ipk", "探针必须是 ipk")
        self.assertNotIn("strategy", primary, "探针 job 不应有矩阵（只编一个组合）")

        # 其余 5 个组合必须等探针
        self.assertEqual(rest.get("needs"), "build-primary",
                         "build-rest 必须 needs: build-primary（探针绿了才继续）")

        include = rest["strategy"]["matrix"]["include"]
        self.assertEqual(len(include), 5, f"其余组合应为 5 个（6 - 探针 1），实际 {len(include)}")
        self.assertNotIn(("x86_64", "ipk"),
                         {(e["arch"], e["fmt"]) for e in include},
                         "x86_64/ipk 已由探针产出，不应在矩阵里重复编")

        # 两个 build job 的流水线必须逐字相同（配置全走 env + scripts/ci-build.sh），
        # 否则迟早只改了一边
        self.assertEqual(primary.get("steps"), rest.get("steps"),
                         "build-primary 与 build-rest 的 steps 必须完全一致")

    def test_build_matrix_matches_arch_contract(self):
        got = {("x86_64", "x86", "64")}
        for include in self._build_includes():
            got |= {(e.get("arch"), e.get("target"), str(e.get("subtarget")))
                    for e in include if isinstance(e, dict)}
        expect = {("x86_64", "x86", "64"),
                  ("aarch64_generic", "armsr", "armv8"),
                  ("mipsel_24kc", "ramips", "mt7621")}
        self.assertTrue(expect.issubset(got), f"build 矩阵缺少: {expect - got}")

    def _build_includes(self):
        """两个 build job 的矩阵合起来才是完整契约（探针 job 无矩阵）。"""
        out = []
        for name in ("build-primary", "build-rest"):
            m = (self.jobs[name].get("strategy") or {}).get("matrix") or {}
            if m.get("include"):
                out.append(m["include"])
        return out

    def test_matrix_builds_both_package_formats(self):
        """同一份 SDK 必须同时产出 apk 与 ipk。

        OpenWrt 25.12 的 USE_APK 可关（Kwrt 等自制固件就是 opkg），
        只按版本号假定 apk 会让这类固件装不上。
        """
        pretty = [{"arch": "x86_64", "fmt": (self.jobs["build-primary"].get("env") or {}).get("FMT")}]
        for include in self._build_includes():
            pretty.extend(include)
        # 探针组合也在契约内：x86_64 必须 apk + ipk 都有
        fmts = {e.get("fmt") for e in pretty}
        self.assertEqual(fmts, {"apk", "ipk"}, f"矩阵必须覆盖两种包格式，实际 {fmts}")
        per_arch = {}
        for e in pretty:
            per_arch.setdefault(e["arch"], set()).add(e["fmt"])
        for arch, fs in per_arch.items():
            self.assertEqual(fs, {"apk", "ipk"}, f"{arch} 缺少格式：{({'apk','ipk'} - fs)}")

    def test_config_freeze_before_switching_package_format(self):
        """必须先冻结 SDK 的 .config，再关 CONFIG_USE_APK —— 否则会被重算回 y。

        实测踩过两次：
          1. 先 `make defconfig` 再 `sed` 关 USE_APK、再 `make olddefconfig` → 被打回 y；
          2. 往 .config 预置 `# CONFIG_USE_APK is not set` 种子再 defconfig → 也不被采信，
             仍是 y。
        真正原因是 SDK 模式的 `include/toplevel.mk` 有一条 match-anything 规则，
        **每次 make 之前**都会跑
            ./scripts/config/conf $(KCONF_FLAGS) --defconfig=.config Config.in
        按 kconfig 默认值把 .config 重算一遍。所以必须先把那行打成 no-op。
        后果若不管：fmt=ipk 的 job 实际产出 .apk（白跑，且对 opkg 固件是假产物），
        ALL_KMODS 被打回 y 还会顺带编整套内核模块（+10 分钟）。
        """
        script = read(os.path.join(ROOT, "scripts", "ci-build.sh"))

        self.assertIn("SW_PATCHED_no_config_regen", script,
                      "构建脚本没有冻结 SDK 的 .config 重算（否则手改的开关会被抹掉）")
        self.assertIn("--defconfig=.config Config.in", script,
                      "冻结补丁应针对 SDK 里那行 conf --defconfig=.config")

        m_defcfg = re.search(r"^make defconfig$", script, re.M)
        m_off = re.search(r"^[ \t]*config_off CONFIG_USE_APK$", script, re.M)
        self.assertIsNotNone(m_defcfg, "构建脚本没有 make defconfig")
        self.assertIsNotNone(m_off, "构建脚本没有关闭 CONFIG_USE_APK")
        self.assertLess(m_defcfg.start(), m_off.start(),
                        "必须先 make defconfig 拿到基线，再关 CONFIG_USE_APK")

        self.assertNotIn("make olddefconfig", script,
                         "olddefconfig 会把关掉的开关算回默认值，不要再用它")
        # BUILDBOT 会 select 「全选」系列并「编完删构建目录」
        self.assertIn("config_off CONFIG_BUILDBOT", script,
                      "必须关掉 BUILDBOT，否则会顺带编译整套内核模块")
        self.assertIn("config_off CONFIG_ALL_KMODS", script, "必须关掉 ALL_KMODS")
        # 只关 ALL_KMODS 不够：defconfig 已经写进几百条 CONFIG_PACKAGE_kmod-*=y，
        # 这些显式选择仍会让 package/kernel/linux 编整套模块（实测多花 13 分钟）
        self.assertIn("CONFIG_PACKAGE_kmod-", script,
                      "必须清掉 defconfig 写进 .config 的 kmod 显式选择")
        self.assertIn("pkg-${{ env.ARCH }}-${{ env.FMT }}", self.raw, "artifact 名应带格式")

    def test_verify_script_checks_requested_package_format(self):
        """产物校验必须拿到「本次请求的格式」，否则抓不到「ipk job 产出 apk」这类假产物。"""
        build = read(os.path.join(ROOT, "scripts", "ci-build.sh"))
        self.assertIn('python3 scripts/ci_verify_pkg.py --sdk sdk --fmt "$FMT"', build,
                      "ci-build.sh 没把 FMT 传给校验脚本")
        ver = read(os.path.join(ROOT, "scripts", "ci_verify_pkg.py"))
        self.assertIn("请求 ipk，但产物里没有 .ipk", ver, "校验脚本没做 ipk 格式断言")
        self.assertIn("请求 apk，但产物里没有 .apk", ver, "校验脚本没做 apk 格式断言")
        # .ipk 是 gzip tar，可以列内容做文件级断言；.apk 是 ADB 封装，只能交给 smoke
        self.assertIn("ipk_payload_names", ver, "校验脚本没有对 .ipk 做文件级核对")
        self.assertIn("ADB", ver, "校验脚本应说明 .apk 为何无法离线核对内容")
        # 打包暂存目录/构建目录都会被清理，不能当硬判据
        self.assertIn("加分项", ver, "暂存目录核对应标为加分项（会被打包流程删掉）")

    def test_ci_build_script_is_called_by_both_build_jobs(self):
        for name in ("build-primary", "build-rest"):
            runs = " ".join(str(s.get("run", "")) for s in self.jobs[name]["steps"])
            self.assertIn("scripts/ci-build.sh", runs, f"{name} 没有调用 scripts/ci-build.sh")

    def test_ipk_docs_for_custom_firmware(self):
        """文档必须说明「格式取决于构建配置，不是版本号」（Kwrt 场景）。"""
        dep = read(os.path.join(ROOT, "docs", "deploy.md"))
        self.assertIn("CONFIG_USE_APK", dep, "deploy.md 未解释包格式由 USE_APK 决定")
        self.assertIn("Kwrt", dep, "deploy.md 未提到 Kwrt 这类 opkg 制 25.12 固件")

    def test_smoke_depends_on_both_build_jobs(self):
        need = self.jobs["smoke"].get("needs")
        need = [need] if isinstance(need, str) else list(need or [])
        self.assertEqual(sorted(need), ["build-primary", "build-rest"],
                         "smoke 必须等两个 build job（apk 来自 build-rest，ipk 来自 build-primary）")
        # 别的架构失败时不应连带跳过 smoke（它只依赖 x86_64 产物）
        self.assertIn("cancelled", str(self.jobs["smoke"].get("if", "")),
                      "smoke 需要 if: !cancelled() 才能在别的架构失败时照常跑")

    def test_referenced_repo_paths_exist(self):
        """run 脚本里出现的仓库路径必须真实存在（否则 CI 必红）。"""
        missing = []
        for m in re.finditer(r"(?<![\w/.-])((?:scripts|tools|tests|smartwan|luci-app-smartwan|docs)/[\w./-]+)",
                             self.raw):
            rel = m.group(1).rstrip("/.,")
            if rel.endswith((".sh", ".py")) or "/" in rel:
                if rel.endswith((".sh", ".py", ".yml", ".json")) or os.path.isdir(os.path.join(ROOT, rel)):
                    if not os.path.exists(os.path.join(ROOT, rel)):
                        missing.append(rel)
        self.assertEqual(sorted(set(missing)), [], f"workflow 引用了不存在的路径: {sorted(set(missing))}")

    def test_openwrt_version_shape(self):
        env = self.wf.get("env") or {}
        ver = str(env.get("OPENWRT_VERSION", ""))
        self.assertRegex(ver, r"^\d+\.\d+\.\d+$", f"OPENWRT_VERSION 应为 X.Y.Z，实际 {ver!r}")

    def test_sdk_is_cached(self):
        """SDK 每个 250MB，每个组合不缓存会拖到十几分钟。"""
        for name in ("build-primary", "build-rest"):
            steps = self.jobs[name]["steps"]
            cache = [s for s in steps if str(s.get("uses", "")).startswith("actions/cache")]
            self.assertTrue(cache, f"{name} 缺少 actions/cache 步骤")
            key = str(cache[0].get("with", {}).get("key", ""))
            self.assertIn("OPENWRT_VERSION", key, f"{name} 缓存 key 应包含 OPENWRT_VERSION")
            self.assertIn("TARGET", key, f"{name} 缓存 key 应区分 target/subtarget")
        # 下载/复用 sdk-cache 的逻辑在脚本里（两个 job 共用）
        script = read(os.path.join(ROOT, "scripts", "ci-build.sh"))
        self.assertIn("sdk-cache", script, "构建脚本没有复用 sdk-cache")

    def test_build_failures_are_fatal(self):
        for name in ("build-primary", "build-rest"):
            for idx, step in enumerate(self.jobs[name].get("steps") or []):
                self.assertNotEqual(step.get("continue-on-error"), True,
                                    f"{name} 第 {idx + 1} 步不允许 continue-on-error（构建失败必须暴露）")


class TestSmartwanMakefile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mk = read(MK)
        # 只看非注释行：文件头有「这里刻意不写 PKGARCH:=all」这类说明
        cls.code = "\n".join(l for l in cls.mk.splitlines() if not l.lstrip().startswith("#"))

    def test_all_files_installed(self):
        # Makefile 里的路径相对包目录（smartwan/），不是仓库根
        srcs = {os.path.normpath(os.path.join(ROOT, "smartwan", s)).replace("\\", "/")
                for s in re.findall(r"\./(files/[\w./-]+)", self.code)}
        actual = set()
        for dirpath, _dirs, names in os.walk(FILES_DIR):
            for n in names:
                actual.add(os.path.normpath(os.path.join(dirpath, n)).replace("\\", "/"))
        missing = actual - srcs
        rel = sorted(os.path.relpath(m, ROOT).replace("\\", "/") for m in missing)
        self.assertEqual(rel, [], f"files/ 下这些文件没有安装: {rel}")

    def test_installed_sources_exist(self):
        for src in set(re.findall(r"\./(files/[\w./-]+)", self.code)):
            self.assertTrue(os.path.exists(os.path.join(ROOT, "smartwan", src)),
                            f"安装源不存在: smartwan/{src}")

    def test_destination_paths_are_absolute_under_root(self):
        for m in re.finditer(r"\$\(INSTALL_(?:BIN|DATA|CONF|DIR)\)\s+\S+\s+(\$\(1\)/\S+)", self.code):
            self.assertTrue(m.group(1).startswith("$(1)/"),
                            f"安装目标必须是 $(1)/ 开头的绝对路径: {m.group(1)}")

    def test_conffiles_and_lifecycle_scripts(self):
        self.assertIn("/etc/config/smartwan", self.code, "conffiles 必须包含 /etc/config/smartwan")
        self.assertIn("define Package/smartwan/postinst", self.code)
        self.assertIn("define Package/smartwan/postrm", self.code)

    def test_arch_dependent_package(self):
        self.assertNotIn("PKGARCH:=all", self.code, "含 C 编译产物，不能声明 PKGARCH:=all")

    def test_binaries_built_from_src(self):
        for name in ("smartwan-probe", "smartwan-cidr"):
            self.assertIn(f"src/{name}.c", self.code, name)

    def test_depends_only_for_actually_required_modules(self):
        """ucode-mod-X 依赖必须真的被 require()。

        第三方固件（如 Kwrt）的 feed 可能缺某些 ucode 模块，多声明一个
        就多一次「装不上」的机会。曾误加 ucode-mod-socket / -netaddr（代码根本没用）。
        """
        core_dir = os.path.join(ROOT, "smartwan", "files", "usr", "share", "smartwan")
        sbin = os.path.join(ROOT, "smartwan", "files", "usr", "sbin", "smartwand")
        used = set()
        paths = [os.path.join(core_dir, f) for f in os.listdir(core_dir) if f.endswith(".uc")] + [sbin]
        for p in paths:
            used |= set(re.findall(r"""require\(\s*['"]([a-z0-9_]+)['"]\s*\)""", read(p)))

        dep_block = self.code.split("DEPENDS:=", 1)[1]
        dep_block = dep_block.split("endef", 1)[0]
        declared = set(re.findall(r"ucode-mod-([a-z0-9_]+)", dep_block))
        unused = declared - used
        self.assertEqual(sorted(unused), [],
                         f"依赖里声明了代码从未 require 的 ucode 模块：{sorted(unused)}")

    def test_dependency_names_verified(self):
        # conntrack 已从硬依赖移除（仅用于 flush 会话，缺失时自动降级）
        # 仅检查不包含错误的包名
        self.assertNotIn("+conntrack-tools", self.code,
                         "包名应为 conntrack（conntrack-tools 里 BuildPackage 出来的名字）")
        # 确保核心依赖存在
        for dep in ["+ip", "+nftables", "+ucode", "+ucode-mod-fs", "+ucode-mod-uci",
                      "+ucode-mod-ubus", "+ucode-mod-uloop", "+ucode-mod-log",
                      "+libubox", "+jshn", "+procd"]:
            self.assertIn(dep, self.code, f"缺少核心依赖: {dep}")


class TestLuCiMakefile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mk = read(LUCI_MK)

    def test_pkgarch_and_depends(self):
        self.assertIn("LUCI_PKGARCH:=all", self.mk)
        self.assertIn("LUCI_DEPENDS:=+luci-base +smartwan", self.mk)

    def test_views_installed_to_www(self):
        self.assertIn("/www/luci-static/resources/view/smartwan", self.mk)
        self.assertTrue(os.path.isdir(os.path.join(LUCI_DIR, "htdocs", "luci-static",
                                                   "resources", "view", "smartwan")))

    def test_menu_and_acl_installed(self):
        for rel in ("root/usr/share/luci/menu.d/luci-app-smartwan.json",
                    "root/usr/share/rpcd/acl.d/luci-app-smartwan.json"):
            self.assertIn(rel, self.mk, f"未安装 {rel}")
            self.assertTrue(os.path.exists(os.path.join(LUCI_DIR, rel)), f"源文件不存在: {rel}")

    def test_translation_handled(self):
        self.assertIn("po/zh_Hans/smartwan.po", self.mk, "未处理中文翻译")
        self.assertTrue(os.path.exists(os.path.join(LUCI_DIR, "po/zh_Hans/smartwan.po")))

    def test_all_view_js_reachable(self):
        """每个视图文件都必须在 htdocs 下（否则 LuCI 404）。"""
        view_dir = os.path.join(LUCI_DIR, "htdocs", "luci-static", "resources", "view", "smartwan")
        for name in sorted(os.listdir(view_dir)):
            if name.endswith(".js"):
                self.assertTrue(os.path.isfile(os.path.join(view_dir, name)))


class TestPackageFormat(unittest.TestCase):
    """OpenWrt 25.12 起包管理器换成 apk（产物 .apk），24.10 及更早仍是 opkg（.ipk）。

    这条契约曾经写错：CI 的 QEMU 冒烟只写 `opkg install *.ipk`，在 25.12 镜像上会整段空转。
    """

    def test_workflow_supports_both_package_managers(self):
        wf = read(WF)
        self.assertIn("apk add --allow-untrusted", wf, "CI 冒烟缺少 apk 安装分支")
        self.assertIn("opkg install", wf, "CI 冒烟缺少 opkg 安装分支")
        self.assertRegex(wf, r"command -v apk", "应按 guest 上实际存在的包管理器分支")
        self.assertIn("*.apk", wf, "artifact 必须收集 .apk")
        self.assertIn("*.ipk", wf, "artifact 必须收集 .ipk")

    def test_docs_explain_package_format(self):
        dep = read(os.path.join(ROOT, "docs", "deploy.md"))
        self.assertIn("apk add", dep, "deploy.md 缺少 apk 安装命令")
        self.assertIn("命令对照", dep, "deploy.md 缺少 opkg→apk 命令对照表")
        self.assertIn("--allow-untrusted", dep, "deploy.md 需说明 apk 装未签名包要加 --allow-untrusted")
        self.assertIn("apk add", read(os.path.join(ROOT, "README.md")), "README 缺少 apk 安装命令")

    def test_ci_version_assumption(self):
        env = (yaml.safe_load(read(WF)) or {}).get("env") or {}
        ver = str(env.get("OPENWRT_VERSION", ""))
        major, minor = (ver.split(".") + ["0", "0"])[:2]
        # 25.12 及以后的 release 用 apk；这里只做提示性断言，避免将来 26.x 又变格式时误报
        if (int(major), int(minor)) >= (25, 12):
            self.assertIn("apk", read(WF).lower(),
                          f"{ver} 是 apk 系固件，CI 必须包含 apk 处理")


class TestRepoHygiene(unittest.TestCase):
    def test_device_verify_script_present_and_posix(self):
        """真机验收脚本必须存在，且只用 POSIX sh（路由器上没有 bash）。"""
        p = os.path.join(ROOT, "scripts", "verify-device.sh")
        self.assertTrue(os.path.isfile(p), "缺少 scripts/verify-device.sh")
        text = read(p)
        self.assertTrue(text.startswith("#!/bin/sh"), "shebang 必须是 #!/bin/sh")
        for bad in ("[[", "]]", "function ", "local "):
            self.assertNotIn(bad, text, f"verify-device.sh 含 bash 专有写法: {bad}")
        for want in ("smartwan-probe", "nft list table inet smartwan", "ubus call smartwan status",
                     "0x2024", "ip rule show"):
            self.assertIn(want, text, f"verify-device.sh 缺少检查：{want}")
        self.assertIn("exit 1", text, "有 FAIL 时必须返回非零退出码")

    def test_release_assets_disambiguate_apk_by_arch(self):
        """apk 包名不含架构，Release 摊平到 dist/ 时必须补 <arch> 后缀。

        实测：第一版 Release 里只有 1 个 apk（x86_64，301740 字节），
        aarch64_generic 与 mipsel_24kc 的 apk 因为同名被互相覆盖掉了。
        """
        wf = yaml.safe_load(read(WF))
        runs = " ".join(str(s.get("run", "")) for s in wf["jobs"]["release"]["steps"])
        self.assertIn("${base%.apk}_${arch}.apk", runs, "Release 资产名应带架构后缀")
        self.assertIn("资产数量不足", runs, "应有资产数量自检（apk/ipk 各 >= 3）")

    def test_smoke_skips_ipv6_when_no_default_route(self):
        """smoke.sh 的 IPv6 断言必须「没有 v6 默认路由就 SKIP」。

        route.uc 的语义：某条线路有 v6 网关才给它下发 ip -6 rule，没有 v6 上游还
        硬下发只会把 v6 流量打进黑洞。因此只有 IPv4 的环境（CI 的 slirp、只用 v4
        宽带的路由器）没有 ip -6 rule 是**正确行为**。
        实测踩过：smoke.sh 把它当 FAIL，导致 QEMU 冒烟一直红（5 项里唯一失败项）。
        """
        text = read(os.path.join(ROOT, "scripts", "smoke.sh"))
        self.assertIn("ip -6 route show default", text,
                      "smoke.sh 应先判断本机是否有 IPv6 默认路由")
        self.assertIn("跳过 IPv6 规则检查", text, "无 v6 默认路由时应 SKIP 而不是 FAIL")
        # SKIP 不能计入失败：汇总只用 FAIL_N 决定退出码
        self.assertIn('if [ "$FAIL_N" -gt 0 ]', text, "汇总应按 FAIL_N 判定")

    def test_gitignore_covers_generated(self):
        gi = read(os.path.join(ROOT, ".gitignore"))
        for pat in ("__pycache__", "*.ipk", ".syntax-tmp"):
            self.assertIn(pat, gi, f".gitignore 应忽略 {pat}")

    def test_no_generated_artifacts_committed(self):
        bad = []
        skip = {".git", "__pycache__", "node_modules", ".syntax-tmp", ".tmp-work"}
        for dirpath, dirnames, names in os.walk(ROOT):
            # .syntax-tmp / .tmp-work 是本地临时工作目录（.gitignore 已忽略），
            # 单元测试会在里面造假的 ipk/apk，不能算「仓库里的生成物」
            dirnames[:] = [d for d in dirnames if d not in skip]
            for n in names:
                if n.endswith((".pyc", ".ipk", ".apk", ".o")):
                    bad.append(os.path.relpath(os.path.join(dirpath, n), ROOT))
        self.assertEqual(bad, [], f"仓库里不应有生成物: {bad}")

    def test_license_present_and_wired(self):
        lic = os.path.join(ROOT, "LICENSE")
        self.assertTrue(os.path.isfile(lic), "缺少 LICENSE")
        self.assertIn("GNU GENERAL PUBLIC LICENSE", read(lic)[:400])
        self.assertIn("LICENSE", read(MK), "Makefile 应把 LICENSE 装进包")

    def test_entry_docs_present(self):
        for f in ("README.md", "docs/design.md", "docs/design-v2.md", "docs/deploy.md",
                  "docs/config-reference.md", "docs/troubleshooting.md", "docs/review.md"):
            self.assertTrue(os.path.isfile(os.path.join(ROOT, f)), f"缺少文档 {f}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
