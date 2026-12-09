#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""smartwan 契约回归测试（离线，不需要 OpenWrt / gcc / ucode）

目的：在没有真机、没有 CI 的情况下，用「源码级断言」锁住那些
「语法合法、但改一行就会静默失效」的契约点。比 tools/consistency_check.py
更细，作为 CI 与真机验证之外的第二道防线。

运行：
    python -m unittest discover -s tests -v
    python tests/test_contract.py          # 直接跑也行
"""

import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE = os.path.join(ROOT, "smartwan", "files", "usr", "share", "smartwan")
SBIN = os.path.join(ROOT, "smartwan", "files", "usr", "sbin")
LUCI_VIEW = os.path.join(ROOT, "luci-app-smartwan", "htdocs", "luci-static", "resources", "view", "smartwan")
LUCI_ROOT = os.path.join(ROOT, "luci-app-smartwan", "root", "usr", "share")
CFG = os.path.join(ROOT, "smartwan", "files", "etc", "config", "smartwan")
MAKEFILE = os.path.join(ROOT, "smartwan", "Makefile")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def rel(*parts):
    return read(os.path.join(ROOT, *parts))


def core(name):
    return read(os.path.join(CORE, name))


def strip_comments(text):
    """去掉 // 与 /* */ 与 # 行注释，避免断言命中注释里的说明文字。"""
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("#") or s.startswith("*") or s.startswith("/*") or s.startswith("//"):
            out.append("")
            continue
        out.append(re.sub(r"//.*$", "", line))
    return "\n".join(out)


# --------------------------------------------------------------------------- 1
class TestDocumentedFunctions(unittest.TestCase):
    """design.md 6.3 / design-v2 §4 声明的全局函数必须真的存在。"""

    SPEC = {
        "common.uc": ["sw_log", "sw_bool", "sw_state_dir", "sw_run", "sw_read_json",
                      "sw_write_json", "sw_mono", "sw_hex", "sw_hexstr", "sw_parse_ports",
                      "sw_validate_cidr", "sw_validate_mac", "sw_validate_domain"],
        "model.uc": ["sw_model_load", "sw_model_iface", "sw_model_effective", "sw_model_policy_targets"],
        "route.uc": ["sw_route_status", "sw_route_apply", "sw_route_cleanup", "sw_route_flush_conntrack"],
        "nft.uc": ["sw_nft_apply", "sw_nft_counters", "sw_nft_clear"],
        "dns.uc": ["sw_dns_sync", "sw_dns_clear"],
        "health.uc": ["sw_health_start", "sw_health_probe_now", "sw_health_status", "sw_health_stop"],
        "geo.uc": ["sw_geo_status", "sw_geo_operator", "sw_geo_sets", "sw_geo_update_needed"],
        "snapshot.uc": ["sw_snap_take", "sw_snap_list", "sw_snap_restore", "sw_snap_latest", "sw_snap_prune"],
        "txn.uc": ["sw_txn_apply"],
        "proxy.uc": ["sw_proxy_audit"],
        "diag.uc": ["sw_diag"],
    }

    def test_functions_exist(self):
        missing = []
        for fname, fns in self.SPEC.items():
            path = os.path.join(CORE, fname)
            self.assertTrue(os.path.exists(path), f"缺少模块 {fname}")
            text = core(fname)
            for fn in fns:
                if not re.search(r"^function\s+%s\s*\(" % re.escape(fn), text, re.M):
                    missing.append(f"{fname}:{fn}")
        self.assertEqual(missing, [], "design 声明的函数不存在：" + ", ".join(missing))

    def test_no_local_require_and_include_chain(self):
        """单文件打包模式下，不再需要 include() 机制；确保没有 require/import 本地路径。"""
        daemon = read(os.path.join(SBIN, "smartwand"))
        self.assertNotRegex(daemon, r"require\s*\(\s*['\"]/", "daemon 中不应有 require 本地路径")
        self.assertNotRegex(daemon, r"import\s+.*\bfrom\s+['\"]\.", "daemon 中不应有 import 本地路径")
        self.assertNotRegex(daemon, r"require\s*\(\s*['\"]\./", "daemon 中不应有 require 相对路径")
        self.assertNotRegex(daemon, r"import\s+.*\bfrom\s+['\"]\./", "daemon 中不应有 import 相对路径")


# --------------------------------------------------------------------------- 2
class TestUbusContract(unittest.TestCase):
    """ubus 方法：守护进程注册 ⊇ LuCI 调用 ⊆ ACL 授权。"""

    DOCUMENTED = ["status", "interfaces", "reconfigure", "switch", "flush", "probe",
                  "notify", "log", "geo_status", "geo_update", "geo_reload", "audit",
                  "snapshots", "snapshot", "rollback", "diag"]

    def _daemon_methods(self):
        text = read(os.path.join(SBIN, "smartwand"))
        return set(re.findall(r"^\s{1,8}([a-z][a-z0-9_]*)\s*:\s*(?:d_method_wrap\(|\{\s*$)", text, re.M))

    def _luci_methods(self):
        out = set()
        for f in os.listdir(LUCI_VIEW):
            if not f.endswith(".js"):
                continue
            out |= set(re.findall(
                r"object\s*:\s*'smartwan'[^}]*?method\s*:\s*'([a-z0-9_]+)'",
                read(os.path.join(LUCI_VIEW, f)), re.S))
        return out

    def _acl_methods(self):
        acl = json.load(open(os.path.join(LUCI_ROOT, "rpcd", "acl.d", "luci-app-smartwan.json"),
                             encoding="utf-8"))["luci-app-smartwan"]
        return set(acl.get("read", {}).get("ubus", {}).get("smartwan", []))

    def test_daemon_registers_all_documented(self):
        impl = self._daemon_methods()
        missing = [m for m in self.DOCUMENTED if m not in impl]
        self.assertEqual(missing, [], "smartwand 缺失 ubus 方法：" + ", ".join(missing))

    def test_luci_calls_are_implemented(self):
        impl, used = self._daemon_methods(), self._luci_methods()
        self.assertEqual(sorted(used - impl), [], "LuCI 调用了未实现的 ubus 方法")

    def test_acl_covers_luci_calls(self):
        acl, used = self._acl_methods(), self._luci_methods()
        if "*" in acl:
            return
        self.assertEqual(sorted(used - acl), [], "ACL 未授权 LuCI 使用的方法")

    def test_publish_methods_are_functions(self):
        """ubus.publish() 的方法表必须是函数；rpcd 的 { args, call } 结构在这里非法。

        这条曾被写错：整张表用 {args:{}, call:fn} 形式，真机上 `ubus call smartwan status`
        会直接 METHOD_NOT_FOUND，LuCI 全部页面拿不到数据。
        """
        text = read(os.path.join(SBIN, "smartwand"))
        start = text.index("d_methods = function()")
        body = text[start:text.index("\n}", start)]
        self.assertNotIn("call:", body, "publish 的方法表不能出现 rpcd 风格的 call: 字段")
        self.assertIn("d_method_wrap(", body, "方法表应通过 d_method_wrap 包装成 (req, msg) 函数")
        self.assertIn("req.reply(", text, "包装函数必须调用 req.reply() 才能真正回包")
        # 方法表里的条目数与文档方法数一致（防止漏包装）
        entries = re.findall(r"^\s{2}([a-z][a-z0-9_]*)\s*:\s*d_method_wrap\(", body, re.M)
        self.assertGreaterEqual(len(entries), len(self.DOCUMENTED),
                                f"方法表只包装了 {len(entries)} 个方法，少于文档的 {len(self.DOCUMENTED)} 个")


# --------------------------------------------------------------------------- 3
class TestNftInvariants(unittest.TestCase):
    """nft 生成器的硬约束（每条都对应一次真实踩坑）。"""

    def setUp(self):
        self.text = core("nft.uc")
        self.code = strip_comments(self.text)

    def test_uses_map_not_vmap(self):
        self.assertNotIn("vmap {", self.code, "nft 生成器里出现了 vmap 用法（verdict map 不能映射 mark）")
        self.assertIn("numgen random mod", self.code)
        # 实际生成用的是 sprintf("... map %s ...")，字面量可能不是 "map {"
        self.assertRegex(self.code, r"map %s|map \{", "加权调度必须用 map 映射到 mark")

    def test_integer_chain_priorities(self):
        self.assertIn('sw__nft_prio_self_first = "-190"', self.code)
        self.assertIn('sw__nft_prio_after_proxy = "-145"', self.code)
        self.assertNotRegex(self.code, r"priority\s+mangle\s*[-+]",
                            "链优先级不能写成「mangle ± N」符号算术")

    def test_jhash_field_bytes(self):
        self.assertIn('"ip saddr . ip daddr"', self.code)
        self.assertIn('"ip6 saddr . ip6 daddr"', self.code)
        self.assertNotIn("meta l4proto .", self.code, "jhash 拼接不能含 1 字节字段（长度非 4 倍数）")

    def test_geo_include_is_guarded(self):
        self.assertIn("sw__nft_file_exists", self.code)
        self.assertRegex(self.code, r'include \\"|include "', "缺少 include 生成逻辑")

    def test_coexist_protections(self):
        for token in ["reserved_marks", "fakeip"]:
            self.assertIn(token, self.code, f"缺少与代理共存的 {token} 保护逻辑")

    def test_counter_before_mark(self):
        # counter 必须在动作语句最前面（先计数再改 mark），否则 nft 计数语义/位置都会错
        idx_counter = self.code.find('if (sw_bool(p["counter"]))')
        idx_act = self.code.find("sw__nft_target_stmts(ctx, p, f, markstr)")
        self.assertGreater(idx_counter, -1, "找不到 counter 生成逻辑")
        self.assertGreater(idx_act, -1, "找不到 target 动作生成调用")
        self.assertLess(idx_counter, idx_act, "counter 必须在 target 动作之前压入语句列表")
        self.assertIn('"counter"', self.code)

    def test_mark_restore_first(self):
        self.assertIn("ct mark", self.code)
        self.assertRegex(self.code, r"meta mark set ct mark", "缺少从 conntrack 恢复 mark")

    def test_local_management_traffic_bypasses_marking(self):
        """防止回归：本机/ LAN 管理流量被 out 链打 mark 后甩到 WAN（LAN Web 失联）。

        真机症状：装包后 LAN IPv4 访问 LuCI 立刻不通，IPv6 与 WAN/公网正常，
        卸载 smartwan 立即恢复。根因是发往路由器自身的请求在 pre 链被选中，
        路由器回包在 out 链恢复 ct mark 后被 ip rule 丢进 WAN 路由表。
        """
        # pre 链最前面必须排除本机地址（Web/SSH/DNS 等管理面）
        self.assertIn('"fib daddr type local return"', self.code,
                      "pre 链缺少本机地址豁免（fib daddr type local）")
        # out 链必须排除非成员线路设备（br-lan/lo/docker），否则回程包从 WAN 出去
        self.assertRegex(self.code, r'"oifname != \{ " \+ sw__join\(devs, ", "\) \+ " \} return"',
                         "out 链缺少非成员设备豁免（oifname != member_devs）")
        # 两条保护规则都必须在 ct mark 恢复之前生效
        fn = re.search(r"function sw__nft_chain_lines.*?\n\}", self.code, re.S)
        self.assertIsNotNone(fn, "找不到 sw__nft_chain_lines")
        body = fn.group(0)
        idx_local = body.find('"fib daddr type local return"')
        idx_nonmember = body.find('"oifname != { "')
        idx_ct_restore = body.find("meta mark set ct mark")
        self.assertGreater(idx_local, -1)
        self.assertGreater(idx_nonmember, -1)
        self.assertGreater(idx_ct_restore, -1)
        self.assertLess(idx_local, idx_ct_restore, "本机地址豁免必须在 ct mark 恢复之前")
        self.assertLess(idx_nonmember, idx_ct_restore, "非成员设备豁免必须在 ct mark 恢复之前")

    def test_sched_incremental_does_not_redeclare_chain(self):
        gen = re.search(r"function sw__nft_generate_sched.*?\n\}", self.code, re.S)
        self.assertIsNotNone(gen, "找不到 sched 增量生成函数")
        body = gen.group(0)
        self.assertIn("flush chain", body)
        self.assertIn("add rule", body)
        self.assertNotRegex(body, r"table inet smartwan \{", "sched 增量不应重新声明 table/chain")


# --------------------------------------------------------------------------- 4
class TestRouteInvariants(unittest.TestCase):
    def test_rule_priority_avoidance(self):
        code = strip_comments(core("route.uc"))
        self.assertIn("rule_priority", code)
        self.assertRegex(code, r"\+\s*50|50\b", "缺少 +50 步进的优先级避让")
        self.assertIn('"ip rule show"', code)
        self.assertIn("fwmark", code)
        self.assertRegex(code, r"ip -6 rule", "缺少 IPv6 规则")


# --------------------------------------------------------------------------- 5
class TestSafetyBoundaries(unittest.TestCase):
    """安装/卸载只碰自有对象。"""

    def setUp(self):
        self.mk = read(MAKEFILE)

    def test_postrm_never_touches_foreign_objects(self):
        postrm = self.mk[self.mk.index("define Package/smartwan/postrm"):]
        self.assertNotRegex(postrm, r"nft\s+delete\s+table\s+inet\s+fw4", "postrm 不能删 fw4 表")
        self.assertNotRegex(postrm, r"flush\s+ruleset", "postrm 不能 flush 整个 ruleset")
        for forbidden in ["/etc/config/network", "/opt/open-box"]:
            body = "\n".join(l for l in postrm.splitlines()
                             if not l.strip().startswith("#") and forbidden in l)
            self.assertNotRegex(body, r"(uci\s+set|rm\s+-|>\s*%s)" % re.escape(forbidden),
                                f"postrm 不能修改 {forbidden}")

    def test_table_flush_is_guarded(self):
        postrm = self.mk[self.mk.index("define Package/smartwan/postrm"):]
        self.assertIn("FLUSH_TABLES", postrm)
        self.assertRegex(postrm, r"\[\s*-r\s+/etc/config/smartwan\s*\]", "flush 表号段必须受 conffile 存在性保护")

    def test_hotplug_is_executable(self):
        self.assertRegex(self.mk, r"INSTALL_BIN\)\s+\./files/etc/hotplug\.d/iface/90-smartwan",
                         "hotplug 脚本必须用 INSTALL_BIN（0644 不会被 hotplug-call 执行）")

    def test_sbin_scripts_installed_executable(self):
        for name in ["smartwand", "smartwan", "smartwan-geo"]:
            self.assertRegex(self.mk, r"INSTALL_BIN\)\s+\./files/usr/sbin/%s" % re.escape(name),
                             f"{name} 必须用 INSTALL_BIN")

    def test_c_binaries_compiled_and_installed(self):
        self.assertIn("smartwan-probe.c", self.mk)
        self.assertIn("smartwan-cidr.c", self.mk)
        self.assertIn("$(TARGET_CC)", self.mk)


# --------------------------------------------------------------------------- 6
class TestConfigDefaults(unittest.TestCase):
    def setUp(self):
        self.cfg = read(CFG)

    def _get(self, key):
        m = re.search(r"^\s*option\s+%s\s+'([^']*)'" % re.escape(key), self.cfg, re.M)
        return m.group(1) if m else None

    def test_critical_defaults(self):
        expect = {
            "enabled": "1", "ipv6": "1", "mark": "0x10000", "mark_mask": "0xff0000",
            "table_start": "100", "switch_mode": "secured", "mode": "router",
            # 用户拍板：默认 smartwan 先选线（0），代理优先时才 1
            "respect_foreign_mark": "0", "rule_priority": "100",
            "fakeip_cidr": "198.18.0.0/15",  # Open-Box 实际使用的 FakeIP 网段
            "auto_rollback": "1",
        }
        for key, want in expect.items():
            self.assertEqual(self._get(key), want, f"{key} 默认值应为 {want}")

    def test_reserved_marks_present(self):
        self.assertIsNotNone(re.search(r"^\s*list\s+reserved_marks\s+'0x2024'", self.cfg, re.M),
                             "缺少保留 mark 默认值 0x2024")

    def test_geo_defaults(self):
        self.assertEqual(self._get("cn_direct"), "0", "国内分流默认关闭")
        self.assertEqual(self._get("cn_target"), "main")
        self.assertIsNotNone(re.search(r"^\s*list\s+source\s+'cn:cidr:", self.cfg, re.M),
                             "缺少 GEO 默认数据源")


# --------------------------------------------------------------------------- 7
class TestUcodeHygiene(unittest.TestCase):
    def _files(self):
        out = [os.path.join(CORE, f) for f in os.listdir(CORE) if f.endswith(".uc")]
        out.append(os.path.join(SBIN, "smartwand"))
        return out

    def test_no_js_only_operators(self):
        for p in self._files():
            code = strip_comments(read(p))
            self.assertNotRegex(code, r"(?<![=<>!])===(?!=)", f"{p}: ucode 不支持 ===")
            self.assertNotRegex(code, r"(?<![=<>!])!==(?!=)", f"{p}: ucode 不支持 !==")

    def test_no_lua_syntax(self):
        for p in self._files():
            code = strip_comments(read(p))
            self.assertNotRegex(code, r"^\s*local\s+\w+\s*=", f"{p}: 出现 Lua 的 local")

    def test_each_module_has_header_comment(self):
        for p in self._files():
            head = read(p)[:800]
            self.assertTrue("//" in head or "/*" in head, f"{p}: 缺少文件头注释")
            self.assertRegex(head, r"(?i)smartwan",
                             f"{p}: 文件头注释里应说明模块用途（含 smartwan 字样）")

    def test_spdx_license_consistent(self):
        """SPDX 标识必须与包声明的 GPL-2.0 一致（曾出现 4 个文件写 MIT 的不一致）。"""
        for p in self._files() + [os.path.join(ROOT, "smartwan", "src", f)
                                  for f in ("smartwan-probe.c", "smartwan-cidr.c")]:
            if not os.path.exists(p):
                continue
            text = read(p)
            m = re.search(r"SPDX-License-Identifier:\s*(\S+)", text)
            if m:
                self.assertIn(m.group(1), ("GPL-2.0", "GPL-2.0-or-later", "GPL-2.0+"),
                              f"{p}: SPDX 标识 {m.group(1)} 与 PKG_LICENSE:=GPL-2.0 不一致")

    def test_uloop_timer_has_callback(self):
        for p in self._files() + [os.path.join(SBIN, "smartwan")]:
            code = strip_comments(read(p))
            for m in re.finditer(r"\.timer\(\s*([^)]*)\)", code):
                args = m.group(1)
                # 只传一个参数（毫秒数）是错的：callback 必填
                self.assertIn(",", args, f"{p}: uloop.timer 缺少 callback 参数: {m.group(0)}")


# --------------------------------------------------------------------------- 8
class TestLuCiCoverage(unittest.TestCase):
    def test_po_covers_all_translations(self):
        po = read(os.path.join(ROOT, "luci-app-smartwan", "po", "zh_Hans", "smartwan.po"))
        msgids = set(re.findall(r'^msgid "(.*)"$', po, re.M))
        missing = []
        for f in os.listdir(LUCI_VIEW):
            if not f.endswith(".js"):
                continue
            for s in re.findall(r"_\(\s*'([^']+)'\s*\)", read(os.path.join(LUCI_VIEW, f))):
                if s not in msgids:
                    missing.append(f"{f}: {s[:40]}")
        self.assertEqual(missing[:5], [], f"po 缺少 {len(missing)} 条文案，例如：{missing[:5]}")

    def test_menu_and_acl_are_valid_json(self):
        for relpath in [("luci", "menu.d", "luci-app-smartwan.json"),
                        ("rpcd", "acl.d", "luci-app-smartwan.json")]:
            p = os.path.join(LUCI_ROOT, *relpath)
            json.load(open(p, encoding="utf-8"))


# --------------------------------------------------------------------------- 9
class TestDocsConsistency(unittest.TestCase):
    """文档里不能出现与实现相反的正向表述（这会被用户拿去验收）。
    注意：文档里「不要写 vmap」这类**否定式**说明是允许的，只禁止正向主张。"""

    STALE = [
        ("README.md", r"mod 100 vmap"),
        ("README.md", r"type filter hook prerouting priority mangle - 5"),
        ("docs/config-reference.md", r"生成 `numgen[^`]*vmap"),
        ("docs/deploy.md", r"写 `/etc/dnsmasq\.d/smartwan\.conf`"),
    ]
    NEGATION = ("不", "勿", "禁止", "别", "不是", "错误")

    def test_no_stale_claims(self):
        for f, pattern in self.STALE:
            text = rel(f)
            offenders = [ln.strip() for ln in text.splitlines()
                         if re.search(pattern, ln) and not any(w in ln for w in self.NEGATION)]
            self.assertEqual(offenders[:2], [], f"{f} 仍有与实现相反的正向表述：{offenders[:2]}")

    def test_design_uses_map_and_integer_priority(self):
        d1 = rel("docs", "design.md")
        d2 = rel("docs", "design-v2.md")
        self.assertNotRegex(d1, r"numgen random mod \d+ vmap", "design.md 仍写 vmap")
        self.assertIn("-190", d2, "design-v2 未记录整数链优先级 -190")
        self.assertIn("-145", d2, "design-v2 未记录 compat 模式优先级 -145")


if __name__ == "__main__":
    unittest.main(verbosity=2)
