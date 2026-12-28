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

import io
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
        "openbox.uc": ["sw_ob_conf", "sw_ob_read_state", "sw_ob_sync", "sw_ob_tick",
                       "sw_ob_status", "sw_ob_default_line"],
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
                  "snapshots", "snapshot", "rollback", "diag",
                  "version", "update_check", "update_status", "update_do",
                  "deps_status", "deps_install",
                  "openbox_status", "openbox_sync"]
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

    def test_publish_methods_use_args_call_and_declare_gateway_fields(self):
        """ucode 自发布对象必须用 { args, call }，且所有入参字段都必须在 args 里声明。

        真机实测（Kwrt 25.12 / ucode b885dd0f）：
          - 写成纯函数会得到 "Method 'x' field 'call' is not a function value"；
          - uc_ubus_object_call_args() 对未声明字段直接返回 UBUS_STATUS_INVALID_ARGUMENT(2)，
            LuCI 经 HTTP /ubus 网关调用时注入 ubus_rpc_session，
            未声明则 status/reconfigure/geo_update 等所有方法全部失败（"无效参数"）。
        """
        text = read(os.path.join(SBIN, "smartwand"))
        start = text.index("d_methods = function()")
        body = text[start:text.index("\n}", start)]
        self.assertIn("d_method_wrap(", body, "方法表应通过 d_method_wrap 包装")
        self.assertIn("req.reply(", text, "包装函数必须调用 req.reply() 才能真正回包")
        # d_method_wrap 必须统一注入 ubus_rpc_session（网关会话字段）
        wrap_start = text.index("d_method_wrap = function(")
        wrap_body = text[wrap_start:text.index("\n}", wrap_start)]
        self.assertIn("ubus_rpc_session", wrap_body,
                      "d_method_wrap 必须声明 ubus_rpc_session，否则 LuCI 全部 RPC 返回 code 2")
        # 方法表里的条目数与文档方法数一致（防止漏包装）
        entries = re.findall(r"^\s{2}([a-z][a-z0-9_]*)\s*:\s*d_method_wrap\(", body, re.M)
        self.assertGreaterEqual(len(entries), len(self.DOCUMENTED),
                                f"方法表只包装了 {len(entries)} 个方法，少于文档的 {len(self.DOCUMENTED)} 个")
        # 关键可选参数必须声明，否则 LuCI 传参时触发 code 2
        for field in ("force", "lines", "interface", "reason", "ts"):
            self.assertIn(field + ":", text[text.index("d_methods = function()"):],
                          f"方法表未声明可选参数 {field}，LuCI 传入时会触发 code 2")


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

    def test_balance_policy_stops_after_scheduler(self):
        """优先级高的 balance 命中后，不能再执行后面的固定出口或默认调度。"""
        start = self.code.index("function sw__nft_target_stmts(")
        target = self.code[start:self.code.index("\n}", start)]
        self.assertRegex(target, r'if \(ctx\["router"\]\) \{\s*'
                                 r'sw__push\(stmts, "goto sched"\);\s*return stmts;\s*\}')
        self.assertNotIn('"jump sched"', target)
        self.assertIn('ctx["inline"]', target, "failover 仍应使用内联规则")

        start = self.code.index("function sw__nft_chain_lines(")
        chain = self.code[start:self.code.index("\n}", start)]
        self.assertLess(chain.index("sw__nft_policy_lines("), chain.index('"jump sched"'))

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
        for name in ["smartwand", "smartwan", "smartwan-geo", "smartwan-update",
                     "smartwan-deps"]:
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
            # mark_mask 必须能区分「mark + i*0x1000」：0xff0000 只保留高 8 位，
            # 而线路 mark 的差异全在 0x1000~0xf000，掩码后全部相同 -> ip rule 无法分流。
            # 0x1f000 覆盖 16 条线路的所有变化位（插件还会对不合法配置自动纠正）。
            "enabled": "1", "ipv6": "1", "mark": "0x10000", "mark_mask": "0x1f000",
            "table_start": "100", "switch_mode": "secured", "mode": "router",
            # 用户拍板：默认 smartwan 先选线（0），代理优先时才 1
            # 用户拍板：基数 1000 让「按目标 IP 的 to-rule」有 999 个槽位
            # （订阅出口的服务器地址很多，100 只有 99 个槽位不够用）
            "respect_foreign_mark": "1", "rule_priority": "1000",
            "fakeip_cidr": "198.18.0.0/15",  # Open-Box 实际使用的 FakeIP 网段
            "auto_rollback": "1",
            # 自建域名解析：默认 self = 自己解析域名并填集合，不再让 dnsmasq 写 FakeIP
            "dns_mode": "self",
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

    def test_geo_read_sources_uses_uci_get_not_show(self):
        """新版 uci show 把 list 多值拼成一行带引号，必须用 uci get + tr 拆行。

        否则所有数据源被拼成一条 URL，GEO 永远下载失败。
        """
        geo = read(os.path.join(SBIN, "smartwan-geo"))
        body = strip_comments(geo)
        self.assertIn("uci -q get smartwan.geo.source", body,
                      "read_sources 必须用 uci get 读取 source（uci show 的引号格式会拼坏 URL）")
        self.assertRegex(body, r"tr\s+' \\t'\s+'\\n\\n'",
                         "必须按空白把多值拆成一行一个数据源")
        self.assertNotIn("sed -n 's/^smartwan\\.geo\\.source=//p'", body,
                         "不应再用 sed 解析 uci show 的 source 行")


# --------------------------------------------------------------------------- 6b
class TestSelfDNS(unittest.TestCase):
    """自建域名解析（dns.uc）：不依赖代理插件，自己查上游并把真实 IP 写进集合。"""

    def setUp(self):
        self.dns = read(os.path.join(CORE, "dns.uc"))
        self.cfg = read(CFG)

    def test_no_stale_nslookup_reference(self):
        """sds_nslookup 已被 DoH 替代；任何模块再引用它会导致 ipip 解析静默失败、
        CGNAT 的 IPv4 线路识别不出运营商（真机回归过）。"""
        for mod in ["dns.uc", "model.uc", "geo.uc", "route.uc", "nft.uc",
                    "daemon.uc", "openbox.uc", "health.uc", "proxy.uc", "diag.uc",
                    "txn.uc", "snapshot.uc", "common.uc"]:
            code = read(os.path.join(CORE, mod))
            self.assertNotIn("sds_nslookup", code, f"{mod} 仍引用已删除的 sds_nslookup")

    def test_self_resolution_api_present(self):
        for fn in ["sw_dns_self_refresh", "sw_dns_self_status", "sw_dns_self_conf",
                   "sds_doh_query", "sds_exclude_load", "sds_exclude_add",
                   "sds_in_cidr", "sds_write_sets", "sdf_self_owns_sets"]:
            self.assertIn("function " + fn, self.dns, f"dns.uc 缺少 {fn}")

    def test_constants_declared_before_use(self):
        """ucode 没有前向引用：常量漏声明会让命令变成 "timeout 10 null"。

        真机踩过：SDS_NSLOOKUP 漏声明 -> nslookup 全失败 -> 6 个域名 0 个地址。
        """
        decl = self.dns.index("const SDS_QUERY_TIMEOUT = 2;")
        use = self.dns.index('--max-time " + SDS_QUERY_TIMEOUT')
        self.assertLess(decl, use, "SDS_QUERY_TIMEOUT 的声明必须在 DoH 查询用到它之前")

    def test_self_mode_disables_dnsmasq_nftset(self):
        """self/own 模式必须让 sdf_desired() 返回空表，否则 FakeIP 会混进集合。"""
        self.assertIn("if (sdf_self_owns_sets(m))", self.dns)
        idx = self.dns.index("function sdf_desired(m)")
        body = self.dns[idx:idx + 800]
        self.assertIn("sdf_self_owns_sets", body, "sdf_desired 必须先判自建解析接管")

    def test_set_replaced_not_accumulated(self):
        """集合必须整体替换（flush + add），只增不删会让过期地址一直导错线路。"""
        nft = read(os.path.join(CORE, "nft.uc"))
        self.assertIn("function sw__nft_set_replace", nft)
        self.assertIn("nft flush set inet smartwan", nft)

    def test_dns_guard_marks_only_unmarked(self):
        """解析请求的守卫规则只能动 mark 为 0 的报文（代理保留 mark 绝不能被覆盖）。"""
        nft = read(os.path.join(CORE, "nft.uc"))
        idx = nft.index("function sw__nft_dns_guard(ctx)")
        body = nft[idx:idx + 2000]
        self.assertIn("meta mark 0x0", body)
        self.assertIn("th dport 53", body)

    def test_config_defaults(self):
        for key, want in {
            "dns_mode": "self",
            "dns_refresh": "300",
            "dns_ttl": "600",
            "dns_line": "auto",
            "dns_max_ips": "16",
        }.items():
            m = re.search(r"^\s*option\s+%s\s+'([^']*)'" % key, self.cfg, re.M)
            self.assertIsNotNone(m, f"默认配置缺少 {key}")
            self.assertEqual(m.group(1), want, f"{key} 默认值应为 {want}")
        self.assertIsNotNone(re.search(r"^\s*list\s+dns_servers\s+'https://doh\.pub/dns-query'", self.cfg, re.M),
                             "默认上游 DNS 应包含腾讯 DoH 端点")

    def test_timeouts_and_exclude(self):
        """上游全死时不能把守护进程卡死：单次查询超时、整轮预算、排除名单、沿用上次结果。"""
        for token in ["SDS_QUERY_TIMEOUT", "SDS_ROUND_BUDGET", "SDS_EXCLUDE_PATH"]:
            self.assertIn("const " + token, self.dns, f"缺少常量 {token}")
        self.assertIn("sds_exclude_load", self.dns)
        self.assertIn("sds_exclude_add", self.dns)
        self.assertIn("sds_prev_domain", self.dns)
        # 沿用上次结果时，stale 条目本身 ok=false，必须把 stale 也算作可用
        idx = self.dns.index("let prev = sds_prev_domain(t[\"domain\"]);")
        body = self.dns[idx:idx + 400]
        self.assertIn('prev["stale"] == true', body,
                      "沿用上次结果的条件必须接受 stale 条目，否则第二轮会把集合清空")
        # DoH 单次查询必须用常量而不是硬编码超时
        idx2 = self.dns.index("function sds_doh_query")
        self.assertIn('--max-time " + SDS_QUERY_TIMEOUT', self.dns[idx2:idx2 + 600])

    def test_log_category_dns(self):
        common = read(os.path.join(CORE, "common.uc"))
        self.assertIn('dns: "解析"', common, "日志分类表缺少 dns")
        daemon = read(os.path.join(CORE, "daemon.uc"))
        self.assertIn("cat: 'dns'", daemon, "日志解析缺少 [解析] 标签")


class TestSubstringHelper(unittest.TestCase):
    """sw__index_of 必须支持多字符 needle。

    早期实现只比较单个字符，于是 `sw__index_of(line, "fwmark ")` 恒为 -1，
    导致 txn 的 ip rule 校验一直误判「规则不存在」并触发回滚、
    快照校验一直误判「smartwan.uci 没有 config 段」而拒绝恢复。
    """

    def test_index_of_handles_multichar_needles(self):
        src = read(os.path.join(CORE, "common.uc"))
        m = re.search(r"function sw__index_of\(.*?\n\}", src, re.S)
        self.assertIsNotNone(m, "common.uc 里找不到 sw__index_of")

        body = strip_comments(m.group(0))

        # 关键：必须按完整 needle 长度比较，而不是固定 substr(..., 1)
        self.assertIn("length(n)", body,
                      "sw__index_of 没有使用 needle 长度，说明只支持单字符")
        self.assertRegex(body, r"substr\(\s*h\s*,\s*i\s*,\s*nl\s*\)",
                         "sw__index_of 必须用 substr(h, i, nl) 做多字符比较")
        self.assertNotRegex(body, r"substr\([^)]*,\s*i\s*,\s*1\s*\)\s*==\s*c\b",
                            "sw__index_of 退化成单字符比较了")

    def test_multichar_index_of_callers_are_supported(self):
        # 上面那类调用点存在于多个模块，这里固定住它们，避免有人把 helper 改回单字符
        callers = []
        for name in ("txn.uc", "snapshot.uc", "route.uc", "proxy.uc", "diag.uc"):
            p = os.path.join(CORE, name)
            if not os.path.exists(p):
                continue
            code = strip_comments(read(p))
            for m in re.finditer(r'''sw__index_of\([^,]+,\s*"([^"]{2,})"\s*\)''', code):
                callers.append((name, m.group(1)))

        self.assertTrue(callers, "没有找到任何多字符 sw__index_of 调用点，测试可能失效")


class TestGeoGate(unittest.TestCase):
    """没有 GEO 数据不允许启用插件；并要记住用户原有的启用意图。"""

    def test_apply_checks_geo_ready_before_enabling(self):
        code = strip_comments(read(os.path.join(CORE, "daemon.uc")))
        # 必须在 enabled 判定之后、真正下发之前调用 d_geo_ready()
        m = re.search(r"if\s*\(!enabled\)\s*return\s+d_teardown", code)
        self.assertIsNotNone(m, "找不到「未启用则 teardown」的分支")
        tail = code[m.end():m.end() + 1200]
        self.assertIn("d_geo_ready(true)", tail,
                      "启用分支必须先用 d_geo_ready(true) 做门禁（强制刷新，避免旧缓存误判）")

    def test_geo_ready_requires_manifest_and_sets(self):
        code = strip_comments(read(os.path.join(CORE, "daemon.uc")))
        m = re.search(r"function d_geo_ready\(force\).*?\n\}", code, re.S)
        self.assertIsNotNone(m, "daemon.uc 里找不到 d_geo_ready")
        body = m.group(0)
        self.assertIn("sets.json", body, "d_geo_ready 必须检查 GEO 清单 sets.json")
        self.assertIn("missing", body, "d_geo_ready 必须检查缺失集合")

    def test_postinst_holds_intent_and_disables_without_geo(self):
        mk = read(os.path.join(ROOT, "smartwan", "Makefile"))
        post = re.search(r"define Package/smartwan/postinst(.*?)endef", mk, re.S)
        self.assertIsNotNone(post, "找不到 smartwan postinst")
        body = post.group(1)

        self.assertIn("pending_enable", body,
                      "postinst 必须记录用户原有启用意图（pending_enable）")
        self.assertIn("smartwan.settings.enabled=0", body,
                      "postinst 在没有 GEO 数据时必须把 enabled 置 0")
        self.assertIn("smartwan-geo", body, "postinst 必须触发 GEO 拉取")

    def test_geo_reload_resumes_pending_enable(self):
        code = strip_comments(read(os.path.join(CORE, "daemon.uc")))
        m = re.search(r"function swd_method_geo_reload\(.*?\n\}", code, re.S)
        self.assertIsNotNone(m, "找不到 swd_method_geo_reload")
        self.assertIn("pending_enable", m.group(0),
                      "GEO 数据就绪后应恢复 pending_enable 记录的启用意图")

    def test_smoke_seeds_geo_fixture(self):
        # 门禁让「没有 GEO 数据」时不下发规则；CI guest 不联网，若不播种样本，
        # 冒烟的 nft 表 / ip rule 检查会合理地失败，发布被卡住。
        smoke = read(os.path.join(ROOT, "scripts", "smoke.sh"))
        self.assertIn("prepare_geo_data", smoke, "smoke.sh 必须在数据面检查前准备 GEO 数据")
        self.assertRegex(smoke, r"prepare_geo_data\s*\|\|\s*true\s*\ncheck_nft_table",
                         "prepare_geo_data 必须排在 check_nft_table 之前")
        # v6 集合塞 IPv4 前缀会让 nft 预检失败，必须按 family 分开播种
        self.assertIn("::1/128", smoke, "播种 v6 集合必须用 IPv6 前缀")
        self.assertIn("127.0.0.0/8", smoke, "播种 v4 集合必须用 IPv4 前缀")


class TestDependencyInstall(unittest.TestCase):
    """依赖检查/一键安装：缺失项必须带 kind+probe，装完必须按「能力」复核。"""

    def test_missing_entries_carry_probe(self):
        # deps.json 的 missing[] 只写 name/pkgs 的话，smartwan-deps 的 dep_works() 读不到
        # kind/probe，会误判「装好了」。真机上就是这样把失败报成成功的。
        code = strip_comments(read(os.path.join(CORE, "daemon.uc")))
        m = re.search(r"missing\[length\(missing\)\]\s*=\s*\{(.{0,400}?)\}", code, re.S)
        self.assertIsNotNone(m, "daemon.uc 里找不到 missing[] 的赋值")
        seg = m.group(1)
        self.assertIn("probe", seg, "missing[] 条目必须带 probe")
        self.assertIn("kind", seg, "missing[] 条目必须带 kind")

    def test_deps_script_is_fail_closed(self):
        src = read(os.path.join(SBIN, "smartwan-deps"))
        m = re.search(r"function dep_works\(d\)\s*\{(.*?)\n\}", src, re.S)
        self.assertIsNotNone(m, "smartwan-deps 里找不到 dep_works")
        body = strip_comments(m.group(1))

        # 未知类型必须判「不可用」，不能兜底成 true
        self.assertRegex(body, r"return false;\s*$",
                         "dep_works 末尾必须 fail-closed（return false）")
        self.assertIn("command -v", body, "bin 类型必须用 command -v 验能力")
        self.assertIn("require(", body, "mod 类型必须用 ucode require 验能力")

    def test_deps_script_verifies_after_install(self):
        src = read(os.path.join(SBIN, "smartwan-deps"))
        self.assertIn("still_missing", src, "装完必须再核一遍并记录 still_missing")
        self.assertIn("--force-reinstall", src,
                      "包在但文件缺失时必须能强制重装")
        self.assertRegex(src, r"dep_works\(missing\[i\]\)",
                         "收尾复核必须用 dep_works 而不是包状态")


class TestLuCICleanApply(unittest.TestCase):
    """保存页面在「无 UCI 变更」时不能直接 uci.apply()，否则 rpcd 返回 code 5。"""

    def test_all_view_files_guard_apply_with_changes(self):
        # rpcd 的 uci.apply 在没有待提交变更时返回 UBUS_STATUS_NO_DATA(5)，
        # 直接调用会被 LuCI 的 reject:true 抛成「保存或应用失败：... code 5」。
        bad = []
        for name in os.listdir(LUCI_VIEW):
            if not name.endswith(".js"):
                continue
            p = os.path.join(LUCI_VIEW, name)
            code = strip_comments(read(p))
            if "uci.apply()" not in code:
                continue
            # 允许两种写法：uci.apply 被 safeApply 包裹，或前面已有 uci.changes 判断
            if "safeApply()" in code or "uci.changes()" in code:
                continue
            bad.append(name)
        self.assertEqual(bad, [],
                         "这些页面直接调用 uci.apply() 且无 code5 防护：%s" % ", ".join(bad))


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
        po = read(os.path.join(ROOT, "luci-app-smartwan", "po", "zh-cn", "smartwan.po"))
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


class TestStripPortIPv6(unittest.TestCase):
    """sds_strip_port 不能把 IPv6 地址的最后一段当端口截掉"""

    @classmethod
    def setUpClass(cls):
        cls.dns = io.open("smartwan/files/usr/share/smartwan/dns.uc", encoding="utf-8").read()

    def test_colon_count_guard(self):
        """冒号 >= 2 时直接返回原串（IPv6 地址）"""
        idx = self.dns.index("function sds_strip_port")
        body = self.dns[idx:idx+800]
        self.assertIn("colons >= 2", body)
        self.assertIn("return s", body)

    def test_ipv6_not_truncated(self):
        """2a12:a301:2002::1089 不能被截成 2a12:a301:2002:"""
        # 源码级断言：函数里必须有冒号计数逻辑
        idx = self.dns.index("function sds_strip_port")
        body = self.dns[idx:idx+800]
        self.assertIn("colons++", body)


class TestOperatorIpip(unittest.TestCase):
    """IPv4 运营商识别改为走本线路实测 myip.ipip.net"""

    @classmethod
    def setUpClass(cls):
        cls.model = io.open("smartwan/files/usr/share/smartwan/model.uc", encoding="utf-8").read()
        cls.daemon = io.open("smartwan/files/usr/share/smartwan/daemon.uc", encoding="utf-8").read()

    def test_ipip_functions_exist(self):
        for fn in ["sw_model_operator_ipip", "sw_model_operator_line4", "swo_curl",
                    "swo_parse", "swo_org_code", "swo_resolve4", "swo_cache", "swo_save"]:
            self.assertIn("function " + fn, self.model, f"缺少函数 {fn}")

    def test_ipip_constants(self):
        for token in ["SWO_HOST", "SWO_URL_PATH", "SWO_CACHE_PATH", "SWO_TTL", "SWO_FAIL_TTL"]:
            self.assertIn("const " + token, self.model, f"缺少常量 {token}")
        self.assertIn('"myip.ipip.net"', self.model)
        self.assertIn('"/json"', self.model)

    def test_ipv6_unchanged(self):
        """IPv6 线路不走 ipip，仍用 GEO 库"""
        idx = self.model.index("function sw_model_operator_line4")
        body = self.model[idx:idx+600]
        self.assertIn('iface["family"] == "ipv6"', body)
        self.assertIn("return null", body)

    def test_operator_source_ipip(self):
        """识别成功时 operator_source 设为 ipip"""
        self.assertIn('iface["operator_source"] = "ipip"', self.model)
        self.assertIn('iface["operator_ipip_ip"]', self.model)
        self.assertIn('iface["operator_ipip_org"]', self.model)

    def test_fallback_to_geo(self):
        """ipip 失败后回退 GEO 库"""
        idx = self.model.index("let info4 = sw_model_operator_line4")
        body = self.model[idx:idx+800]
        self.assertIn("if (!geo_on)", body)

    def test_status_json_has_operator_fields(self):
        """status.json 里包含运营商识别字段"""
        self.assertIn("operator_ipip_ip", self.daemon)
        self.assertIn("operator_ipip_org", self.daemon)
        self.assertIn("operator_source", self.daemon)

    def test_cache_ttl(self):
        """成功缓存 6 小时，失败缓存 10 分钟"""
        self.assertIn("SWO_TTL = 21600", self.model)
        self.assertIn("SWO_FAIL_TTL = 600", self.model)

    def test_org_mapping(self):
        """运营商名字映射"""
        idx = self.model.index("function swo_org_code")
        body = self.model[idx:idx+800]
        for kw in ["电信", "联通", "移动", "教育", "telecom", "unicom", "mobile", "cernet", "other"]:
            self.assertIn(kw, body, f"缺少映射 {kw}")


class TestOpenBoxSubscriptions(unittest.TestCase):
    """v3 订阅出口：直接读 Open-Box 运行配置，不碰 SQLite / 面板 API。"""

    @classmethod
    def setUpClass(cls):
        cls.ob = core("openbox.uc")
        cls.model = core("model.uc")
        cls.nft = core("nft.uc")
        cls.route = core("route.uc")
        cls.dns = core("dns.uc")
        cls.daemon = read(os.path.join(SBIN, "smartwand"))
        cls.cfg = read(CFG)

    def test_reads_runtime_config_files_only(self):
        for token in ("/opt/open-box/etc/config.json", "/opt/open-box/etc/mihomo.yaml"):
            self.assertIn(token, self.ob)
        for forbidden in ("openbox.sqlite", "/api/auth", "/api/openbox/subscriptions"):
            self.assertNotIn(forbidden, self.ob,
                             f"订阅读取出处必须是运行配置文件，不应依赖 {forbidden}")

    def test_subscription_tag_convention(self):
        self.assertIn(" | ", self.ob)
        self.assertIn("sbo_split_tag", self.ob)
        self.assertIn("订阅名", self.ob)

    def test_state_and_interval(self):
        self.assertIn('SBO_STATE_PATH = "/var/run/smartwan/openbox.json"', self.ob)
        self.assertIn("md5sum", self.ob)
        self.assertIn("sw_ob_tick", self.daemon)

    def test_default_line_is_not_standby(self):
        idx = self.model.index("function sw__model_ob_default_line")
        body = self.model[idx:idx + 1400]
        self.assertIn('f["standby"]', body)
        self.assertIn("primary", body)
        self.assertIn("backup", body)

    def test_synthetic_policies_marked_openbox_and_aggregate(self):
        idx = self.model.index("function sw_model_openbox_policies")
        body = self.model[idx:idx + 4200]
        self.assertIn("openbox: true", body)
        self.assertIn("agg_only: true", body)
        self.assertIn('label: name', body)
        self.assertIn("sw_ob_policy_name", body)

    def test_nft_aggregate_domain_rule(self):
        self.assertIn('ip daddr @', self.nft)
        self.assertIn('ip6 daddr @', self.nft)
        self.assertIn('sw_bool(p["agg_only"])', self.nft)
        # 聚合分支必须同时用于集合声明与规则生成（不是只建集合不写规则）
        self.assertGreaterEqual(self.nft.count('sw_bool(p["agg_only"])'), 2)

    def test_dns_skips_per_domain_sets_for_subscriptions(self):
        self.assertIn('r["agg_only"] == true', self.dns)

    def test_route_generates_ip_rule_for_subscriptions(self):
        idx = self.route.index("订阅出口策略")
        body = self.route[idx:idx + 1200]
        self.assertIn("openbox", body)
        self.assertIn("ip rule", body)
        self.assertIn("sw_model_policy_targets", self.route)

    def test_default_config_has_openbox_section(self):
        self.assertIn("config openbox 'openbox'", self.cfg)
        for field in ("enabled", "config", "yaml", "auto_policy"):
            self.assertIn("option " + field, self.cfg)

    def test_daemon_methods_and_periodic_tick(self):
        for m in ("openbox_status", "openbox_sync"):
            self.assertIn(m + ": d_method_wrap(", self.daemon)
        self.assertIn("d_openbox_initial", self.daemon)
        self.assertIn("d_openbox_tick", self.daemon)
        # 域名类服务器要等自建解析拿到 IP 后再补一次 to-rule
        self.assertIn("d_openbox_dns_replan", self.daemon)
        self.assertIn("openbox_dns_reapplied", self.daemon)


class TestSafeApplyCommit(unittest.TestCase):
    """LuCI 视图用 rpc uci.commit 替代 uci.apply(rollback=true)"""

    def test_no_uci_apply_in_views(self):
        import glob as g
        for p in g.glob("luci-app-smartwan/htdocs/luci-static/resources/view/smartwan/*.js"):
            s = io.open(p, encoding="utf-8").read()
            # 注释里可以提到 uci.apply，但代码里不能调用
            lines = [l for l in s.split("\n") if not l.strip().startswith("*") and not l.strip().startswith("//")]
            code = "\n".join(lines)
            self.assertNotIn("uci.apply()", code, f"{p} 仍在调用 uci.apply()")

    def test_safeapply_uses_commit(self):
        import glob as g
        for p in g.glob("luci-app-smartwan/htdocs/luci-static/resources/view/smartwan/*.js"):
            s = io.open(p, encoding="utf-8").read()
            if "function safeApply" in s:
                idx = s.index("function safeApply")
                body = s[idx:idx+500]
                self.assertIn("callCommit('smartwan')", body, f"{p} 的 safeApply 未使用 callCommit")
                # callCommit 必须声明为 rpc.declare object:'uci' method:'commit'
                self.assertIn("method: 'commit'", s, f"{p} 缺少 callCommit 声明")


if __name__ == "__main__":
    unittest.main(verbosity=2)
