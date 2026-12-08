#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""在 OpenWrt 设备上执行只读命令（通过 SSH + paramiko）。

凭据从环境变量读取，不写进仓库：
    SMARTWAN_SSH_HOST / SMARTWAN_SSH_USER / SMARTWAN_SSH_PASS / SMARTWAN_SSH_PORT

用法：
    python tools/ssh_probe.py "uname -a" "opkg print-architecture"
    python tools/ssh_probe.py --survey          # 内置整套只读体检命令
"""

import os
import sys

import paramiko

HOST = os.environ.get("SMARTWAN_SSH_HOST", "")
PORT = int(os.environ.get("SMARTWAN_SSH_PORT", "22"))
USER = os.environ.get("SMARTWAN_SSH_USER", "root")
PASS = os.environ.get("SMARTWAN_SSH_PASS", "")

# 整套只读体检：判断能不能装我们的包、缺什么依赖、当前网络形态
SURVEY = [
    ("固件信息", "cat /etc/openwrt_release 2>/dev/null; echo; cat /etc/os-release 2>/dev/null | head -4"),
    ("内核/架构", "uname -a; echo; uname -r"),
    ("包管理器", "command -v apk || true; command -v opkg || true"),
    ("包架构", "opkg print-architecture 2>/dev/null || apk info --print-arch 2>/dev/null"),
    ("已装包数量", "opkg list-installed 2>/dev/null | wc -l; apk list --installed 2>/dev/null | wc -l"),
    ("关键依赖", "for p in ip nftables conntrack ucode libubox jshn procd dnsmasq luci-base rpcd; do "
                 "s=$(opkg list-installed 2>/dev/null | grep -c \"^$p \"); a=$(apk list --installed 2>/dev/null | grep -c \"^$p-\"); "
                 "echo \"$p: opkg=$s apk=$a\"; done"),
    ("ucode 模块", "ls /usr/lib/ucode/ 2>/dev/null; echo; ls /usr/share/ucode/ 2>/dev/null | head"),
    ("ucode 可用性", "ucode -e 'print(\"ucode-ok\\n\")' 2>&1 | head -2"),
    ("nft/ip 版本", "nft --version 2>&1; ip -V 2>&1; conntrack --version 2>&1 | head -1"),
    ("dnsmasq 能力", "dnsmasq --version 2>&1 | head -3"),
    ("LuCI 版本", "cat /usr/lib/lua/luci/version.lua 2>/dev/null | head -5; ls /www/luci-static/resources/view 2>/dev/null | head -5"),
    ("网络接口(UCI)", "uci show network 2>/dev/null | grep -E '^network\\.(wan|wan2|wan3|lan|pppoe)[a-z0-9_]*\\.(proto|ifname|device|metric|defaultroute)=' | head -30"),
    ("IP 地址", "ip -4 addr show 2>/dev/null | grep -E '^[0-9]+: |inet ' | head -30"),
    ("默认路由", "ip route show 2>/dev/null | grep -E '^default' ; echo; ip -6 route show 2>/dev/null | grep -E '^default' | head -5"),
    ("ip rule", "ip rule show 2>/dev/null | head -20"),
    ("nft 表清单", "nft list tables 2>/dev/null | head -20"),
    ("是否已装 smartwan", "ls -l /usr/sbin/smartwand /etc/config/smartwan /etc/init.d/smartwan 2>/dev/null; "
                         "opkg list-installed 2>/dev/null | grep -i smartwan; apk list --installed 2>/dev/null | grep -i smartwan"),
    ("代理插件存在性", "ls -d /opt/open-box 2>/dev/null; ls /etc/init.d 2>/dev/null | grep -iE 'openbox|passwall|openclash|shellcrash|mihomo|sing-box|nikki'; nft list tables 2>/dev/null | grep -iE 'openbox|clash|sing|mihomo|passwall'"),
    ("可用空间", "df -h / /tmp /overlay 2>/dev/null | head -6"),
    ("内存", "free -m 2>/dev/null | head -3; head -1 /proc/meminfo"),
    ("firewall zone", "uci show firewall 2>/dev/null | grep -E 'zone\\.[a-z0-9_]*\\.(name|masq|network)=' | head -20"),
    ("fw4 版本", "fw4 -v 2>&1 | head -2; ls /usr/share/nftables.d 2>/dev/null"),
]


def run(conn, label, cmd, timeout=120):
    print(f"\n===== {label} =====")
    print(f"$ {cmd}")
    try:
        _in, out, err = conn.exec_command(cmd, timeout=timeout)
        text = out.read().decode("utf-8", "replace")
        errtext = err.read().decode("utf-8", "replace")
        print(text.rstrip() or "(无输出)")
        if errtext.strip():
            print("[stderr] " + errtext.strip()[:800])
    except Exception as exc:  # noqa: BLE001
        print(f"[执行失败] {type(exc).__name__}: {exc}")


def main():
    if not HOST or not PASS:
        print("缺少 SMARTWAN_SSH_HOST / SMARTWAN_SSH_PASS", file=sys.stderr)
        return 2

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    print(f"连接 {USER}@{HOST}:{PORT} …")
    client.connect(HOST, port=PORT, username=USER, password=PASS,
                   timeout=20, banner_timeout=20, auth_timeout=20,
                   look_for_keys=False, allow_agent=False)
    print("连接成功。\n")

    args = sys.argv[1:]
    if args == ["--survey"]:
        for label, cmd in SURVEY:
            run(client, label, cmd)
    else:
        for cmd in args:
            run(client, cmd, cmd)

    client.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
