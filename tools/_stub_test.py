#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""在设备上放桩探测器并验证健康检测->调度链路径"""

import os
import paramiko

HOST = os.environ["SMARTWAN_SSH_HOST"]
USER = os.environ.get("SMARTWAN_SSH_USER", "root")
PASS = os.environ["SMARTWAN_SSH_PASS"]
PORT = int(os.environ.get("SMARTWAN_SSH_PORT", "22"))

STUB = """#!/bin/sh
echo '{"ifname":"stub","mark":"0x10000","results":[{"target":"1.1.1.1","ok":true,"sent":1,"recv":1,"loss":0,"rtt_avg":9.8,"rtt_min":9.8,"rtt_max":9.8}]}'
exit 0
"""

def run_ssh(client, cmd, timeout=90):
    _i, o, e = client.exec_command(cmd, timeout=timeout)
    return (o.read() + e.read()).decode("utf-8", "replace").rstrip()

def main():
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(os.environ["SMARTWAN_SSH_HOST"], 22, USER, PASS,
                   timeout=20, look_for_keys=False, allow_agent=False)
    sftp = client.open_sftp()

    # 放桩探测器
    with sftp.open("/usr/sbin/smartwan-probe", "w") as fh:
        fh.write("""#!/bin/sh
echo '{"ifname":"stub","mark":"0x10000","results":[{"target":"1.1.1.1","ok":true,"sent":1,"recv":1,"loss":0,"rtt_avg":9.8,"rtt_min":9.8,"rtt_max":9.8}]}'
exit 0
""")
    sftp.chmod("/usr/sbin/smartwan-probe", 0o755)
    print("桩探测器已就位")

    def run(cmd, timeout=90):
        _i, o, e = client.exec_command(cmd, timeout=timeout)
        return (o.read() + e.read()).decode("utf-8", "replace").rstrip()

    # 重启守护进程
    run('killall -9 ucode 2>/dev/null; sleep 1; (nohup ucode /usr/sbin/smartwand >/tmp/sw.out 2>&1 &); sleep 12')
    print("--- status:", run('ubus call smartwan status | jsonfilter -e @.ifaces.wan1.state -e @.ifaces.wan1.latency -e @.balance 2>&1 | head -20'))
    print("--- sched:", run('nft list chain inet smartwan sched 2>&1 | head -12'))
    print("--- log:", run('tail -8 /tmp/sw.out'))

    client.close()

if __name__ == "__main__":
    import paramiko
    import os
    HOST = os.environ["SMARTWAN_SSH_HOST"]
    USER = os.environ.get("SMARTWAN_SSH_USER", "root")
    PASS = os.environ["SMARTWAN_SSH_PASS"]
    PORT = int(os.environ.get("SMARTWAN_SSH_PORT", "22"))

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(HOST, 22, "root", os.environ["SMARTWAN_SSH_PASS"],
                   timeout=20, look_for_keys=False, allow_agent=False)
    sftp = client.open_sftp()

    # 放桩探测器
    with sftp.open("/usr/sbin/smartwan-probe", "w") as fh:
        fh.write("""#!/bin/sh
echo '{"ifname":"stub","mark":"0x10000","results":[{"target":"1.1.1.1","ok":true,"sent":1,"recv":1,"loss":0,"rtt_avg":9.8,"rtt_min":9.8,"rtt_max":9.8}]}'
exit 0
""")
    sftp.chmod("/usr/sbin/smartwan-probe", 0o755)
    print("桩探测器已就位")

    def run(cmd, timeout=90):
        _i, o, e = client.exec_command(cmd, timeout=timeout)
        return (o.read() + e.read()).decode("utf-8", "replace").rstrip()

    # 重启守护进程
    run('killall -9 ucode 2>/dev/null; sleep 1; (nohup ucode /usr/sbin/smartwand >/tmp/sw.out 2>&1 &); sleep 12')
    print("--- status:", run('ubus call smartwan status | jsonfilter -e @.ifaces.wan1.state -e @.ifaces.wan1.latency -e @.balance 2>&1 | head -20'))
    print("--- sched:", run('nft list chain inet smartwan sched 2>&1 | head -12'))
    print("--- log:", run('tail -8 /tmp/sw.out'))

    sftp.close()
    client.close()

if __name__ == "__main__":
    import os
    import paramiko
    main()
