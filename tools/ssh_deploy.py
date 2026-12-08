#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 smartwan 的运行期文件部署到真机（手工安装，用于真机验证；正式安装请用 ipk）。

凭据走环境变量（与 ssh_probe.py 相同）：
    SMARTWAN_SSH_HOST / SMARTWAN_SSH_USER / SMARTWAN_SSH_PASS

用法：
    python tools/ssh_deploy.py            # 上传 files/ 下全部文件并修正权限
    python tools/ssh_deploy.py --check    # 只检查远端现状
"""

import os
import posixpath
import stat
import sys

import paramiko

HOST = os.environ.get("SMARTWAN_SSH_HOST", "")
PORT = int(os.environ.get("SMARTWAN_SSH_PORT", "22"))
USER = os.environ.get("SMARTWAN_SSH_USER", "root")
PASS = os.environ.get("SMARTWAN_SSH_PASS", "")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = os.path.join(ROOT, "smartwan", "files")

EXEC = ("/etc/init.d/", "/etc/uci-defaults/", "/etc/hotplug.d/", "/usr/sbin/")


def remote_dir_of(path):
    return posixpath.dirname(path)


def main():
    if not HOST or not PASS:
        print("缺少 SMARTWAN_SSH_HOST / SMARTWAN_SSH_PASS", file=sys.stderr)
        return 2

    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    cli.connect(HOST, port=PORT, username=USER, password=PASS,
                timeout=20, look_for_keys=False, allow_agent=False)
    sftp = cli.open_sftp()

    def run(cmd, timeout=30):
        _i, o, e = cli.exec_command(cmd, timeout=timeout)
        return o.read().decode("utf-8", "replace") + e.read().decode("utf-8", "replace")

    if "--check" in sys.argv:
        print(run("ls -l /usr/sbin/smartwand /usr/share/smartwan/ /etc/config/smartwan 2>&1 | head -20"))
        cli.close()
        return 0

    # 远端必要目录
    for d in ("/usr/share/smartwan/data", "/etc/smartwan/snapshots", "/var/run/smartwan"):
        print(run(f"mkdir -p {d}"))

    uploaded = 0
    for dirpath, _dirs, names in os.walk(FILES):
        for name in names:
            src = os.path.join(dirpath, name)
            rel = os.path.relpath(src, FILES).replace("\\", "/")
            dst = "/" + rel
            try:
                sftp.stat(remote_dir_of(dst))
            except IOError:
                run(f"mkdir -p {remote_dir_of(dst)}")
            sftp.put(src, dst)
            mode = 0o755 if any(dst.startswith(p) for p in EXEC) else 0o644
            sftp.chmod(dst, mode)
            uploaded += 1
    print(f"已上传 {uploaded} 个文件")

    # 校验关键文件的权限与存在性
    print(run("ls -l /usr/sbin/smartwand /usr/sbin/smartwan /etc/init.d/smartwan "
              "/etc/hotplug.d/iface/90-smartwan /etc/config/smartwan 2>&1"))
    print(run("ls /usr/share/smartwan/*.uc | wc -l"))
    sftp.close()
    cli.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
