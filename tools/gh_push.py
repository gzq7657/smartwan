#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""smartwan → GitHub 一键推送（不需要 git，直接走 GitHub Git Data API）

本机没有 git 可执行文件，所以这里用 REST API 把整棵树一次性推上去：
    GET  /user                          校验令牌
    GET  /repos/{owner}/{repo}          仓库是否存在
    POST /user/repos                    不存在则创建（auto_init=false）
    POST /git/trees                     （inline content，一次带上全部文件）
    POST /git/commits                   生成 commit（有历史则挂父提交）
    POST /git/refs  或 PATCH /git/refs  创建/快进分支

用法：
    # 令牌只从环境变量读，不接受命令行参数，避免写进 shell 历史
    $env:GITHUB_TOKEN = "<fine-grained PAT>"
    python tools/gh_push.py --repo <owner>/<repo> [--private] [--message "..."] [--dry-run]

所需令牌权限（fine-grained PAT）：
    * Contents: Read and write      （必需）
    * Administration: Read and write（仅当需要脚本替你创建仓库；仓库已手动创建则不需要）
    * Metadata: Read-only           （自动附带）

安全提醒：令牌等价于账号访问权，用完请立刻在 GitHub 上撤销/轮换。
"""

import argparse
import base64
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

API = "https://api.github.com"
OWNER = ""
NAME = ""
TOKEN = ""
CURL = ""
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "__pycache__", ".syntax-tmp", ".tmp-work", "node_modules", "dist"}
SKIP_SUFFIX = (".pyc", ".pyo", ".ipk", ".apk", ".tar.gz", ".log")
# 本地脚本：可能带令牌，或只是用完就删的临时文件
SKIP_FILES = {"push.bat", "push_now.py", "run_push.bat", "push_new_token.bat",
              "watch_ci.py", "getlog.py", "getlog2.py", "g2.py", "push_fix.py",
              "tag_release.py",
              # 读取本机令牌再调用本脚本的发布包装器：绝不能进仓库
              "_publish.py",
              # 本地令牌变量文件（.gitignore 也排除了，这里再兜一层）
              ".env"}
# 仓库推送前的最后一道闸：任何文件里出现 GitHub 令牌/常见密钥形态就整批拒绝。
# 理由：GitHub 的 push protection 会在 **blob 上传**阶段就 422 拒绝整次推送
# （提示 "Secret detected in content"），排错时很难看出是哪个文件，
# 而且一旦漏过去就是真泄露。这里本地先拦住并点名。
SECRET_RE = re.compile(rb"(github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,}"
                       rb"|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")


def _curl_api(path, token, method, payload):
    """用 curl 发请求。

    为什么不用 urllib：本机 Python 3.15 + 该网络环境下，**带 Authorization 头**的
    urllib 请求会被对端直接断连（RemoteDisconnected），不带头的 200 正常，
    而 curl（走 Windows schannel）带同样的头返回 200 —— 因此统一走 curl。
    """
    cmd = ["curl.exe", "-sS", "--max-time", "120", "-X", method,
           "-w", "\n%{http_code}",
           "-H", "Authorization: Bearer " + token,
           "-H", "Accept: application/vnd.github+json",
           "-H", "X-GitHub-Api-Version: 2022-11-28",
           "-H", "User-Agent: smartwan-push"]
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        cmd += ["-H", "Content-Type: application/json", "--data-binary", "@-"]
    cmd.append(API + path)
    proc = subprocess.run(cmd, input=data, capture_output=True)
    out = proc.stdout.decode("utf-8", "replace")
    body, _sep, code = out.rpartition("\n")
    try:
        status = int(code.strip())
    except ValueError:
        status = 0
    if proc.returncode != 0 and status == 0:
        return 599, {"message": proc.stderr.decode("utf-8", "replace")[:200]}
    try:
        parsed = json.loads(body) if body.strip() else {}
    except ValueError:
        parsed = {"message": body[:300]}
    return status, parsed


def api(path, token, method="GET", payload=None, accept="application/vnd.github+json",
        retries=4):
    """调用 GitHub API；对瞬时错误（连接被断、超时、5xx）自动重试。"""
    last = None
    for attempt in range(retries):
        # Force urllib on Windows due to curl schannel issues
        status, parsed = _urllib_api(path, token, method, payload, accept)
        if status == 599 or status >= 500 or status == 429:
            last = (status, parsed)
            time.sleep(1.5 * (attempt + 1))
            continue
        return status, parsed
    return last if last is not None else (599, {"message": "未知网络错误"})


def _urllib_api(path, token, method, payload, accept):
    url = API + path
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Accept", accept)
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("User-Agent", "smartwan-push")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            body = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(body) if body else {})
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = {"message": body[:400]}
        return exc.code, parsed
    except (urllib.error.URLError, TimeoutError, ConnectionError,
            http.client.IncompleteRead, http.client.HTTPException, OSError) as exc:
        return 599, {"message": f"网络错误: {exc}"}


def collect_files():
    """返回 [(repo 内相对路径, bytes)]，保持稳定顺序。

    含疑似密钥的文件会被点名拒绝（GitHub 的 push protection 在 blob 阶段就 422，
    日志里只写 "Secret detected in content"，不指出是哪个文件 —— 本地先拦更省事）。
    """
    out = []
    leaked = []
    # .gitignore 里不带通配符的条目一并尊重：本仓库工作区还放着与插件无关的产物
    # （deliverables/ 下的浏览器缓存等），体积大且可能带隐私数据，不该进仓库。
    ignore_dirs, ignore_files = read_gitignore()
    for dirpath, dirnames, filenames in os.walk(ROOT):
        rel_dir = os.path.relpath(dirpath, ROOT).replace("\\", "/")
        if rel_dir == ".":
            rel_dir = ""
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS
            and (rel_dir + "/" + d if rel_dir else d) not in ignore_dirs
        )
        for name in sorted(filenames):
            if name.endswith(SKIP_SUFFIX):
                continue
            if name in SKIP_FILES:
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, ROOT).replace("\\", "/")
            if rel.startswith(".git/"):
                continue
            if rel in ignore_files:
                continue
            with open(full, "rb") as fh:
                data = fh.read()
            if SECRET_RE.search(data):
                leaked.append(rel)
                continue
            out.append((rel, data))
    if leaked:
        print("⚠️ 以下文件疑似含密钥/令牌，已**排除**在推送之外（请手工确认后再决定是否提交）：",
              file=sys.stderr)
        for rel in leaked:
            print("   - " + rel, file=sys.stderr)
    return out


def read_gitignore():
    """从 .gitignore 抽出可直接套用的排除项：(目录相对路径集合, 文件相对路径集合)。

    只处理「写死路径」这一类（`foo/`、`tools/.syntax-tmp/`、`foo/bar.txt`）。
    通配符规则（`*.pyc`、`data/*.nft`）的语义自己实现容易出错，交给 SKIP_SUFFIX 等
    既有机制 —— 宁可少排除，也不能误判成目录前缀，否则会把 entire tools/ 之类
    本来在仓库里的目录从推送树里去掉，等于在远端删文件。
    """
    dirs, files = set(), set()
    try:
        with open(os.path.join(ROOT, ".gitignore"), "r", encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return dirs, files

    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        if any(ch in line for ch in "*?["):
            continue
        is_dir = line.endswith("/")
        line = line.strip("/")
        if not line:
            continue
        if is_dir or "/" in raw.strip().rstrip("/"):
            # 目录条目统一按「整条相对路径」记，不能只取第一段
            (dirs if is_dir else files).add(line)
        else:
            files.add(line)
    return dirs, files


def is_text(data):
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def build_tree(files):
    """为每个文件创建一个 blob，返回引用 sha 的 tree 条目。

    不用「一次 tree 内联全部内容」：总量 ~1.2MB 时 GitHub 会断连接（实测 RemoteDisconnected）。
    改成逐 blob 上传 + 一个只含 sha 的 tree，请求体都很小，且能单独重试。
    """
    tree = []
    for idx, (rel, data) in enumerate(files, 1):
        code, blob = api(f"/repos/{OWNER}/{NAME}/git/blobs", TOKEN, "POST", {
            "content": base64.b64encode(data).decode("ascii"),
            "encoding": "base64",
        }, retries=6)
        if code not in (200, 201):
            raise RuntimeError(f"上传 blob 失败 {rel}（HTTP {code}）：{blob.get('message')}")
        tree.append({"path": rel, "mode": "100644", "type": "blob", "sha": blob["sha"]})
        if idx % 10 == 0 or idx == len(files):
            print(f"  已上传 {idx}/{len(files)} 个文件")
        # GitHub 对短时间大量写入有节流（表现为连接被静默断开），
        # 每次之间让出一点时间，实测能稳定推完 65 个文件。
        time.sleep(0.25)
    return tree


def local_version():
    """从 smartwan/Makefile 读 PKG_VERSION/PKG_RELEASE，拼成 `1.0.6-r1`。

    插件自带的「在线更新」用这个值跟 GitHub tag（去掉前导 v）比较，所以两边必须一致，
    否则装完之后会一直提示「有新版本」或永远提示已最新。
    """
    try:
        with open(os.path.join(ROOT, "smartwan", "Makefile"), "r", encoding="utf-8") as f:
            mk = f.read()
    except OSError:
        return ""

    def pick(key):
        m = re.search(r"^\s*%s\s*:?=\s*(\S+)" % key, mk, re.M)
        return m.group(1) if m else ""

    ver, rel = pick("PKG_VERSION"), pick("PKG_RELEASE")
    if not ver:
        return ""
    return f"{ver}-r{rel}" if rel else ver


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True, help="owner/name，例如 octocat/smartwan")
    ap.add_argument("--branch", default="main")
    ap.add_argument("--private", action="store_true", help="创建私有仓库（默认公开）")
    ap.add_argument("--message", default="smartwan: OpenWrt 多线负载 / 策略路由 / GEO 分流（初版）")
    ap.add_argument("--skip-workflows", action="store_true",
                    help="不推送 .github/workflows/（fine-grained 令牌缺 Workflows: write 时用；"
                         "之后可在网页上补这个文件，或补权限后重推）")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--tag", default="",
                    help="推送后顺带打这个标签（如 v1.0.6-r1），会触发 build.yml 的 release job；"
                         "标签已存在则跳过，不会强推覆盖已发布的版本")
    args = ap.parse_args()

    if "/" not in args.repo:
        print("❌ --repo 需要 owner/name 形式", file=sys.stderr)
        return 2
    global OWNER, NAME, TOKEN
    owner, name = args.repo.split("/", 1)
    OWNER, NAME = owner, name

    files = collect_files()
    if args.tag:
        want = local_version()
        if not want:
            print("❌ 读不到 smartwan/Makefile 里的 PKG_VERSION，无法校验 --tag", file=sys.stderr)
            return 2
        if args.tag.lstrip("v") != want:
            print(f"❌ --tag {args.tag} 与 Makefile 版本 {want} 不一致。\n"
                  f"   插件「在线更新」用 Makefile 的 PKG_VERSION-rPKG_RELEASE 跟 tag 比较，"
                  f"两边不一致会导致装完一直提示有新版本。\n"
                  f"   请先改 Makefile 或换成 v{want}。", file=sys.stderr)
            return 2
        print(f"标签校验通过：{args.tag}（与 Makefile 版本 {want} 一致）")
    if args.skip_workflows:
        before = len(files)
        files = [(p, d) for p, d in files if not p.startswith(".github/workflows/")]
        print(f"已按 --skip-workflows 排除 {before - len(files)} 个工作流文件")
    total = sum(len(d) for _r, d in files)
    print(f"待推送：{len(files)} 个文件 / {total / 1024:.1f} KB")

    if args.dry_run:
        tops = sorted({p.split("/")[0] for p, _d in files})
        print("顶层条目：" + ", ".join(tops))
        big = sorted(files, key=lambda kv: -len(kv[1]))[:5]
        print("最大文件：" + ", ".join(f"{p}({len(d) / 1024:.0f}KB)" for p, d in big))
        print("（dry-run，未访问 GitHub）")
        return 0

    global TOKEN
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        print("❌ 未设置 GITHUB_TOKEN 环境变量", file=sys.stderr)
        return 2

    TOKEN = token
    global CURL
    CURL = shutil.which("curl.exe") or shutil.which("curl") or ""

    code, who = api("/user", token)
    if code != 200:
        print(f"❌ 令牌无效或权限不足（HTTP {code}）：{who.get('message')}", file=sys.stderr)
        return 1
    print(f"已认证：{who.get('login')}")

    code, repo = api(f"/repos/{owner}/{name}", token)
    if code == 404:
        print(f"仓库 {owner}/{name} 不存在，正在创建…")
        code, repo = api("/user/repos", token, "POST", {
            "name": name,
            "private": bool(args.private),
            "description": "OpenWrt 多线负载均衡 / 策略路由 / GEO 分流（nftables 原生，对标 iKuai）",
            "has_issues": True,
            "has_wiki": False,
            "auto_init": False,
        })
        if code not in (200, 201):
            print(f"❌ 创建仓库失败（HTTP {code}）：{repo.get('message')}", file=sys.stderr)
            if code == 403:
                print("   这通常表示令牌缺少建仓权限。二选一：\n"
                      "   ① 在 GitHub 网页上手动建一个**空**仓库（不要勾 README/license/gitignore），"
                      "再重跑本脚本（只需 Contents: R/W，推送 .github/workflows 还需 Workflows: R/W）；\n"
                      "   ② 给 fine-grained 令牌加 Administration: Read and write 后重跑。",
                      file=sys.stderr)
            return 1
        print(f"仓库已创建：{repo.get('html_url')}")
    elif code != 200:
        print(f"❌ 读取仓库失败（HTTP {code}）：{repo.get('message')}", file=sys.stderr)
        return 1
    else:
        print(f"仓库已存在：{repo.get('html_url')}（默认分支 {repo.get('default_branch')}）")

    # 取当前分支 head 作为父提交（空仓库则为 None）
    parent = None
    code, ref = api(f"/repos/{owner}/{name}/git/ref/heads/{args.branch}", token)
    if code == 200:
        parent = ref.get("object", {}).get("sha")
        print(f"检测到已有分支 {args.branch}，将以其为父提交：{parent[:8]}")
    elif code in (404, 409):
        # 空仓库：Git Data API 的 blob/tree 会返回 409 "Git Repository is empty"。
        # 先用 Contents API 放一个占位文件，把首个提交/分支建起来；
        # 随后的完整 tree 不含该文件，等价于把它删掉。
        print("仓库为空，先用 Contents API 建立一个占位提交…")
        boot = {
            "message": "chore: 初始化（占位提交，随后一次提交推入完整源码）",
            "content": base64.b64encode(b"# placeholder\n").decode("ascii"),
            "branch": args.branch,
        }
        code2, res2 = api(f"/repos/{owner}/{name}/contents/.smartwan-bootstrap",
                          token, "PUT", boot)
        if code2 not in (200, 201):
            print(f"❌ 建立占位提交失败（HTTP {code2}）：{res2.get('message')}", file=sys.stderr)
            return 1
        code, ref = api(f"/repos/{owner}/{name}/git/ref/heads/{args.branch}", token)
        parent = ref.get("object", {}).get("sha") if code == 200 else None
        print(f"占位提交已建立：{str(parent)[:8]}")
    else:
        print(f"⚠️ 读取分支失败（HTTP {code}），按新建分支处理：{ref.get('message')}")

    # 单次 tree 请求内联全部文件内容（总量 < 2MB，远低于 API 限制）
    code, tree = api(f"/repos/{owner}/{name}/git/trees", token, "POST",
                     {"tree": build_tree(files)})
    if code not in (200, 201):
        print(f"❌ 创建 tree 失败（HTTP {code}）：{tree.get('message')}", file=sys.stderr)
        return 1
    tree_sha = tree.get("sha")
    print(f"tree 已创建：{tree_sha[:8]}")

    commit_payload = {"message": args.message, "tree": tree_sha}
    if parent:
        commit_payload["parents"] = [parent]
    code, commit = api(f"/repos/{owner}/{name}/git/commits", token, "POST", commit_payload)
    if code not in (200, 201):
        print(f"❌ 创建 commit 失败（HTTP {code}）：{commit.get('message')}", file=sys.stderr)
        return 1
    commit_sha = commit.get("sha")
    print(f"commit 已创建：{commit_sha[:8]}")

    if parent:
        code, upd = api(f"/repos/{owner}/{name}/git/refs/heads/{args.branch}", token, "PATCH",
                        {"sha": commit_sha, "force": True})
    else:
        code, upd = api(f"/repos/{owner}/{name}/git/refs", token, "POST",
                        {"ref": f"refs/heads/{args.branch}", "sha": commit_sha})
    if code not in (200, 201):
        print(f"❌ 更新分支失败（HTTP {code}）：{upd.get('message')}", file=sys.stderr)
        return 1

    print(f"\n✅ 推送完成：{repo.get('html_url')}/commits/{args.branch}")
    print(f"   Actions 会自动开跑：build-primary（x86_64/ipk 探针）→ build-rest（其余 5 组合）"
          f" / cidr-unit（C 工具 + 契约回归）/ smoke（QEMU）")

    # 打标签才会触发 release job（build.yml 的 `on.push.tags: v*`）。
    # 标签必须指向**刚推的提交**，所以放在分支更新之后。
    if args.tag:
        code, tagref = api(f"/repos/{owner}/{name}/git/ref/tags/{args.tag}", token)
        if code == 200:
            old = tagref.get("object", {}).get("sha", "")
            print(f"⚠️ 标签 {args.tag} 已存在（指向 {old[:8]}），跳过创建；"
                  f"要重新发布请换一个新版本号")
        else:
            code, res = api(f"/repos/{owner}/{name}/git/refs", token, "POST",
                            {"ref": f"refs/tags/{args.tag}", "sha": commit_sha})
            if code in (200, 201):
                print(f"🏷️ 已打标签 {args.tag} → {commit_sha[:8]}，release job 会随之触发")
            else:
                print(f"❌ 打标签失败（HTTP {code}）：{res.get('message')}", file=sys.stderr)
                print("   分支已推成功，可在网页上手动创建该标签来触发发布。", file=sys.stderr)
                return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
