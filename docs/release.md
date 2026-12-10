# 发布指南

smartwan / luci-app-smartwan 的发布流程（含 GitHub 推送 + 打 tag + CI 构建）。

## 仓库

- GitHub 仓库：`gzq7657/smartwan`
- 默认分支：`main`
- CI 触发：push 到 `main`/`master` 或推 `v*` tag；`v*` tag 会额外触发 release job（发 GitHub Release）。

## 令牌（GitHub Token）

- 保存在工作区根目录的 `.env` 文件：`GITHUB_TOKEN=github_pat_...`
- 该文件同时被 `.gitignore` 和 `tools/gh_push.py` 的 `SKIP_FILES` 排除，**绝不会进 Git**。
- 读取方式（PowerShell）：
  ```powershell
  $env:GITHUB_TOKEN = (Select-String -Path .env -Pattern "GITHUB_TOKEN=(\S+)" | ForEach-Object { $_.Matches[0].Groups[1].Value })
  ```
- 令牌是 fine-grained PAT，所需权限：Contents read/write、Administration（仅当需要脚本创建仓库时）。

## 发布步骤

1. **改版本号**：`smartwan/Makefile` 和 `luci-app-smartwan/Makefile` 的 `PKG_VERSION`。
2. **更新 CHANGELOG**：在 `CHANGELOG.md` 顶部插入新版本条目（格式 `## vX.Y.Z-rN（日期）`）。
3. **本地验证**：
   ```powershell
   python tools/verify_all.py                 # 须 7/7 通过
   python -m unittest discover -s tests       # 须 125 tests OK
   ```
4. **打包源码**（可选）：
   ```powershell
   python tools/make_tarball.py               # 产出 dist/smartwan-src-<时间戳>.tar.gz
   ```
5. **推送 + 打 tag**（读 `.env` 令牌）：
   ```powershell
   $env:GITHUB_TOKEN = (Select-String -Path .env -Pattern "GITHUB_TOKEN=(\S+)" | ForEach-Object { $_.Matches[0].Groups[1].Value })
   python tools/gh_push.py --repo gzq7657/smartwan --message "v1.2.0-r1: 描述" --tag v1.2.0-r1
   ```
   - `--dry-run` 可先预览待推送文件与 tag 校验，不访问 GitHub。
6. **CI 自动完成**：`build-primary`（x86_64/ipk 探针）→ `build-rest`（aarch64/mipsel × apk/ipk 共 5 组合）→ `smoke`（QEMU）→ `release`（GitHub Release + SHA256SUMS）。

## 版本号规则

- 包版本：`PKG_VERSION-rPKG_RELEASE`（例 `1.2.0-1`）。
- tag 必须为 `v<PKG_VERSION>-r<PKG_RELEASE>`（例 `v1.2.0-r1`）。
- `gh_push.py` 会校验 `tag.lstrip("v")` 与 `smartwan/Makefile` 的版本一致，不一致直接拒绝。
- 插件「在线更新」也用这个值比较，两边不一致会导致装完一直提示有新版本。

## 注意事项

- **每次发布都必须一起发布 Release 包**：推送代码时**必须带 `--tag vX.Y.Z-rN`**（tag 触发 release job 产出
  6 个 ipk/apk + SHA256SUMS 并发 GitHub Release）。禁止「只 push 代码不打 tag」或「只打 tag 不确认 Release 产物」。
- 推送后 `gh_push.py` 可能报「打标签失败（HTTP 422：Reference already exists）」——这是**误报**：
  实际 tag 往往已成功创建并指向新 commit，用 `gh_push.api("/repos/gzq7657/smartwan/git/ref/tags/<tag>")`
  确认指向即可，无需重打。
- 令牌泄露后请立即在 GitHub 轮换（Settings → Developer settings → Fine-grained tokens），并同步更新 `.env`。
