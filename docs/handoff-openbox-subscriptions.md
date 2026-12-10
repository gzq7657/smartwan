# 接续开发提示词：SmartWan v1.1.0「Open-Box 订阅出口」

> 把本文件全文粘贴到新会话即可接续。工作目录：`C:\Users\ajie\Documents\Harness\Smartwan`。

## 0. 你的角色与当前目标

你是这个仓库的接续开发者。当前版本 **v1.1.0-r1（2026-12-10）**，刚完成「Open-Box 订阅出口」功能：定时读取 Open-Box 订阅，按订阅自动生成同名策略路由，并提供 IPv4/IPv6 分地址族的出口线路设置。

你的任务不是重新设计，而是在现有实现上继续做真机验证、边界修正和收尾。先读代码与文档再动手；不要凭记忆重写。

## 1. 项目速览

- 项目：OpenWrt 25.12（fw4 / nftables）多线负载与策略路由插件，中文名「SmartWan」。
- 两个包：
  - `smartwan/`：内核侧。`files/` 放 uci 默认配置、init.d、ucode 模块、CLI；`src/` 放 C 探测器。
  - `luci-app-smartwan/`：LuCI 前端（纯客户端 JS + rpcd/ucode ubus），不写 Lua CBI。
- 唯一配置源：`/etc/config/smartwan`。
- 守护进程：`/usr/sbin/smartwand` 是**生成产物**，由 `tools/bundle_ucode.py` 把 `smartwan/files/usr/share/smartwan/*.uc` 按顺序拼成单文件；**绝不手改 smartwand**。
- 模块顺序（`tools/bundle_ucode.py` 的 `MODULES`）：
  `common.uc → model.uc → openbox.uc → geo.uc → route.uc → nft.uc → dns.uc → health.uc → snapshot.uc → txn.uc → proxy.uc → diag.uc → daemon.uc`
- 当前包版本：`smartwan/Makefile` 和 `luci-app-smartwan/Makefile` 都是 `PKG_VERSION:=1.1.0`。

## 2. 本次已交付功能（用户三条需求）

1. **定时读取 Open-Box 全部订阅**
   - 默认每 **4 小时**（`config openbox.interval`，1..168 可配）。
   - 启动时先读一次；之后 60 秒 tick 检查：到点、或 Open-Box 配置文件 mtime/size 变化时立即读（不必等 4 小时）。
   - 读取每个订阅内所有服务器地址：域名、IPv4、IPv6。

2. **自动建立每个订阅的策略路由**
   - 策略显示名 = 订阅名。
   - 每个订阅最多两条策略：IPv4 一条、IPv6 一条（`family=ipv4/ipv6`）。
   - 该订阅内所有服务器地址加入对应策略：
     - 域名 → 聚合域名集合（经自建 DNS 解析填真实 IP）；
     - 字面 IPv4/IPv6 → `dst4` / `dst6`。
   - 订阅策略排在所有用户策略之后、内置 GEO 兜底之前；用户手写策略优先。

3. **新增出口设置**
   - 每个订阅的 `line4` / `line6` 默认 `auto` = **非兜底线路**：
     第一条启用的非 `standby` 线路（按地址族过滤）；没有主线路才用 standby；完全没有可用线路则 `main`（不干预）。
   - 用户可在 LuCI「订阅出口」页分别改 IPv4 / IPv6 出口；也可写线路逻辑名 / `balance` / `main`。

## 3. 关键设计决策（必须保留）

### 3.1 直接读配置文件，不查 SQLite / 不调面板 API

Open-Box 每次部署都生成两份可直接读取的运行配置：

| 文件 | 读取字段 |
|---|---|
| `/opt/open-box/etc/config.json` | `outbounds[].tag` / `outbounds[].server`（sing-box） |
| `/opt/open-box/etc/mihomo.yaml` | `proxies[].name` / `proxies[].server`（mihomo） |

- 节点 tag 的真实约定是 **`订阅名 | 节点名`**（已用 Open-Box v0.1.510 的真实配置结构核对；实际例子 `海域 | 美国-01`）。
- 解析还容错 `订阅名|节点名`、全角 `｜`、多空格；没有 `|` 前缀的节点算「未分组」并跳过，不计入订阅。
- **绝不修改 `/opt/open-box`**；只读。
- 不要为了这个功能引入 SQLite、`sqlite3-cli`、面板登录/密码/HTTP API 依赖。
- 只读取 Open-Box **已启用订阅**在运行配置里的节点；停用订阅不会出现在配置里。

### 3.2 运行态与同步

- 运行态文件：`/var/run/smartwan/openbox.json`（tmpfs，重启后由启动首次读取重建）。
- 内容：`{ at, ok, source, sig, config, yaml, stats, errors, subscriptions:[{name,key,nodes,domains,dst4,dst6,sample}] }`。
- 同步逻辑：
  - 两份源至少一份可读、且没有节点 → 视为合法空状态，清空订阅策略；
  - 两份都读不到/解析不到 → **沿用上一次订阅表**，不删策略，5 分钟后重试；
  - 错误日志 1 小时节流（`SBO.err_msg/err_at`）。
- 变更判定：只比较订阅表（name/key/nodes/domains/dst4/dst6），变化才 `changed=true` 并触发 reconfigure。

### 3.3 策略是「合成策略」，不是 UCI policy 段

- `model.uc` 的 `sw_model_openbox_policies(m)` 生成与 `sw_model_policy_targets()` 同构的策略对象。
- 内部 nft 名：`ob_<订阅稳定 key>_v4` / `_v6`；稳定 key = ASCII slug + 4 位十六进制哈希（中文/空格/重名不会产生非法集合名）。
- **显示名 `label` = 订阅名**。说明：nft 内部集合名不是订阅名，这是为了合法性与稳定去重；用户可见的名称在「订阅出口」页。
- 标记：`synthetic=true`、`openbox=true`、`agg_only=true`。
- `agg_only` 的作用：
  - nft 只建 `d_<策略>_v4/_v6` 两个聚合集合；
  - 每个地址族一条域名规则；
  - 不建逐域名集合/逐域名规则（500 节点的机场不会产生上千 set/rule）；
  - `dns.uc` 同步跳过逐域名集合。

### 3.4 出口线路与 ip rule

- 默认线路（无运行态时）：`sw__model_ob_default_line()` 第一条启用且 family 兼容的非 standby 线路。
- 有运行态时跳过 `offline/disabled` 线路。
- 用户显式选的线路如果已禁用/地址族不兼容，回退默认线路并 warn。
- 代理内核出站包带 `reserved_marks`，nft 策略规则对它们无效；`route.uc` 为订阅策略额外生成：
  `ip rule to <服务器地址> lookup <线路表> priority ...`
- 订阅策略**始终生成** `ip rule`，不受 `settings.proxy_follow_policy` 限制；用户策略仍受该开关控制。
- 每条策略最多 20 个目标；全局最多 32 条（按 `rule_base` 与线路规则窗口自动收窄）；`ip rule` 是线性匹配，防止拖慢路由。
- 路由规则按策略 `family` 过滤：v4 策略只生成 `ip` 规则，v6 策略只生成 `ip -6` 规则。

### 3.5 DNS 时序（重要）

- 自建解析在 nft 建好之后执行；`route.uc` 在 nft 之前生成 `to` 规则。
- 首次下发时域名还没有真实 IP，因此守护进程在 DNS 解析成功后补一次 reconfigure：
  - `d_openbox_dns_observe()`：只对**订阅策略的域名**计算 `{domain,v4,v6}` 签名；
  - 签名变化 → `D.openbox_dns_reapplied=false`；
  - `d_openbox_dns_replan()` → 调度一次 `reason='openbox-dns-resolved'` 的 reconfigure；
  - 标志位保证每次变化最多补一次，避免 reconfigure ↔ DNS 循环。
- `dns.uc` 的 `SDS.round_cache`：同一轮里同一域名被 v4/v6 两条订阅策略引用时只查一次 DNS（只缓存成功结果，失败仍走线路故障转移重试）。
- `dns.uc` 的 `sdf_desired()` / `sds_targets()` 已改为统一使用 `sw_model_policy_targets(m)`，不要再改回 `m.policies`（否则订阅策略的域名不会进集合）。

### 3.6 UCI 字段

```uci
config openbox 'openbox'
	option enabled '0'                      # 默认关闭，不改既有部署行为
	option interval '4'                     # 小时，1..168
	option config '/opt/open-box/etc/config.json'
	option yaml '/opt/open-box/etc/mihomo.yaml'
	option auto_policy '1'

config subscription 'sub_example'
	option name '机场A'                     # 必须与 Open-Box 订阅名完全一致
	option line4 'auto'                     # auto / 线路名 / balance / main
	option line6 'auto'
	option enabled '1'
	option managed 'luci'                   # LuCI 创建时写，不自动删除
```

- `config openbox` 已写入默认配置；老配置升级时 `smartwan/Makefile` 的 postinst 会自动补段（默认关闭）。
- `config subscription` 不要求 daemon 自动创建；LuCI 页在用户保存时创建/更新。
- **不要自动删除** `config subscription` 段：订阅临时缺失时清理会丢用户出口设置；当前实现只更新、不删除孤儿段。

### 3.7 LuCI 页面

- 菜单位置：`admin/network/smartwan/subscriptions`，标题「订阅出口」，order 5。
- 文件：`luci-app-smartwan/htdocs/luci-static/resources/view/smartwan/subscriptions.js`。
- 页面包含：
  - `config openbox` 全局设置（启用、间隔、两份配置路径、auto_policy）；
  - 订阅表（订阅名、节点/域名/IPv4/IPv6 计数、IPv4/IPv6 默认出口、两个出口选择器、启用勾选）；
  - 「立即读取 OpenBox」「刷新页面」按钮；
  - 跳过/截断统计提示。
- 表格是自定义 `form.DummyValue` + DOM 表格，不是 `GridSection`；因为行来自 ubus 运行态，不是现成 UCI 段。
- 保存时先把 openbox 设置 `map.save()`，再把表格写回 `config subscription`，然后 `safeApply()`（沿用其它页的 `callCommit('smartwan')` 绕过 `uci.apply()` 模式）。
- 新增 ubus 方法：`openbox_status`（只读摘要）、`openbox_sync`（立即读一次）；ACL 已授权 read/write。

## 4. 文件地图（按修改范围）

| 文件 | 作用 |
|---|---|
| `smartwan/files/usr/share/smartwan/openbox.uc` | **新增主模块**：读 config.json/mihomo.yaml、归一化订阅、运行态、tick、status |
| `smartwan/files/usr/share/smartwan/model.uc` | `sw__model_openbox`、默认线路、`sw_model_openbox_policies`；`sw_model_policy_targets` 追加订阅策略 |
| `smartwan/files/usr/share/smartwan/nft.uc` | `agg_only` 聚合集合 + 每族一条域名规则；`sw__nft_sets` 跳过逐域名集合 |
| `smartwan/files/usr/share/smartwan/dns.uc` | 统一策略来源、`agg_only` 跳过逐域名集合、单轮解析缓存 |
| `smartwan/files/usr/share/smartwan/route.uc` | 订阅策略 `ip rule to`；按 family 过滤；不受 `proxy_follow_policy` 限制 |
| `smartwan/files/usr/share/smartwan/daemon.uc` | 启动首次 sync、60 秒 tick、DNS 后补 reconfigure、ubus 方法、status 摘要、快照清理原因 |
| `smartwan/files/usr/sbin/smartwand` | **生成产物**，由 bundle 脚本生成，不手改 |
| `smartwan/files/etc/config/smartwan` | 默认 `config openbox` + 末尾注释示例 |
| `smartwan/Makefile` | 安装 `openbox.uc`；postinst 补 `config openbox`；版本 1.1.0 |
| `luci-app-smartwan/.../view/smartwan/subscriptions.js` | 新页面 |
| `luci-app-smartwan/root/usr/share/luci/menu.d/luci-app-smartwan.json` | 新菜单 |
| `luci-app-smartwan/root/usr/share/rpcd/acl.d/luci-app-smartwan.json` | 新 ubus 方法 ACL |
| `luci-app-smartwan/.../smartwan.css` | 订阅表样式 |
| `luci-app-smartwan/po/zh-cn/smartwan.po` | 新增文案 |
| `docs/design-v2.md` §10 | 设计契约、字段、行为边界 |
| `docs/config-reference.md` §9 | 字段/运行态/观测 |
| `docs/deploy.md` §11.5、`docs/troubleshooting.md` §7.6 | 部署与排障 |
| `README.md` §2.5、特性表、已知限制、命令 | 用户文档 |
| `CHANGELOG.md` v1.1.0-r1 | 变更记录 |
| `tests/test_contract.py` | 新增 `TestOpenBoxSubscriptions`，总测试 125 条 |
| `tools/consistency_check.py` | 契约字段表加入 openbox/subscription |
| `tools/bundle_ucode.py` | MODULES 加入 openbox.uc |

## 5. 当前进度与验证状态

已完成：

- 三条需求全部实现，代码已落地，文档已同步。
- `smartwand` 已重新生成。
- 版本已升到 `1.1.0`。
- 契约测试新增 10 条，总计 **125 条全部通过**。
- `python tools/verify_all.py` 上次结果 **7/7 通过**（契约、括号、ucode/JS 语法、JSON、YAML、gettext、unittest）。
- `python tools/consistency_check.py`：**blocker=0 warning=0**。
- `python tools/bundle_ucode.py --check`：**产物与源码一致**。
- 解析逻辑曾用临时 Node harness 对样例 sing-box/mihomo 配置跑通：两订阅、域名、IPv4、IPv6、私网跳过、重复域名去重；harness 未提交，已删除。
- Open-Box 配置结构已用 v0.1.510 安装包/真实诊断配置核实（tag `订阅名 | 节点名`、`outbounds[].server`、`proxies[].server`）。

**未完成 / 未验证：**

- 没有 OpenWrt 真机或 ucode 运行时，未做真机下发验证；未实际验证 `fs.stat().mtime`、ucode `%J`、`sort`、`for...in` 等运行时细节（语法检查已过）。
- 未在真实 Open-Box 上验证：sing-box 内核、mihomo 内核、订阅刷新、配置重写、面板升级。
- 未验证多订阅 + 多域名时的 `ip rule` 32 条上限和 DNS 预算是否够用。
- `.pot` 模板未同步；只更新了 `po/zh-cn/smartwan.po`。
- 没有构建 SDK 安装包；只在源码级验证。

## 6. 开发与验证命令（必须按此 workflow）

```sh
# 改了 .uc 之后必须重新生成 smartwand
python tools/bundle_ucode.py

# 契约回归（125 条）
python -m unittest discover -s tests

# 7 项静态验证（含 Node --check）
python tools/verify_all.py

# 契约字段/默认配置一致性
python tools/consistency_check.py

# 确认提交的 smartwand 与源码一致
python tools/bundle_ucode.py --check
```

Node 路径（本机，供临时语法检查/测试 harness）：

```text
C:\Users\ajie\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\node\bin\node.exe
```

重要环境坑：

- **不要用 PowerShell `Get-Content` / `Set-Content` 处理中文 UTF-8 文件**：本机曾把 `subscriptions.js` 的中文写成乱码。读文件用 `read` 工具，改文件用 `edit` / `write` 工具；必须在 shell 里批量改时用 Python `io.open(..., encoding='utf-8')`。
- 不要手改 `smartwan/files/usr/sbin/smartwand`；它是生成物。
- `.syntax-tmp2/tmp_d5szefs` 是环境预存目录，可能有权限拒绝，别删除/扫描它。
- 仓库里没有可用的 `git` 命令；不要依赖 `git diff/status`。
- 不要新增 SQLite/HTTP API 依赖；目标平台是低端 OpenWrt 路由器。

## 7. 建议的下一步（按优先级）

1. **真机验证（最高优先）**
   - 安装 `smartwan` + `luci-app-smartwan`。
   - 打开「订阅出口」，确认表里出现 Open-Box 订阅和节点/域名/IP 计数。
   - 检查：
     ```sh
     ubus call smartwan openbox_status
     nft list table inet smartwan | grep -E 'd_ob_|sw_p_ob_'
     ip rule | grep 'lookup 100'      # 或实际 table_start
     ip -6 rule | grep 'lookup 100'
     logread -e smartwan | grep -i openbox
     ```
   - 分别验证 sing-box 与 mihomo 内核；验证 Open-Box 刷新订阅后 1 分钟内自动跟上；验证 Open-Box 临时不可读时不删策略。
2. **多订阅压力测试**
   - 3~5 个订阅、几百节点、几十个唯一域名；看 DNS 预算、聚合集合大小、`ip rule` 是否被 32 条上限截断；必要时调整上限/优先级窗口。
3. **DNS 解析完善**
   - 如果很多域名首次解析被 8 秒预算截断，考虑轮转 `sds_targets` 顺序或给订阅域名更高解析优先级；不要破坏现有用户域名策略。
4. **UI 细节**
   - 是否需要在页面展示每个订阅的实际域名/IP 列表（目前只显示计数）；
   - 策略内部名与订阅名的关系是否需要在页面上解释；
   - 孤儿 `config subscription` 段的展示/清理策略（当前刻意不自动删）。
5. **文档/打包收尾**
   - 同步 `po/templates/smartwan.pot`；
   - SDK 构建 x86_64 / aarch64 / mipsel 包；
   - 真机结果补进 `CHANGELOG.md` 与 README。

## 8. 本次工作的验收标准

- 不破坏现有 125 条契约测试与 7 项静态验证。
- 启用后，任一订阅在 `nft list table inet smartwan` 中有 `d_ob_<key>_v4/_v6` 聚合集合，且每族至少一条带计数器的规则。
- 代理出站在 conntrack 中能看到目标服务器地址走所选线路（`ip rule to` 生效）。
- IPv4 与 IPv6 出口可独立设置，默认均为非 standby 线路。
- Open-Box 刷新订阅 / 新增订阅后，60 秒内（或 mtime 变化后下一 tick）策略更新。
- Open-Box 文件暂时读不到时，旧策略保留，日志有节流错误提示。
- 不修改 `/opt/open-box`；不新增 SQLite/API 依赖。

## 9. 先读这些再动手

1. `docs/design-v2.md` §10（本次契约）
2. `smartwan/files/usr/share/smartwan/openbox.uc`
3. `smartwan/files/usr/share/smartwan/model.uc` 中 `sw__model_openbox` / `sw_model_openbox_policies`
4. `smartwan/files/usr/share/smartwan/route.uc` 中「③c 代理出站按目标 IP 跟随策略」
5. `smartwan/files/usr/share/smartwan/dns.uc` 中 `sdf_desired` / `sds_targets` / `SDS.round_cache`
6. `smartwan/files/usr/share/smartwan/daemon.uc` 中 `d_openbox_initial` / `d_openbox_tick` / `d_openbox_dns_observe` / `d_openbox_dns_replan`
7. `luci-app-smartwan/htdocs/luci-static/resources/view/smartwan/subscriptions.js`
8. `README.md` §2.5、`docs/config-reference.md` §9、`docs/troubleshooting.md` §7.6

开始前先运行一遍第 6 节的全部命令，确认基线仍是「125 条 OK、7/7 通过、bundle 一致」，再改动。
