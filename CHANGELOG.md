# 更新日志

版本号规则：`PKG_VERSION-PKG_RELEASE`（例：`1.0.1-1`）；Git 提交信息里写作 `v1.0.1-r1`。

## v1.2.2-r3（2026-12-11）

**修复 V4 线路运营商识别失败**

* 修复 `swo_resolve4` 仍引用已删除的 `sds_nslookup`，导致 myip.ipip.net 解析失败、ipip 实测不可用，CGNAT 的 IPv4 线路识别不出运营商；改用 `sds_doh_query`（DoH）解析。
* 新增防回归测试：任何模块都不得再引用 `sds_nslookup`。

## v1.2.2-r2（2026-12-11）

**修复 CI 冒烟测试失败（GEO 门禁误判）**

* 修复 `d_geo_ready` 的 30 秒缓存导致 GEO 播种后 reconfigure 仍读到旧「未就绪」状态、被门禁拒绝下发的问题；门禁检查改为强制刷新（`d_geo_ready(true)`）。

## v1.2.2-r1（2026-12-11）

**自建解析改 DoH + 全站性能优化**

### 自建域名解析（DoH）
* 自建解析一律改 DoH（DNS over HTTPS），绕开代理对 UDP 53 的劫持；默认上游改为两个国内 DoH 端点：腾讯 `https://doh.pub/dns-query`、阿里云 `https://dns.alidns.com/resolve`。
* 每个域名对每个 DoH 端点只查一次（不换线路、不重复），批量阶段多端点并发轮询。
* 查不到的域名自动进入排除名单（`/etc/smartwan/dns_exclude.list`），之后每轮先剔除再查；「全局设置」新增「清理排除名单」按钮。
* 解析改为后台子进程（`smartwand --dns-refresh`），主循环不阻塞，页面不再卡；子进程日志走 logger 进 logread。

### 性能优化（页面秒开）
* 工具与诊断：`diag` 后台生成（`--diag`）+ 结果文件 + 前端轮询；`audit` 结果文件缓存 + 后台刷新，缓存失效也不再阻塞页面。
* 概览页 `status` 加 3 秒缓存；`geo_ready` 缓存 30 秒；去掉 `d_openbox_proc` 的 pidof fork/exec。
* 自建解析状态域名明细改为全量返回（不再只显示前 40 条）。
* 修复「补 to-rule → force 重解析 → 再补」死循环（内部补 to-rule 不再 force 解析），消除每 36 秒 fork 子进程导致的页面抖动。

### 订阅出口
* 新增「Open-Box 内核进程 / 出口绑定自愈服务」状态卡（原「兼容提醒」页的模块迁入，5 秒自动刷新）。
* 订阅出口切换后按新出口重新解析节点域名并补 `ip rule to`。
* 修复页面 `replaceChildren` / `poll` 未定义的报错。

### 其他
* 代理出站选路明细隐藏 DNS 请求（53/853/5353 端口）。
* 概览页移除「线路状态」模块。

## v1.2.1-r1（2026-12-11）

**菜单改名 SmartWan + README/文档重写**

### 菜单与界面
* LuCI 菜单「网络 → 多线管理」改名「网络 → SmartWan」；「状态」下「多线概览 / 多线日志」改名「SmartWan 概览 / SmartWan 日志」。
* 概览页提示文字同步为「网络 → SmartWan → 线路」。

### 文档
* README 全面重写：按当前实际页面（10 页）、功能位置、新标题与选项名称更新；删除「分流模板」「兼容提醒」的过时章节，新增「国内/非国内分流（双栈）」与「代理兼容设置」说明。
* 文档里「多线管理 / 多线概览 / 多线日志」统一替换为 SmartWan 系列。
* 新增 docs/release.md 发布指南；约定每次发布都带 tag 发 Release 包。

## v1.2.0-r1（2026-12-11）

**重构：策略路由与代理共存、双栈分流、页面精简、默认值收敛**

### 代理共存（策略路由 → 代理兼容设置）
* 新增「非国内流量目标」与「非国内流量目标（IPv6）」双栈独立选项，接口按地址族过滤。
* 移除「国内直连分流」（cn_direct / cn_target）：国内流量交回策略路由，不再被内置规则抢占。
* 「代理出站固定走线路」改名「代理出站兜底线路」；「代理出站跟随策略路由」改名「代理内核跟随策略路由」。
* `respect_foreign_mark`、`proxy_follow_policy` 默认开启；`proxy_line` 空值自动选非主路由线路并写回 uci，`proxy_line6` 默认与 v4 同运营商。

### 负载均衡
* 修复 balance 按地址族分族（v4 只调度 v4 线路、v6 只调度 v6 线路），不再把 IPv4 流量打进 IPv6 mark 落主表。
* 调度模式默认改为 `hash`（按五元组粘滞）。
* 「运营商优先」（operator）合并进「负载均衡」页的调度模式，支持「参与的运营商」。

### 策略路由
* 地址族恢复 `both`（IPv4 + IPv6）；目标为具体单栈线路时自动剔除不兼容族并提示。
* 列表新增「地址族」列；已启用策略排前面。
* 修复连续添加策略时备注/目标丢失。
* 「保存并应用」结果改屏幕中间浮层，成功后自动刷新页面。

### 订阅出口
* 删除「读取间隔」，改为监测配置文件 md5 哈希变化（或首次无记录）时重新读取。
* 订阅出口默认开启。

### GEO 库
* 「更新间隔（小时）」改为「每天更新时间」（下拉 00:00~23:00，默认 04:00）。

### 其它
* 删除「分流模板」「兼容提醒」页面。
* 删除示例「指定域名交给代理」。
* 首次自动固化线路后，若识别出多个运营商，自动生成「每个运营商 v4/v6 分流 + 国内负载均衡」策略。

## v1.1.0-r1（2026-12-10）

**新增：Open-Box 订阅出口 —— 定时读订阅、按订阅自动生成同名策略路由、IPv4/IPv6 分设出口**

### 新增：订阅出口（LuCI → 网络 → SmartWan → 订阅出口）

直接读取 Open-Box 每次部署生成的两份运行配置（**只读，不碰 `/opt/open-box`**）：

| 文件 | 读取内容 |
|---|---|
| `/opt/open-box/etc/config.json` | `outbounds[].tag` / `outbounds[].server`（sing-box） |
| `/opt/open-box/etc/mihomo.yaml` | `proxies[].name` / `proxies[].server`（mihomo） |

节点 tag 的约定是 `<订阅名> | <节点名>`（2026-12 用真实诊断配置核实），因此订阅归属无需访问
Open-Box 的私有 SQLite、面板密码或 HTTP API；Open-Box 升级 / 面板重启也不影响。

* **定时读取**：默认 **4 小时**（`openbox.interval` 1..168 可配）；配置文件变化时 1 分钟内自动跟上；
  读取结果写 `/var/run/smartwan/openbox.json`。
* **自动策略路由**：每个订阅生成最多两条策略（显示名 = 订阅名；v4/v6 各一条），把订阅内所有服务器地址
  （域名 / IPv4 / IPv6）加入聚合集合；用户手写策略优先，订阅策略排在用户策略之后、GEO 兜底之前。
* **出口设置**：`config subscription` 的 `line4` / `line6` 默认 `auto` = **非兜底线路**
  （第一条启用的非 `standby` 线路）；可改线路名 / `balance` / `main`，IPv4 与 IPv6 分开。
* **代理出站真正生效**：订阅策略额外生成 `ip rule to <服务器地址> lookup <线路表>`，
  不受 `proxy_follow_policy` 开关限制；单策略最多 20 条、全局最多 32 条（防线性匹配拖慢路由）。
* **聚合集合**：`agg_only` 让 500 节点的机场只产生每订阅 2 个 set + 每族 1 条规则，
  不再逐域名建上千个集合/规则；`dns.uc` 同步跳过逐域名集合。
* **失败保护**：Open-Box 升级 / 文件暂时不可读时沿用上一次订阅表，5 分钟后重试，不删策略。
* **观测**：`ubus call smartwan openbox_status`（只读摘要）、`ubus call smartwan openbox_sync`
  （立即读一次）；`status.openbox_subs` 只带数量/时间/错误。

新增文件：`smartwan/files/usr/share/smartwan/openbox.uc`、LuCI `subscriptions.js`；
新增 ubus 方法 `openbox_status` / `openbox_sync`；新增 uci 段 `config openbox` / `config subscription`。
Open-Box 订阅读取失败、地址为空、`dns.mode=off` 等边界均在文档与 UI 中说明。

## v1.0.9-r1（2026-12-10）

**修复：Open-Box 更新后改了出站 mark，导致「绝不改写」保护与代理出站选路失效；明细混进 TUN 内客户端流量**

### 修复：代理内核 mark 变化导致保护规则与选路全部失效

Open-Box 更新后把 `auto-redirect-output-mark` 从 `0x2024` 改成了 **`0x2000024`**（十进制 33554468），
而 `smartwan.settings.reserved_marks` 还停在旧值。三个后果：

| 失效项 | 现象 |
|---|---|
| `out` 链「绝不改写」保护 | 拦不住新 mark → 代理出站被策略规则覆盖成线路 mark |
| `proxy_line` 的 `ip rule fwmark 0x2024` | 不生效 → 代理出站不按指定线路走 |
| 「代理出站选路明细」 | `conntrack -L -m 0x2024` 抓不到会话 → 会话数恒为 0、实际线路为空 |

**修复**：自愈服务 `openbox-detach-iface` 新增 **mark 自动同步**：

* 从 `mihomo.yaml` 的 `auto-redirect-output-mark`、`config.json` 的 `default_mark` / `mark` 读出实际值；
* 转十六进制后若不在 `reserved_marks` 里，自动加入并 `ubus call smartwan reconfigure`（**不重启内核**）；
* 真机验证：手工移除 `0x2000024` 后 **30 秒内自动加回**，`out` 链补上 `meta mark 0x02000024 return`。

### 修复：代理出站选路明细混进 TUN 内客户端流量

同一个 mark 下既有「代理内核 → 代理服务器」（src 是 WAN 地址），也有「TUN 内客户端 → 各种网站」
（src 是内网地址）。之前把所有会话都算作代理出站，列表里冒出 121 个目标。

现在只保留**源地址是本插件已知线路地址**的会话 —— 实测从 121 个降到 8 个，剩下的都是代理服务器：

| 目标 | 配置要求 | 实际走的线路 | 会话 |
|---|---|---|---|
| `45.207.158.232` | 移动V4 | 移动V4 ×2 | 2 ✓ |
| `154.26.212.127` | 移动V4 | 移动V4 ×2 | 2 ✓ |
| `45.142.126.51` | 移动V4 | 移动V4 ×3 | 3 ✓ |
| `2602:fce1:44f:11df::` | 移动V6 | 移动V6 ×3 | 3 ✓ |

## v1.0.8-r1（2026-12-10）

**新增：代理出站选路（固定线路 / 按目标 IP 跟随策略）/ 配套服务关闭内核出口网卡绑定 / 代理出站选路明细 / 策略路由页合并代理兼容设置；修复：策略路由对 Open-Box 代理出站不生效、策略排序报没有权限、纯 IPv6 域名解析失败；改进：IPv4 运营商改为本线路实测 ipip、命中日志逐域名输出、概览页版本徽章、菜单整理、README 排版**

### 改进：策略命中日志逐域名输出（含协议/端口/地址族）

**问题**：多个域名写在同一条策略里时，它们共用集合 `@d_<策略>_v4` 与**同一条 nft 规则**，
内核只有一个计数器，日志只能输出「整条策略命中 N 包」，看不出是哪个域名、什么协议端口。
用户视角就是「访问策略里的域名，日志没有任何对应记录」。

**改法**：
1. **每个域名独立集合 + 独立规则**：`@d_<策略>_<域名后缀>_v4/_v6`，
   规则注释写成 `sw_p_<策略>:<域名>`，这样每条规则有自己的计数器；
2. `sw_nft_counters_detail()` 逐规则读 `nft -j list table` 的 JSON，
   提取域名 / 地址族（从 payload protocol 推断，inet 表的 rule.family 恒为 inet）/
   协议 / 端口 / 匹配集合；
3. 命中日志格式改为 `策略命中：<域名|运营商|IP> <地址族> <协议>:<端口> → <备注> [<策略>] → <线路>，+N 包，累计 M`。

4. **协议与端口取自真实连接**：策略没限制协议/端口时，nft 规则里就是 `any`，
   这时从内核连接跟踪回查「这条规则命中的实际会话」——
   设备上不一定装 `conntrack-tools`（真机就没有），所以直接读 `/proc/net/nf_conntrack`，
   按 `mark=` + 目标地址是否在该规则集合内过滤，取原始方向的 `proto:dport`；
   IPv6 地址会归一化后比较（内核里是补零写法，集合里是压缩写法）。

真机输出示例：
```
策略命中：us.203050.dpdns.org IPv4 tcp:2095 → Vps-v4走移动v4 [policy5] → 移动V4，+3 包，累计 3
策略命中：运营商:unicom IPv6 any → 联通v6走联通v6 [policy2] → 联通V6，+10 包，累计 10
策略命中：youtube.com IPv4 tcp:443 → 视频站走电信 [stream] → 电信500M，+8 包，累计 42
```

**顺带修掉的真 bug**：`sw_mono()` 返回的是**秒**（`clock(true)[0]`），
而心跳里写成 `>= 3000` / `>= 30000`，实际等于 50 分钟 / 8.3 小时才跑一次
（DNS 周期刷新与命中日志都被卡住）。已改为 `>= 3`（3 秒）与 `>= 30`（30 秒）。
### 修复：纯 IPv6 域名（只有 AAAA 记录）自建解析永远失败

**根因**：`sds_strip_port()` 用「最后一个冒号后面是不是纯数字」来判断端口后缀，
但 IPv6 地址 `2a12:a301:2002::1089` 的最后一段 `1089` 恰好是纯数字且 ≤5 位，
被误截成 `2a12:a301:2002:` → `sw__norm_v6` 失败 → 该地址被丢弃 →
插件报「上游没有返回地址」，而手动 `nslookup` 完全正常。

**修复**：冒号数量 ≥ 2 时直接判定为 IPv6 地址，原样返回，不做端口截断。
只有 IPv4:port（恰好一个冒号）才走截断逻辑。

真机验证：`jp6.203050.dpdns.org`（只有 AAAA `2a12:a301:2002::1089`）
修复后解析成功，9 个域名全部 ok，集合 12 个元素，errors 为空。
### 修复：策略排序 / 保存并应用报「没有权限」(ubus code 6)

**根因**：LuCI 的 `uci.apply()` 内部调 `callApply(timeout, true)`（`rollback=true`），
rpcd 在 savedir 状态不一致时返回 `UBUS_STATUS_PERMISSION_DENIED` (code 6)。
表现为点「上移/下移」或「保存并应用」时弹出「调整顺序失败：RPC call to uci/apply
failed with ubus code 6: 没有权限」。

**修复**：所有 9 个 smartwan LuCI 视图的 `safeApply()` 改用
`uci.commit('smartwan')`（只写 `/etc/config/smartwan`，不触发 rollback 快照机制），
后续由 `callReconfigure()` 让守护进程重新下发。`movePolicy` 也补上了
`callReconfigure()` 调用，排序后立即生效。
### 修复：策略路由对 Open-Box 代理出站不生效（根因是内核的出口网卡绑定）

**现象**：`proxy_line`（代理出站固定走线路）、`proxy_follow_policy`（按目标 IP 跟随策略）、
以及所有按域名/目标 IP 的 `ip rule` 对 Open-Box 的出站连接**完全无效**。
`ip route get <代理IP> mark 0x2024` 明明指向 `table 100 dev pppoe-wan`，实际连接却从别的线路出去。

**根因**：Open-Box 的两个内核都会启用「自动检测出口网卡」并用 `SO_BINDTODEVICE`
把出站 socket **绑死**到检测到的网卡上 —— 这个绑定**优先于所有 `ip rule`**：

| 内核 | 开关 | 位置 |
|---|---|---|
| sing-box | `route.auto_detect_interface` | `/opt/open-box/etc/config.json` |
| mihomo | `tun.auto-detect-interface` | `/opt/open-box/etc/mihomo.yaml` |

**修复**：新增配套服务 `openbox-detach-iface`（`/etc/init.d/openbox-detach-iface`）：

* 每 15 秒检查两个内核的配置，发现开关是 `true` 就改成 `false`；
* 用 `/etc/init.d/openbox restart` 重启内核（**不用** `open-box restart`：后者会重新生成配置把改动覆盖）；
* 只在**真有内核在跑**且**真的发现被写回**时才动作，不会反复重启；
* 开关：`uci set smartwan.settings.openbox_detach_iface='0'` 可停用；LuCI「代理兼容」页也有开关。

**真机验证**（默认路由 = `pppoe-wan`/wan，`proxy_line=wan1`，策略 `policy5 → wan`）：

| 内核 | 策略目标 | 非策略目标 | 反向测试（target 改 wan1） |
|---|---|---|---|
| sing-box | 走 wan ✅ | 走 wan1 兜底 ✅ | — |
| mihomo | 7 条全走 wan（`100.92.184.98`）✅ | 33 条全走 wan1（`100.108.46.140`）✅ | 出现 `wan1` 源地址 ✅ |

关闭该开关后，`ip rule` 的三级优先级完全按设计工作：
`60-62`（按目标 IP 跟随策略）→ `95-96`（`proxy_line` 兜底）→ 普通流量规则。
### 改进：IPv4 线路运营商改为「走本线路实测 ipip」

GEO 库查的是「线路的公网地址」，而 PPPoE 线路常常只拿到运营商大内网（CGNAT `100.64/10`）
地址 —— 这类地址不在任何运营商库里，以前两条 100.x 线路的运营商永远是 `unknown`
（`operator_source=no_public_ip`）。

现在 IPv4 线路改为**走这条线路**访问 `https://myip.ipip.net/json`：
自建解析的上游查 A 记录 → `curl --interface <dev>`（兜底用临时 `ip rule ... lookup <线路表>`）
→ 返回的 `data.ip` 即该线路真实出口公网 IP、`data.location` 末位即运营商
（电信/联通/移动/教育网/其它）。**IPv6 线路的识别方式完全不变（仍用 GEO 库）**。

* 结果按线路缓存 `/var/run/smartwan/operator.json`：成功 6 小时、失败 10 分钟；
* 失败自动回退原来的 GEO 流程，不阻断数据面，只记一条 warn；
* 新增 `operator_source="ipip"`、`operator_ipip_ip`、`operator_ipip_org` 三个字段，
  同时写进 `status.json`；LuCI 线路页「公网 IP」列优先显示实测出口地址（CGNAT 线路终于能看到真公网 IP），
  「运营商」列 tooltip 说明来源；诊断报告 `[1]` 段每条线路一行 `运营商= / 来源= / 实测出口=`。

真机（4 条线路）：`wan1 100.108.46.140 → 实测 36.249.200.200 联通`、
`wan 100.92.55.238 → 实测 183.252.217.120 移动`，两条 v6 线路仍是 `geo`。
### 新增：代理出站选路（`proxy_line` / `proxy_line6` / `proxy_follow_policy`）

代理内核（Open-Box / mihomo）给自己的出站 socket 打 `reserved_marks`（默认 `0x2024`），
本插件在 `pre`/`out` 链对这些 mark 直接 `return`（绝不改写），所以它们只走主路由表 ——
多线环境下「代理服务器连接」永远压在那条默认线路上。现在提供了三档控制：

| 字段 | 作用 |
|---|---|
| `proxy_line` | 代理出站 **IPv4** 固定走哪条线路 |
| `proxy_line6` | 代理出站 **IPv6** 固定走哪条线路（v4/v6 常挂在不同逻辑线路上，必须分开指定） |
| `proxy_follow_policy` | 按**目标 IP** 跟随策略路由，让多个代理服务器各走各的线路 |

实现方式都是**只加 `ip rule`、不改 mark**：代理内核依赖自己的 mark 做回环保护，改写会让它失效。
按目标 IP 的规则优先级更高（`rule_base-40` 起），`proxy_line` 作为兜底（`rule_base-5` 起）。

域名策略也会参与：用自建解析缓存里的真实 IP 生成 `ip rule to <IP>`，所以「代理服务器用域名配置」
同样能被导向指定线路（每策略最多 16 条、全局最多 32 条，避免 `ip rule` 线性匹配拖慢路由）。

### 新增：配套服务 `openbox-detach-iface`（关闭内核的出口网卡绑定）

`proxy_line` 等规则最初对 Open-Box **完全无效**：两个内核都会启用「自动检测出口网卡」并用
`SO_BINDTODEVICE` 绑死出站网卡，**优先于所有 `ip rule`**：

| 内核 | 开关 |
|---|---|
| sing-box | `route.auto_detect_interface`（`config.json`） |
| mihomo | `tun.auto-detect-interface`（`mihomo.yaml`） |

新增 `settings.openbox_detach_iface`（默认开启）+ procd 服务 `openbox-detach-iface`：

* 每 15 秒检查两个内核的配置，发现开关是 `true` 就改成 `false`；
* **盯住内核 PID**：发现启动/重启/被更新拉起就重新计时，等 **30 秒**稳定后才动手 ——
  不在 Open-Box 更新或启动过程中把内核再重启一次；
* 用 `/etc/init.d/openbox restart`（不重新生成配置）；`open-box restart` 会把改动覆盖掉；
* 状态机 `no-kernel → settling → ok → fixing`，写到 `/var/run/openbox-detach-iface.state`，
  经 `status.openbox_proc` 暴露给 UI；
* 没装 Open-Box 时空转；开关在「策略路由」页的「代理兼容设置」里。

真机验证（默认路由 = `pppoe-wan`/wan，`proxy_line=wan1`，策略 `policy5 → wan`）：

| 内核 | 策略目标 | 非策略目标 | 反向测试（target 改 wan1） |
|---|---|---|---|
| sing-box | 走 wan ✅ | 走 wan1 兜底 ✅ | — |
| mihomo | 7 条全走 wan（`100.92.184.98`）✅ | 33 条全走 wan1（`100.108.46.140`）✅ | 出现 `wan1` 源地址 ✅ |

### 新增：代理出站选路明细（用 conntrack 反查实际线路）

`ip rule` 在内核路由层没有计数器，从 nft/ip 侧看不到「规则到底有没有被用」。
装 `conntrack-tools` 之后反过来看：抓 `reserved_marks` 的会话，按目标聚合，
**会话的源地址就说明实际从哪条线出去**（PPPoE 每线一个源地址），再和「配置要求走哪条」对照：

* 概览页新增「代理出站选路明细」表：目标 / 地址族 / 策略要求 / **实际走的线路** / 协议:端口 / 会话数 / 状态；
* 不一致时整行标红 + 日志报警，直接暴露「被 SO_BINDTODEVICE 绕过」这类问题；
* 诊断报告 `[4]` 段同样输出对照结果。

顺带把 `conntrack` 加入依赖（`Makefile` DEPENDS + 运行期能力探测，候选包名 `conntrack` / `conntrack-tools`）。

### 改进：策略路由页合并「代理兼容设置」，菜单重新整理

* 「代理兼容」页的 10 个共存开关全部移到「策略路由」页的「代理兼容设置」区块
  （同一个 `form.Map` 内，一次「保存并应用」同时提交策略与共存设置）；
* 「代理兼容」页改名为「**兼容提醒**」，只保留只读审计与 Open-Box 专项检测；
* 菜单顺序：概览 → 全局设置 → 线路 → 负载均衡 → 策略路由 → 域名分流 → GEO 库 → 分流模板 →
  兼容提醒 → 运行日志（移到最末）；
* 「概览」同时挂到「网络 → SmartWan」与「状态」两处；概览页去掉与「全局设置」重复的表单、
  去掉「最近事件」（日志统一在「运行日志」页）。

### 改进：概览页版本号与在线更新更显眼

标题旁显示版本徽章（`v1.0.7-r1`，有新版本时变橙色 `v1.0.7-r1 ↑ v1.0.8-r1`），
版本与在线更新区块提到页面最顶部，首次进页面自动检查一次更新。

### 工具

* `tools/consistency_check.py` 新增两项守卫，都是真机踩出来的：
  * **顶层函数不得位于任何块内部** —— 打包器按「列 0 的 `}`」判断函数结束，
    把函数写进另一个函数体内会被截断（语法检查通过、运行期才炸）；
  * **常量不得被声明之前的代码引用** —— ucode 没有前向引用，取到的是 `null`；
  * `/usr/sbin` 下的 POSIX sh 脚本不再被误判成 ucode（按 shebang 过滤）。
* README 排版重做：hero + 目录 + 特性分组卡片，17 项需求大表移到附录。

## v1.0.7-r1（2026-12-09）


**新增：自建域名解析（不依赖代理插件）/ 日志分类 / 每条线路的会话数与探测质量；
修复：域名策略从不命中、线路日志里看不到选线原因、遗留 ip rule 抢流量、探测器偶发解析失败、
诊断报告时间与标题格式、地址族与运营商识别**
### 新增：自建域名解析（`dns_mode`，默认 `self`）
域名策略要在**代理之前**决定线路，集合里就必须是真实 IP；而代理在场时 dnsmasq 返回的是
FakeIP（198.18.x.x），靠 `nftset` 填集合等于没填。现在 smartwan 自己解析：
自选上游 DNS（默认 `223.5.5.5` / `119.29.29.29`）→ A/AAAA 各查一次 → 过滤 FakeIP 与内网段
→ 整体替换 `d_<策略>_v4/_v6` → 按 `dns_refresh`（默认 300s）周期刷新。
解析请求由 `out` 链最前面的守卫规则打上线路 mark，从指定线路出去，绕开代理的 53 端口劫持；
只对 mark 为 0 的报文生效，代理的保留 mark 不覆盖。
`dns_mode`：`off`（老行为）/`self`（自建优先，不再让 dnsmasq 写这些域名）/`both`（并存）/
`own`（self + 顺带缓存线路探测目标域名）。
可观测：ubus `dns_status` / `dns_resolve`、`status.dns`、诊断报告第 11 段、日志分类「解析」。
健壮性（真机踩出来的）：单次查询 2 秒超时、整轮 8 秒预算（上游全死时不会再把守护进程卡到
ubus 全超时）；连续失败 2 次的上游进入 120 秒退避；上游抖动导致解析失败时**沿用上次地址**，
不再把集合清空（日志写「沿用上次结果」，诊断报告也标注）。
### 新增：日志分类与线路会话数
- 日志按分类输出并可在页面过滤：运行 / 负载（负载均衡）/ 策略（策略路由）/ 健康 / 解析 / GEO，
  另有「错误」一类（`level` 为 err/warn 的条目）。`log` 方法返回 `entries`、`counts`（含
  `error`、`dns`）与 `total`；过滤在前端做（ubus 参数里声明 string 字段会被 ucode 丢弃）。
- 每条线路显示**当前会话数**（按 `/proc/net/nf_conntrack` 统计，10 秒缓存），`status` 里另有总连接数。
- 线路页新增探测质量列（延迟 / 丢包）与线路状态、地址族感知的「公网地址」显示
  （仅 IPv4 的线路不再把本机 IPv6 地址显示成它的公网地址），CGNAT（100.64/10）标注
  「运营商大内网」并说明无法用于 GEO 运营商识别。
### 修复
- **域名策略从不命中**：策略命中计数按「nft 实际渲染用的策略表」匹配（此前用 `m.policies`，
  与 nft 注释里的名字对不上，内置 `geo_cn`/`geo_not_cn` 的命中与日志永远为空）。
  现在会记 `策略 example_domain 命中 N 个包 → 移动V4（域名策略，集合内 v4=5/v6=1 个地址），累计 N`
  （同一策略 60 秒内最多一条）；下发后还会打印分流规则顺序，便于判断哪条先命中。
- **遗留 ip rule 抢流量**：`mark_mask` 改小后，旧掩码的 `ip rule` 仍会命中并吞掉已打标流量
  （表现为所有线路都走同一条表）。现在下发前先扫描 `ip rule show`，回收所有「表号落在本插件段
  且掩码/优先级已变」的规则，再重新算优先级基数。
- `mark_mask` 默认值改为 `0x1f000`（旧默认 `0xff0000` 只保留高 8 位，而线路 mark 的差异全在
  `0x1000~0xf000`，掩码后完全一样 → 多线路退化成单线路）。写入无法区分线路的值会被自动纠正并提示。
- **探测偶发失败**：`sw_run()` 会把 stderr 并进 stdout，导致探测器输出不再是合法 JSON；
  已改为截取首个 `{` 到最后一个 `}`，并按目标各自的地址族分别探测（此前一条命令用固定 `-4/-6`，
  IPv4 目标被 `-6` 探测，IPv6 线路显示 100% 丢包）。域名探测目标先在本机解析再探测。
- 诊断报告：生成时间不再出现 `2026-13-09`（`localtime().mon` 本身就是 1 起），
  段落标题改为 `[1] 守护进程状态` 形式（此前多一个 `]`）。
### 工具
- `consistency_check.py` 新增两项守卫：①默认 uci 配置里的字段必须在 `docs/design*.md` 声明；
  ②顶层函数不得写在别的块内部（bundle 打包会截断上层函数，真机表现为 `Syntax error`）。

- 版本一致性提示：`version` 方法新增 `ui_version`（`luci-app-smartwan` 独立打包，读
  `/usr/share/smartwan/UI_VERSION`，缺失时回退查包管理器）。两个包分开升级时可能出现
  「内核升了、界面没升」的半更新状态，概览页会直接提示版本不一致。
  （`v1.0.6-r1` 的包里没有这一项，该版本 `ui_version` 为 `null`，界面不显示该行。）
- 推送工具（`tools/gh_push.py`）：支持 `--tag` 打标签触发 Release，并校验标签与
  `Makefile` 版本一致；同时尊重 `.gitignore` 里写死的路径，避免把与插件无关的本地产物
  一起推上去。

## v1.0.6-r1（2026-12-09）

**新增：插件总开关 / 运行状态 / 当前版本 / 在线更新 / 依赖自检与一键安装 / GEO 数据硬门禁；
修复：页面保存报 ubus code 5、GEO 数据下载失败、以及导致每次下发都被判失败的 ip rule 校验根因**

- 新增「插件版本与在线更新」（`smartwan-update` + ubus `version` / `update_check` /
  `update_status` / `update_do`）：显示当前版本、运行状态、GitHub 最新版本；
  检查更新后可按需一键安装（自动下载对应架构的 ipk/apk、校验 `SHA256SUMS.txt`、
  安装并重新下发）。`/usr/share/smartwan/VERSION` 由 Makefile 在打包时生成。
- 新增「运行依赖」自检与一键安装（`smartwan-deps` + ubus `deps_status` / `deps_install`）：
  检查 `nft` / `ip` / `ucode` 及 `ucode-mod-*` 五个模块 / 下载工具，缺失项可在页面上
  一键安装（`opkg` 与 `apk` 双分支）。postinst 装完即自检一次。
- 新增 GEO 数据硬门禁：**没有 GEO 数据不允许启用插件**。`d_apply_inner` 在启用前调用
  `d_geo_ready()`，数据未就绪则拒绝启用并保持数据面为空（不使用坏数据接管流量）；
  全局设置页在未就绪时锁住总开关并提示先去「GEO 库」更新。postinst 检测到无数据时
  会把 `enabled` 置 0 并在后台拉取 GEO。
- **根因修复（影响面最大）：`sw__index_of()` 只做单字符比较**，但 6 个模块里有 17 处
  传的是多字符 needle，于是恒返回 -1：
  1. `txn.uc` 的 ip rule 校验始终判「找不到这些线路的 fwmark」，导致**每次下发都被判失败
     并触发回滚**；
  2. `snapshot.uc` 的快照校验始终判「smartwan.uci 内容异常（没有任何 config 段）」，
     导致**回滚永远失败**；
  3. `route.uc` / `diag.uc` / `proxy.uc` 的规则解析同样失效。
  现在按完整 needle 匹配（单字符语义不变），`reconfigure` 真机上 `ok:true`、
  校验「表+规则都在」、无回滚失败。新增回归测试锁住该 helper 不得退回单字符实现。
- 依赖安装加固：判定依据从「opkg 包状态」改为「能力探测」（`command -v` /
  `ucode -e require`）。真机验证中「包标记 installed 但二进制被删」会让 `opkg install`
  直接说已安装而什么都不做，旧逻辑会误报成功；现在会 `--force-reinstall` 重试，
  收尾再核一遍并把结果写进 `still_missing`，失败则 fail-closed 报错。
  另补自举提示：本机完全没有下载工具时 opkg 无法联网拉包，会明确提示手动安装。
- 修正依赖包名：`nft` 由 `nftables-json` 提供（裸 `nftables` 只是 provides），
  `wget` 实际包名是 `wget-ssl` / `wget-nossl`，候选名单已按真机固件补齐。
- 修复：所有 LuCI 页面在「无 UCI 变更」时点保存会报 `uci/apply ... ubus code 5
  （未收到数据）`。`uci.apply()` 带 `reject:true`，而 rpcd 在没有待提交变更时返回
  `UBUS_STATUS_NO_DATA(5)`。9 个视图统一改为 `safeApply()`：先用 `uci.changes()` 判断，
  无变更直接返回，不再空调用 apply。
- 修复：GEO 数据一直下载不下来。`smartwan-geo` 的 `read_sources()` 原来用 `uci show` 的输出
  再 `sed` 拆数据源，但 Kwrt 25.12 的 `uci show` 会把同一个 list 的所有值**打印在同一行**且
  整体加单引号，`sed` 剥引号后留下字面量 `' '` 把 10 个数据源连成一条超长 URL，取数必然失败。
  改为 `uci -q get smartwan.geo.source | tr ' \t' '\n\n'` 再剔除空行。真机已验证 10 个数据文件
  全部生成（`cn_v4` 4144 条、`cn_v6` 1287 条、各运营商 v4/v6 齐全），
  `/usr/share/smartwan/data/*.nft` 落盘，`uci smartwan.geo.last_update` 正常更新。
- 门禁与升级体验：postinst 在无 GEO 数据时把 `enabled` 置 0 并记下 `pending_enable=1`
  （保留用户原来的启用意图），GEO 数据到位后 `geo_reload` 恢复启用并清掉标记 ——
  否则升级完插件会一直是关的，用户只看到「没生效」却不知道原因。
- CI 兼容：v1.0.6 起「无 GEO 数据不启用」会让 QEMU 冒烟测试合理地失败（guest 不联网、
  下载不到 GEO）。`scripts/smoke.sh` 增加第 0 步：缺数据时按 `geo_status` 给出的集合名与
  family 播种最小合规样本（v4 用 `127.0.0.0/8`、v6 用 `::1/128`），让数据面检查继续有效；
  已有真实数据时不动它。真机两条路径均验证：播种后 7 项全 PASS、真实数据 md5 不变。

- 根因（ubus code 2，最关键）：真机 Kwrt 25.12 的 ucode `b885dd0f` 对自发布对象的方法
  **严格校验入参** —— `uc_ubus_object_call_args()` 遇到没有在 `args` 里声明的字段就直接返回
  `UBUS_STATUS_INVALID_ARGUMENT`（code 2，LuCI 显示「无效参数」），不会忽略。而 LuCI 经 HTTP
  `/ubus` 网关（nginx `ngx_http_ubus` / uhttpd）调用时会**自动注入 `ubus_rpc_session` 字段**，
  之前几乎所有方法的 `args` 都是 `{}`，于是 `status` / `reconfigure` / `geo_update` 等**全部**
  RPC 调用都失败：读取被页面的 `safe()` 吞掉（所以页面还能打开，只是没数据），写入直接弹错。
  CLI `ubus call` 不走网关、不带该字段，所以命令行一直是好的 —— 这正是「CLI 正常、页面全挂」的来源。
- 修复（`daemon.uc` 的 `d_method_wrap` + `d_methods`，已重新打包 `smartwand`）：
  1. `d_method_wrap` 统一在所有方法的 `args` 里注入 `ubus_rpc_session: 'string'`；
  2. 声明所有 LuCI 实际会传的可选参数：`geo_update.force`（原生布尔 true → INT8/Boolean）、
     `log.lines`（整数）、`flush.interface`、`snapshot.reason`、`rollback.ts`；
  3. `tools.js` 回滚时把数值时间戳统一转成字符串，匹配 `rollback.ts` 的 string 声明；
  4. 契约测试 `test_publish_methods_use_args_call_and_declare_gateway_fields` 锁住该约定，
     并纠正了文档里「纯函数」「可选参数不要写进 args」两处错误说法。
- 修复（总开关找不到）：之前「启用多线负载」总开关只在「状态 → SmartWan 概览」页面底部，
  用户在网络菜单下看不到。新增「网络 → SmartWan → 全局设置」页（`settings.js`），把总开关
  和全局参数放在页面顶部，保存即重新下发；overview 页仍保留只读状态横幅。
- 修复（加线路后不显示 IP / 运营商）：`interfaces.js` 的只读列读的是页面加载时的一次性
  `callStatus()` 快照，新增/应用后从不刷新，所以新线路永远是「未识别 / —」。现在保存并应用
  成功后主动 `callStatus()` 并重绘只读列；添加线路弹窗增加「网络接口」输入（留空默认与线路名
  一致），避免新线路因 `network` 为空而永远解析不出 IP / 运营商；同一批 RPC 修复后 `status`
  本身也不再返回 code 2。

## v1.0.5-r1（2026-12-09）

**修复：装包后 LAN IPv4 访问 LuCI 立刻失联（IPv6 / WAN / 公网正常）**

- 现象：安装 `smartwan` + `luci-app-smartwan` 两个包后，局域网 IPv4 访问 OpenWrt
  Web 管理页立刻不通；用 IPv6 地址、或从 WAN/公网侧访问正常；卸载 smartwan 立即恢复。
- 根因：`nft.uc` 生成的 `out` 链（`type route hook output priority -190`）对**所有**
  本机发出的包执行 `jump sched`。LAN 客户端访问路由器 Web 时，请求包在 `pre` 链
  被打上 fwmark 并由 conntrack 记住；路由器回包在 `out` 链经
  `ct mark` 恢复规则重新打标后，`ip rule`（优先级 100，优于主表）把回包甩进 WAN
  路由表，从 WAN 口以 WAN 源地址发出（fw4 masquerade），LAN 客户端永远收不到应答。
  而 WAN/公网发起的请求，其回包 oif 就是成员 WAN 口，恰好被
  `oifname { member_devs } return` 豁免，所以 WAN 侧访问不受影响 —— 这正是
  「LAN 不通、WAN 通」的不对称来源。IPv6 无 WAN 默认网关时不下发 ip6 rule，故 IPv6 正常。
- 修复（`smartwan/files/usr/share/smartwan/nft.uc` 的 `sw__nft_chain_lines`）：
  1. `pre` 链最前面加 `fib daddr type local return`：发往本机地址（含 Web/SSH/DNS
     等管理面）的包一律不参与选线，整条本机会话不带 smartwan mark；
  2. `out` 链在 `ct mark` 恢复之前加 `oifname != { member_devs } return`：
     非成员线路设备（br-lan / lo / docker 等）发出的包直接 return，包括旧会话残留的
     ct mark 也一并跳过，回包走主表从原接口回到 LAN。
  两条规则都放在保护规则之后、ct mark 恢复之前，不影响转发流量与代理共存语义。
- 已同步重新打包 `smartwand`（bundle），并新增契约回归
  `TestNftInvariants.test_local_management_traffic_bypasses_marking` 锁住顺序与存在性。

**改成两阶段构建（用户要求：先编 x86_64/ipk，成功后再编另外 5 个）**

- 原来 6 个组合（3 架构 × apk/ipk）在同一个矩阵里同时开跑。踩到的坑：一个**共同**错误
  （产物校验误判）一次烧掉 6 份 20 分钟 runner 时间，6 条红叉还把真正原因埋掉。
- 现在：`build-primary` 只编 `x86_64 + ipk` 作探针；`build-rest`（`needs: build-primary`）
  绿了才并行其余 5 个组合。`smoke` 改为 `needs: [build-primary, build-rest]`，
  且 `if: !cancelled() && needs.build-primary.result == 'success'`（探针红就跳过，
  不产生第二条误导性红叉；别的架构红时照常跑）。
- 流水线从 YAML 抽到 `scripts/ci-build.sh`（两个 build job **共用一份**，
  契约测试断言两者 steps 逐字相同，防止只改一边）；产物核对抽到 `scripts/ci_verify_pkg.py`。

**修复 1：`.apk` 根本不是 tar，抛掉「解包看清单」这条路**

- 实测 25.12 的 `apk mkpkg` 产出 apk-tools v3 的 **ADB 二进制封装**
  （首 4 字节 `41 44 42 64` = `"ADBd"`，`file` 只报 `data`）。
- 进一步下载官方 25.12.6 的真实包做字节分析：**全文没有任何明文路径**，
  载荷块是压缩/加密的 —— 所以 tar 类（gzip tar / 未压缩 tar / `--zstd` /
  内嵌 `data.tar.gz` / 内嵌 `data.tar.zst`）**全都不可能**列出内容。
  上一轮加的那 6 种解包尝试注定失败（这个我一开始判断错了，已纠正）。

**修复 2：打包暂存目录也不能当判据（它会被删）**

- 曾想用 `apk mkpkg --files …/ipkg-x86_64/smartwan` 那个目录核对文件，
  但日志证明它在 `make package/…/compile` 结束时已被 `rm -rf` 删掉——
  拿它当硬判据同样会把正确构建判成失败。

**修复 3：`CONFIG_USE_APK` 被 SDK 在每次 make 前重算回 y（真 bug：ipk 的 job 产出 apk）**

- 原写法「先 `make defconfig`，再 `sed` 关掉 `CONFIG_USE_APK`，再 `make olddefconfig`」
  会把开关**算回默认 y**。实证：探针日志里 `本次构建目标格式：ipk` 之后立刻是
  `CONFIG_USE_APK=y`，产物是 `smartwan-1.0.4-r1.apk`（301KB）。也就是说
  `fmt=ipk` 的组合一直在白跑，产出的还是 apk —— 对 Kwrt 这类 opkg 固件没有意义。
- 真正的根因在 `include/toplevel.mk`（25.12.6 原文）：
  ```make
  ifeq ($(SDK),1)
  %::
  	@+$(PREP_MK) $(NO_TRACE_MAKE) -r -s prereq
  	@./scripts/config/conf $(KCONF_FLAGS) --defconfig=.config Config.in   # 每次 make 前重算
  	@+$(ULIMIT_FIX) $(SUBMAKE) -r $@
  ```
  SDK 模式下**每次 make 都会按 kconfig 默认值把 `.config` 重算一遍**，
  手改的开关一律作废；往 `.config` 里「预置种子」（`# CONFIG_X is not set`）也不被
  `--defconfig` 采信（试过，仍是 y）。
- 现在的做法：`make defconfig` 拿基线 → **把那行重算命令打成 shell no-op**
  （打不上就 `::error::` 直接失败，绝不产出格式不对的包）→ 再手改 `.config`
  （关 `USE_APK`/`ALL_KMODS`/`ALL_NONSHARED`/`ALL`/`BUILDBOT`）→ 断言格式 → 编译。
  `BUILDBOT` 那个开关同时是「编整套内核模块」与「编完删构建目录」的来源，
  关掉后构建应从 ~15 分钟回到 ~5 分钟。

**产物校验现在的口径（可靠且真防回归）**

1. 包存在、体积合理（< 50KB 判失败，smartwand 单文件就 200KB+）、魔数符合预期；
2. **包格式与请求一致**（`FMT=ipk` 必须有 `.ipk`）——专抓上面那个假产物 bug；
3. 架构相关 C 产物真的编出来了（`smartwan-probe` / `smartwan-cidr` 在 PKG_BUILD_DIR）；
4. 暂存目录若碰巧还在，顺带逐文件核对（**加分项**，不在只 notice）。
   包内容最终由 `smoke` job 的 QEMU 安装做端到端验证。

**顺手加的防护**

- `cidr-unit` 增加 `sh -n` 语法检查（12 秒出结果，不用等 20 分钟构建才发现笔误）。
- `tools/gh_push.py` 现在会**本地拦截含令牌的文件**并在推送前点名
  （GitHub 的 push protection 在 blob 阶段就 422，日志只说 "Secret detected in content"，
  不指出是哪个文件，排查很费劲）。
- 新增契约测试：两阶段顺序、两个 build job steps 逐字相同、
  种子 `.config` 必须在 `make defconfig` 之前、校验脚本必须收到 `FMT`。

**修复 4：只关 `CONFIG_ALL_KMODS` 不够 —— 整套 kmod 仍会编（占整轮 70% 时间）**

- 冻结 `.config` 之后日志证明开关都对（`# CONFIG_ALL_KMODS is not set` 等），
  但 `package/kernel/linux/compile` 仍跑了 **196s CPU / 425s wall**，
  把整轮从 5 分钟拖到 19 分钟。
- 原因：`make defconfig` 那一轮 `ALL_KMODS=y` 时，已经往 `.config` 写了几百条
  `CONFIG_PACKAGE_kmod-*=y`。关掉 `ALL_KMODS` 只是不再「默认全选」，
  这些**显式选择**还在，于是整套 kmod 照样编。
- 现在把这些显式选择一并清掉（`sed` 成 `# CONFIG_PACKAGE_kmod-x is not set`），
  并打印关掉了多少个；真需要的 kmod 仍由依赖图自动构建。

**修复 5：`.ipk` 其实是 gzip tar —— 可以做文件级核对了**

- 冻结 `.config` 后 `fmt=ipk` 第一次真正产出 ipk，实测
  `smartwan_1.0.4-r1_x86_64.ipk` 302743 字节、魔数 `1f8b0800`（**gzip**，不是 ar）。
- 于是 `.ipk` 能 `tar tzf` 列内容 → 恢复**文件级硬断言**（必需文件必须在包内）；
  同时兼容传统 `ar` + `data.tar.gz` 封装。`.apk`（ADB，内容压缩）仍只能靠
  smoke 的 QEMU 安装做端到端验证，脚本里明确写清这一点，避免被误解成「没校验」。
- `PKG_BUILD_DIR` 里的 C 产物也会被打包流程清掉，所以「架构二进制存在」
  从硬判据降级为加分项（还在就看一眼，不在只 notice）。

**当前校验口径**

1. 包存在、体积合理（< 50KB 判失败）、魔数合理；
2. **包格式与请求一致**（`FMT=ipk` 必须有 `.ipk`）；
3. **ipk 做文件级断言**（`smartwand` / `smartwan-cidr` / `smartwan-probe` /
   `smartwan-geo` / `/etc/config/smartwan` 必须在包内）；
   apk 的内容交给 smoke；暂存目录/构建目录仅在还在时加分核对。

**修复 5：`.ipk` 其实是 gzip 外层 tar —— 恢复文件级核对**

- 冻结 `.config` 后 `fmt=ipk` 第一次真正产出 ipk，实测
  `smartwan_1.0.4-r1_x86_64.ipk` 302748 字节、魔数 `1f8b0800`（**gzip**，不是 ar）。
- 查 `scripts/ipkg-build`（v25.12.6）确认封装：
  ```sh
  ( cd "$tmp_dir" && tar -cf - ./debian-binary ./data.tar.gz ./control.tar.gz | gzip -n - > x.ipk )
  ```
  即 **gzip 外层 tar + 三个成员**（25.12 已从传统 `ar` 改成 tar 外层），
  `data.tar.gz` 才是文件树。传统 ipk 仍是 `ar + data.tar.gz`，两种都兼容。
- 于是恢复**文件级硬断言**：解出 `data.tar.gz` 后 `tar tzf` 列条目，
  逐个核对 `smartwand` / `smartwan-cidr` / `smartwan-probe` / `smartwan-geo` /
  `/etc/config/smartwan`；不足则打印包内前 60 条条目方便排障。
  （上一版用 `--wildcards -O` 取内层，在 GNU tar 上没取到，已改成
  「解到临时目录 + 明确路径」，不用通配符。）
- `.apk`（ADB，内容压缩）仍只能靠 smoke 的 QEMU 安装做端到端验证，
  脚本里明确写清，避免被误解成「没校验」。
- `PKG_BUILD_DIR` 里的 C 产物也会被打包流程清掉，所以「架构二进制存在」
  从硬判据降级为加分项（还在就看一眼，不在只 notice）。

**当前校验口径**

1. 包存在、体积合理（< 50KB 判失败）、魔数合理；
2. **包格式与请求一致**（`FMT=ipk` 必须有 `.ipk`）；
3. **ipk 做文件级断言**（五个必需文件必须在包内）；apk 交给 smoke；
4. 暂存目录/构建目录仅在还在时加分核对。

**修复 6：校验器改用 Python 重写，并补上 8 条「真跑」的单元测试**

- 上一版 sh 校验器把 5 个必需文件全判成「缺少」，原因很朴素：
  tar 列出来的条目是 `usr/sbin/smartwand`，而必需文件清单写的是 `/usr/sbin/smartwand`，
  不归一就永远匹配不上。这类错误在 sh 里只能等 20 分钟的 CI 才能发现。
- 改为 `scripts/ci_verify_pkg.py`（纯标准库 `tarfile`，本机可跑），
  并用 `tests/test_ci_verify_pkg.py` 的 8 条单元测试覆盖：
  构造 25.12 封装的假 ipk（gzip 外层 tar + `data.tar.gz`）、传统 `ar` 封装的假 ipk、
  假 ADB 包，验证「完整包通过 / 缺文件失败 / 格式不符失败 / 体积过小失败 /
  没有包失败 / ADB 内容列不出应返回空」。**上面那个归一 bug 就是被它当场抓出的。**
- 顺带让 `tools/verify_all.py` 的临时目录清理容错（遇到目录用 `shutil.rmtree`），
  避免本机残留把静态验证误判成失败。

**新增：打 tag 自动发 GitHub Release**

- 之前 CI 只把包上传成 artifact（7 天后过期），**不会**产生 Release。
- 新增 job `release`：`if: startsWith(github.ref, 'refs/tags/v')`，
  `needs: [build-primary, build-rest, smoke]`（三个全绿才发），job 级提权
  `contents: write`；拉全部 artifact → 摊平成 `dist/`（`luci-app-smartwan` all 包只留一份）
  → 生成 `SHA256SUMS.txt` → `softprops/action-gh-release@v2` 发布。
  预发布判定只认 `-rc` / `-beta` / `-alpha` / `-pre` —— **不能**用「含 `-`」判断，
  因为版本约定 `v1.0.4-r1` 永远带 `-rN`，那样会把正式版全标成 prerelease。
- 刻意**不在 main 上自动发**：否则每次提交都是一个「版本」，tag 就没意义了。
- 契约测试加了 4 条断言守住这些（只在 tag 触发 / needs 三个 job / contents: write /
  资产带校验和）。

**修复 7：artifact 把「全部依赖包」都收了 —— QEMU 镜像被塞爆**

- 现象：6 个构建全绿，`smoke` 却在注入步骤失败：
  `cp: error writing '…/root/ci/libncurses6-6.4-r3.apk': No space left on device`。
- 根因：artifact 路径写的是 `sdk/bin/packages/**/*.apk`，把**所有依赖包**
  （libc / nftables / ucode / libncurses / …）也收进来了；`smoke` 把它们全拷进
  QEMU 镜像的 `/root/ci`，把 ext4 分区撑爆。同一条路径还会让 Release 混进
  一堆依赖包，资产清单失去意义。
- 现在 artifacts 只收 `smartwan_*` 与 `luci-app-smartwan_*`（依赖由 guest 里的
  apk/opkg 从在线源安装）；`smoke` 注入侧也按包名过滤，并打印注入个数与体积。
  加了契约测试防止再把路径写回通配。

**修复 8：Release 预发布判定会把正式版误标为 prerelease**

- 原判定是 `contains(github.ref_name, '-')`，而本仓库版本约定是 **`v1.0.4-r1`**
  —— 永远带 `-rN`，于是正式版会被标成预发布。
- 改为只认明确标记：`-rc` / `-beta` / `-alpha` / `-pre`。

**修复 9：apk 包名是连字符、ipk 是下划线 —— 只写 `smartwan_*` 会漏掉 apk**

- 现象：一轮 run 里 3 个 ipk job 全绿、3 个 apk job 全红，失败步骤都是 `上传产物 artifact`：
  `##[error]No files were found with the provided path: sdk/bin/packages/**/smartwan_*.apk`。
- 根因：两种包命名约定并不一致（实测日志）：
  * apk：`smartwan-1.0.4-r1.apk` —— **连字符**（`apk mkpkg --info name/version` 拼的）
  * ipk：`smartwan_1.0.4-r1_x86_64.ipk` —— **下划线**（`ipkg-build` 拼的）
  上一版为了不收依赖包把 glob 写成 `smartwan_*`，正好只匹配 ipk。
- 现在统一用 `smartwan*` / `luci-app-smartwan*`（不会命中任何依赖包，因为依赖包名不以
  smartwan 开头），smoke 注入侧同样修正。契约测试改成用 `fnmatch` 拿**真实包名**
  （连字符 + 下划线各两种）去验 glob，防止再写窄。

**修复 16：Release 里的 apk 只有 1 个 —— 包名不含架构，摊平时互相覆盖**

- 首个 Release（`v1.0.4-r1`，run 48228163897）资产清单：
  ```
  smartwan-1.0.4-r1.apk                   301740        ← 只有 x86_64
  smartwan_1.0.4-r1_x86_64.ipk            302748
  smartwan_1.0.4-r1_aarch64_generic.ipk   303783        ← ipk 三个架构齐全
  smartwan_1.0.4-r1_mipsel_24kc.ipk       301974
  ```
- 根因：**apk 包名不含架构**（三个架构都叫 `smartwan-1.0.4-r1.apk`），
  Release job 把它们摊平到 `dist/` 时同名互相覆盖，只剩最后拷进去的 x86_64。
  ipk 的包名自带架构，所以没暴露。
- 改法：摊平时从 artifact 目录名 `pkg-<arch>-<fmt>` 取出 arch，apk 资产改名为
  `smartwan-1.0.4-r1_<arch>.apk`；luci 界面包是 all 包，统一标 `_all` 只留一份；
  并加**资产数量自检**（apk/ipk 各 < 3 直接 `::error::` 失败），防止再次静默丢包。
  契约测试同步锁住这条。

**修复 15：冒烟全链打通，只剩一条过严断言（IPv6）**

- 串口日志显示整条链路都通了：
  ```
  网关 10.0.2.2: OK
  OK: 11250 distinct packages available
  smartwan-1.0.4-r1 x86_64 … [installed]
  [PASS] 1/5 命令依赖齐全   [PASS] 2/5 nft 表已下发（3 chain）
  [PASS] 3/5 IPv4 fwmark 规则存在
  [FAIL] 3/5 ip -6 rule 里没有 smartwan 的 fwmark 规则
  [PASS] 4/5 ubus status   [PASS] 5/5 探测器回环
  PASS: 5   FAIL: 1
  ```
- 这条 FAIL 是**断言过严**，不是产品 bug：route.uc 的语义是「线路有 v6 网关才下发
  ip -6 rule」，没有 v6 上游硬下发只会把 v6 打进黑洞。CI 的 slirp 只有 IPv4。
- `scripts/smoke.sh` 改为先判断 `ip -6 route show default`，没有就 **SKIP**（不算失败）；
  并加契约测试锁住（SKIP 不计入 FAIL_N）。
- 顺带修了 guest 装包顺序：luci-app-smartwan 依赖 smartwan，而 glob 里 `luci-*`
  排在 `smartwan-*` 之前，实测报 `smartwan (no such package)`；改成显式「先主包后界面包」。

**修复 14：guest 没网 —— 官方镜像把 eth0 桥进 br-lan，没有 WAN**

- 串口日志（第一次能完整看到 guest 侧输出）：
  ```
  网络等待结束（轮次 90）                                  ← 90 轮跑满，没网
  WARNING: updating and opening …/packages.adb: unexpected end of file   ×8
  WARN: 安装 /root/ci/smartwan-1.0.4-r1.apk 失败
  === SMARTWAN_SMOKE_RESULT=1 ===
  ```
- 根因：官方 x86 镜像默认 `eth0` 被桥进 `br-lan`（静态 192.168.1.1），**没有 WAN 口**；
  而 QEMU 的 `-nic user`（slirp）网卡就接在 eth0 上 —— guest 因此没有上行路由，
  `apk` 拉依赖全部被截断。
- 改法：guest 里把网络配置整体换成「`eth0` 作 `wan` + DHCP」（slirp 会发 10.0.2.15/24），
  `network restart` 后打印 `ip -4 addr` / `ip route` 并做连通性自检。
  `scripts/smoke.sh` 不依赖 `br-lan`，所以这样改是安全的。
- 顺带把网络等待从「90 轮 ×2s 空等」改成 60 轮并打印自检结果，失败时一眼看出是不是网络问题。

**修复 13：结果通道改用串口控制台（不再依赖 guest 写盘）**

- 现象：注入成功、QEMU 正常启动并在 403s 自行 `reboot: Power down`（说明 guest 跑完了），
  但 host 读到 `guest.log` 是**空文件**、`result.txt` 却有值 `1`。
- 根因：guest 的 `/` 是**只读挂载 + overlay**
  （串口日志：`EXT4-fs (sda2): mounted filesystem … ro`、`VFS: Mounted root (ext4 filesystem) readonly`），
  写盘落在 `/overlay/...` 上层，host 从镜像里读 `/root/ci` 读到的是注入时的原始内容，
  与 guest 实际写的不是同一份 —— overlay 造成的错觉。
- 改法：guest 的 `run.sh` 把**全部输出直接打到 `/dev/console`**（`-nographic` 下即 ttyS0），
  并在跑完 `smoke.sh` 后打一行 `=== SMARTWAN_SMOKE_RESULT=<rc> ===`；
  host 侧删掉「挂镜像回读」那一步，改成从 `qemu.log` 里 `grep` 退出码，
  并打印 `SMARTWAN_CI_SMOKE_BEGIN…END` 之间整段日志（含 `apk add` 输出与 WARN）。
  串口是唯一不依赖 guest 文件系统语义的通道，也顺带省掉一次挂载。

**修复 12：smoke 的 rootfs 挂载做成「带诊断 + 自愈」**

第二轮验证发现：p1/p2 **都是 ext4**（superblock `0xEF53`），说明「按内容找 rootfs」的方向
没错，但 p2 挂载本身失败了 —— 而旧代码把 `mount` 的 stderr 用 `2>/dev/null` 吞掉，
只能看到「一个都没找到」。现在：

- `losetup -Pf` 后 `sleep 2` + `partprobe`：分区设备节点由 udev 异步创建，早一刻就看不到 p2；
- 挂载小工具 `try_mount`：正常挂 → 失败 `e2fsck -f -p` 修一遍再挂 → 再失败用 `noload`
  跳过 journal 回放（镜像可能是脏的）；
- **保留 mount 的报错**，并打印 `fdisk -l` / `blkid` / `lsblk -f` / `dmesg` 尾部；
- apt 依赖加 `e2fsprogs`（e2fsck 用）。

**修复 11：smoke 挂错了分区 —— 拷的是 kernel 分区而不是 rootfs**

- 现象（连续两轮，看起来是两个不同问题，其实是同一个 bug）：
  * 早先拷依赖包时 `cp: error writing '…/root/ci/libncurses6-…apk': No space left on device`；
  * 后来写钩子时 `sh: 1: cannot create /tmp/…/etc/rc.local: Directory nonexistent`。
- 根因：注入/回读步骤用 `for p in "$LOOP"p*; do mount …; break; done` 取**第一个能挂上的
  分区** —— 对 `ext4-combined` 镜像来说那是 **p1（kernel/boot，十几 MB，没有 /etc）**，
  rootfs 在 p2。于是既装不下包，也没有 `/etc` 可写。
- 现在按**内容**判定 rootfs：挂上后目录里有 `etc/openwrt_release` 才算，否则卸载继续找；
  注入步骤顺带打印 `df -h` 可用空间，回读步骤同样只认 rootfs（要读 `/root/ci/result.txt`）。

**修复 10：25.12 镜像里没有 `/etc/rc.local`**

- smoke 注入步骤报 `/tmp/…/etc/rc.local: No such file or directory (os error 2)`。
  原逻辑先用 `sed -i` 改这个文件，而 25.12 的 ext4-combined 镜像根本不含它
  （`/etc/init.d/done` 里是 `[ -f /etc/rc.local ] && sh /etc/rc.local`，可选）。
- 改为「先 `rm -f` 再整份重写」：顺带覆盖掉「存在但指向不存在目标」的符号链接情形，
  不再用 `sed` 去改一个可能不存在的文件。

## v1.0.4-r1（2026-12-09）

首个**在 GitHub Actions 上真实构建成功**的版本（x86_64 产出 `apk`，`cidr-unit` 全绿）。

**新增**

- `scripts/verify-device.sh`：真机一键验收脚本（9 组只读检查：环境/uloop API、ubus、nft 表与保护规则、
  ip rule/路由表、探测器 ICMP+TCP、dnsmasq nftset、GEO、快照/diag、共存审计），PASS/FAIL/SKIP + 汇总，
  有 FAIL 返回非零；`--quick` 只跑关键项。deploy.md §8 同步引用。
- 契约回归扩到 **61 条**（新增 verify-device.sh 的 POSIX 与必备检查断言）。

**修复（CI）**

- 产物校验只认 `.ipk`：25.12 产出的是 `.apk`（`apk mkpkg`），原逻辑永远只打 warning。
  改为同时支持两种格式，并**缺文件即 `::error::` 失败**（校验 smartwand / smartwan-cidr /
  smartwan-geo / `/etc/config/smartwan`）。
- 所有下载加 `--retry 6 --retry-delay --retry-all-errors --http1.1`：mipsel 那次失败是
  `curl: (92) HTTP/2 stream … PROTOCOL_ERROR` 的网络抖动，不是代码问题。
- `make defconfig` 会打开 `CONFIG_ALL_KMODS`，导致顺带编译整套内核模块（构建 ~17 分钟）；
  构建前关掉它（真正需要的 kmod 仍由依赖图自动构建）。
- `smoke` 改为 `if: ${{ !cancelled() }}`：任一架构失败不再连带跳过 QEMU 冒烟（它只依赖 x86_64 产物）。

**已验证**

- `cidr-unit`：`gcc -Wall -Wextra -Werror -std=c99` 编 `smartwan-cidr` + GEO 离线往返 6 组 +
  61 条契约回归 + 7 项静态验证，全绿。
- `build-x86_64`：`feeds install` 通过 → 交叉编译出 `smartwan` 与 `luci-app-smartwan` 的 `.apk`。

## v1.0.1-r1（2026-12-09）

首个可推送/可构建的版本。相对 1.0.0 的修复与新增：

**修复（真机级严重问题）**

- `ubus.publish()` 方法表写法错误：原先用 rpcd 脚本的 `{ args, call }` 结构，自发布对象里非法，
  真机上 `ubus call smartwan status` 会 `METHOD_NOT_FOUND`，LuCI 全部页面拿不到数据。
  改为 `{ 方法名: d_method_wrap(fn) }`，包装函数统一 `(req, msg)` 签名并 `req.reply()`。
- `uloop.timer()` 未传 callback（4 处）：返回 `null`，导致健康检测/心跳/防抖/GEO 定时/自动回滚全部不启动。
- `index()` 未命中返回 `-1` 而非 `null`（3 处）：IPv4 探测被当 IPv6 发出（所有线路判离线）、
  dnsmasq `nftset` 能力检测恒真（非 `dnsmasq-full` 时写坏 dhcp 段、可致 DNS 中断）。
- `gethostname()` 不是 ucode 内置函数 → 快照每次抛异常，回滚链失效；改读 `/proc/sys/kernel/hostname`。
- 域名集合对 `target=main/proxy` 跳过声明却仍被引用 → 一条策略即可让整份 ruleset 下发失败。
- hotplug 脚本以 `0644` 安装 → `/sbin/hotplug-call` 不执行，ifup/ifdown 永不触发。
- `sched` 链增量「flush 后重新声明 chain」→ `EEXIST` 中止整批，实际每次都退回全量。
- `postrm` 在 conffile 已删时按默认值 flush 表号段 → 可能误清他人路由表；改为仅 conffile 存在时 flush。
- `sw_mono()` 按数字判断 `clock()` 返回值（实际是 `[秒,纳秒]` 数组）→ 退化成墙钟；改为取数组首元素。
- 策略命中「离线线路」会黑洞 → 降级为 `counter return`（走主表）并去重告警。
- `smartwan-cidr` 两处编译错误（`/*` 嵌套注释、`swc_stats_t.empty` 缺失）。

**新增**

- 与 Open-Box / sing-box / mihomo 共存：`settings.reserved_marks`（默认 `0x2024`）、
  `settings.fakeip_cidr`（默认 `198.19.0.0/16`）、`ip rule` 优先级自动避让（+50 步进，最多 20 次）、
  `smartwan audit` 的 Open-Box 专项检测（含 DNS 模式判定）。
- 事务下发：`nft -c` 预检（逐语法变体挑选）→ 快照 → 应用 → 校验 → 失败自动回滚。
- GEO 引擎：`smartwan-cidr`（C）+ `smartwan-geo`（多源拉取/原子替换）+ `geo.uc`；
  `cn_v4/cn_v6`、四运营商集合，`auto-merge`。
- **25.12 起 OpenWrt 使用 apk**：CI 同时产出 `*.apk` 与 `*.ipk`，QEMU 冒烟按 guest 上的包管理器
  自动选择（`apk add --allow-untrusted` / `opkg install`）；文档补「包格式对照表」。
- 离线验证体系：`tools/verify_all.py`（7 项静态验证）、`tests/`（60 条契约回归）、
  `tools/make_tarball.py`、`tools/gh_push.py`（无 git 直接推 GitHub）。

**安装**

- 25.12+：`apk add --allow-untrusted ./smartwan-1.0.4-r1.<arch>.apk`
- 24.10 及更早：`opkg install ./smartwan_1.0.4-1_<arch>.ipk`
- 详见 [docs/deploy.md](docs/deploy.md)

## v1.0.0-1（初版，未单独发布）

- v1 内核：多 WAN 加权负载、故障切换、健康检测（C 探测器）、策略路由（IP/MAC/端口/协议/域名）、
  IPv4/IPv6 双栈、dnsmasq nftset 域名分流、LuCI 中文界面（10 页）。
