# smartwan

<p align="center">
  <b>OpenWrt 多线负载均衡 · 策略路由 · 线路健康检测 · 运营商 GEO 分流</b><br>
  <sub>面向 iKuai 软路由式的多 WAN 体验，基于 OpenWrt 25.12 / fw4 / <b>nftables 原生</b>实现 —— 不依赖 iptables，不依赖 ipset</sub>
</p>

<p align="center">
  <a href="https://github.com/gzq7657/smartwan/actions/workflows/build.yml"><img src="https://github.com/gzq7657/smartwan/actions/workflows/build.yml/badge.svg" alt="build"></a>
  <img src="https://img.shields.io/badge/OpenWrt-25.12%20%7C%2024.10-00A6D6?logo=openwrt&logoColor=white" alt="OpenWrt">
  <img src="https://img.shields.io/badge/nftables-native-4E9A06" alt="nftables">
  <img src="https://img.shields.io/badge/License-GPL--2.0--or--later-blue" alt="License">
  <img src="https://img.shields.io/badge/LuCI-10%20pages-8E44AD" alt="LuCI">
</p>

> **一句话原理**：每条线路 = **一个 fwmark + 一张路由表 + 一条 `ip rule`**。
> nftables 只做两件事 ——「新连接选线并打 mark」和「从 conntrack 恢复 mark」；
> 剩下的转发、选路、NAT 全交给内核和 fw4。

### ✨ 亮点速览

| | |
|---|---|
| ⚡ **原生 nftables** | 独立 `inet smartwan` 表，`nft -f` 原子替换，fw4 reload 冲不掉你的规则 |
| ⚖️ **精确加权** | `numgen random mod N map {…}` 按 weight 分**新连接**，不是按包乱序 |
| 🎯 **域名分流不靠 DNS 视图** | 自建解析（`dns_mode=self`）自己查上游、写真实 IP，代理的 FakeIP 干扰不了 |
| 🩺 **毫秒级探测** | C 探测器 + `SO_MARK`/`SO_BINDTODEVICE`，抖动抑制 / 备用线 / 质量打分 |
| 🧩 **代理共存** | 保留 mark 保护、FakeIP 直通、`ip rule` 自动避让、三类共存模式 + 审计 |
| 🛡️ **失败可回滚** | `nft -c` 预检 → 快照 → 应用 → 校验，任一步失败自动回滚 |

---

## 📑 目录

| 章节 | 内容 |
|---|---|
| [1. 特性](#1-特性) | 完整能力清单 |
| [2. 快速开始](#2-快速开始) | 安装 + 五种常见玩法（含订阅出口） |
| [3. 架构](#3-架构数据面与控制面) | 一个包怎么被选线 |
| [4. 与 mwan3 / pbr 对比](#4-与-mwan3--pbr-的对比) | 为什么不用现成的 |
| [5. GEO 库](#5-geo-库运营商--国内地址库) | 数据源 / 在线更新 / 离线导入 |
| [6. 分流模板](#6-分流模板) | 一键国内直连 / 运营商优先 |
| [7. 代理共存](#7-与代理插件共存) | OpenClash / Open-Box / sing-box |
| [8. 快照与回滚](#8-快照--回滚) | 事务化下发 |
| [9. 常用命令](#9-常用命令速查) | 速查表 |
| [10. 已知限制](#10-已知限制) | 能力边界 |
| [11. 开发与 CI](#11-开发与-ci) | 本地开发 / 流水线 |
| [12. 文档索引](#12-文档) | 详细文档 |
| [附录 A](#附录-a17-项需求--实现位置--验证方式) | 17 项需求映射 |
| [附录 B](#附录-b目录结构) | 目录结构 |

---

## 1. 特性

### ⚖️ 多线调度

| 能力 | 说明 |
|---|---|
| **加权负载** | `numgen random mod N map { 精确数值键 }`（N=Σweight）按 `weight` 比例分配**新连接** |
| **故障切换** | C 探测器（`SO_MARK` + `SO_BINDTODEVICE`）测 RTT/丢包，带 `down`/`up` 抖动抑制、`standby` 备用线、`quality_check` 打分；状态变化只增量刷新 `sched` 链（毫秒级，不重载 GEO 大集合） |
| **会话粘滞** | 命中即 `ct mark set` + `meta mark set`，整条会话固定出口；`hash` 模式可做五元组粘滞 |
| **运营商优先** | `balance.mode=operator`：目标命中 `@isp_<运营商>_v4/_v6` → 优先该运营商线路，零命中回落 `weighted` |

### 🎯 策略路由

* 匹配维度：**源接口 / 源 IP / 源 MAC / 源端口 / 目的 IP / 目的域名 / 目的端口 / 协议 / 目的运营商 / 地址族**
* **地址族必选二选一**（`ipv4` / `ipv6`）：一条策略只有一个 `target`，单栈线路只承载一个地址族；
  双栈场景请建两条策略（旧的 `both` 会归一化为 `ipv4`）
* 动作：`线路` / `balance` / `main` / `block` / `proxy`
* 按 `priority` 升序**首次命中即停**；表格按优先级自动排序
* **订阅出口（v3）**：直接读 Open-Box 的 `config.json` / `mihomo.yaml`，按「订阅名 | 节点名」归并，
  每个订阅自动生成最多两条同名策略路由（v4/v6 各一条），默认走非兜底线路；详见 [§2.5](#25-订阅出口open-box-订阅自动选线)

### 🌐 域名解析（不依赖代理插件）

| 模式 | 行为 |
|---|---|
| `self`（默认） | 自建解析优先，**不再让 dnsmasq 写这些域名的 nftset**（避免混进 FakeIP） |
| `off` | 只用 dnsmasq nftset（老行为） |
| `both` | 两套并存 |
| `own` | `self` + 顺带解析线路探测目标域名 |

自选上游（默认 `223.5.5.5` / `119.29.29.29`）→ A/AAAA 各查一次 → 过滤 FakeIP 与内网段 →
整体替换 `d_<策略>_v4/_v6` → 按 `dns_refresh` 周期刷新。
解析请求由 `out` 链最前面的守卫规则打上线路 mark，**绕开代理的 53 端口劫持**。

### 🧩 代理共存

* 两种姿态：`respect_foreign_mark=0`（本插件先选线，链优先级 `-190`）/ `=1`（代理优先，`-145`）
* `mode=failover`（只做故障切换）、`target=proxy`
* 三条兜底：`reserved_marks`（默认 `0x2024` 绝不改写）、`fakeip_cidr` 不打 mark、`ip rule` 自动避让
* `smartwan audit` 兼容性审计（只读，不改任何外部表）

### 🩺 可观测与可回滚

* **日志分类**：运行 / 负载 / 策略 / 健康 / GEO / 解析 / 错误，UI 按类别筛选、高亮
* **命中明细**：`策略命中：us.203050.dpdns.org IPv4 tcp:443 → 备注 [策略名] → 线路，+N 包`（逐域名独立计数器）
* **探测明细**：`线路 wan 探测 baidu.com（tcp:443）成功，延时 38.6 ms`
* **事务化下发**：`nft -c` 预检 → 快照 → 应用 → 校验 → 失败自动回滚；快照可手工回滚
* **自动回滚看门狗**：应用后 60 秒内「原本至少一条在线 → 全部掉线」自动回滚

### 🔧 运维

* **原生 LuCI**（纯客户端 JS）：10 个页面（概览 / 线路 / 负载 / 策略 / 域名 / 日志 + GEO / 分流模板 / 代理兼容 / 工具）
* **在线更新**：`update_check` 查 GitHub Release，`update_do` 校验 `SHA256SUMS.txt` 后一键安装并重下发
* **依赖自检**：能力探测（不是包状态），缺什么在概览页一键装回
* **GEO 数据硬门禁**：没有 GEO 数据**不允许启用插件**，避免用不完整数据把流量导错

### 明确不做

* **不做 NAT**：沿用 fw4 zone 的 `masquerade`，避免和防火墙抢职责
* **不做 QoS / 流控 / 时间计划策略**

---

## 2. 快速开始

装好之后（第 11 节），最常见的四种玩法如下。所有片段都可以直接
`vi /etc/config/smartwan` 粘贴，或 `uci` 逐条设置。

### 2.1 双线加权负载（3:1）

```uci
config settings 'settings'
	option enabled '1'
	option switch_mode 'secured'      # 保留旧会话，家宽更稳
	option default_target 'balance'

config interface 'wan1'
	option network 'wan'              # /etc/config/network 里的接口名
	option label '电信500M'
	option enabled '1'
	option weight '3'
	list track '223.5.5.5'
	list track '119.29.29.29'

config interface 'wan2'
	option network 'wan2'
	option label '联通300M'
	option enabled '1'
	option weight '1'
	list track '1.1.1.1'

config balance 'balance'
	option enabled '1'
	option mode 'weighted'
```

```sh
uci commit smartwan && ubus call smartwan reconfigure
ubus call smartwan status | jsonfilter -e '@.ifaces.*.state'
```

### 2.2 故障切换 + 备用线路

```uci
config interface 'wan3'
	option network 'pppoe_wan3'
	option label '移动备用'
	option enabled '1'
	option standby '1'                # 只在所有主线路都挂了才参与调度
	option weight '1'
	list track '1.1.1.1'
	option down '2'                   # 连续 2 轮失败即下线
	option up '2'                     # 连续 2 轮成功才上线
	option flush_conntrack '1'

# 只想“热备不参与分摊”也行：balance.mode 用 failover
config balance 'balance'
	option enabled '1'
	option mode 'failover'            # 只用当前最优可用线路
```

### 2.3 策略路由

```uci
# 家里某台设备固定走联通
config policy 'nas_out'
	option enabled '1'
	option priority '100'
	option label 'NAS 固定走联通'
	option src_ip '192.168.1.50'
	option target 'wan2'

# 访客网段整体走某条线（v2：按源接口匹配）
config policy 'guest_out'
	option enabled '1'
	option priority '150'
	option label '访客网络走移动'
	list src_iface 'br-guest'
	option target 'wan3'

# 游戏 UDP 走电信（端口支持范围）
config policy 'game'
	option enabled '1'
	option priority '200'
	option label '游戏走电信'
	list proto 'udp'
	option dst_port '3074 3478-3480'
	option target 'wan1'

# 某个网段阻断（只影响新连接）
config policy 'block_iot'
	option enabled '1'
	option priority '900'
	option label '隔离 IoT 外联'
	option src_ip '192.168.1.200/29'
	option target 'block'
```

`target` 取值：线路逻辑名 / `balance` / `main`（不进 smartwan 选线）/ `block` / `proxy`（v2，交给代理插件）。
规则按 `priority` 升序**首次命中即停**。

### 2.4 域名分流（需 `dnsmasq-full`）

```sh
# 25.12+（apk）
apk add dnsmasq-full
# 24.10 及更早（opkg）
opkg remove dnsmasq --force-depends && opkg install dnsmasq-full
```

```uci
config policy 'stream'
	option enabled '1'
	option priority '300'
	option label '视频站走电信'
	list dst_domain 'youtube.com'
	list dst_domain 'googlevideo.com'
	list dst_domain 'netflix.com'
	option target 'wan1'
```

smartwan 会维护 `/etc/config/dhcp` 里的 `config ipset` 段（**不写** `/etc/dnsmasq.d/*.conf`：OpenWrt 的
dnsmasq 配置由 init 从 uci 生成，conf-dir 指向 `/tmp/dnsmasq.d`，直接写文件会被 reload 覆盖）：

```uci
config ipset 'smartwan_d_p1'
	option table 'smartwan'
	option table_family 'inet'
	list name 'd_p1_v4'
	list name 'd_p1_v6'
	list domain 'youtube.com'
	list domain 'googlevideo.com'
```

dnsmasq 的 init 会把它变成：

```
--nftset=/youtube.com/4#inet#smartwan#d_p1_v4,6#inet#smartwan#d_p1_v6
```

> 域名集合靠 DNS 解析填充：客户端必须走本机 dnsmasq；**直接用 IP 访问或客户端自带 DoH/DoT 不会命中**。
> 用非 `dnsmasq-full` 时该规则降级为提示（UI 会标注）。

生效与验证：

```sh
ubus call smartwan reconfigure
uci show dhcp | grep smartwan_        # 段已建
nft list set inet smartwan d_p1_v4    # 集合里有解析出来的地址
logread -e dnsmasq | tail             # nftset 是否报错
```

### 2.5 订阅出口（Open-Box 订阅自动选线）

> 适用：Open-Box 与 smartwan 装在同一台多线主路由上；Open-Box 管「代理还是直连」，
> smartwan 管「每个订阅的代理服务器从哪条 WAN 出去」。

Open-Box 每次部署都会生成两份**可直接读取**的运行配置：

| 文件 | 内容 | 本插件读取的字段 |
|---|---|---|
| `/opt/open-box/etc/config.json` | sing-box 配置 | `outbounds[].tag` / `outbounds[].server` |
| `/opt/open-box/etc/mihomo.yaml` | mihomo 配置 | `proxies[].name` / `proxies[].server` |

节点 tag 的约定是 **`<订阅名> | <节点名>`**（2026-12 用真实诊断配置核实），所以不需要查 Open-Box 的
私有数据库或面板密码。**本插件只读这两个文件，不修改 `/opt/open-box`。**

启用后（LuCI → 网络 → 多线管理 → **订阅出口**）：

1. 启动时读一次；之后按 `openbox.interval`（默认 **4 小时**）定时读；
2. Open-Box 重新部署 / 刷新订阅导致配置变化时，1 分钟内自动跟上，不必等 4 小时；
3. 每个订阅自动生成最多两条策略路由（显示名 = 订阅名）：IPv4 一条、IPv6 一条，
   把该订阅内所有服务器地址（域名 / IPv4 / IPv6）加入对应集合；
4. 出口默认取**非兜底线路**：第一条启用的非 `standby` 线路；没有主线路才用 standby，
   完全没有可用线路则 `main`（不干预）。IPv4 / IPv6 分开设置；
5. 代理内核的出站连接（`reserved_marks`）通过 `ip rule to <服务器地址>` 走所选线路，
   **不受 `proxy_follow_policy` 开关限制**（订阅策略始终生成）。

```uci
config openbox 'openbox'
	option enabled '1'
	option interval '4'                      # 小时，1..168
	option config '/opt/open-box/etc/config.json'
	option yaml '/opt/open-box/etc/mihomo.yaml'
	option auto_policy '1'

config subscription 'sub_example'            # 一般由 LuCI 创建，也可手写
	option name '机场A'                       # 必须与 Open-Box 订阅名完全一致
	option line4 'auto'                       # auto / 线路名 / balance / main
	option line6 'auto'
	option enabled '1'
```

```sh
ubus call smartwan openbox_status            # 只读摘要（订阅数/地址数/最近读取/错误）
ubus call smartwan openbox_sync              # 立即读一次
logread -e smartwan | grep -i openbox        # 读取与策略更新日志
```

> 只读取 Open-Box **已启用**订阅生成的节点；停用订阅不会出现在运行配置里。
> 服务器地址里的私网/回环/链路本地/FakeIP 会被跳过；域名类地址由自建解析
> （`settings.dns.mode=self`）填真实 IP，`dns.mode=off` 时无法生成按目标 IP 的选路规则。
> 单订阅单地址族最多 256 个地址、256 个域名；按目标 IP 的 `ip rule` 上限 = `rule_priority - 1`（默认 999 条）。

---

## 3. 架构（数据面与控制面）

### 3.1 数据面：一个包怎么被选线

```
        ┌─────────────── chain pre ───────────────────────────────────────────┐
client ─► type filter hook prerouting priority -190  （respect_foreign_mark=1 → -145）│
        │ 1) ct mark != 0x0        → meta mark set ct mark ; return （回程恢复）  │
        │ 2) meta mark & mask != 0 → return                            （幂等）  │
        │ 3) meta mark != 0x0      → return（仅 respect_foreign_mark=1 时生成）    │
        │ 4) 策略规则（priority 升序，命中即 ct mark set X ; meta mark set X ; return）│
        │      block 目标 → drop（仅新连接；已建立会话被 1) 提前 return）          │
        │ 5) 默认：jump sched → numgen random mod N map { 0:线1, 1:线1, …, N-1:线2 }│
        │           ct mark set meta mark                                         │
        │    没有可用线路 → return（退回主表，不断网）                             │
        └─────────────────────────────────────────────────────────────────────────┘
                                    │  (mark)
                                    ▼
              ip rule  fwmark <mark>/<mask>  table <table_start + i>   priority 同值
                                    │
                                    ▼
              ip route table <T>  default via <gw4> dev <dev> src <src4>
                                    │
                                    ▼
              fw4 zone masquerade（按出口设备取源地址；smartwan 不做 NAT）
```

> 调度用的是 **`map` + 精确数值键**（`vmap` 只能映射 verdict，不能用）。
> `N = Σweight`：所有权重之和 ≤ 64 时逐条按权重展开（`0:线1, 1:线1, 2:线2 …`）；
> Σ>64 时先按最大公约数约分，仍 >64 就等比缩放到 64 份（每线至少 1 份）。
> 链优先级写**整数**：`priority -190`（默认，smartwan 先选线）/ `-145`（`respect_foreign_mark=1`，代理优先），
> 不要写成 `priority mangle - 5` 这类符号算术。

`cn_direct=1` 时在策略之前（priority 50/60）插入两条内置规则：

```nft
ip  daddr @cn_v4  counter return                                  # 国内 → 直连（主表）
ip  daddr != @cn_v4 counter <cn_fallback_target 解析出的动作> return   # 非国内 → 例如 proxy
```

### 3.2 控制面：谁在写规则

```
      LuCI (luci-app-smartwan, 纯客户端 JS)
            │ rpc.declare({object:'smartwan'}) / uci
            ▼
      rpcd ── ACL: ubus.smartwan + uci.smartwan + service.smartwan
            │
            ▼
  /usr/sbin/smartwand   ucode + uloop + ubus 对象 `smartwan`
   (唯一写锁 /var/run/smartwan/lock，回调串行；下发改走 sw_txn_apply)
            │
            ├── include("/usr/share/smartwan/common.uc")  → 日志/JSON/校验/工具
            │            model.uc    → uci → 模型（含 mark/table/operator 派生）
            │            geo.uc      → GEO 状态/运营商识别/集合 include 与分流规则
            │            route.uc    → ip route / ip rule 幂等下发 + conntrack 清理
            │            nft.uc      → 生成 ruleset.nft + nft -f / 读计数器
            │            dns.uc      → /etc/config/dhcp 的 smartwan_* ipset 段 + 按需 reload dnsmasq
            │            health.uc   → 探测状态机（score）+ uloop 定时器
            │            snapshot.uc → /etc/smartwan/snapshots/ 快照
            │            txn.uc      → nft -c 预检 → 快照 → 应用 → 校验 → 回滚
            │            proxy.uc    → 代理插件审计（只读）
            │            diag.uc     → 诊断文本
            │
            ├── exec /usr/sbin/smartwan-probe   （C，绑定出口 + SO_MARK）
            ├── exec /usr/sbin/smartwan-geo     （sh，定时/手动 GEO 更新）
            └── hotplug.d/iface/90-smartwan → ubus notify（ifup/ifdown 触发重下发）
```

模块加载方式是 `include()` 而非 `import`/`require`（design.md 6.2）：
每个 `.uc` 顶层定义的 `function sw_*` 成为同一作用域里的全局函数，可单独替换文件。

---

## 4. 与 mwan3 / pbr 的对比

| 关注点 | mwan3 2.12（25.12 分支） | pbr | **smartwan** |
|---|---|---|---|
| 防火墙后端 | iptables + ipset（legacy 兼容层） | nftables（ucode） | **nftables 原生，独立 `inet smartwan` 表** |
| 负载均衡 | 权重概率（`statistic` 模块） | 无 | **`numgen random` + `map` 加权调度（精确数值键）** |
| 线路检测 | 独立 `mwan3track`（shell + LD_PRELOAD） | 无 | **C 探测器（`SO_MARK`/`SO_BINDTODEVICE`），毫秒级 RTT** |
| 策略路由 | IP / 端口 | IP / MAC / 端口 / 域名 | **IP / MAC / 端口 / 域名 / 协议 / 源接口 / 运营商 + 优先级** |
| 运营商识别 | 无 | 无 | **IPv4 线路走本线路访问 `myip.ipip.net` 实测运营商（CGNAT 也能认出来）；IPv6 线路用 GEO 库最长前缀匹配** |
| 国内分流 | 需手工维护 ipset | 需手工维护 | **`cn_v4/cn_v6` 自动生成，一键「国内直连」** |
| 域名分流 | 需自拼 ipset | nftset | **dnsmasq nftset → nft set** |
| 与代理插件共存 | 需手工调 mark | 需手工调 mark | **`respect_foreign_mark` + `target=proxy` + `mode=failover` + 审计** |
| 失败回滚 | 无 | 无 | **`nft -c` 预检 + 快照 + 失败自动回滚** |
| IPv6 | 弱 | 部分 | **双栈同一 mark / 表号** |
| 与 fw4 关系 | 塞进 `fw4` 规则集，reload 时易被冲掉 | 独立 | **独立表，fw4 reload 不影响** |
| UI | 简陋 | 一般 | **iKuai 风格中文界面（10 页）** |
| NAT | 自带 masquerade 逻辑 | 不做 | 不做（沿用 fw4 zone） |

---

## 5. GEO 库（运营商 / 国内地址库）

### 5.1 数据源

`config geo` 的 `list source` 是 `名字:类型:URL` 三元组，类型只有两种：

* `cidr` —— 纯 CIDR 列表（每行一个 `a.b.c.d/len` 或 `x::/len`）
* `apnic` —— APNIC delegated stats 行（`apnic|CN|ipv4|1.0.1.0|256|…`），由 `smartwan-geo` 现场转成 CIDR

随包默认五个源（都是 `gaoyifan/china-operator-ip` 的 46 合并文件，含 v4+v6）：

| 源名 | 集合（nft） | 用途 |
|---|---|---|
| `cn` | `cn_v4` / `cn_v6` | 国内地址识别（国内直连分流） |
| `telecom` | `isp_telecom_v4` / `isp_telecom_v6` | 电信 |
| `unicom` | `isp_unicom_v4` / `isp_unicom_v6` | 联通 |
| `mobile` | `isp_mobile_v4` / `isp_mobile_v6` | 移动 |
| `cernet` | `isp_cernet_v4` / `isp_cernet_v6` | 教育网 |

> 源名就是集合名前缀：`<源名>_v4.nft` / `<源名>_v6.nft` 落在 `/usr/share/smartwan/data/`。
> 唯一例外是四个运营商源会加上 `isp_` 前缀（`telecom` → `isp_telecom_v4`），
> 其它自定义源名（例如 `apnic`）就是 `<源名>_v4` / `<源名>_v6`。
> 加一个源就等于加一组集合，`geo.uc` 会自动 include。

### 5.2 更新（在线）

```sh
# 手动更新一次（联网；失败保留旧数据并返回非 0）
smartwan geo update            # = ubus call smartwan geo_update

# 强制忽略「刚更新过」的判断
/usr/sbin/smartwan-geo --force

# 只看会做什么，不落盘
/usr/sbin/smartwan-geo --dry-run

# 状态（各集合条数 / 更新时间 / 自动更新开关）
smartwan geo status
```

自动更新由守护进程按 `config geo.auto_update` + `update_interval`（小时）触发；
装包/升级时 `postinst` 会在**后台**拉一次（失败不影响安装）。

更新流程（`smartwan-geo`）：下载/读取数据源到临时目录 → `smartwan-cidr merge` 去重/聚合/排序 →
`smartwan-cidr emit-nft` 生成元素文件 → **全部成功**才原子替换
`/usr/share/smartwan/data/*.nft` 与 `sets.json`（集合元数据）→ `ubus call smartwan geo_reload` 重下发。
任何一步失败 → 保留旧数据 + 退出非 0（绝不会出现「半个库」）。
数据源可以是 `http(s)://` URL，也可以是**本地绝对路径**（离线导入/自测用）。

### 5.3 离线导入（路由器不能出网时）

`list source` 的 URL 也可以是**本地绝对路径**，所以离线时最省事的做法是：下载好文件、
把数据源换成本地路径、照常跑 `smartwan-geo`（合并/原子替换/`sets.json`/重下发全由它做）。

```sh
# 1) 在联网机器上下载（示例：运营商 46 文件，v4+v6 混排）
curl -fsSL -o cn46.txt https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china46.txt

# 2) scp 到路由器
scp cn46.txt root@192.168.1.1:/root/geo/

# 3) 路由器上：把默认 https 源换成本地文件源，并关掉自动更新
uci -q delete smartwan.geo.source
uci add_list smartwan.geo.source='cn:cidr:/root/geo/cn46.txt'
uci set smartwan.geo.auto_update='0'
uci commit smartwan

# 4) 跑一次（写 *.nft + sets.json，并自动 geo_reload）
/usr/sbin/smartwan-geo --force
smartwan geo status
nft list set inet smartwan cn_v4 | head
```

只想导入「某一个集合」、不想动数据源时，也可以手工逐个生成：

```sh
# 合并成纯 CIDR（去重/聚合），再生成 nft 元素文件
/usr/sbin/smartwan-cidr merge --family 4 --out /tmp/cn_v4.txt --input /root/geo/cn46.txt
/usr/sbin/smartwan-cidr --emit-nft --set cn_v4 --family 4 --input /tmp/cn_v4.txt \
  > /usr/share/smartwan/data/cn_v4.nft
ubus call smartwan geo_reload
```

> 手工导入只替换**你操作的那个集合**，其它集合保持原样，也不会刷新 `sets.json`
> （`smartwan geo status` 若显示旧条数，删掉该文件让它按 `.nft` 现数）。
> `--emit-nft` 每行最多 2000 个元素（design-v2 3.1），文件必须整体覆盖写（不要追加）。

---

## 6. 分流模板

「分流模板」= 一键生成两条内置策略（`priority` 50 / 60，排在用户策略之前，但用户可用更小的 priority 覆盖）。
LuCI 里是「网络 → 多线管理 → 分流模板」（`split.js`），命令行等价于下面这些 uci：

> ⚠️ **`settings.mode='failover'`（只做多线故障切换）时不会生成 GEO 分流规则，也不做运营商优先
> —— `balance.mode='operator'` 在该模式下不生效。** 这些模板适用于 `mode='router'`（默认）。
> failover 是最保守的代理共存模式，代价就是没有国内/运营商分流。

### 6.1 国内直连 + 非国内走代理（最常用）

```sh
uci set smartwan.geo.enabled='1'
uci set smartwan.geo.cn_direct='1'
uci set smartwan.geo.cn_target='main'          # 国内：直连（走主表）
uci set smartwan.geo.cn_fallback_target='proxy' # 非国内：交给代理插件
uci commit smartwan
ubus call smartwan reconfigure
```

生成的 nft（等价片段）：

```nft
ip  daddr @cn_v4  counter return
ip  daddr != @cn_v4 counter return          # cn_fallback_target=proxy 且 proxy_mark=0x0：只放行，交给代理
```

### 6.2 国内走一条线、非国内走另一条线

```sh
uci set smartwan.geo.cn_direct='1'
uci set smartwan.geo.cn_target='wan1'          # 国内 → 电信
uci set smartwan.geo.cn_fallback_target='wan2' # 非国内 → 联通
uci commit smartwan && ubus call smartwan reconfigure
```

### 6.3 运营商线路优先

```sh
uci set smartwan.balance.mode='operator'
uci add_list smartwan.balance.operator_priority='telecom'
uci add_list smartwan.balance.operator_priority='unicom'
uci commit smartwan && ubus call smartwan reconfigure
```

语义：目标地址属于某运营商 → 优先该运营商线路；查不到 → 按 `weighted` 权重；
`operator_priority` 为空 = 四个运营商全参与。

> ⚠️ **`settings.mode='failover'` 时不生成 GEO 分流规则，也不做 operator 运营商优先
> —— `balance.mode='operator'` 在该模式下不生效**（failover 只做多线故障切换）。
> 想用运营商优先请保持 `settings.mode='router'`（默认）。

### 6.4 用模板 + 例外

内置规则是普通 `policy` 的语义（`match_geo` + `target`），所以「例外」只要写一条 priority 更小的策略：

```uci
config policy 'nas_always_wan2'
	option enabled '1'
	option priority '10'                 # 比内置的 50/60 更靠前
	option src_ip '192.168.1.50'
	option target 'wan2'
```

---

## 7. 与代理插件共存（OpenClash / Open-Box / sing-box / PassWall）

三者共存的关键：**谁都不去动别人的 mark 和表**。smartwan 只写自己的 `inet smartwan` 表、
自己的 mark 段（`settings.mark + i*0x1000`）和自己的路由表（`table_start + i`）。

> Open-Box（`/opt/open-box`，sing-box / mihomo 双内核）的专项事实、部署形态前提、三种推荐组合与
> DNS 模式交互见下一节 [§9](#9-与-open-box--sing-box--mihomo-共存)。

### 7.1 四个开关

| 字段 | 默认 | 作用 |
|---|---|---|
| `settings.respect_foreign_mark` | `0` | **共存姿态的总开关**。`0` = smartwan 先选线：nft 链优先级 `-190`（在 fw4 `-150` 与代理插件之前），**不看**外部 mark，也不生成 `meta mark != 0x0 return`；`1` = 代理优先：链优先级 `-145`（在代理之后），且包上已有非本插件 mark 时一律 `return`，不参与 smartwan 选线 |
| `settings.mode` | `router` | `failover` = 只做多线故障切换，不生成 GEO 分流/运营商调度（代理环境下最安全） |
| `settings.proxy_mark` | `0x0` | `target=proxy` 时打的 mark；`0x0` = 不打 mark，交给代理插件自己的规则匹配 |
| `settings.rule_priority` | `100` | `ip rule` 优先级基数（第 i 条线路 `priority = rule_priority + i`）。保持比代理插件（通常 1000+）小，才能让 smartwan 的选线优先 |

策略侧还有 `target='proxy'`：命中就「交出去」，不指定具体线路。

> `respect_foreign_mark=0` 时靠 **`ip rule` 优先级**（`rule_priority` 默认 100，代理插件通常 1000+）
> 保证「smartwan 先选线」；两种姿态都只改自己 mark 段内的包，不碰别人的表。

### 7.2 三种典型组合

**A. 代理管分流，smartwan 只管多线（最安全）**

```sh
uci set smartwan.settings.mode='failover'
uci set smartwan.settings.respect_foreign_mark='1'
uci commit smartwan && ubus call smartwan reconfigure
```

**B. smartwan 管「国内直连」，代理管「非国内」**

```sh
uci set smartwan.settings.mode='router'
uci set smartwan.geo.cn_direct='1'
uci set smartwan.geo.cn_target='main'
uci set smartwan.geo.cn_fallback_target='proxy'
uci commit smartwan && ubus call smartwan reconfigure
```

**C. 让代理自己决定，但给它一个专属 mark**

```sh
uci set smartwan.settings.proxy_mark='0x80000'   # 选一段不和 fw4/代理冲突的
uci commit smartwan && ubus call smartwan reconfigure
```

### 7.3 先审计再动手

```sh
smartwan audit            # = ubus call smartwan audit
```

返回 `{detected:[], conflicts:[], advice:[]}`：识别到的代理插件、mark 段冲突、hook 优先级建议、DNS 集合名冲突。
**只读**，不会修改任何外部表或代理插件配置。

### 7.4 排查「代理流量被误分流」

见 [`docs/troubleshooting.md`](docs/troubleshooting.md) 第 3 节。快速自检：

```sh
nft list chain inet smartwan pre | head -n 20
#   链优先级应为 -190（默认）或 -145（respect_foreign_mark=1）
#   respect_foreign_mark=1 时第 3 条才是 meta mark != 0x0 return
conntrack -L -m 0x10000 2>/dev/null | head        # 本插件 mark 的会话
smartwan audit
```

---

### 7.5 与 Open-Box / sing-box / mihomo 共存

[Open-Box](https://github.com/liandu2024/Open-Box) 是闭源一体化透明代理（sing-box / mihomo 双内核），
装在 `/opt/open-box`，服务 `openbox` + `openbox-panel`，CLI `open-box`，面板默认端口 `3036`（旧版 `2026`）。
它**不是**本插件的竞品，而是上下游关系：

```
终端 ──► Open-Box（决定「走代理还是直连」）──► smartwan（决定「走哪条 WAN」）──► fw4 masquerade ──► 出口
```

（通用代理插件共存开关见上一节；本节是 Open-Box 的专项事实与推荐组合。）

#### 部署形态前提（先看这条）

**smartwan 必须装在「拥有多个 WAN 直连出口」的那台设备上，并作为主路由/网关**：多线选路依赖
每线独立路由表 + `ip rule` + fw4 的 zone masquerade（按出口取源地址）。

| 形态 | smartwan 是否有意义 | 做法 |
|---|---|---|
| Open-Box 与 smartwan **同机**、Open-Box 作**主路由代理** | ✅ 有意义，上下游配合、不冲突 | 按 9.2 选一个组合，再 `smartwan audit` 确认无冲突 |
| Open-Box 作**旁路由**（终端网关直接指向旁路由） | ❌ 无意义：旁路由只看到一条上游 | 旁路由侧只保留 Open-Box；把 smartwan 从旁路由**卸载**，或至少设 `mode=failover`；多线回到主路由上用 smartwan |

#### 三种推荐组合

| 组合 | 配置 | 适用 | 代价 |
|---|---|---|---|
| **A（最稳）** 代理管分流、smartwan 只做多线 | `settings.mode='failover'` + `respect_foreign_mark='1'` + `geo.cn_direct='0'` | Open-Box 负责「代理/直连」判定，smartwan 只做故障切换 | 没有 GEO 分流、也没有运营商优先（`mode=failover` 下 `balance.mode=operator` 不生效，见 [§7](#7-分流模板)） |
| **B（默认）** smartwan 先选线 | `settings.mode='router'` + `respect_foreign_mark='0'`（默认） | 想让 smartwan 也参与分流（再按需开 `cn_direct`） | 依赖三条兜底：`reserved_marks`（默认含 `0x2024`）、`fakeip_cidr`（默认 `198.19.0.0/16`）、`ip rule` 自动避让 |
| **C** 只用多线、不装代理 | 不装 Open-Box / 其它代理插件，`geo.cn_direct='1'` 打国内直连 | 纯多线 + 国内直连分流 | 没有代理能力 |

组合 A：

```sh
uci set smartwan.settings.mode='failover'
uci set smartwan.settings.respect_foreign_mark='1'
uci set smartwan.geo.cn_direct='0'
uci commit smartwan && ubus call smartwan reconfigure
```

组合 B 的三条兜底（默认值；改过内核 mark / FakeIP 网段时要同步）：

```sh
uci show smartwan.settings.reserved_marks   # 代理内核保留 mark，默认 0x2024 —— 本插件绝不改写
uci show smartwan.settings.fakeip_cidr      # FakeIP 网段，默认 198.19.0.0/16 —— 不打 mark，交给代理 TUN
uci show smartwan.settings.rule_priority    # ip rule 基数，默认 100 —— 下发前自动避让已被占用的窗口
```

> 把内核 mark 从 `0x2024` 改成别的值（或用自编译内核）时，**必须**同步
> `uci add_list smartwan.settings.reserved_marks='0x新值'`，否则代理出站会被本插件重新劫持。

#### 验证

```sh
smartwan audit                                  # 检测 Open-Box / 内核表 / mark 冲突 / DNS 模式
nft list table inet smartwan | grep -n '0x2024' # 应看到 meta mark 0x2024 return（在链最前面）
ip rule | grep fwmark                           # 本插件规则（priority = rule_priority + i）
ss -ltn | grep 7853                             # Open-Box 的 DNS 入站仍在监听（不是本插件）
```

* `smartwan audit` 的 `detected[]` 应列出 Open-Box，`conflicts[]` 里不应出现 mark 段重叠。
* 本插件**不监听任何端口**（除 ubus 外没有网络服务），与 Open-Box 的
  `9095`（clash API）、`7853`（DNS 入站）、`7854`、`7891`（SOCKS）、面板 `3036`（旧 `2026`）不冲突。

#### DNS 模式（决定域名分流能不能用）

| Open-Box DNS 模式 | 本插件 `dst_domain`（dnsmasq nftset） |
|---|---|
| **dnsmasq 转发**（dnsmasq → `7853`） | ✅ 可靠：解析经过本机 dnsmasq，域名集合能收到元素 |
| **防火墙劫持**（nft `redirect` 到 53） | ❌ 只靠 dnsmasq 不可靠：dnsmasq 不在解析链路上，集合收不到元素 → **改用自建解析**（见下），或把 Open-Box 切成 dnsmasq 转发 |
| **关闭** | 取决于你的 DNS 拓扑，判断同上一行 |

**自建解析（默认开启，`settings.dns_mode='self'`）**：smartwan 不再依赖 dnsmasq 的 nftset，
自己向上游 DNS 解析策略域名，把**真实 IP** 写进 `d_<策略>_v4/_v6`：

```sh
uci show smartwan.settings.dns_mode      # self（默认）/ off / both / own
uci show smartwan.settings.dns_servers   # 上游，默认 223.5.5.5 / 119.29.29.29
uci show smartwan.settings.dns_refresh   # 重新解析周期，默认 300 秒
uci show smartwan.settings.dns_line      # 解析请求从哪条线路出去：auto（默认）/ none / 线路名

ubus call smartwan dns_status            # 每个域名解析到哪些 IP、集合写入了多少
ubus call smartwan dns_resolve           # 立刻重新解析一次
nft list set inet smartwan d_example_domain_v4   # 集合里到底有什么
```

* 解析请求会被 `out` 链最前面的守卫规则打上线路 mark 从指定线路出去，**绕开代理的 DNS 劫持**；
  只对 mark 为 0 的报文生效，代理的保留 mark（`0x2024` 等）绝不覆盖。
* `self` 模式下这些域名不再由 dnsmasq 写 nftset（否则集合里会混进 FakeIP）；`off` 回到老行为。
* 上游不可达时会退避（连续失败 2 次 → 120 秒不再尝试），解析失败的域名**沿用上次地址**，
  不会把集合清空。

#### 明确不做

不修改 / 接管 Open-Box 的 nft 表（`openbox` / `sing-box` / `mihomo`）、TUN 路由、DNS 配置、
面板与 `/opt/open-box` 数据目录；不参与「代理还是直连」的判定。
两者只通过**路由结果**耦合：Open-Box 出站套接字（mark `0x2024`）由 smartwan 按多线策略选 WAN，
其余直连流量由 smartwan 按线选路。

---

## 8. 快照 / 回滚

每次下发前 `txn.uc` 都会做：`nft -c -f` 预检 → 快照 → 应用 → 校验（`nft list table inet smartwan` +
`ip rule` 命中）→ 任一步失败**自动回滚**。

```sh
# 看快照列表（ts / reason / 大小）
smartwan snapshots                 # = ubus call smartwan snapshots

# 手工打一个快照（改大配置前的好习惯）
smartwan snapshot 'before-geo-change'

# 回滚到上一个快照（缺省 latest-1）
smartwan rollback

# 回滚到指定快照
smartwan snapshots | head
smartwan rollback 1765000000
```

* 快照目录：`/etc/smartwan/snapshots/<unixts>[-reason]/`，内含 `meta.json`、`smartwan.uci`、
  `dhcp.uci`、`ruleset.nft`、`applied.json`。
* 默认保留最近 10 个（`sw_snap_prune`），升级与卸载都**不会**删除该目录。
* `settings.auto_rollback='1'`（默认）时还有一层看门狗：应用后 60 秒内若「原本至少一条在线，
  现在全部掉线」→ 自动回滚到上一个快照。
* 回滚只恢复**本插件**的东西（`smartwan.uci` 副本 + 自有 nft 表 + 自有路由规则），不碰 fw4 / network / 代理插件；
  快照里的 `dhcp.uci` **只是诊断留档、不会整文件写回** `/etc/config/dhcp`，回滚后由 `dns.uc`
  重新生成 `smartwan_*` 的 `config ipset` 段。

---

### 2.0 安装

#### 先看包格式（这一步最容易踩坑）

**OpenWrt 25.12 起包管理器是 apk（产物 `*.apk`）；24.10 及更早是 opkg（产物 `*.ipk`）。**
CI 两个格式都会产出，按固件取对应的：

```sh
command -v apk  >/dev/null && echo 'apk / *.apk'    # 官方 25.12（USE_APK=y）
command -v opkg >/dev/null && echo 'opkg / *.ipk'   # 24.10- 以及关掉 USE_APK 的自制固件（如 Kwrt 25.12）
```

> 包格式取决于**构建配置 `CONFIG_USE_APK`**，不是版本号：Kwrt 等第三方 25.12 定制固件仍是 opkg。
> CI 用同一份 25.12.6 SDK 同时产出 `pkg-<arch>-apk` 与 `pkg-<arch>-ipk` 两种 artifact。

#### 安装（按固件选一种）

**25.12+（apk）**
```sh
apk info --print-arch                     # 例：x86_64 / aarch64_generic / mipsel_24kc
apk update
apk add --allow-untrusted ./smartwan-1.0.5-r1.<arch>.apk
apk add --allow-untrusted ./luci-app-smartwan-1.0.5-r1.all.apk
```

**24.10 及更早（opkg）**
```sh
opkg print-architecture                   # 例：x86_64 / aarch64_generic / mipsel_24kc
opkg install ./smartwan_1.0.5-1_<arch>.ipk
opkg install ./luci-app-smartwan_1.0.5-1_all.ipk
```

`smartwan` 含 C 程序（`smartwan-probe`、`smartwan-cidr`），是**架构相关包**；`luci-app-smartwan` 是 `all`。
依赖由包管理器自动解析；若 opkg 报 `unknown package 'conntrack'`，改用 `conntrack-tools` 后重装
（apk 下即 `apk add conntrack-tools`）。
⚠️ 装完必须把**所有成员接口放进同一个带 `masquerade` 的 firewall zone**，
否则「线路在线但不通」——详见 [`docs/deploy.md`](docs/deploy.md) 第 3 节。

装完 `postinst` 会：重启 `rpcd` → 启用并重启服务 → `ubus call smartwan reconfigure` →
**后台**跑一次 `/usr/sbin/smartwan-geo --quiet`（失败只记日志，不影响安装）。

#### 集成编译进固件

```sh
# OpenWrt 源码 / SDK 根目录
echo "src-link smartwan /path/to/Smartwan" >> feeds.conf.default     # 见 scripts/feeds.conf.smartwan
./scripts/feeds update -a
./scripts/feeds install smartwan luci-app-smartwan

make menuconfig
#   Network -> Routing and Redirection -> <*> smartwan
#   LuCI    -> 3. Applications        -> <*> luci-app-smartwan
#   建议：Network -> <*> dnsmasq-full  <*> conntrack-tools  <*> ip-full

make -j$(nproc) V=s
```

只编这两个包：

```sh
make package/smartwan/compile package/luci-app-smartwan/compile V=s
```

> `luci-app-smartwan/Makefile` 是**不依赖 luci feed `luci.mk` 的独立包**
> （本仓库不是 `feeds/luci/applications/` 下的子目录，`include ../../luci.mk` 会失败），
> 三件事（htdocs→`/www`、root→`/`、po→`.lmo`）在 install 段手工完成，
> 原因写在 Makefile 头部注释里。

#### 运行环境依赖一览

| 包 | 用途 |
|---|---|
| `ip`（`ip-full` 建议） | `ip route` / `ip rule` 下发与清理 |
| `nftables` | `inet smartwan` 表的原子替换 |
| `conntrack`（早期固件为 `conntrack-tools`） | 切线路时按 mark 清会话；**代理出站选路明细**用它把会话源地址反查成实际线路 |
| `ucode` + `ucode-mod-{fs,uci,ubus,uloop,log,socket,netaddr}` | 守护进程与模块 |
| `libubox` / `jshn` / `procd` | ubus 绑定、服务管理 |
| `curl` **或** `wget`（+ CA 证书，默认 `ca-bundle`） | GEO 数据拉取、检查更新（可选功能；离线导入则不需要） |
| `dnsmasq-full`（可选，推荐） | 域名分流 `nftset` |
| `luci-base` | LuCI 界面 |

> 装完包会自动跑一次依赖自检（`ubus call smartwan deps_status`）。缺项可在
> 「网络 → 多线管理 → 多线概览」的「运行依赖」里一键安装，等价命令
> `smartwan-deps --install`。
>
> **注意自举**：`opkg`/`apk` 自己要用下载器拉包，所以本机连 `curl`/`wget` 都没有时
> 无法自动装回下载工具（会明确提示手动安装）。这也是唯一需要手工介入的依赖场景。

---

## 9. 常用命令速查

### 9.1 服务与重下发

```sh
/etc/init.d/smartwan start | stop | restart | reload | status | enable | disable
ubus call smartwan reconfigure        # 重读 uci 并全量重下发（= init.d reload）
nft -c -f /var/run/smartwan/ruleset.nft   # 干跑校验当前生成的规则
```

### 9.2 状态与操作

```sh
ubus call smartwan status                     # 全量运行态（线路/健康/运营商/下发代次）
ubus call smartwan interfaces                 # uci 定义 + 运行态
ubus call smartwan probe '{"interface":"wan2"}'    # 单次探测明细
ubus call smartwan switch '{"interface":"wan2"}'   # 临时只走某条线（重启/reconfigure 后失效）
ubus call smartwan flush '{"interface":"wan2"}'    # 按 mark 清该线路会话
smartwan status | iface | switch | flush | apply | log     # CLI 等价命令
```

### 9.3 版本 / 在线更新 / 依赖

```sh
ubus call smartwan version                    # 当前版本 + 运行状态 + GEO 就绪 + 有无更新
ubus call smartwan deps_status                # 9 项依赖的健康度（ok / missing[]）
ubus call smartwan deps_install               # 后台一键安装缺失依赖（写 deps-install.json）
ubus call smartwan update_check               # 后台查 GitHub 最新 Release
ubus call smartwan update_status              # 更新过程状态（写 update.json）
ubus call smartwan update_do                  # 一键安装更新（校验 SHA256 后重装并重下发）

smartwan-update --check                       # 命令行等价：检查更新
smartwan-update --install                     # 命令行等价：安装更新
smartwan-deps --install                       # 命令行等价：装齐依赖
cat /usr/share/smartwan/VERSION               # 本机版本（打包时生成，如 1.0.6-r1）
```

> GEO 数据未就绪时 `settings.enabled` 会被下发层拒绝（`reconfigure` 返回 `ok:false` 且数据面清空）。
> 此时先去「GEO 库」页点「立即更新」，或命令行 `smartwan geo update`；数据到位后会自动重下发，
> 升级前处于启用状态的还会自动恢复启用。

### 9.4 GEO

```sh
smartwan geo status            # = ubus call smartwan geo_status
smartwan geo update            # = ubus call smartwan geo_update（联网拉取）
/usr/sbin/smartwan-geo --force    # 强制更新
smartwan geo reload            # = ubus call smartwan geo_reload（数据已更新，重下发）
/usr/sbin/smartwan-geo --dry-run      # 只看会做什么（列各集合元素数，不落盘）
nft list set inet smartwan cn_v4 | head
nft list set inet smartwan isp_telecom_v4 | head

# 直接查库（.nft 元素文件可以当 --db 用）
/usr/sbin/smartwan-cidr check --family 4 --db /usr/share/smartwan/data/cn_v4.nft --ip 223.5.5.5
/usr/sbin/smartwan-cidr match --ip 223.5.5.5 \
  --db /usr/share/smartwan/data/telecom_v4.nft --db /usr/share/smartwan/data/unicom_v4.nft \
  --db /usr/share/smartwan/data/mobile_v4.nft --db /usr/share/smartwan/data/cernet_v4.nft
#   check：1=命中 0=未命中；match：输出首个命中的 --db 序号（0=telecom），-1=都不命中
```

### 9.5 代理兼容审计 / 诊断 / 快照

```sh
smartwan audit                 # 代理插件检测 + mark 冲突 + 建议（只读；含 Open-Box 专项）
smartwan diag                  # 诊断文本（nft/ip rule/route/conntrack/日志尾/GEO/快照）
smartwan snapshots             # 快照列表
smartwan snapshot 'reason'     # 打快照
smartwan rollback [ts]         # 回滚（缺省 latest-1）

# Open-Box / sing-box / mihomo 共存的四条核查（见 §9.3）
nft list table inet smartwan | grep -n '0x2024'   # 保留 mark 的 return 在最前面
ip rule | grep fwmark                            # 本插件 fwmark 规则
ss -ltn | grep 7853                              # Open-Box 的 DNS 入站（不是本插件）
uci show smartwan.settings.reserved_marks        # 内核 mark list（默认 0x2024）
```

订阅出口：

```sh
ubus call smartwan openbox_status                # 订阅 / 地址数 / 最近读取 / 错误
ubus call smartwan openbox_sync                  # 立即读一次 Open-Box 运行配置
logread -e smartwan | grep -i openbox | tail -n 20
uci show smartwan | grep -A4 "openbox\|subscription"   # 读取设置 / 每个订阅的出口覆盖
```

### 9.6 数据面排查

```sh
nft list table inet smartwan                  # 表/链/规则/计数器/集合
nft list chain inet smartwan pre              # 兼容保护 + 策略 + 默认分支
nft list chain inet smartwan sched            # 负载/故障切换的 mark 映射（增量刷新）
ip rule show | grep fwmark
ip -6 rule show | grep fwmark
ip route show table 100                       # table_start + i
conntrack -L -m 0x10000                       # 本插件 mark 的会话
logread -e smartwan | tail -n 100
```

### 9.7 仓库侧（开发机）

```sh
# host 端 GEO 离线往返测试（不需要 SDK、不联网）
gcc -Wall -Wextra -Werror -std=c99 -O2 smartwan/src/smartwan-cidr.c -o /tmp/smartwan-cidr
sh scripts/geo-fixture-test.sh

# 静态一致性检查（字段/函数/ubus/JSON/打包路径）
python tools/consistency_check.py -v

# YAML 校验
python -c "import yaml;yaml.safe_load(open('.github/workflows/build.yml',encoding='utf-8'))"
```

---

## 10. 已知限制

| 限制 | 说明 / 变通 |
|---|---|
| **不做 NAT / 端口映射** | 成员接口必须同属一个带 `masquerade` 的 fw4 zone；端口映射仍写在 fw4 里 |
| **不做 QoS / 流控** | `smartwan-qos`（tc + cake）仍留待后续版本 |
| **不做时间计划策略** | `policy.schedule` 字段预留、读取时忽略 |
| **不做会话数均衡** | nftables 无法原生表达「按会话数加权」，用 `weighted` 随机分配近似 |
| **最多 16 条线路** | mark 空间（`mark + i*0x1000`）与表号空间决定的硬限制，i = 0..15 |
| **GEO 数据要联网或手工导入** | 在线拉取需 `curl`/`wget` + CA；离线环境见第 6.3 节 |
| **运营商识别不准 / 识别不到** | IPv4 线路改成走本线路访问 `https://myip.ipip.net/json` 实测（失败才回落 GEO 库），IPv6 线路仍靠 GEO 库；两条路都没结果时 `interface.operator` 手填覆盖。排查见 [`docs/troubleshooting.md`](docs/troubleshooting.md) 第 1 节 |
| **域名分流需 `dnsmasq-full`** | 非 full 版本降级为提示；客户端用 DoH/DoT 或直连 IP 时不生效 |
| **不做多拨聚合** | 多拨属于 network/mwan 层，smartwan 只消费已拨通的接口 |
| **线路在中间插入会重排 mark/表号** | 索引 = uci 顺序；`reconfigure` 全量重下发，允许短暂重排 |
| **单点写锁** | `/var/run/smartwan/lock` 串行化全部下发，极端并发下表现为排队而非并行 |
| **不接管 DNS 劫持/透明代理** | 只提供 `dst_domain → nft set` 与 `target=proxy`，不做透明代理分流 |
| **订阅出口只读 Open-Box 运行配置** | 只包含已启用订阅生成的节点；停用订阅 / 尚未部署过的订阅不会出现。域名类服务器在 `dns.mode=off` 时无法生成按目标 IP 的选路规则 |

---

## 11. 开发与 CI

### 11.1 本地开发

* 目标平台只有 OpenWrt 25.12（fw4/nftables）；不要在 iptables 系统上"凑合测"。
* 改了 `.uc` 可以只 `scp` 到 `/usr/share/smartwan/` 后 `ubus call smartwan reconfigure` 热验证；
  改了 `src/*.c` 必须重新交叉编译。
* ucode 模块之间只通过**全局函数**协作（`include()` 方式），函数签名是契约
  （design.md 6.3 / design-v2 第 4 节），改签名要同步改调用方与文档。
* 调试开关：`logger -t smartwan` 与 `/usr/sbin/smartwan log`；下发产物落在
  `/var/run/smartwan/ruleset.nft`，可以 `nft -c -f` 干跑校验。
* GEO 相关改动先用 host 端离线测试：`sh scripts/geo-fixture-test.sh`（不联网、不需要 SDK）。
* 改任何契约点（uci 字段、ubus 方法、nft 生成、安装权限、默认值、文档口径）后先跑：

  ```sh
  python tools/verify_all.py                 # 7 项静态验证（含契约回归）
  python -m unittest discover -s tests -v    # 125 条契约回归（只读源码，不需要 OpenWrt）
  ```

  这两条能在**没有设备、没有 CI**的情况下抓出「语法合法但运行时会静默失效」的改动
  （例如 uloop.timer 少传 callback、hotplug 装成 0644、域名集合未声明、ubus 方法漏注册）。

本地交叉编译（不用整棵源码树也行）：

```sh
./scripts/feeds install smartwan luci-app-smartwan
make package/smartwan/{clean,compile} V=s
make package/luci-app-smartwan/{clean,compile} V=s
```

### 11.2 CI（`.github/workflows/build.yml`）

四个 job，**两阶段**构建：

```
build-primary（x86_64/ipk，探针，单跑）
      │ 绿了才继续
      ▼
build-rest（其余 5 个组合，矩阵并行）
      │                    cidr-unit（与构建无关，可并行）
      ▼                          │
smoke（QEMU，needs: [build-primary, build-rest]，if: !cancelled()）
      │
      ▼（仅推 v* tag 时）
release（汇总 6 个包 + SHA256SUMS，创建 GitHub Release）
```

**为什么要两阶段**：6 个组合同时开跑时，一个**共同**错误会一次烧掉 6 份 20 分钟
runner 时间，而且 6 条红叉会把真正的原因埋掉。实测踩过一次：产物校验假定 `.apk`
是 gzip tar，结果 6 个组合全红，真实原因得翻 40MB 日志才看得出来。现在第一个组合
就是探针，日志最短、最好读；它红就直接停，省掉另外 5 个组合的空跑。

**job 1 `build-primary`（探针：`x86_64` + `ipk`）**

配置全部走 job 级 `env`（`ARCH`/`TARGET`/`SUBTARGET`/`FMT`），流水线本体是
`sh scripts/ci-build.sh`（两个 build job 共用同一份，**不得各抄一份**，
`tests/test_ci_and_packaging.py` 有测试断言两个 job 的 steps 逐字相同）：

1. `scripts/ci-build.sh` 从 `downloads.openwrt.org/releases/<ver>/targets/<target>/<subtarget>/sha256sums`
   **解析**出真实的 SDK 文件名（文件名里带 gcc/libc 版本，硬编码不可靠）并做 sha256 校验；
   命中 `actions/cache` 的 `sdk-cache/` 就复用，省掉 ~250MB×N 的重复下载；
2. `echo "src-link smartwan $GITHUB_WORKSPACE" >> feeds.conf.default` →
   `./scripts/feeds update -a && ./scripts/feeds install smartwan luci-app-smartwan`；
3. `make defconfig`（并关掉 `CONFIG_ALL_KMODS`，否则顺带编译整套内核模块）；
   `FMT=ipk` 时关掉 `CONFIG_USE_APK` 走 opkg 路径；
4. `make package/smartwan/compile package/luci-app-smartwan/compile V=s`；
5. `sh scripts/ci-verify-pkg.sh` 核对产物（见下）；
6. 上传 `sdk/bin/packages/**` 下的 `*.apk` 与 `*.ipk` 为 artifact `pkg-<arch>-<fmt>`。

**产物核对**（`scripts/ci_verify_pkg.py`，纯标准库、可在本机真跑）：

| 判据 | 说明 |
|---|---|
| 包存在 + 体积 + 魔数 | 体积 < 50KB 判失败（`smartwand` 单文件就 200KB+） |
| **格式与请求一致** | `FMT=ipk` 就必须有 `.ipk` —— 专抓「ipk 的 job 实际产出 apk」这类假产物 |
| **ipk 文件级断言** | 必需文件必须在包内 |
| 加分项 | 暂存目录/构建目录若还在就顺带核对；不在只 notice |

两种封装的实际形状（都是踩出来的）：

* `.apk` = apk-tools v3 的 **ADB 二进制封装**（首 4 字节 `41 44 42 64` = `"ADBd"`）。
  实测下载官方 25.12.6 的包做字节分析：**全文没有任何明文路径**，载荷块压缩/加密，
  tar 类工具一律列不出内容 → apk 的内容只能靠 `smoke` job 的 QEMU 安装做端到端验证。
* `.ipk` = **gzip 外层 tar**（`scripts/ipkg-build` 原文：`tar -cf - ./debian-binary
  ./data.tar.gz ./control.tar.gz | gzip -n - > x.ipk`），25.12 已从传统 `ar` 改成 tar 外层；
  `data.tar.gz` 才是文件树 → 可以 `tarfile` 逐层解开做文件级断言。
  传统 `ar + data.tar.gz` 也兼容。
* 打包暂存目录（`apk mkpkg --files` 指向的 `ipkg-*/smartwan`）与 `PKG_BUILD_DIR`
  都会在 `make package/…/compile` 结束时被清掉，**不能当判据**。

> 这个校验器有 8 条**真跑**的单元测试（`tests/test_ci_verify_pkg.py`）：
> 用构造出来的假 ipk（25.12 封装 / 传统 ar 封装）、假 ADB 包，覆盖
> 「完整包通过」「缺文件失败」「格式不符失败」「体积过小失败」等。
> 其中一条直接抓出过真 bug：tar 条目是 `usr/sbin/smartwand`，
> 而必需文件清单写的是 `/usr/sbin/smartwand`，不归一就永远匹配不上。

**job 2 `build-rest`（`needs: build-primary`，其余 5 个组合）**

| arch | target/subtarget | fmt |
|---|---|---|
| `x86_64` | `x86/64` | `apk` |
| `aarch64_generic` | `armsr/armv8` | `apk` / `ipk` |
| `mipsel_24kc` | `ramips/mt7621` | `apk` / `ipk` |

（`x86_64/ipk` 已由探针产出，矩阵里不重复编。`fail-fast: false`：一个架构红了不影响同批其它架构把结果跑完。）

**job 3 `cidr-unit`（v2 新增，ubuntu-latest，不碰 SDK）** —— 守住 GEO 数据链路：

1. `gcc -Wall -Wextra -Werror -std=c99 -O2 smartwan/src/smartwan-cidr.c -o /tmp/smartwan-cidr`
   （比目标机构建更严格，能提前发现隐式声明/C99 兼容问题）；
2. `sh scripts/geo-fixture-test.sh`（`SMARTWAN_CIDR=/tmp/smartwan-cidr`），6 组用例：
   `1/6` merge 去重+聚合（已知样本比对行数与关键 CIDR）、`2/6` check 命中/未命中、
   `3/6` `--emit-nft` 行格式与每行 2000 元素上限、`4/6` `--stats`、
   `5/6` `tests/fixtures/*.txt` 幂等往返、`6/6` **`smartwan-geo` 链路**
   （用 `SMARTWAN_GEO_SOURCES` 喂本地 fixture 文件源：`--dry-run` 摘要 + 真实落盘校验
   `sets.json` 与 `*.nft` 格式，不联网、不改本机 uci）。
   **全程离线**；fixtures 或 `smartwan-geo` 缺失时对应用例按约定跳过，整体仍返回 0。

**job 4 `smoke`（仅 x86_64，`needs: [build-primary, build-rest]`，`if: !cancelled()`）**
—— 验证产物**真的能装、能跑**：

1. 用 `actions/download-artifact` 的 `pattern: pkg-x86_64-*` 一次拿齐 x86_64 的 apk 与 ipk；
2. 下载并 sha256 校验 `openwrt-25.12.6-x86-64-generic-ext4-combined.img.gz`；
3. `losetup -Pf` 挂出 ext4 根分区，把包、`scripts/smoke.sh` 和一个
   **guest 首启脚本**注入 `/root/ci/`，并让 `/etc/rc.local` 在 boot 末尾执行它；
4. `qemu-system-x86_64` 启动（有 `/dev/kvm` 就 `-enable-kvm`，否则 TCG；`-nic user` 提供
   出网以便拉依赖）；
5. guest 内：等网络 → `apk update`/`opkg update` → 安装本地包 → 用 `uci` 把
   `wan1`(→`wan`) 打开、`wan2` 关掉、`track_method` 换成 `tcp`（slirp 下 ICMP 不稳）
   → `reconfigure` → 执行 `scripts/smoke.sh` → 把退出码写进 `/root/ci/result.txt` → `poweroff -f`；
6. host 侧把镜像挂回来（`ro,noload`）读 `result.txt` 与 `guest.log`，非 0 则 job 失败；
   日志作为 `smoke-logs` artifact 上传。

`smoke` 这一步**验证的是**：包的依赖可解析且能装上（25.12 用 `apk add --allow-untrusted`，
24.10 用 `opkg install`，脚本按 guest 上实际存在的包管理器自动选）、`smartwand` 能被 procd 拉起并响应
`ubus call smartwan status`、nft 表 `inet smartwan` 能下发、`ip rule` 里有 fwmark 规则、
`smartwan-probe` 能真实发包。它**不验证**：真实双线业务体验、跨运营商切换、GEO 在线拉取、
长时间稳定性（这些需要真机，见 [`docs/deploy.md`](docs/deploy.md) 第 8 节的上线检查清单）。

> 选择"注入 + rc.local 首启跑"而不是 SSH/expect：官方镜像 root 空密码且没有预置
> authorized_keys，靠控制台喂命令既慢又脆；把脚本塞进镜像让 guest 自己跑完再 poweroff，
> 全程只有退出码一个判据，稳定得多。

**job 5 `release`（仅推 `v*` tag 时，`needs: [build-primary, build-rest, smoke]`）**
—— 把 6 个包发成 GitHub Release：

1. `actions/download-artifact` 以 `pattern: pkg-*` 拉全部 artifact；
2. 摊平成 `dist/`（`luci-app-smartwan` 是 all 包，每个架构各有一份，只留一份）；
3. 生成 `SHA256SUMS.txt` 一并作为资产上传；
4. `softprops/action-gh-release@v2` 创建 Release，`generate_release_notes: true`；
   tag 名里带 `-rc` / `-beta` / `-alpha` / `-pre` 时当 **prerelease**。
   （**不能**用「含 `-`」判断：本仓库版本约定是 `v1.0.5-r1`，永远带 `-rN`，
   那样会把所有正式版都标成预发布。）

设计取舍：

* **push 到 main 不发 Release**，只产 artifact（7 天后过期）——否则每次提交都是一个
  「版本」，tag 就失去意义；
* **三个 job 必须全绿才发**：宁可没有 Release，也不要发一个没被 build/smoke 验过的包；
* workflow 顶层 `permissions: contents: read`，只有这个 job 提权到 `contents: write`。

发布操作：`git tag v1.0.5-r1 && git push origin v1.0.5-r1`（本仓库无 git 环境时，
可用 GitHub 网页 "Create a new release" 直接打 tag，效果相同）。

---

## 12. 文档

| 文档 | 内容 |
|---|---|
| [`docs/design.md`](docs/design.md) | v1 开发契约：命名常量、uci 模型、nftables 结构、进程与 ubus 接口、CI |
| [`docs/design-v2.md`](docs/design-v2.md) | v2 增量契约（**权威**）：17 项需求映射、GEO/sched/兼容保护、新字段、新二进制、打包与生命周期 |
| [`docs/config-reference.md`](docs/config-reference.md) | 五个配置段（settings/interface/balance/policy/geo）的逐字段参考表 + 完整示例 |
| [`docs/deploy.md`](docs/deploy.md) | 安装、fw4 zone 与 masquerade、PPPoE / IPv6、GEO 首次更新与离线导入、与代理插件的部署顺序、升级/卸载核对清单 |
| [`docs/troubleshooting.md`](docs/troubleshooting.md) | 运营商识别不到、GEO 拉取失败/数据为空、代理流量被误分流、切换断流、回滚恢复、卸载残留核对 |

---

## 13. 许可

**GPL-2.0-or-later**：完整文本见仓库根目录 [LICENSE](LICENSE)（随包安装到 `/usr/share/doc/smartwan/LICENSE`）；`smartwan/Makefile` 与 `luci-app-smartwan/Makefile` 的 `PKG_LICENSE` 均声明 `GPL-2.0`。

两个 C 工具（`smartwan-probe`、`smartwan-cidr`）、ucode 引擎、LuCI 页面与文档均由本项目原创，无第三方代码拷贝；GEO 数据来自上游公开数据源（`gaoyifan/china-operator-ip`、APNIC delegated stats），遵循其各自许可，本仓库不内置数据文件。

---

## 附录 A：17 项需求 → 实现位置 → 验证方式

与 [`docs/design-v2.md` 第 1 节](docs/design-v2.md)逐条对应（路径都是仓库内相对路径，命令都在目标机上可执行）。

| # | 需求 | 实现位置 | 验证方式 |
|---|---|---|---|
| 1 | 多 WAN 接口管理 | `smartwan/files/etc/config/smartwan`（`config interface`）、`smartwan/files/usr/share/smartwan/model.uc`、`luci-app-smartwan/htdocs/luci-static/resources/view/smartwan/interfaces.js` | `ubus call smartwan interfaces`；LuCI「网络 → 多线管理 → 线路」（v2 增加「从 network 导入未纳管接口」） |
| 2 | WAN 运营商自动识别 | `smartwan/files/usr/share/smartwan/geo.uc`（`sw_geo_operator`，最长前缀匹配）→ `model.uc` 派生 `operator` | `ubus call smartwan status \| jsonfilter -e '@.ifaces'` 看各线路 `operator`；单 IP 核查 `/usr/sbin/smartwan-cidr match --ip 223.5.5.5 --db /usr/share/smartwan/data/telecom_v4.nft --db /usr/share/smartwan/data/unicom_v4.nft`；手填覆盖 `uci set smartwan.wan1.operator='telecom'` |
| 3 | 国内 IPv4/IPv6 地址识别 | `nft.uc` 声明的 `cn_v4`/`cn_v6`（`flags interval; auto-merge`）+ `smartwan-geo` 生成的 `/usr/share/smartwan/data/cn_v4.nft`、`cn_v6.nft` | `nft list set inet smartwan cn_v4 \| head`；`ubus call smartwan geo_status` |
| 4 | 电信/联通/移动/教育网 CIDR 库 | `geo.uc` + `config geo` 的 `list source`（`gaoyifan/china-operator-ip@ip-lists` 的 46 合并文件），集合 `isp_telecom_*`/`isp_unicom_*`/`isp_mobile_*`/`isp_cernet_*` | `uci show smartwan.geo`；`nft list set inet smartwan isp_telecom_v4 \| head` |
| 5 | 多数据源自动合并 | `smartwan/files/usr/sbin/smartwan-geo`（拉取多源 → 全部成功才原子替换）→ `smartwan/src/smartwan-cidr.c`（C：`merge` 校验/去重/聚合 + `emit-nft`）→ `ubus call smartwan geo_reload` 重下发 | `smartwan geo update`（或 `ubus call smartwan geo_update`）；CI 离线回归 `sh scripts/geo-fixture-test.sh`（job `cidr-unit`，含 `6/6` geo 链路用例） |
| 6 | 国内直连智能分流 | `config geo` 的 `cn_direct=1` → `model.uc` 合成两条内置策略（`geo_cn`：`match_geo=cn → cn_target`，priority 50；`geo_not_cn`：`match_geo=not_cn → cn_fallback_target`，priority 60），由 `nft.uc` 生成（目标解析为 `balance` 的那条不单独生成——默认调度已覆盖）；`luci-app-smartwan/htdocs/luci-static/resources/view/smartwan/split.js` | `uci set smartwan.geo.cn_direct='1'` 后 `ubus call smartwan reconfigure`；`nft list chain inet smartwan pre \| grep -n 'daddr @cn_v4'`（规则注释为 `sw_p_geo_cn`） |
| 7 | 设备/网段/IP/端口/协议/域名策略 | `config policy`（含 v2 新增 `src_iface`、`match_geo`）、`nft.uc`、`policies.js` | `uci show smartwan \| grep -c '=policy'`；`nft -j list table inet smartwan \| jsonfilter -e '@.nftables[*].rule.comment'` |
| 8 | 多 WAN 负载均衡 | `config balance`（`weighted`/`failover`/`hash`）+ `nft.uc` 的 `numgen random mod N map {精确数值键}`（N=Σweight） | `uci show smartwan.balance`；`nft list chain inet smartwan sched \| grep numgen`；`ubus call smartwan status`（看 `scheduled`/`weight`） |
| 9 | 指定运营商线路优先 | `config balance` 的 `mode='operator'` + `operator_priority`；`nft.uc`：目标命中 `@isp_<运营商>_v4/_v6` → 该运营商线路（多线按权重），零命中回落 `weighted` | `uci set smartwan.balance.mode='operator'` + `ubus call smartwan reconfigure`；`nft list chain inet smartwan sched \| grep isp_telecom_v4` |
| 10 | WAN 健康检测 | `smartwan/src/smartwan-probe.c`（icmp/tcp/dns）、`health.uc`（延迟/丢包打分） | `ubus call smartwan status \| jsonfilter -e '@.ifaces.*.latency'`；`smartwan-probe -4 -i wan -m 0x10000 -c 3 -t 2 1.1.1.1 -J` |
| 11 | 故障自动切换 | `health.uc` 状态机 + `nft.uc` 的 `sched` 链增量刷新 | `nft list chain inet smartwan sched`；`logread -e smartwan \| tail` |
| 12 | IPv4/IPv6 双栈 | `route.uc`（同一 mark/表号的 v4+v6 默认路由与 `ip -6 rule`）、`inet` 表 | `ip -6 rule show \| grep fwmark`；`ip -6 route show table 100` |
| 13 | DNS 动态解析 + 地址集合维护 | `dns.uc` 维护 `/etc/config/dhcp` 中的 `smartwan_*` `config ipset` 段（dnsmasq init 生成 `--nftset=…`）+ 域名集合 `d_*` + 集合 TTL/容量维护 | `uci show dhcp \| grep smartwan_`；`nft list set inet smartwan d_p1_v4`；`logread -e dnsmasq \| tail` |
| 14 | 与 OpenClash/Open-Box/sing-box/PassWall 兼容 | `settings.respect_foreign_mark`（默认 `0`：smartwan 先选线、链优先级 `-190`、不看外部 mark；设 `1`：代理优先、链优先级 `-145`、对已有外部 mark 的包 `return`）+ `settings.reserved_marks`（默认 `0x2024` 绝不改写）+ `settings.fakeip_cidr`（默认 `198.19.0.0/16` 不打 mark）+ `target=proxy`（不干预/打 `proxy_mark`）+ `settings.mode=failover` + `proxy.uc`（`sw_proxy_audit`） | `ubus call smartwan audit`（或 `smartwan audit`）；`nft list table inet smartwan \| grep -n '0x2024'`（保留 mark 的 `return`）；`nft list chain inet smartwan pre` 看链优先级 `-190`/`-145`，`respect_foreign_mark=1` 时第 3 条才是 `meta mark != 0x0 return` |
| 15 | 完整 LuCI | `luci-app-smartwan/htdocs/luci-static/resources/view/smartwan/{overview,interfaces,balance,policies,domains,log,geo,split,proxy,tools}.js` | `ls /www/luci-static/resources/view/smartwan/`（10 个页面）；LuCI 菜单「网络 → 多线管理」8 项（线路/负载均衡/策略路由/域名分流/运行日志/GEO 库/分流模板/代理兼容）+「状态」3 项（多线概览/多线日志/多线工具） |
| 16 | 持久化/事务更新/日志/诊断/回滚 | `txn.uc`：`nft -c -f` 预检 → `snapshot.uc` 快照 → 应用 → 校验 → 失败自动回滚；日志环形缓冲；`diag.uc` 打包诊断；快照目录 `/etc/smartwan/snapshots/` | `ubus call smartwan snapshots`；`ubus call smartwan diag`；`smartwan rollback`；`nft -c -f /var/run/smartwan/ruleset.nft`（干跑校验） |
| 17 | 安装/升级/卸载不破坏原有网络与代理 | `smartwan/Makefile` 的 `postinst`/`postrm`：只动自有 `inet smartwan` 表、自有 mark/表号、`/etc/config/dhcp` 的 `smartwan_*` ipset 段；**绝不**改 `inet fw4`、`/etc/config/network`、代理插件文件 | `opkg remove smartwan` 后：`nft list tables \| grep -c smartwan` 应为 0、`ip rule show` 无本插件规则、`uci show dhcp \| grep smartwan_` 为空；详见 [`docs/troubleshooting.md`](docs/troubleshooting.md) 第 6 节 |

## 附录 B. 目录结构

```
Smartwan/
├── smartwan/                            # 核心包（架构相关）
│   ├── Makefile                         # 交叉编译 src/*.c + 安装 files/（含 v2 新文件与空目录）
│   ├── src/
│   │   ├── smartwan-probe.c             # C 探测器（ICMP/TCP/DNS，SO_MARK/BINDTODEVICE）
│   │   └── smartwan-cidr.c              # C GEO 工具（merge/check/--emit-nft/--stats）
│   └── files/
│       ├── etc/config/smartwan          # uci 默认配置（conffile，含 config geo 段）
│       ├── etc/init.d/smartwan          # procd（respawn / reload→reconfigure）
│       ├── etc/hotplug.d/iface/90-smartwan
│       ├── etc/uci-defaults/99-smartwan
│       ├── usr/sbin/smartwand           # ucode 守护进程（ubus 对象 smartwan）
│       ├── usr/sbin/smartwan            # shell CLI（status/iface/switch/flush/geo/snapshot/diag…）
│       ├── usr/sbin/smartwan-geo        # POSIX sh：多源拉取 → 合并 → 原子替换 → geo_reload
│       └── usr/share/smartwan/
│           ├── common.uc                # 日志 / JSON / 校验 / 工具
│           ├── model.uc                 # uci → 模型（含 mark/table/operator 派生）
│           ├── geo.uc                   # GEO 状态 / 运营商识别 / 集合 include 与分流规则
│           ├── route.uc                 # ip route / ip rule / conntrack
│           ├── nft.uc                   # nft 规则生成与下发（含 sched 链）
│           ├── dns.uc                   # 维护 dhcp 的 smartwan_* ipset 段（dnsmasq nftset 通道）
│           ├── health.uc                # 探测状态机
│           ├── snapshot.uc              # 快照（/etc/smartwan/snapshots/）
│           ├── txn.uc                   # 事务：预检 → 快照 → 应用 → 校验 → 回滚
│           ├── proxy.uc                 # 代理插件审计（只读）
│           └── diag.uc                  # 诊断文本
├── luci-app-smartwan/                   # LuCI 前端（all）
│   ├── Makefile                         # 独立包模板（不依赖 luci.mk，见注释）
│   ├── htdocs/luci-static/resources/view/smartwan/
│   │   ├── overview.js interfaces.js balance.js policies.js domains.js log.js
│   │   ├── geo.js split.js proxy.js tools.js
│   │   └── smartwan.css
│   ├── root/usr/share/luci/menu.d/luci-app-smartwan.json
│   ├── root/usr/share/rpcd/acl.d/luci-app-smartwan.json
│   └── po/{templates/smartwan.pot,zh-cn/smartwan.po}
├── .github/workflows/build.yml          # 两阶段矩阵编译 + cidr-unit 离线单测 + QEMU 冒烟
├── scripts/
│   ├── smoke.sh                         # 目标机冒烟测试（POSIX sh）
│   ├── geo-fixture-test.sh              # host 端 GEO 离线往返测试（POSIX sh，不联网）
│   ├── ci-build.sh                      # CI 构建流水线（两个 build job 共用一份）
│   ├── ci_verify_pkg.py                 # CI 产物核对（.ipk 做文件级断言；不绑封装格式）
│   └── feeds.conf.smartwan              # 本地 feed 挂载示例
├── tests/
│   └── fixtures/*.txt                   # GEO 离线小样本（供 geo-fixture-test.sh 使用）
├── tools/
│   └── consistency_check.py             # 静态一致性检查（字段/函数/ubus/JSON/打包路径）
├── docs/
│   ├── design.md                        # v1 开发契约（字段/数据面/接口）
│   ├── design-v2.md                     # v2 增量契约（权威，冲突以它为准）
│   ├── config-reference.md              # 逐字段参考表
│   ├── deploy.md                        # 部署、zone、GEO 导入、代理共存、升级/卸载核对
│   └── troubleshooting.md               # 常见故障：运营商识别/GEO/误分流/断流/回滚/残留
└── README.md
```

运行期文件：

```
/etc/config/smartwan                         # 唯一配置（conffile）
/etc/smartwan/snapshots/<unixts>/            # 事务快照（升级/卸载保留）
/usr/share/smartwan/data/<set>_v4.nft        # GEO 元素文件（ruleset include；每行 ≤ 2000 元素）
/usr/share/smartwan/data/sets.json           # GEO 集合元数据（条数/字节/更新时间，geo_status 读它）
/usr/sbin/{smartwand,smartwan,smartwan-probe,smartwan-cidr,smartwan-geo}
/var/run/smartwan/{status.json,applied.json,ruleset.nft,lock}
/etc/config/dhcp 里的 smartwan_* config ipset 段   # 域名分流声明（dnsmasq init 据此生成 --nftset）
```

---
