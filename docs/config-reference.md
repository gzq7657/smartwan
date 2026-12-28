# smartwan 配置字段参考

> 本文是 [`docs/design.md`](design.md) 第 3 节（uci 配置模型）与
> [`docs/design-v2.md`](design-v2.md) 第 2 节（v2 新增字段）的**逐字段复述**，用于日常查阅。
> **冲突时以 `design-v2.md` 为准**；改字段请先改它（v2 未覆盖的部分以 `design.md` 为准）。
>
> * 唯一配置源：`/etc/config/smartwan`
> * 五段结构：`config settings` / `config interface` / `config balance` / `config policy` / `config geo`
> * 所有字段类型是 **uci 层的字符串**，下表里的“类型”指语义类型（bool 取 `0`/`1`，
>   hex 取 `0x` 前缀字符串）。改动后执行 `ubus call smartwan reconfigure` 或
>   `/etc/init.d/smartwan reload` 生效。
> * 非法值（坏 CIDR / 坏 MAC / 坏域名 / 端口越界）不会中断下发：生成器记一条
>   `logger -t smartwan` 告警并**跳过**该字段或该条策略，绝不生成半截规则（见 design.md 4.1）。

---

## 1. `config settings 'settings'`

全局开关与 mark / 路由表地址空间。

| 字段 | 类型 | 默认值 | 取值范围 | 说明 |
|---|---|---|---|---|
| `enabled` | bool | `1` | `0` / `1` | 总开关。`0` 时不下发 nft 表与 `ip rule`，系统回到纯 fw4 行为 |
| `ipv6` | bool | `1` | `0` / `1` | 是否同时下发 IPv6 默认路由与 `ip -6 rule`（双栈共用同一 mark/表号） |
| `mark` | hex | `0x10000` | `0x0`–`0xffffffff`，建议 ≥ `0x10000` | fwmark 基址。落在 bit16 起以避开 fw4 占用的 mark 位 |
| `mark_mask` | hex | `0xff0000` | 必须覆盖 `mark + 15 * 0x1000` 的范围 | fwmark 掩码；线路 i 的 mark = `mark + i * 0x1000` |
| `table_start` | int | `100` | `1`–`2^31-1`，建议 `100`–`1000` | 路由表号基址；线路 i 使用 `table_start + i`，`ip rule ... priority` 同值 |
| `switch_mode` | enum | `secured` | `fast` / `secured` | `fast` 在线路下线时按标记清理该线路旧连接（**会断已建立连接**），`secured` 保留旧会话直到自然结束 |
| `sticky` | int | `600` | `0`–`86400`（秒） | 会话保持时长，用于 UDP 类 conntrack 兜底设置与 UI 提示；`balance.sticky=0` 时沿用此值 |
| `default_target` | enum | `balance` | `balance` / `main` | 未命中任何策略时的动作：`balance`=参与多线调度；`main`=走主路由表（不进 smartwan 选线） |

v2 追加（design-v2 2.1）：

| 字段 | 类型 | 默认值 | 取值范围 | 说明 |
|---|---|---|---|---|
| `mode` | enum | `router` | `router` / `failover` | `router`=调度+分流（完整功能）；`failover`=只做多线故障切换，**不生成 GEO 分流规则、也不做 operator 运营商优先**（`balance.mode='operator'` 在该模式下不生效；`sched` 改为固定 primary→backup），代理环境下最安全 |
| `respect_foreign_mark` | bool | `0` | `0` / `1` | **共存姿态总开关**。`0`（默认）= smartwan 先选线：nft 链优先级 `-190`（在 fw4 `-150` 与代理插件之前），**不看**外部 mark，也不生成 `meta mark != 0x0 return`；`1` = 代理优先：链优先级 `-145`（在代理之后），包上已有**非本插件** mark 时一律 `return`（保护 OpenClash/sing-box/PassWall 的分流结果） |
| `rule_priority` | int | `100` | `1`–`32766` | `ip rule` 优先级基数：第 i 条线路 `priority = rule_priority + i`。保持比代理插件（通常 1000+）小，才能让 smartwan 的选线优先。**下发前自动避让**：扫 `ip rule`，若 `[base, base+15]` 与本插件之外的规则重叠就 +50 顺延（最多 20 次）；全被占用则回退原基数并记 warn。最终基数体现在 `ip rule` 的 priority 与 `ubus call smartwan status` 里 `applied[]` 每条记录的 `rule_base` |
| `reserved_marks` | list | `0x2024` | 十六进制 mark 值，可多条 | **代理内核保留 mark**：sing-box / mihomo 给自身出站套接字打的 mark（Open-Box 默认 `0x2024`）。本插件在 `pre`/`out` 链**最前面**为每个值生成 `meta mark <值> return`，**绝不改写**这些 mark（否则代理出站会被自己重新劫持、形成环路）。改了内核的 mark 值就必须同步加到这条 list 里。本插件自有位在 `mask=0xff0000`（bit16-23），与 `0x2024` 不重叠 |
| `fakeip_cidr` | string | `198.19.0.0/16` | 合法 CIDR（v4），可留空 | **FakeIP 网段**：该网段的目标**不打 mark**（`ip daddr @fakeip return`），直接交给代理 TUN 接管——FakeIP 地址只在代理内部有意义，参与多线选线没有意义。不用 FakeIP 时留空；换过 FakeIP 段就同步改这里 |
| `proxy_mark` | hex | `0x0` | `0x0`–`0xffffffff` | `policy.target='proxy'` 时打的 mark；`0x0` = 不打 mark（只 `counter return`，交给代理插件自己的规则匹配） |
| `auto_rollback` | bool | `1` | `0` / `1` | 应用后看门狗：若「原本至少一条在线，1 分钟内全部掉线」则自动回滚到上一个快照 |

> 链优先级是**纯整数**（`-190` / `-145`），不要写成 `priority mangle - 5` 之类的符号算术
> （`mangle` 是 -150，再减会跑到 conntrack 之前，`ct mark` 就读不到了）。

> `mode='failover'` 与 `balance.mode='failover'` 是两个不同的东西：
> 前者关掉「GEO 分流 + 运营商优先」整套逻辑（只留故障切换），后者只是默认选线策略为「只用最优线」。

> 随包配置使用 `secured`。省略 `switch_mode` 或填写无效值时，模型也会使用 `secured`。

---

## 2. `config interface '<name>'`

一条线路（成员接口）。段名 `<name>` 是**逻辑线路名**，用于策略 `target` 与 UI 展示。

**命名约束**：≤ 15 字符，仅 `[A-Za-z0-9_]`；中文显示名放 `label`。
**索引约束**：线路索引 = 该段在 uci 中出现的顺序（`uci foreach` 顺序），
索引决定 mark（`mark + i*0x1000`）与表号（`table_start + i`）。最大 **16** 条线路（i = 0..15）。
在中间插入新线路会导致后续线路 mark 重排 —— 由 `reconfigure` 全量重下发，允许短暂重排。

| 字段 | 类型 | 默认值 | 取值范围 | 说明 |
|---|---|---|---|---|
| `network` | string | —（无默认，必须填） | `/etc/config/network` 中已存在的接口名 | 对应网络接口，如 `wan`、`wan2`、`pppoe_wan2`；网关/设备/源地址由 `ubus call network.interface.<network> status` 推出 |
| `label` | string | 空 | 任意 UTF-8，可为中文 | 显示名（如「联通500M」），仅用于 UI/日志 |
| `enabled` | bool | `1` | `0` / `1` | 是否启用该线路；`0` 等价于不存在（不下发 route/rule） |
| `family` | enum | `both` | `ipv4` / `ipv6` / `both` | 该线路参与哪个地址族的下发与调度 |
| `weight` | int | `1` | `1`–`100` | 加权负载权重。生成 `numgen random mod N map { 0:线A, 1:线A, 2:线B, … }`（**精确数值键**，不是 `vmap`/区间键）：N=Σweight（≤64 时逐条按权重展开；Σ>64 时先约分，仍 >64 就等比缩到 64 份，每线至少 1 份），占比 ≈ `weight/Σweight` |
| `standby` | bool | `0` | `0` / `1` | 备用线路：仅当**所有**非 standby 线路都不可用时才参与调度 |
| `track` | list | `1.1.1.1`、`223.5.5.5` | IP 或域名；**可空** | 探测目标。按 design.md 3.2，**探测目标为空 → 不做探测、视为常在线**（注意：option 缺失用默认值，显式清空则视为“不探测”，两者语义不同） |
| `track_method` | enum | `icmp` | `icmp` / `tcp` / `dns` | 探测方式。`tcp` 做端口连（默认 443）；`dns` 发 A 查询，收到任意应答即算通 |
| `track_port` | int | `443` | `1`–`65535` | `tcp` / `dns` 方式使用的端口（`dns` 默认 53 由 `track_port` 覆盖时以此值为准） |
| `interval` | int | `10` | `1`–`3600`（秒） | 正常（online）状态的探测间隔 |
| `failure_interval` | int | `3` | `1`–`3600`（秒） | 失败态探测间隔 |
| `recovery_interval` | int | `5` | `1`–`3600`（秒） | 恢复中（connecting）探测间隔 |
| `timeout` | int | `2` | `1`–`60`（秒） | 单次探测超时 |
| `count` | int | `1` | `1`–`20` | 每轮对每个目标发几个探测包 |
| `reliability` | int | `1` | `1`–`20` | 每轮需多少个目标成功才算该线路“本轮可用” |
| `down` | int | `3` | `1`–`100`（轮） | 连续 N 轮不可用 → 下线（写入 score 状态机，见 design.md 5.2） |
| `up` | int | `3` | `1`–`100`（轮） | 连续 N 轮可用 → 上线（抖动抑制） |
| `latency_fail` | int | `300` | `1`–`60000`（ms） | 延迟超过此值判为质量差（需 `quality_check=1`） |
| `latency_recover` | int | `150` | `1`–`60000`（ms） | 延迟低于此值判为恢复；应 ≤ `latency_fail`（回滞，避免状态抖动） |
| `loss_fail` | int | `40` | `0`–`100`（%） | 丢包率超过此值判为质量差（需 `quality_check=1`） |
| `loss_recover` | int | `10` | `0`–`100`（%） | 丢包率低于此值判为恢复；应 ≤ `loss_fail` |
| `quality_check` | bool | `0` | `0` / `1` | 是否启用延迟/丢包打分（关闭时只看连通性） |
| `flush_conntrack` | bool | `1` | `0` / `1` | `fast` 模式下是否自动按该线路的 mark/mask 清理会话 |

v2 追加（design-v2 2.2）：

| 字段 | 类型 | 默认值 | 取值范围 | 说明 |
|---|---|---|---|---|
| `operator` | enum | `auto` | `auto` / `telecom` / `unicom` / `mobile` / `cernet` / `other` | 运营商。`auto`=用该线路的公网 IP（v4 优先，其次 v6）在 GEO 库里做最长前缀匹配自动识别（`geo.uc` 的 `sw_geo_operator`）；手填则覆盖自动结果（识别不准时用）。识别不到且未手填时为 `unknown` |

> 运营商识别结果会写进运行态 `ubus call smartwan status` 的 `ifaces.<name>.operator`（只读），
> 不写回 uci。识别依赖 GEO 库已下载（见第 5 节 `config geo`）与线路已拨通拿到公网地址。

派生字段（**不要写进 uci**，由 `model.uc` 计算）：

| 派生字段 | 计算方式 |
|---|---|
| `index` | 该 `config interface` 在 uci 中的序号（0 起） |
| `mark` | `settings.mark + index * 0x1000` |
| `table` | `settings.table_start + index` |

---

## 3. `config balance 'balance'`

默认（未命中策略时）的选线方式。段名固定为 `balance`，只允许一段。

| 字段 | 类型 | 默认值 | 取值范围 | 说明 |
|---|---|---|---|---|
| `enabled` | bool | `1` | `0` / `1` | 是否启用默认负载；`0` 等价于 `settings.default_target=main` |
| `mode` | enum | `weighted` | `weighted` / `failover` / `hash` / `operator`（v2） | `weighted`=按权重随机分配**新连接**（`numgen random mod N map {精确数值键}`）；`failover`=只用当前最优可用线路；`hash`=按 源IP+目的IP 等五元组 hash 粘滞（同一会话恒定选同一条线）；`operator`=v2 新增，目标地址命中某运营商 CIDR 库时优先该运营商线路，零命中回落 `weighted` |
| `members` | list | 空 = 全部启用线路 | 线路逻辑名（`config interface` 段名） | 参与默认负载的线路子集；写不存在的名字会被记日志并忽略 |
| `sticky` | int | `0` | `0`–`86400`（秒） | 会话保持提示；`0` = 沿用 `settings.sticky` |

v2 追加（design-v2 2.3）：

| 字段 | 类型 | 默认值 | 取值范围 | 说明 |
|---|---|---|---|---|
| `operator_priority` | list | 空 = 全部 | `telecom` / `unicom` / `mobile` / `cernet` | **仅 `mode='operator'` 时生效**：参与运营商优先调度的运营商。目标地址属于其中某运营商 → 优先该运营商线路；一个都查不到 → 回落到 `weighted` 权重分配。写不存在的运营商名会被记日志并忽略 |

> `mode='operator'` 的判定顺序：`operator_priority` 命中 → 该运营商线路（多线路时按权重）；
> 未命中 → 与 `weighted` 完全相同。`operator_priority` 为空等价于四个运营商全部参与。
>
> ⚠️ **`settings.mode='failover'` 时不生成 GEO 分流规则，也不做 operator 运营商优先
> —— `balance.mode='operator'` 在该模式下不生效**（failover 只做多线故障切换）。
> 需要运营商优先请保持 `settings.mode='router'`（默认）。

调度集合的确定顺序（design.md 4.2）：`enabled=1` 且 `state` 非 `offline`/`disabled`
→ 再按 `standby` 规则过滤（standby 仅在所有主线路都不可用时加入）
→ 再与 `members` 取交集（`members` 为空则不过滤）。

---

## 4. `config policy '<name>'`

策略路由规则。段名即策略名（UI 展示用）。**按 `priority` 升序匹配，同一 priority 按 uci 中顺序；命中即停（first-match）**。

| 字段 | 类型 | 默认值 | 取值范围 | 说明 |
|---|---|---|---|---|
| `enabled` | bool | `1` | `0` / `1` | 是否启用该规则；`0` 时完全不生成 nft 规则（包括其域名集合） |
| `priority` | int | `100` | `1`–`9999` | 越小越优先 |
| `label` | string | 空 | 任意 UTF-8 | 备注（中文），仅 UI/日志 |
| `src_ip` | list | 空 | IP 或 CIDR（v4/v6），可多条 | 源地址段；空 = 不限 |
| `src_mac` | list | 空 | `AA:BB:CC:DD:EE:FF`（大小写均可，自动统一） | 源 MAC（仅对内网入向有效）；空 = 不限 |
| `src_port` | string | 空 | 空格分隔的端口或区间，如 `8000-8100 9000` | 源端口；空 = 不限 |
| `dst_ip` | list | 空 | IP 或 CIDR（v4/v6），可多条 | 目的地址段；空 = 不限 |
| `dst_domain` | list | 空 | 合法域名（不含 `http://`、不含通配符前缀以外的字符） | 通过 dnsmasq nftset 落到 nft set：`dns.uc` 维护 `/etc/config/dhcp` 中的 `smartwan_*` `config ipset` 段（由 dnsmasq init 生成 `--nftset=…`），**需要 `dnsmasq-full`**；缺失时该字段降级为“仅提示”并在 UI 标注 |
| `dst_port` | string | 空 | 空格分隔的端口或区间 | 目的端口；空 = 不限 |
| `proto` | list | 空 | `tcp` / `udp` / `icmp` / `icmpv6` | 协议；空 = 不限 |
| `target` | enum | `balance` | `<线路逻辑名>` / `balance` / `main` / `block` / `proxy` | 命中后的动作：走指定线路 / 参与默认负载 / 不进 smartwan 选线（走主表）/ 丢弃（`block` 只在 `pre` 链生效，不影响已建立会话）/ `proxy`（v2：交给代理插件，见下） |
| `family` | enum | `ipv4` | **必选二选一**：`ipv4` / `ipv6`。**不支持双栈**：一条策略只有一个 `target`，而单栈线路只承载一个地址族；双栈请建两条策略。旧配置的 `both`/空值会归一化为 `ipv4` 并记 warn |
| `schedule` | string | 空 | `HH:MM-HH:MM`（**预留，v1 不实现**） | 时间计划，读取时直接忽略；写非法值只记一条告警 |
| `counter` | bool | `1` | `0` / `1` | 是否为该规则生成 nft `counter`（UI 显示命中包数；关闭可省一点开销） |

v2 追加（design-v2 2.5）：

| 字段 | 类型 | 默认值 | 取值范围 | 说明 |
|---|---|---|---|---|
| `src_iface` | list | 空 | 接口/设备名，如 `br-lan`、`eth2`、`br-guest` | 源接口（nft `iifname`），用于「按设备/网段来源分流」；空 = 不限。可多条 |
| `match_geo` | enum | 空 | `cn` / `not_cn` / `telecom` / `unicom` / `mobile` / `cernet` | 按目的地址的 GEO 归属匹配（`@cn_v4`/`@cn_v6`、`@isp_*`；`not_cn` 生成 `ip daddr != @cn_v4`）；空 = 不限制 |

`target='proxy'` 的语义（design-v2 3.4）：

* `settings.proxy_mark='0x0'`（默认）→ 规则体只有 `counter return`：**不干预**，让代理插件自己的规则接手；
* `settings.proxy_mark` 非 0 → 打该 mark 并 `ct mark set`，由代理插件按 mark 匹配。

内置分流规则（`config geo.cn_direct='1'` 时自动生成，**不是** uci 里的 policy 段）：

* `priority=50`：`match_geo=cn` → `target=geo.cn_target`（默认 `main`，即直连）
* `priority=60`：`match_geo=not_cn` → `target=geo.cn_fallback_target`（默认 `balance`；接代理时建议 `proxy`）

它们比用户默认的 `priority=100` 靠前，但你可以用更小的 `priority`（如 `10`）写例外策略覆盖。

`target` 解析规则：优先按线路逻辑名精确匹配；`balance`/`main`/`block`/`proxy` 是保留字，
若存在同名线路，保留字优先（因此**不要**把线路命名为 `balance`/`main`/`block`/`proxy`）。
非法 `target`（不存在的线路名）→ 记日志并丢弃整条策略。

---

## 5. `config geo 'geo'`（v2 新增段，design-v2 2.4）

GEO 库（国内地址 + 四个运营商 CIDR 库）的总开关与数据源。段名固定 `geo`，只允许一段。
数据本身由 `/usr/sbin/smartwan-geo` 拉取、`/usr/sbin/smartwan-cidr` 合并后写入
`/usr/share/smartwan/data/`（见 [deploy.md 第 10 节](deploy.md)）。

| 字段 | 类型 | 默认值 | 取值范围 | 说明 |
|---|---|---|---|---|
| `enabled` | bool | `1` | `0` / `1` | GEO 总开关。`0` 时不做运营商识别、不生成 `cn_v4/cn_v6` 分流规则（集合声明保留但为空） |
| `auto_update` | bool | `1` | `0` / `1` | 守护进程按 `update_interval` 定时执行 `smartwan-geo`（离线环境建议设 `0`，用离线导入） |
| `daily_time` | string | `04:00` | `HH:MM` | 每天几点自动更新（24 小时制） |
| `cn_direct` | bool | `0` | `0` / `1` | 是否自动生成「国内直连 / 非国内分流」两条内置策略（`priority=50/60`，见第 4 节） |
| `cn_target` | enum | `main` | `main` / `balance` / `<线路逻辑名>` / `proxy` | 国内流量的目标。`main` = 直连（规则体只有 `counter return`） |
| `cn_fallback_target` | enum | `balance` | `main` / `balance` / `<线路逻辑名>` / `proxy` | 非国内流量的目标。接代理插件时建议 `proxy` |
| `source` | list | 见下 | `名字:类型:URL`，类型为 `cidr` 或 `apnic` | 数据源列表，可增删。**名字就是 nft 集合名前缀**（`<名字>_v4` / `<名字>_v6`） |
| `last_update` | string | —（运行态） | unixts 或时间串 | 由 `smartwan-geo` 更新成功后回写，UI 只读；不要手工改 |

默认数据源（随包 `files/etc/config/smartwan` 里就是这样写的，可增删）：

```
list source 'cn:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china46.txt'
list source 'telecom:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/chinanet46.txt'
list source 'unicom:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/unicom46.txt'
list source 'mobile:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/cmcc46.txt'
list source 'cernet:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/cernet46.txt'
```

* 类型 `cidr`：文件里每行一个 CIDR（v4/v6 混排也可以）。
* 类型 `apnic`：APNIC delegated stats（`apnic|CN|ipv4|1.0.1.0|256|…`），由 `smartwan-geo` 现场换算
  （只取 `apnic|CN` 的 ipv4/ipv6 行）。
* `URL` 也可以是**本地绝对路径**（离线导入：`list source 'cn:cidr:/root/geo/cn46.txt'`）。
* 源名与 nft 集合的对应：`cn` → `cn_v4`/`cn_v6`，`telecom` → `isp_telecom_v4`/`isp_telecom_v6`，
  其余运营商同理（`unicom` / `mobile` / `cernet`）；**其它自定义名字**（如 `apnic`）→ `<名字>_v4`/`<名字>_v6`。
  源名只允许 `A-Za-z0-9_`（≤ 32 字符），重复会直接报错。
* 更新结果落在 `/usr/share/smartwan/data/`：`<源名>_v4.nft`、`<源名>_v6.nft` + `sets.json`（集合元数据，
  `geo_status` 的 `count` 来源；缺失时退化为现数 `.nft` 元素个数）。
* 更新失败（离线 / 证书缺失 / URL 变了）时**保留旧数据**并退出非 0，不会写出半个库；
  一次更新里**任何一个源失败都整体失败**（原子性），坏源请从 `list source` 里删掉；
  排障见 [troubleshooting.md 第 2 节](troubleshooting.md)。

---

## 6. 常用操作

```sh
# 改完配置后立即生效（等价于 /etc/init.d/smartwan reload）
ubus call smartwan reconfigure

# 看运行态（含线路状态、下发代次、策略命中计数）
ubus call smartwan status | jsonfilter -e '@.ifaces[*]'

# 单条线路立即探测一次
ubus call smartwan probe '{"interface":"wan2"}'

# 临时只走某条线路（reconfigure / 重启后失效）
ubus call smartwan switch '{"interface":"wan2"}'

# 手动按 mark/mask 清理指定线路的会话
ubus call smartwan flush '{"interface":"wan2"}'
```

手动调用不受 `switch_mode` 和 `flush_conntrack` 限制。省略 `interface`（如 `smartwan flush` 或 `ubus call smartwan flush '{}'`）会逐条处理所有已启用线路。显式传入空串或未知线路名会报错。
返回值 `flushed` 是命令成功的线路数。未匹配导致的非零退出、命令异常和无效标记均不计入成功，也不会触发全表清理。

v2 追加的操作（GEO / 审计 / 快照 / 诊断）：

```sh
# GEO：状态 / 更新 / 重下发
smartwan geo status                       # = ubus call smartwan geo_status
smartwan geo update                       # = ubus call smartwan geo_update
smartwan geo reload                       # = ubus call smartwan geo_reload

# 代理插件兼容性审计（只读）
smartwan audit                            # = ubus call smartwan audit

# 事务快照：列表 / 手工打点 / 回滚（缺省 latest-1）
smartwan snapshots
smartwan snapshot 'before-geo-change'
smartwan rollback
smartwan rollback 1765000000

# 诊断文本（nft / ip rule / route / conntrack / 日志尾 / GEO 状态 / 快照列表）
smartwan diag
```

改字段的推荐姿势（自动 uci 提交 + 触发重下发）：

```sh
uci set smartwan.wan2.weight='3'
uci set smartwan.wan2.standby='0'
uci commit smartwan
ubus call smartwan reconfigure
```

---

## 7. 完整示例（双线加权 + 备用线 + 策略 + 域名分流 + GEO 分流）

```uci
config settings 'settings'
	option enabled '1'
	option ipv6 '1'
	option mark '0x10000'
	option mark_mask '0xff0000'
	option table_start '100'
	option switch_mode 'secured'
	option sticky '600'
	option default_target 'balance'
	# ---- v2 ----
	option mode 'router'
	option respect_foreign_mark '0'    # 0=smartwan 先选线(-190)；1=代理优先(-145)
	option rule_priority '100'
	list reserved_marks '0x2024'       # 代理内核（sing-box/mihomo）保留 mark，绝不改写
	option fakeip_cidr '198.19.0.0/16' # FakeIP 网段不打 mark，交给代理 TUN
	option proxy_mark '0x0'
	option auto_rollback '1'

config interface 'wan1'
	option network 'wan'
	option label '电信500M'
	option enabled '1'
	option family 'both'
	option weight '3'
	option operator 'telecom'          # v2：手填覆盖自动识别
	option track_method 'icmp'
	list track '223.5.5.5'
	list track '119.29.29.29'
	option interval '10'
	option down '3'
	option up '3'

config interface 'wan2'
	option network 'wan2'
	option label '联通300M'
	option enabled '1'
	option family 'both'
	option weight '1'
	option operator 'unicom'
	list track '1.1.1.1'

config interface 'wan3'
	option network 'pppoe_wan3'
	option label '移动备用'
	option enabled '1'
	option standby '1'
	option weight '1'
	option operator 'mobile'
	list track '1.1.1.1'

config balance 'balance'
	option enabled '1'
	option mode 'weighted'
	option sticky '0'
	# ---- v2：mode='operator' 时生效 ----
	list operator_priority 'telecom'
	list operator_priority 'unicom'

config policy 'nas_out'
	option enabled '1'
	option priority '100'
	option label 'NAS 出站固定走联通'
	option src_ip '192.168.1.50'
	option target 'wan2'

config policy 'guest_out'
	option enabled '1'
	option priority '150'
	option label '访客网络走移动（v2：按源接口）'
	list src_iface 'br-guest'
	option target 'wan3'

config policy 'game_udp'
	option enabled '1'
	option priority '200'
	option label '游戏 UDP 走电信'
	list proto 'udp'
	option dst_port '3074 3478-3480'
	option target 'wan1'

config policy 'stream_domain'
	option enabled '1'
	option priority '300'
	option label '视频站点走电信（需 dnsmasq-full）'
	list dst_domain 'youtube.com'
	list dst_domain 'googlevideo.com'
	option target 'wan1'

config policy 'edu_cernet'
	option enabled '1'
	option priority '400'
	option label '教育网目的地走移动（v2：按 GEO 归属）'
	option match_geo 'cernet'
	option target 'wan3'

config policy 'block_test'
	option enabled '1'
	option priority '900'
	option label '阻断测试网段'
	option dst_ip '10.99.99.0/24'
	option target 'block'

# ---- v2：GEO 库 + 国内直连分流 ----
config geo 'geo'
	option enabled '1'
	option auto_update '1'
	option daily_time '04:00'
	option cn_direct '1'
	option cn_target 'main'
	option cn_fallback_target 'balance'
	list source 'cn:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china46.txt'
	list source 'telecom:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/chinanet46.txt'
	list source 'unicom:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/unicom46.txt'
	list source 'mobile:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/cmcc46.txt'
	list source 'cernet:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/cernet46.txt'
```

生效与核对：

```sh
uci commit smartwan
ubus call smartwan reconfigure
nft list set inet smartwan cn_v4 | head -n 5
nft list chain inet smartwan pre | head -n 20
smartwan geo status
```

---

## 8. 与运行态字段的对应关系

`ubus call smartwan status` 里 `ifaces.<name>` 的字段来自运行态，不是 uci
（design.md 6.4 / design-v2 第 1 节）：`state`（`online`/`degraded`/`offline`/`disabled`）、`score`、
`latency`、`loss`、`last_change`、`probes[]`、`dev`、`src4`、`gw4`、`src6`、`gw6`、
`rx_bytes`、`tx_bytes`、`sample_time`、`weight`、`standby`、`scheduled`、`managed`，
以及 v2 的 `operator`（自动识别或手填的运营商，识别不到为 `unknown`）。
其中 `weight`/`standby` 是 uci 值的快照，`scheduled` 表示“本轮是否参与调度”，
`managed` 表示“是否有默认路由被 smartwan 接管”。

GEO 相关的运行态只从 `ubus call smartwan geo_status` 取：

```
{ "enabled": true,
  "sets": { "cn_v4": {"count": 12345, "updated": 1765000000},
            "isp_telecom_v4": {...}, ... },
  "last_update": 1765000000,
  "auto_update": true }
```

`count` 是 nft 集合里的元素数（`0` 表示数据还没导入 → 见 [troubleshooting.md 第 2 节](troubleshooting.md)）。

## 9. `config openbox 'openbox'` / `config subscription '<name>'`（v3 订阅出口）

### 9.1 `config openbox 'openbox'`

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `enabled` | bool | `0` | 总开关；默认关闭，不改变既有部署的选路行为 |
| `interval` | int | `4` | 读取间隔（小时，1..168）；Open-Box 配置变化时 1 分钟内自动跟上 |
| `config` | string | `/opt/open-box/etc/config.json` | sing-box 运行配置路径（`outbounds[].server`） |
| `yaml` | string | `/opt/open-box/etc/mihomo.yaml` | mihomo 运行配置路径（`proxies[].server`） |
| `auto_policy` | bool | `1` | 是否自动生成订阅策略路由 |

### 9.2 `config subscription '<name>'`

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `name` | string | — | 必须与 Open-Box 订阅名完全一致（含中文/空格） |
| `line4` | string | `auto` | IPv4 出口：`auto` / 线路逻辑名 / `balance` / `main` |
| `line6` | string | `auto` | IPv6 出口（与 IPv4 分开设置） |
| `enabled` | bool | `1` | `0` = 不生成该订阅的策略路由 |
| `managed` | string | 空 | LuCI 创建时写 `luci`，标识本页创建的段（不自动删除：订阅临时缺失时保留用户的出口设置） |

`auto` 的语义 = **非兜底线路**：第一条启用的非 `standby` 线路（按地址族过滤）；
没有主线路才用 `standby`；完全没有可用线路则 `main`（不干预，nft 动作降级为 `counter return`）。

### 9.3 运行态 / 观测

* 运行态：`/var/run/smartwan/openbox.json`（tmpfs，重启后由启动时首次读取重建）
* `ubus call smartwan openbox_status`：`{ enabled, interval, ok, state, at, source, stats,
  subscriptions:[{name,key,section,nodes,domains,ipv4,ipv6,line4,line6,enabled,
  default_line4,default_line6}], lines:[...], errors:[...] }`
* `ubus call smartwan openbox_sync`：立即读一次，并返回同样的摘要
* `ubus call smartwan status` 里的 `openbox_subs`：只含 `enabled/ok/at/source/interval/count/errors`

### 9.4 行为边界

* 只读取 Open-Box **已启用**订阅在运行配置里的节点；停用的订阅不会出现。
* 私网 / 回环 / 链路本地 / FakeIP 地址跳过；域名由自建解析填真实 IP。
* 单订阅单地址族最多 256 个地址、256 个域名；`ip rule` 上限 = `rule_priority - 1`（默认 999 条），
  超出会截断并在日志说明（线性匹配，保护低端路由器）。
* 读取失败时沿用上一次订阅表，5 分钟后重试，不会瞬间删除策略。
* 只读 Open-Box 文件，绝不修改 `/opt/open-box` 下的任何内容。
