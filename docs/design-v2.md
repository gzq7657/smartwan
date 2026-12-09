# smartwan 扩展契约 v2：运营商识别 / GEO 分流 / 代理共存 / 事务回滚

> 前提：`docs/design.md` 仍然有效，本文是它的**增量契约**。冲突时以本文为准（仅限本文覆盖的部分）。
> 目标：满足「17 项硬需求」中 v1 未覆盖的部分。

---

## 1. 17 项需求 → 落地方案

| # | 需求 | 实现方式 | 状态 |
|---|---|---|---|
| 1 | 多 WAN 接口管理 | `config interface` 段 + LuCI「线路」页（已有），v2 增加「从 network 导入未纳管接口」按钮 | 已有+增强 |
| 2 | WAN 运营商自动识别 | `geo.uc`：用线路公网 IP（v4/v6）在运营商 CIDR 库里查（最长前缀匹配），结果写 `status.ifaces[].operator`；可手填覆盖 | **新增** |
| 3 | 国内 IPv4/IPv6 地址识别 | nft 集合 `cn_v4` / `cn_v6`（interval + auto-merge），由 GEO 库生成 | **新增** |
| 4 | 电信/联通/移动/教育网 CIDR 库 | `isp_telecom_*` / `isp_unicom_*` / `isp_mobile_*` / `isp_cernet_*`，数据源 `gaoyifan/china-operator-ip@ip-lists`（chinanet/unicom/cmcc/cernet 的 46 合并文件） | **新增** |
| 5 | 多数据源自动合并 | `smartwan-geo` 拉取多源 → `smartwan-cidr merge` 校验/去重/聚合（C 实现）→ 原子替换 → 触发重下发 | **新增** |
| 6 | 国内直连智能分流 | `config geo` 的 `cn_direct=1` 时自动生成两条内置策略：`match_geo=cn → cn_target`（默认 `main`）、`match_geo=not_cn → cn_fallback_target`（默认 `balance`，接代理时设为 `proxy`） | **新增** |
| 7 | 设备/网段/IP/端口/协议/域名策略 | `policy` 段已有 + v2 增加 `src_iface`（设备/接口）、`match_geo` | 已有+增强 |
| 8 | 多 WAN 负载均衡 | `config balance`（weighted/failover/hash） | 已有 |
| 9 | 指定运营商线路优先 | `balance.mode=operator`：目标地址属于某运营商 → 优先该运营商线路；否则按权重；零命中回落 weighted | **新增** |
| 10 | WAN 健康检测 | `smartwan-probe` + `health.uc`（icmp/tcp/dns，延迟丢包打分） | 已有 |
| 11 | 故障自动切换 | 状态机 + 重算调度表（`sched` 链增量更新） | 已有+优化 |
| 12 | IPv4/IPv6 双栈 | 同一 mark/表号的 v4+v6 默认路由 + `ip -6 rule`，nft `inet` 表 | 已有 |
| 13 | DNS 动态解析 + 地址集合维护 | dnsmasq nftset（uci `config ipset`）+ 域名集合 `d_*`；v2 增加集合 TTL 维护（定期清理陈旧元素、域名集合容量上限） | 已有+增强 |
| 14 | 与 OpenClash/OpenBox/sing-box/PassWall 兼容 | `settings.respect_foreign_mark=1`（外部已打 mark 的包一律不碰）+ `target=proxy`（不干预/打 `proxy_mark`）+ `proxy.uc` 兼容性审计 + `mode=failover`（只做故障切换） | **新增** |
| 15 | 完整 LuCI | 已有 6 页 + v2 新增 4 页（GEO 库、分流模板、代理兼容、工具/诊断） | 已有+增强 |
| 16 | 持久化/事务更新/日志/诊断/回滚 | `snapshot.uc` + `txn.uc`：`nft -c` 预检 → 快照 → 应用 → 校验 → 失败自动回滚；日志环形缓冲；`diag` 打包 | **新增** |
| 17 | 安装/升级/卸载不破坏原有网络与代理 | 只操作自有 `inet smartwan` 表与自有 mark 段；postrm 精确清理（nft 表/ip rule/表号/dhcp ipset 段/快照），绝不改 `/etc/config/network` 与代理插件文件 | **新增** |

---

## 2. 新增 uci 字段

### 2.1 `config settings` 追加

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `mode` | enum | `router` | `router`=调度+分流；`failover`=只做多线故障切换（不生成分流/geo 规则，代理环境最安全） |
| `respect_foreign_mark` | bool | `0` | **默认 0：smartwan 先选线**（pre 链整数优先级 `-190`，在代理插件之前，不看外部 mark）。设为 `1` 则切换为「代理优先、尊重外部 mark」：pre 链整数优先级 `-145`（在代理之后），并生成 `meta mark != 0x0 return` |
| `rule_priority` | int | `100` | `ip rule` 优先级基数（`priority = rule_priority + i`）。保持比代理插件（通常 1000+）小，才能让 smartwan 的选线优先 |
| `proxy_mark` | hex | `0x0` | `target=proxy` 时打的 mark；`0x0`=不打的，交给代理插件自己的规则匹配 |
| `reserved_marks` | list | `0x2024` | 代理内核（sing-box/mihomo）自身出站 mark：`pre`/`out` 链最前面生成 `meta mark <M> return`，**绝不改写**（改写会让代理出站被重新劫持） |
| `fakeip_cidr` | string | `198.19.0.0/16` | FakeIP 网段（可空＝关闭）：该网段目标不打 mark、交给代理内核 TUN；支持空格/逗号分隔多个（v4/v6） |
| `auto_rollback` | bool | `1` | 应用后若「原本至少一条在线，1 分钟内全部掉线」则自动回滚到上一个快照 |
| `dns_mode` | enum | `self` | 域名解析来源：`off`=只用 dnsmasq nftset；`self`=自建解析优先且不再让 dnsmasq 写这些域名的 nftset；`both`=两套并存；`own`=self + 顺带缓存线路探测域名（完全自给自足） |
| `dns_servers` | list | `223.5.5.5` `119.29.29.29` | 自建解析用的上游 DNS，按顺序尝试 |
| `dns_refresh` | int | `300` | 重新解析周期（秒，60~86400） |
| `dns_ttl` | int | `600` | 解析结果缓存有效期（秒，展示用；实际刷新以 `dns_refresh` 为准） |
| `dns_line` | string | `auto` | 解析请求从哪条线路出去：`auto`=第一条可调度线路；`none`=不打标（走主路由）；也可填线路名。作用是绕过代理的 DNS 劫持 |
| `dns_max_ips` | int | `16` | 单个域名最多写入集合的地址数 |
| `proxy_line` | string | 空 | 代理内核的**出站连接**固定走哪条线路（空 = 不干预，走主路由表）。不改写代理的 `reserved_marks`，只额外加一条优先级更高的 `ip rule fwmark <mark>/0xffffffff lookup <线路表>`；多线环境下让「代理服务器连接」也能指定出口 || `proxy_line` | string | 空 | 代理内核的**出站连接**固定走哪条线路（空 = 不干预，走主路由表）。不改写代理的 `reserved_marks`，只额外加一条优先级更高的 `ip rule fwmark <mark>/0xffffffff lookup <线路表>`；多线环境下让「代理服务器连接」也能指定出口 |
| `proxy_line6` | string | 空 | 代理内核出站** IPv6** 固定走哪条线路（留空 = 不干预）。PPPoE 双栈的 v4/v6 常挂在不同逻辑线路上（如 `wan`=移动V4、`wan6`=移动V6），所以与 `proxy_line` 分开指定；同理只加 `ip -6 rule`，不改写 mark || `proxy_line6` | string | 空 | 代理内核出站** IPv6** 固定走哪条线路（留空 = 不干预）。PPPoE 双栈的 v4/v6 常挂在不同逻辑线路上（如 `wan`=移动V4、`wan6`=移动V6），所以与 `proxy_line` 分开指定；同理只加 `ip -6 rule`，不改写 mark |
| `proxy_follow_policy` | bool | `0` | 代理出站**按目标 IP 跟随策略路由**：为每条「`dst_ip` 明确、无源条件」的策略生成 `ip rule to <CIDR> lookup <线路表>`（优先级 `rule_base-10` 起）。多代理服务器（节点）可各走各的线路；不改写 mark || `proxy_follow_policy` | bool | `0` | 代理出站**按目标 IP 跟随策略路由**：为每条「`dst_ip` 明确、无源条件」的策略生成 `ip rule to <CIDR> lookup <线路表>`（优先级 `rule_base-10` 起）。多代理服务器（节点）可各走各的线路；不改写 mark |
| `openbox_detach_iface` | bool | `1` | 自动矫正 Open-Box 内核的「出口网卡绑定」：`sing-box` 的 `route.auto_detect_interface`、`mihomo` 的 `tun.auto-detect-interface`。这两个开关会让代理出站用 `SO_BINDTODEVICE` 绑死网卡，**优先于所有 `ip rule`**，使按域名/目标 IP 选线路对代理出站失效。配套服务 `openbox-detach-iface` 每 15 秒检查一次，被面板写回 `true` 时自动关掉并重启内核；未安装 Open-Box 时空转 |

### 2.2 `config interface` 追加

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `operator` | enum | `auto` | `auto` / `telecom` / `unicom` / `mobile` / `cernet` / `other`（手填覆盖自动识别） |

### 2.3 `config balance` 追加

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `operator_priority` | list | 空 | `operator` 模式下参与的运营商（telecom/unicom/mobile/cernet）；空=全部 |

### 2.4 `config geo 'geo'`（新增段）

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `enabled` | bool | `1` | GEO 库总开关（关闭则不做运营商识别与国内分流） |
| `auto_update` | bool | `1` | 守护进程定时更新 |
| `update_interval` | int | `24` | 更新间隔（小时） |
| `cn_direct` | bool | `0` | 自动生成国内直连/非国内分流规则 |
| `cn_target` | enum | `main` | 国内流量目标：`main`/`balance`/`<线路名>`/`proxy` |
| `cn_fallback_target` | enum | `balance` | 非国内流量目标（接代理时建议 `proxy`） |
| `source` | list | 见下 | 数据源，格式 `名字:类型:URL`，类型 `cidr`（纯 CIDR 列表）或 `apnic`（APNIC delegated stats 行） |
| `last_update` | string | — | 运行态回写（daemon 写，UI 只读） |

默认数据源（可增删）：
```
list source 'cn:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china46.txt'
list source 'telecom:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/chinanet46.txt'
list source 'unicom:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/unicom46.txt'
list source 'mobile:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/cmcc46.txt'
list source 'cernet:cidr:https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/cernet46.txt'
```

### 2.5 `config policy` 追加

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `src_iface` | list | 空 | 源接口/设备（`iifname`，如 `br-lan`、`eth2`、`br-guest`） |
| `match_geo` | enum | 空 | `cn` / `not_cn` / `telecom` / `unicom` / `mobile` / `cernet`；空=不限制 |
| `target` | enum | `balance` | 取值增加 `proxy` |

新建策略的默认 priority 递增，内置分流规则使用 `priority=50/60`（比用户默认 100 靠前，但用户可插入更小值覆盖）。

---

### 2.6 自建域名解析（`dns_mode` / `dns_servers` / `dns_refresh` / `dns_ttl` / `dns_line` / `dns_max_ips`）

**要解决的问题**：域名策略要在「代理之前」选好线路，集合 `d_<策略>_v4/_v6` 里就必须是**真实 IP**。
代理插件（Open-Box/sing-box 等）在场时，dnsmasq 对被代理的域名返回 **FakeIP**（198.18.x.x），
`nftset` 把 FakeIP 填进集合等于没填：既匹配不到真实流量，也看不出域名到底解析到了哪。
更糟的是代理常常把 53 端口整体劫持（TPROXY/redirect），本机自己发 DNS 查询也会被带走。

**做法**：`dns.uc` 里新增一套自建解析（`sw_dns_self_refresh()` / `sw_dns_self_status()`）：

1. 上游：`dns_servers`（默认 `223.5.5.5` / `119.29.29.29`），按顺序尝试，第一个拿到地址的就用；
2. 查询：设备自带的 `nslookup`（不引入任何新依赖），A 与 AAAA 各查一次；
3. 出接口：`nft.uc` 在 `out` 链**最前面**生成守卫规则
   `ip daddr { <上游> } meta mark 0x0 meta l4proto { tcp, udp } th dport 53 meta mark set <线路 mark> return`，
   让解析请求从 `dns_line` 指定线路出去（`auto`=第一条可调度线路，`none`=不打标，也可写线路名），
   从而绕过代理的 DNS 劫持。只对 mark 仍为 0 的报文生效，代理的保留 mark（0x2023/0x2024）绝不覆盖；
4. 过滤：丢掉 FakeIP 段、私网/回环/链路本地/保留段，只保留公网地址（含 CGNAT），
   单域名最多 `dns_max_ips` 个；
5. 写集合：对每个策略用 `nft flush set` + `nft add element` **整体替换** `d_<策略>_v4/_v6`
   （只增不删会让集合无限膨胀，而且过期地址会一直把流量导到不通的线路）；
6. 节流：守护进程每 30 秒探一次，真正解析由 `dns_refresh` 决定；下发成功后强制刷新一次；
7. 落盘：`/var/run/smartwan/dns.json`（域名 → v4/v6/上游/时间/是否成功/错误），重启后可直接展示。

**与 dnsmasq 的关系**（`dns_mode`）：

| 值 | dnsmasq nftset | 自建解析 | 适用 |
|---|---|---|---|
| `off` | 写 | 不跑 | 没有代理插件的老环境 |
| `self` | **不再写这些域名**（并清理旧段） | 跑（策略域名） | 代理环境（默认） |
| `both` | 写 | 跑 | 想两套兜底（集合里可能混进 FakeIP） |
| `own` | 不再写 | 跑（策略域名 + 线路探测目标域名） | 完全自给自足，不依赖 dnsmasq |

`self`/`own` 通过 `sdf_desired()` 返回空表实现：`sw_dns_sync()` 因此会把上次写的
`config ipset` 段清掉并 `reload dnsmasq`，不会在集合里留下 FakeIP。

**健壮性**（真机踩出来的，都很要紧）：

| 问题 | 现象 | 处理 |
|---|---|---|
| 上游不可达时 `nslookup` 一直等 | 6 域名 × 2 记录 × 10 秒 ≈ 2 分钟，守护进程是单线程 uloop，期间 ubus/LuCI 全部超时 | 单次查询 `SDS_QUERY_TIMEOUT=2` 秒；整轮预算 `SDS_ROUND_BUDGET=8` 秒，超预算的域名留到下一轮 |
| 死上游每轮都要先等一遍 | 每轮都卡在同一个坏上游上 | 连续失败 2 次进入退避 `SDS_BAD_COOLDOWN=120` 秒；退避中的上游这轮直接跳过，全部退避则立即返回原因 |
| 上游抖一下就把集合清空 | 域名策略瞬间失效（集合空了） | 本轮失败的域名**沿用上次解析到的地址**（记 `stale`，可跨轮链式沿用）；日志写明「沿用上次结果」 |

**可观测性**：ubus `dns_status`（含逐域名明细 + `stale` 计数）/ `dns_resolve`（立即解析）；
`status.dns` 摘要；诊断报告第 11 段列出每个域名的解析结果、`（沿用上次结果）` 标记与集合实际元素；
日志新分类「解析」（`dns`）。

## 3. nft 结构变更
### 2.7 IPv4 运营商识别：走本线路实测 `myip.ipip.net`

**问题**：GEO 库靠「线路的公网地址」查运营商，但 PPPoE 线路拿到的常常是运营商大内网
（CGNAT `100.64/10`）地址 —— 这类地址不在任何运营商库里，识别结果永远 `unknown`
（真机：两条 100.x 线路 `operator_source=no_public_ip`）。

**做法**（`model.uc`，`sw_model_operator_ipip()` / `sw_model_operator_line4()`）：

| 步骤 | 说明 |
|---|---|
| 触发条件 | 线路 `family` 不是 `ipv6` **且**确实有 IPv4 地址；IPv6-only 线路原样走 GEO 库 |
| 解析接口域名 | 用自建解析的上游（`settings.dns_servers[0]`）查 `myip.ipip.net` 的 A 记录，绕开可能返回 FakeIP 的 dnsmasq |
| 走指定线路 | ① `curl --interface <dev>`（SO_BINDTODEVICE，不动全局路由）；② 兜底：临时 `ip rule to <ip>/32 lookup <线路表> priority 1`，请求完立刻删 |
| 解析结果 | `data.ip` = 该线路真实出口公网 IP；`data.location` 最后一个非空元素 = 归属运营商 |
| 枚举映射 | 电信/天翼→`telecom`、联通/网通→`unicom`、移动/铁通→`mobile`、教育/赛尔→`cernet`、其它→`other` |
| 缓存 | `/var/run/smartwan/operator.json`，成功 6 小时、失败 10 分钟（避免网络未就绪时每次下发都白等） |
| 回退 | 请求失败 → 记一条 warn，继续用原来的 GEO 库流程，行为与旧版本一致 |

**新增字段**（模型 / `status.dns` 之外）：

| 字段 | 位置 | 含义 |
|---|---|---|
| `operator_source = "ipip"` | `ifaces[]`、`status.ifaces[]` | 由实测得到（旧值 `geo` / `manual` / `geo_disabled` / `geo_missing` / `no_public_ip` / `geo_miss` 保留） |
| `operator_ipip_ip` | 同上 | 该线路实测到的出口公网 IPv4（CGNAT 线路也有值） |
| `operator_ipip_org` | 同上 | ipip 返回的运营商原文（如 `联通`、`移动`） |

**可观测**：日志分类「策略」里一条 `运营商识别（IPv4 走本线路访问 ipip）：线路 wan 出口 183.252.217.120 → 移动（mobile）`；
诊断报告 `[1]` 段每条线路一行 `运营商= / 来源= / 实测出口=`；LuCI 线路页「公网 IP」列优先显示实测出口地址，
「运营商」列表头 tooltip 说明识别来源。

## 3. nft 结构变更

### 3.1 GEO 集合（由 `smartwan-geo` 生成，`ruleset.nft` 里 `include`）

```nft
table inet smartwan {
    set cn_v4       { type ipv4_addr; flags interval; auto-merge; }
    set cn_v6       { type ipv6_addr; flags interval; auto-merge; }
    set isp_telecom_v4 { type ipv4_addr; flags interval; auto-merge; }
    ... unicom / mobile / cernet，各自 _v4/_v6
}
```

元素文件固定路径与格式（由 `smartwan-cidr --emit-nft` 生成，写入 `/usr/share/smartwan/data/<set>.nft`）：

```
add element inet smartwan cn_v4 { 1.0.1.0/24, 1.0.2.0/23, ... }   # 每行最多 2000 条
```
`ruleset.nft` 里在集合声明之后、规则之前：`include "/usr/share/smartwan/data/<set>.nft"`（文件不存在时跳过，不要报错）。

### 3.2 `sched` 链（增量更新用，避免每次全表重载）

```nft
chain sched {                      # 无 hook，仅被 pre/out 跳转
    # 由 weighted/failover/hash 生成的 mark 映射规则
    meta mark set numgen random mod N map {...} ct mark set meta mark return
}
```

- `pre` / `out` 的默认分支改为 `jump sched`。
- **健康状态变化**：只 `flush chain inet smartwan sched` 再用 `nft -f` 追加新规则（毫秒级，不触碰 GEO 大集合）。
- **配置变化 / GEO 更新**：全量 `nft -f ruleset.nft`（含 include）。

### 3.3 共存与顺序（用户已拍板：默认 smartwan 先选线）

`pre` / `out` 规则顺序固定为：

```nft
ct mark != 0x0 meta mark set ct mark return                       # 我自己的会话（两种模式都有）
meta mark and <mask> != 0x0 return                                # 我的 mark（两种模式都有）
meta mark != 0x0 return                                           # 仅 respect_foreign_mark=1 时生成
```

- `respect_foreign_mark=0`（**默认**）：pre/out 优先级写整数 `-190` → 在 conntrack(-200) 之后、`fw4`(-150) 与代理插件(-100/-150)之前。**不要写 `mangle - 190` 这类符号算术**（`mangle` 本身是 -150，再减会跑到 conntrack 之前，`ct mark` 就读不到）；实现里是常量 `sw__nft_prio_self_first="-190"`。smartwan 先决定选线，代理插件只处理被 `target=proxy` 放行（不改我们 mark 的）流量。
- `respect_foreign_mark=1`：pre/out 优先级写整数 `-145`（等价于「mangle 之后 5」）→ 在代理插件之后，外部 mark 一律不覆盖（代理优先）；实现常量 `sw__nft_prio_after_proxy="-145"`。
- 路由层的「先选线」由 `ip rule priority = rule_priority + i`（默认 100+，代理插件通常 1000+）保证；两套 mark 位不重叠时可共存。

### 3.4 分流规则

`cn_direct=1` 时生成（priority 50/60，排在用户策略之前）：

```nft
ip daddr @cn_v4 counter meta mark set <由 cn_target 解析的 mark> ct mark set meta mark return   # 只在国内流量走 main 时不打 mark，直接 return
ip daddr != @cn_v4 counter meta mark set <cn_fallback 解析> ct mark set meta mark return        # not_cn
```
- `cn_target=main` → 规则体只有 `counter return`（走主表，即直连）。
- `cn_target=proxy` 且 `proxy_mark=0x0` → 规则体 `counter return`（不干预，让代理插件的规则接手）。

### 3.5 `mode=failover`

不生成：GEO 分流规则、`operator` 调度、`jump sched`（改为固定往返 primary/backup 规则）；仅保留策略路由（用户显式写的规则）与故障切换。

---

## 4. 新增模块与二进制

| 文件 | 类型 | 契约 |
|---|---|---|
| `/usr/sbin/smartwan-cidr` | C | `merge --family 4\|6 --out FILE --input f...`；`check --family 4 --db FILE --ip X`（输出 `0/1`）；`--emit-nft --set NAME --family 4`（stdout）；`--stats` |
| `/usr/sbin/smartwan-geo` | POSIX sh | 按 uci `config geo` 拉取源（`curl -fL --max-time 60`，回退 `wget -O-`）→ 合并 → 原子替换 `/usr/share/smartwan/data/*` → `ubus call smartwan geo_reload`；支持 `--dry-run`、`--force`；失败时保留旧数据并退出非零 |
| `geo.uc` | ucode | `sw_geo_status()`、`sw_geo_operator(model, ip)`、`sw_geo_sets(model)`（返回 set 名列表与元素文件是否存在）、`sw_geo_update_needed()`。**不产出 nft 规则**：分流规则唯一来源是 `model.uc:sw_model_geo_split()` + `nft.uc` 的生成器（避免双实现分叉） |
| `snapshot.uc` | ucode | `sw_snap_take(reason)`、`sw_snap_list()`、`sw_snap_restore(ts)`、`sw_snap_prune(keep)`、`sw_snap_latest()`；目录 `/etc/smartwan/snapshots/<unixts>/`，含 `meta.json`、`smartwan.uci`、`dhcp.uci`、`ruleset.nft`、`applied.json` |
| `txn.uc` | ucode | `sw_txn_apply(model, status)`：`nft -c -f` 预检 → 快照 → 全量应用 → 校验（`nft list table inet smartwan` 成功且 `ip rule` 命中）→ 失败自动 `sw_snap_restore` 并返回 errors |
| `proxy.uc` | ucode | `sw_proxy_audit()`：扫描 `nft list tables`、`ip rule`，识别 openclash/sing-box/passwall/openbox/mihomo，检测 mark 段冲突、hook 优先级顺序、DNS 集合名冲突，返回 `{detected:[], conflicts:[], advice:[]}` |
| `diag.uc` | ucode | `sw_diag()`：汇总 nft 表、ip rule/route、conntrack（限本插件 mark）、daemon 日志尾、GEO 库状态、快照列表为纯文本 |
| `/usr/sbin/smartwan-update` | ucode | `--check` / `--install`：查 GitHub Release 最新版本，按本机包管理器（`opkg`/`apk`）与架构挑资产，强制校验 `SHA256SUMS.txt` 后安装；结果写 `/var/run/smartwan/update.json` |
| `/usr/sbin/smartwan-deps` | ucode | `--install`：读 `/var/run/smartwan/deps.json` 的缺失项，`opkg`/`apk` 双分支安装，**按能力复核**并写 `still_missing`；本机无下载工具时 fail-closed 并提示手动安装 |
| `/usr/share/smartwan/VERSION` | 文本 | 打包时由 Makefile 生成 `PKG_VERSION-rPKG_RELEASE`，供 `version` 方法读取本机版本 |

---

## 5. ubus 方法追加（对象 `smartwan`）

| 方法 | 参数 | 返回 |
|---|---|---|
| `geo_status` | — | `{enabled, sets:{name:{count, updated}}, last_update, auto_update}` |
| `geo_update` | `{force?}` | `{ok, updated:[], errors[]}`（内部调用 smartwan-geo） |
| `geo_reload` | — | `{ok}`（GEO 数据更新后重下发） |
| `audit` | — | `sw_proxy_audit()` 结果 |
| `snapshots` | — | `{list:[{ts, reason, size}], latest}` |
| `snapshot` | `{reason?}` | `{ok, ts}` |
| `rollback` | `{ts?}` | `{ok, ts, restored}`（缺省用 latest-1） |
| `diag` | — | `{text}` |
| `version` | — | `{version, running, uptime, generation, geo_ready, update}` |
| `update_check` | — | `{ok, started}`（后台跑 `smartwan-update --check`） |
| `update_status` | — | `{version, state}`（`state` 为 `/var/run/smartwan/update.json`） |
| `update_do` | — | `{ok, started, errors[]}`（校验 SHA256 后安装对应架构的包） |
| `deps_status` | — | `{ok, pkgmgr, deps[], missing[], installing, install}` |
| `deps_install` | — | `{ok, started, missing[]}`（后台跑 `smartwan-deps --install`） |

### 5.1 GEO 数据硬门禁

`d_apply_inner()` 在 `settings.enabled=1` 时先调用 `d_geo_ready()`；GEO 清单
（`/usr/share/smartwan/data/sets.json`）或任一预期集合缺失时**拒绝启用**，并调用
`d_teardown()` 保持数据面为空 —— 不允许用不完整的 GEO 数据接管流量。
postinst 在检测到无数据时会把 `settings.enabled` 置 0 并在后台拉取 GEO。

### 5.2 依赖检查与一键安装

- 检查在守护进程内完成（纯本地命令，快）：`d_deps_check()` 检查 `nft` / `ip` / `ucode`、
  `ucode-mod-{fs,uci,ubus,uloop,log}`、以及 `curl`/`wget` 任一，结果写
  `/var/run/smartwan/deps.json`（含每项的 `kind` 与 `probe`）。
- 安装在 `/usr/sbin/smartwan-deps` 后台执行（需要联网、可能很慢），过程写
  `/var/run/smartwan/deps-install.json`。
- **判定依据是「能力」而不是包状态**：`dep_works()` 用 `command -v` /
  `ucode -e 'require(...)'` 复核，装完再核一遍并把未修好的写进 `still_missing`。
  这是必要的 —— 真机上出现过「包标记 installed 但二进制被删」，此时 `opkg install`
  只会说「已安装」什么都不做。

**发布方式（硬约束）**：`smartwand` 是**自己 `ubus.publish()`**，所以方法表必须是
`{ 方法名: function(req, msg) { … req.reply(…) } }`（见 ucode 官方手册 module-ubus 的
"Publishing an object"）。**不能**用 rpcd 脚本那套 `{ args: {…}, call: fn }` 结构 —— 那是
`rpcd-mod-ucode` 解释的格式，在自发布对象里会被当成非法方法，`ubus call smartwan status`
直接返回 `METHOD_NOT_FOUND`，LuCI 全部页面拿不到数据（v1 实现曾踩此坑，已改为
`d_method_wrap()` 包装并统一 `req.reply()`；`tests/test_contract.py` 有对应回归断言）。

CLI 追加：`smartwan geo status|update|reload`、`smartwan audit`、`smartwan snapshot|snapshots|rollback`、`smartwan diag`。

---

## 6. LuCI 追加

| 页面 | 菜单 | 内容 |
|---|---|---|
| `geo.js` | 网络 → 多线管理 → GEO 库 | 数据集状态（条数/更新时间/来源 URL）、立即更新、自动更新开关、数据源编辑、合并预览 |
| `split.js` | 网络 → 多线管理 → 分流模板 | 一键生成「国内直连 + 非国内走 X」两条策略；运营商优先模式配置；预览生成的 nft 规则 |
| `proxy.js` | 网络 → 多线管理 → 代理兼容 | 审计报告（检测到的插件、mark 冲突、优先级建议）+ `respect_foreign_mark`/`mode`/`proxy_mark` 开关 |
| `tools.js` | 状态 → smartwan 工具 | 快照列表/创建/回滚、`diag` 输出下载、`nft -c` 预检结果 |

`interfaces.js` 增加只读列：识别到的运营商（自动/手动）、公网 IP、当前 mark/表号。

---

## 7. 打包与生命周期

- 新增文件：`smartwan-cidr`（编译）、`smartwan-geo`、`geo.uc`、`snapshot.uc`、`txn.uc`、`proxy.uc`、`diag.uc`、`/usr/share/smartwan/data/`（空目录，随 GEO 更新填充）。
- `conffiles`：`/etc/config/smartwan`（新增 `config geo` 默认段）。
- **postrm**（卸载）：`nft delete table inet smartwan`（忽略错误）→ 删除本插件的 `ip rule`/路由表 → 删除 `/etc/config/dhcp` 中 `smartwan_*` 的 `ipset` 段 → 保留用户快照目录并提示；**不得**触碰 `inet fw4`、`/etc/config/network`、代理插件文件。
- **升级**：保留 `/etc/config/smartwan` 与快照目录；postinst 触发一次 `reconfigure` + `geo_update --force`（失败不阻塞安装）。
- CI 增加：`smartwan-cidr` 的 C 单测（在 host 上编译跑 `merge/check/emit-nft` 的往返一致性），以及 GEO 数据「拉取-合并-生成 nft」的离线样例测试（用仓库内 `tests/fixtures/*.txt` 小样本，不联网）。

---

## 8. 评审后拍板的取舍（D1–D6，2026-12-09）

| 编号 | 问题 | 决定 | 落点 |
|---|---|---|---|
| D1 | 策略目标是「离线线路」 | **降级为 `counter return`（走主表）+ 一条 warn（进程级去重）**，不黑洞 | `nft.uc` 策略生成器 |
| D2 | 回滚要不要整文件恢复 `/etc/config/dhcp` | **不整文件恢复**。`dhcp.uci` 只作诊断留档；回滚后由 `dns.uc:sw_dns_sync()` 按恢复的配置重建 `smartwan_*` ipset 段，再 reload dnsmasq | `snapshot.uc` 恢复流程 |
| D3 | 默认模式下 `meta mark set ct mark` 会把外部 ct mark 位一起拷贝 | **保留**。`respect_foreign_mark=0` 时本插件链在代理之前执行，正常路径下 ct mark 只含本插件位；`=1` 时外部已打标的包已在第二条规则 return | `nft.uc` 规则顺序 |
| D4 | `geo.uc` 的 `sw_geo_apply_hooks()` 与 `model.uc` 的分流合成重复 | **删除** `sw_geo_apply_hooks()` 及其两个内部辅助函数；分流规则唯一来源 = `model.uc:sw_model_geo_split()` + `nft.uc` | `geo.uc`（已删 114 行） |
| D5 | `settings.mode=failover` 下 `balance.mode=operator` 的语义 | **明示不生效**：failover 不生成 GEO 分流、不做运营商优先；写在 `split.js` 说明、README、config-reference、deploy | 文档 + UI |
| D6 | 探测同步阻塞 uloop | **接受**，但约束参数：每 tick 只探 1 条线路，建议 `timeout ≤ 3`、`count ≤ 2`；写入 deploy/troubleshooting | 文档 |

> 说明：D1 的降级语义是「走主路由表（直连）」。若更希望「回落默认调度」，把降级动作从 `return` 改成 `jump sched return` 即可（`nft.uc` 一行）。
---

## 9. 与 Open-Box 共存（liandu2024/Open-Box，2026-12 核实的实现事实）

Open-Box 是闭源一体化透明代理（sing-box / mihomo 双内核），装在 `/opt/open-box`，服务 `openbox` + `openbox-panel`，CLI `open-box`，面板默认端口 `3036`（旧版 `2026`）。它**不是**本插件的竞品，而是上下游关系：Open-Box 决定「走代理还是直连」，smartwan 决定「直连（以及代理出口）走哪条 WAN」。

### 9.1 已核实的实现事实（来源：仓库 README / install.sh / issue #183 / #195）

| 项 | 事实 | 对本插件的影响 |
|---|---|---|
| 占用端口 | 9095（clash API）、7853（DNS 入站）、7854、7891（SOCKS）、面板 3036/2026、53/22/80/443 视为保留 | 本插件不监听任何端口，无冲突 |
| 内核旁路 mark | **`0x2024`**：内核（sing-box / mihomo）给自身出站套接字打此 mark，`auto_redirect` 规则见到它 `return`（来源：issue #183 用户实测——用同值 mark 实现"不进内核"）。**如果你用的内核版本或自编译内核改成别的值，请把它加进 `settings.reserved_marks`**；可用 `nft list ruleset | grep -n "meta mark"` 与 `ss -tnp` 对照确认 | 本插件默认 mask `0xff0000`（bit16-23）与 `0x2024` 不重叠；但**绝不能改写**该 mark，否则代理出站会被自己重新劫持 |
| 入口放行 | 「直连不进内核」默认开，用 nftables 集合在入口放行直连目标（集合带超时、按 DNS 应答维护） | 本插件只在自有 `inet smartwan` 表打 mark，不做 verdict，不干扰 |
| TUN | `openbox-tun` 172.19.0.1/30；FakeIP 默认 `198.19.0.0/16` | FakeIP 目标一律进内核，本插件对它的选线无意义 → 建议排除 |
| 路由 | 内核出站自己选路；用户/内核可用 `ip rule`（issue #195 里用户手工加 `priority 100` 做 TUN 旁路） | 本插件默认 `ip rule priority = rule_priority + i`（100..115），**可能与手工/内核规则同优先级** → 需自动避让 |
| DNS | 三种模式：`dnsmasq 转发`（dnsmasq → 7853）/`防火墙劫持`（nft redirect 53）/`关闭` | **域名分流（dnsmasq nftset）只在"dnsmasq 转发"模式下可靠**：劫持模式下 dnsmasq 不在解析链路上，本插件的域名集合收不到元素 |
| 依赖 | kmod-tun / kmod-nft-queue / kmod-nft-nat / kmod-veth / ip-full / ca-bundle | 与本插件依赖无冲突；两边都装 `ip-full` 正常 |
| 安装/卸载 | 只动 `/opt/open-box` 与自己的服务/LuCI 文件；卸载默认保留 `/opt/open-box/data` | 与本插件的 nft 表、ip rule、`/etc/config/*` 互不重叠 |

### 9.2 共存规则（本插件的硬约束）

1. **mark 分层**：本插件只写 `0x10000 + i*0x1000`（mask `0xff0000`）；新增 `settings.reserved_marks`（默认 `0x2024`），在 `pre`/`out` 链**最前面**生成 `meta mark <值> return`，绝不改写这些 mark。
2. **表名隔离**：只用 `inet smartwan`；Open-Box 的表名（`openbox`/`sing-box`/`mihomo` 等）只读不写。
3. **ip rule 避让**（按实现口径）：`rule_priority` 默认 100，下发前扫描 `ip rule show` / `ip -6 rule show`，若 `[base, base+15]` 区间内存在**非本插件**规则（本插件规则按 `fwmark <mark>/<mask>` 与 `lookup <table_start..+15>` 识别），则 **+50 步进顺延**找下一个空闲的 16 宽窗口，最多试 **20** 次；全占用则回退原 base 并 warn。生效基数通过 `sw_route_apply()` 的返回字段 `rule_priority` 暴露，并写入 `applied.json`（全局 `settings.rule_priority` + 每条记录的 `rule_base`/`prio`）；UI 读 `@.applied[*].rule_base`。
4. **FakeIP 排除**：`settings.fakeip_cidr`（默认 `198.19.0.0/16`）内的目标不打 mark（`ip daddr @fakeip return` + v6 对应），让内核接管；UI 可改。
5. **DNS 模式**：如果检测到 Open-Box 的 DNS 为「防火墙劫持」，域名分流自动降级（`status.dns.nftset=false` + warn），文档给出两种解法（改用 dnsmasq 转发模式 / 只用 IP 策略）。
6. **推荐组合**（写进 UI 提示与文档）：
   - **Open-Box 管分流、smartwan 管多线** → `settings.mode=failover`（不做 GEO 分流与运营商优先）+ `respect_foreign_mark=1`（代理优先，外部 mark 一律不碰）+ `cn_direct=0`。这是最稳的组合。
   - **smartwan 先选线（默认）** → 保留 `mode=router` + `respect_foreign_mark=0`，但依赖上面的 `reserved_marks`/`fakeip_cidr`/`ip rule 避让` 三条兜底。
7. **审计**：`proxy.uc` 的 `sw_proxy_audit()` 增加 Open-Box 专项检测：`/opt/open-box` 是否存在、`/etc/init.d/openbox{,-panel}` 是否启用、`openbox-tun` 接口、`nft list tables` 里的 `openbox|sing-box|mihomo`、`ip rule` 与 mark 冲突、DNS 模式（读 `/opt/open-box/etc/config.json` 若可读，否则按端口 7853/53 监听关系推断）、端口占用。

### 9.3 部署形态前提

- **smartwan 必须装在「有多个 WAN 直连出口」的那台设备上，并作为主路由/网关**：多线选路依赖 `ip rule` + 每线独立路由表 + fw4 zone masquerade（按出口取源地址）。
- Open-Box 若作**旁路由**（终端网关指向它），smartwan 的多线策略对它没有意义（旁路由只看到一条上游），此时只需在旁路由侧保留 Open-Box，把 smartwan 从该机卸载或 `mode=failover`。
- Open-Box 作主路由同机代理时：LAN zone 的 masquerade 由 fw4 统一做，smartwan 不额外做 NAT，二者不冲突。

### 9.4 明确不做的

- 不修改/接管 Open-Box 的 nft 表、TUN 路由、DNS 配置、面板与数据目录。
- 不参与「代理还是直连」的判定（那是 Open-Box 的职责）。
- 不要求 Open-Box 感知本插件；两者只通过「路由结果」耦合：Open-Box 出站套接字（mark 0x2024）由本插件按多线策略选 WAN，其余直连流量由本插件按线选路。