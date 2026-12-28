# smartwan 设计文档（v1.0 契约）

> 目标平台：OpenWrt 25.12（fw4 / nftables，LuCI 全 JS + rpcd/ucode）
> 对标：iKuai 软路由的「多线负载 + 策略路由 + 线路检测」
> 本文是**开发契约**：uci 字段、数据面结构、进程间接口、文件布局一旦写入此处，各模块必须严格遵守。
> v2 扩展见 `docs/design-v2.md`（运营商识别 / GEO 分流 / 代理共存 / 事务回滚）。

---

## 1. 设计取舍（为什么不用 mwan3/pbr）

| 关注点 | mwan3 2.12（25.12 分支） | pbr | smartwan（本方案） |
|---|---|---|---|
| 防火墙后端 | iptables + ipset（legacy 兼容层） | nftables(ucode) | **nftables 原生，独立 `inet smartwan` 表** |
| 负载均衡 | 权重概率（statistic 模块） | 无 | **`numgen random` + `map` 加权调度** |
| 线路检测 | 独立 mwan3track（shell + LD_PRELOAD） | 无 | **C 探测器（SO_MARK/SO_BINDTODEVICE，毫秒级 RTT）** |
| 策略路由 | IP/端口 | IP/MAC/端口/域名 | IP/MAC/端口/域名/协议 + 优先级 |
| 域名分流 | 需自拼 ipset | nftset | **dnsmasq nftset → nft set** |
| IPv6 | 弱 | 部分 | **双栈同一 mark/表号** |
| UI | 简陋 | 一般 | iKuai 风格中文界面 |

**核心思路**：每条线路 = 一个 fwmark + 一个路由表 + `ip rule`；nftables 只做「给新连接选线并打 mark + 回程恢复 mark」，其余交给内核。不做 NAT（沿用 fw4 的 zone masquerade）。

---

## 2. 命名与常量

| 项 | 值 | 说明 |
|---|---|---|
| uci 配置文件 | `/etc/config/smartwan` | 唯一配置源 |
| nft 表 | `inet smartwan` | 自有表，不放进 `inet fw4`，避免被 fw4 reload 影响 |
| nft 链 | `pre` / `out` | `type filter hook prerouting priority -190`（v1 实现为 `-5`，v2 起按共存策略调整） / `type route hook output priority -190` |
| fwmark 基址 | `0x10000`（可配） | 落在 bit16 起，避开 fw4 的 mark 使用区 |
| fwmark 掩码 | `0xff0000`（可配） | 线路 i 的 mark = `base + i * 0x1000` |
| 路由表号 | `100 + i`（可配基址） | `ip rule fwmark <mark>/<mask> table <100+i> priority <100+i>` |
| 最大线路数 | 16（i = 0..15） | mark 空间与表号空间足够，v1 硬限制 |
| 运行目录 | `/var/run/smartwan/` | 状态、锁、生成物 |
| 日志 | `logger -t smartwan`（`ulog` 模块，tag `smartwan`） | |
| 独立状态 | `/var/run/smartwan/status.json` | 探测器/守护进程链路状态快照 |

**线路索引约定**：索引 = 该 `config interface` 在 uci 中出现的顺序（`uci foreach` 顺序），保证 mark/表号稳定；新增线路若插入中间会重排 mark —— 由 `reconfigure` 全量重下发，允许短暂重排。

---

## 3. uci 配置模型

### 3.1 `config settings 'settings'`

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `enabled` | bool | `1` | 总开关 |
| `ipv6` | bool | `1` | 是否下发 IPv6 路由规则 |
| `mark` | hex | `0x10000` | fwmark 基址（十六进制字符串） |
| `mark_mask` | hex | `0xff0000` | fwmark 掩码 |
| `table_start` | int | `100` | 路由表号基址 |
| `switch_mode` | enum | `secured` | `fast` 在线路下线时按标记清理旧连接，`secured` 保留旧会话直到自然结束 |
| `sticky` | int | `600` | 会话保持秒数（用于 UDP 类 conntrack 兜底设置，提示 UI） |
| `default_target` | enum | `balance` | 未命中策略时的动作：`balance` / `main`（走主表） |

### 3.2 `config interface '<name>'`

`<name>` 为**逻辑线路名**（≤15 字符，`[A-Za-z0-9_]`），用于策略引用与 UI 展示。

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `network` | string | — | `/etc/config/network` 中的接口名（如 `wan`、`wan2`） |
| `label` | string | 空 | 显示名（如「联通500M」），可为中文 |
| `enabled` | bool | `1` | |
| `family` | enum | `both` | `ipv4` / `ipv6` / `both` |
| `weight` | int | `1` | 1..100，负载权重 |
| `standby` | bool | `0` | 备用线路：仅当所有非 standby 线路都不可用时参与调度 |
| `track` | list | `1.1.1.1`, `223.5.5.5` | 探测目标（可空 → 不做探测，视为常在线） |
| `track_method` | enum | `icmp` | `icmp` / `tcp` / `dns` |
| `track_port` | int | `443` | `tcp`/`dns` 方法的端口 |
| `interval` | int | `10` | 正常探测间隔（秒） |
| `failure_interval` | int | `3` | 失败态探测间隔 |
| `recovery_interval` | int | `5` | 恢复中探测间隔 |
| `timeout` | int | `2` | 单次探测超时（秒） |
| `count` | int | `1` | 每轮发几个探测包 |
| `reliability` | int | `1` | 需多少个目标成功才算线路可用 |
| `down` | int | `3` | 连续 N 轮不可用 → 下线 |
| `up` | int | `3` | 连续 N 轮可用 → 上线（抖动抑制） |
| `latency_fail` | int | `300` | 延迟超过此值(ms)判为质量差 |
| `latency_recover` | int | `150` | 延迟低于此值(ms)判为恢复 |
| `loss_fail` | int | `40` | 丢包率超过此值(%)判为质量差 |
| `loss_recover` | int | `10` | 丢包率低于此值(%)判为恢复 |
| `quality_check` | bool | `0` | 是否启用质量（延迟/丢包）打分 |
| `flush_conntrack` | bool | `1` | 该线路下线时是否 flush 其会话 |

### 3.3 `config balance 'balance'`

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `enabled` | bool | `1` | |
| `mode` | enum | `weighted` | `weighted`=按权重随机（新连接）；`failover`=只看第一条可用；`hash`=按 源IP+目的IP hash 粘滞 |
| `members` | list | 空=全部启用线路 | 参与的线路名 |
| `sticky` | int | `0` | 会话保持提示（0 = 用 settings.sticky） |

### 3.4 `config policy '<name>'`

规则按 `priority` 升序匹配，同一 priority 按 uci 顺序。

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `enabled` | bool | `1` | |
| `priority` | int | `100` | 越小越优先（1..9999） |
| `label` | string | 空 | 备注（中文） |
| `src_ip` | list | 空 | 源地址段（CIDR 或 IP） |
| `src_mac` | list | 空 | 源 MAC（`AA:BB:CC:DD:EE:FF`） |
| `src_port` | string | 空 | 空格分隔，支持 `8000-8100` |
| `dst_ip` | list | 空 | 目的地址段 |
| `dst_domain` | list | 空 | 域名（走 dnsmasq nftset，需 `dnsmasq-full`） |
| `dst_port` | string | 空 | 空格分隔，支持范围 |
| `proto` | list | 空 | `tcp` `udp` `icmp` `icmpv6`；空=不限 |
| `target` | enum | `balance` | `<线路名>` / `balance` / `main`（不进 smartwan 选线） / `block`（丢弃） |
| `schedule` | string | 空 | 预留（`HH:MM-HH:MM`），v1 不实现，读取时忽略 |
| `counter` | bool | `1` | 是否为该规则生成 nft 计数器（UI 显示命中） |

### 3.5 默认配置示例（随包安装）

见 `smartwan/files/etc/config/smartwan`。

---

## 4. 数据面

### 4.1 nftables 结构（每次 reconfigure 全量重生成，`nft -f` 原子替换）

```nft
table inet smartwan {
    # ---- 域名集合：每条含 dst_domain 的策略规则一对（v4/v6）
    set d_p1_v4 { type ipv4_addr; flags interval; }
    set d_p1_v6 { type ipv6_addr; flags interval; }

    chain pre {                       # hook prerouting priority -190
        type filter hook prerouting priority -190; policy accept;

        # 1) 已建立会话：从 conntrack 恢复 mark（含回程包）
        ct mark != 0x0 meta mark set ct mark return

        # 2) 已打过 mark 的包不重复处理（保证探测/自身流量幂等）
        meta mark and 0xff0000 != 0x0 return

        # 3) 策略规则（按优先级，命中即写 mark 并 return）
        #    <match> counter meta mark set 0x11000 ct mark set meta mark return
        #    block: <match> counter drop
        # 4) 默认负载（weighted 模式：加权随机；精确键 map，不用区间键）
        meta mark set numgen random mod 5 map { 0 : 0x11000, 1 : 0x11000,
                                               2 : 0x11000, 3 : 0x12000,
                                               4 : 0x12000 } \
            ct mark set meta mark return
    }
```

**关键约定**
- 命中后必须写 mark **并且** `ct mark set meta mark`：前者让本包立刻走对应路由表，后者让整条会话粘住并让回程包可恢复。
- `pre` 中 `drop`（block 目标）会拦截该会话的新连接；已建立会话不受影响（第 1 条先 return）——符合 iKuai 行为。
- 规则生成器必须转义/校验输入（MAC 大小写统一、CIDR 校验），非法字段记录告警并跳过该条策略，不生成半截规则。
- 计数器：策略规则使用 `counter` 语句，`nft list` 读出命中数供 UI 展示。
- 加权调度用 `map`（不是 `vmap`，`vmap` 只能映射 verdict）；链优先级用**整数**（`priority -190`），不要写 `priority mangle - 5` 这类符号算术（`mangle` 本身是 -150，再减会跑到 conntrack 之前导致 `ct mark` 不可用）。

### 4.2 加权调度（`numgen random mod N map { … }`）

- `N = Σ 参与调度线路的 weight`；用**精确数值键**（权重 3 就重复 3 个键）映射到各线路 mark，避免 interval map 的兼容性问题。
- `N > 64` 时先按最大公约数约简，仍超限则等比缩放到 ≤64，保证每条线路至少 1 份。
- `standby` 线路默认不参与；若所有主线路都不可用，则 standby 参与重新计算。
- `failover` 模式：只把「当前最优可用线路」映射上去。
- `hash` 模式：`jhash ip saddr . ip daddr mod N map {…}`（IPv6 用 `ip6 saddr . ip6 daddr`；只用 4 字节整数倍的字段，保证拼接长度合法）。
- 位运算一律用关键字 `and`（`meta mark and 0xff0000 != 0x0`），不用 `&`，避免优先级问题。
- 没有可用线路时：`return`（走主表，避免断网级联）。

### 4.3 路由规则（`route.uc` 维护，幂等）

对每条线路 i：
```sh
ip  route replace default via <gw4> dev <dev> src <src4> table <T>   # 仅有 v4
ip -6 route replace default via <gw6> dev <dev> src <src6> table <T> # 仅有 v6
ip    rule add fwmark <mark>/<mask> table <T> priority <T>
ip -6 rule add fwmark <mark>/<mask> table <T> priority <T>
```
- `gw/dev/src` 来自 `ubus call network.interface.<network> status`（`route` 数组里 `target=0.0.0.0/0` 的 `nexthop`、`l3_device`、`source`）。
- 接口无默认路由（未拨上号）→ 不下发，标记 `state=down`。
- 清理：对比 `/var/run/smartwan/applied.json` 的旧表号，`ip rule del` + `ip route flush table` + `table` 置空。
- 切线路/下线时的会话处理：
  - `switch_mode=fast` 且线路启用 `flush_conntrack` 时，仅执行 `conntrack -D --mark <mark>/<mask>`。标记或掩码无效时跳过，失败不扩大范围。
  - `switch_mode=secured`：不 flush，让旧会话自然消亡（源 IP 已变化的会话会被内核回退，注意记录日志）

### 4.4 域名分流

**不走 `/etc/dnsmasq.d/*.conf`**（OpenWrt 的 dnsmasq 配置由 init 从 uci 生成，conf-dir 指向 `/tmp/dnsmasq.d`，直接写文件会在 reload 时被覆盖）。正确做法：由 `dns.uc` 维护 `/etc/config/dhcp` 中的 `config ipset` 段——这是 OpenWrt 官方支持的 nftset 通道（已核实 25.12 的 `dnsmasq.init` 中 `dnsmasq_ipset_add()`）：

```
config ipset 'smartwan_d_p1'
	option table 'smartwan'
	option table_family 'inet'
	list name 'd_p1_v4'
	list name 'd_p1_v6'
	list domain 'example.com'
	list domain 'foo.com'
```

init 会生成：`--nftset=/example.com/4#inet#smartwan#d_p1_v4,6#inet#smartwan#d_p1_v6`
（地址族由 `nft -t list set inet smartwan <set>` 的 type 推断，也会从 set 名后缀 `_v4`/`_v6` 推断 → **集合必须保持 `d_<策略名>_v4` / `d_<策略名>_v6` 命名**。）

- `sw_dns_sync()`：先删除 `/etc/config/dhcp` 中所有名为 `smartwan_*` 的 `ipset` 段，再按含 `dst_domain` 的策略重建，最后 `commit`；内容有变化才 `/etc/init.d/dnsmasq reload`。
- 能力检测：`dnsmasq --version` 的 "Compiler options" 含 `nftset`（即 `dnsmasq-full`）。不支持时：记 warn、不写段、`status.dns.nftset=false`，UI 标注域名分流不可用。
- 集合必须在 dnsmasq 写入前就存在 → nft 全量重下发时先建集合，再 reload dnsmasq。

### 4.5 NAT

**不做**。要求所有成员接口属于一个带 `masquerade` 的 firewall zone（默认 `wan`）。`masquerade` 会按出口设备取源地址，天然正确。文档中明确此前提。

---

## 5. 健康检测（`smartwan-probe` + `health.uc`）

### 5.1 C 探测器 CLI 契约

```
smartwan-probe [options] <target>...
  -4 | -6              地址族（默认 -4）
  -i, --ifname NAME    绑定设备（SO_BINDTODEVICE）
  -m, --mark 0xNNNN    设置 SO_MARK（fwmark）
  -M, --method icmp|tcp|dns   默认 icmp
  -p, --port N         tcp/dns 端口（默认 443 / 53）
  -c, --count N        每目标探测次数（默认 1）
  -t, --timeout S      单次超时秒（默认 2）
  -J, --json           输出 JSON（默认人类可读）
```
输出（`-J`）：
```json
{"ifname":"wan2","mark":"0x12000","results":[
  {"target":"1.1.1.1","ok":true,"sent":3,"recv":3,"loss":0,"rtt_avg":12.4,"rtt_min":11.8,"rtt_max":13.1}
]}
```
退出码：0=至少一个目标 ok；1=全部失败；2=参数/权限错误。

实现要点：
- 单进程内自建 ICMP/UDP socket，`setsockopt(SO_BINDTODEVICE)` + `setsockopt(SO_MARK)` + `bind()` 到源地址（`--src` 可选，从 ubus 状态取）。
- 用 `poll()` 等待回包并统计 RTT；ICMP id = pid，序列号自增。
- 由 root 守护进程调用，文件权限 0700。
- `-M dns`：发 A 查询到 `target:port`（UDP），收到任意应答即判定连通。

### 5.2 打分状态机（`health.uc`）

```
每轮：probe → 若 ok_count >= reliability 则 success，否则 fail
quality_check=1 时：success 还要满足 rtt_avg <= latency_fail 且 loss <= loss_fail
score ∈ [0, down+up]，初值 down+up（在线）
fail  : score--,  score==up → disconnecting ; score<up → offline
success: score++,  score==up → connecting   ; score>up → online
间隔：normal→interval, 失败态→failure_interval, 恢复中→recovery_interval
```
状态：`online` / `degraded`（质量差但仍通）/ `offline` / `disabled`（接口不存在/未启用/无默认路由）。
任一对外状态变化 → 回调主进程 `sw_on_state_change(name, old, new)` → 重新生成 nft + 重下发路由（+ 可选 flush conntrack）。

---

## 6. 进程与接口

### 6.1 进程

| 进程 | 说明 |
|---|---|
| `/usr/sbin/smartwand` | ucode 守护进程；uloop + ubus 对象 `smartwan`；持有唯一写锁（`/var/run/smartwan/lock`） |
| `/usr/sbin/smartwan` | shell CLI：`status` `iface` `switch` `flush` `diag` `apply` `log` |
| `/usr/sbin/smartwan-probe` | C 探测器 |
| `/etc/init.d/smartwan` | procd：`respawn`，`reload` → `ubus call smartwan reconfigure` |
| `/etc/hotplug.d/iface/90-smartwan` | `ifup/ifdown` → `ubus call smartwan notify '{"action":"ifup","interface":"..."}'` |

### 6.2 ucode 模块加载方式（重要）

**不使用 `import`/`require` 加载本地文件**，统一用 `include("/usr/share/smartwan/<file>.uc")`：被包含文件里的顶层 `function foo()` 即成为全局函数，`smartwand` 按固定顺序 include。这样每个文件可独立修改、互不冲突。

include 顺序（`smartwand`）：
```
common.uc → model.uc → route.uc → nft.uc → dns.uc → health.uc
```
（v2 起为：common → model → geo → route → nft → dns → health → snapshot → txn → proxy → diag）

### 6.3 各文件导出的全局函数（契约）

**common.uc**
```uc
function sw_log(level /* "info"|"notice"|"warn"|"err"|"debug" */, msg)
function sw_bool(v)                      // uci 字符串 → bool
function sw_state_dir()                  // "/var/run/smartwan"
function sw_run(cmd, timeout)            // -> { code, out }   基于 popen()
function sw_read_json(path)              // 失败返回 null
function sw_write_json(path, obj)        // 原子写（tmp + rename）
function sw_mono()                       // monotonic 秒（整数）
function sw_hex(v) / sw_hexstr(n)        // 0x10000 <-> "0x10000"
function sw_parse_ports(str)             // "80 443 8000-8100" -> nft 集合字面量 "{ 80, 443, 8000-8100 }"
function sw_validate_cidr(s)、sw_validate_mac(s)、sw_validate_domain(s)  // -> bool
```

**model.uc**
```uc
function sw_model_load()                 // 见 3.x，返回完整模型（含派生 mark/table/index）
function sw_model_iface(m, name)         // 取单条线路
function sw_model_effective(m, status)   // 合并运行态：过滤 disabled/offline，按 standby 规则算调度集合
function sw_model_policy_targets(m)      // 校验 target，返回归一化后的策略数组（非法项丢弃并记日志）
```

模型结构（JS 字面量示意）：
```js
{
  settings: { enabled, ipv6, mark, mark_mask, table_start, switch_mode, sticky, default_target },
  ifaces: [{ index, name, network, label, enabled, family, weight, standby, track:[], method, port,
             interval, failure_interval, recovery_interval, timeout, count, reliability,
             down, up, latency_fail, latency_recover, loss_fail, loss_recover, quality_check,
             flush_conntrack, mark, table }],
  balance: { enabled, mode, members: [], sticky },
  policies: [{ name, enabled, priority, label, src_ip:[], src_mac:[], src_port, dst_ip:[],
               dst_domain:[], dst_port, proto:[], target, counter }],
  byName: { name: iface }
}
```

**route.uc**
```uc
function sw_route_status(network)        // ubus 查询 -> { up, dev, src4, gw4, src6, gw6 }
function sw_route_apply(m, status)       // 幂等下发 ip route / ip rule；返回 { applied:[...], errors:[] }
function sw_route_cleanup(applied)       // 清理不再需要的规则/表
function sw_route_flush_conntrack(mark, mask)  // 只清理指定线路标记匹配的会话
```

**nft.uc**
```uc
function sw_nft_apply(m, status)         // 生成 /var/run/smartwan/ruleset.nft 并 nft -f；返回 { ok, errors:[] }
function sw_nft_counters()               // nft -j list table inet smartwan -> 策略命中数 map
function sw_nft_clear()                  // 删除本表
```

**dns.uc**
```uc
function sw_dns_sync(m)                  // 维护 /etc/config/dhcp 的 smartwan_* ipset 段并 reload dnsmasq
function sw_dns_clear()
```

**health.uc**
```uc
function sw_health_start(m, on_change)   // 起 uloop 定时器；on_change(name, oldState, newState)
function sw_health_probe_now(m, name)    // 立即探测一次，返回结果（供 ubus probe/diag）
function sw_health_status()              // 当前内存态快照（写 status.json）
function sw_health_stop()
```

### 6.4 ubus 对象 `smartwan`

| 方法 | 参数 | 返回 |
|---|---|---|
| `status` | `{ interface? }` | `{ enabled, uptime, generation, applied:{nft,route}, override, ifaces:{name:{...}}, balance:{...}, counters:{}, dns:{nftset:bool} }` |
| `interfaces` | — | `{ ifaces:[...] }`（uci 定义 + 运行态） |
| `reconfigure` | — | `{ ok, errors }`（重读 uci、全量重下发） |
| `switch` | `{ interface }` | `{ ok }` 临时只走该线路（`override`；`reconfigure`/重启后清除） |
| `flush` | `{ interface? }` | `{ ok, flushed, errors }`，省略 interface 时逐条清理已启用线路 |
| `probe` | `{ interface }` | 单次探测明细（同 5.1 JSON） |
| `notify` | `{ action, interface }` | `{ ok }`（hotplug 事件；`action` = ifup/ifdown） |
| `log` | `{ lines? }` | `{ lines:[...] }`（最近 N 行日志） |

`status.ifaces[name]` 字段：
```js
{ state:'online'|'degraded'|'offline'|'disabled', score, latency, loss,
  last_change, probes:[{target,ok,rtt,loss}], dev, src4, gw4, src6, gw6,
  rx_bytes, tx_bytes, sample_time, weight, standby, scheduled:true|false, managed:true }
```
（`rx_bytes`/`tx_bytes` 读 `/sys/class/net/<dev>/statistics/`，UI 自行算速率）

### 6.5 状态文件

`/var/run/smartwan/status.json`
```json
{ "generation": 7, "updated": 1765..., "override": null,
  "ifaces": { "wan2": { "state":"online", "score":6, "latency":12.4, "loss":0,
                        "last_change":1765..., "probes":[{"target":"1.1.1.1","ok":true,"rtt":12.4}] } } }
```

---

## 7. LuCI（`luci-app-smartwan`）

页面（`htdocs/luci-static/resources/view/smartwan/*.js`）：

| 文件 | 菜单 | 内容 |
|---|---|---|
| `overview.js` | 状态 → smartwan 概览 | 线路卡片（状态/实时速率/延迟/丢包/权重/是否参与调度）、一键切换、全局开关、事件日志尾 |
| `interfaces.js` | 网络 → SmartWan → 线路 | `form.GridSection` 编辑 uci `interface` 段（含探测参数、权重、备用） |
| `balance.js` | 网络 → SmartWan → 负载均衡 | `balance` 段：模式、成员勾选、会话保持 |
| `policies.js` | 网络 → SmartWan → 策略路由 | `policy` 段表格（priority、匹配条件、目标），支持上移/下移改 priority |
| `domains.js` | 网络 → SmartWan → 域名分流 | 汇总所有 `dst_domain`，按策略分组展示；提供批量导入文本 |
| `log.js` | 状态 → smartwan 日志 | `ubus smartwan log` 输出 |

约束：
- 只用 LuCI 客户端 API：`view.extend({load, render})`、`form.Map/GridSection`、`rpc.declare({object:'smartwan'})`、`poll.add()`、`E()`、`_()`。
- 不引用任何 `view/mwan3/*` 样式；自带 `smartwan.css`（放 `htdocs/luci-static/resources/view/smartwan/smartwan.css`）。
- ACL（`root/usr/share/rpcd/acl.d/luci-app-smartwan.json`）：`ubus.smartwan`（全部方法）+ `uci.smartwan`（read/write）+ `service.smartwan`（read/restart）。
- 菜单（`root/usr/share/luci/menu.d/luci-app-smartwan.json`）：一级「网络 → SmartWan」，二级 5 项；权限 `luci-app-smartwan`。
- 中文文案：`po/zh-cn/smartwan.po` + `po/templates/smartwan.pot`，源码里 `_()` 直接写中文原文。

---

## 8. 包与构建

### 8.1 依赖

```
smartwan:
  +ip +nftables +conntrack +ucode +ucode-mod-fs +ucode-mod-uci +ucode-mod-ubus
  +ucode-mod-uloop +ucode-mod-log +ucode-mod-socket +ucode-mod-netaddr
  +libubox +jshn +procd
  推荐: +dnsmasq-full（域名分流）
luci-app-smartwan:
  +luci-base +smartwan
```

`smartwan` 需要编译 `src/smartwan-probe.c`（及 v2 的 `src/smartwan-cidr.c`）→ **架构相关包**；CI 按目标架构分别编译。

### 8.2 产物

`smartwan_<ver>_<arch>.ipk`、`luci-app-smartwan_<ver>_all.ipk`；`feeds.conf` 可直接 `src-link smartwan <path>`。

### 8.3 CI（`.github/workflows/build.yml`）

- **两阶段**：先 `build-primary` 只编 `x86_64 + ipk` 作探针，绿了再由
  `build-rest`（`needs: build-primary`）并行其余 5 个组合（3 架构 × apk/ipk 减去探针那一个）。
  共同错误只烧一份 runner 时间，红叉也只出现一次，日志短、好读。
- 矩阵里的架构：`x86_64`（x86/64）、`aarch64_generic`（armsr/armv8）、
  `mipsel_24kc`（ramips/mt7621）；每种都要 apk 与 ipk 两种格式
  （25.12 官方是 apk，Kwrt 一类自制固件仍是 opkg）。
- 用官方 SDK：`./scripts/feeds update -a; ./scripts/feeds install smartwan luci-app-smartwan; make defconfig; make package/...`
  —— 这套流水线在 `scripts/ci-build.sh`，两个 build job 共用一份。
- 产物核对在 `scripts/ci-verify-pkg.sh`，**不绑包封装格式**（25.12 的 `.apk` 是
  apk-tools v3 的 ADB 二进制封装，tar 类工具列不出内容），核对的是打包载荷目录。
- 额外 job：`x86_64` 产物 + OpenWrt 官方 x86-64 rootfs → QEMU 里安装包，跑冒烟脚本 `scripts/smoke.sh`。
- 上传 artifact（`pkg-<arch>-<fmt>`）

---

## 9. 非目标（v1 不做）

- NAT/端口映射（沿用 fw4 zone）
- 多拨（mwan/pppoe 扩展）
- 流控/QoS（`smartwan-qos` 留到 v2，tc + cake）
- 应用识别、时间计划策略（`schedule` 字段预留）
- 会话数均衡（nftables 无法原生表达，文档说明用 `weighted` 近似）

---

## 10. 风险与对策

| 风险 | 对策 |
|---|---|
| fw4 与本表并发 reload | 本表独立；切换用单次 `nft -f` 原子事务；`/var/run/smartwan/lock` 串行化所有下发 |
| 本机出站流量被错误打标（DHCP/PPPoE/NTP） | `out` 链仅处理「未打标 + 非成员设备出向」的包；探测器自身带 mark 故被第 2 条规则跳过 |
| PPPoE 重拨导致网关/源 IP 变化 | 监听 hotplug ifup；每次 reconfigure 重新 ubus 查询网关 |
| conntrack 清理打断业务 | 默认 `switch_mode=secured`（保留会话）；`fast` 模式在 UI 上明示风险 |
| 域名分流依赖 dnsmasq-full | 运行时检测 `dnsmasq --version`，缺失则禁用域名匹配并告警 |
| ucode 版本差异 | 只用 22.03+ 稳定 API（`include`、`popen`、`cursor`、`ubus`、`uloop`、`ulog`） |
| nft 语法兼容 | 链优先级用整数、加权用 `map`+精确键、位运算用 `and`、jhash 只用 4 字节整数倍字段；`nft -c -f` 预检失败自动回滚 |
