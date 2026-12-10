# smartwan 排障手册（v2）

面向 OpenWrt 25.12（fw4 / nftables）上的 smartwan v2。字段含义见
[config-reference.md](config-reference.md)，部署步骤见 [deploy.md](deploy.md)，
设计契约见 [design.md](design.md) / [design-v2.md](design-v2.md)。

阅读顺序建议：**先跑一次 `smartwan diag`**（第 8 节），它把 nft 表、ip rule/route、
本插件 mark 的 conntrack、日志尾、GEO 状态、快照列表一次性打出来，大多数问题一眼就能定位。
与 Open-Box / sing-box / mihomo 共存的问题（mark `0x2024`、FakeIP、`ip rule` 冲突、DNS 模式）见第 7 节。

---

## 1. 线路运营商识别不到（`operator=unknown`）

### 先说清楚识别方式（1.0.7 起）

| 线路类型 | 识别方式 |
|---|---|
| **IPv4 线路**（`family` 为 `ipv4`/`both` 且有 v4 地址） | **走这条线路**访问 `https://myip.ipip.net/json`，用返回的出口公网 IP 与归属运营商定案 |
| **IPv6 线路** | GEO 库按公网 IP 做最长前缀匹配（和以前一样） |
| 手填 `interface.operator` | 直接采用，优先级最高 |

### 症状

```sh
ubus call smartwan status | jsonfilter -e '@.ifaces'
# 期望看到 "operator":"telecom"、"operator_source":"ipip" 之类；实际是 "operator":"unknown"
```

LuCI「网络 → SmartWan → 线路」里运营商列显示 `unknown`；`balance.mode='operator'`
的运营商优先调度完全不生效。

### 排查（按概率排序）

```sh
# ① 实测到底成没成？（IPv4 线路，最快的一步）
cat /var/run/smartwan/operator.json
#   ok=true  → 识别成功，看 operator/ip/org 是否符合预期
#   ok=false → 看 error 字段；成功结果缓存 6 小时，失败缓存 10 分钟

# ② 手动跑一遍，看是「线路不通」还是「域名解析不了」
curl -4 -s -m 8 --interface pppoe-wan1 https://myip.ipip.net/json
#   有 JSON 返回 {"ret":"ok","data":{"ip":"...","location":[...]}} → 说明这条线路可用，
#   那问题在插件里（看 logread -e '运营商识别'）
#   卡住/报错 → 换线路名再试；都失败说明 PPPoE 没拨通或该线路本身没网

# ③ 接口域名解析不了？（插件用 settings.dns_servers[0] 查 A 记录，不经过 dnsmasq）
nslookup -query=a myip.ipip.net 223.5.5.5
#   没有 Address → 上游不通，检查 uci show smartwan.settings.dns_servers 与本机 DNS

# ④ IPv6 线路 / 实测失败回落 GEO 库：库有没有数据？
smartwan geo status
nft list set inet smartwan isp_telecom_v4 | head -n 5
#   count 全是 0 → 库是空的，看第 2 节

# ⑤ 该 IP 到底在不在库里（.nft 元素文件可以直接当 --db 用）
/usr/sbin/smartwan-cidr check --family 4 --db /usr/share/smartwan/data/telecom_v4.nft --ip 223.5.5.5
#   命中输出 1，未命中输出 0

# ⑤b 一次问四个运营商库，看哪个先命中（和 geo.uc 的识别顺序一致）
/usr/sbin/smartwan-cidr match --ip 223.5.5.5 \
  --db /usr/share/smartwan/data/telecom_v4.nft \
  --db /usr/share/smartwan/data/unicom_v4.nft \
  --db /usr/share/smartwan/data/mobile_v4.nft \
  --db /usr/share/smartwan/data/cernet_v4.nft
#   输出首个命中的序号（0=telecom 1=unicom 2=mobile 3=cernet），-1 = 四个库都不命中
```

> 日志里搜 `运营商识别` 能看到每一轮的结论：
> `运营商识别（IPv4 走本线路访问 ipip）：线路 wan 出口 183.252.217.120 → 移动（mobile）`
> 或 `线路 wan1 失败（解析不了 myip.ipip.net），回退 GEO 库`。

### 修复

```sh
# 库是空的（仅影响 IPv6 线路与回落路径）→ 先更新（离线导入见第 2 节）
/usr/sbin/smartwan-geo --force

# 想让插件立刻重新实测（正常情况下 6 小时才重测一次）
rm -f /var/run/smartwan/operator.json
ubus call smartwan reconfigure

# 实测和 GEO 都给不出结果（例如小运营商、专线）→ 手填覆盖，最省事且不会被下次更新冲掉
uci set smartwan.wan1.operator='telecom'     # auto/telecom/unicom/mobile/cernet/other
uci commit smartwan
ubus call smartwan reconfigure

# 再确认
ubus call smartwan status | jsonfilter -e '@.ifaces'
```

> GEO 库识别是「最长前缀匹配、命中即返回」，顺序 `telecom → unicom → mobile → cernet`。
> 一个小运营商（如广电/鹏博士）通常不在四个库里 → 属于 `other`，手填即可。
> 有了 ipip 实测之后，IPv4 线路基本不再受这四个库的限制（CGNAT 大内网也能识别）。

---

## 2. GEO 拉取失败 / 数据为空

### 症状

* `smartwan geo update` 返回非 0；`logread -e smartwan` 里有 `geo` 相关错误。
* `smartwan geo status` 里所有集合 `count=0`。
* `nft list set inet smartwan cn_v4` 输出 `elements = { }`。
* 开了 `cn_direct=1` 但「国内直连」不生效（甚至全被当成非国内）。

### 原因与排查

```sh
# ① 手动跑一次，看真实报错（--dry-run 只下载+合并，不落盘）
/usr/sbin/smartwan-geo --dry-run

# ② 下载工具与证书
command -v curl wget
opkg list-installed | grep -E 'ca-bundle|ca-certificates|libustream'

# ③ 直接验证 URL 通不通（默认源）
curl -fL --max-time 20 -o /tmp/cn46.txt \
  https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china46.txt && wc -l /tmp/cn46.txt

# ④ 数据目录里到底有没有文件
ls -l /usr/share/smartwan/data/

# ⑤ 有文件但集合是空的 → include 有没有生效
grep -n 'include' /var/run/smartwan/ruleset.nft
nft list table inet smartwan | grep -n 'set ' | head

# ⑥ 空间够不够（合并临时文件在 /tmp）
df -h /tmp /usr

# ⑦ 集合元数据有没有（sets.json：条数/字节/更新时间；缺了 geo.uc 会退化为现数 .nft）
ls -l /usr/share/smartwan/data/sets.json
cat /usr/share/smartwan/data/sets.json 2>/dev/null | head -n 20
```

### 修复

| 情况 | 处理 |
|---|---|
| 完全没有外网 / DNS | 把 `list source` 换成**本地文件路径**再跑 `smartwan-geo`（最省事），见 [deploy.md 第 10.2 节方法 A](deploy.md)；或手工逐集合导入（方法 B） |
| HTTPS 证书缺失 | `opkg install ca-bundle`；或 `opkg install libustream-openssl` 后重试 |
| 源 URL 变了（GitHub raw 被墙/改名） | `uci del_list smartwan.geo.source='...'` 换成可用镜像，或换成 APNIC 类型源（`名字:apnic:https://ftp.apnic.net/stats/apnic/delegated-apnic-latest`） |
| `/tmp` 空间不足 | `uci set smartwan.geo.auto_update='0'`，在 PC 上合并好再离线导入 |
| 数据文件在但集合空 | `ubus call smartwan geo_reload`；仍空则看 `nft -c -f /var/run/smartwan/ruleset.nft` 报错 |
| `geo status` 条数是旧的 | 手工导入不更新 `sets.json` → `rm -f /usr/share/smartwan/data/sets.json` 让它按 `.nft` 现数，或让 `smartwan-geo` 成功跑一次 |
| 某个源一直失败拖垮整次更新 | 坏源直接从 `list source` 里删掉（一次更新里**任何一个源失败都会整体失败**，这是刻意的原子性） |

```sh
# 典型修复流程（在线）
/usr/sbin/smartwan-geo --dry-run && /usr/sbin/smartwan-geo --force
smartwan geo status
nft list set inet smartwan cn_v4 | head -n 3

# 离线：让 smartwan-geo 直接读本地文件（会自动写 *.nft + sets.json 并 geo_reload）
uci -q delete smartwan.geo.source
uci add_list smartwan.geo.source='cn:cidr:/root/geo/cn46.txt'
uci set smartwan.geo.auto_update='0'
uci commit smartwan
/usr/sbin/smartwan-geo --force
nft list set inet smartwan cn_v4 | head -n 3
```

> ⚠️ **`cn_v4` 为空时不要开 `cn_direct=1`**：非国内规则是 `ip daddr != @cn_v4`，
> 空集合会让它命中所有流量。先确认 `count > 0` 再打开。

---

## 3. 代理流量被误分流（代理没生效 / 国内直连把代理流量也吞了）

### 症状

* 开了 OpenClash / sing-box / PassWall 后，本该走代理的流量走了直连线路；
* 或反过来：国内网站也被塞进代理；
* `conntrack -L -m <smartwan mark>` 里能看到本该由代理处理的会话。

### 排查

```sh
# ① 共存姿态（respect_foreign_mark 默认 0 = smartwan 先选线；1 = 代理优先）
uci get smartwan.settings.enabled
uci get smartwan.settings.respect_foreign_mark
uci get smartwan.settings.rule_priority        # ip rule 优先级基数（默认 100）
uci get smartwan.settings.mode
uci get smartwan.settings.proxy_mark

# ② 链优先级与链首三条规则：默认 -190（smartwan 先选线），=1 时 -145（代理优先）
nft list chain inet smartwan pre | head -n 20
#   只有 respect_foreign_mark=1 时第 3 条才是 `meta mark != 0x0 return`

# ③ 谁的表/规则在抢（只读审计）
smartwan audit

# ④ 对比两边的会话
conntrack -L -m 0x10000 2>/dev/null | head -n 5      # 本插件 mark（示例基址）
conntrack -L 2>/dev/null | grep -c ESTABLISHED

# ⑤ 代理插件自己的规则还在不在（含它的 ip rule 优先级，通常 1000+）
nft list tables | grep -E 'openclash|sing-box|passwall|openbox|mihomo'
ip rule show
```

### 修复

```sh
# A) 最安全：smartwan 只做多线故障切换，分流全交给代理
uci set smartwan.settings.mode='failover'
uci set smartwan.settings.respect_foreign_mark='1'
uci commit smartwan && ubus call smartwan reconfigure

# B) 想让 smartwan 管「国内直连」：非国内必须交给代理，而不是打给自己某条线
uci set smartwan.settings.mode='router'
uci set smartwan.geo.cn_direct='1'
uci set smartwan.geo.cn_target='main'
uci set smartwan.geo.cn_fallback_target='proxy'
uci set smartwan.settings.proxy_mark='0x0'     # 0x0 = 不干预，让代理自己的规则接手
uci commit smartwan && ubus call smartwan reconfigure

# C) 代理按 mark 匹配入站流量 → 给它一个专属 mark（不要与 fw4/代理已有段重叠）
uci set smartwan.settings.proxy_mark='0x80000'
uci commit smartwan && ubus call smartwan reconfigure

# 验证
nft list chain inet smartwan pre | head -n 20
smartwan audit
```

> 顺序问题分两种姿态：
> * `respect_foreign_mark=0`（**默认**）：smartwan 的链优先级 `-190`，**有意**抢在代理之前选线；
>   这时「本该走代理」的流量需要在策略里用 `target='proxy'`（或 `cn_fallback_target='proxy'`）显式交给代理，
>   否则它会按默认负载走直连线路。靠 `ip rule` 的 `rule_priority`（默认 100 < 代理的 1000+）保证选择优先。
> * `respect_foreign_mark=1`：链优先级 `-145`，在代理之后，**只有**代理没打 mark 的包才轮到 smartwan。
> 如果审计报告 `conflicts[]` 里有 hook 优先级问题，按审计的 `advice[]` 调
> （让代理插件的链优先级更靠前，或切到 `respect_foreign_mark=1` / 模式 A）。

---

## 4. 切换线路 / 线路下线导致断流

### 症状

* 某条线掉线后，网页/视频/SSH「卡住」几十秒到几分钟；
* 或相反：切线路瞬间所有连接都断（下载中断、游戏掉线）。

### 排查

```sh
# ① 当前模式：secured 保留旧会话（默认），fast 立即清会话
uci get smartwan.settings.switch_mode
uci get smartwan.wan1.flush_conntrack

# ② 谁在掉线、掉了几次
ubus call smartwan status | jsonfilter -e '@.ifaces.*.state' -e '@.ifaces.*.last_change'
logread -e smartwan | tail -n 60

# ③ 是不是「切换后旧会话还挂着旧出口」（secured 的正常表现）
conntrack -L -m 0x10000 2>/dev/null | head -n 10
ip route show table 100 ; ip route show table 101

# ④ 是不是探测器误判（把好线判成 offline）
smartwan-probe -4 -i wan -m 0x10000 -c 3 -t 2 1.1.1.1 -J
```

### 修复

| 现象 | 处理 |
|---|---|
| 卡住几十秒（旧会话走已失效出口） | 临时清会话：`ubus call smartwan flush '{"interface":"wan1"}'`；长期改 `uci set smartwan.settings.switch_mode='fast'`（代价：切线路会断已建立连接） |
| 一切线路就全断 | 改回 `secured`；并给该线路 `uci set smartwan.wanX.flush_conntrack='0'` |
| 抖动误判 | 调大 `down`/`up`（如 `down='5'`、`up='5'`），开 `quality_check='1'` 并设 `latency_fail`/`loss_fail` |
| PPPoE 重拨频繁 | 见 [deploy.md 第 4 节](deploy.md)；`secured` + 较大 `down` |

```sh
uci set smartwan.settings.switch_mode='fast'    # 或 secured
uci commit smartwan && ubus call smartwan reconfigure
```

> **探测参数别调太大**：探测是**同步执行**的（守护进程串行 `popen` 一次 `smartwan-probe`，
> 等它返回才继续），单轮最坏耗时 ≈ `count × 目标数 × timeout`。
> 建议 `timeout ≤ 3`、`count ≤ 2`；超过这个量级时 `ubus call smartwan status` / LuCI 会出现
> **秒级延迟**（功能不受影响）。每个 tick 只探测**一条**线路（轮转），多线不会叠加。

> `settings.auto_rollback='1'` 时还有一层保护：应用后 60 秒内若「原本至少一条在线，
> 现在全部掉线」，会自动回滚到上一个快照（第 5 节）。

---

## 5. 回滚恢复

### 症状

改完配置或更新 GEO 后全网不通 / 大量超时，想立刻回到上一个可用状态。

### 步骤

```sh
# ① 先看有哪些快照（txn.uc 每次下发前自动创建；也可手工打点）
smartwan snapshots
# 形如：1765000000  before-geo-change  12.3KB

# ② 回滚到上一个（缺省 latest-1），或指定 ts
smartwan rollback
smartwan rollback 1765000000

# ③ 确认恢复
ubus call smartwan status | jsonfilter -e '@.enabled'
nft list table inet smartwan | head -n 5
ip rule show | grep fwmark
logread -e smartwan | tail -n 30

# ④ 若回滚后仍不通，退到「最小可用」：关掉分流，只留多线
uci set smartwan.geo.cn_direct='0'
uci set smartwan.settings.mode='failover'
uci commit smartwan && ubus call smartwan reconfigure
```

### 快照相关排障

```sh
ls -l /etc/smartwan/snapshots/            # 目录里有什么
cat /etc/smartwan/snapshots/*/meta.json | head -n 20
```

| 情况 | 处理 |
|---|---|
| `smartwan snapshots` 为空 | 目录被手工删过；先 `smartwan snapshot 'manual'` 建一个基线，再改配置 |
| 回滚后配置没变 | 回滚恢复的是快照里的 `smartwan.uci`，需要 `ubus call smartwan reconfigure` 重新下发（`rollback` 已内置，失败时手工补） |
| 快照太多占空间 | 默认保留最近 10 个；手工清理：`rm -rf /etc/smartwan/snapshots/<旧 ts>` |
| 想回到出厂默认 | `cp /etc/config/smartwan /etc/config/smartwan.bak && rm -f /etc/config/smartwan && opkg install --force-reinstall <ipk>`（会重新写入默认配置，含 `config geo`） |
| 回滚后 `smartwan_*` ipset 段没恢复 | 预期行为：快照里的 `dhcp.uci` **只作诊断留档，不会整文件写回** `/etc/config/dhcp`；回滚后由 `dns.uc` 按当前配置重新生成段，`ubus call smartwan reconfigure` 即可重建 |

> 回滚只恢复**本插件**的东西（`smartwan.uci` 副本 + 自有 nft 表 + 自有路由规则），
> 不会动 `inet fw4`、`/etc/config/network` 或代理插件。
> 不整文件恢复 `/etc/config/dhcp` 是刻意的：那会冲掉你在同一文件里改过的 DHCP/主机名等配置。

---

## 6. 卸载残留核对（nft / ip rule / ipset 段）

`postrm` 的设计是「只清自有对象」。卸载后按下面清单逐条核对，
任何一条不符都可以手工修（命令都可直接粘贴）：

```sh
# ① 自有 nft 表必须消失（期望输出 0）
nft list tables | grep -c 'table inet smartwan'

# ② 本插件的 ip rule 必须消失（期望输出为空）
ip rule show | grep fwmark
ip -6 rule show | grep fwmark

# ③ 自有路由表必须为空（期望无输出 / Nothing to flush）
ip route show table 100
ip -6 route show table 100

# ④ dhcp 里不能有 smartwan_* 的 ipset 段（期望输出为空）
uci show dhcp | grep smartwan_

# ⑤ 自有运行期文件必须消失；dnsmasq 不再引用本插件集合
ls /var/run/smartwan 2>/dev/null
/etc/init.d/dnsmasq reload && logread -e dnsmasq | tail -n 20

# ⑥ 刻意保留的东西（应当还在）
ls /etc/config/smartwan 2>/dev/null          # conffile
ls /etc/smartwan/snapshots/ 2>/dev/null | head
ls /usr/share/smartwan/data/ 2>/dev/null | head   # GEO 数据（离线导入的尤其要留）

# ⑦ 别人的东西必须完好（fw4 / network / 代理插件）
nft list tables | grep -c 'table inet fw4'
uci show network | head -n 3
nft list tables | grep -E 'openclash|sing-box|passwall|openbox|mihomo'
```

### 手工清理（只在核对不符时用）

```sh
# 1) 自有 nft 表
nft delete table inet smartwan 2>/dev/null

# 2) 自有 ip rule 与路由表（mark = settings.mark + i*0x1000，表号 = table_start + i）
MARK=$(uci -q get smartwan.settings.mark); [ -n "$MARK" ] || MARK=0x10000
MASK=$(uci -q get smartwan.settings.mark_mask); [ -n "$MASK" ] || MASK=0xff0000
TS=$(uci -q get smartwan.settings.table_start); [ -n "$TS" ] || TS=100
i=0
while [ $i -lt 16 ]; do
  M=$((MARK + i * 0x1000)); T=$((TS + i))
  ip rule del fwmark $M/$MASK lookup $T 2>/dev/null
  ip -6 rule del fwmark $M/$MASK lookup $T 2>/dev/null
  ip route flush table $T 2>/dev/null
  ip -6 route flush table $T 2>/dev/null
  i=$((i + 1))
done

# 3) /etc/config/dhcp 里的 smartwan_* ipset 段（域名分流的声明就在这里）
uci show dhcp | grep -E "=ipset" | grep smartwan_
#   逐个删（把 <段名> 换成上面列出的名字）
uci delete dhcp.<段名>
uci commit dhcp
/etc/init.d/dnsmasq reload

# 4) 自有运行期文件（v0 遗留的 /etc/dnsmasq.d/smartwan.conf 也顺手删掉——v2 不写它）
rm -rf /var/run/smartwan
rm -f /etc/dnsmasq.d/smartwan.conf

# 5) 让 rpcd 重新扫描（ubus 对象已消失）
/etc/init.d/rpcd restart
```

> **不要**为了「清干净」去 `nft flush ruleset`、`rm -rf /etc/config/network`
> 或删代理插件的表/规则 —— 那会连带清掉 fw4 与代理插件，直接断网。

---

## 7. 与 Open-Box / sing-box / mihomo 共存的问题

前提：smartwan 只写自有 `inet smartwan` 表与自有 mark，Open-Box 只写它自己的表（`openbox` / `sing-box` /
`mihomo`）与内核 mark `0x2024`。两边**只通过路由结果耦合**。下面三类是最常见的踩坑。

### 7.1 内核保留 mark（`0x2024`）被改写 → 代理出站被回收/成环

**症状**

* 本该直连的流量被塞回代理（或代理出站被再次劫持，绕圈、时通时不通）；
* 内核/防火墙日志反复 redirect（`logread -e openbox | grep -i redirect` 刷屏）；
* `nft list table inet smartwan` 里找不到 `0x2024` 的 `return`。

**排查**

```sh
# 本插件的保留 mark 列表
uci show smartwan.settings.reserved_marks        # 默认应含 0x2024

# 表里到底有没有那条 return（应在 pre/out 链最前面）
nft list table inet smartwan | grep -n '0x2024'

# 内核实际用的 mark（看 Open-Box 自己的规则/日志）
nft list ruleset | grep -n 'meta mark' | head -n 20
logread -e openbox | grep -i 'mark\|redirect' | tail -n 20

# 内核出站会话是否带 0x2024
conntrack -L -m 0x2024 2>/dev/null | head -n 5
```

**修复**（第 1 条：把内核 mark 补进保留列表）

```sh
uci add_list smartwan.settings.reserved_marks='0x2024'   # 改过内核 mark 就填内核的实际值
uci commit smartwan
ubus call smartwan reconfigure
nft list table inet smartwan | grep -n '0x2024'          # 确认 return 已生成
```

> 本插件自有 mark 位在 `mask=0xff0000`（bit16-23），与 `0x2024` 不重叠；
> 但只要 `reserved_marks` 里没有它，`respect_foreign_mark=0` 的默认姿态就可能给它打上自己的 mark。

### 7.2 FakeIP 网段被选线 → 「国外站点打不开」

**症状**：浏览器访问国外站点一直转圈/报错；`198.19.x.x` 这类地址出现在本插件的 mark 会话里；
代理侧看到「未被 TUN 接管的 FakeIP 目标」。

**排查**

```sh
uci show smartwan.settings.fakeip_cidr           # 默认 198.19.0.0/16
nft list table inet smartwan | grep -n '198\.19' # 应有 ip daddr @fakeip return
# Open-Box 的 FakeIP 实际网段（面板里看，或 /opt/open-box/etc/config.json）
```

**修复**（第 2 条：FakeIP 网段排除）

```sh
uci set smartwan.settings.fakeip_cidr='198.19.0.0/16'   # 换成内核实际 FakeIP 段；不用 FakeIP 可留空
uci commit smartwan
ubus call smartwan reconfigure
```

### 7.3 `ip rule` 优先级冲突 → 下发失败 `RTNETLINK answers: File exists`

**症状**：`ubus call smartwan reconfigure` 报错，或 `logread -e smartwan` 里出现
`RTNETLINK answers: File exists`；`ip rule show` 里同一个 priority 上有两条规则
（本插件的 `fwmark … lookup 100+i` 与 Open-Box/手工加的规则撞号）。

**排查**

```sh
ip rule show | head -n 30                 # 看 100..115 这段被谁占了
ubus call smartwan status | jsonfilter -e '@.applied[*].rule_base'   # 本插件实际用的基数
```

**修复**（第 3 条：换一个基数，下发时会自动避让）

```sh
uci set smartwan.settings.rule_priority='200'    # 选一个 [base, base+15] 空闲的区间
uci commit smartwan
ubus call smartwan reconfigure                   # 会重新扫描并顺延到空闲窗口
ip rule show | grep fwmark
```

> 下发前本插件会扫描现有 `ip rule`：若 `[rule_priority, rule_priority+15]` 与本插件之外的规则重叠，
> 就按 `+50` 顺延到下一个空闲的 16 宽窗口（最多 20 次）；全部被占用时回退原基数并记一条 warn。
> 最终基数体现在 `ip rule` 的 priority 和 `status.applied[]` 每条记录的 `rule_base` 上。

### 7.4 DNS 是「防火墙劫持」时，域名分流不生效

**症状**：`dst_domain` 策略命中不了；`nft list set inet smartwan d_p1_v4` 永远是空集合；
但 `uci show dhcp | grep smartwan_` 段是存在的。

**原因**：Open-Box 的 DNS 若是「防火墙劫持」（nft `redirect` 把 53 直接劫到代理 DNS），
dnsmasq 就不在解析链路上，`nftset` 收不到任何解析结果。

**排查 / 修复**

```sh
# ① 确认当前 DNS 模式：谁在监听 53、是否有 redirect
ss -ltnp | grep ':53'
nft list ruleset | grep -n 'redirect.*53' | head

# ② 方案一（推荐）：把 Open-Box 的 DNS 切成「dnsmasq 转发」模式（dnsmasq → 7853）
#    然后在 smartwan 侧重建集合
ubus call smartwan reconfigure
nft list set inet smartwan d_p1_v4 | head

# ③ 方案二：不改 DNS 模式，改用 IP 策略（dst_ip / match_geo），不要依赖域名
uci add_list smartwan.some_policy.dst_ip='203.0.113.0/24'
uci commit smartwan && ubus call smartwan reconfigure
```

### 7.6 订阅出口没有生成策略 / 出口不生效

**先看运行态**

```sh
ubus call smartwan openbox_status | jsonfilter -e '@.ok' -e '@.state' -e '@.errors'
ubus call smartwan openbox_sync          # 立即读一次
logread -e smartwan | grep -i openbox | tail -n 20
```

| 现象 | 原因 / 处置 |
|---|---|
| `state:false` 或 `subscriptions:[]` | Open-Box 没有部署过 / 配置路径不对；确认 `/opt/open-box/etc/config.json` 存在且里面有带 `server` 的 `outbounds[]` |
| 订阅列表有，但某订阅 0 地址 | 该订阅的服务器都是私网/回环/FakeIP，或 `server` 不是合法域名/IP；看 `stats.skip_reason` |
| 域名类服务器没有“按目标 IP”规则 | `settings.dns.mode=off` 时不自建解析；改成 `self`（默认）并等一轮解析 |
| 改了线路但代理出站没变 | 确认目标线路在线（`ip rule` 只会指向有默认路由的表）；`logread -e smartwan` 里看“代理出站跟随”条数；全局最多 32 条，超出会截断 |
| 订阅名对不上 | `config subscription.name` 必须与 Open-Box 节点 tag 的 `订阅名 | 节点名` 前缀完全一致（含空格/中文） |

> 本插件只读 `/opt/open-box/etc/config.json` 与 `mihomo.yaml`，不修改 Open-Box。
> 排查时也不要手工改这两个文件（Open-Box 下次部署会覆盖）。

---

## 8. 提交诊断信息

报问题前先收集这几样（`smartwan diag` 已经把它们打包成纯文本）：

```sh
# 一键诊断（nft 表 / ip rule+route / 本插件 mark 的 conntrack / 日志尾 / GEO 状态 / 快照列表）
smartwan diag > /tmp/smartwan-diag.txt 2>&1

# 补充材料
uci show smartwan            >> /tmp/smartwan-diag.txt
ubus call smartwan status    >> /tmp/smartwan-diag.txt
smartwan audit               >> /tmp/smartwan-diag.txt
nft list table inet smartwan >> /tmp/smartwan-diag.txt
logread -e smartwan | tail -n 200 >> /tmp/smartwan-diag.txt
```

> 贴到公开场合前，先删掉 `src4`/`src6`/MAC 等隐私字段（`smartwan diag` 的输出里会有公网地址）。

---

## 9. 速查：症状 → 章节

| 症状 | 章节 |
|---|---|
| 运营商列一直 `unknown` | 第 1 节 |
| `smartwan geo update` 失败 / 集合 `count=0` | 第 2 节 |
| 代理不生效、流量被 smartwan 抢走 | 第 3 节 |
| 切线路断流 / 卡住 / 探测器误判 | 第 4 节 |
| 改坏了想回到上一个状态 | 第 5 节 |
| 卸载后怀疑有残留 | 第 6 节 |
| Open-Box/sing-box/mihomo：代理出站被回收、FakeIP 打不开、`RTNETLINK ... File exists`、域名分流不生效 | 第 7 节 |
| 要提 issue 收集材料 | 第 8 节 |
