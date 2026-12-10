# smartwan 部署指南

面向 **OpenWrt 25.12（fw4 / nftables / rpcd + ucode）**。
字段含义见 [`config-reference.md`](config-reference.md)，设计契约见 [`design.md`](design.md)。

---

## 1. 前置条件（先确认，再装）

| 条件 | 检查命令 | 说明 |
|---|---|---|
| 系统版本 | `ubus call system board \| jsonfilter -e '@.release'` | 需要 25.12（fw4 / nftables），不兼容 iptables 时代的老系统 |
| 防火墙后端 | `nft list tables \| grep -c fw4` ≥ 1 | 必须是 fw4；若是 fw3（iptables）请勿安装 |
| 两条及以上已拨通的出口 | `ubus call network.interface.wan2 status` | 成员接口必须**已经**有默认路由（`route` 里 `target=0.0.0.0/0`） |
| 可用空间 | `df -h /usr` | `/usr` 至少留 3–5 MB（ucode 模块 + 探测器 + LuCI 页面） |
| 域名分流（可选） | `opkg list-installed \| grep dnsmasq` | 必须是 `dnsmasq-full`，见第 6 节 |

---

## 2. 安装

### 2.0 先确认包格式：25.12 是 `apk`，24.10 及更早是 `ipk`

OpenWrt **25.12 起包管理器换成了 apk**（官方源里 `luci-base-*.apk`、`kmod-*-*.apk`），
**24.10 及更早仍是 opkg / ipk**。两者命令不同，装错会得到「not found / 不是有效的包」：

| 固件 | 包管理器 | 本仓库 CI 产物 | 安装命令 |
|---|---|---|---|
| 25.12.x | `apk` | `*.apk` | `apk add --allow-untrusted ./smartwan-1.0.5-r1.<arch>.apk` |
| 24.10.x 及更早 | `opkg` | `*.ipk` | `opkg install ./smartwan_1.0.5-1_<arch>.ipk` |

判断方法（**看固件实际带的包管理器，不要看版本号**）：

```sh
command -v apk  >/dev/null && echo 'apk / *.apk'
command -v opkg >/dev/null && echo 'opkg / *.ipk'
```

> **注意**：包格式由**构建时的 `CONFIG_USE_APK`** 决定，不是版本号。官方 25.12 默认
> `USE_APK=y`（产物 `*.apk`）；但大量自制/第三方固件（如 **Kwrt 25.12-SNAPSHOT**、部分
> iStoreOS/ImmortalWrt 定制版）把它关掉了，仍是 `opkg` + `*.ipk`。openwrt-25.12 源码里
> `CLEAN_IPKG`、`IPK_FILES_CHECKSUMS` 都是 `depends on !USE_APK`，说明 opkg 路径仍然保留。

CI 现在用**同一份 25.12.6 SDK** 编两套产物（矩阵 `fmt: apk|ipk`，关掉 `CONFIG_USE_APK` 即产出
ipk），artifact 名为 `pkg-<arch>-apk` 与 `pkg-<arch>-ipk`；按你的固件取对应格式即可。

**命令对照**（本文其余章节为简洁以 `opkg` 写法举例，25.12 请按下表替换）：

| 目的 | 25.12+（apk） | 24.10 及更早（opkg） |
|---|---|---|
| 装本地包 | `apk add --allow-untrusted ./x.apk` | `opkg install ./x.ipk` |
| 卸包 | `apk del smartwan luci-app-smartwan` | `opkg remove smartwan luci-app-smartwan` |
| 查已装 | `apk list --installed \| grep smartwan` | `opkg list-installed \| grep smartwan` |
| 刷新索引 | `apk update` | `opkg update` |
| 查架构 | `apk info --print-arch` | `opkg print-architecture` |
| 重装（保留配置） | `apk del smartwan && apk add --allow-untrusted ./x.apk` | `opkg install --force-reinstall ./x.ipk` |

> `--allow-untrusted` 是必需的：CI 产出的包没有签名，apk 默认拒绝未签名包。

### 2.1 安装（按上表选命令）

把包传到路由器（`scp` / LuCI「系统 → 软件包 → 上传」/ U 盘均可）：

**25.12+（apk）**
```sh
apk update
apk add --allow-untrusted ./smartwan-1.0.5-r1.<arch>.apk
apk add --allow-untrusted ./luci-app-smartwan-1.0.5-r1.all.apk   # 版本号以 artifact 实际文件名为准
```

**24.10 及更早（opkg）**
```sh
opkg update
opkg install ./smartwan_1.0.5-1_<arch>.ipk
opkg install ./luci-app-smartwan_1.0.5-1_all.ipk
```

* `smartwan` 是**架构相关**包（含 C 探测器 `smartwan-probe` 与 `smartwan-cidr`），arch 必须匹配：
  apk 用 `apk info --print-arch`、opkg 用 `opkg print-architecture` 确认，例如
  `x86_64` / `aarch64_generic` / `mipsel_24kc`。
* 依赖（`nftables`、`conntrack`、`ucode-mod-*`、`procd` …）由包管理器自动拉取；
  若 opkg 报 `unknown package 'conntrack'`，说明该 feed 里它叫 `conntrack-tools`
  （提供 `/usr/sbin/conntrack`），先 `opkg install conntrack-tools` 再装本包（apk 下对应 `apk add conntrack-tools`）。
* 安装完成后脚本会自动 `rpcd` 重启 + `smartwan` 服务重启（见 `postinst`）。

### 2.2 集成编译进固件

```sh
# 在 OpenWrt 源码/SDK 根目录
echo "src-link smartwan /path/to/Smartwan" >> feeds.conf.default   # 见 scripts/feeds.conf.smartwan
./scripts/feeds update -a
./scripts/feeds install smartwan luci-app-smartwan

make menuconfig
#   Network -> Routing and Redirection -> <*> smartwan
#   LuCI    -> 3. Applications        -> <*> luci-app-smartwan
# 建议同时选中：
#   Network -> <*> nftables(默认已在)  <*> ip-full  <*> conntrack-tools
#   Network -> <*> dnsmasq-full（域名分流必需）

make -j$(nproc) V=s
```

CI（`.github/workflows/build.yml`）走的就是这条路：官方 SDK + `src-link $GITHUB_WORKSPACE`
+ `make package/smartwan/compile package/luci-app-smartwan/compile`。

### 2.3 安装后目录

```
/etc/config/smartwan                        # 唯一配置（conffile，v2 含 config geo 段）
/etc/smartwan/snapshots/                    # 事务快照目录（空目录随包创建；升级/卸载都保留）
/etc/init.d/smartwan                        # procd 服务
/etc/hotplug.d/iface/90-smartwan            # ifup/ifdown -> ubus notify
/etc/uci-defaults/99-smartwan               # 首次启动初始化（清缓存/开通服务）
/usr/sbin/smartwand                         # ucode 守护进程（ubus 对象 smartwan）
/usr/sbin/smartwan                          # shell CLI（含 geo/audit/snapshot/diag 子命令）
/usr/sbin/smartwan-probe                    # C 探测器
/usr/sbin/smartwan-cidr                     # C GEO 工具（merge/check/--emit-nft/--stats）
/usr/sbin/smartwan-geo                      # POSIX sh GEO 更新器（多源拉取 + 原子替换）
/usr/share/smartwan/{common,model,geo,route,nft,dns,health,snapshot,txn,proxy,diag}.uc
/usr/share/smartwan/data/                   # GEO 元素文件目录（<set>_v4.nft / <set>_v6.nft + sets.json）
/usr/share/doc/smartwan/{design.md,design-v2.md}
/var/run/smartwan/{status.json,applied.json,lock,ruleset.nft}
```

装完 `postinst` 的动作顺序：`rpcd` 重启 → 服务 `enable` + `restart` →
`ubus call smartwan reconfigure` → **后台**执行一次 `/usr/sbin/smartwan-geo --quiet`
（联网拉 GEO 数据；失败只记 `logread -e smartwan`，**不会**让 opkg 安装失败或回滚）。

---

## 3. ⚠️ 防火墙 Zone（最容易踩的坑）

smartwan **不做 NAT**（design.md 4.5）：每条线路的源地址改写依赖 fw4 的 `masquerade`。
因此：

> **所有成员接口必须属于同一个带 `masquerade`（`masq '1'`）的 firewall zone**，
> 且这个 zone 与 LAN zone 之间要有 **forwarding** 关系。

若成员接口分散在不同 zone，或某个 zone 没开 masq，症状是：
**该线路上出去的流量带错源地址（或直接被丢弃），表现为「线路在线但完全不通」**。

命名 zone 的做法（推荐，便于以后加第三条线）：

```sh
uci add firewall zone
uci set firewall.@zone[-1].name='wan_multi'
uci set firewall.@zone[-1].input='REJECT'
uci set firewall.@zone[-1].output='ACCEPT'
uci set firewall.@zone[-1].forward='REJECT'
uci set firewall.@zone[-1].masq='1'          # ← 必须
uci set firewall.@zone[-1].mtu_fix='1'       # PPPoE 建议开（MSS clamp）
uci set firewall.@zone[-1].family='ipv4'     # 若跑纯 v4；双栈用 'any'
uci add_list firewall.@zone[-1].network='wan'
uci add_list firewall.@zone[-1].network='wan2'
uci add_list firewall.@zone[-1].network='wan3'
uci commit firewall
/etc/init.d/firewall restart
```

然后确认 LAN → wan_multi 的转发存在：

```sh
uci show firewall | grep -E 'forwarding'
# 若缺少：
uci add firewall forwarding
uci set firewall.@forwarding[-1].src='lan'
uci set firewall.@forwarding[-1].dest='wan_multi'
uci commit firewall
/etc/init.d/firewall restart
```

把成员接口从旧的 `wan` zone 移出去别忘了（同一个 network 不能同时属于两个 zone）：

```sh
uci del_list firewall.@zone[1].network='wan2'   # 旧的 wan zone 里删掉
uci commit firewall
```

---

## 4. PPPoE 注意点

1. **逻辑线路名 vs network 名**：`config interface 'wan2'` 里 `option network` 要写
   `/etc/config/network` 里 **PPPoE 接口**的名字（例如 `wan2` 或 `pppoe_wan2`），
   **不是**底层的 `eth1`/`wan.2` 等设备名。
2. **网关来自 ubus，不要手写**：`gw4`/`dev`/`src4` 由
   `ubus call network.interface.<network> status` 推出；PPPoE 重拨拿到新 IP 后
   `hotplug.d/iface` 会触发 `ubus call smartwan notify {"action":"ifup",...}`，
   smartwan 自动重新下发 `ip route` / 规则，无需人工干预。
3. **重拨期间会短暂“无默认路由”**：这是设计行为（design.md 4.3，接口无默认路由 → 不下发）。
   若两条线同时在重拨，会退回主表（不断网，见 design.md 4.2「没有可用线路时 return」）。
4. **MTU / MSS**：PPPoE 的 1492 MTU 差异由 fw4 的 `mtu_fix=1`（MSS clamp）处理，
   smartwan 不参与；务必在 zone 上打开。
5. **`switch_mode` 建议 `secured`**：PPPoE 抖动频繁，`fast` 模式会在每次下线时
   flush 旧会话（直播/大文件下载会断）。见第 7 节。

---

## 5. IPv6 注意点

1. `settings.ipv6='1'` 时，smartwan 会为每条线路下发
   `ip -6 route replace default via <gw6> dev <dev> table <T>` 和 `ip -6 rule`，
   **与 IPv4 共用同一个 mark / 表号**（design.md 2）。
2. 线路必须有 **IPv6 默认路由**才会被下发：`wan6`（DHCPv6-PD/RA）要正常。
   只有 IPv4 的线路在 v6 侧会被跳过，nft 表里的 v6 分支自然只命中可用线路。
3. 需要在 zone 上开 **IPv6 masquerade**：`uci set firewall.@zone[-1].masq6='1'`
   （或 zone `family='any'` + `masq='1'`），否则 v6 出向没有源地址改写。
4. 运营商只给 `/64` 或无 PD 时，多线 v6 会各自使用自己的地址段，
   策略按"出哪个口用哪个口的前缀"生效，属于预期行为；
   若要统一前缀需要 NPTv6（v1 不做）。
5. 不打算用 v6 多线？直接 `uci set smartwan.settings.ipv6='0'`，减少一半规则量。

---

## 6. 域名分流（`dst_domain`）与 dnsmasq-full

`dst_domain` 依赖 dnsmasq 的 `nftset` 能力，**只有 `dnsmasq-full` 支持**：

```sh
# 25.12+（apk）
apk list --installed 2>/dev/null | grep dnsmasq   # 期望看到 dnsmasq-full
apk add dnsmasq-full
/etc/init.d/dnsmasq restart

# 24.10 及更早（opkg）
opkg list-installed | grep dnsmasq                # 期望看到 dnsmasq-full
# 从 dnsmasq 换成 dnsmasq-full（会短暂断网，注意保留配置）
opkg remove dnsmasq --force-depends
opkg install dnsmasq-full
/etc/init.d/dnsmasq restart
```

smartwan **不写** `/etc/dnsmasq.d/*.conf`（OpenWrt 的 dnsmasq 配置由 `/etc/init.d/dnsmasq` 从 uci 生成到
`/var/etc/dnsmasq.conf.*`，conf-dir 指向 `/tmp/dnsmasq.d`，直接写文件会在 reload 时被覆盖）。
它维护的是 `/etc/config/dhcp` 里的 `config ipset` 段：

```uci
config ipset 'smartwan_d_p1'
	option table 'smartwan'
	option table_family 'inet'
	list name 'd_p1_v4'
	list name 'd_p1_v6'
	list domain 'example.com'
```

`/etc/init.d/dnsmasq` 会据此生成：

```
--nftset=/example.com/4#inet#smartwan#d_p1_v4,6#inet#smartwan#d_p1_v6
```

* 段名以 `smartwan_` 开头，`dns.uc` 每次同步先删本插件所有段再按 `dst_domain` 重建，最后 `uci commit dhcp`；
  **只有内容真正变化**时才 `/etc/init.d/dnsmasq reload`（design.md 4.4）。
* 用 `dnsmasq`（非 full）时：`dst_domain` 规则降级为"仅提示"，
  该策略的其它匹配条件仍然生效（如果只写了域名，则该条策略实际不生效）。
* 域名集合靠 **DNS 解析结果**填充：客户端必须经过本机 dnsmasq 解析才会进集合。
  **直接用 IP 访问、或客户端自带 DoH/DoT，域名分流不会命中**（已知限制）。
* 排查：`uci show dhcp | grep smartwan_` 看段是否建了；
  `nft list set inet smartwan d_p1_v4` 看集合里是否有地址；
  `logread -e dnsmasq | tail` 看 nftset 是否报错。
* ⚠️ **DNS 劫持模式会让域名分流失效**：如果代理插件（尤其 Open-Box）用的是「防火墙劫持」
  （nft `redirect` 把 53 端口直接劫到代理 DNS），dnsmasq 就不在解析链路上，本插件的域名集合收不到元素。
  此时改用 **IP 策略**（`dst_ip` / `match_geo`），或把代理的 DNS 切成 `dnsmasq 转发` 模式
  （详见 [11.5 的 DNS 表](#115-与-open-box-共存optopen-box) 与 [troubleshooting 第 7 节](troubleshooting.md)）。

---

## 7. `switch_mode`：fast 与 secured

| | `fast` | `secured`（随包默认） |
|---|---|---|
| 线路下线/切换时 | 立即 `conntrack -D -m <mark>` 清掉该线路的旧会话（失败回退 `conntrack -F` 全清） | 不清理，让旧会话自然结束 |
| 体验 | 秒级“重连”，网页/视频会断一下 | 已建立连接（下载、直播、游戏、SSH）不中断 |
| 风险 | 大流量切换时短时丢包、部分应用报错 | 旧会话仍走已失效的出口，可能"卡住"到超时（默认几十秒~几分钟） |
| 适合 | 出口频繁抖动、以短连接为主（网页、API） | 家宽/PPPoE 抖动、有长连接业务（默认） |

切换：

```sh
uci set smartwan.settings.switch_mode='fast'    # 或 'secured'
uci commit smartwan
ubus call smartwan reconfigure
```

单条线路还可以用 `option flush_conntrack '0'` 精细关闭清理。
临时只走某条线：`ubus call smartwan switch '{"interface":"wan2"}'`（reconfigure/重启后失效）。

> ⚠️ 代码兜底默认值是 `fast`（design.md 3.1），但**随包安装的配置**里显式写了 `secured`。
> 若你手工删掉了这个 option，重启后会变成 `fast`。

---

## 8. 上线验证（按顺序做）

> 想在一条命令里跑完全部只读检查：把仓库里的 `scripts/verify-device.sh` 传到路由器后执行
> `sh /root/verify-device.sh`（`--quick` 只跑最关键的几项）。它会逐项输出
> PASS / FAIL / SKIP，最后给出失败项与下一步命令，有 FAIL 时退出码为 1。
> 下面是对应的手工步骤，用于逐条确认。

```sh
# 1) 服务在跑
/etc/init.d/smartwan status && pgrep -f smartwand

# 2) nft 表已下发（应有 chain pre / out / sched）
nft list table inet smartwan

# 3) 路由规则已下发（每条在线线路一条 fwmark 规则 + 一张表）
ip rule show | grep -i fwmark
ip -6 rule show | grep -i fwmark
ip route show table 100        # 第 1 条线路默认路由

# 4) 线路状态
ubus call smartwan status | jsonfilter -e '@.ifaces' -e '@.ifaces.*.state'
# 期望 online/degraded；offline 表示探测失败，disabled 表示 uci 里 enabled=0 或无默认路由

# 5) 探测一次（-i 指定出口设备；-m 用该线路的 mark，具体值见 `ip rule show`
#    或 /var/run/smartwan/ruleset.nft，第 i 条线路的 mark = settings.mark + i*0x1000）
smartwan-probe -4 -i wan2 -m 0x11000 -c 3 -t 2 1.1.1.1 -J

# 6) 一键冒烟（仓库里的脚本，装好后可 scp 上去）
scp scripts/smoke.sh root@192.168.1.1:/tmp/
ssh root@192.168.1.1 sh /tmp/smoke.sh
```

`scripts/smoke.sh` 会依次检查：命令依赖、`nft list table inet smartwan`、
`ip rule` 里的 fwmark 规则、`ubus call smartwan status` 的 `enabled` 字段、
`smartwan-probe` 打回环/网关，每步打印 PASS/FAIL，全 PASS 退出码 0。

### 8.1 探测参数与开销（`timeout` / `count` 别调太大）

探测是**同步执行**的：守护进程（ucode）串行 `popen` 一次 `smartwan-probe`，等它返回才继续，
单轮最坏耗时 ≈ `count × 目标数 × timeout`。因此：

* 建议 `timeout ≤ 3`、`count ≤ 2`（`track` 目标数也别堆太多，2 个足够）；
* 超过这个量级时，`ubus call smartwan status` / LuCI 页面会出现**秒级延迟**（功能不受影响，只是响应变慢）；
* 每个 tick 只探测**一条**线路（轮转），多条线路的开销不会叠加到同一轮。

---

## 9. 排障命令速查

```sh
# ---- 数据面 ----
nft list table inet smartwan                  # 表是否在、规则/计数器/域名集合
nft list set inet smartwan d_p1_v4            # 域名分流集合内容
nft -j list table inet smartwan | jsonfilter -e '@.nftables[*].rule.comment'  # 规则注释

ip rule show                                  # fwmark 规则
ip -6 rule show
ip route show table 100                       # 某条线路的默认路由（table_start + i）
ip -6 route show table 100

# ---- 会话层 ----
conntrack -L -m 0x11000                       # 看某条线路（mark）的会话
conntrack -L | grep -c ESTABLISHED
conntrack -D -m 0x11000                       # 手工清某线路会话（switch_mode=fast 等价）

# ---- 控制面 ----
ubus call smartwan status                     # 全量运行态
ubus call smartwan interfaces                 # uci 定义 + 运行态
ubus call smartwan probe '{"interface":"wan2"}'   # 单次探测明细
ubus call smartwan reconfigure                # 重读 uci 并全量重下发
ubus call network.interface.wan2 status       # 网关/设备/源地址（smartwan 的输入）
/etc/init.d/smartwan status | restart | reload

# ---- 日志 ----
logread -e smartwan | tail -n 100
logger -t smartwan "手动打点"                 # 确认 ulog 通道可用

# ---- 下发产物 ----
cat /var/run/smartwan/ruleset.nft             # 本次生成的 nft 规则
cat /var/run/smartwan/applied.json            # 已下发的表号/规则（用于清理）
cat /var/run/smartwan/status.json             # 状态快照
```

常见症状对照：

| 症状 | 优先怀疑 | 检查 |
|---|---|---|
| 某线路 `state=online` 但流量不通 | zone 缺 `masq`，或该接口不在同一 zone | `uci show firewall \| grep -A5 wan_multi` |
| 所有流量都走一条线 | 另一条线 `state=offline`/`disabled`；`balance.members` 写错；`standby=1` | `ubus call smartwan status`、`uci show smartwan.balance` |
| `ip rule` 里没有 fwmark 规则 | 线路无默认路由 → 未下发；`settings.enabled=0` | `ubus call network.interface.<net> status` |
| 装完 LuCI 看不到菜单 | 缓存未清 / ACL 未重载 | `/etc/init.d/rpcd restart; rm -f /tmp/luci-indexcache*`，强刷浏览器 |
| 域名分流不生效 | 不是 `dnsmasq-full`；客户端用 DoH；直接访问 IP；`dhcp` 段没建 | `opkg list-installed \| grep dnsmasq`、`uci show dhcp \| grep smartwan_`、`nft list set inet smartwan d_p1_v4` |
| PPPoE 重拨后断网 | `secured` 模式下旧会话仍走旧出口 | 改 `fast` 测试，或 `ubus call smartwan flush` |
| ipk 装不上：`unknown package conntrack` | feed 里叫 `conntrack-tools` | `opkg install conntrack-tools` 后重装 |
| 线路运营商一直 `unknown` | GEO 库没数据 / 线路只有私网地址 / 未手填 | `smartwan geo status`、`uci set smartwan.wanX.operator='telecom'`，见 [troubleshooting.md 第 1 节](troubleshooting.md) |
| GEO 更新失败、集合 count=0 | 无网 / 缺 CA / URL 变了 | `/usr/sbin/smartwan-geo --dry-run`、`opkg install ca-bundle`，见 [troubleshooting.md 第 2 节](troubleshooting.md) |
| 代理流量被误分流（代理没生效） | `respect_foreign_mark=0`（默认：smartwan 先选线，可能抢走代理流量）或 hook 顺序不对 | `smartwan audit`、`nft list chain inet smartwan pre`（看优先级 `-190`/`-145`），见 [troubleshooting.md 第 3 节](troubleshooting.md) |
| 切换线路后断流/卡住 | `switch_mode` 与旧会话 | 见 [troubleshooting.md 第 4 节](troubleshooting.md) |

---

## 10. GEO 数据（首次更新 / 离线导入）

GEO 库是「运营商识别 + 国内直连分流」的数据基础：`cn_v4/cn_v6` 与
`isp_{telecom,unicom,mobile,cernet}_{v4,v6}` 共 10 个 nft 集合，元素来自
`config geo` 的 `list source`（默认是 `gaoyifan/china-operator-ip` 的 46 合并文件）。

数据链路：

```
config geo 的 source 列表（`名字:类型:URL`，URL 也可以是本地绝对路径）
   │  smartwan-geo（http(s)/ftp 走 curl -fL --max-time 60，回退 wget -O-；
   │               非 URL 一律按本地文件读取，便于离线导入）
   ▼
临时目录里的原始文件 → smartwan-cidr merge（去重/聚合/排序；非法条目计数到 stderr）
   │  cidr 源同时登记 v4/v6 两次（另一族被 --family 过滤，不算错误）；apnic 源现场换算
   │  smartwan-cidr emit-nft（每行 ≤ 2000 元素）
   │  全部成功才原子替换（同目录写临时文件 + mv）
   ▼
/usr/share/smartwan/data/<名字>_v4.nft、<名字>_v6.nft  +  sets.json（集合元数据）
   │  ruleset.nft 里 include（文件不存在则跳过，不报错）
   ▼
nft 集合 → geo.uc 识别运营商 / 生成 cn_direct 分流规则 → ubus call smartwan geo_reload
```

> 名字到集合名的映射：`cn` → `cn_v4/cn_v6`；`telecom|unicom|mobile|cernet` →
> `isp_<名字>_v4/_v6`；其它自定义名字（例如 `apnic`）→ `<名字>_v4/_v6`。
> 文件名始终按**源名**（`telecom_v4.nft` 对应集合 `isp_telecom_v4`）。

### 10.1 首次更新（路由器能出网）

装包时 `postinst` 已经后台跑过一次；如果当时没网或失败了，手工补一次：

```sh
# 1) 确认下载工具与 CA 证书（GEO 默认源都是 HTTPS）
command -v curl wget
opkg list-installed | grep -E 'ca-bundle|ca-certificates'

# 2) 拉取（--force 忽略「刚更新过」的判断；--dry-run 只看会做什么）
/usr/sbin/smartwan-geo --dry-run
/usr/sbin/smartwan-geo --force

# 3) 看结果：各集合条数 / 更新时间
smartwan geo status
#   期望 sets 里 cn_v4/cn_v6/isp_*_v4/isp_*_v6 的 count 都 > 0

# 4) 数据进 nft 集合了没有
nft list set inet smartwan cn_v4 | head -n 5
nft list set inet smartwan isp_telecom_v4 | head -n 5

# 5) 线路运营商识别出来了没有
ubus call smartwan status | jsonfilter -e '@.ifaces'
```

失败时 `smartwan-geo` **保留旧数据**并退出非 0，不会写出半个库；
排障见 [troubleshooting.md 第 2 节](troubleshooting.md)。

### 10.2 离线导入（路由器不能出网）

`smartwan-geo` 的数据源**可以是本地绝对路径**（非 `http(s)/ftp` 一律按本地文件读），
所以离线环境的首选做法是：在联网机器下载好文件、传进路由器、把 `list source` 改成指向本地文件，
然后照常跑 `smartwan-geo` —— 合并/原子替换/`sets.json`/`geo_reload` 全都由它负责。

#### 方法 A（推荐）：让 smartwan-geo 读本地文件

```sh
# ---- 联网机器 ----
curl -fsSL -o cn46.txt      https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china46.txt
curl -fsSL -o telecom46.txt https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/chinanet46.txt
curl -fsSL -o unicom46.txt  https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/unicom46.txt
scp cn46.txt telecom46.txt unicom46.txt root@192.168.1.1:/root/geo/

# ---- 路由器 ----
# 1) 把默认的 https 源整组删掉（离线环境里它们只会让整次更新失败）
uci -q delete smartwan.geo.source

# 2) 换成本地文件源（名字:类型:本地绝对路径）
uci add_list smartwan.geo.source='cn:cidr:/root/geo/cn46.txt'
uci add_list smartwan.geo.source='telecom:cidr:/root/geo/telecom46.txt'
uci add_list smartwan.geo.source='unicom:cidr:/root/geo/unicom46.txt'

# 3) 关掉自动更新（离线环境）
uci set smartwan.geo.auto_update='0'
uci commit smartwan

# 4) 跑一次；成功会写 *.nft + sets.json 并自动 geo_reload
/usr/sbin/smartwan-geo --force
smartwan geo status
nft list set inet smartwan cn_v4 | head -n 5
```

#### 方法 B（手工逐个集合）：只想导入一两个集合时

```sh
# 1) 合并成纯 CIDR（去重/聚合；同时能查出文件里的非法行）
/usr/sbin/smartwan-cidr merge --family 4 --out /tmp/cn_v4.txt --input /root/geo/cn46.txt
/usr/sbin/smartwan-cidr merge --family 6 --out /tmp/cn_v6.txt --input /root/geo/cn46.txt

# 2) 生成 nft 元素文件，落到数据目录（这就是 ruleset include 的文件）
/usr/sbin/smartwan-cidr --emit-nft --set cn_v4 --family 4 --input /tmp/cn_v4.txt > /usr/share/smartwan/data/cn_v4.nft
/usr/sbin/smartwan-cidr --emit-nft --set cn_v6 --family 6 --input /tmp/cn_v6.txt > /usr/share/smartwan/data/cn_v6.nft

# 3) 同理做 telecom / unicom / mobile / cernet（集合名见第 10.3 节）
/usr/sbin/smartwan-cidr merge --family 4 --out /tmp/telecom_v4.txt --input /root/geo/telecom46.txt
/usr/sbin/smartwan-cidr --emit-nft --set isp_telecom_v4 --family 4 --input /tmp/telecom_v4.txt \
  > /usr/share/smartwan/data/telecom_v4.nft

# 4) 关掉自动更新（离线环境里它只会反复失败刷日志）
uci set smartwan.geo.auto_update='0'
uci commit smartwan

# 5) 让守护进程重下发（会 include 新文件）
ubus call smartwan geo_reload
nft list set inet smartwan cn_v4 | head -n 5
```

要点：

* **集合名与文件名必须配对**：源名 `cn` → 集合 `cn_v4`/`cn_v6` → 文件
  `/usr/share/smartwan/data/cn_v4.nft`、`cn_v6.nft`；源名 `telecom` → 集合 `isp_telecom_v4`，
  文件名仍按源名（`telecom_v4.nft`）。不确定时用 `ls /usr/share/smartwan/data/` 和
  `smartwan geo status` 对照。
* 文件必须**整体覆盖写**（`>`），不要追加；`--emit-nft` 每行最多 2000 个元素，
  元素文件里**只有** `add element …` 行（不要加注释头）。
* `smartwan-cidr` 的 `--input` / `--db` 可以直接指向 `.nft` 元素文件（会自动只取 `{…}` 里的元素），
  所以「已有元素文件 → 再检查某 IP 是否在库里」不需要另存一份纯 CIDR：
  `/usr/sbin/smartwan-cidr check --family 4 --db /usr/share/smartwan/data/cn_v4.nft --ip 223.5.5.5`
* 只导入你实际用到的集合即可：没导入的集合是空集，`cn_direct=1` 时「非国内」规则会命中一切
  （因为 `@cn_v4` 为空），这点务必注意 —— 所以**不要**在 `cn_v4` 为空时打开 `cn_direct`。
* 手工导入**不会**刷新 `/usr/share/smartwan/data/sets.json`（那是 `smartwan-geo` 写的元数据）。
  若 `smartwan geo status` 显示的条数看起来是旧的，删掉这个文件让它按 `.nft` 现数，
  或者让 `smartwan-geo` 成功跑一次（即便数据源是本地路径）：
  ```sh
  rm -f /usr/share/smartwan/data/sets.json
  ubus call smartwan geo_status
  ```

### 10.3 集合与源名对照

| 源名（`list source` 前缀） | nft 集合 | 元素文件 |
|---|---|---|
| `cn` | `cn_v4` / `cn_v6` | `data/cn_v4.nft`、`data/cn_v6.nft` |
| `telecom` | `isp_telecom_v4` / `isp_telecom_v6` | `data/telecom_v4.nft`、`data/telecom_v6.nft` |
| `unicom` | `isp_unicom_v4` / `isp_unicom_v6` | `data/unicom_v4.nft`、`data/unicom_v6.nft` |
| `mobile` | `isp_mobile_v4` / `isp_mobile_v6` | `data/mobile_v4.nft`、`data/mobile_v6.nft` |
| `cernet` | `isp_cernet_v4` / `isp_cernet_v6` | `data/cernet_v4.nft`、`data/cernet_v6.nft` |
| 其它任意名字（如 `apnic`） | `<名字>_v4` / `<名字>_v6` | `data/<名字>_v4.nft`、`data/<名字>_v6.nft` |

> 加自定义源很随意：`list source 'apnic:apnic:https://ftp.apnic.net/stats/apnic/delegated-apnic-latest'`
> → 集合 `apnic_v4` / `apnic_v6`（`apnic` 类型会现场把 delegated stats 换算成 CIDR，
> 只取 `apnic|CN` 的 ipv4/ipv6 行）。名字只允许 `A-Za-z0-9_`，重复会直接报错。

### 10.4 更新策略

| 场景 | 建议 |
|---|---|
| 家用 / 长期在线 | `auto_update='1'`、`update_interval='24'`（默认） |
| 只想省事、偶尔手动 | `auto_update='0'`，每月 `smartwan geo update` 一次 |
| 完全离线 / 计费流量敏感 | `auto_update='0'` + 第 10.2 节离线导入 |
| 运营商识别不准 | 先 `/usr/sbin/smartwan-geo --force`，仍不准就手填 `uci set smartwan.wanX.operator='telecom'` |

---

## 11. 与代理插件共存（OpenClash / Open-Box / sing-box / PassWall）

> 本节是通用顺序与模式；**Open-Box（`/opt/open-box`）的专项事实、端口清单、部署形态前提与
> DNS 模式交互见 [11.5](#115-与-open-box-共存optopen-box)**。

### 11.1 部署顺序：**先代理，后 smartwan**

```
1. 装好并调通代理插件（OpenClash / Open-Box / sing-box / PassWall），
   确认它的透明代理/DNS 分流本身工作正常（关掉 smartwan 的情况下能上网、能分流）。
2. 记录代理插件占用的 mark 段与 hook 优先级：
      nft list tables                       # 看它有没有自己的表（inet openclash / inet sing-box ...）
      ip rule show                          # 看它有没有自己的 ip rule / 表号
      nft list chain inet fw4 mangle_prerouting 2>/dev/null | head -n 40
3. 再装 smartwan，并立刻做一次审计：
      smartwan audit                        # = ubus call smartwan audit
   看 conflicts[] 里有没有 mark 段冲突 / hook 顺序问题 / DNS 集合名冲突。
4. 按审计建议选模式（下面 11.2），再逐步打开分流。
5. 每改一步都 `ubus call smartwan reconfigure` 并验证：网页、视频、游戏各测一次。
```

为什么这个顺序：`respect_foreign_mark=1`（代理优先姿态）是「看见别人打的 mark 就绕开」，
前提是**别人的 mark 规则先于 smartwan 生效** —— 该姿态下 smartwan 的链优先级是 `-145`（在代理之后）。
代理插件先装、先占住 mark 与 hook，smartwan 后装时排在它后面，天然不会抢走已经打过 mark 的包。
（默认 `respect_foreign_mark=0` 是相反姿态：链优先级 `-190`、smartwan 先选线，靠 `ip rule` 的
`rule_priority`（默认 100）比代理（通常 1000+）小来保证优先级。）

### 11.2 三种共存模式

> ⚠️ **`settings.mode='failover'`（只做多线故障切换）时不生成 GEO 分流规则，也不做 operator 运营商优先
> —— `balance.mode='operator'` 在该模式下不生效。** failover 是最保守的代理共存模式，
> 代价就是**没有国内分流、也没有运营商优先**（只有多线故障切换 + 用户显式写的策略路由）。

| 模式 | 配置 | 适用 |
|---|---|---|
| **A. 代理管分流，smartwan 只管多线** | `settings.mode='failover'`、`respect_foreign_mark='1'`（代理优先，链 `-145`） | 最安全；smartwan 不生成 GEO 分流与运营商调度，只做故障切换 |
| **B. smartwan 管国内直连，代理管非国内** | `settings.mode='router'`、`geo.cn_direct='1'`、`geo.cn_target='main'`、`geo.cn_fallback_target='proxy'`、`proxy_mark='0x0'` | 想让「国内直连、国外走代理」由 smartwan 统一表达 |
| **C. 给代理一个专属 mark** | `settings.proxy_mark='0x80000'` + 策略 `target='proxy'` | 代理插件按 mark 匹配入站流量（例如 OpenClash 的 `mark` 模式） |

```sh
# 模式 A
uci set smartwan.settings.mode='failover'
uci set smartwan.settings.respect_foreign_mark='1'
uci commit smartwan && ubus call smartwan reconfigure

# 模式 B（注意：cn_v4 必须先有数据，见第 10 节）
uci set smartwan.settings.mode='router'
uci set smartwan.geo.cn_direct='1'
uci set smartwan.geo.cn_target='main'
uci set smartwan.geo.cn_fallback_target='proxy'
uci set smartwan.settings.proxy_mark='0x0'
uci commit smartwan && ubus call smartwan reconfigure
```

### 11.3 部署后验证

```sh
# 1) 链优先级与兼容保护规则（默认 -190；respect_foreign_mark=1 时 -145）
nft list chain inet smartwan pre | head -n 20
#    只有 respect_foreign_mark=1 时，第 3 条才是 `meta mark != 0x0 return`

# 2) 代理自己的表与规则没被动过
nft list tables | grep -E 'openclash|sing-box|passwall|openbox|mihomo'
ip rule show | grep -v fwmark | head

# 3) 审计结论
smartwan audit

# 4) 分流是否符合预期：本插件 mark 的会话 / 代理 mark 的会话
conntrack -L -m 0x10000 2>/dev/null | head -n 5
conntrack -L -m 0x80000 2>/dev/null | head -n 5
```

### 11.4 卸载顺序：**先 smartwan，后代理**

```sh
# 25.12+（apk）
apk del luci-app-smartwan
apk del smartwan                # postrm 只清自有对象，不碰代理插件

# 24.10 及更早（opkg）
opkg remove luci-app-smartwan
opkg remove smartwan
```

反过来（先卸代理）会让 smartwan 的分流规则指向不存在的出口，表现为「国外网站打不开」。
详见 [troubleshooting.md 第 6 节](troubleshooting.md) 的残留核对清单。

### 11.5 与 Open-Box 共存（`/opt/open-box`）

[Open-Box](https://github.com/liandu2024/Open-Box) 是闭源一体化透明代理（sing-box / mihomo 双内核）。
它不是本插件的竞品，而是**上下游**关系：Open-Box 决定「走代理还是直连」，smartwan 决定「走哪条 WAN」。

**已核实的实现事实（2026-12）**

| 项 | 事实 | 对本插件的影响 |
|---|---|---|
| 安装位置 / 服务 / CLI | 装在 `/opt/open-box`；服务 `openbox` + `openbox-panel`；CLI `open-box` | 与本插件文件完全分离，互不覆盖 |
| 占用端口 | `9095`（clash API）、`7853`（DNS 入站）、`7854`、`7891`（SOCKS）、面板 `3036`（旧版 `2026`） | **smartwan 不监听任何端口**（除 ubus 外没有网络服务），无冲突 |
| 内核 mark | sing-box / mihomo 给自身出站套接字打 **`0x2024`**，`auto_redirect` 见到它就 `return` | 本插件把它列进 `settings.reserved_marks`，在 `pre`/`out` **最前面** `meta mark 0x2024 return`，**绝不改写**（否则代理出站会被自己重新劫持成环） |
| TUN / FakeIP | `openbox-tun` `172.19.0.1/30`；FakeIP 默认 `198.19.0.0/16` | FakeIP 网段一律不打 mark（`settings.fakeip_cidr`），交给 TUN |
| `ip rule` | 内核出站自己选路，用户也可能手工加 `priority 100` 之类规则 | 本插件下发前扫描现有 `ip rule`，冲突则顺延窗口（见 [config-reference 第 1 节](config-reference.md) `rule_priority`） |
| DNS | 三种模式：`dnsmasq 转发` / `防火墙劫持` / `关闭` | 见下面的 DNS 表 |
| 依赖 | `kmod-tun` / `kmod-nft-queue` / `kmod-nft-nat` / `kmod-veth` / `ip-full` / `ca-bundle` | 与本插件依赖无冲突（两边都装 `ip-full` 正常） |

**部署形态前提（先确认这个）**

**smartwan 必须装在「拥有多个 WAN 直连出口、并作为主路由/网关」的那台设备上**：
多线选路依赖每线独立路由表 + `ip rule` + fw4 的 zone masquerade（按出口取源地址）。

| 形态 | 结论 |
|---|---|
| Open-Box 与 smartwan **同机**、Open-Box 作**主路由代理** | ✅ 上下游配合、不冲突；按下面选组合 |
| Open-Box 作**旁路由**（终端网关直接指向旁路由） | ❌ smartwan 多线策略对它无意义（旁路由只看到一条上游）。旁路由侧只保留 Open-Box；把 smartwan 从旁路由**卸载**，或至少 `mode=failover` |

**部署顺序：先装/配对 Open-Box，再装 smartwan；卸载反序**

```sh
# 1) 先装 Open-Box，并在面板（3036）里把代理、DNS、规则都调通
#    确认关掉/不装 smartwan 时：能上网、能分流、DNS 正常

# 2) 记录它占用的 mark / 表 / 端口（只读）
nft list ruleset | grep -n 'meta mark' | head      # 应能看到 0x2024
nft list tables | grep -E 'openbox|sing-box|mihomo'
ss -ltn | grep -E '9095|7853|7854|7891|3036'

# 3) 再装 smartwan（普通包，见第 2 节），并立刻审计
apk add --allow-untrusted ./smartwan-1.0.5-r1.<arch>.apk      # 25.12+
# opkg install ./smartwan_1.0.5-1_<arch>.ipk               # 24.10 及更早
smartwan audit                     # detected[] 应列出 Open-Box；conflicts[] 应为空
```

卸载顺序反过来：

```sh
opkg remove luci-app-smartwan
opkg remove smartwan          # postrm 只清自有对象：inet smartwan 表 / 自有 ip rule+表号 / dhcp 的 smartwan_* 段
# 确认无残留后，再决定是否卸载 Open-Box（它的 /opt/open-box/data 默认保留）
```

**卸载本插件不会动** `/opt/open-box`、Open-Box 的服务（`openbox` / `openbox-panel`）、
以及 `openbox` / `sing-box` / `mihomo` 这些 nft 表（本插件的 `postrm` 只删 `inet smartwan`）。

**三种推荐组合**（与 README 第 9 节一致）

| 组合 | 配置 | 说明 |
|---|---|---|
| **A（最稳）** 代理管分流、smartwan 只做多线 | `settings.mode='failover'` + `respect_foreign_mark='1'` + `geo.cn_direct='0'` | `mode=failover` 不生成 GEO 分流、也不做运营商优先 |
| **B（默认）** smartwan 先选线 | `mode='router'` + `respect_foreign_mark='0'` | 依赖三条兜底：`reserved_marks`（`0x2024`）、`fakeip_cidr`（`198.19.0.0/16`）、`ip rule` 自动避让 |
| **C** 只用多线 | 不装代理；`geo.cn_direct='1'` | 纯多线 + 国内直连 |

**DNS 模式 → 域名分流能不能用**

| Open-Box DNS 模式 | 本插件 `dst_domain`（dnsmasq nftset） | 处置 |
|---|---|---|
| `dnsmasq 转发`（dnsmasq → `7853`） | ✅ 可靠 | 照常用域名分流 |
| `防火墙劫持`（nft `redirect` 53） | ❌ dnsmasq 不在解析链路，集合收不到元素 | 改用 **IP 策略**（`dst_ip` / `match_geo`），或把 Open-Box 切成 dnsmasq 转发 |
| `关闭` | 取决于你的 DNS 拓扑 | 同上判断 |

**共存核查**

```sh
smartwan audit                                  # Open-Box 检测 / mark 冲突 / DNS 模式
nft list table inet smartwan | grep -n '0x2024' # meta mark 0x2024 return 在链最前面
ip rule | grep fwmark                           # priority = rule_priority + i
ss -ltn | grep 7853                             # Open-Box 的 DNS 入站（不是本插件）
ubus call smartwan status | jsonfilter -e '@.applied[*].rule_base'   # 实际用的 ip rule 基数（逐线路）
```

**订阅出口（v3）**

Open-Box 与 smartwan 同机、多 WAN 时，可在「订阅出口」页启用：
定时读 `/opt/open-box/etc/config.json` / `mihomo.yaml`（只读），按「订阅名 | 节点名」归并，
为每个订阅自动生成 v4/v6 策略，并给代理服务器地址加 `ip rule to ... lookup <线路表>`。
默认出口是第一条启用的非 standby 线路，可按地址族单独改。详见 README §2.5 与 config-reference 第 9 节。

```sh
ubus call smartwan openbox_status
ubus call smartwan openbox_sync
logread -e smartwan | grep -i openbox
```

排障见 [troubleshooting.md 第 7 节](troubleshooting.md)。

---

## 12. 回滚 / 卸载

### 12.1 回滚（配置层面的恢复）

改坏了配置、或者刚下发就让全网掉线时，**先回滚再排查**（快照由 `txn.uc` 每次下发前自动创建）：

```sh
# 看有哪些快照（ts / reason / 大小）
smartwan snapshots

# 回滚到上一个（缺省 latest-1）—— 恢复 smartwan.uci + 自有 nft 表 + 自有路由规则
smartwan rollback

# 回滚到指定快照
smartwan rollback 1765000000

# 回滚后再确认
ubus call smartwan status | jsonfilter -e '@.enabled'
nft list table inet smartwan | head -n 5
ip rule show | grep fwmark
```

快照目录 `/etc/smartwan/snapshots/<unixts>[-reason]/` 里有 `meta.json`、`smartwan.uci`、
`dhcp.uci`、`ruleset.nft`、`applied.json`；默认保留最近 10 个。
`settings.auto_rollback='1'`（默认）时，应用后 60 秒内「原本至少一条在线、现在全部掉线」会自动回滚。

> 回滚**只写回 `/etc/config/smartwan`** + 自有 nft 表 + 自有路由规则/ip rule。
> 快照里的 `dhcp.uci` **只是诊断留档，回滚时不会整文件写回 `/etc/config/dhcp`**
> （避免覆盖用户在同一文件里配置的 DHCP/主机名等），回滚后由 `dns.uc` 按当前配置重新生成
> `smartwan_*` 的 `config ipset` 段并 `uci commit dhcp`。

### 12.2 卸载

```sh
# 1) 先停服务（会尽力清掉 nft 表 / ip rule / 路由表）
/etc/init.d/smartwan stop
/etc/init.d/smartwan disable

# 2) 卸载（先卸 LuCI 再卸核心）
opkg remove luci-app-smartwan
opkg remove smartwan

# 3) 让 fw4 重建规则集（smartwan 的表独立于 inet fw4，正常情况下 fw4 不受影响；
#    但若手工改过 zone，重建一次最干净）
/etc/init.d/firewall restart      # 等价于 fw4 重启
fw4 -q print | head -n 20         # 可选：确认 fw4 规则能正常生成
```

`postrm` 会做的清理（**只碰本插件自有对象**）：

| 清理项 | 命令（等价） | 说明 |
|---|---|---|
| 自有 nft 表 | `nft delete table inet smartwan` | 失败忽略；**不会**碰 `inet fw4` |
| 自有 ip rule / 路由表 | 对 i=0..15 逐条 `ip rule del fwmark <mark+i*0x1000>/<mask> lookup <table_start+i>`，并 `ip route flush table <table_start+i>` | 按 uci 的 `mark`/`mark_mask`/`table_start` 计算，失败忽略 |
| `dhcp` 里的 ipset 段 | 删除 `/etc/config/dhcp` 中段名或 `name` 匹配 `smartwan_*` 的 `config ipset`，然后 `uci commit dhcp` + `/etc/init.d/dnsmasq reload` | 残留会让 dnsmasq 引用已删的 nft 集合而报错 |
| 运行期文件 | `rm -rf /var/run/smartwan`；另有一条**历史兼容**清理 `rm -f /etc/dnsmasq.d/smartwan.conf`（v2 早已不写该文件，只是清 v0 残留） | 都是本插件自有路径 |
| **保留** | `/etc/config/smartwan`（conffile）、`/etc/smartwan/snapshots/`、`/usr/share/smartwan/data/`（GEO 数据，离线导入的尤其要留） | 卸载会打印提示，让你自行决定是否删除 |

**绝不触碰**：`inet fw4` 表、`/etc/config/network`、代理插件（OpenClash / Open-Box / sing-box /
PassWall / mihomo）的任何文件与 service；`/opt/open-box` 与 `openbox` / `sing-box` / `mihomo` 表也不动。

### 12.3 卸载核对清单（逐条打勾）

```sh
# ① 自有 nft 表已消失（输出 0 行）
nft list tables | grep -c 'table inet smartwan'

# ② 没有本插件的 ip rule 残留（输出为空）
ip rule show | grep fwmark
ip -6 rule show | grep fwmark

# ③ 自有路由表已清空（Nothing to flush / 无输出）
ip route show table 100
ip -6 route show table 100

# ④ dhcp 里没有 smartwan_* 的 ipset 段（输出为空）
uci show dhcp | grep smartwan_

# ⑤ dnsmasq 不再引用本插件集合：reload 后日志无 nftset 报错
/etc/init.d/dnsmasq reload
logread -e dnsmasq | tail -n 20

# ⑥ 快照目录仍在（这是刻意保留的）
ls /etc/smartwan/snapshots/ 2>/dev/null | head

# ⑦ fw4 与 network 未被动过
nft list tables | grep -c 'table inet fw4'
uci show network | head -n 3
```

任一条不符 → 见 [troubleshooting.md 第 6 节](troubleshooting.md) 的手工清理命令。

保留配置重装：`opkg remove` 不会删 `/etc/config/smartwan`（它是 conffile）；
想彻底重置：`rm -f /etc/config/smartwan` 后重装本包。

> 回滚到 mwan3 / pbr 之前，务必先卸掉 smartwan（两者都会写 `ip rule`，
> 同时存在会互相覆盖表号和 mark）。

---

## 13. 升级

```sh
# 覆盖安装即可，conffile 与快照目录都会保留
opkg install --force-reinstall ./smartwan_1.0.5-1_<arch>.ipk
ubus call smartwan reconfigure
nft list table inet smartwan | head
```

升级时会发生什么：

* `/etc/config/smartwan` 是 conffile → opkg 保留你的修改；新版本新增的字段（例如 v2 的
  `config geo` 段）**不会**自动写进老配置，需要手工补或删掉配置让默认值生效
  （字段见 [config-reference.md 第 5 节](config-reference.md)）。
* `/etc/smartwan/snapshots/` 与 `/usr/share/smartwan/data/` 里的 GEO 数据保留，不需要重新导入。
* `postinst` 会 `reconfigure` 一次，并在后台跑 `smartwan-geo --quiet`（失败不影响升级）。

### 13.1 升级核对清单

```sh
# ① 版本与文件都在
opkg list-installed | grep -E '^smartwan|^luci-app-smartwan'
ls -l /usr/sbin/smartwan-cidr /usr/sbin/smartwan-geo
ls /usr/share/smartwan/ | tr '\n' ' '

# ② 服务与 ubus 正常
/etc/init.d/smartwan status
ubus call smartwan status | jsonfilter -e '@.enabled'

# ③ 数据面重新下发且没有重复规则（重复 = 旧规则没清干净，ip rule del 手工删）
nft list table inet smartwan | head -n 10
ip rule show | grep fwmark

# ④ 新配置字段是否存在（老配置升级后可能缺 config geo）
uci show smartwan.geo 2>/dev/null || echo "缺 config geo 段：按 config-reference.md 第 5 节补"

# ⑤ GEO 与代理兼容仍正常
smartwan geo status
smartwan audit
```

跨版本升级若涉及 mark/表布局变化，`reconfigure` 会按 `/var/run/smartwan/applied.json`
清掉旧表号再重下发；升级后建议看一眼 `ip rule show` 有没有重复规则
（重复说明旧规则没清干净，`ip rule del` 手工删掉即可）。
