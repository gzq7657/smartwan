# smartwan 独立交叉审查（v1 + v2 全量静态审查）

> 审查者：reviewer（独立于实现方）
> 审查方式：纯静态 + 上游 ucode/nftables 语义对照（无 OpenWrt 环境，未构建、未运行）
> 契约：`docs/design.md` 与 `docs/design-v2.md`（冲突以 v2 为准）

## 修复状态（lead 于后续轮次逐条处理，2026-12-09 更新）

| 编号 | 结论 | 处理方式 |
|---|---|---|
| B1 | 已修 | `index()` 未命中返回 -1，三处 `== null` 全部改为 `< 0` / `>= 0`（health.uc / dns.uc / smartwand） |
| B2 | 已修 | 同上；另加「dnsmasq 不支持 nftset 时不写 uci 段」的降级 |
| B3 | 已修 | 4 处 `uloop.timer(ms)` → `timer(ms, cb)`（health / smartwand×3） |
| B4 | 已修 | `gethostname()` 不存在 → 读 `/proc/sys/kernel/hostname` + `hostname` 命令兜底 |
| B5 | 已修 | 域名集合对 `target=main/proxy` 也声明（否则整份 ruleset 失败） |
| B6 | 已修 | hotplug 脚本 `INSTALL_DATA`→`INSTALL_BIN`（0644 不会被执行） |
| M1 | 已修 | sched 增量改为 `flush chain` + `add rule`（不再重复声明链） |
| M2 | 已修 | `sw_nft_render_variants()` + txn 逐变体 `nft -c` 预检选第一个通过者 |
| M3 | 已修 | 去掉「先删表再下发」退化；仅全变体失败才进入最小空窗并保留 `ruleset.prev.nft` |
| M4 | 已修 | postrm 仅在 `/etc/config/smartwan` 仍存在时 flush 表号段，规则按自有 mark 精确删 |
| M5 | 已修 | README/文档三处错误陈述（`vmap`、`mangle - 5`、`/etc/dnsmasq.d`）已按实现改写 |
| M6 | 已修 | `smartwan log` 过滤 `index(...) < 0` |
| M7 | 已修 | `sw_mono()` 按数组取 `clock(true)[0]`（单调时钟），失败才退墙钟 |
| M8 | 已修（决策 D1） | 策略目标线路离线时规则降级为 `counter return` + 去重 warn，不再黑洞 |
| M9 | 已修（决策 D4） | 删除 `geo.uc:sw_geo_apply_hooks()` 及两个内部辅助（114 行），分流规则单一来源 |
| M10 | 已知未修 | `d_geo_conf()` 的 uci 兜底分支不可达（仅影响极端缺 geo.uc 场景，属 minor） |
| m1–m10 | 部分 | m2/m4/m6 已随上述改动修掉；其余为风格/边界问题，未逐条处理 |
| D1 | 已定并实现 | 离线线路 → `counter return` |
| D2 | 已定并实现 | 回滚不整文件写回 `/etc/config/dhcp`，改为重算 `smartwan_*` ipset 段 |
| D3 | 已定 | 保留 `ct mark` 拷贝（默认模式下本插件先执行，正常路径不含外部位） |
| D4 | 已定并实现 | 见 M9 |
| D5 | 已定 | `mode=failover` 下 operator 不生效，已写入 UI 与文档 |
| D6 | 已定 | 探测同步阻塞：每 tick 只探一条线路，建议 `timeout ≤ 3`、`count ≤ 2`（写入文档） |

> 静态验证：`python tools/verify_all.py` → **7/7 通过**（第 7 项是 `tests/test_contract.py` 的 31 条契约回归）；`tools/consistency_check.py` → blocker=0 warning=0。
> **仍未验证**：两个 C 工具未编译、nft 变体未在真实内核确认、未跑 CI —— 这三项必须靠 CI/真机闭环。

## 0. 总体结论

**当前状态不建议直接进真机验收；定级为「需要先修 blocker 再上机」。**

理由：静态检查（`node --check`）只能证明「JS 语法合法」，而本项目有 **6 处 blocker 级缺陷全部落在「语法合法、语义错误」这一类**，
其中 4 处属于「初始化即失效」的静默降级（不会崩，但功能整块不工作，日志里只有一行 warn）：

| 根因 | 直接后果 |
|---|---|
| `uloop.timer(ms)` 少传 callback（3 个调用点） | 健康检测 / 心跳 / 自动回滚看门狗 / GEO 定时 / hotplug 防抖 **全部不启动** |
| `index()` 返回值语义误用（4 处） | IPv4 探测被当成 IPv6 发出 → 线路全判离线；dnsmasq nftset 能力检测恒真 → 非 dnsmasq-full 环境断 DNS |
| `gethostname()` 不是 ucode 内置函数 | `sw_snap_take()` 每次抛异常 → **事务快照/自动回滚/手动回滚链全部失效** |
| 域名集合声明与规则引用不一致 | 任何「`dst_domain` + `target=main`」的策略会让**整份 ruleset 无法下发**（所有语法变体都失败） |
| hotplug 脚本用 `INSTALL_DATA` 安装 | 落盘 0644，`/sbin/hotplug-call` 不执行 → ifup/ifdown 永不触发重下发 |

好消息：数据面生成器（nft.uc）在「语法硬约束」上是干净的——链优先级是纯整数 `-190`/`-145`、
加权是 `numgen random mod N map { 精确数值键 }`、`jhash` 只拼 `ip saddr . ip daddr` / `ip6 saddr . ip6 daddr`、
`counter` 均在语句首、`include` 前已按 `fs.stat` 过滤缺失文件、`ct mark set meta mark` 配对正确、无 `vmap`。
C 代码（`smartwan-cidr.c`）的前缀越界与移位边界也写得比预期严谨。**主要风险集中在 ucode 运行时语义，而不是 nft 语法。**

### 我实际读过的文件

- 契约：`docs/design.md`（全 452 行）、`docs/design-v2.md`（全 204 行）、`README.md`（1–140 行 + 第 2 节 17 项需求表逐行）
- ucode 全量逐行：`common.uc`、`model.uc`、`geo.uc`、`route.uc`、`nft.uc`、`dns.uc`、`health.uc`、`snapshot.uc`、`txn.uc`、`proxy.uc`
- 入口：`smartwand`（全 1868 行）
- 打包/生命周期：`smartwan/Makefile`（全 259 行）、`files/etc/config/smartwan`、`files/etc/init.d/smartwan`、`files/etc/hotplug.d/iface/90-smartwan`、`files/etc/uci-defaults/99-smartwan`
- C：`smartwan-cidr.c` 结构性通读 + 精读 150–215 / 1311–1400 / 1593–1740；`smartwan-probe.c` 用 grep 做了缓冲区/解析面扫描
- shell：`smartwan`（CLI）注入面扫描；`smartwan-geo` 头部 + 下载/原子替换/ubus 段精读；`smoke.sh`、`geo-fixture-test.sh` 做了 `set -e`/`trap`/`mktemp` 扫描
- `diag.uc`：导出函数与 `sw_run` 调用面扫描（未逐行）

**未逐行读过**（本报告不对其语义负责，建议另派一轮）：`diag.uc` 全文、`smartwan` CLI 全文、`smartwan-probe.c` 全文、
`luci-app-smartwan/**`（10 个 JS + po + menu/acl）、`docs/config-reference.md`、`tools/*.py`。

### 先排除的「疑似 bug 其实不是」（避免 lead 白改）

我对照 ucode 上游 `lexer.c` / `lib.c` / 官方函数参考核实过，**以下写法是合法的，不要改**：

- ucode **支持** `&` `|` `^` `~` `<<` `>>` `===` `!==` `?.` `??` `const`（`lexer.c` 里分别是 `TK_BAND/TK_BOR/TK_BXOR/TK_COMPL/TK_LSHIFT/TK_RSHIFT/TK_EQS/TK_NES/TK_QDOT/TK_NULLISH/TK_CONST`）。
  所以 `proxy.uc:708/730/746/852` 的 `(v & our_mask)`、`model.uc` 的刻意「纯算术位运算」、各文件的 `const` **都没问题**。
- ucode **有** `push()` `sort()` `keys()` `match()` `json()` `sprintf("%J")` `clock()` `localtime()` `length()` `substr()`，且 `int(x, base)` 的第二个参数**是被支持的**（`int("123",10)`）。
- **`index()` 找不到时返回 `-1`，不是 `null`**（官方文档原话：“Returns the first matching array index or first matching string offset or `-1`”；
  只有第一个参数既不是 array 也不是 string 时才返回 `null`）。——这一条正是下面 blocker 1/2 的根因，**不要按 `null` 去修**。
- `fs.open/read/close`、`fs.popen().read("all")/.close()`（close 返回退出码）、`fs.readfile()`、`fs.stat()` 用法均正确。
- `gethostname()` **不在** ucode 核心函数表里（`module-core` 的函数按字母序从 `getenv` 直接跳到 `gmtime`），见 blocker 3。

---

## blocker

### B1. IPv4 探测被当成 IPv6 发出，所有线路必然判离线（`health.uc:172`）

```uc
168:	} else if (rec.family == 'both' && length(track) > 0) {
169:		// both 且目标全是 IPv6 字面量时才走 v6 探测
170:		let all6 = true;
171:		for (let i = 0; i < length(track); i++) {
172:			if (index(track[i], ':') == null) { all6 = false; break; }
173:		}
174:		rec.use6 = all6;
175:	}
```

**问题**：`index()` 未命中返回 `-1`，永远不返回 `null`，因此 `== null` 恒为 false → `all6` 恒为 true。

**为什么错**：默认配置 `family=both` + `track=1.1.1.1/223.5.5.5`（`files/etc/config/smartwan` 每个 `config interface` 都是如此），
于是 `rec.use6=true`，`shf_probe_cmd()`（`health.uc:304`）会拼出 `smartwan-probe -6 … 1.1.1.1`。
`smartwan-probe.c:159-167` 只在 `-6` 下用 `inet_pton(AF_INET6)` 解析目标，IPv4 字面量解析失败（退出码 2），
`shf_run_probe()` 得到 `results=[]` → `ok_count=0` → 每轮 `fail` → 累计 `down` 次后所有线路 `offline`。
**净效果：多线负载均衡完全不生效**（nft 默认动作 `return`，全部回落到主路由表），UI 上所有线路显示离线。

**真机确认（一条命令）**：
```sh
smartwan-probe -6 -i wan -m 0x10000 -M icmp -c 1 -t 1 -J 1.1.1.1 ; echo "exit=$?"
logread -e smartwan | tail -5     # 应能看到“线路 xxx 状态变化: online -> offline”
```

**修法**：
```uc
	} else if (rec.family == 'both' && length(track) > 0) {
		// both 且目标全是 IPv6 字面量时才走 v6 探测（index() 未命中返回 -1，不是 null）
		let all6 = true;
		for (let i = 0; i < length(track); i++) {
			if (index(track[i], ':') < 0) { all6 = false; break; }
		}
		rec.use6 = all6;
	}
```

---

### B2. dnsmasq `nftset` 能力检测恒为 true → 非 `dnsmasq-full` 环境会打断 DNS（`dns.uc:189`，同根因 2/4）

```uc
187:	if (type(r) == 'object' && type(r.out) == 'string' && length(r.out) > 0) {
188:		// dnsmasq --version 会打印 "Compile time options: ... nftset ..."
189:		supported = (index(r.out, 'nftset') != null);
190:	}
```

**问题**：`index()` 未命中返回 `-1`，`-1 != null` 恒为 true。

**为什么错**：只要装了普通 `dnsmasq`（非 `-full`），`sw_dns_nftset_supported()` 仍返回 true，
`sw_dns_sync()`（`dns.uc:346`）就会往 `/etc/config/dhcp` 写 `config ipset` 段并 `reload dnsmasq`；
OpenWrt 的 `dnsmasq.init` 会为这些段生成 `--nftset=…`，而普通 dnsmasq 不认识该选项 →
**dnsmasq 启动失败 → 全屋断 DNS（等于断网）**。这是本审查里唯一「能直接让用户断网」的条目。

**同根因、同一处要改的另外 2 个点**（都是 `== null` 当「未找到」用）：

| 位置 | 现状 | 后果 |
|---|---|---|
| `dns.uc:91-95` | `let pos = index(line, '='); if (pos == null) continue;` | 不含 `=` 的行会被当成分隔符处理，`substr(line, 0, -1)` 截错（当前 `uci show` 输出都含 `=`，属潜在） |
| `smartwand:1242` | `if (index(l, 'smartwan') == null) continue;` | `smartwan log` 不过滤，把整份 syslog 前 N 行当本插件日志返回（major 级体验问题，见 M6） |

**真机确认**：
```sh
dnsmasq --version | grep -c nftset        # 0 = 不支持
uci show dhcp | grep -c smartwan_         # 若为 0 但上面是 0，则本 bug 未触发；为 1+ 则已触发
logread | grep -i dnsmasq | tail          # 应见 “bad option --nftset”
```

**修法**：
```uc
	if (type(r) == 'object' && type(r.out) == 'string' && length(r.out) > 0) {
		// index() 未命中返回 -1（不是 null）
		supported = (index(r.out, 'nftset') >= 0);
	}
```
```uc
// dns.uc:91
		let pos = index(line, '=');
		if (pos == null || pos < 0) continue;
```

---

### B3. 所有 uloop 定时器都创建失败 → 健康检测/心跳/看门狗/GEO 定时/防抖全部不工作（`health.uc:568`、`smartwand:210/1201/1803`）

```uc
// health.uc:566-576
	if (SHF.timer == null) {
		let t = null;
		try { t = SHF_ULOOP.timer(SHF_TICK_MS); } catch (e) { t = null; }
		if (t == null) {
			SHF.timer_broken = true;
			sw_log('warn', 'uloop.timer 创建失败，健康检测降级为仅按需探测');
			return false;
		}
		try { t.cb = shf_tick; } catch (e) { }
```

**问题**：uloop 的定时器 API 是 `uloop.timer(timeout?, callback)`，**callback 是必填参数**，
缺省时文档明确 “Returns `null` when the timeout or callback arguments are invalid”。
三个调用点都只传了毫秒数，随后才尝试 `t.cb = …`——但 `t` 已经是 `null`，`.cb` 这行永远执行不到。

**为什么错**（全部为静默降级，只留一行 warn）：
- `health.uc:568` → 每 1s 的 tick 不存在 → `shf_step()` 永不被调用 → **线路检测与故障切换（需求 10/11）完全不工作**；
  唯一剩余路径是 `swd_method_probe`（手动 `ubus call smartwan probe`）。
- `smartwand:1803`（`d_heartbeat_start`）→ 锁心跳不刷新 → 30s 后被判定为残留锁；`status.json` 不周期落盘。
- `smartwand:210`（`d_timer_new`）→ `d_watch_arm()` 直接 `return false`（日志“uloop 定时器不可用”）→ **auto_rollback（需求 16 的一半）失效**；
  `d_geo_timer_start()` 同样失败 → **GEO 自动更新（需求 5）失效**。
- `smartwand:1201`（`d_schedule_reconfigure`）→ 退化为每次 hotplug 同步全量下发（抖动合并失效，PPPoE 重拨会连发多次全量 `nft -f`）。

**真机确认**（第一条 5 秒即可定性，**建议上机第一件事就跑**）：
```sh
# 只传毫秒数时是否拿到句柄？null = 本 blocker 成立
ucode -e 'let t = require("uloop").timer(1000); print(type(t), "\n")'
ucode -e 'let t = require("uloop").timer(1000, function(){}); print(type(t), "\n")'   # 期望 "object"
logread -e smartwan | grep -E "uloop.timer 创建失败|定时器不可用|GEO 自动更新定时器创建失败"
ubus call smartwan status | jsonfilter -e '@.watchdog'   # 应始终 active=false
```

**修法**：
```uc
// health.uc:566-576 → 直接把回调交给构造函数
	if (SHF.timer == null) {
		let t = null;
		try { t = SHF_ULOOP.timer(SHF_TICK_MS, shf_tick); } catch (e) { t = null; }
		if (t == null) {
			SHF.timer_broken = true;
			sw_log('warn', 'uloop.timer 创建失败（缺 uloop 或签名不兼容），健康检测降级为仅按需探测');
			return false;
		}
		SHF.timer = t;
	}
	/* 兼容旧实现：句柄支持 set() 时再显式起表（新版构造即计时） */
	if (type(SHF.timer.set) == 'function') { … 保持原样 … }
```
```uc
// smartwand:206-217 d_timer_new
function d_timer_new(ms, cb) {
	if (D_ULOOP == null) return null;
	let t = null;
	try { t = D_ULOOP.timer(ms, cb); } catch (e) { t = null; }
	if (t == null) return null;
	/* 旧实现可能要求事后挂 cb：若句柄允许赋值则兜一层 */
	try { if (type(t.cb) != 'function') t.cb = cb; } catch (e) { }
	return t;
}
```
```uc
// smartwand:1803  d_heartbeat_start
	try { t = D_ULOOP.timer(1000, d_heartbeat); } catch (e) { t = null; }
// smartwand:1201  d_schedule_reconfigure
		try { t = D_ULOOP.timer(delay_ms, d_reconf_timer_cb); } catch (e) { t = null; }
```

---

### B4. `sw_snap_take()` 每次都在 `gethostname()` 抛异常 → 事务快照 / 回滚链全部失效（`snapshot.uc:481`）

```uc
474:	let meta = {
…
481:		host: gethostname(),
```

**问题**：`gethostname()` 不是 ucode 的内置函数（核心函数表里 `getenv` 之后直接是 `gmtime`）。
调用未声明标识符在 ucode 里是**运行时** `ReferenceError`（可被 `try/catch` 捕获），不是编译期错误，所以 `node --check` 与
“语法全绿”都发现不了。

**为什么错**：抛异常的点在第 ④ 步 `meta.json`（此时 `smartwan.uci`/`dhcp.uci`/`ruleset.nft` 已写进快照目录），
- `sw_snap_take()` 直接抛出，**从不返回** `{ok:true}`；
- `txn.uc:514` 用 `try/catch` 兜住 → `res.snapshot.ok=false` → 每次下发都告警“生成快照失败：本次下发失败后将无法自动回滚”；
- `txn.uc` 的失败收尾 `sw__txn_fail()`（`txn.uc:690-695`）第一件事就是检查 `res.snapshot.ok`，为 false 直接 `return` →
  **“失败自动回滚”永不执行**；
- `d_watch_arm()`（`smartwand:771`）因 `snapshot_id==null` 拒绝起表 → **auto_rollback 永不触发**；
- `ubus call smartwan snapshot`、`smartwan snapshot` 永远返回 `ok:false`；
- 每调用一次还在 `/etc/smartwan/snapshots/` 留下一个没有 `meta.json` 的半成品目录（清理逻辑走不到）。

**真机确认**：
```sh
ubus call smartwan snapshot '{"reason":"t"}'      # 期望 ok:true，实际 ok:false + errors
ls -1 /etc/smartwan/snapshots | tail             # 目录在，但里面没有 meta.json
```

**修法**（不引入新依赖，用 `/proc`）：
```uc
/* 主机名（ucode 没有 gethostname()；读 /proc 兜底，失败返回 null） */
function sw__snap_hostname() {
	let h = sw__fs_read("/proc/sys/kernel/hostname");

	if (type(h) == "string" && length(sw__trim(h)) > 0)
		return sw__trim(h);

	return null;
}
```
```uc
481:		host: sw__snap_hostname(),
```
另建议顺手把 `sw_snap_take()` 的 `meta` 组装整体包一层 `try/catch`，任何意外都降级为 “写 warn + 用最小 meta”，
不允许“文件已落盘但没有 meta / 也不返回 ok”这种半成品状态。

---

### B5. `dst_domain` + `target=main` 的策略会让整份 ruleset 下发失败（`nft.uc:511` vs `nft.uc:1070`）

```uc
// sw__nft_sets()：声明域名集合（nft.uc:504-518）
504:	for (let i = 0; i < length(pols); i++) {
505:		let p = pols[i];
506:		let dom = p["domain"];
507:
508:		if (type(dom) != "array" || length(dom) == 0)
509:			continue;
510:
511:		if (p["kind"] == "main")
512:			continue;                              ← 直接跳过声明
513:
514:		let base = sw__nft_setbase(p["name"]);
515:
516:		sw__push(out, { name: base + "_v4", type: "ipv4_addr" });
517:		sw__push(out, { name: base + "_v6", type: "ipv6_addr" });
518:	}
```

```uc
// sw__nft_policy_lines()：生成规则
1069:				if (dv == "domain")
1070:					sw__push(conds, sprintf("%s daddr @%s_%s",
1071:					                        (f == "v4") ? "ip" : "ip6",
1072:					                        sw__nft_setbase(p["name"]), f));
```

**问题**：`kind=="main"` 的策略**不声明** `d_<name>_v4/_v6` 集合，但 `kind=="main"` 只影响**动作**（`return`），
条件生成照旧 → 规则里引用了不存在的集合。

**为什么错**：`nft -f`/`nft -c -f` 对未解析的集合名直接报错（`Could not resolve set` / `No such file or directory`），
是**整份脚本语法级失败**，不是单条规则跳过：
- `sw_nft_apply()` 的 5 个语法变体全部用同一套 `ctx["policies"]`，所以**每个变体都失败**；
- `txn.uc:490-501` 的 `nft -c` 预检也失败 → 事务直接中止（“沙箱内未做任何修改”），配置完全无法生效。

触发条件很日常：「指定域名直连」（`dst_domain=… target=main`），或用户在分流模板页把 `cn_target` 设成 `main`
后自己再加一条域名策略。**这是“一条策略写错 → 整个插件不工作”的量级。**

**真机确认**：
```sh
uci set smartwan.t1=policy; uci set smartwan.t1.dst_domain='example.com'; \
uci set smartwan.t1.target='main'; uci set smartwan.t1.enabled='1'; uci commit smartwan
ubus call smartwan reconfigure      # 期望 ok:true；实际应返回 nft 预检失败
cat /var/run/smartwan/ruleset.reject.nft | grep -n 'd_t1_v4'   # 引用了不存在的集合
```

**修法**（声明无条件进行；`main` 只是一个动作，不影响集合是否需要存在）：
```uc
	for (let i = 0; i < length(pols); i++) {
		let p = pols[i];
		let dom = p["domain"];

		if (type(dom) != "array" || length(dom) == 0)
			continue;

		/* 注意：kind=main/proxy/block 的策略同样会在条件里生成
		   `ip daddr @d_<name>_v4`，所以集合必须一律声明，
		   否则 nft 会因“无法解析集合”整表失败（不是跳过单条规则）。 */
		let base = sw__nft_setbase(p["name"]);
		sw__push(out, { name: base + "_v4", type: "ipv4_addr" });
		sw__push(out, { name: base + "_v6", type: "ipv6_addr" });
	}
```
> 配套：`dns.uc` 的 `sdf_desired()`（`dns.uc:204`）**没有**这个 `kind=="main"` 过滤，本来就会为 main 策略写 ipset 段。
> 修完 nft.uc 后两边口径才对得上（现在是不一致：dnsmasq 往不存在的集合写元素）。

---

### B6. hotplug 脚本以 0644 安装 → `/sbin/hotplug-call` 不执行（`smartwan/Makefile:113`）

```make
112:	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
113:	$(INSTALL_DATA) ./files/etc/hotplug.d/iface/90-smartwan $(1)/etc/hotplug.d/iface/90-smartwan
```

**问题**：`$(INSTALL_DATA)` = `install -m0644`。`/etc/hotplug.d/*` 下的脚本必须可执行（OpenWrt 官方包一律 `INSTALL_BIN`，
`hotplug-call` 只跑可执行文件；非可执行会静默跳过或报 Permission denied）。

**为什么错**：`design.md 6.1` 的 `ifup/ifdown → ubus call smartwan notify` 链路断掉 →
PPPoE 重拨、网线插拔后**不会自动重新查询网关/重下发**（只能等下一次 `reconfigure` 或健康检测——而 B3 让健康检测也不跑），
`reason="hotplug …"` 这条分支、以及 `d_watch_reason_ok()` 里对 hotplug 的放行，全部变成死代码。

**真机确认**：
```sh
ls -l /etc/hotplug.d/iface/90-smartwan    # 期待 -rwxr-xr-x，实际 -rw-r--r--
ifup wan; sleep 2; logread -e smartwan | tail -3   # 期待“hotplug 事件: ifup wan”，实际无
```

**修法**：
```make
	$(INSTALL_BIN) ./files/etc/hotplug.d/iface/90-smartwan $(1)/etc/hotplug.d/iface/90-smartwan
```

---

## major

### M1. `sched` 链增量更新路径必然失败，实际每次都退回全量（`nft.uc:1278-1298`）

```uc
1279:function sw__nft_generate_sched(ctx) {
…
1285:	sw__push(lines, "flush chain inet smartwan sched");
1286:	sw__push(lines, "table inet smartwan {");
1287:	sw__push(lines, "\tchain sched {");
```
**问题**：`flush chain` 只清空规则、**不删链**；随后在新建的 `table` 块里再次写 `chain sched { … }`，
等价于 `add chain`（`NLM_F_CREATE|NLM_F_EXCL`），链已存在时内核返回 `EEXIST`，nft 报 `File exists` 并**中止整个 batch**
（`nft -f` 一个文件是一个事务，失败即全部回滚，此时连 `flush chain` 都不生效）。

**为什么错**：`design-v2 3.2` 要求“健康状态变化只刷 sched 链（毫秒级，不触碰 GEO 大集合）”。
现在每次健康变化都会走 `sw_nft_apply()` 的失败分支 → 回退到全量 `nft -f`（含 `include` 全部 GEO 元素文件，可能几 MB）
→ 秒级阻塞 uloop（同步 popen），UI/ubus 卡顿；同时日志每轮刷一条 “sched 链增量更新失败”。
> 此项建议真机用 `nft -f` 一份「flush chain + 重新声明 chain」的最小脚本复核一次（若目标机 nft 版本容忍重复声明，
> 则仅剩性能问题，可降级为 minor）。

**修法**：增量文件里只写规则，不重复声明链（nft 的 `add rule` 语义）：
```uc
function sw__nft_generate_sched(ctx) {
	let lines = [];
	let sched = sw__nft_sched_lines(ctx);

	sw__push(lines, "# smartwan sched 链增量更新（只 flush + add rule，不重复声明 chain）");
	sw__push(lines, "flush chain inet smartwan sched");

	for (let i = 0; i < length(sched); i++) {
		let l = sched[i];

		sw__push(lines, (substr(l, 0, 1) == "#") ? l : "add rule inet smartwan sched " + l);
	}

	return sw__join(lines, "\n") + "\n";
}
```

### M2. `nft -c` 预检只测「语法变体 1」，变体回落机制在事务路径下不可达（`txn.uc:475-501`）

**问题**：`sw__txn_generate()` 用 `sw_nft_render(m, status, { delete: exists, full: true })` 渲染**默认变体**（`inc=table`），
`txn.uc:490` 一旦 `nft -c` 非零就直接 `return`，**根本不会**进 `sw_nft_apply()` 的“变体 1..5 逐个尝试”逻辑
（`nft.uc:1558-1588`）。而变体存在的理由恰恰是“某些 nft 版本不接受表块内的 `add element` / `auto-merge`”。

**为什么错**：只要变体 1 在目标机不合法（例如 GEO 元素文件的 `add element inet smartwan …` 被 include 在 table 块内），
插件会**永远停在预检失败**，而设计里的“变体回落 + 失败脚本留档”这套自愈机制完全用不上。
（`sw_nft_apply()` 自己的 `nft.uc:1343-1372` 退化路径也不会被调用。）

**修法**（预检也按变体轮询，只保留“第一个预检通过的变体”交付执行）：
```uc
/* txn.uc: 在 sw__txn_generate() 里返回 { variants:[text…] }，或者更简单的做法： */
let chosen = null;

for (let vi = 1; vi <= 5 && chosen == null; vi++) {
	let cand = sw__txn_render(m, status, { delete: exists, full: true, variant: vi });

	if (!sw__txn_is_full(cand))
		break;

	let prepared = sw__txn_prepare_text(cand, exists);

	if (sw__fs_write(pend, prepared)) {
		let pc = sw_run("nft -c -f " + sw__sh_quote(pend), 30);

		if (type(pc) == "object" && pc["code"] == 0)
			chosen = { text: prepared, variant: vi, source: "nft.uc:sw_nft_render#" + vi };
		else if (vi == 1)
			sw__fs_write(sw_state_dir() + "/ruleset.reject.nft", prepared);
	}
}

if (chosen == null) { …报错返回，errors 里带上变体 1 的 stderr… }
```
（`sw_nft_render()` 已经支持 `opts.variant`，无需改 nft.uc。）

### M3. `sw__nft_commit()` 的“退化重试”会先删表再试，产生无规则空窗（`nft.uc:1343-1359`）

```uc
	if (exists) {
		// 退化路径：先独立删表，再用不含 delete 头的脚本下发
		sw__exec_quiet("nft delete table inet smartwan", 15);
		if (sw__fs_write(path, text)) { … nft -f … }
```
**问题**：整表删除与重下发分属两个事务，中间是真实的空窗；若第二步失败，虽然有 `prev` 快照回滚（`nft.uc:1361-1372`），
但回滚本身也可能失败，此时网络已无任何规则（等于“静默关闭插件”）。

**为什么错**：这段代码在 `txn.uc` 路径下只会在“预检通过但执行失败”时用到（少见），但一旦发生就是断网级。
建议直接用一条事务表达：`delete table inet smartwan` + 新表定义本来就已在首选路径（首行 delete）里；
退化路径其实不需要“先删表”，而是应当 `nft -f` 一个把 `delete table` 与 `table` 放在同一文件（同一 batch）的版本——
这正是 `full` 文本。若 `full` 失败，正确做法是**不破坏现状**并直接回滚/报错，而不是删表重试。

**修法**：删掉 1343-1359 的“先删表再下发”分支，保留：① 写 `ruleset.last.nft` 留档；② 用 `prev` 回滚；
③ 返回 `{ok:false, error}` 交给 `txn.uc` 走快照回滚。

### M4. 卸载脚本按「默认值」清 `ip rule` / `route flush` 100..115，可能误删他人表（`smartwan/Makefile:198-218`）

```make
202:		MARK=$$(uci -q get smartwan.settings.mark 2>/dev/null || true)
203:		[ -n "$$MARK" ] || MARK=0x10000
… 
209:		while [ $$i -lt 16 ]; do
210:			M=$$((MARK + i * 0x1000))
211:			T=$$((TS + i))
212:			ip rule del fwmark $$M/$$MASK lookup $$T 2>/dev/null || true
…
214:			ip route flush table $$T 2>/dev/null || true
```
**问题**：`opkg remove` 时 `/etc/config/smartwan`（conffile）很可能已被 opkg 删除，`uci -q get` 取空 → 回落到 `0x10000/0xff0000/100`，
于是**无条件** `ip route flush table 100..115`。而 `pbr` 等插件默认就在 table 100 附近用表，`mwan3` 用 1..N。
一个“只该清自己”的 postrm 变成了“清掉 100..115 段所有路由”。

**修法**：卸载时优先按 `applied.json`（**在 `rm -rf /var/run/smartwan` 之前**读）精确清理；读不到就不猜：
```sh
	# ---- 3) 删除自有 ip rule 与路由表（优先按 applied.json 精确清理，不猜默认值）----
	if command -v ip >/dev/null 2>&1; then
		if [ -f /var/run/smartwan/applied.json ]; then
			# 每行：mark mask table  （由 jsonfilter 提取；缺失 jsonfilter 则退回下面的保守分支）
			if command -v jsonfilter >/dev/null 2>&1; then
				jsonfilter -i /var/run/smartwan/applied.json \
					-e '@.ifaces.*.mark' >/tmp/.sw_mark 2>/dev/null
				jsonfilter -i /var/run/smartwan/applied.json \
					-e '@.ifaces.*.mask' >/tmp/.sw_mask 2>/dev/null
				jsonfilter -i /var/run/smartwan/applied.json \
					-e '@.ifaces.*.table' >/tmp/.sw_tbl 2>/dev/null
				paste -d' ' /tmp/.sw_mark /tmp/.sw_mask /tmp/.sw_tbl 2>/dev/null | \
				while read -r M MSK T; do
					[ -n "$M" ] && [ -n "$T" ] || continue
					ip rule del fwmark "$M/$MSK" lookup "$T" 2>/dev/null || true
					ip -6 rule del fwmark "$M/$MSK" lookup "$T" 2>/dev/null || true
					ip route flush table "$T" 2>/dev/null || true
					ip -6 route flush table "$T" 2>/dev/null || true
				done
				rm -f /tmp/.sw_mark /tmp/.sw_mask /tmp/.sw_tbl
			fi
		fi
	fi
```
（并明确：`[ -f /etc/config/smartwan ]` 不存在时**不要**用默认值整段 flush。）

### M5. README 的「17 项需求表 / 特性描述」与契约、实现不一致（会被用户拿去逐条验收）

| README 位置 | 写的 | 实际/契约 |
|---|---|---|
| `README.md:21,36,53,73` | `numgen random mod 100 vmap` / `numgen … vmap` / `numgen random mod 100 vmap {0-74:…,75-99:…}` | **`design.md 4.1/4.2` 明令禁止 `vmap` 与区间键**；实现是 `numgen random mod N map { 精确数值键 }`（`nft.uc:609`） |
| `README.md:72` | `chain pre：type filter hook prerouting priority mangle - 5` | 契约要求纯整数；实现是 `-190` / `-145`（`nft.uc:88-89`）。`mangle - 5 = -155`，且万能符号算法在文档里被点名禁止 |
| `README.md:41,94` | 需求 13：“`dns.uc`（`/etc/dnsmasq.d/smartwan.conf`）” | `design.md 4.4` 明确「不走 `/etc/dnsmasq.d/*.conf`」，实现写 `uci /etc/config/dhcp` 的 `config ipset` 段 |
| `README.md:34`（需求 6 验证方式） | `nft list chain inet smartwan pre \| grep -A3 cn_v4` | 可以实现；但 cn 规则实际由 `sw_model_geo_split()` → `sw__nft_policy_lines()` 生成，注释是 `sw_p_geo_cn`，建议把验收命令写成 `grep -n 'daddr @cn_v4'` |

**风险**：这份表是用户验收依据，`vmap` / `mangle - 5` / `dnsmasq.conf` 三条都会让人在真机上“找不到对应实现”而判不通过。
**修法**：按上表逐行改成与 `nft.uc` / `dns.uc` 实际生成物一致的描述（并把验收命令换成能直接 grep 到的东西）。

### M6. `smartwan log` 不过滤：返回整份 syslog 前 N 行（`smartwand:1242`，同 B2 根因）

```uc
1236:	try { raw = sw_run('logread', 8); } …
1242:		if (index(l, 'smartwan') == null) continue;
```
**问题**：`index()` 未命中返回 `-1` → 恒不 `continue` → 全部行进入结果。
**后果**：`ubus call smartwan log`/`smoke.sh`/LuCI 日志页拿到的是“最近 200 行全系统日志”，
`D.ring` 兜底分支（`smartwand:1249`）永远用不上。
**修法**：
```uc
		if (index(l, 'smartwan') < 0) continue;
```
（更稳的做法：`sw_run("logread -e smartwan", 8)`，`diag.uc:360` 已经是这么写的。）

### M7. `sw_mono()` 实际返回墙钟时间，不是单调时钟（`common.uc:400-414`）

```uc
403:	try { t = clock("monotonic"); } catch (e) { t = null; }
405:	if (type(t) == "int" || type(t) == "double") return int(t);
```
**问题**：ucode 的 `clock()` 返回 **`[秒, 纳秒]` 数组**（`clock(true)` 才是单调时钟的常用写法），
`type(t)` 是 `"array"` → 跳过 → 落到 `time()`，所以 `sw_mono()` ≡ `time()`（墙钟）。
**为什么错**：`health.uc:502` 的 `rec.next_run = sw_mono() + interval`、`smartwand` 的 `D_STATUS_EVERY`、`D.watch.at`、
`D.geo_busy_at` 全部依赖“单调 + 不受 NTP 跳变影响”。NTP 校时回拨会让所有 `next_run` 推到几十秒甚至更久之后
→ 探测静默停摆一段时间；前跳则可能空转。（目前被 B3 掩盖：定时器本来就没起来；修完 B3 后这条会显形。）
**修法**：
```uc
function sw_mono() {
	let t = null;

	try { t = clock(true); } catch (e) { t = null; }

	/* ucode 的 clock() 返回 [秒, 纳秒] */
	if (type(t) == "array" && (type(t[0]) == "int" || type(t[0]) == "double"))
		return int(t[0]);

	try { t = time(); } catch (e) { t = null; }

	if (type(t) == "int" || type(t) == "double")
		return int(t);

	return 0;
}
```

### M8. 策略指定「离线线路」时黑洞，而非回落（设计未定义，实现是硬打标）

`nft.uc:839-849`（`kind=="iface"`）只校验目标线路 `enabled`，不校验运行态；
`model.uc` 的 `sw_model_effective()` 只影响 `sched`（默认调度），不影响策略规则。
于是「`target=wan2` 且 wan2 掉线」时，规则仍然 `meta mark set 0x12000` → 该线路路由表已被 `route.uc` 清空
→ 内核 `Unreachable` → 用户看到的是“这条策略把流量打死了”。
**修法（二选一，建议让 lead 定，见决策项 D1）**：
```uc
// 方案 A：掉线不落空 —— 目标线路不在线时该策略整体不生成（行为回落到默认调度）
	if (kind == "iface") {
		let iface = p["iface"];
		let live = true;
		try {
			let rst = sw__status_find(ctx["status"], iface["name"]);
			if (type(rst) == "object" && (rst["state"] == "offline" || rst["state"] == "disabled"))
				live = false;
		} catch (e) { live = true; }
		if (!live) {
			sw_log("warn", sprintf("策略 %s 的目标线路 %s 当前不在线，本代不生成该策略（回落默认调度）", p["name"], iface["name"]));
			return out;
		}
		…
	}
```
（需要 `sw__nft_build_ctx()` 把 `status` 存进 `ctx`。）

### M9. `geo.uc` 的 `sw_geo_apply_hooks()` 是死代码，与 `model.uc` 的合成策略形成双实现（`geo.uc:1082`）

`design-v2 第 4 节` 把“生成 include 行与分流规则”归给 `geo.uc`；实际数据面走的是
`model.uc:sw_model_geo_split()` → `nft.uc:sw__nft_policy_lines()`，`sw_geo_apply_hooks()` 在 `nft.uc`、`smartwand` 中**无人调用**
（只有 `sw_geo_sets()`/`sw_geo_status()` 被用）。
**风险**：两套分流规则语义已经出现细微分叉（例如 `geo.uc:1039-1042` 禁止 `block` 目标并 warn，
`model.uc:sw_model_geo_split()` 不禁止 `block`，`kind="block"` 会生成 `drop` → 内置规则直接断掉流量；
`geo.uc:1133` 按“元素文件存在”决定生成哪些族，`model.uc` 按 `settings.ipv6` 决定族）。
**修法**：要么删掉 `sw_geo_apply_hooks()`（并在 design-v2 里注明分流规则由 model+nft 负责），
要么让 `nft.uc` 改用 `sw_geo_apply_hooks()["rules"]` 并删掉 `model.uc:sw_model_geo_split()`。
另建议在 `nft.uc:sw__nft_target_stmts()` 里对 `synthetic==true` 的 `block` 目标直接拒绝（双保险）。

### M10. `d_geo_conf()` 的 uci 兜底分支永远走不到（`smartwand:858`）

```uc
858:	let s = null;
859:	try { s = c.get('smartwan', 'geo'); } catch (e) { s = null; }
860:	if (type(s) != 'object') return out;
```
`uci.cursor.get(config, section)` 两参数形式返回的是**段类型字符串**（`"geo"`），不是段对象；
应使用 `c.get_all('smartwan', 'geo')`。
**影响**：`geo.uc` 载入失败时（`D_MODS.geo=false`），GEO 自动更新的 `enabled/update_interval` 一律回落到默认值。
**修法**：`try { s = c.get_all('smartwan', 'geo'); } catch (e) { s = null; }`

---

## minor

### m1. `sw__nft_generate_sched()` 的注释行会被 `flush chain` 之后的文件反复写出
同 M1；修 M1 时记得保留 `#` 注释行原样输出（否则 `add rule … # 注释` 会被当成规则文本）。

### m2. `model.uc:733` 在 `route.uc` 之前直接调用 `sw_route_status()`
`include` 顺序是 `model` 在 `route` 之前（契约如此）。当前只在**运行期**（`sw_model_load()` 内部）调用，此时
`route.uc` 的顶层 `function sw_route_status()` 已定义，所以**不构成“调用时函数还没定义”**，且外面有 `try/catch` 兜住。
但这是脆弱耦合：任何人在 `model.uc` 顶层调用它就会变成 `ReferenceError`。
**建议**：`model.uc` 头部注释里显式写“本文件的跨模块调用只允许发生在函数体内、且必须在 smartwand 完成全部 include 之后”。

### m3. `dns.uc:204` 的 `sdf_desired()` 与 `nft.uc:sw__nft_sets()` 口径不一致
`dns.uc` 不过滤 `kind`，`nft.uc` 过滤 `kind=="main"`。B5 修完后两者一致；但建议 `sdf_desired()` 也加一句
`if (p.kind == 'block') continue;`（`block` 目标的域名集合其实永远不会被读到，因为规则先 `drop`）。

### m4. `common.uc:434` 的 `sw__parse_hex()` 把上限定在 `4294967295`，但 `settings.mark + 15*0x1000` 可能溢出该值
若用户把 `mark` 配成 `0xffff0000`，第 15 条线路的 mark 会超过 32 位；`model.uc` 只校验“mask 覆盖 mark”，
不校验“mark + 15*0x1000 仍在 uint32 内”。建议在 `sw__model_settings()` 里补一条：
```uc
	if (mark + 15 * 0x1000 > 0xffffffff)
		sw_log("warn", sprintf("settings.mark %s 过大：第 16 条线路的 fwmark 会溢出 32 位", sw_hexstr(mark)));
```

### m5. `sw__route_cmd_rule()` 的 `priority` 与 `table` 同值时无冲突，但 `rule_priority` 上限偏小
`model.uc:380` 钳制 `rule_priority` 到 1..32000；`ip rule` 的 priority 合法范围是 0..32765（含保留段）。
32000 + 15 = 32015 尚可，但与“代理插件通常 1000+”的假设叠加时，建议在 UI/文档里提示“保持在 32700 以内并留出 15 条线路”。

### m6. `sw_nft_counters()` 用 `sw__trim()` 后 `index_of(comment_prefix)` 匹配，策略名互为前缀时会串号
如 `p1` 与 `p1_x`：`sw__nft_policy_from_comment()` 取前缀之后的全部内容，本身没问题；
但 `sw__nft_policy_from_comment` 用 `sw__index_of(t, "sw_p_")` 找**最先出现**的位置，
若策略名里含 `sw_p_`（如 `a_sw_p_b`）则会截错。建议改用 `sw__contains` + 固定偏移（注释格式已知）：
```uc
	/* 注释固定为 "sw_p_" + 段名 */
	if (!sw__contains(t, sw__nft_comment_prefix)) return null;
	let base = sw__index_of(t, sw__nft_comment_prefix);
	let name = substr(t, base + length(sw__nft_comment_prefix));
```
（当前 `substr(t, idx + len)` 已经等价，这里只是把“取第一个出现”的语义说明白；风险极低。）

### m7. `health.uc:381` 丢包率取整用了整数除法，`(lost * 100 + sent / 2) / sent`
表达式依赖 ucode 的 int/int 截断语义。可读性差且容易在别处被误抄；建议显式 `int(...)`：
```uc
		out.loss = int((lost * 100 + sent / 2) / sent);
```

### m8. `smartwan-geo` 用 `set -u` 但没有 `set -e`（`scripts`、`smartwan` CLI 同）
所有失败都靠显式 `die "…"` 检查，目前通路看起来是完整的（下载失败保留旧数据 + 非零退出 + 不写 uci 不调 ubus）。
但 `set -u` + 未定义变量展开在 `[ -n "${_a:-}" ]` 之外仍有几处裸 `$VAR`（如 `$_gf_url`），建议统一加默认值写法，
否则将来某个分支漏赋值会直接中断脚本而不是“优雅失败”。

### m9. `postrm` 里 `rm -f /etc/dnsmasq.d/smartwan.conf` 与 `uci-defaults` 的同类清理是历史包袱
`design.md 4.4` 已明确不走这条路径，`postrm` 第 5 步与 `99-smartwan:20-23` 仍在删它——
留着无害（兼容 v0 残留），但会让读者误以为实现还在用 conf-dir。建议注释里注明“仅为 v0 残留清理”。

### m10. `nft.uc:1196-1199` 的自描述注释把 `respect_foreign_mark` 的语义与 design-v2 3.3 的默认值描述并列
v2 正文说“默认 0：pre 链 `priority mangle - 190`”，而实现（正确地）用 `-190`。建议把 v2 文档里那句符号写法改成
“`priority -190`（等价于 `mangle - 40`，但必须写整数）”，避免下一个人照着文档把常数改回符号算术。

---

## 必须由 lead 决策的取舍

### D1. 策略命中「离线线路」时：黑洞 vs 回落 vs 告警放行
- **A（当前实现）**：照打 mark。语义清晰（“我说走这条就走这条”），但线路掉线时该用户的流量会 `Unreachable`。
- **B（M8 的修法）**：目标线路不在线就不生成本代策略，流量回落默认调度。更“友好”，但会让用户觉得“策略没生效”。
- **C**：生成规则但把动作降级为 `counter return`（可观测、不断流）。
> 建议：默认 B + UI 明确标注“目标线路离线时本条策略暂停”，并在 `status` 里回传“被暂停的策略名”。
> 这条一旦定了，`sw__nft_build_ctx()` 需要新增 `status` 字段，nft.uc 的签名不变。

### D2. 回滚/自动回滚要不要回滚 `/etc/config/dhcp`（整文件覆盖）
`snapshot.uc:699` 把 `dhcp.uci` 整文件恢复，`design-v2 第 4 节` 的快照清单也要求它。
代价：用户在插件运行期间手改的**任何** dhcp 配置（静态租约、另一插件的 tag）都会被回滚冲掉。
> 取舍：① 保持整文件（简单、可完全复原，但会覆盖用户改动）；② 只回滚 `smartwan_*` 段（安全但“不完全复原”，
> 且需要写一套 uci 段级快照/恢复）；③ 保持整文件但在覆盖前把差异写进 `meta.json` 并在 UI 提示。
> 建议 ③（成本最低的“不惊吓用户”版本）。

### D3. `respect_foreign_mark=0`（默认）下 `ct mark` 全量拷贝是否可接受
`nft.uc:1124` 是 `ct mark and <mask> != 0x0 meta mark set ct mark return`——命中后把**整个** `ct mark` 拷到 `meta mark`，
而 `ct mark` 在 `meta mark set ct mark`（`nft.uc:845-847`）时也是整值写入的。
若用户同时用别的插件打 `ct mark`（bit24 以上），“mask 命中 + 全量拷贝”会把别人的位也带进 `meta mark`。
> 取舍：① 保持全量（契约 design.md 4.1 就这么写的，且“回程恢复”依赖它）；② 改成只拷贝本插件位段
> `meta mark set (ct mark and mask)` 需要额外的 `|`/`&` 表达式（在 nft 里可写，但可读性变差）。
> 建议 ①，但在 `proxy.uc` 的审计里对“外部 ct mark 与本插件掩码相邻”给 high 级提示（现在只查 `nft list` 规则里的 mark，
> 不查 conntrack 的 mark，可补一条 `conntrack -L` 采样）。

### D4. 是否把 `geo.uc` 的 `sw_geo_apply_hooks()` 定为“唯一分流规则来源”（见 M9）
两条路都能通，但现在两套实现已经分叉（`block` 目标、ipv6 开关口径）。
> 建议：保留 `model.uc:sw_model_geo_split()`（它已经和 priority 排序、`target` 校验、`counter` 注释统一在同一套管线里），
> 删除 `sw_geo_apply_hooks()`，并把 `design-v2 第 4 节` 的“geo.uc 生成 include 行与分流规则”改为
> “geo.uc 只提供集合元信息与运营商识别，分流规则由 model.uc + nft.uc 生成”。

### D5. `settings.mode=failover` 与 `balance.mode=operator` 的组合语义
`nft.uc:441` 里 `mode = router ? balance.mode : "failover"`，`sw__nft_operator_lines()` 只在 `mode=="operator"` 时调用，
所以 `settings.mode=failover` 会**静默忽略** `balance.mode=operator`（合理，但文档没写）。
> 建议在 `docs/config-reference.md` 和 LuCI 分流模板页显式提示“failover 模式下 operator/哈希/加权设置均被忽略，只按线路序号取第一条可用线”。

### D6. 是否接受「探测同步阻塞 uloop」
`health.uc:399` 的 `sw_run(cmd, guard)` 是同步 `popen`，最坏 `3 + (count*timeout+1)*targets` 秒内 ubus 无响应
（默认 1×2×2 → ~8s）。修完 B2/B3 后，这个阻塞会真实发生（每 tick 一次）。
> 取舍：① 接受（简单，UI 短暂卡顿）；② 用 `uloop.process()` 异步探测 + 回调进状态机（正确但改动较大，
> 且需要处理“探测未回来又来 tick”的重入）；③ 折中：把 `-t` 上限压到 1s、`count` 上限压到 3，并把探测分散到 2 个 tick。
> 建议 ①+③（先把 `shf_probe_cmd` 的 guard 上限钳到 10s，并保证 `sw_run` 的 timeout 生效）。

---

## 附：建议的验证顺序（真机）

1. `opkg install` 后立刻：`ls -l /etc/hotplug.d/iface/90-smartwan`（B6）、`logread -e smartwan | head -20`（B3 的 warn）。
2. `ubus call smartwan snapshot`（B4）、`ubus call smartwan reconfigure`（B5 的预检失败与否）。
3. 开一条真实线路后 `ubus call smartwan status | jsonfilter -e '@.ifaces.*.state'`，观察 3 分钟（B1：应保持 online 而不是全掉）。
4. `nft list chain inet smartwan sched` 前后对比 + `logread -e smartwan | grep sched`（M1）。
5. `dnsmasq --version | grep nftset` 为 0 的镜像上重装，看 DNS 是否还活着（B2）。
