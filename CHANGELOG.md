# 更新日志

版本号规则：`PKG_VERSION-PKG_RELEASE`（例：`1.0.1-1`）；Git 提交信息里写作 `v1.0.1-r1`。

## 未发布（CI 修复）

**改成两阶段构建（用户要求：先编 x86_64/ipk，成功后再编另外 5 个）**

- 原来 6 个组合（3 架构 × apk/ipk）在同一个矩阵里同时开跑。踩到的坑：一个**共同**错误
  （产物校验误判）一次烧掉 6 份 20 分钟 runner 时间，6 条红叉还把真正原因埋掉。
- 现在：`build-primary` 只编 `x86_64 + ipk` 作探针；`build-rest`（`needs: build-primary`）
  绿了才并行其余 5 个组合。`smoke` 改为 `needs: [build-primary, build-rest]`
  并用 `pattern: pkg-x86_64-*` 一次拿齐 apk 与 ipk。
- 流水线从 YAML 抽到 `scripts/ci-build.sh`（两个 build job **共用一份**，
  契约测试断言两者 steps 逐字相同，防止只改一边）；产物核对抽到 `scripts/ci-verify-pkg.sh`。

**修复（2026-12-09 那次 run 全矩阵失败）**

- 「校验产物内含 v2 新二进制」把所有架构都判成失败，根因是**假定 `.apk` 一定是 gzip tar**。
  实测 25.12 的 `apk mkpkg` 产出的是 apk-tools v3 的 **ADB 二进制封装**
  （首 4 字节 `41 44 42 64` = `"ADBd"`，`file` 只报 `data`）——
  `tar tzf` / `tar tf` / `--zstd` / 内嵌 `data.tar.gz` / 内嵌 `data.tar.zst` 六种解包
  方式全部列不出内容，空清单被误当成「缺文件」。构建本身一直是成功的。
- 现在改为核对打包**真正的载荷目录**（`apk mkpkg --files` 与 ipkg 暂存目录：
  `build_dir/…/apk-<arch>/smartwan` 或 `…/ipkg-<arch>/smartwan`），与封装格式无关；
  要求含 `smartwand` / `smartwan-cidr` / `smartwan-probe` / `smartwan-geo` /
  `/etc/config/smartwan`，缺文件立刻 `::error::`，并打印包魔数、体积、
  载荷目录树与落库二进制位置用于排障。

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
