#
# smartwan — OpenWrt 多线负载 / 策略路由（nftables 原生）
#
# 本包不下载远端源码（无 PKG_SOURCE / PKG_SOURCE_URL），全部内容来自本仓库：
#   files/  -> 运行期文件（uci 默认配置、init.d、hotplug、uci-defaults、ucode 模块、CLI）
#   src/    -> 需要交叉编译的 C 程序（smartwan-probe 探测器、smartwan-cidr GEO 合并工具）
#
# 因包含编译产物（/usr/sbin/smartwan-probe、/usr/sbin/smartwan-cidr），本包是**架构相关包**：
# 这里刻意**不写** PKGARCH:=all，CI 按 x86_64 / aarch64_generic / mipsel_24kc 分别编译。
#
# v2 新增内容（契约见 docs/design-v2.md 第 4 节与第 7 节）：
#   src/smartwan-cidr.c            -> /usr/sbin/smartwan-cidr     （merge/check/emit-nft/stats）
#   files/usr/sbin/smartwan-geo    -> /usr/sbin/smartwan-geo      （POSIX sh，多源拉取+原子替换）
#   files/usr/share/smartwan/*.uc  -> geo / snapshot / txn / proxy / diag 五个新模块
#   /usr/share/smartwan/data/      空目录，GEO 更新时填充 <set>.nft（元素文件，被 ruleset include）
#   /etc/smartwan/snapshots/       空目录，事务快照（升级保留、卸载也保留）
#
# 依赖见 docs/design.md 8.1。注意 conntrack 命令行工具在部分 feed 里由
# conntrack-tools 提供（Provides: conntrack），若 SDK 报 “unknown package 'conntrack'”，
# 把下面的 +conntrack 换成 +conntrack-tools 即可（见 docs/deploy.md 排障一节）。
#
# GEO 数据拉取（/usr/sbin/smartwan-geo）需要 HTTPS 下载能力：优先 curl，
# 回退 wget（OpenWrt 的 uclient-fetch）——两者都要求 CA 证书（base 系统默认带 ca-bundle）。
# 这里**不**把 curl/ca-bundle 写成硬依赖，避免为可选功能把大包拉进固件；
# 缺失时 smartwan-geo 会报错退出并保留旧数据（见 docs/troubleshooting.md 第 2 节）。
#
# 本地编译：
#   echo "src-link smartwan /path/to/Smartwan" >> feeds.conf.default   # 见 scripts/feeds.conf.smartwan
#   ./scripts/feeds update -a && ./scripts/feeds install smartwan luci-app-smartwan
#   make package/smartwan/compile V=s
#
# host 端单测（不需要 SDK）：
#   gcc -Wall -Wextra -Werror -std=c99 -O2 smartwan/src/smartwan-cidr.c -o /tmp/smartwan-cidr
#   sh scripts/geo-fixture-test.sh          # 见 CI job `cidr-unit`
#

include $(TOPDIR)/rules.mk

PKG_NAME:=smartwan
PKG_VERSION:=1.2.1
PKG_RELEASE:=1

PKG_LICENSE:=GPL-2.0
# 占位，请替换为实际维护者（OpenWrt 包规范要求 "Name <email>" 形式）
PKG_MAINTAINER:=smartwan maintainers <smartwan@example.com>

# 无源码包：显式固定 PKG_BUILD_DIR，避免 package.mk 走下载/解包流程
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
PKG_BUILD_PARALLEL:=0

include $(INCLUDE_DIR)/package.mk

define Package/smartwan
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=Multi-WAN load balancing and policy routing (nftables)
  URL:=https://github.com/smartwan/smartwan
  DEPENDS:=+ip +nftables +conntrack \
	+ucode +ucode-mod-fs +ucode-mod-uci +ucode-mod-ubus \
	+ucode-mod-uloop +ucode-mod-log \
	+libubox +jshn +procd
  # 依赖精简原则（2026-12 实测）：只保留代码真正 `require()` 的 ucode 模块。
  #   * 代码里只 require 了 fs / uci / ubus / uloop / log；
  #     `ucode-mod-socket` 与 `ucode-mod-netaddr` **未被使用**（TCP/ICMP 由 C 探测器
  #     smartwan-probe 自己开 socket，CIDR 校验是 common.uc 里手写的），
  #     故已从依赖中移除 —— 少两个模块，第三方/自制固件（如 Kwrt）装不上的概率明显下降。
  #   * `conntrack` 是 conntrack-tools 里 BuildPackage 出来的真实包名（不是 `conntrack-tools`）；
  #     仅用于 `conntrack -D` 清会话与 `diag` 展示，缺失时相关功能自动降级（见 route.uc/diag.uc）。
  #   * `ip` 由 iproute2 的 ip-tiny/ip-full 提供（mwan3 同样依赖 `+ip`）；
  #   * `jshn` 提供 `jsonfilter`，只有 CLI 展示用它，缺失时 CLI 以 "-" 兜底。
  #   * 域名分流另需 `dnsmasq-full`（nftset），列为推荐依赖，不硬依赖。
  # 不使用 PKGARCH:=all —— 见文件头说明（含 C 编译产物）
endef

define Package/smartwan/description
 smartwan 是面向 OpenWrt 25.12（fw4 / nftables）的多线负载与策略路由实现。
 每条线路 = 一个 fwmark + 一个路由表 + 一条 ip rule，nftables 只负责
 “给新连接选线并打 mark / 从 conntrack 恢复 mark”，其余交给内核；
 不做 NAT（沿用 fw4 zone masquerade）。
 功能：加权负载、故障切换、线路健康检测（C 探测器）、按 IP/MAC/端口/域名/协议
 的策略路由、IPv4/IPv6 双栈同一 mark。
 v2 追加：运营商自动识别与 GEO 分流（smartwan-cidr + smartwan-geo）、
 分流模板、与 OpenClash/sing-box/PassWall 等代理插件共存、事务更新与快照回滚。
 v3 追加：Open-Box 订阅出口（直接读运行配置，按订阅自动生成 v4/v6 策略路由）。
endef

define Package/smartwan/conffiles
/etc/config/smartwan
endef

# 把 C 源码拷进 PKG_BUILD_DIR（默认的 Build/Prepare 只处理 src/ 全量拷贝，
# 这里写死需要的文件，避免把仓库里其它内容带进构建目录）
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/smartwan-probe.c $(PKG_BUILD_DIR)/smartwan-probe.c
	$(CP) ./src/smartwan-cidr.c $(PKG_BUILD_DIR)/smartwan-cidr.c
endef

# 单文件交叉编译：不带 -static（OpenWrt 目标上 libc 已存在），
# 不做 strip —— 由 OpenWrt 的 IPKG_STRIP 统一处理。
# 保留 $(TARGET_CFLAGS)/$(TARGET_LDFLAGS) 可继承 SDK 的优化、LTO、relro 等设置。
# 注意：这里不追加 -std=c99 —— 目标机用 SDK 的默认 gnu 方言；
# 严格的 `-std=c99 -Wall -Wextra -Werror` 只在 host CI（job `cidr-unit`）里跑。
define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -o $(PKG_BUILD_DIR)/smartwan-probe $(PKG_BUILD_DIR)/smartwan-probe.c
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -o $(PKG_BUILD_DIR)/smartwan-cidr $(PKG_BUILD_DIR)/smartwan-cidr.c
endef

define Package/smartwan/install
	# ---- uci 默认配置（conffile，卸载不清除用户修改）----
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/smartwan $(1)/etc/config/smartwan

	# ---- 事务快照目录（空目录随包创建；升级/卸载都保留内容）----
	$(INSTALL_DIR) $(1)/etc/smartwan/snapshots

	# ---- procd 服务 ----
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/smartwan $(1)/etc/init.d/smartwan
	# 配套服务：把 Open-Box 内核的「自动绑定出口网卡」关掉，
	# 否则它的 SO_BINDTODEVICE 会绕过本插件的 ip rule（策略路由对代理出站失效）
	$(INSTALL_BIN) ./files/etc/init.d/openbox-detach-iface $(1)/etc/init.d/openbox-detach-iface

	# ---- hotplug：ifup/ifdown -> ubus notify（不动规则）----
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/etc/hotplug.d/iface/90-smartwan $(1)/etc/hotplug.d/iface/90-smartwan

	# ---- 首次启动初始化 ----
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/etc/uci-defaults/99-smartwan $(1)/etc/uci-defaults/99-smartwan

	# ---- 可执行文件（CLI / 守护进程 / C 探测器 / GEO 更新工具）----
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) ./files/usr/sbin/smartwand $(1)/usr/sbin/smartwand
	$(INSTALL_BIN) ./files/usr/sbin/smartwan $(1)/usr/sbin/smartwan
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/smartwan-probe $(1)/usr/sbin/smartwan-probe
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/smartwan-cidr $(1)/usr/sbin/smartwan-cidr
	$(INSTALL_BIN) ./files/usr/sbin/smartwan-geo $(1)/usr/sbin/smartwan-geo
	$(INSTALL_BIN) ./files/usr/sbin/smartwan-update $(1)/usr/sbin/smartwan-update
	$(INSTALL_BIN) ./files/usr/sbin/smartwan-deps $(1)/usr/sbin/smartwan-deps
	$(INSTALL_BIN) ./files/usr/sbin/openbox-detach-iface $(1)/usr/sbin/openbox-detach-iface
	$(INSTALL_BIN) ./files/usr/sbin/smartwan-dnsbatch $(1)/usr/sbin/smartwan-dnsbatch

	# ---- 版本号（ubus version / 快照 meta.json 读取，格式 1.0.6-r1）----
	$(INSTALL_DIR) $(1)/usr/share/smartwan
	echo "$(PKG_VERSION)-r$(PKG_RELEASE)" > $(1)/usr/share/smartwan/VERSION

	# 「一键恢复默认配置」用的模板：与安装时的默认配置保持同一份，避免依赖 opkg 的 -opkg 副本
	$(INSTALL_DATA) ./files/etc/config/smartwan $(1)/usr/share/smartwan/smartwan.default

	# ---- ucode 模块：放在 /usr/share/smartwan/ 供阅读/诊断；运行时不逐个 include ----
	# 真机实测 ucode 的 include() 不共享作用域，所以 /usr/sbin/smartwand 是
	# tools/bundle_ucode.py 把下列模块（含 daemon.uc）拼成的**单文件**。
	$(INSTALL_DIR) $(1)/usr/share/smartwan
	$(INSTALL_DATA) ./files/usr/share/smartwan/daemon.uc $(1)/usr/share/smartwan/daemon.uc
	$(INSTALL_DATA) ./files/usr/share/smartwan/common.uc $(1)/usr/share/smartwan/common.uc
	$(INSTALL_DATA) ./files/usr/share/smartwan/model.uc $(1)/usr/share/smartwan/model.uc
	$(INSTALL_DATA) ./files/usr/share/smartwan/openbox.uc $(1)/usr/share/smartwan/openbox.uc
	$(INSTALL_DATA) ./files/usr/share/smartwan/route.uc $(1)/usr/share/smartwan/route.uc
	$(INSTALL_DATA) ./files/usr/share/smartwan/nft.uc $(1)/usr/share/smartwan/nft.uc
	$(INSTALL_DATA) ./files/usr/share/smartwan/dns.uc $(1)/usr/share/smartwan/dns.uc
	$(INSTALL_DATA) ./files/usr/share/smartwan/health.uc $(1)/usr/share/smartwan/health.uc
	$(INSTALL_DATA) ./files/usr/share/smartwan/geo.uc $(1)/usr/share/smartwan/geo.uc
	$(INSTALL_DATA) ./files/usr/share/smartwan/snapshot.uc $(1)/usr/share/smartwan/snapshot.uc
	$(INSTALL_DATA) ./files/usr/share/smartwan/txn.uc $(1)/usr/share/smartwan/txn.uc
	$(INSTALL_DATA) ./files/usr/share/smartwan/proxy.uc $(1)/usr/share/smartwan/proxy.uc
	$(INSTALL_DATA) ./files/usr/share/smartwan/diag.uc $(1)/usr/share/smartwan/diag.uc

	# ---- GEO 元素文件目录（空目录；由 smartwan-geo 写入 <set>.nft，ruleset include 它）----
	$(INSTALL_DIR) $(1)/usr/share/smartwan/data

	# ---- 设计文档随包安装（离线可查字段含义）----
	$(INSTALL_DIR) $(1)/usr/share/doc/smartwan
	if [ -f "$(CURDIR)/../docs/design.md" ]; then \
		$(INSTALL_DATA) "$(CURDIR)/../docs/design.md" $(1)/usr/share/doc/smartwan/design.md; \
	fi
	if [ -f "$(CURDIR)/../docs/design-v2.md" ]; then \
		$(INSTALL_DATA) "$(CURDIR)/../docs/design-v2.md" $(1)/usr/share/doc/smartwan/design-v2.md; \
	fi
	if [ -f "$(CURDIR)/../LICENSE" ]; then \
		$(INSTALL_DATA) "$(CURDIR)/../LICENSE" $(1)/usr/share/doc/smartwan/LICENSE; \
	fi
endef

# postinst / postrm：只在真实系统上执行（IPKG_INSTROOT 非空表示在 ImageBuilder /
# 打包阶段，此时不要动正在运行的服务）
#
# v2 追加（design-v2 第 7 节）：装完立刻 reconfigure 一次，并在**后台**拉一次 GEO 数据。
# GEO 拉取要联网（可能几十秒），所以放到后台：安装过程不会被它拖住，
# 失败也只记日志（`|| true`），绝不阻塞安装、绝不让 opkg 回滚。
define Package/smartwan/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	# ---- v3 升级迁移：老配置没有 config openbox 段，补一段默认（不改变原有选路）----
	if ! uci -q get smartwan.openbox >/dev/null 2>&1; then
		uci -q set smartwan.openbox=openbox
		uci -q set smartwan.openbox.enabled=0
		uci -q set smartwan.openbox.interval=4
		uci -q set smartwan.openbox.config='/opt/open-box/etc/config.json'
		uci -q set smartwan.openbox.yaml='/opt/open-box/etc/mihomo.yaml'
		uci -q set smartwan.openbox.auto_policy=1
		uci -q commit smartwan || true
		logger -t smartwan "v1.1.0: 已补充 config openbox 段（默认关闭，可在「订阅出口」页启用）"
	fi

	# 新增 ucode 模块 / ubus 对象后需要 rpcd 重新扫描
	/etc/init.d/rpcd restart 2>/dev/null || true
	/etc/init.d/smartwan enable 2>/dev/null || true
	/etc/init.d/smartwan restart 2>/dev/null || true

	# ---- 装完立刻检查运行依赖（缺什么记日志，前端可一键安装）----
	ubus call smartwan deps_status >/dev/null 2>&1 || true

	# ---- 装完立刻检查 GEO：没有数据就不允许启用插件 ----
	# 门禁在守护进程里（d_apply_inner 的 d_geo_ready），这里负责：
	#   1) 把 enabled 先置 0，等 GEO 数据真正就绪后再由用户/前端打开；
	#   2) 后台拉一次 GEO（首次安装常见路径）。
	# 用户原有的 enabled=1 在升级时也会被暂时关掉 —— 这是刻意行为：
	# 没有 GEO 数据启用插件会把流量导错，比暂时停用危险得多。
	if [ -x /usr/sbin/smartwan-geo ]; then
		HAVE_GEO=0
		if [ -f /usr/share/smartwan/data/sets.json ]; then
			# 清单存在且至少一个集合文件有内容才算有数据
			for f in /usr/share/smartwan/data/*.nft; do
				[ -s "$$f" ] && HAVE_GEO=1 && break
			done
		fi
		if [ "$$HAVE_GEO" = "1" ]; then
			uci -q delete smartwan.settings.pending_enable || true
			ubus call smartwan reconfigure 2>/dev/null || true
		else
			# 记住用户的启用意图：GEO 拉完后由 geo_reload 自动恢复启用
			WAS_ON=$$(uci -q get smartwan.settings.enabled 2>/dev/null || echo 0)
			if [ "$$WAS_ON" = "1" ]; then
				uci -q set smartwan.settings.pending_enable=1 || true
			fi
			uci -q set smartwan.settings.enabled=0 || true
			uci -q commit smartwan || true
			( nohup /usr/sbin/smartwan-geo --quiet >/dev/null 2>&1 || true ) &
			logger -t smartwan "no GEO data yet: plugin disabled (pending_enable=$$WAS_ON), GEO download started"
		fi
	fi

	logger -t smartwan "smartwan installed, service restarted, deps/geo checked"
}
exit 0
endef

# 卸载清理（design-v2 第 7 节）：**只**碰本插件自有对象。
#   ✔ 删：自有 nft 表 `inet smartwan`、自有 fwmark 的 ip rule / 路由表、
#         /etc/config/dhcp 里名为 smartwan_* 的 ipset 段、自有运行期文件。
#   ✘ 不碰：`inet fw4` 表、/etc/config/network、代理插件（OpenClash / OpenBox /
#           sing-box / PassWall / mihomo）的任何文件与 service。
#   ✘ 不碰：/etc/config/smartwan（conffile，opkg 自己处理）与 /etc/smartwan/snapshots（用户资产）。
# IPKG_INSTROOT 非空表示在 ImageBuilder / 打包阶段，此时不要动宿主系统。
define Package/smartwan/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	# ---- 1) 停掉自己的服务（只动 smartwan 自己的 init 脚本）----
	/etc/init.d/smartwan stop 2>/dev/null || true
	/etc/init.d/smartwan disable 2>/dev/null || true

	# ---- 2) 删除自有 nft 表（失败忽略：可能本来就没下发过）----
	# 只删 inet smartwan；inet fw4 是 fw4 的表，绝对不动。
	if command -v nft >/dev/null 2>&1; then
		nft delete table inet smartwan 2>/dev/null || true
	fi

	# ---- 3) 删除自有 ip rule 与路由表 ----
	# 第 i 条线路：mark = settings.mark + i*0x1000，表号 = settings.table_start + i（i = 0..15）。
	# 安全边界：
	#   * ip rule 一律按「本插件 mark/mask + 本插件表号」精确删除 —— 只会命中自己的规则；
	#   * `ip route flush table` 只在 /etc/config/smartwan 仍存在时执行（此时表号段可证明归本插件），
	#     否则（purge 场景）跳过 flush，避免误清别的插件/用户恰好复用的表号。
	#   残留的空表不影响路由（规则删掉后该表不可达）。
	if command -v ip >/dev/null 2>&1; then
		MARK=$$(uci -q get smartwan.settings.mark 2>/dev/null || true)
		[ -n "$$MARK" ] || MARK=0x10000
		MASK=$$(uci -q get smartwan.settings.mark_mask 2>/dev/null || true)
		[ -n "$$MASK" ] || MASK=0x1f000
		TS=$$(uci -q get smartwan.settings.table_start 2>/dev/null || true)
		[ -n "$$TS" ] || TS=100
		FLUSH_TABLES=0
		[ -r /etc/config/smartwan ] && FLUSH_TABLES=1
		i=0
		while [ $$i -lt 16 ]; do
			M=$$((MARK + i * 0x1000))
			T=$$((TS + i))
			ip rule del fwmark $$M/$$MASK lookup $$T 2>/dev/null || true
			ip -6 rule del fwmark $$M/$$MASK lookup $$T 2>/dev/null || true
			if [ $$FLUSH_TABLES -eq 1 ]; then
				ip route flush table $$T 2>/dev/null || true
				ip -6 route flush table $$T 2>/dev/null || true
			fi
			i=$$((i + 1))
		done
	fi

	# ---- 4) 删除 /etc/config/dhcp 中名为 smartwan_* 的 ipset 段 ----
	# v2 起域名分流的声明就写在 /etc/config/dhcp 的 `config ipset` 段里（design.md 4.4：
	# 不写 /etc/dnsmasq.d/*.conf 这类 conf-dir 文件，那样会在 dnsmasq reload 时被覆盖），
	# 段名固定 smartwan_*。残留会让 dnsmasq 引用已删除的 nft 集合而报错。
	# 只删段名或 name 选项匹配 smartwan_* 的段，其它 ipset 段一律不动。
	if [ -f /etc/config/dhcp ] && command -v uci >/dev/null 2>&1; then
		CHANGED=0
		for S in $$(uci -q show dhcp 2>/dev/null | sed -n 's/^dhcp\.\([^.=]*\)=ipset$$/\1/p'); do
			N=$$(uci -q get dhcp.$$S.name 2>/dev/null || true)
			case "$$S $$N" in
			*smartwan_*)
				uci -q delete dhcp.$$S 2>/dev/null || true
				CHANGED=1
				;;
			esac
		done
		if [ "$$CHANGED" = "1" ]; then
			uci -q commit dhcp 2>/dev/null || true
			# 让运行中的 dnsmasq 丢掉 --nftset（只 reload，不断 DNS）
			[ -x /etc/init.d/dnsmasq ] && /etc/init.d/dnsmasq reload 2>/dev/null || true
		fi
	fi

	# ---- 5) 清自有运行期文件 ----
	rm -rf /var/run/smartwan 2>/dev/null || true
	# 历史兼容：v0 曾往 dnsmasq conf-dir 写这个文件；v2 不用它，这里只清残留
	rm -f /etc/dnsmasq.d/smartwan.conf 2>/dev/null || true

	# ---- 6) 收尾：rpcd 重新扫描 + 提示（快照目录与 GEO 数据保留）----
	/etc/init.d/rpcd restart 2>/dev/null || true
	echo "smartwan: 已清理自有对象 —— nft 表 inet smartwan、本插件 ip rule 与路由表、dhcp 中的 smartwan_* ipset 段。"
	echo "smartwan: 已删除 /etc/config/dhcp 中的 smartwan_* ipset 段并 reload dnsmasq（域名分流声明随之消失）。"
	if [ -d /etc/smartwan/snapshots ]; then
		echo "smartwan: 已保留快照目录 /etc/smartwan/snapshots（回滚资产），如不需要请手工删除。"
	fi
	if [ -d /usr/share/smartwan/data ]; then
		echo "smartwan: 已保留 GEO 数据目录 /usr/share/smartwan/data（离线导入的数据），如不需要请手工删除。"
	fi
	echo "smartwan: /etc/config/network、inet fw4 表与代理插件的文件/服务均未被改动。"
}
exit 0
endef

$(eval $(call BuildPackage,smartwan))
