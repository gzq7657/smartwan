#
# luci-app-smartwan — smartwan 的 LuCI 前端（OpenWrt 25.12，纯客户端 JS + uci + rpcd）
#
# ---------------------------------------------------------------------------
# 为什么这里不用 `include ../../luci.mk`（luci feed 的标准写法）
# ---------------------------------------------------------------------------
# luci feed 里每个 luci 包都是 `feeds/luci/applications/<pkg>/Makefile`，靠
# `include ../../luci.mk` 获得 po 编译（po2lmo）、htdocs→/www、root→/ 、
# 自动的 LUCI_PKGARCH/LUCI_DEPENDS 处理。
#
# 但本仓库是一个独立的“第三方 feed”（src-link smartwan <repo>），
# `luci-app-smartwan/` 的上一层不是 `applications/`，`../../luci.mk` 不存在，
# 直接 include 会让 SDK 在 `./scripts/feeds install` / `make defconfig` 阶段报错。
# 因此这里选择**纯 rules.mk + package.mk 的独立包**，install 段手动完成
# 与 luci.mk 等价的三件事：
#   1) htdocs/luci-static/resources/**  -> /www/luci-static/resources/**
#   2) root/**                          -> /（menu.d、acl.d）
#   3) po/<locale>/<pkg>.po             -> /usr/lib/lua/luci/i18n/<pkg>.<locale>.lmo
#      （po2lmo 来自 luci feed 的 luci-base 构建，构建过 luci-base 就能用；
#        若 staging 里没有 po2lmo，就退化为直接装 .po，界面英文回退为中文原文，
#        不影响功能）
#
# 仍然保留 LUCI_PKGARCH / LUCI_DEPENDS 两个变量的写法，一是与 luci feed 惯例对齐、
# 便于以后把这个目录整体搬进 feeds/luci/applications/ 时只改 include 行，
# 二是让 reviewers 一眼看出这两个值的预期。
#
# 依赖见 docs/design.md 8.1：luci-app-smartwan: +luci-base +smartwan
#

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-smartwan
PKG_VERSION:=1.0.7
PKG_RELEASE:=1

PKG_LICENSE:=GPL-2.0
# 占位，请替换为实际维护者
PKG_MAINTAINER:=smartwan maintainers <smartwan@example.com>

LUCI_PKGARCH:=all
LUCI_DEPENDS:=+luci-base +smartwan

# 纯前端资源 + JSON 描述文件，与目标架构无关
PKGARCH:=all
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
PKG_BUILD_PARALLEL:=0

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-smartwan
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=LuCI app for smartwan (multi-WAN load balancing)
  URL:=https://github.com/smartwan/smartwan
  PKGARCH:=all
  DEPENDS:=$(LUCI_DEPENDS)
endef

define Package/luci-app-smartwan/description
 smartwan 的 LuCI 中文管理界面：概览（线路状态/速率/延迟/丢包、一键切换）、
 线路、负载均衡、策略路由、域名分流、日志六个页面。
 只依赖客户端 API（view.extend / form.GridSection / rpc.declare / poll.add），
 不使用旧式 lua CBI。
endef

# 纯资源包：只建空构建目录，无需编译（也没有 src/ 需要拷贝）
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
endef

define Package/luci-app-smartwan/install
	# ---- 前端视图（含 smartwan.css）----
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/smartwan
	$(CP) ./htdocs/luci-static/resources/view/smartwan/. $(1)/www/luci-static/resources/view/smartwan/

	# ---- 菜单 ----
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-smartwan.json \
		$(1)/usr/share/luci/menu.d/luci-app-smartwan.json

	# ---- ACL（ubus.smartwan + uci.smartwan + service.smartwan）----
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-smartwan.json \
		$(1)/usr/share/rpcd/acl.d/luci-app-smartwan.json

	# ---- 前端包版本（ubus version 的 ui_version 读它，便于发现界面与内核版本不一致）----
	$(INSTALL_DIR) $(1)/usr/share/smartwan
	echo "$(PKG_VERSION)-r$(PKG_RELEASE)" > $(1)/usr/share/smartwan/UI_VERSION

	# ---- 翻译：优先编译 .lmo；没有 po2lmo（未构建 luci-base）时退回装 .po ----
	if [ -f "$(STAGING_DIR_HOST)/bin/po2lmo" ] && [ -f ./po/zh_Hans/smartwan.po ]; then \
		$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n; \
		$(STAGING_DIR_HOST)/bin/po2lmo ./po/zh_Hans/smartwan.po \
			$(1)/usr/lib/lua/luci/i18n/smartwan.zh_Hans.lmo; \
	elif [ -f ./po/zh_Hans/smartwan.po ]; then \
		$(INSTALL_DIR) $(1)/usr/share/luci/i18n; \
		$(INSTALL_DATA) ./po/zh_Hans/smartwan.po \
			$(1)/usr/share/luci/i18n/smartwan.zh_Hans.po; \
	fi
endef

# 装完清 LuCI 的菜单/模块缓存，并让 rpcd 重新读 ACL，否则要重启才看到菜单
define Package/luci-app-smartwan/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	rm -f /tmp/luci-indexcache* 2>/dev/null
	rm -rf /tmp/luci-modulecache 2>/dev/null
	/etc/init.d/rpcd restart 2>/dev/null || true
}
exit 0
endef

$(eval $(call BuildPackage,luci-app-smartwan))
