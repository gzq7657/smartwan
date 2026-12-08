#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# CI：下载官方 SDK → 把本仓库挂成 src-link feed → 编译两个包 → 核对产物。
#
# 为什么抽成脚本（而不是留在 build.yml 里）：
#   CI 现在是**两阶段**（先 x86_64/ipk 单跑，成功后再并行其余 5 个组合，
#   见 build.yml 的 build-primary / build-rest）。两阶段要跑完全相同的流水线，
#   写在 YAML 里就得复制一大段 `run:` —— 复制出来的两份迟早会漂移，
#   而「校验逻辑写错」已经害过一次全矩阵误判（见 CHANGELOG）。脚本只有一份。
#
# 用法（由 build.yml 调用，全部配置走环境变量）：
#   TARGET=x86 SUBTARGET=64 FMT=ipk ARCH=x86_64 \
#   OPENWRT_VERSION=25.12.6 GITHUB_WORKSPACE=$PWD sh scripts/ci-build.sh
#
#   TARGET       OpenWrt target（x86 / armsr / ramips）
#   SUBTARGET    OpenWrt subtarget（64 / armv8 / mt7621）
#   FMT          apk | ipk（对应 CONFIG_USE_APK 的 y/n）
#   ARCH         包架构名，只用于日志与 artifact 命名一致性
#   OPENWRT_VERSION  固定 release，SDK / 镜像 / opkg 源三处必须一致
#
# 依赖（由 build.yml 的 apt 步骤安装）：build-essential gawk gettext unzip file
#   libncurses-dev zstd python3 rsync wget curl git ca-certificates
#
# 产物：sdk/bin/packages/...；失败语义是「任何一步非 0 就整体失败」（set -eu），
#   不做“只告警”的降级 —— 构建必须能红。
set -eu

: "${TARGET:?需要 TARGET（如 x86）}"
: "${SUBTARGET:?需要 SUBTARGET（如 64）}"
: "${FMT:?需要 FMT（apk|ipk）}"
: "${OPENWRT_VERSION:?需要 OPENWRT_VERSION（如 25.12.6）}"
ARCH=${ARCH:-unknown}
WS=${GITHUB_WORKSPACE:-$(pwd)}
BASE="https://downloads.openwrt.org/releases/${OPENWRT_VERSION}/targets/${TARGET}/${SUBTARGET}"

echo "== 目标 ${TARGET}/${SUBTARGET} arch=${ARCH} fmt=${FMT} OpenWrt ${OPENWRT_VERSION}"

# ---------------------------------------------------------------------------
# 1) 官方 SDK tarball
#    文件名里带 gcc/libc 版本，硬编码不可靠；先抓 sha256sums 再从中解析真实文件名。
# ---------------------------------------------------------------------------
curl -fsSL --retry 6 --retry-delay 3 --retry-all-errors --http1.1 \
	"$BASE/sha256sums" -o sha256sums.txt

SDK_ENTRY=$(grep -E 'openwrt-sdk-.*Linux-x86_64\.tar\.zst' sha256sums.txt | head -n1 || true)
if [ -z "$SDK_ENTRY" ]; then
	echo "::error::在 $BASE 找不到 Linux-x86_64 的 SDK tarball，请检查 OPENWRT_VERSION"
	exit 1
fi
SDK_FILE=$(printf '%s\n' "$SDK_ENTRY" | grep -oE 'openwrt-sdk-[^ ]*\.tar\.zst')
echo "SDK 文件: $SDK_FILE"

# 命中 actions/cache（sdk-cache/）就复用，省掉 ~250MB×N 的重复下载
mkdir -p sdk-cache
if [ -s "sdk-cache/$SDK_FILE" ]; then
	echo "使用缓存的 SDK: sdk-cache/$SDK_FILE"
	cp "sdk-cache/$SDK_FILE" .
else
	curl -fsSL --retry 6 --retry-delay 5 --retry-all-errors --http1.1 \
		-o "$SDK_FILE" "$BASE/$SDK_FILE"
	cp "$SDK_FILE" "sdk-cache/$SDK_FILE"
fi
printf '%s\n' "$SDK_ENTRY" | sha256sum -c -

mkdir -p sdk
tar --zstd -xf "$SDK_FILE" -C sdk --strip-components=1
rm -f "$SDK_FILE"
ls sdk | head -n 20

# ---------------------------------------------------------------------------
# 2) 本仓库挂成 src-link feed
#    本仓库不是 feed，两个包在根目录的 smartwan/ 与 luci-app-smartwan/ 子目录下，
#    src-link 用绝对路径（$WS 在 runner 上可访问）。
# ---------------------------------------------------------------------------
cd sdk
echo "src-link smartwan $WS" >> feeds.conf.default
tail -n 3 feeds.conf.default
./scripts/feeds update -a
./scripts/feeds install smartwan luci-app-smartwan

# ---------------------------------------------------------------------------
# 3) .config 种子 + defconfig
#
# ★ 顺序很关键：**先把要关的开关写进种子 .config，再 make defconfig**。
#   反过来（先 defconfig，再用 sed 改，再 olddefconfig）会被 kconfig 按默认值
#   算回去 —— 实测 `CONFIG_USE_APK` 就这样被改回 y，导致 fmt=ipk 的 job 实际
#   产出了 .apk；`CONFIG_ALL_KMODS` 同理被改回 y，于是顺带编整套内核模块
#   （把 5 分钟的构建拖成 15 分钟）。
#
#   BUILDBOT：SDK 的 defconfig 会默认打开它，而它 select ALL_NONSHARED → ALL_KMODS，
#   还会「编完就删构建目录」。全关掉，只编我们要的两个包。
# ---------------------------------------------------------------------------
echo "== 生成 .config 种子（先写设置再 defconfig，顺序不能反）"
{
	echo "# CONFIG_BUILDBOT is not set"
	echo "# CONFIG_ALL is not set"
	echo "# CONFIG_ALL_NONSHARED is not set"
	echo "# CONFIG_ALL_KMODS is not set"
	# 25.12 仍保留 opkg 路径（CLEAN_IPKG depends on !USE_APK），
	# 关掉 USE_APK 就走 opkg，产出 .ipk（Kwrt 等自制固件用 opkg）。
	if [ "$FMT" = "ipk" ]; then
		echo "# CONFIG_USE_APK is not set"
	fi
} >.config

make defconfig

echo "---- 关键符号（缺项 = 取默认；带 # 前缀 = 已关闭）----"
grep -E '^(# )?CONFIG_(BUILDBOT|ALL|ALL_NONSHARED|ALL_KMODS|USE_APK|CLEAN_IPKG)[ =]' .config || true

# 断言包格式真的按请求切了：这一步错了后面 15 分钟全是白跑，
# 而且会产出「名字叫 ipk job、实际是 apk」的假产物（就是之前那样）。
if [ "$FMT" = "ipk" ] && grep -q '^CONFIG_USE_APK=y' .config; then
	echo "::error::请求 ipk，但 defconfig 后 CONFIG_USE_APK 仍是 y —— 该 SDK 关不掉 apk，产不出 .ipk"
	echo "::error::（若 25.12 已移除 opkg 路径，ipk 需改用 24.10 SDK 构建）"
	exit 1
fi
if [ "$FMT" = "apk" ] && grep -q '^# CONFIG_USE_APK is not set' .config; then
	echo "::error::请求 apk，但 CONFIG_USE_APK 被关掉了"
	exit 1
fi
if grep -q '^CONFIG_ALL_KMODS=y' .config; then
	echo "::warning::CONFIG_ALL_KMODS 仍是 y：会顺带编译整套内核模块（+10 分钟）"
fi

# ---------------------------------------------------------------------------
# 4) 编译（依赖由 make 的包依赖图自动先编译：luci-app-smartwan 依赖 luci-base）
# ---------------------------------------------------------------------------
make -j"$(nproc)" V=s \
	package/smartwan/compile \
	package/luci-app-smartwan/compile

# ---------------------------------------------------------------------------
# 5) 产物核对（格式无关，见 scripts/ci-verify-pkg.sh）
# ---------------------------------------------------------------------------
cd "$WS"
sh scripts/ci-verify-pkg.sh sdk "$FMT"

echo "== 完成 ${ARCH}/${FMT}"
