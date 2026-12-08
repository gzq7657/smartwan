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
# 3) defconfig + 包格式
# ---------------------------------------------------------------------------
make defconfig
# SDK 的 defconfig 会打开 CONFIG_ALL_KMODS，顺带编译整套内核模块（~17 分钟）。
# 本包依赖里没有 kmod，关掉；真需要的仍由依赖图自动构建。
sed -i 's/^CONFIG_ALL_KMODS=y/# CONFIG_ALL_KMODS is not set/' .config 2>/dev/null || true
grep -E '^CONFIG_ALL_KMODS' .config || echo "（.config 里没有 ALL_KMODS 项）"

# 25.12 仍保留 opkg 路径（CLEAN_IPKG depends on !USE_APK），
# 所以同一份 SDK 只要关掉 CONFIG_USE_APK 就产出 .ipk（Kwrt 等自制固件用 opkg）。
if [ "$FMT" = "ipk" ]; then
	echo "本次构建目标格式：ipk（CONFIG_USE_APK=n）"
	sed -i 's/^CONFIG_USE_APK=y/# CONFIG_USE_APK is not set/' .config 2>/dev/null || true
	grep -q '^# CONFIG_USE_APK is not set' .config \
		|| printf '# CONFIG_USE_APK is not set\n' >> .config
	yes "" | make olddefconfig >/dev/null 2>&1 || true
else
	echo "本次构建目标格式：apk（CONFIG_USE_APK=y）"
fi
grep -E 'CONFIG_USE_APK' .config || echo "::warning::.config 里找不到 CONFIG_USE_APK，产物格式可能不符预期"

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
sh scripts/ci-verify-pkg.sh sdk

echo "== 完成 ${ARCH}/${FMT}"
