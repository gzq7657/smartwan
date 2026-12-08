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
# 3) defconfig + 关掉不需要的开关
#
# ★★ 关键坑（实测，别再用别的写法）：
#    SDK 模式的 include/toplevel.mk 里有一条 match-anything 规则，**每次 make 之前**
#    都会跑：
#        ./scripts/config/conf $(KCONF_FLAGS) --defconfig=.config Config.in
#    也就是把 .config 按 kconfig 默认值重算一遍。于是：
#      * 先 make defconfig、再 sed 关 CONFIG_USE_APK → 下一次 make 立刻被打回 y，
#        fmt=ipk 的 job 实际产出 .apk（白跑，还产出假产物）；
#      * 同理 CONFIG_ALL_KMODS/BUILDBOT 被打回 y → 顺带编整套内核模块（+10 分钟）。
#    往 .config 里“预置种子”也没用（`# CONFIG_X is not set` 在 --defconfig 模式下不被采信）。
#
#    所以：先 `make defconfig` 拿到基线，再**把那行重算命令打成 shell no-op**，
#    然后手改 .config —— 手改的设置才能活到构建完成。
#    补丁打不上（版本差异）就直接失败，绝不产出格式不对的包。
# ---------------------------------------------------------------------------
echo "== defconfig（生成基线 .config）"
make defconfig

echo "== 冻结 .config（阻止 SDK 在每次 make 前重算它）"
if grep -q -- '--defconfig=.config Config.in' include/toplevel.mk 2>/dev/null; then
	sed -i \
		's|@\./scripts/config/conf \$(KCONF_FLAGS) --defconfig=\.config Config\.in|: # SW_PATCHED_no_config_regen|' \
		include/toplevel.mk
	if ! grep -q 'SW_PATCHED_no_config_regen' include/toplevel.mk; then
		echo "::error::SDK 的 include/toplevel.mk 补丁没打上（上游写法变了？）"
		echo "::error::拒绝继续：否则手改的 CONFIG_USE_APK 会被重算回 y，产出格式错误的包"
		exit 1
	fi
	echo "  已打补丁：后续 make 不再重算 .config"
else
	echo "  ::notice::toplevel.mk 里没有预期的重算行（可能不是 SDK 构建），跳过补丁"
fi

# 把某个 bool 关掉（.config 里可能写成 X=y 或根本没有这一行）
config_off() {
	_key=$1
	if grep -q "^${_key}=y" .config; then
		sed -i "s|^${_key}=y|# ${_key} is not set|" .config
	fi
	if ! grep -q "^# ${_key} is not set" .config; then
		printf '# %s is not set\n' "$_key" >>.config
	fi
}

echo "== 关闭不需要的开关"
# 整套内核模块（本包依赖里没有 kmod；真需要的仍由依赖图自动构建）
config_off CONFIG_ALL
config_off CONFIG_ALL_NONSHARED
config_off CONFIG_ALL_KMODS
# BUILDBOT 会 select 一堆「自动构建」默认值，并且「编完就删构建目录」
config_off CONFIG_BUILDBOT
# 25.12 仍保留 opkg 路径（CLEAN_IPKG depends on !USE_APK），
# 关掉 USE_APK 就走 opkg，产出 .ipk（Kwrt 等自制固件用 opkg）
if [ "$FMT" = "ipk" ]; then
	config_off CONFIG_USE_APK
fi

# ★ 只关 CONFIG_ALL_KMODS 是**不够**的：defconfig 在 ALL_KMODS=y 的那一轮已经往
#   .config 里写了几百条 `CONFIG_PACKAGE_kmod-*=y`，这些**显式选择**仍然会让
#   `package/kernel/linux` 把整套内核模块编一遍（实测多花 13 分钟，占整轮 70%）。
#   所以把这些选择一并清掉。真需要的 kmod 仍会由包的依赖图自动构建。
_n_kmod=$(grep -c '^CONFIG_PACKAGE_kmod-.*=[ym]$' .config 2>/dev/null || true)
sed -i 's|^\(CONFIG_PACKAGE_kmod-[^=]*\)=[ym]$|# \1 is not set|' .config
echo "  已关闭 ${_n_kmod:-0} 个显式选中的 kmod 包"

echo "---- 关键符号（缺项 = 取默认；带 # 前缀 = 已关闭）----"
grep -E '^(# )?CONFIG_(BUILDBOT|ALL|ALL_NONSHARED|ALL_KMODS|USE_APK|CLEAN_IPKG)[ =]' .config || true
echo "  仍选中的 kmod 包：$(grep -c '^CONFIG_PACKAGE_kmod-.*=[ym]$' .config 2>/dev/null || echo 0) 个"

# 断言包格式真的按请求切了：错了就直接停，不白跑十几分钟
if [ "$FMT" = "ipk" ] && ! grep -q '^# CONFIG_USE_APK is not set' .config; then
	echo "::error::请求 ipk，但 .config 里 CONFIG_USE_APK 没被关掉"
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
# 5) 产物核对（格式无关，见 scripts/ci_verify_pkg.py）
#    用 Python 而不是 sh：.ipk 是「gzip 外层 tar 套 data.tar.gz」的嵌套封装，
#    sh 解这层嵌套不可靠，而且 sh 版本没法在本机（Windows）真跑。
# ---------------------------------------------------------------------------
cd "$WS"
python3 scripts/ci_verify_pkg.py --sdk sdk --fmt "$FMT"

echo "== 完成 ${ARCH}/${FMT}"
