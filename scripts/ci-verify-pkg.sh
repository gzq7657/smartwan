#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# CI：核对 smartwan 产物「真的带上了该带的文件」。
#
# 用法：sh scripts/ci-verify-pkg.sh [sdk 目录] [期望格式 apk|ipk]
#
# ---------------------------------------------------------------------------
# 为什么校验口径长这样（都是实测踩出来的）
# ---------------------------------------------------------------------------
#   * `.apk` 是 apk-tools v3 的 **ADB 二进制封装**（首 4 字节 "ADBd"），
#     实测下载官方 25.12.6 的包做字节分析：**全文没有任何明文路径**，
#     载荷块是压缩/加密的 —— tar 类工具一律列不出内容，所以 apk 的内容
#     核不了（只能靠 smoke job 的 QEMU 安装做端到端验证）。
#   * `.ipk` 在 25.12 实测是 **gzip tar**（首 2 字节 1f 8b），可以 `tar tzf` 列内容；
#     传统 ipk 是 `ar` + `data.tar.gz`，两种都兼容。所以 ipk 能做**文件级断言**。
#   * 打包暂存目录（`apk mkpkg --files` 指向的 ipkg-*/smartwan）在
#     `make package/…/compile` 结束时就被 `rm -rf` 了 —— 不能当判据。
#   * `PKG_BUILD_DIR`（target-*/smartwan-1.0.4）里的 C 产物也会被打包流程清掉，
#     同样不能当硬判据 —— 只能作「还在就顺带看一眼」的加分项。
#
#   于是硬判据只剩可靠的几条：包存在、体积合理、魔数合理、**格式与请求一致**；
#   ipk 再加一条**文件级断言**（必需文件必须在包内）。
set -u

SDK=${1:-sdk}
FMT=${2:-}
PKGS="$SDK/bin/packages"
BUILD="$SDK/build_dir"

# 必需文件（相对包根）。少任何一个，包装上去都是坏的：
#   smartwand        守护进程（bundle_ucode.py 拼出的单文件）
#   smartwan-cidr    GEO 合并工具（C）
#   smartwan-probe   探测器（C，健康检测/时延测量）
#   smartwan-geo     GEO 拉取/原子替换（sh）
#   /etc/config/smartwan  默认配置（conffile）
REQ="/usr/sbin/smartwand
/usr/sbin/smartwan-cidr
/usr/sbin/smartwan-probe
/usr/sbin/smartwan-geo
/etc/config/smartwan"

fail=0
pkg_n=0
apk_n=0
ipk_n=0

# 列出 .ipk 里的文件路径（兼容 gzip tar 与 ar+data.tar.gz 两种封装）
ipk_payload_list() {
	_f=$1
	_out=""
	# ① gzip tar（25.12 实测）
	_out=$(tar tzf "$_f" 2>/dev/null) || _out=""
	if [ -n "$_out" ]; then
		# 内层还套了一层 data.tar.gz 就展开它
		if printf '%s\n' "$_out" | grep -q 'data\.tar\.gz'; then
			_inner=$(tar xzf "$_f" -O --wildcards '*data.tar.gz' 2>/dev/null |
				tar tzf - 2>/dev/null) || _inner=""
			if [ -n "$_inner" ]; then
				printf '%s\n' "$_inner"
				return 0
			fi
		fi
		printf '%s\n' "$_out"
		return 0
	fi
	# ② 传统 ipk：ar 归档 + data.tar.gz
	_out=$(ar p "$_f" data.tar.gz 2>/dev/null | tar tzf - 2>/dev/null) || _out=""
	printf '%s\n' "$_out"
	return 0
}

# ---------------------------------------------------------------------------
# 1) 包文件本身
# ---------------------------------------------------------------------------
echo "== 1) 包文件（请求格式: ${FMT:-未指定}）"
for f in $(find "$PKGS" -type f \( -name '*.apk' -o -name '*.ipk' \) 2>/dev/null |
	sed -n '/smartwan/p' | sort); do
	pkg_n=$((pkg_n + 1))
	sz=$(wc -c <"$f" | tr -d ' ')
	magic=$(head -c 8 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')
	echo "  $f  ${sz} 字节  魔数=$magic"

	case "$f" in
	*.apk) apk_n=$((apk_n + 1)) ;;
	*.ipk) ipk_n=$((ipk_n + 1)) ;;
	esac

	# luci-app-smartwan 是 all 包（纯 JS/CSS/po 资源），体积判据不适用
	case "$f" in
	*luci-app-smartwan*)
		echo "  （luci 界面包，只做格式计数）"
		continue
		;;
	esac

	# 体积下限 50KB：smartwand 一个文件就 200KB+（ucode 拼包），远低于这个数说明包基本是空的
	if [ "$sz" -lt 51200 ]; then
		echo "::error::$f 体积异常（${sz} 字节；smartwand 单文件就 200KB+，包不可能这么小）"
		fail=1
	fi

	case "$f" in
	*.ipk)
		# 25.12：gzip tar（1f8b）；传统：ar（"!<arch>"）
		case "$magic" in
		1f8b*|213c617263683e*) ;;
		*) echo "::warning::$f 魔数既不是 gzip 也不是 ar（$magic）" ;;
		esac
		;;
	*.apk)
		case "$magic" in
		41444264*|1f8b*) ;; # "ADBd"（apk-tools v3）或 gzip（旧格式）
		*) echo "::warning::$f 魔数不是 ADBd/gzip（$magic），apk 封装可能又变了" ;;
		esac
		;;
	esac
done

if [ "$pkg_n" -eq 0 ]; then
	echo "::error::$PKGS 下没有任何 smartwan 包（构建没有产出产物）"
	exit 1
fi
echo "  小结：共 $pkg_n 个包（apk=$apk_n ipk=$ipk_n）"

# ---------------------------------------------------------------------------
# 2) 包格式必须与请求一致
#    专抓一个真实 bug：SDK 会在每次 make 前按默认值重算 .config，
#    导致 fmt=ipk 的 job 实际产出 .apk（名字叫 ipk、内容是 apk 的假产物）。
# ---------------------------------------------------------------------------
if [ -n "$FMT" ]; then
	echo "== 2) 包格式校验"
	case "$FMT" in
	ipk)
		if [ "$ipk_n" -eq 0 ]; then
			echo "::error::请求 ipk，但产物里没有 .ipk（只有 apk=$apk_n）"
			echo "::error::CONFIG_USE_APK 没被关掉：见 scripts/ci-build.sh 里「冻结 .config」那段"
			fail=1
		else
			echo "  OK  有 $ipk_n 个 .ipk"
		fi
		;;
	apk)
		if [ "$apk_n" -eq 0 ]; then
			echo "::error::请求 apk，但产物里没有 .apk（只有 ipk=$ipk_n）"
			fail=1
		else
			echo "  OK  有 $apk_n 个 .apk"
		fi
		;;
	esac
fi

# ---------------------------------------------------------------------------
# 3) 内容核对：ipk 能解包 → 文件级硬断言；apk 解不开 → 交给 smoke
# ---------------------------------------------------------------------------
echo "== 3) 包内容核对"
for f in $(find "$PKGS" -type f -name '*.ipk' 2>/dev/null | sed -n '/smartwan/p' | sort); do
	case "$f" in
	*luci-app-smartwan*) continue ;;
	esac
	echo "  --- $f"
	L=$(ipk_payload_list "$f" | sed 's#^\./##')
	if [ -z "$L" ]; then
		echo "::warning::无法列出 $f 的内容（封装又变了？），跳过文件级核对"
		continue
	fi
	miss=""
	while IFS= read -r p; do
		[ -n "$p" ] || continue
		if printf '%s\n' "$L" | grep -q "$p"; then
			echo "    OK   $p"
		else
			echo "::error::   缺少 $p"
			miss="$miss $p"
			fail=1
		fi
	done <<EOF
$REQ
EOF
	[ -z "$miss" ] || echo "::error::$f 缺少必需文件:$miss"
done

# apk 的 ADB 封装读不了内容，明确说明交给谁验证，避免被误解成「没校验」
if [ "$apk_n" -gt 0 ]; then
	echo "  notice：.apk 是 ADB 二进制封装（内容压缩，无法离线列清单），"
	echo "          其内容由 smoke job 的 QEMU 安装做端到端验证。"
fi

# ---------------------------------------------------------------------------
# 4) 加分项：打包暂存目录 / PKG_BUILD_DIR 若还在，顺带看一眼
#    （这两个都会被 OpenWrt 打包流程清掉，所以只提示，不当失败）
# ---------------------------------------------------------------------------
echo "== 4) 附加核对（存在才看，属加分项）"
extra=0
for d in $(find "$BUILD" -type d \
	\( -path '*/apk-*/smartwan' -o -path '*/ipkg-*/smartwan' -o -path '*/ipk-*/smartwan' \) \
	2>/dev/null | sort); do
	extra=$((extra + 1))
	miss=""
	while IFS= read -r p; do
		[ -n "$p" ] || continue
		[ -e "$d$p" ] || miss="$miss $p"
	done <<EOF
$REQ
EOF
	if [ -z "$miss" ]; then
		echo "  OK   $d"
	else
		echo "::error::$d 缺少必需文件:$miss"
		fail=1
	fi
done
for d in $(find "$BUILD" -maxdepth 3 -type d -name 'smartwan-*' 2>/dev/null | sort); do
	extra=$((extra + 1))
	for b in smartwan-probe smartwan-cidr; do
		if [ -x "$d/$b" ]; then
			echo "  OK   $d/$b"
		else
			echo "  notice：$d/$b 不在（打包完成后构建目录会被清理，属正常）"
		fi
	done
done
[ "$extra" -eq 0 ] && echo "  notice：暂存目录/构建目录都已被清理（正常现象），本项跳过。"

if [ "$fail" -ne 0 ]; then
	echo "::error::产物核对失败"
	exit 1
fi
echo "OK: 产物核对通过（包已生成、格式正确；ipk 已做文件级核对）"
exit 0
