#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# CI：核对 smartwan 产物「真的带上了该带的文件」——**与包封装格式无关**。
#
# 用法：sh scripts/ci-verify-pkg.sh [sdk 目录] [期望格式 apk|ipk]
#
# ---------------------------------------------------------------------------
# 为什么不能「解开包看清单」
# ---------------------------------------------------------------------------
#   OpenWrt 25.12 的 `apk mkpkg` 产出 apk-tools v3 的 **ADB 二进制封装**
#   （首 4 字节 `41 44 42 64` = "ADBd"，`file` 只报 `data`）。
#   实测下载官方 25.12.6 的包做字节分析：**全文没有任何明文路径**，
#   载荷块是压缩/加密的 —— 所以 tar 类（gzip tar / 未压缩 tar / zstd /
#   内嵌 data.tar.*）全都不可能列出内容，空清单曾被误判成「缺文件」，
#   把 6 个架构一次全判成失败（见 CHANGELOG）。
#   要读包内容只能靠 apk-tools 自身或真机安装，两点 CI 都不划算。
#
#   另外**也不能核对打包暂存目录**（apk mkpkg --files 指向的 ipkg-*/smartwan）：
#   实测它在 `make package/…/compile` 结束时已被删掉
#   （日志里 `rm -rf …/smartwan-1.0.4/ipkg-x86_64/smartwan`），
#   拿它当硬判据同样会把正确构建判成失败。
#
# ---------------------------------------------------------------------------
# 所以这里核对三件**可靠且真能防回归**的事
# ---------------------------------------------------------------------------
#   1. 包文件存在、体积合理、魔数符合预期；
#   2. **包格式与本次请求一致**（FMT=ipk 就必须有 .ipk）——
#      这条专抓一个真实 bug：先 defconfig 再改 CONFIG_USE_APK 会被 kconfig
#      算回 y，于是「ipk 的 job」实际产出 .apk（曾发生）；
#   3. 架构相关的 C 产物真的编出来了（smartwan-probe / smartwan-cidr 在
#      PKG_BUILD_DIR 里）—— 这是本包唯一跟架构挂钩、最容易悄悄丢的东西；
#      Makefile 的安装清单与实际文件的一致性另由 tests/test_ci_and_packaging.py
#      （`test_all_files_installed`）守住。
#   4. 若打包暂存目录碰巧还在（某些配置不会清理），顺带把 5 个必需文件逐个核一遍
#      —— 属于加分项，不在就只 notice，不当失败。
#
#   真正「装上去能不能跑」由 smoke job（QEMU 里 apk add）端到端验证。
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

	# luci-app-smartwan 是 all 包（纯 JS/CSS/po 资源），体积判据不适用，只计数
	case "$f" in
	*luci-app-smartwan*)
		echo "  （luci 界面包，只做格式计数）"
		continue
		;;
	esac

	# 体积下限 50KB：smartwand 一个文件就有 200KB+（ucode 拼包），
	# 远低于这个数说明包基本是空的
	if [ "$sz" -lt 51200 ]; then
		echo "::error::$f 体积异常（${sz} 字节；smartwand 单文件就 200KB+，包不可能这么小）"
		fail=1
	fi

	# 魔数只提示不判死（apk 封装换过：gzip / ADB；ipk 是 ar）
	case "$f" in
	*.ipk)
		case "$magic" in
		213c617263683e*) ;; # "!<arch>"
		*) echo "::warning::$f 不是 ar 归档（魔数 $magic）" ;;
		esac
		;;
	*.apk)
		case "$magic" in
		41444264*|1f8b*) ;;    # "ADBd"（apk-tools v3）或 gzip（旧格式）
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
# 2) 包格式必须与请求一致（专抓「ipk job 产出 apk」这类假产物）
# ---------------------------------------------------------------------------
if [ -n "$FMT" ]; then
	echo "== 2) 包格式校验"
	case "$FMT" in
	ipk)
		if [ "$ipk_n" -eq 0 ]; then
			echo "::error::请求 ipk，但产物里没有 .ipk（只有 apk=$apk_n）"
			echo "::error::CONFIG_USE_APK 没被关掉：见 scripts/ci-build.sh 里「先写种子 .config 再 defconfig」的顺序要求"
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
# 3) 架构相关 C 产物（PKG_BUILD_DIR，编译完就一直在，除非 BUILDBOT 清理目录）
# ---------------------------------------------------------------------------
echo "== 3) 架构相关二进制"
bin_checked=0
for d in $(find "$BUILD" -maxdepth 3 -type d -name 'smartwan-*' 2>/dev/null | sort); do
	[ -d "$d" ] || continue
	bin_checked=$((bin_checked + 1))
	for b in smartwan-probe smartwan-cidr; do
		if [ -x "$d/$b" ]; then
			echo "  OK   $d/$b"
		else
			echo "::error::$d/$b 不存在或不可执行（架构相关产物没编出来）"
			fail=1
		fi
	done
done
if [ "$bin_checked" -eq 0 ]; then
	echo "::notice::找不到 PKG_BUILD_DIR（target-*/smartwan-*），跳过二进制核对（BUILDBOT 可能删了构建目录）"
fi

# ---------------------------------------------------------------------------
# 4) 加分项：打包暂存目录若还在，逐个核对必需文件
# ---------------------------------------------------------------------------
echo "== 4) 载荷目录（存在才核对，属加分项）"
payload_hit=0
for d in $(find "$BUILD" -type d \
	\( -path '*/apk-*/smartwan' -o -path '*/ipkg-*/smartwan' -o -path '*/ipk-*/smartwan' \) \
	2>/dev/null | sort); do

	miss=""
	ok=1
	while IFS= read -r p; do
		[ -n "$p" ] || continue
		if [ ! -e "$d$p" ]; then
			ok=0
			miss="$miss $p"
		fi
	done <<EOF
$REQ
EOF

	if [ "$ok" -eq 1 ]; then
		echo "  OK   $d"
		payload_hit=$((payload_hit + 1))
	else
		echo "::error::$d 缺少必需文件:$miss"
		fail=1
	fi
done
if [ "$payload_hit" -eq 0 ]; then
	echo "  notice：暂存目录已被打包流程清理（正常现象），本项跳过；"
	echo "          包内容由 smoke job 的 QEMU 安装做端到端验证。"
fi

if [ "$fail" -ne 0 ]; then
	echo "::error::产物核对失败"
	exit 1
fi
echo "OK: 产物核对通过（包已生成且格式正确 / 架构二进制齐全）"
exit 0
