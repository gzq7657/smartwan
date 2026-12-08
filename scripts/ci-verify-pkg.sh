#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# CI：核对 smartwan 产物「真的带上了该带的文件」——**与包封装格式无关**。
#
# 为什么不用「解开包看清单」：
#   OpenWrt 25.12 的 `apk mkpkg` 产出的是 apk-tools v3 的 **ADB 二进制封装**
#   （首 4 字节 `41 44 42 64` = "ADBd"），既不是 gzip tar 也不是 ar 归档 ——
#   `tar tzf` / `tar tf` / `--zstd` / 内嵌 data.tar.* 全都列不出内容，
#   空清单会被误判成「缺文件」，把 6 个架构全判成失败（已踩过，见 CHANGELOG）。
#   后续 apk-tools 还可能再换封装，**不要再绑定某种封装格式**。
#
# 因此这里核对的是包**真正的载荷来源**：
#   * apk：`apk mkpkg --files <build_dir>/…/apk-<arch>/smartwan`
#   * ipk：`…/ipkg-<arch>/smartwan`
#   两者都是 OpenWrt 打包流程把 `Package/smartwan/install` 装出来的目录，
#   包内容就是它 —— 目录里齐全，包里就齐全；真正“装上去能不能跑”由
#   `smoke` job（QEMU 里 apk add / opkg install）端到端验证。
#
# 用法：sh scripts/ci-verify-pkg.sh [sdk 目录]（默认 sdk）
set -u

SDK=${1:-sdk}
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
payload_hit=0

# ---------------------------------------------------------------------------
# 1) 包文件本身：存在、体积合理、魔数符合预期
# ---------------------------------------------------------------------------
echo "== 1) 包文件"
for f in $(find "$PKGS" -type f \( -name 'smartwan*.apk' -o -name 'smartwan*.ipk' \) 2>/dev/null | sort); do
	pkg_n=$((pkg_n + 1))
	sz=$(wc -c <"$f" | tr -d ' ')
	magic=$(head -c 8 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n')
	echo "  $f  ${sz} 字节  魔数=$magic"
	if [ "$sz" -lt 4096 ]; then
		echo "::error::$f 体积异常（${sz} 字节，正常包至少几 KB）"
		fail=1
	fi
	# 魔数只做提示不做判据（apk 封装换过：gzip / ADB；ipk 是 ar）
	case "$f" in
	*.ipk)
		case "$magic" in
		213c617263683e*) ;; # "!<arch>"
		*) echo "::warning::$f 不是 ar 归档（魔数 $magic），ipk 可能没生成成功" ;;
		esac
		;;
	esac
done

if [ "$pkg_n" -eq 0 ]; then
	echo "::error::$PKGS 下没有任何 smartwan 包（构建没有产出产物）"
	exit 1
fi

# ---------------------------------------------------------------------------
# 2) 载荷目录：apk-<arch>/smartwan 或 ipkg-<arch>/smartwan 里必需文件必须齐全
# ---------------------------------------------------------------------------
echo "== 2) 载荷目录"
# 载荷目录名随包管理器变：apk 用 apk-<arch>/，opkg 用 ipkg-<arch>/（个别版本 ipk-<arch>/）；
# 三种都认，避免「目录名猜错」又把正确的构建判成失败。
payload_dirs() {
	find "$BUILD" -type d \
		\( -path '*/apk-*/smartwan' \
		   -o -path '*/ipkg-*/smartwan' \
		   -o -path '*/ipk-*/smartwan' \) 2>/dev/null | sort
}

for d in $(payload_dirs); do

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
		echo "  缺   $d -> 缺少:$miss"
	fi
done

if [ "$payload_hit" -eq 0 ]; then
	echo "::error::没找到任何「必需文件齐全」的载荷目录（$BUILD 下的 apk-*/ipkg-*/ipk-* → smartwan）"
	echo "--- 实际载荷目录内容（每个最多 60 项）---"
	for d in $(payload_dirs); do
		echo "[$d]"
		find "$d" -maxdepth 3 2>/dev/null | head -n 60
	done
	echo "--- 落库二进制是否真的编出来过 ---"
	for d in $(find "$BUILD" -maxdepth 4 -type d -name 'smartwan-*' 2>/dev/null | sort); do
		ls -l "$d"/smartwan-probe "$d"/smartwan-cidr 2>/dev/null || true
	done
	exit 1
fi

echo "OK: 载荷含 smartwand / smartwan-cidr / smartwan-probe / smartwan-geo / etc/config/smartwan（$payload_hit 份）"

[ "$fail" -eq 0 ] || exit 1
exit 0
