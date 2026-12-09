#!/bin/sh
# =============================================================================
# smartwan 冒烟测试
#
# 在 **OpenWrt 目标机上**执行（root），用来快速验证 ipk 装完之后数据面/控制面
# 是否真的起来了。CI 里由 .github/workflows/build.yml 的 smoke job 在 QEMU guest
# 中自动调用（guest 内路径 /root/ci/smoke.sh）；也可以手工在真机上跑。
#
# 检查项（全部为“真实系统状态”，不看代码）：
#   1. 必需命令存在（nft / ip / ubus / uci）
#   2. `nft list table inet smartwan` 成功 —— 自有 nft 表已下发
#   3. `ip rule` / `ip -6 rule` 里有 smartwan 的 fwmark 规则且路由表号 >= table_start
#   4. `ubus call smartwan status` 返回 JSON 且存在 enabled 字段
#   5. `smartwan-probe -4 -c 1 -t 2 127.0.0.1` 能通（回环），或（若回环不通）
#      能探测通当前默认网关
#
# 约定：
#   * 纯 POSIX sh（busybox ash / dash 均可），不依赖 bash
#   * 每步打印中文 PASS / FAIL，最后汇总
#   * 退出码 0 = 全部通过；1 = 至少一项 FAIL；2 = 参数错误
#
# 用法：sh smoke.sh        # 执行全部检查
#       sh smoke.sh --help # 查看帮助
# =============================================================================

set -u

PROG=smartwan-smoke
MARK_MASK_DEFAULT='0xff0000'
TABLE_START_DEFAULT='100'
TMPDIR_SMOKE="${TMPDIR:-/tmp}"
FAIL_LOG="$TMPDIR_SMOKE/smartwan-smoke.$$.fail"

PASS_N=0
FAIL_N=0
SKIP_N=0

usage() {
	cat <<'EOF'
smartwan 冒烟测试

用法:
  sh smoke.sh            执行全部检查（在 OpenWrt 目标机上以 root 运行）
  sh smoke.sh --help     显示本帮助

检查内容:
  1) 命令依赖：nft / ip / ubus / uci
  2) nft 表:  nft list table inet smartwan
  3) 路由规则: ip rule（及 ip -6 rule）中存在 fwmark 规则，且 table >= settings.table_start
  4) ubus:     ubus call smartwan status 返回 JSON 且含 enabled 字段
  5) 探测器:   smartwan-probe -4 -c1 -t2 127.0.0.1 通，或默认网关通

环境变量:
  TMPDIR       临时目录（默认 /tmp）

退出码:
  0  全部 PASS
  1  至少一项 FAIL
  2  参数错误

示例:
  sh smoke.sh && echo OK
EOF
}

# ---------------------------------------------------------------------------
# 输出与原子的计数
# ---------------------------------------------------------------------------
pass() {
	PASS_N=$((PASS_N + 1))
	printf '[PASS] %s\n' "$1"
}

fail() {
	FAIL_N=$((FAIL_N + 1))
	printf '[FAIL] %s\n' "$1"
	printf '%s\n' "$1" >>"$FAIL_LOG" 2>/dev/null || true
}

skip() {
	SKIP_N=$((SKIP_N + 1))
	printf '[SKIP] %s\n' "$1"
}

info() {
	printf '[INFO] %s\n' "$1"
}

cleanup() {
	rm -f "$FAIL_LOG" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------
uci_get() {
	# $1 = uci 选项路径；读不到时输出空串
	uci -q get "$1" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# 1) 命令依赖
# ---------------------------------------------------------------------------
check_tools() {
	missing=''
	for c in nft ip ubus uci; do
		if ! command -v "$c" >/dev/null 2>&1; then
			missing="$missing $c"
		fi
	done
	if [ -z "$missing" ]; then
		pass "1/5 命令依赖齐全（nft / ip / ubus / uci）"
	else
		fail "1/5 缺少命令:$missing（smartwan 的依赖包没装上？）"
	fi
}

# ---------------------------------------------------------------------------
# 2) nft 表
# ---------------------------------------------------------------------------
check_nft_table() {
	if ! command -v nft >/dev/null 2>&1; then
		skip "2/5 跳过 nft 表检查（没有 nft 命令）"
		return
	fi
	if nft list table inet smartwan >/dev/null 2>&1; then
		chains=$(nft list table inet smartwan 2>/dev/null | grep -c 'chain ' || true)
		pass "2/5 nft 表 inet smartwan 已下发（$chains 条 chain）"
	else
		fail "2/5 nft 表 inet smartwan 不存在（smartwand 未运行 / reconfigure 失败 / uci 里 enabled=0）"
	fi
}

# ---------------------------------------------------------------------------
# 3) ip rule
# ---------------------------------------------------------------------------
# 返回: 0 = 找到带掩码的 fwmark 规则；2 = 找到 fwmark 规则但掩码不匹配；1 = 没找到
rule_probe() {
	fam="$1"
	ip -"$fam" rule show 2>/dev/null | awk -v ts="$TABLE_START" -v mask="$MARK_MASK" '
		/lookup/ {
			tbl = ""
			for (i = 1; i < NF; i++)
				if ($i == "lookup") tbl = $(i + 1)
			if (tbl == "" || tbl + 0 < ts + 0) next
			if (index($0, "fwmark 0x") > 0) {
				found = 1
				if (index($0, "/" mask) > 0) withemask = 1
			}
		}
		END {
			if (found && withemask) exit 0
			if (found) exit 2
			exit 1
		}'
}

check_ip_rule() {
	if ! command -v ip >/dev/null 2>&1; then
		skip "3/5 跳过路由规则检查（没有 ip 命令）"
		return
	fi

	MARK_MASK=$(uci_get smartwan.settings.mark_mask)
	[ -n "$MARK_MASK" ] || MARK_MASK="$MARK_MASK_DEFAULT"
	TABLE_START=$(uci_get smartwan.settings.table_start)
	[ -n "$TABLE_START" ] || TABLE_START="$TABLE_START_DEFAULT"

	rule_probe 4
	rc4=$?
	case "$rc4" in
	0)
		pass "3/5 IPv4 fwmark 规则存在（掩码 $MARK_MASK，table >= $TABLE_START）"
		;;
	2)
		pass "3/5 IPv4 fwmark 规则存在（table >= $TABLE_START）"
		info "    提示：ip rule 输出里没看到掩码 /$MARK_MASK，实际规则可能没带掩码（不致命）"
		;;
	*)
		fail "3/5 ip rule 里没有 smartwan 的 fwmark 规则（线路未上线？run: ip rule show）"
		;;
	esac

	# IPv6 只在 settings.ipv6=1 时才要求（design.md 3.1）
	if [ "$(uci_get smartwan.settings.ipv6)" = "0" ]; then
		skip "3/5 跳过 IPv6 规则检查（settings.ipv6=0）"
		return
	fi
	# 还要「本机确实有 IPv6 默认路由」才要求：
	#   route.uc 的语义是——某条线路有 v6 网关时才给它下发 ip -6 rule，
	#   没有 v6 上游还硬下发规则只会把 v6 流量打进黑洞。所以在只有 IPv4 的环境里
	#   （CI 的 slirp、只用 v4 宽带的真机）没有 ip -6 rule 是**正确行为**，应 SKIP 而不是 FAIL。
	if ! ip -6 route show default 2>/dev/null | grep -q default; then
		skip "3/5 跳过 IPv6 规则检查（本机没有 IPv6 默认路由，按设计不下发 ip -6 rule）"
		return
	fi
	rule_probe 6
	rc6=$?
	case "$rc6" in
	0)
		pass "3/5 IPv6 fwmark 规则存在（掩码 $MARK_MASK，table >= $TABLE_START）"
		;;
	2)
		pass "3/5 IPv6 fwmark 规则存在（table >= $TABLE_START）"
		;;
	*)
		fail "3/5 ip -6 rule 里没有 smartwan 的 fwmark 规则（线路无 IPv6 默认路由？）"
		;;
	esac
}

# ---------------------------------------------------------------------------
# 4) ubus status
# ---------------------------------------------------------------------------
check_ubus_status() {
	if ! command -v ubus >/dev/null 2>&1; then
		skip "4/5 跳过 ubus 检查（没有 ubus 命令）"
		return
	fi

	STATUS=$(ubus call smartwan status 2>/dev/null) || STATUS=''
	if [ -z "$STATUS" ]; then
		fail "4/5 ubus call smartwan status 无返回（smartwand 未运行：/etc/init.d/smartwan status）"
		return
	fi

	ENABLED=''
	if command -v jsonfilter >/dev/null 2>&1; then
		ENABLED=$(printf '%s' "$STATUS" | jsonfilter -e '@.enabled' 2>/dev/null) || ENABLED=''
	else
		# 没有 jsonfilter 时退化用 sed 抠（ubus 输出的 JSON 是单行、无转义嵌套问题）
		ENABLED=$(printf '%s' "$STATUS" | tr -d '\n\r\t ' |
			sed -n 's/.*"enabled"[[:space:]]*:[[:space:]]*\([A-Za-z0-9]*\).*/\1/p' | head -n 1)
	fi

	case "$ENABLED" in
	true | false | 1 | 0)
		pass "4/5 ubus call smartwan status 正常，enabled=$ENABLED"
		;;
	*)
		fail "4/5 ubus call smartwan status 返回的 JSON 里没有 enabled 字段"
		return
		;;
	esac

	# 以下只做 INFO，不作为失败判据（健康状态依赖外网，CI 环境可能抖动）
	online=$(printf '%s' "$STATUS" | grep -o '"state"[[:space:]]*:[[:space:]]*"online"' | wc -l | tr -d ' ')
	degraded=$(printf '%s' "$STATUS" | grep -o '"state"[[:space:]]*:[[:space:]]*"degraded"' | wc -l | tr -d ' ')
	info "    线路状态：online=$online degraded=$degraded"
}

# ---------------------------------------------------------------------------
# 5) 探测器
# ---------------------------------------------------------------------------
probe_ok() {
	# $1 = 目标 IP；返回 0 表示探测成功
	[ -x "$PROBE_BIN" ] || return 1
	"$PROBE_BIN" -4 -c 1 -t 2 "$1" >/dev/null 2>&1
}

check_probe() {
	PROBE_BIN=''
	if command -v smartwan-probe >/dev/null 2>&1; then
		PROBE_BIN=$(command -v smartwan-probe)
	elif [ -x /usr/sbin/smartwan-probe ]; then
		PROBE_BIN=/usr/sbin/smartwan-probe
	fi

	if [ -z "$PROBE_BIN" ]; then
		fail "5/5 找不到 smartwan-probe（应为 /usr/sbin/smartwan-probe）"
		return
	fi

	if probe_ok 127.0.0.1; then
		pass "5/5 smartwan-probe 探测 127.0.0.1 成功（-4 -c1 -t2）"
		return
	fi

	GW=$(ip route show default 2>/dev/null | awk '/^default/ { print $3; exit }')
	if [ -n "$GW" ] && probe_ok "$GW"; then
		pass "5/5 smartwan-probe 探测默认网关 $GW 成功（回环探测失败，已按网关兜底）"
		return
	fi

	if [ -n "$GW" ]; then
		fail "5/5 smartwan-probe 探测 127.0.0.1 与默认网关 $GW 都失败"
	else
		fail "5/5 smartwan-probe 探测 127.0.0.1 失败，且没有默认网关可兜底"
	fi
}

# ---------------------------------------------------------------------------
# 汇总
# ---------------------------------------------------------------------------
summary() {
	printf '\n===== smartwan 冒烟测试汇总 =====\n'
	printf 'PASS: %s   FAIL: %s   SKIP: %s\n' "$PASS_N" "$FAIL_N" "$SKIP_N"
	if [ "$FAIL_N" -gt 0 ]; then
		printf '失败项：\n'
		while read -r line; do
			[ -n "$line" ] && printf '  - %s\n' "$line"
		done <"$FAIL_LOG" 2>/dev/null || true
		printf '排障：nft list table inet smartwan / ip rule show / ubus call smartwan status / logread -e smartwan\n'
		printf '结果：FAIL\n'
		return 1
	fi
	printf '结果：PASS\n'
	return 0
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
case "${1:-}" in
'')
	;;
--help | -h | help)
	usage
	exit 0
	;;
*)
	printf '未知参数: %s\n' "$1" >&2
	usage >&2
	exit 2
	;;
esac

: >"$FAIL_LOG" 2>/dev/null || FAIL_LOG=/dev/null
# POSIX 写法：0 = 退出时执行（不用 bash 专有信号名 EXIT）
trap cleanup 0
trap 'cleanup; exit 130' 1 2 15

info "smartwan 冒烟测试开始（$(date '+%Y-%m-%d %H:%M:%S')）"
info "可用：$(command -v nft >/dev/null 2>&1 && echo nft) $(command -v ip >/dev/null 2>&1 && echo ip) $(command -v ubus >/dev/null 2>&1 && echo ubus)"
printf '\n'

check_tools
check_nft_table
check_ip_rule
check_ubus_status
check_probe

summary
exit $?
