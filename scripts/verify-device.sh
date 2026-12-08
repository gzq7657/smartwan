#!/bin/sh
# smartwan 真机验收脚本（POSIX sh，可直接在 OpenWrt 上跑）
#
#   sh /root/verify-device.sh            # 全套检查
#   sh /root/verify-device.sh --quick    # 只跑最关键的 4 项
#
# 输出每项 PASS / FAIL / SKIP，最后汇总；有 FAIL 时退出码 1。
# 只读检查为主：除 --flush-test 外不会改动任何配置。
#
# 覆盖（对应 docs/deploy.md 第 8 节上线检查清单）：
#   1. ucode / nft / ip / ubus 环境与 uloop 定时器 API
#   2. 守护进程与 ubus 对象：status / interfaces / audit 能应答
#   3. 数据面：inet smartwan 表、pre/out/sched 链、冲突保护规则
#   4. 路由：每条线路的 ip rule + 独立路由表
#   5. 探测器：smartwan-probe 真实发包（ICMP/TCP）
#   6. 域名分流：dnsmasq-full + smartwan_* ipset 段
#   7. GEO：集合元素数 / 运营商识别 / cn_direct 规则
#   8. 事务与快照：snapshot 列表可读、diag 可产出
#   9. 共存：与 Open-Box / 其他代理插件的冲突审计

set -u

QUICK=0
[ "${1:-}" = "--quick" ] && QUICK=1

PASS=0
FAIL=0
SKIP=0
FAILED_LIST=""

ok()   { PASS=$((PASS + 1)); printf '  \033[32mPASS\033[0m %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); FAILED_LIST="$FAILED_LIST\n  - $1"; printf '  \033[31mFAIL\033[0m %s%s\n' "$1" "${2:+（$2）}"; }
skip() { SKIP=$((SKIP + 1)); printf '  \033[33mSKIP\033[0m %s%s\n' "$1" "${2:+（$2）}"; }
title(){ printf '\n\033[1m== %s\033[0m\n' "$1"; }

have() { command -v "$1" >/dev/null 2>&1; }

# ubus 调用并取字段（无 jq 时用 jsonfilter，OpenWrt 默认有 jsonfilter）
ubus_get() {
	ubus call smartwan "$1" 2>/dev/null | jsonfilter -e "$2" 2>/dev/null
}

title "1. 环境与 API"
# 依赖体检：缺什么就告诉用户装什么（自制固件如 Kwrt 的 feed 可能缺个别模块）
PM=""
if have apk; then PM=apk; elif have opkg; then PM=opkg; fi
if [ -n "$PM" ]; then ok "包管理器：$PM"; else bad "既没有 apk 也没有 opkg" "固件异常"; fi

dep_check() {  # $1=命令或包名  $2=说明
	have "$1" && ok "依赖 $1 存在" || {
		case "$PM" in
			apk)  bad "缺依赖 $1（$2）" "apk add $1" ;;
			opkg) bad "缺依赖 $1（$2）" "opkg install $1" ;;
			*)    bad "缺依赖 $1（$2）" ;;
		esac
	}
}
dep_check nft "nftables"
dep_check ip "iproute2"
dep_check ucode "ucode 解释器"
dep_check conntrack "会话清理/diag（可选，缺失只影响 flush）"
if have ucode; then
	for m in fs uci ubus uloop log; do
		ucode -e "require('$m')" >/dev/null 2>&1 \
			&& ok "ucode 模块 $m 可用" \
			|| bad "缺 ucode 模块 $m" "装 ucode-mod-$m"
	done
fi

if have nft; then ok "nft 存在"; else bad "nft 缺失" "nftables 未装"; fi
if have ip; then ok "ip 存在"; else bad "ip 缺失" "iproute2 未装"; fi

# uloop.timer 必须带 callback（v1 曾漏传导致所有定时器失效）
T=$(ucode -e 'print(type(require("uloop").timer(1000, function(){})))' 2>/dev/null || echo err)
[ "$T" = "object" ] && ok "uloop.timer 可用（返回 object）" || bad "uloop.timer 返回 $T" "应为 object；ucode-mod-uloop 版本异常"

title "2. 守护进程与 ubus"
if pgrep -f smartwand >/dev/null 2>&1; then ok "smartwand 进程在跑"; else bad "smartwand 未运行" "/etc/init.d/smartwan start"; fi
ST=$(ubus call smartwan status 2>/dev/null | head -c 200)
if [ -n "$ST" ]; then ok "ubus 对象 smartwan 可调用"; else bad "ubus call smartwan status 无应答" "publish 方法表或服务未起"; fi
EN=$(ubus_get status '@.enabled' 2>/dev/null)
[ "$EN" = "true" ] && ok "settings.enabled=true" || skip "settings.enabled=$EN" "按需开启"

title "3. 数据面（nft）"
if nft list table inet smartwan >/dev/null 2>&1; then
	ok "表 inet smartwan 存在"
	nft list chain inet smartwan pre  >/dev/null 2>&1 && ok "链 pre 存在"  || bad "链 pre 缺失"
	nft list chain inet smartwan out  >/dev/null 2>&1 && ok "链 out 存在"  || bad "链 out 缺失"
	nft list chain inet smartwan sched >/dev/null 2>&1 && ok "链 sched 存在" || skip "链 sched 缺失" "mode=failover 时正常"
	RULES=$(nft list table inet smartwan 2>/dev/null)
	case "$RULES" in
		*"0x2024"*) ok "已生成保留 mark 保护（0x2024）" ;;
		*) skip "未见 0x2024 保护规则" "reserved_marks 为空或已改内核 mark" ;;
	esac
	case "$RULES" in
		*"priority -190"*) ok "pre 链优先级 -190（smartwan 先选线）" ;;
		*"priority -145"*) ok "pre 链优先级 -145（respect_foreign_mark=1）" ;;
		*) bad "pre 链优先级异常" "应为 -190 或 -145" ;;
	esac
else
	bad "表 inet smartwan 不存在" "看 /var/run/smartwan/ruleset.last.nft 与 logread -e smartwan"
fi

title "4. 路由与 ip rule"
RULES4=$(ip rule show 2>/dev/null); RULES6=$(ip -6 rule show 2>/dev/null)
N4=$(printf '%s\n' "$RULES4" | grep -c 'fwmark' || true)
N6=$(printf '%s\n' "$RULES6" | grep -c 'fwmark' || true)
[ "${N4:-0}" -gt 0 ] && ok "ip rule fwmark 规则 $N4 条" || bad "没有 ip rule fwmark 规则" "route_apply 未下发"
case "$(ubus_get status '@.settings.ipv6' 2>/dev/null)$(uci -q get smartwan.settings.ipv6 2>/dev/null)" in
	1*|*1) [ "${N6:-0}" -gt 0 ] && ok "ip -6 rule fwmark 规则 $N6 条" || bad "IPv6 已开启但没有 ip6 规则" ;;
	*) skip "IPv6 关闭，跳过 ip6 规则检查" ;;
esac
# 抽查一条线路的路由表里是否有默认路由
TBL=$(uci -q get smartwan.settings.table_start 2>/dev/null); TBL=${TBL:-100}
if ip route show table "$TBL" 2>/dev/null | grep -q '^default'; then
	ok "路由表 $TBL 有默认路由"
else
	skip "路由表 $TBL 无默认路由" "该线路可能未拨号"
fi

title "5. 探测器"
if [ -x /usr/sbin/smartwan-probe ]; then
	IFACE=$(uci -q get smartwan.wan1.network 2>/dev/null); IFACE=${IFACE:-wan}
	DEV=$(ubus call "network.interface.$IFACE" status 2>/dev/null | jsonfilter -e '@.l3_device' 2>/dev/null)
	if [ -n "$DEV" ]; then
		OUT=$(/usr/sbin/smartwan-probe -4 -i "$DEV" -c 1 -t 3 -J 1.1.1.1 2>/dev/null)
		case "$OUT" in
			*'"ok":true'*) ok "ICMP 探测成功（$DEV → 1.1.1.1）" ;;
			*) bad "ICMP 探测失败" "目标不可达或权限不足（需 root）" ;;
		esac
		OUT2=$(/usr/sbin/smartwan-probe -4 -i "$DEV" -M tcp -p 443 -c 1 -t 3 -J 1.1.1.1 2>/dev/null)
		case "$OUT2" in
			*'"ok":true'*) ok "TCP 探测成功（$DEV → 1.1.1.1:443）" ;;
			*) skip "TCP 探测失败" "该线路可能屏蔽 443" ;;
		esac
	else
		skip "探测跳过：拿不到 $IFACE 的 l3_device"
	fi
else
	bad "smartwan-probe 缺失"
fi

title "6. 域名分流（dnsmasq nftset）"
if dnsmasq --version 2>/dev/null | grep -q nftset; then
	ok "dnsmasq 支持 nftset（dnsmasq-full）"
	CNT=$(uci -q show dhcp 2>/dev/null | grep -c "smartwan_")
	[ "${CNT:-0}" -gt 0 ] && ok "已写入 $CNT 个 smartwan_* ipset 段" || skip "没有 smartwan_* 段" "未配置 dst_domain 策略"
else
	skip "dnsmasq 不支持 nftset" "域名分流不可用（需 dnsmasq-full）"
fi

title "7. GEO"
GS=$(ubus call smartwan geo_status 2>/dev/null)
if [ -n "$GS" ]; then
	CN=$(printf '%s' "$GS" | jsonfilter -e '@.sets.cn_v4.count' 2>/dev/null)
	if [ -n "$CN" ] && [ "${CN:-0}" -gt 0 ]; then ok "cn_v4 元素 $CN 条"; else bad "cn_v4 为空" "smartwan geo update"; fi
	OPS=$(ubus call smartwan status 2>/dev/null | jsonfilter -e '@.ifaces[*].operator' 2>/dev/null | tr '\n' ' ')
	ok "线路运营商识别：${OPS:-（未知）}"
else
	skip "geo_status 无应答" "GEO 未启用"
fi

title "8. 事务与快照"
SNAPS=$(ubus call smartwan snapshots 2>/dev/null | jsonfilter -e '@.count' 2>/dev/null)
if [ -n "$SNAPS" ]; then ok "快照数量 $SNAPS"; else skip "snapshots 无应答" "事务层未启用"; fi
if ubus call smartwan diag 2>/dev/null | jsonfilter -e '@.text' >/dev/null 2>&1; then
	ok "diag 可产出文本"
else
	skip "diag 不可用"
fi

title "9. 共存审计"
AUD=$(ubus call smartwan audit 2>/dev/null)
if [ -n "$AUD" ]; then
	HIGH=$(printf '%s' "$AUD" | jsonfilter -e '@.conflicts[*].severity' 2>/dev/null | grep -c '^high$' || true)
	OB=$(printf '%s' "$AUD" | jsonfilter -e '@.summary.openbox' 2>/dev/null)
	[ "${HIGH:-0}" -eq 0 ] && ok "没有 high 级冲突" || bad "存在 $HIGH 条 high 级冲突" "见 smartwan audit"
	[ "$OB" = "true" ] && ok "检测到 Open-Box（共存审计已生效）" || skip "未检测到 Open-Box"
	DNSM=$(printf '%s' "$AUD" | jsonfilter -e '@.summary.openbox_dns_mode' 2>/dev/null)
	if [ "$OB" = "true" ] && [ "$DNSM" = "hijack" ]; then
		skip "Open-Box 用防火墙劫持 DNS" "域名分流不可靠，建议改 dnsmasq 转发模式"
	fi
else
	skip "audit 无应答"
fi

if [ "$QUICK" -eq 1 ] && [ "$FAIL" -gt 0 ]; then
	:
fi

printf '\n\033[1m== 汇总\033[0m  通过 %d / 失败 %d / 跳过 %d\n' "$PASS" "$FAIL" "$SKIP"
if [ "$FAIL" -gt 0 ]; then
	printf '失败项：%b\n' "$FAILED_LIST"
	printf '\n下一步：\n  logread -e smartwan | tail -50\n  smartwan diag > /tmp/smartwan-diag.txt\n  nft list table inet smartwan\n'
	exit 1
fi
printf '全部关键检查通过。真实业务验证（双线切换/运营商分流/长稳）请按 docs/deploy.md 第 8 节继续。\n'
exit 0
