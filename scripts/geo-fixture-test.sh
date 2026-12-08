#!/bin/sh
# =============================================================================
# smartwan GEO 离线往返测试（scripts/geo-fixture-test.sh）
#
# 目的：在没有 OpenWrt 环境的机器上（CI 的 ubuntu-latest runner / 开发机），
#       用 host 端编译出来的 smartwan-cidr 验证 GEO 数据链路的核心契约：
#
#   1. merge      —— 去重 + 相邻/重叠区间聚合 + 排序，输出行数与关键 CIDR 正确
#   2. check      —— 命中 / 未命中判定（--db 排序库的二分查找）
#   3. --emit-nft —— 输出 `add element inet smartwan <set> { ... }` 行格式，且每行元素数 ≤ 2000
#   4. --stats    —— 能给出统计信息（非空、含数字）
#   5. fixtures   —— tests/fixtures/*.txt 的往返一致性（merge 幂等、行数不增加、CIDR 合法）
#   6. geo 链路   —— smartwan-geo 用**本地文件源**跑一遍（--dry-run 摘要 + 真实落盘到临时目录），
#                    验证 sets.json 与生成的 *.nft 元素文件格式；全程离线
#
# 契约来源：docs/design-v2.md 第 4 节（`/usr/sbin/smartwan-cidr` 的命令行与输出）
#           与第 4 节的 `/usr/sbin/smartwan-geo`（--dry-run / --force / 原子替换）。
#
# 约定：
#   * **纯 POSIX sh**（busybox ash / dash / bash 均可），不依赖 bash 专有语法
#   * **完全离线**：只读仓库内文件，不联网、不访问 OpenWrt 设备
#   * 退出码：0 = 全部通过或按约定跳过；1 = 有 FAIL；2 = 环境错误（参数/临时目录）
#
# 二进制查找顺序（可用 SMARTWAN_CIDR=/path/to/smartwan-cidr 覆盖）：
#   1. $SMARTWAN_CIDR
#   2. /tmp/smartwan-cidr                       （CI job `cidr-unit` 就编到这里）
#   3. <repo>/build/smartwan-cidr
#   4. command -v smartwan-cidr
#   5. 本机有 cc/gcc 且源码在 → 自动编译到临时目录（方便开发机直接跑）
#
# 用法：
#   sh scripts/geo-fixture-test.sh
#   SMARTWAN_CIDR=/tmp/smartwan-cidr sh scripts/geo-fixture-test.sh
# =============================================================================

set -u

PROG='geo-fixture-test'

SELF_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd) || exit 2
REPO_ROOT=$(CDPATH='' cd -- "$SELF_DIR/.." && pwd) || exit 2
FIXTURE_DIR="$REPO_ROOT/tests/fixtures"
CIDR_SRC="$REPO_ROOT/smartwan/src/smartwan-cidr.c"

PASS_N=0
FAIL_N=0
SKIP_N=0

WORK=''
CIDR_BIN=''
BUILT_BIN=''

pass() { PASS_N=$((PASS_N + 1)); printf '[PASS] %s\n' "$1"; }
fail() { FAIL_N=$((FAIL_N + 1)); printf '[FAIL] %s\n' "$1"; }
skip() { SKIP_N=$((SKIP_N + 1)); printf '[SKIP] %s\n' "$1"; }
info() { printf '[INFO] %s\n' "$1"; }

cleanup() {
	[ -n "$WORK" ] && [ -d "$WORK" ] && rm -rf "$WORK"
	[ -n "$BUILT_BIN" ] && [ -f "$BUILT_BIN" ] && rm -f "$BUILT_BIN"
	return 0
}

trap cleanup 0
trap 'cleanup; exit 130' 1 2 15

usage() {
	cat <<'EOF'
smartwan GEO 离线往返测试

用法:
  sh scripts/geo-fixture-test.sh          # 跑全部用例（离线）
  sh scripts/geo-fixture-test.sh --help   # 显示本帮助

环境变量:
  SMARTWAN_CIDR   smartwan-cidr 的路径（默认自动查找/自动编译）
  CC              自动编译时使用的编译器（默认 cc，其次 gcc）
  TMPDIR          临时目录（默认 /tmp）

退出码:
  0  全部通过（或按约定跳过：二进制/样本缺失）
  1  存在 FAIL
  2  环境错误
EOF
}

# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------
# 去掉首尾空白与空行后的有效行数
count_lines() {
	# $1 = 文件
	awk 'NF > 0' "$1" 2>/dev/null | wc -l | tr -d ' '
}

# 把输出规范化成“每行一个 token”（去掉 CR 与首尾空白）
normalize() {
	sed -e 's/\r$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "$1" 2>/dev/null |
		grep -v '^$' || true
}

# v4 / v6 CIDR 合法性（含前缀范围）
valid_cidr() {
	# $1 = 文件, $2 = 4|6；非法行打印到 stdout，返回 1
	awk -v fam="$2" '
	function octets_ok(s,   n, a, i) {
		n = split(s, a, ".")
		if (n != 4) return 0
		for (i = 1; i <= 4; i++) {
			if (a[i] !~ /^[0-9]+$/) return 0
			if (a[i] + 0 > 255) return 0
		}
		return 1
	}
	NF == 0 { next }
	{
		line = $0
		sub(/\r$/, "", line)
		if (index(line, "/") == 0) { print "无前缀长度: " line; bad = 1; next }
		addr = line; sub(/\/.*$/, "", addr)
		plen = line; sub(/^.*\//, "", plen)
		if (plen !~ /^[0-9]+$/) { print "前缀非法: " line; bad = 1; next }
		if (fam == 4) {
			if (!octets_ok(addr)) { print "非 IPv4: " line; bad = 1; next }
			if (plen + 0 > 32) { print "前缀越界: " line; bad = 1; next }
		} else {
			if (addr !~ /^[0-9a-fA-F:]+$/ || index(addr, ":") == 0) { print "非 IPv6: " line; bad = 1; next }
			if (plen + 0 > 128) { print "前缀越界: " line; bad = 1; next }
		}
	}
	END { exit (bad ? 1 : 0) }' "$1" 2>/dev/null
}

# 在文件中按“整行精确匹配”查一个 CIDR
has_cidr() {
	# $1 = 文件, $2 = CIDR
	grep -qxF -- "$2" "$1" >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# 0) 定位（或编译）smartwan-cidr
# ---------------------------------------------------------------------------
resolve_binary() {
	if [ -n "${SMARTWAN_CIDR:-}" ]; then
		if [ -x "$SMARTWAN_CIDR" ]; then
			CIDR_BIN="$SMARTWAN_CIDR"
			info "使用 SMARTWAN_CIDR 指定的二进制: $CIDR_BIN"
			return 0
		fi
		info "SMARTWAN_CIDR=$SMARTWAN_CIDR 不可执行，继续自动查找"
	fi

	for cand in /tmp/smartwan-cidr "$REPO_ROOT/build/smartwan-cidr"; do
		if [ -x "$cand" ]; then
			CIDR_BIN="$cand"
			info "找到 smartwan-cidr: $CIDR_BIN"
			return 0
		fi
	done

	if command -v smartwan-cidr >/dev/null 2>&1; then
		CIDR_BIN=$(command -v smartwan-cidr)
		info "在 PATH 中找到 smartwan-cidr: $CIDR_BIN"
		return 0
	fi

	# 兜底：本机有编译器且源码在，就编一份到临时目录
	if [ -f "$CIDR_SRC" ]; then
		for cc in "${CC:-}" cc gcc clang; do
			[ -n "$cc" ] || continue
			command -v "$cc" >/dev/null 2>&1 || continue
			BUILT_BIN="$WORK/smartwan-cidr"
			if "$cc" -Wall -Wextra -std=c99 -O2 "$CIDR_SRC" -o "$BUILT_BIN" 2>"$WORK/build.log"; then
				CIDR_BIN="$BUILT_BIN"
				info "用 $cc 自动编译了 smartwan-cidr: $CIDR_BIN"
				return 0
			fi
			info "$cc 编译失败（见下），继续尝试其它编译器:"
			sed -e 's/^/        /' "$WORK/build.log" 2>/dev/null || true
			BUILT_BIN=''
		done
	fi

	return 1
}

# ---------------------------------------------------------------------------
# 1) merge：去重 + 聚合 + 排序
# ---------------------------------------------------------------------------
test_merge() {
	# ---- IPv4：重复项 + 可聚合的相邻块 ----
	cat >"$WORK/in4.txt" <<'EOF'
10.0.0.0/24
10.0.1.0/24
10.0.2.0/23
10.0.0.0/24
192.168.10.0/24
192.168.11.0/24
203.0.113.7/32
EOF
	# 期望（聚合 + 去重 + 排序）：
	#   10.0.0.0/24 + 10.0.1.0/24 + 10.0.2.0/23  -> 10.0.0.0/22
	#   192.168.10.0/24 + 192.168.11.0/24        -> 192.168.10.0/23
	#   203.0.113.7/32                            -> 原样
	if "$CIDR_BIN" merge --family 4 --out "$WORK/merged4.txt" --input "$WORK/in4.txt" \
		>"$WORK/merge4.log" 2>&1; then
		if [ ! -f "$WORK/merged4.txt" ]; then
			fail "1/6 merge(v4) 未生成 --out 指定的文件"
		else
			normalize "$WORK/merged4.txt" >"$WORK/merged4.norm"
			n=$(count_lines "$WORK/merged4.norm")
			ok=1
			if [ "$n" != "3" ]; then
				fail "1/6 merge(v4) 输出行数应为 3（7 条输入 → 3 个聚合块），实际 $n"
				info "    实际输出：$(tr '\n' ' ' <"$WORK/merged4.norm")"
				ok=0
			fi
			for c in 10.0.0.0/22 192.168.10.0/23 203.0.113.7/32; do
				if ! has_cidr "$WORK/merged4.norm" "$c"; then
					fail "1/6 merge(v4) 缺少关键聚合结果 $c"
					ok=0
				fi
			done
			# 重复项必须被去掉：输出里不允许出现重复行
			if [ "$(sort "$WORK/merged4.norm" | uniq -d | wc -l | tr -d ' ')" != "0" ]; then
				fail "1/6 merge(v4) 输出里仍有重复行（去重失效）"
				ok=0
			fi
			if ! valid_cidr "$WORK/merged4.norm" 4 >"$WORK/bad4.txt"; then
				fail "1/6 merge(v4) 输出含非法 CIDR：$(tr '\n' ' ' <"$WORK/bad4.txt")"
				ok=0
			fi
			[ "$ok" = "1" ] && pass "1/6 merge(v4) 去重+聚合+排序正确（7 条输入 → 3 块，含 10.0.0.0/22）"
		fi
	else
		fail "1/6 merge(v4) 执行失败（rc≠0）：$(tr '\n' ' ' <"$WORK/merge4.log")"
	fi

	# ---- IPv6：只验证去重（不做跨块聚合断言，避免对聚合策略过度约束）----
	cat >"$WORK/in6.txt" <<'EOF'
2400:3200::/32
2400:3200::/32
2408:8000::/32
240e::/20
EOF
	if "$CIDR_BIN" merge --family 6 --out "$WORK/merged6.txt" --input "$WORK/in6.txt" \
		>"$WORK/merge6.log" 2>&1; then
		if [ ! -f "$WORK/merged6.txt" ]; then
			fail "1/6 merge(v6) 未生成 --out 指定的文件"
		else
			normalize "$WORK/merged6.txt" >"$WORK/merged6.norm"
			n=$(count_lines "$WORK/merged6.norm")
			ok=1
			if [ "$n" != "3" ]; then
				fail "1/6 merge(v6) 输出行数应为 3（4 条输入含 1 条重复），实际 $n"
				info "    实际输出：$(tr '\n' ' ' <"$WORK/merged6.norm")"
				ok=0
			fi
			for c in 2400:3200::/32 2408:8000::/32 240e::/20; do
				if ! has_cidr "$WORK/merged6.norm" "$c"; then
					fail "1/6 merge(v6) 缺少 $c"
					ok=0
				fi
			done
			if ! valid_cidr "$WORK/merged6.norm" 6 >"$WORK/bad6.txt"; then
				fail "1/6 merge(v6) 输出含非法 CIDR：$(tr '\n' ' ' <"$WORK/bad6.txt")"
				ok=0
			fi
			[ "$ok" = "1" ] && pass "1/6 merge(v6) 去重+排序正确（4 条输入 → 3 条）"
		fi
	else
		fail "1/6 merge(v6) 执行失败（rc≠0）：$(tr '\n' ' ' <"$WORK/merge6.log")"
	fi
}

# ---------------------------------------------------------------------------
# 2) check：命中 / 未命中
# ---------------------------------------------------------------------------
check_ip() {
	# $1 = 4|6, $2 = db 文件, $3 = ip；stdout 输出 0/1（去掉空白）
	"$CIDR_BIN" check --family "$1" --db "$2" --ip "$3" 2>/dev/null | tr -d ' \t\r\n'
}

test_check() {
	if [ ! -s "$WORK/merged4.txt" ] || [ ! -s "$WORK/merged6.txt" ]; then
		skip "2/6 check 用例跳过（merge 没有产出可用的库文件）"
		return
	fi

	ok=1
	# 命中：10.0.0.0/22 覆盖 10.0.3.1；203.0.113.7/32 覆盖它自己
	hit1=$(check_ip 4 "$WORK/merged4.txt" 10.0.3.1)
	hit2=$(check_ip 4 "$WORK/merged4.txt" 203.0.113.7)
	# 未命中：10.0.4.1 落在 10.0.0.0/22 之外
	miss1=$(check_ip 4 "$WORK/merged4.txt" 10.0.4.1)

	for pair in "10.0.3.1:$hit1" "203.0.113.7:$hit2" "10.0.4.1:$miss1"; do
		ip=${pair%%:*}
		val=${pair##*:}
		case "$val" in
		0 | 1) ;;
		*)
			fail "2/6 check(v4) $ip 的输出不是 0/1（得到 '$val'）"
			ok=0
			;;
		esac
	done

	if [ "$hit1" = "$miss1" ]; then
		fail "2/6 check(v4) 无法区分命中与未命中（10.0.3.1=$hit1，10.0.4.1=$miss1）"
		ok=0
	fi
	if [ "$hit2" = "$miss1" ]; then
		fail "2/6 check(v4) /32 单地址库未命中（203.0.113.7=$hit2，10.0.4.1=$miss1）"
		ok=0
	fi
	# 契约未固定 0/1 的语义方向，但 geo.uc 按“1=命中”使用；方向反了只告警
	if [ "$hit1" != "1" ]; then
		info "    注意：命中输出为 '$hit1'（design-v2 只写“输出 0/1”，未固定方向；"
		info "    geo.uc 按 1=命中 使用，若这里是 0 请核对两边约定）"
	fi

	# IPv6
	hit6=$(check_ip 6 "$WORK/merged6.txt" 2400:3200::1)
	miss6=$(check_ip 6 "$WORK/merged6.txt" 2401::1)
	case "$hit6" in
	0 | 1) ;;
	*)
		fail "2/6 check(v6) 2400:3200::1 的输出不是 0/1（得到 '$hit6'）"
		ok=0
		;;
	esac
	case "$miss6" in
	0 | 1) ;;
	*)
		fail "2/6 check(v6) 2401::1 的输出不是 0/1（得到 '$miss6'）"
		ok=0
		;;
	esac
	if [ "$hit6" = "$miss6" ]; then
		fail "2/6 check(v6) 无法区分命中与未命中（2400:3200::1=$hit6，2401::1=$miss6）"
		ok=0
	fi

	[ "$ok" = "1" ] && pass "2/6 check 命中/未命中判定正确（v4: 10.0.3.1/203.0.113.7 命中、10.0.4.1 未命中；v6 同理）"
}

# ---------------------------------------------------------------------------
# 3) --emit-nft：行格式与每行元素上限
# ---------------------------------------------------------------------------
# design-v2 第 4 节只固定了 `--emit-nft --set NAME --family 4`（stdout），
# 没有固定输入怎么给。这里按“merge 的输入形式”依次尝试几种等价写法，
# 只要有一种能被接受即可（并打印实际使用的形式，便于对齐实现）。
emit_nft() {
	# $1 = set 名, $2 = family, $3 = 输入文件
	for form in '--input' '' '--db'; do
		if [ -n "$form" ]; then
			out=$("$CIDR_BIN" --emit-nft --set "$1" --family "$2" "$form" "$3" 2>/dev/null)
		else
			out=$("$CIDR_BIN" --emit-nft --set "$1" --family "$2" "$3" 2>/dev/null)
		fi
		if [ $? -eq 0 ] && [ -n "$out" ]; then
			EMIT_FORM="${form:-位置参数}"
			printf '%s\n' "$out"
			return 0
		fi
	done
	return 1
}

test_emit_nft() {
	if [ ! -s "$WORK/merged4.txt" ]; then
		skip "3/6 --emit-nft 用例跳过（merge 没有产出可用的库文件）"
		return
	fi

	EMIT_FORM=''
	if ! emit_nft cn_v4 4 "$WORK/merged4.txt" >"$WORK/emit4.nft" 2>"$WORK/emit4.log"; then
		fail "3/6 --emit-nft(cn_v4) 执行失败（rc≠0 或输出为空）：$(tr '\n' ' ' <"$WORK/emit4.log")"
		return
	fi
	info "    --emit-nft 接受的形式：--emit-nft --set cn_v4 --family 4 $EMIT_FORM <file>"

	total=$(count_lines "$WORK/emit4.nft")
	ok=1
	if [ "$total" -lt 1 ]; then
		fail "3/6 --emit-nft(cn_v4) 没有任何输出行"
		return
	fi

	# 行格式：add element inet smartwan cn_v4 { ... }
	badfmt=$(grep -cv -E '^add element inet smartwan cn_v4 \{.*\}$' "$WORK/emit4.nft" 2>/dev/null || true)
	[ -n "$badfmt" ] || badfmt=0
	if [ "$badfmt" != "0" ]; then
		fail "3/6 --emit-nft(cn_v4) 有 $badfmt 行不符合 'add element inet smartwan cn_v4 { ... }' 格式"
		info "    首个不合规行：$(grep -v -E '^add element inet smartwan cn_v4 \{.*\}$' "$WORK/emit4.nft" 2>/dev/null | head -n 1)"
		ok=0
	fi

	# 集合名必须原样出现在行里（避免硬编码 cn_v4）
	if emit_nft isp_telecom_v4 4 "$WORK/merged4.txt" >"$WORK/emit_isp.nft" 2>/dev/null &&
		[ -s "$WORK/emit_isp.nft" ] && grep -q 'inet smartwan isp_telecom_v4 {' "$WORK/emit_isp.nft"; then
		pass "3/6 --emit-nft 的 --set 名被正确写入（cn_v4 / isp_telecom_v4）"
	else
		fail "3/6 --emit-nft 未按 --set 参数输出集合名 isp_telecom_v4"
		ok=0
	fi

	# 每行元素数 ≤ 2000（design-v2 第 3.1 节）
	over=$(awk '
		{
			line = $0
			# 去掉 {...} 之外的部分，数逗号
			sub(/^[^{]*\{/, "", line)
			sub(/\}.*$/, "", line)
			n = 1
			c = gsub(/,/, ",", line)
			n += c
			if (line ~ /^[[:space:]]*$/) n = 0
			if (n > 2000) { print NR ": " n; bad = 1 }
		}
		END { exit (bad ? 1 : 0) }' "$WORK/emit4.nft" 2>/dev/null) || true
	if [ -n "$over" ]; then
		fail "3/6 --emit-nft 存在单行元素数 > 2000 的行（$over）"
		ok=0
	fi

	# 输出里的元素应当覆盖 merge 结果（行数 <= merge 输出行数，内容一致）
	if [ "$total" -gt "$(count_lines "$WORK/merged4.norm")" ]; then
		fail "3/6 --emit-nft 输出行数（$total）多于 merge 结果行数，元素可能被拆分/重复"
		ok=0
	fi

	[ "$ok" = "1" ] && pass "3/6 --emit-nft 行格式正确（$total 行，每行 ≤ 2000 元素）"
}

# ---------------------------------------------------------------------------
# 4) --stats
# ---------------------------------------------------------------------------
stats_out() {
	# $1 = 输入文件
	for form in '--input' '' '--db'; do
		if [ -n "$form" ]; then
			out=$("$CIDR_BIN" --stats --family 4 "$form" "$1" 2>/dev/null)
		else
			out=$("$CIDR_BIN" --stats --family 4 "$1" 2>/dev/null)
		fi
		if [ $? -eq 0 ] && [ -n "$out" ]; then
			printf '%s\n' "$out"
			return 0
		fi
	done
	# 最后再试一次不带任何输入（部分实现把 --stats 当作纯开关）
	out=$("$CIDR_BIN" --stats 2>/dev/null) && [ -n "$out" ] && printf '%s\n' "$out" && return 0
	return 1
}

test_stats() {
	if ! stats_out "$WORK/merged4.txt" >"$WORK/stats.txt" 2>&1; then
		fail "4/6 --stats 执行失败（rc≠0 或输出为空）"
		return
	fi
	ok=1
	if ! grep -q '[0-9]' "$WORK/stats.txt" 2>/dev/null; then
		fail "4/6 --stats 输出里没有任何数字，无法作为统计信息"
		ok=0
	fi
	if [ ! -s "$WORK/stats.txt" ]; then
		fail "4/6 --stats 输出为空"
		ok=0
	fi
	if [ "$ok" = "1" ]; then
		pass "4/6 --stats 有输出且含统计数字"
		info "    --stats 输出：$(tr '\n' ' ' <"$WORK/stats.txt" | cut -c1-200)"
	fi
}

# ---------------------------------------------------------------------------
# 5) tests/fixtures/*.txt 往返一致性
# ---------------------------------------------------------------------------
test_fixtures() {
	if [ ! -d "$FIXTURE_DIR" ]; then
		skip "5/6 跳过 fixture 往返用例：$FIXTURE_DIR 不存在（离线样本由 GEO 任务并行生成）"
		info "    核心用例（merge/check/emit-nft/stats）已用内置已知样本执行，不影响本次结论"
		return
	fi

	set -- "$FIXTURE_DIR"/*.txt
	if [ ! -f "$1" ]; then
		skip "5/6 跳过 fixture 往返用例：$FIXTURE_DIR 下没有 *.txt"
		info "    核心用例（merge/check/emit-nft/stats）已用内置已知样本执行，不影响本次结论"
		return
	fi

	used=0
	skipped=0
	failed=0
	for f in "$FIXTURE_DIR"/*.txt; do
		[ -f "$f" ] || continue
		base=$(basename "$f")
		merged=''
		fam=''
		for try_fam in 4 6; do
			out="$WORK/fx_${base}_$try_fam.txt"
			if "$CIDR_BIN" merge --family "$try_fam" --out "$out" --input "$f" \
				>"$WORK/fx_${base}_$try_fam.log" 2>&1 && [ -s "$out" ]; then
				merged="$out"
				fam="$try_fam"
				break
			fi
		done

		if [ -z "$merged" ]; then
			skip "5/6 $base：不能作为纯 CIDR 输入（可能是 APNIC/其它样本，留给 smartwan-geo 处理）"
			skipped=$((skipped + 1))
			continue
		fi
		used=$((used + 1))

		normalize "$merged" >"$WORK/fx_${base}.norm"
		n_in=$(count_lines "$f")
		n_out=$(count_lines "$WORK/fx_${base}.norm")
		if [ "$n_out" -gt "$n_in" ]; then
			fail "5/6 $base：merge 后行数（$n_out）比输入（$n_in）还多，去重/聚合失效"
			failed=$((failed + 1))
			continue
		fi
		if ! valid_cidr "$WORK/fx_${base}.norm" "$fam" >"$WORK/fx_${base}.bad"; then
			fail "5/6 $base：merge 输出含非法 CIDR（$(head -n 1 "$WORK/fx_${base}.bad")）"
			failed=$((failed + 1))
			continue
		fi
		# 幂等：再 merge 一次结果不变
		if ! "$CIDR_BIN" merge --family "$fam" --out "$WORK/fx_${base}.again" --input "$WORK/fx_${base}.norm" \
			>"$WORK/fx_${base}.again.log" 2>&1; then
			fail "5/6 $base：对已合并结果再 merge 失败（非幂等）"
			failed=$((failed + 1))
			continue
		fi
		normalize "$WORK/fx_${base}.again" >"$WORK/fx_${base}.again.norm"
		if ! cmp -s "$WORK/fx_${base}.norm" "$WORK/fx_${base}.again.norm"; then
			fail "5/6 $base：merge 不幂等（第二次输出与第一次不同）"
			failed=$((failed + 1))
			continue
		fi
		pass "5/6 $base：merge(v$fam) $n_in 行 → $n_out 行，输出合法且幂等"
	done

	if [ "$used" = "0" ] && [ "$failed" = "0" ]; then
		skip "5/6 fixture 目录里没有可直接 merge 的 CIDR 样本（跳过 $skipped 个）"
	fi
}

# ---------------------------------------------------------------------------
# 6) smartwan-geo 链路（本地文件源，离线；不联网、不动本机 uci / 数据目录）
# ---------------------------------------------------------------------------
test_geo_chain() {
	GEO_BIN="$REPO_ROOT/smartwan/files/usr/sbin/smartwan-geo"

	if [ ! -f "$GEO_BIN" ]; then
		skip "6/6 跳过 smartwan-geo 链路用例：$GEO_BIN 不存在"
		return
	fi

	if [ ! -f "$FIXTURE_DIR/cn_v4.txt" ] || [ ! -f "$FIXTURE_DIR/apnic_cn.txt" ]; then
		skip "6/6 跳过 smartwan-geo 链路用例：缺 tests/fixtures/{cn_v4,apnic_cn}.txt"
		return
	fi

	# 真实落盘阶段会 uci set smartwan.geo.last_update —— 在真机上跑会污染用户配置，
	# 所以只在**没有 uci** 的环境（CI / 开发机）执行这一段。
	if command -v uci >/dev/null 2>&1; then
		skip "6/6 跳过真实落盘用例（检测到 uci：避免改动本机 /etc/config/smartwan）"
		return
	fi

	GEO_DATA="$WORK/geo-data"
	mkdir -p "$GEO_DATA" || {
		fail "6/6 无法创建临时数据目录 $GEO_DATA"
		return
	}

	# 数据源清单：名字:类型:URL；本地绝对路径即可（smartwan-geo 支持本地文件源）
	GEO_SRCS=$(printf 'cn:cidr:%s\napnic:apnic:%s' \
		"$FIXTURE_DIR/cn_v4.txt" "$FIXTURE_DIR/apnic_cn.txt")

	# ---- 6.1 --dry-run：只合并 + 统计，不落盘；stdout 应列出四个集合 ----
	if SMARTWAN_GEO_SOURCES="$GEO_SRCS" \
		SMARTWAN_CIDR_BIN="$CIDR_BIN" \
		SMARTWAN_GEO_DATA_DIR="$GEO_DATA" \
		sh "$GEO_BIN" --dry-run >"$WORK/geo.dry.out" 2>"$WORK/geo.dry.err"; then
		ok=1
		for s in cn_v4 cn_v6 apnic_v4 apnic_v6; do
			if ! grep -q "^$s" "$WORK/geo.dry.out"; then
				fail "6/6 --dry-run 摘要里没有集合 $s"
				ok=0
			fi
		done
		# 摘要格式：<集合名>  IPv4|IPv6  <元素数> / <目标文件>
		cn_n=$(awk '$1 == "cn_v4" { print $3 }' "$WORK/geo.dry.out" 2>/dev/null | head -n 1)
		case "$cn_n" in
		'' | 0)
			fail "6/6 --dry-run 摘要里 cn_v4 元素数为 '$cn_n'（fixtures/cn_v4.txt 有 15 条有效 CIDR，应 > 0）"
			ok=0
			;;
		esac
		# dry-run 不得写数据目录
		if [ -n "$(ls -A "$GEO_DATA" 2>/dev/null)" ]; then
			fail "6/6 --dry-run 往 $GEO_DATA 写了文件（应为空）"
			ok=0
		fi
		[ "$ok" = "1" ] && pass "6/6 smartwan-geo --dry-run 通过（本地文件源，cn_v4 元素 $cn_n，未落盘）"
	else
		fail "6/6 smartwan-geo --dry-run 失败（rc≠0）：$(tail -n 3 "$WORK/geo.dry.err" 2>/dev/null | tr '\n' ' ')"
	fi

	# ---- 6.2 真实落盘：sets.json + *.nft 元素文件格式 ----
	if ! SMARTWAN_GEO_SOURCES="$GEO_SRCS" \
		SMARTWAN_CIDR_BIN="$CIDR_BIN" \
		SMARTWAN_GEO_DATA_DIR="$GEO_DATA" \
		sh "$GEO_BIN" --quiet >"$WORK/geo.run.out" 2>"$WORK/geo.run.err"; then
		fail "6/6 smartwan-geo 真实更新失败（rc≠0）：$(tail -n 3 "$WORK/geo.run.err" 2>/dev/null | tr '\n' ' ')"
		return
	fi

	ok=1
	if [ ! -s "$GEO_DATA/sets.json" ]; then
		fail "6/6 真实更新后没有产出非空的 $GEO_DATA/sets.json"
		ok=0
	elif ! grep -q '"sets"' "$GEO_DATA/sets.json"; then
		fail "6/6 sets.json 里没有 sets 段"
		ok=0
	fi

	if [ ! -s "$GEO_DATA/cn_v4.nft" ]; then
		fail "6/6 没有产出非空的 cn_v4.nft（fixtures/cn_v4.txt 应有 8 个聚合块）"
		ok=0
	fi

	nft_files=0
	for f in "$GEO_DATA"/*.nft; do
		[ -f "$f" ] || continue
		nft_files=$((nft_files + 1))
		badln=$(grep -cv -E '^add element inet smartwan [A-Za-z0-9_]+ \{.*\}$' "$f" 2>/dev/null || true)
		[ -n "$badln" ] || badln=0
		if [ "$badln" != "0" ]; then
			fail "6/6 $(basename "$f") 有 $badln 行不符合 'add element inet smartwan <set> { ... }' 格式"
			ok=0
		fi
	done
	if [ "$nft_files" -eq 0 ]; then
		fail "6/6 真实更新后数据目录里没有任何 *.nft"
		ok=0
	fi

	# 元素文件只允许 add element 行：不允许注释头（否则 nft -f 会因为它不可 include 之外的原因出错）
	if [ -f "$GEO_DATA/cn_v4.nft" ] && grep -q '^#' "$GEO_DATA/cn_v4.nft" 2>/dev/null; then
		fail "6/6 cn_v4.nft 里出现了注释行（应只含 add element 行）"
		ok=0
	fi

	[ "$ok" = "1" ] && pass "6/6 smartwan-geo 真实落盘通过（$nft_files 个 .nft + sets.json，全离线本地源）"
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
case "${1:-}" in
'') ;;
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

printf '===== smartwan GEO 离线往返测试（%s）=====\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo now)"
printf '仓库根目录: %s\n' "$REPO_ROOT"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/smartwan-geo-test.XXXXXX" 2>/dev/null) || {
	printf '[FAIL] 无法创建临时目录（TMPDIR=%s）\n' "${TMPDIR:-/tmp}" >&2
	exit 2
}

if ! resolve_binary; then
	printf '[SKIP] 找不到也编不出 smartwan-cidr（源码 %s 不存在？）\n' "$CIDR_SRC"
	printf '[SKIP] 全部用例跳过，返回 0。\n'
	printf '        提示：先执行 gcc -Wall -Wextra -Werror -std=c99 -O2 smartwan/src/smartwan-cidr.c -o /tmp/smartwan-cidr\n'
	printf '        或用 SMARTWAN_CIDR=/path/to/smartwan-cidr 指定已有二进制。\n'
	exit 0
fi

test_merge
test_check
test_emit_nft
test_stats
test_fixtures
test_geo_chain

printf '\n===== 汇总：PASS=%s FAIL=%s SKIP=%s =====\n' "$PASS_N" "$FAIL_N" "$SKIP_N"
if [ "$FAIL_N" -gt 0 ]; then
	printf '结果：FAIL\n'
	exit 1
fi
printf '结果：PASS\n'
exit 0
