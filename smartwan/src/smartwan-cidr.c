/*
 * -----------------------------------------------------------------------------
 * smartwan —— GEO CIDR 数据集工具（smartwan-cidr.c）
 * -----------------------------------------------------------------------------
 * 用途：
 *   GEO 引擎（运营商识别 / 国内直连分流）的离线数据工具，也是本插件的
 *   “数据面之外唯一需要编译的 GEO 组件”。只依赖 libc + POSIX，不引用任何
 *   OpenWrt / libubox 头文件，可在 OpenWrt（musl）与 CI 的 Linux host 上直接
 *   `gcc -Wall -Wextra -std=c99 -O2` 编译。
 *
 *   它把多份 CIDR 文本（纯 CIDR 列表、APNIC delegated stats 的转换产物、以及
 *   本工具自己生成的 /usr/share/smartwan/data/ 下的 .nft 元素文件）做
 *   解析 → 去重 → 连续/重叠区间聚合 → 排序，然后输出为
 *   (a) 规范化 CIDR 列表，或 (b) nft `add element` 元素文件。
 *
 * 子命令（契约见 docs/design-v2.md 第 4 节）：
 *   merge    --family 4|6 [--out FILE] [--input FILE]... [--allow-empty] [--strict]
 *            合并成“已排序、无重叠、无相邻”的 CIDR 列表。
 *            不给 --input 时读 stdin；--out 缺省（或 "-"）写 stdout。
 *   check    --ip X --db FILE [--family 4|6]
 *            在聚合后的库里二分查找：命中输出 1，未命中输出 0（两者退出码均为 0）。
 *            --db 可直接指向 .nft 元素文件（`{ ... }` 内的元素会被正确解析）。
 *   emit-nft --set NAME --family 4|6 [--input FILE]... [--out FILE]
 *            [--max-per-line N] [--allow-empty]
 *            生成 /usr/share/smartwan/data/<set>.nft，内容只有元素行（无注释头，
 *            与 design-v2 3.1 的固定格式一致）：
 *              add element inet smartwan <NAME> { 1.0.1.0/24, 1.0.2.0/23, ... }
 *            每行最多 2000 个元素。
 *   stats    [--family 4|6] [--input FILE]...
 *            输出可机读的统计行（行数 / 合法 / 其他地址族 / 非法 / 区间 / 前缀 / 地址数）。
 *   match    --ip X --db FILE --db FILE...      （扩展，供 geo.uc 一次查多个库）
 *            输出第一个命中的 --db 序号（从 0 起），都不命中输出 -1。
 *
 * 退出码：0 = 成功；1 = 执行中出错（文件不可读/不可写、零条有效记录，或加了
 *         --strict 且存在被跳过的非法条目）；2 = 参数错误。
 *         被跳过的非法输入只记 stderr 并计数，默认**不**改变退出码（GEO 数据源
 *         里偶尔混入垃圾行不应让整次更新失败）。
 *
 * 地址表示（硬性要求）：
 *   v4 用 uint32 —— 存放在 128 位区间结构的低 64 位（hi 恒 0）；
 *   v6 用两个 uint64（hi / lo）。区间一律用闭区间 [start, end] 表示，
 *   聚合/排序/二分查找都在该表示上进行。
 *
 * 依赖：libc（stdio/stdlib/string/stdint/ctype/errno）与 POSIX（fgetc/fwrite）。
 * -----------------------------------------------------------------------------
 */

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SWC_PROG             "smartwan-cidr"

#define SWC_MAX_INPUTS       256
#define SWC_MAX_DBS          32
#define SWC_DEFAULT_PER_LINE 2000L
#define SWC_MAX_PER_LINE     2000L          /* 契约：每行最多 2000 个元素 */
#define SWC_TOKEN_MAX        96
#define SWC_V6_TEXT_MAX      64
#define SWC_EMIT_BUF         (128 * 1024)   /* 2000 * ~50 字节 + 余量 */
#define SWC_BAD_REPORT_MAX   20UL           /* stderr 最多逐条打印这么多非法项 */

#define SWC_EXIT_OK     0
#define SWC_EXIT_ERR    1
#define SWC_EXIT_USAGE  2

/* ------------------------------------------------------------------ 类型 */

/* 闭区间 [s, e]；v4 只用低 64 位（s_hi = e_hi = 0）。 */
typedef struct {
	uint64_t s_hi;
	uint64_t s_lo;
	uint64_t e_hi;
	uint64_t e_lo;
} swc_range_t;

typedef struct {
	swc_range_t *v;
	size_t n;
	size_t cap;
} swc_ranges_t;

typedef struct {
	unsigned long lines;    /* 物理行数 */
	unsigned long empty;    /* 空行数 */
	unsigned long valid;    /* 采纳的条目数 */
	unsigned long filtered; /* 合法但属于另一个地址族（按 --family 过滤） */
	unsigned long invalid;  /* 解析失败被跳过的条目数 */
	unsigned long comments; /* 注释行 */
	unsigned long reported; /* 已逐条打印的非法项数 */
} swc_stats_t;

typedef struct {
	const char *out;
	const char *set;
	const char *dbs[SWC_MAX_DBS];
	int n_dbs;
	const char *ip;
	const char *inputs[SWC_MAX_INPUTS];
	int n_inputs;
	int family;        /* 0 = 自动识别 */
	int strict;
	int allow_empty;
	long per_line;
} swc_opts_t;

/* 聚合后的一段区间被拆成若干 2 的幂次块，回调逐个报告。 */
typedef void (*swc_block_fn)(void *ctx, int fam, uint64_t hi, uint64_t lo, int bits);

/* ------------------------------------------------------------------ 基础比较 */

static int swc_ip_cmp(uint64_t ahi, uint64_t alo, uint64_t bhi, uint64_t blo)
{
	if (ahi != bhi)
		return (ahi < bhi) ? -1 : 1;

	if (alo != blo)
		return (alo < blo) ? -1 : 1;

	return 0;
}

static int swc_ctz64(uint64_t v)
{
	int n = 0;

	while ((v & 1ULL) == 0) {
		v >>= 1;
		n++;
	}

	return n;
}

static int swc_hexval(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';

	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;

	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;

	return -1;
}

/* 地址末尾连续 0 位的个数（0..128）；全 0 返回 128。 */
static int swc_ip6_ctz(uint64_t hi, uint64_t lo)
{
	if (lo != 0)
		return swc_ctz64(lo);

	if (hi != 0)
		return 64 + swc_ctz64(hi);

	return 128;
}

/* 把地址的“低位 bits 位”置 1（bits == 0 时不动）。 */
static void swc_ip6_or_mask(uint64_t *hi, uint64_t *lo, int bits)
{
	if (bits <= 0)
		return;

	if (bits >= 64) {
		*lo = ~0ULL;
		*hi |= (bits >= 128) ? ~0ULL : (((1ULL << (bits - 64)) - 1ULL));
	}
	else {
		*lo |= (1ULL << bits) - 1ULL;
	}
}

/* 地址 += 2^bits（调用者保证低 bits 位为 0）。 */
static void swc_ip6_add_pow2(uint64_t *hi, uint64_t *lo, int bits)
{
	if (bits <= 0) {
		if (*lo == ~0ULL) {
			*lo = 0;
			*hi += 1ULL;
		}
		else {
			*lo += 1ULL;
		}

		return;
	}

	if (bits < 64) {
		uint64_t add = 1ULL << bits;
		uint64_t nlo = *lo + add;

		if (nlo < *lo)
			*hi += 1ULL;

		*lo = nlo;
	}
	else if (bits < 128) {
		*hi += 1ULL << (bits - 64);
		*lo = 0;
	}
	else {
		*hi = ~0ULL;
		*lo = ~0ULL;
	}
}

/* ------------------------------------------------------------------ 输出格式化 */

/*
 * bits = 主机位数（0..32），prefix = 32 - bits。
 * 一律带前缀输出（含 /32 与 /0）：便于下游按行做 CIDR 校验，nft 也接受。
 */
static void swc_fmt_v4(char *dst, size_t dstlen, uint32_t a, int bits)
{
	unsigned o1 = (unsigned)((a >> 24) & 0xffu);
	unsigned o2 = (unsigned)((a >> 16) & 0xffu);
	unsigned o3 = (unsigned)((a >> 8) & 0xffu);
	unsigned o4 = (unsigned)(a & 0xffu);

	snprintf(dst, dstlen, "%u.%u.%u.%u/%d", o1, o2, o3, o4, 32 - bits);
}

/* RFC 5952 风格的压缩形式（nft / inet_pton 都接受）。 */
static void swc_fmt_v6(char *dst, size_t dstlen, uint64_t hi, uint64_t lo)
{
	unsigned g[8];
	int best = -1;
	int bestlen = 0;
	int i;
	char tmp[SWC_V6_TEXT_MAX];
	size_t pos = 0;

	for (i = 0; i < 8; i++) {
		int shift = 48 - 16 * (i % 4);
		uint64_t word = (i < 4) ? hi : lo;

		g[i] = (unsigned)((word >> shift) & 0xffffULL);
	}

	/* 找最长的一段连续 0 组（至少 2 组才压缩） */
	for (i = 0; i < 8;) {
		if (g[i] == 0) {
			int j = i;

			while (j < 8 && g[j] == 0)
				j++;

			if (j - i > bestlen) {
				bestlen = j - i;
				best = i;
			}

			i = j;
		}
		else {
			i++;
		}
	}

	if (bestlen < 2)
		best = -1;

	for (i = 0; i < 8; i++) {
		char one[16];
		int n;

		if (best >= 0 && i >= best && i < best + bestlen) {
			if (i == best && pos + 2 < sizeof tmp) {
				tmp[pos] = ':';
				tmp[pos + 1] = ':';
				pos += 2;
			}

			continue;
		}

		if (pos > 0 && tmp[pos - 1] != ':' && pos + 1 < sizeof tmp)
			tmp[pos++] = ':';

		n = snprintf(one, sizeof one, "%x", g[i]);

		if (n < 0)
			n = 0;

		if (pos + (size_t)n + 1 > sizeof tmp)
			break;

		memcpy(tmp + pos, one, (size_t)n);
		pos += (size_t)n;
	}

	tmp[pos] = '\0';

	if (pos == 0)
		snprintf(tmp, sizeof tmp, "::");

	snprintf(dst, dstlen, "%s", tmp);
}

static void swc_fmt_v6_cidr(char *dst, size_t dstlen, uint64_t hi, uint64_t lo, int bits)
{
	char addr[SWC_V6_TEXT_MAX];

	swc_fmt_v6(addr, sizeof addr, hi, lo);
	snprintf(dst, dstlen, "%s/%d", addr, 128 - bits);
}

/* ------------------------------------------------------------------ 解析 */

static int swc_parse_v4(const char *s, size_t len, uint32_t *out)
{
	uint32_t v = 0;
	size_t i = 0;
	int part;

	for (part = 0; part < 4; part++) {
		uint32_t o = 0;
		int digits = 0;

		while (i < len && s[i] >= '0' && s[i] <= '9') {
			/* 前导零（010.0.0.1）直接判非法 */
			if (digits > 0 && o == 0)
				return -1;

			o = o * 10 + (uint32_t)(s[i] - '0');

			if (o > 255)
				return -1;

			digits++;
			i++;
		}

		if (digits == 0)
			return -1;

		v = (v << 8) | o;

		if (part < 3) {
			if (i >= len || s[i] != '.')
				return -1;

			i++;
		}
	}

	if (i != len)
		return -1;

	*out = v;
	return 0;
}

/* 解析 "::" 的一侧；allow_v4 表示末组允许内嵌 IPv4（如 ::ffff:1.2.3.4）。 */
static int swc_parse_groups(const char *s, uint16_t *out, int outmax, int allow_v4)
{
	int n = 0;
	const char *p = s;

	if (*p == '\0')
		return 0;

	for (;;) {
		const char *q = strchr(p, ':');
		size_t glen = q ? (size_t)(q - p) : strlen(p);
		size_t k;

		if (glen == 0)
			return -1;      /* 空组："" / ":::" / 末尾只有一个 ':' */

		if (memchr(p, '.', glen) != NULL) {
			uint32_t a = 0;

			if (!allow_v4 || q != NULL)
				return -1;  /* IPv4 只能出现在整个地址的末尾 */

			if (swc_parse_v4(p, glen, &a) != 0)
				return -1;

			if (n + 2 > outmax)
				return -1;

			out[n++] = (uint16_t)(a >> 16);
			out[n++] = (uint16_t)(a & 0xffffu);
		}
		else {
			uint32_t v = 0;

			if (glen > 4)
				return -1;

			for (k = 0; k < glen; k++) {
				int h = swc_hexval((unsigned char)p[k]);

				if (h < 0)
					return -1;

				v = (v << 4) | (uint32_t)h;
			}

			if (n >= outmax)
				return -1;

			out[n++] = (uint16_t)v;
		}

		if (q == NULL)
			break;

		p = q + 1;

		if (*p == '\0')
			return -1;      /* 以 ':' 结尾（如 "1:2:"） */
	}

	return n;
}

static int swc_parse_v6(const char *s, size_t len, uint64_t *hi_out, uint64_t *lo_out)
{
	char buf[SWC_V6_TEXT_MAX];
	uint16_t head[8];
	uint16_t tail[8];
	int nh = 0;
	int nt = 0;
	int i;
	char *dc;
	uint16_t g[8];
	uint64_t hi = 0;
	uint64_t lo = 0;

	if (len == 0 || len + 1 > sizeof buf)
		return -1;

	memcpy(buf, s, len);
	buf[len] = '\0';

	for (i = 0; i < (int)len; i++) {
		unsigned char c = (unsigned char)buf[i];

		/* zone id（fe80::1%eth0）与内嵌前缀都不接受 */
		if (c == '%' || c == '/')
			return -1;
	}

	dc = strstr(buf, "::");

	if (dc != NULL && strstr(dc + 2, "::") != NULL)
		return -1;

	if (strstr(buf, ":::") != NULL)
		return -1;

	if (dc != NULL) {
		*dc = '\0';

		nh = swc_parse_groups(buf, head, 8, 0);

		if (nh < 0)
			return -1;

		nt = swc_parse_groups(dc + 2, tail, 8, 1);

		if (nt < 0)
			return -1;

		if (nh + nt > 7)
			return -1;
	}
	else {
		nh = swc_parse_groups(buf, head, 8, 1);

		if (nh != 8)
			return -1;
	}

	for (i = 0; i < 8; i++)
		g[i] = 0;

	for (i = 0; i < nh; i++)
		g[i] = head[i];

	for (i = 0; i < nt; i++)
		g[8 - nt + i] = tail[i];

	hi = ((uint64_t)g[0] << 48) | ((uint64_t)g[1] << 32)
	   | ((uint64_t)g[2] << 16) | (uint64_t)g[3];
	lo = ((uint64_t)g[4] << 48) | ((uint64_t)g[5] << 32)
	   | ((uint64_t)g[6] << 16) | (uint64_t)g[7];

	*hi_out = hi;
	*lo_out = lo;
	return 0;
}

/* 地址 + 前缀长度 -> 闭区间 [network, network | hostmask] */
static void swc_make_range(int fam, uint64_t hi, uint64_t lo, int prefix, swc_range_t *r)
{
	if (fam == 4) {
		uint64_t hm = (prefix >= 32) ? 0ULL : ((1ULL << (32 - prefix)) - 1ULL);
		uint64_t net = lo & 0xffffffffULL & ~hm;

		r->s_hi = 0;
		r->s_lo = net;
		r->e_hi = 0;
		r->e_lo = net | hm;
		return;
	}

	{
		uint64_t hm_hi;
		uint64_t hm_lo;

		if (prefix <= 0) {
			hm_hi = ~0ULL;
			hm_lo = ~0ULL;
		}
		else if (prefix < 64) {
			hm_hi = (1ULL << (64 - prefix)) - 1ULL;
			hm_lo = ~0ULL;
		}
		else if (prefix == 64) {
			hm_hi = 0;
			hm_lo = ~0ULL;
		}
		else if (prefix < 128) {
			hm_hi = 0;
			hm_lo = (1ULL << (128 - prefix)) - 1ULL;
		}
		else {
			hm_hi = 0;
			hm_lo = 0;
		}

		r->s_hi = hi & ~hm_hi;
		r->s_lo = lo & ~hm_lo;
		r->e_hi = r->s_hi | hm_hi;
		r->e_lo = r->s_lo | hm_lo;
	}
}

/* 单个条目（可带 /前缀）-> 家族 + 区间。返回 0 成功。 */
static int swc_parse_token(const char *tok, int *fam, swc_range_t *r)
{
	const char *slash;
	size_t alen;
	int prefix = -1;
	uint64_t hi = 0;
	uint64_t lo = 0;
	int f;

	if (tok == NULL || *tok == '\0')
		return -1;

	slash = strchr(tok, '/');
	alen = slash ? (size_t)(slash - tok) : strlen(tok);

	if (alen == 0)
		return -1;

	if (slash != NULL) {
		const char *p = slash + 1;
		long v = 0;
		int digits = 0;

		for (; *p != '\0'; p++) {
			if (*p < '0' || *p > '9')
				return -1;

			v = v * 10 + (*p - '0');

			if (v > 1000)
				return -1;

			digits++;
		}

		if (digits == 0 || digits > 3)
			return -1;

		prefix = (int)v;
	}

	if (memchr(tok, ':', alen) != NULL) {
		f = 6;

		if (swc_parse_v6(tok, alen, &hi, &lo) != 0)
			return -1;

		if (prefix < 0)
			prefix = 128;

		if (prefix > 128)
			return -1;
	}
	else {
		uint32_t a = 0;

		f = 4;

		if (swc_parse_v4(tok, alen, &a) != 0)
			return -1;

		lo = (uint64_t)a;
		hi = 0;

		if (prefix < 0)
			prefix = 32;

		if (prefix > 32)
			return -1;
	}

	*fam = f;
	swc_make_range(f, hi, lo, prefix, r);
	return 0;
}

/* ------------------------------------------------------------------ 区间容器 */

static int swc_ranges_push(swc_ranges_t *a, const swc_range_t *r)
{
	if (a->n == a->cap) {
		size_t cap = a->cap ? (a->cap * 2) : 1024;
		swc_range_t *nv = (swc_range_t *)realloc(a->v, cap * sizeof(*nv));

		if (nv == NULL)
			return -1;

		a->v = nv;
		a->cap = cap;
	}

	a->v[a->n] = *r;
	a->n++;
	return 0;
}

static void swc_ranges_free(swc_ranges_t *a)
{
	if (a->v != NULL)
		free(a->v);

	a->v = NULL;
	a->n = 0;
	a->cap = 0;
}

static int swc_range_cmp(const void *pa, const void *pb)
{
	const swc_range_t *a = (const swc_range_t *)pa;
	const swc_range_t *b = (const swc_range_t *)pb;
	int c = swc_ip_cmp(a->s_hi, a->s_lo, b->s_hi, b->s_lo);

	if (c != 0)
		return c;

	return swc_ip_cmp(a->e_hi, a->e_lo, b->e_hi, b->e_lo);
}

/* 两个区间是否重叠或首尾相接（next 的起点 <= cur 的终点 + 1）。 */
static int swc_range_touch(const swc_range_t *cur, const swc_range_t *nx)
{
	uint64_t hi;
	uint64_t lo;

	if (swc_ip_cmp(nx->s_hi, nx->s_lo, cur->e_hi, cur->e_lo) <= 0)
		return 1;

	hi = cur->e_hi;
	lo = cur->e_lo;

	if (lo == ~0ULL) {
		lo = 0;
		hi += 1ULL;
	}
	else {
		lo += 1ULL;
	}

	return swc_ip_cmp(nx->s_hi, nx->s_lo, hi, lo) <= 0;
}

/* 排序 + 去重 + 聚合（原地）。返回聚合后的区间数。 */
static size_t swc_ranges_normalize(swc_ranges_t *a)
{
	size_t i;
	size_t out;

	if (a->n == 0)
		return 0;

	qsort(a->v, a->n, sizeof(a->v[0]), swc_range_cmp);

	out = 0;

	for (i = 1; i < a->n; i++) {
		if (swc_range_touch(&a->v[out], &a->v[i])) {
			if (swc_ip_cmp(a->v[i].e_hi, a->v[i].e_lo, a->v[out].e_hi, a->v[out].e_lo) > 0) {
				a->v[out].e_hi = a->v[i].e_hi;
				a->v[out].e_lo = a->v[i].e_lo;
			}
		}
		else {
			out++;
			a->v[out] = a->v[i];
		}
	}

	a->n = out + 1;
	return a->n;
}

/* 二分查找（要求已 normalize：按起点有序、互不重叠）。 */
static int swc_ranges_contains(const swc_ranges_t *a, uint64_t hi, uint64_t lo)
{
	size_t left = 0;
	size_t right = a->n;

	while (left < right) {
		size_t mid = left + (right - left) / 2;
		const swc_range_t *r = &a->v[mid];
		int c = swc_ip_cmp(hi, lo, r->s_hi, r->s_lo);

		if (c == 0)
			return 1;

		if (c < 0) {
			right = mid;
			continue;
		}

		if (swc_ip_cmp(hi, lo, r->e_hi, r->e_lo) <= 0)
			return 1;

		left = mid + 1;
	}

	return 0;
}

/* ------------------------------------------------------------------ 区间 -> CIDR 块 */

static unsigned long swc_walk_v4(uint64_t start, uint64_t end, swc_block_fn fn, void *ctx)
{
	unsigned long n = 0;

	while (start <= end) {
		int bits = (start == 0) ? 32 : swc_ctz64(start);
		uint64_t bend;

		if (bits > 32)
			bits = 32;

		for (;;) {
			bend = (bits <= 0) ? start : (start | ((1ULL << bits) - 1ULL));

			if (bend <= end)
				break;

			if (bits <= 0)
				break;

			bits--;
		}

		if (fn != NULL)
			fn(ctx, 4, 0, start, bits);

		n++;

		if (bits >= 32)
			break;

		start += (1ULL << bits);
	}

	return n;
}

static unsigned long swc_walk_v6(uint64_t shi, uint64_t slo, uint64_t ehi, uint64_t elo,
                                 swc_block_fn fn, void *ctx)
{
	unsigned long n = 0;

	while (swc_ip_cmp(shi, slo, ehi, elo) <= 0) {
		int bits = swc_ip6_ctz(shi, slo);
		uint64_t bhi;
		uint64_t blo;

		for (;;) {
			bhi = shi;
			blo = slo;

			if (bits > 0)
				swc_ip6_or_mask(&bhi, &blo, bits);

			if (swc_ip_cmp(bhi, blo, ehi, elo) <= 0)
				break;

			if (bits <= 0)
				break;

			bits--;
		}

		if (fn != NULL)
			fn(ctx, 6, shi, slo, bits);

		n++;

		if (bits >= 128)
			break;

		swc_ip6_add_pow2(&shi, &slo, bits);
	}

	return n;
}

static unsigned long swc_walk_range(const swc_range_t *r, int fam, swc_block_fn fn, void *ctx)
{
	if (fam == 4)
		return swc_walk_v4(r->s_lo, r->e_lo, fn, ctx);

	return swc_walk_v6(r->s_hi, r->s_lo, r->e_hi, r->e_lo, fn, ctx);
}

/* 回调：输出一行规范 CIDR（ctx = FILE *） */
static void swc_cb_cidr(void *ctx, int fam, uint64_t hi, uint64_t lo, int bits)
{
	FILE *f = (FILE *)ctx;
	char txt[SWC_TOKEN_MAX];

	if (fam == 4)
		swc_fmt_v4(txt, sizeof txt, (uint32_t)lo, bits);
	else
		swc_fmt_v6_cidr(txt, sizeof txt, hi, lo, bits);

	fprintf(f, "%s\n", txt);
}

/* ------------------------------------------------------------------ 输入读取 */

static void swc_trim_span(const char **b, const char **e)
{
	while (*b < *e && isspace((unsigned char)**b))
		(*b)++;

	while (*e > *b && isspace((unsigned char)(*e)[-1]))
		(*e)--;
}

static void swc_report_bad(const char *label, unsigned long lineno,
                          const char *tok, size_t tlen, swc_stats_t *st)
{
	st->invalid++;

	if (st->reported >= SWC_BAD_REPORT_MAX)
		return;

	st->reported++;

	if (tlen > 60)
		tlen = 60;

	fprintf(stderr, "%s: %s:%lu: 非法条目 \"%.*s\"（已跳过）\n",
	        SWC_PROG, label, lineno, (int)tlen, tok);
}

/*
 * 处理一行：
 *   - 空行 / 以 '#' 开头 -> 注释或空行
 *   - 含 '{' -> 视为 nft 元素文件，只解析 {...} 之间的内容（逗号/空白分隔）
 *   - 其余 -> 整行按逗号/空白切分成若干条目（一个文件里也可以一行一个 CIDR）
 */
static void swc_feed_line(const char *line, size_t len, const char *label, unsigned long lineno,
                          int *fam_io, swc_ranges_t *rs, swc_stats_t *st)
{
	const char *b = line;
	const char *e = line + len;
	const char *brace;

	swc_trim_span(&b, &e);

	if (b == e) {
		st->empty++;
		return;
	}

	if (*b == '#') {
		st->comments++;
		return;
	}

	brace = memchr(b, '{', (size_t)(e - b));

	if (brace != NULL) {
		const char *close = NULL;
		const char *p;

		for (p = e; p > brace; p--) {
			if (*(p - 1) == '}') {
				close = p - 1;
				break;
			}
		}

		if (close == NULL) {
			swc_report_bad(label, lineno, b, (size_t)(e - b), st);
			return;
		}

		b = brace + 1;
		e = close;
	}
	else {
		const char *hash = memchr(b, '#', (size_t)(e - b));

		if (hash != NULL)
			e = hash;
	}

	while (b < e) {
		const char *tb;
		const char *te;
		char tok[SWC_TOKEN_MAX];
		size_t tlen;
		int tfam = 0;
		swc_range_t r;

		while (b < e && (*b == ',' || isspace((unsigned char)*b)))
			b++;

		if (b >= e)
			break;

		tb = b;

		while (b < e && *b != ',' && !isspace((unsigned char)*b))
			b++;

		te = b;
		tlen = (size_t)(te - tb);

		if (tlen == 0 || tlen >= sizeof tok) {
			swc_report_bad(label, lineno, tb, tlen, st);
			continue;
		}

		memcpy(tok, tb, tlen);
		tok[tlen] = '\0';

		if (swc_parse_token(tok, &tfam, &r) != 0) {
			swc_report_bad(label, lineno, tb, tlen, st);
			continue;
		}

		if (*fam_io == 0) {
			*fam_io = tfam;
		}
		else if (*fam_io != tfam) {
			/* 合法条目但属于另一地址族：按 --family 过滤，不算错误 */
			st->filtered++;
			continue;
		}

		if (swc_ranges_push(rs, &r) != 0) {
			fprintf(stderr, "%s: 内存不足，中止\n", SWC_PROG);
			exit(SWC_EXIT_ERR);
		}

		st->valid++;
	}
}

/* 逐行读取（不设行长上限：.nft 元素文件一行可达数百 KB）。 */
static void swc_read_stream(FILE *f, const char *label, int *fam_io,
                            swc_ranges_t *rs, swc_stats_t *st)
{
	char *line = NULL;
	size_t cap = 0;

	for (;;) {
		size_t len = 0;
		int eof = 0;

		for (;;) {
			int c = fgetc(f);

			if (c == EOF) {
				eof = 1;
				break;
			}

			if (c == '\n')
				break;

			if (len + 1 >= cap) {
				size_t ncap = cap ? (cap * 2) : 512;
				char *nl = (char *)realloc(line, ncap);

				if (nl == NULL) {
					free(line);
					fprintf(stderr, "%s: 内存不足，中止\n", SWC_PROG);
					return;
				}

				line = nl;
				cap = ncap;
			}

			line[len] = (char)c;
			len++;
		}

		if (eof && len == 0)
			break;

		if (len > 0 && line[len - 1] == '\r')
			len--;

		if (line != NULL)
			line[len] = '\0';

		st->lines++;

		if (len > 0)
			swc_feed_line(line, len, label, st->lines, fam_io, rs, st);
		else
			st->empty++;

		if (eof)
			break;
	}

	if (line != NULL)
		free(line);
}

static int swc_load_inputs(int *fam, const swc_opts_t *o, swc_ranges_t *rs, swc_stats_t *st)
{
	int i;

	if (o->n_inputs == 0) {
		swc_read_stream(stdin, "<stdin>", fam, rs, st);
		return 0;
	}

	for (i = 0; i < o->n_inputs; i++) {
		FILE *f = fopen(o->inputs[i], "r");

		if (f == NULL) {
			fprintf(stderr, "%s: 无法打开输入文件 %s：%s\n",
			        SWC_PROG, o->inputs[i], strerror(errno));
			return -1;
		}

		swc_read_stream(f, o->inputs[i], fam, rs, st);
		fclose(f);
	}

	return 0;
}

static void swc_stats_flush(const swc_stats_t *st)
{
	if (st->invalid > 0) {
		fprintf(stderr, "%s: 共阅读 %lu 行，跳过 %lu 条非法条目（采纳 %lu 条）\n",
		        SWC_PROG, st->lines, st->invalid, st->valid);
	}
}

/* ------------------------------------------------------------------ 参数 */

static void swc_usage(FILE *f)
{
	fprintf(f,
	"用法：\n"
	"  " SWC_PROG " merge    --family 4|6 [--out FILE] [--input FILE]...\n"
	"                        [--allow-empty] [--strict]\n"
	"  " SWC_PROG " check    --ip X --db FILE [--family 4|6]\n"
	"  " SWC_PROG " emit-nft --set NAME --family 4|6 [--input FILE]... [--out FILE]\n"
	"                        [--max-per-line N] [--allow-empty]\n"
	"  " SWC_PROG " stats    [--family 4|6] [--input FILE]...\n"
	"  " SWC_PROG " match    --ip X --db FILE --db FILE...\n"
	"\n"
	"说明：\n"
	"  - 不给 --input 时从 stdin 读取；--out 缺省（或 '-'）写 stdout。\n"
	"  - --input/--db 可直接指向 /usr/share/smartwan/data/*.nft（自动只取 {...} 内元素）。\n"
	"  - check 命中输出 1、未命中输出 0（退出码均为 0）；match 输出首个命中的 --db 序号。\n"
	"  - 非法条目跳过并计数到 stderr；加 --strict 时存在非法条目则退出码为 1。\n"
	"  - 退出码：0 成功 / 1 出错 / 2 参数错误。\n");
}

static int swc_take_value(int argc, char **argv, int *i, const char *name,
                          const char *inline_val, const char **out)
{
	if (inline_val != NULL) {
		*out = inline_val;
		return 0;
	}

	if (*i + 1 >= argc) {
		fprintf(stderr, "%s: 选项 --%s 缺少参数\n", SWC_PROG, name);
		return -1;
	}

	*i += 1;
	*out = argv[*i];
	return 0;
}

/* 返回值：0 = 解析成功；-1 = 参数错误；1 = 请求了 --help */
static int swc_parse_opts(int argc, char **argv, swc_opts_t *o, int allow_positional)
{
	int i;

	for (i = 0; i < argc; i++) {
		const char *a = argv[i];
		char nbuf[32];
		const char *name;
		const char *val = NULL;
		const char *v = NULL;

		if (a[0] != '-' || a[1] != '-') {
			if (!allow_positional) {
				fprintf(stderr, "%s: 多余的参数 '%s'\n", SWC_PROG, a);
				return -1;
			}

			if (o->n_inputs >= SWC_MAX_INPUTS) {
				fprintf(stderr, "%s: 输入文件过多（上限 %d）\n", SWC_PROG, SWC_MAX_INPUTS);
				return -1;
			}

			o->inputs[o->n_inputs] = a;
			o->n_inputs++;
			continue;
		}

		name = a + 2;

		{
			const char *eq = strchr(name, '=');

			if (eq != NULL) {
				size_t nl = (size_t)(eq - name);

				if (nl == 0 || nl >= sizeof nbuf) {
					fprintf(stderr, "%s: 非法选项 '%s'\n", SWC_PROG, a);
					return -1;
				}

				memcpy(nbuf, name, nl);
				nbuf[nl] = '\0';
				name = nbuf;
				val = eq + 1;
			}
		}

		if (strcmp(name, "help") == 0) {
			swc_usage(stdout);
			return 1;
		}
		else if (strcmp(name, "family") == 0) {
			if (swc_take_value(argc, argv, &i, name, val, &v) != 0)
				return -1;

			if (strcmp(v, "4") == 0 || strcmp(v, "v4") == 0)
				o->family = 4;
			else if (strcmp(v, "6") == 0 || strcmp(v, "v6") == 0)
				o->family = 6;
			else {
				fprintf(stderr, "%s: --family 只能是 4 或 6（实际 '%s'）\n", SWC_PROG, v);
				return -1;
			}
		}
		else if (strcmp(name, "out") == 0) {
			if (swc_take_value(argc, argv, &i, name, val, &v) != 0)
				return -1;

			o->out = v;
		}
		else if (strcmp(name, "set") == 0) {
			if (swc_take_value(argc, argv, &i, name, val, &v) != 0)
				return -1;

			o->set = v;
		}
		else if (strcmp(name, "ip") == 0) {
			if (swc_take_value(argc, argv, &i, name, val, &v) != 0)
				return -1;

			o->ip = v;
		}
		else if (strcmp(name, "db") == 0) {
			if (swc_take_value(argc, argv, &i, name, val, &v) != 0)
				return -1;

			if (o->n_dbs >= SWC_MAX_DBS) {
				fprintf(stderr, "%s: --db 过多（上限 %d）\n", SWC_PROG, SWC_MAX_DBS);
				return -1;
			}

			o->dbs[o->n_dbs] = v;
			o->n_dbs++;
		}
		else if (strcmp(name, "input") == 0) {
			if (swc_take_value(argc, argv, &i, name, val, &v) != 0)
				return -1;

			if (o->n_inputs >= SWC_MAX_INPUTS) {
				fprintf(stderr, "%s: --input 过多（上限 %d）\n", SWC_PROG, SWC_MAX_INPUTS);
				return -1;
			}

			o->inputs[o->n_inputs] = v;
			o->n_inputs++;
		}
		else if (strcmp(name, "max-per-line") == 0) {
			const char *p;

			if (swc_take_value(argc, argv, &i, name, val, &v) != 0)
				return -1;

			if (*v == '\0') {
				fprintf(stderr, "%s: --max-per-line 需要一个正整数\n", SWC_PROG);
				return -1;
			}

			o->per_line = 0;

			for (p = v; *p != '\0'; p++) {
				if (*p < '0' || *p > '9') {
					fprintf(stderr, "%s: --max-per-line 需要一个正整数（实际 '%s'）\n",
					        SWC_PROG, v);
					return -1;
				}

				o->per_line = o->per_line * 10 + (*p - '0');

				if (o->per_line > 1000000L) {
					fprintf(stderr, "%s: --max-per-line 过大\n", SWC_PROG);
					return -1;
				}
			}

			if (o->per_line < 1) {
				fprintf(stderr, "%s: --max-per-line 必须 >= 1\n", SWC_PROG);
				return -1;
			}

			/* 契约要求每行最多 2000 元素：只允许往下调 */
			if (o->per_line > SWC_MAX_PER_LINE)
				o->per_line = SWC_MAX_PER_LINE;
		}
		else if (strcmp(name, "strict") == 0) {
			o->strict = 1;
		}
		else if (strcmp(name, "allow-empty") == 0) {
			o->allow_empty = 1;
		}
		else {
			fprintf(stderr, "%s: 未知选项 '--%s'\n", SWC_PROG, name);
			return -1;
		}
	}

	return 0;
}

static int swc_valid_setname(const char *s)
{
	size_t i;

	if (s == NULL || *s == '\0')
		return 0;

	for (i = 0; s[i] != '\0'; i++) {
		unsigned char c = (unsigned char)s[i];

		if (!isalnum(c) && c != '_')
			return 0;

		if (i >= 40)
			return 0;
	}

	return 1;
}

/* ------------------------------------------------------------------ emit-nft 用的上下文 */

typedef struct {
	FILE *f;
	const char *set;
	long per_line;
	long in_line;
	size_t len;
	char *buf;
	size_t cap;
	int err;
} swc_emit_ctx_t;

static int swc_emit_start(swc_emit_ctx_t *e)
{
	int n = snprintf(e->buf, e->cap, "add element inet smartwan %s { ", e->set);

	if (n < 0 || (size_t)n >= e->cap)
		return -1;

	e->len = (size_t)n;
	e->in_line = 0;
	return 0;
}

static int swc_emit_flush(swc_emit_ctx_t *e)
{
	if (e->in_line == 0)
		return 0;

	if (e->len + 4 > e->cap)
		return -1;

	memcpy(e->buf + e->len, " }\n", 3);
	e->len += 3;

	if (fwrite(e->buf, 1, e->len, e->f) != e->len)
		return -1;

	e->len = 0;
	e->in_line = 0;
	return 0;
}

static void swc_cb_emit(void *ctx, int fam, uint64_t hi, uint64_t lo, int bits)
{
	swc_emit_ctx_t *e = (swc_emit_ctx_t *)ctx;
	char txt[SWC_TOKEN_MAX];
	size_t need;

	if (e->err)
		return;

	if (fam == 4)
		swc_fmt_v4(txt, sizeof txt, (uint32_t)lo, bits);
	else
		swc_fmt_v6_cidr(txt, sizeof txt, hi, lo, bits);

	need = strlen(txt) + 2;

	if (e->in_line > 0 && e->len + need + 4 > e->cap) {
		if (swc_emit_flush(e) != 0) {
			e->err = 1;
			return;
		}
	}

	if (e->in_line == 0 && e->len == 0) {
		if (swc_emit_start(e) != 0) {
			e->err = 1;
			return;
		}
	}

	if (e->in_line > 0) {
		memcpy(e->buf + e->len, ", ", 2);
		e->len += 2;
	}

	memcpy(e->buf + e->len, txt, strlen(txt));
	e->len += strlen(txt);

	e->in_line++;

	if (e->in_line >= e->per_line) {
		if (swc_emit_flush(e) != 0)
			e->err = 1;
	}
}

/* ------------------------------------------------------------------ 子命令 */

static int swc_open_out(const char *out, FILE **pf, int *must_close)
{
	*pf = stdout;
	*must_close = 0;

	if (out == NULL || strcmp(out, "-") == 0)
		return 0;

	*pf = fopen(out, "w");

	if (*pf == NULL) {
		fprintf(stderr, "%s: 无法写入 %s：%s\n", SWC_PROG, out, strerror(errno));
		return -1;
	}

	*must_close = 1;
	return 0;
}

static int swc_close_out(FILE *f, int must_close)
{
	int rc = 0;

	if (must_close) {
		if (fclose(f) != 0) {
			fprintf(stderr, "%s: 关闭输出文件失败：%s\n", SWC_PROG, strerror(errno));
			rc = -1;
		}
	}
	else if (fflush(f) != 0) {
		fprintf(stderr, "%s: 刷新 stdout 失败：%s\n", SWC_PROG, strerror(errno));
		rc = -1;
	}

	return rc;
}

static int swc_cmd_merge(int argc, char **argv)
{
	swc_opts_t o;
	swc_ranges_t rs;
	swc_stats_t st;
	FILE *out = NULL;
	int must_close = 0;
	int fam;
	size_t i;
	int rc = SWC_EXIT_OK;
	int prc;

	memset(&o, 0, sizeof o);
	o.per_line = SWC_DEFAULT_PER_LINE;

	prc = swc_parse_opts(argc, argv, &o, 1);

	if (prc == 1)
		return SWC_EXIT_OK;

	if (prc != 0)
		return SWC_EXIT_USAGE;

	memset(&rs, 0, sizeof rs);
	memset(&st, 0, sizeof st);
	fam = o.family;

	if (swc_load_inputs(&fam, &o, &rs, &st) != 0) {
		swc_ranges_free(&rs);
		return SWC_EXIT_ERR;
	}

	swc_stats_flush(&st);

	if (fam == 0)
		fam = 4;    /* 没有任何合法条目时只用于报错信息 */

	swc_ranges_normalize(&rs);

	if (rs.n == 0 && !o.allow_empty) {
		fprintf(stderr, "%s: 输入中没有任何有效的 IPv%d 条目\n", SWC_PROG, fam);
		swc_ranges_free(&rs);
		return SWC_EXIT_ERR;
	}

	if (swc_open_out(o.out, &out, &must_close) != 0) {
		swc_ranges_free(&rs);
		return SWC_EXIT_ERR;
	}

	for (i = 0; i < rs.n; i++)
		swc_walk_range(&rs.v[i], fam, swc_cb_cidr, out);

	if (swc_close_out(out, must_close) != 0)
		rc = SWC_EXIT_ERR;

	if (o.strict && st.invalid > 0)
		rc = SWC_EXIT_ERR;

	swc_ranges_free(&rs);
	return rc;
}

static int swc_cmd_emit(int argc, char **argv)
{
	swc_opts_t o;
	swc_ranges_t rs;
	swc_stats_t st;
	swc_emit_ctx_t ec;
	FILE *out = NULL;
	int must_close = 0;
	unsigned long elements = 0;
	size_t i;
	int fam;
	int rc = SWC_EXIT_OK;
	int prc;

	memset(&o, 0, sizeof o);
	o.per_line = SWC_DEFAULT_PER_LINE;

	prc = swc_parse_opts(argc, argv, &o, 1);

	if (prc == 1)
		return SWC_EXIT_OK;

	if (prc != 0)
		return SWC_EXIT_USAGE;

	if (!swc_valid_setname(o.set)) {
		fprintf(stderr, "%s: emit-nft 需要合法的 --set NAME（[A-Za-z0-9_]，<=40 字符）\n",
		        SWC_PROG);
		return SWC_EXIT_USAGE;
	}

	if (o.family == 0) {
		fprintf(stderr, "%s: emit-nft 需要 --family 4 或 6\n", SWC_PROG);
		return SWC_EXIT_USAGE;
	}

	memset(&rs, 0, sizeof rs);
	memset(&st, 0, sizeof st);
	fam = o.family;

	if (swc_load_inputs(&fam, &o, &rs, &st) != 0) {
		swc_ranges_free(&rs);
		return SWC_EXIT_ERR;
	}

	swc_stats_flush(&st);

	swc_ranges_normalize(&rs);

	for (i = 0; i < rs.n; i++)
		elements += swc_walk_range(&rs.v[i], fam, NULL, NULL);

	if (elements == 0 && !o.allow_empty) {
		fprintf(stderr, "%s: 集合 %s 没有任何有效的 IPv%d 条目\n", SWC_PROG, o.set, fam);
		swc_ranges_free(&rs);
		return SWC_EXIT_ERR;
	}

	if (swc_open_out(o.out, &out, &must_close) != 0) {
		swc_ranges_free(&rs);
		return SWC_EXIT_ERR;
	}

	/* 元素文件只包含 add element 行（design-v2 3.1 的固定格式，不放注释头） */
	memset(&ec, 0, sizeof ec);
	ec.buf = (char *)malloc(SWC_EMIT_BUF);

	if (ec.buf == NULL) {
		fprintf(stderr, "%s: 内存不足\n", SWC_PROG);
		swc_close_out(out, must_close);
		swc_ranges_free(&rs);
		return SWC_EXIT_ERR;
	}

	ec.cap = SWC_EMIT_BUF;
	ec.f = out;
	ec.set = o.set;
	ec.per_line = o.per_line;

	for (i = 0; i < rs.n; i++)
		swc_walk_range(&rs.v[i], fam, swc_cb_emit, &ec);

	if (swc_emit_flush(&ec) != 0)
		ec.err = 1;

	free(ec.buf);

	if (ec.err) {
		fprintf(stderr, "%s: 写出 nft 元素失败（集合 %s）\n", SWC_PROG, o.set);
		rc = SWC_EXIT_ERR;
	}

	if (swc_close_out(out, must_close) != 0)
		rc = SWC_EXIT_ERR;

	if (o.strict && st.invalid > 0)
		rc = SWC_EXIT_ERR;

	swc_ranges_free(&rs);
	return rc;
}

/* 读一个库文件并归一化；失败返回 -1。 */
static int swc_load_db(const char *path, int fam, swc_ranges_t *rs, swc_stats_t *st)
{
	FILE *f = fopen(path, "r");
	int f2 = fam;

	if (f == NULL) {
		fprintf(stderr, "%s: 无法读取库文件 %s：%s\n", SWC_PROG, path, strerror(errno));
		return -1;
	}

	swc_read_stream(f, path, &f2, rs, st);
	fclose(f);
	swc_ranges_normalize(rs);
	return 0;
}

static int swc_cmd_check(int argc, char **argv)
{
	swc_opts_t o;
	swc_ranges_t rs;
	swc_stats_t st;
	swc_range_t q = { 0, 0, 0, 0 };
	int qfam = 0;
	int rc;
	int prc;

	memset(&o, 0, sizeof o);
	o.per_line = SWC_DEFAULT_PER_LINE;

	prc = swc_parse_opts(argc, argv, &o, 0);

	if (prc == 1)
		return SWC_EXIT_OK;

	if (prc != 0)
		return SWC_EXIT_USAGE;

	if (o.n_dbs != 1) {
		fprintf(stderr, "%s: check 需要且只支持一个 --db FILE\n", SWC_PROG);
		return SWC_EXIT_USAGE;
	}

	if (o.ip == NULL) {
		fprintf(stderr, "%s: check 需要 --ip X\n", SWC_PROG);
		return SWC_EXIT_USAGE;
	}

	if (swc_parse_token(o.ip, &qfam, &q) != 0) {
		fprintf(stderr, "%s: --ip '%s' 不是合法地址\n", SWC_PROG, o.ip);
		return SWC_EXIT_USAGE;
	}

	if (o.family != 0 && o.family != qfam) {
		fprintf(stderr, "%s: --family %d 与 --ip 的地址族 IPv%d 矛盾\n",
		        SWC_PROG, o.family, qfam);
		return SWC_EXIT_USAGE;
	}

	memset(&rs, 0, sizeof rs);
	memset(&st, 0, sizeof st);

	if (swc_load_db(o.dbs[0], qfam, &rs, &st) != 0) {
		swc_ranges_free(&rs);
		return SWC_EXIT_ERR;
	}

	swc_stats_flush(&st);

	rc = swc_ranges_contains(&rs, q.s_hi, q.s_lo) ? 1 : 0;

	printf("%d\n", rc);
	swc_ranges_free(&rs);
	return SWC_EXIT_OK;
}

static int swc_cmd_match(int argc, char **argv)
{
	swc_opts_t o;
	swc_range_t q = { 0, 0, 0, 0 };
	int qfam = 0;
	int i;
	int hit = -1;
	int prc;

	memset(&o, 0, sizeof o);
	o.per_line = SWC_DEFAULT_PER_LINE;

	prc = swc_parse_opts(argc, argv, &o, 0);

	if (prc == 1)
		return SWC_EXIT_OK;

	if (prc != 0)
		return SWC_EXIT_USAGE;

	if (o.n_dbs == 0) {
		fprintf(stderr, "%s: match 至少需要一个 --db FILE\n", SWC_PROG);
		return SWC_EXIT_USAGE;
	}

	if (o.ip == NULL) {
		fprintf(stderr, "%s: match 需要 --ip X\n", SWC_PROG);
		return SWC_EXIT_USAGE;
	}

	if (swc_parse_token(o.ip, &qfam, &q) != 0) {
		fprintf(stderr, "%s: --ip '%s' 不是合法地址\n", SWC_PROG, o.ip);
		return SWC_EXIT_USAGE;
	}

	if (o.family != 0 && o.family != qfam) {
		fprintf(stderr, "%s: --family %d 与 --ip 的地址族 IPv%d 矛盾\n",
		        SWC_PROG, o.family, qfam);
		return SWC_EXIT_USAGE;
	}

	for (i = 0; i < o.n_dbs; i++) {
		swc_ranges_t rs;
		swc_stats_t st;

		memset(&rs, 0, sizeof rs);
		memset(&st, 0, sizeof st);

		if (swc_load_db(o.dbs[i], qfam, &rs, &st) != 0) {
			swc_ranges_free(&rs);
			return SWC_EXIT_ERR;
		}

		swc_stats_flush(&st);

		if (hit < 0 && swc_ranges_contains(&rs, q.s_hi, q.s_lo))
			hit = i;

		swc_ranges_free(&rs);
	}

	printf("%d\n", hit);
	return SWC_EXIT_OK;
}

static int swc_cmd_stats(int argc, char **argv)
{
	swc_opts_t o;
	swc_ranges_t rs;
	swc_stats_t st;
	unsigned long before;
	unsigned long prefixes = 0;
	unsigned long long addrs = 0;
	int overflow = 0;
	size_t i;
	int fam;
	int prc;

	memset(&o, 0, sizeof o);
	o.per_line = SWC_DEFAULT_PER_LINE;

	prc = swc_parse_opts(argc, argv, &o, 1);

	if (prc == 1)
		return SWC_EXIT_OK;

	if (prc != 0)
		return SWC_EXIT_USAGE;

	memset(&rs, 0, sizeof rs);
	memset(&st, 0, sizeof st);
	fam = o.family;

	if (swc_load_inputs(&fam, &o, &rs, &st) != 0) {
		swc_ranges_free(&rs);
		return SWC_EXIT_ERR;
	}

	swc_stats_flush(&st);

	before = (unsigned long)rs.n;
	swc_ranges_normalize(&rs);

	/* fam == 0 表示输入里没有任何可识别条目（此时 rs.n 也为 0，family 输出 0） */
	for (i = 0; i < rs.n; i++) {
		unsigned long n = swc_walk_range(&rs.v[i], fam, NULL, NULL);

		prefixes += n;

		/* 地址数只做量级估计：v6 大前缀会溢出，标注饱和 */
		if (fam == 4) {
			const swc_range_t *r = &rs.v[i];
			unsigned long long cnt = r->e_lo - r->s_lo + 1ULL;

			if (addrs + cnt < addrs) {
				overflow = 1;
			}
			else {
				addrs += cnt;
			}
		}
		else {
			overflow = 1;
		}
	}

	printf("family=%d\n", fam);
	printf("lines=%lu\n", st.lines);
	printf("valid=%lu\n", st.valid);
	printf("filtered=%lu\n", st.filtered);
	printf("invalid=%lu\n", st.invalid);
	printf("comments=%lu\n", st.comments);
	printf("empty=%lu\n", st.empty);
	printf("ranges_before_merge=%lu\n", before);
	printf("ranges_after_merge=%lu\n", (unsigned long)rs.n);
	printf("prefixes=%lu\n", prefixes);

	if (overflow)
		printf("addresses=saturated\n");
	else
		printf("addresses=%llu\n", addrs);

	swc_ranges_free(&rs);
	return (o.strict && st.invalid > 0) ? SWC_EXIT_ERR : SWC_EXIT_OK;
}

/* ------------------------------------------------------------------ main */

int main(int argc, char **argv)
{
	const char *cmd;

	if (argc < 2) {
		swc_usage(stderr);
		return SWC_EXIT_USAGE;
	}

	cmd = argv[1];

	if (strcmp(cmd, "-h") == 0 || strcmp(cmd, "--help") == 0
	    || strcmp(cmd, "help") == 0) {
		swc_usage(stdout);
		return SWC_EXIT_OK;
	}

	/* 兼容 design-v2 里写的 --emit-nft / --stats 长选项形式 */
	if (strcmp(cmd, "merge") == 0 || strcmp(cmd, "--merge") == 0)
		return swc_cmd_merge(argc - 2, argv + 2);

	if (strcmp(cmd, "check") == 0 || strcmp(cmd, "--check") == 0)
		return swc_cmd_check(argc - 2, argv + 2);

	if (strcmp(cmd, "emit-nft") == 0 || strcmp(cmd, "--emit-nft") == 0)
		return swc_cmd_emit(argc - 2, argv + 2);

	if (strcmp(cmd, "stats") == 0 || strcmp(cmd, "--stats") == 0)
		return swc_cmd_stats(argc - 2, argv + 2);

	if (strcmp(cmd, "match") == 0 || strcmp(cmd, "--match") == 0)
		return swc_cmd_match(argc - 2, argv + 2);

	fprintf(stderr, "%s: 未知子命令 '%s'\n", SWC_PROG, cmd);
	swc_usage(stderr);
	return SWC_EXIT_USAGE;
}
