/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * smartwan-probe.c —— smartwan 线路探测器
 *
 * 契约：docs/design.md 5.1
 *
 *   smartwan-probe [options] <target>...
 *     -4 | -6              地址族（默认 -4）
 *     -i, --ifname NAME    绑定设备（SO_BINDTODEVICE）
 *     -m, --mark 0xNNNN    设置 SO_MARK（fwmark）
 *     -M, --method icmp|tcp|dns   默认 icmp
 *     -p, --port N         tcp/dns 端口（默认 443 / 53）
 *     -c, --count N        每目标探测次数（默认 1）
 *     -t, --timeout S      单次超时秒（默认 2）
 *     -J, --json           输出 JSON（默认人类可读）
 *     -s, --src ADDR       绑定源地址（可选，从 ubus 接口状态取）
 *
 *   退出码：0=至少一个目标 ok；1=全部失败；2=参数/权限错误
 *
 * 实现约束：
 *   * 只用 libc + socket/poll/netinet 头文件，不依赖 libubox/libuci
 *   * ICMP 用 SOCK_RAW/IPPROTO_ICMP(V6) 自建报文并自算校验和
 *   * TCP 用非阻塞 connect + poll 计时
 *   * DNS 用 UDP A 查询，收到任意匹配 id 的应答即算通
 *   * 所有 socket 统一 setsockopt(SO_BINDTODEVICE) + setsockopt(SO_MARK)
 *   * 每个等待点都处理 EINTR，用单调时钟统计 RTT
 *
 * 编译：$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu99 -O2 -Wall -o smartwan-probe \
 *           src/smartwan-probe.c $(TARGET_LDFLAGS)
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <netdb.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define RC_ANY_OK	0
#define RC_ALL_FAIL	1
#define RC_USAGE	2

#define MAX_TARGETS	16
#define MAX_COUNT	100
#define RECV_BUF	2048
#define ICMP_PAYLOAD	8			/* 固定 payload 长度 */

enum detect_method {
	METHOD_ICMP = 0,
	METHOD_TCP,
	METHOD_DNS
};

struct probe_opts {
	int family;			/* AF_INET / AF_INET6 */
	const char *ifname;
	unsigned int mark;
	int mark_set;
	const char *src;
	enum detect_method method;
	unsigned int port;
	unsigned int count;
	double timeout;			/* 秒 */
	int json;
};

struct probe_result {
	char target[256];
	int ok;
	unsigned int sent;
	unsigned int recv;
	int have_rtt;
	double rtt_min;
	double rtt_max;
	double rtt_sum;
};

/* ------------------------------------------------------------------ */
/* 小工具                                                              */
/* ------------------------------------------------------------------ */

static double now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		struct timeval tv;

		gettimeofday(&tv, NULL);
		return (double)tv.tv_sec * 1000.0 + (double)tv.tv_usec / 1000.0;
	}

	return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

/* 标准 Internet 校验和（ICMPv4 用；ICMPv6 由内核填） */
static unsigned short icmp_checksum(const void *data, size_t len)
{
	const uint16_t *ptr = (const uint16_t *)data;
	uint32_t sum = 0;

	while (len > 1) {
		sum += *ptr++;
		len -= 2;
	}

	if (len == 1) {
		uint16_t last = 0;

		*((unsigned char *)&last) = *((const unsigned char *)ptr);
		sum += last;
	}

	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);

	return (unsigned short)(~sum & 0xffff);
}

static void set_family_port(struct sockaddr_storage *ss, unsigned int port)
{
	if (ss->ss_family == AF_INET)
		((struct sockaddr_in *)ss)->sin_port = htons((uint16_t)port);
	else
		((struct sockaddr_in6 *)ss)->sin6_port = htons((uint16_t)port);
}

/*
 * 解析目标：优先按字面量地址解析（探测目标一般是 IP），
 * 失败再退回 getaddrinfo（允许写域名做 tcp/icmp 探测）。
 */
static int resolve_addr(const char *host, int family,
			struct sockaddr_storage *ss, socklen_t *slen)
{
	struct addrinfo hints;
	struct addrinfo *res = NULL;

	memset(ss, 0, sizeof(*ss));

	if (family == AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *)ss;

		if (inet_pton(AF_INET, host, &sin->sin_addr) == 1) {
			sin->sin_family = AF_INET;
			*slen = sizeof(*sin);
			return 0;
		}
	} else if (family == AF_INET6) {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;

		if (inet_pton(AF_INET6, host, &sin6->sin6_addr) == 1) {
			sin6->sin6_family = AF_INET6;
			*slen = sizeof(*sin6);
			return 0;
		}
	}

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = family;
	hints.ai_socktype = SOCK_STREAM;

	if (getaddrinfo(host, NULL, &hints, &res) != 0 || res == NULL)
		return -1;

	if (res->ai_addrlen > sizeof(*ss)) {
		freeaddrinfo(res);
		return -1;
	}

	memcpy(ss, res->ai_addr, res->ai_addrlen);
	*slen = (socklen_t)res->ai_addrlen;
	freeaddrinfo(res);

	return 0;
}

/* 统一给 socket 打上出口设备、fwmark、可选源地址 */
static int apply_socket_opts(int fd, const struct probe_opts *o)
{
	if (o->ifname != NULL && o->ifname[0] != '\0') {
		if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE,
			       o->ifname, (socklen_t)(strlen(o->ifname) + 1)) < 0) {
			fprintf(stderr,
				"smartwan-probe: SO_BINDTODEVICE(%s) 失败: %s\n",
				o->ifname, strerror(errno));
			return -1;
		}
	}

	if (o->mark_set) {
		unsigned int mark = o->mark;

		if (setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) < 0) {
			fprintf(stderr,
				"smartwan-probe: SO_MARK(0x%x) 失败: %s（需要 root 或 CAP_NET_ADMIN）\n",
				mark, strerror(errno));
			return -1;
		}
	}

	if (o->src != NULL && o->src[0] != '\0') {
		struct sockaddr_storage srcss;
		socklen_t srclen = 0;

		if (resolve_addr(o->src, o->family, &srcss, &srclen) < 0) {
			fprintf(stderr, "smartwan-probe: 无法解析源地址 %s\n", o->src);
			return -1;
		}

		if (bind(fd, (struct sockaddr *)&srcss, srclen) < 0) {
			fprintf(stderr, "smartwan-probe: bind(%s) 失败: %s\n",
				o->src, strerror(errno));
			return -1;
		}
	}

	return 0;
}

static int set_nonblocking(int fd)
{
	int flags = fcntl(fd, F_GETFL, 0);

	if (flags < 0)
		return -1;

	if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
		return -1;

	return 0;
}

static void record_rtt(struct probe_result *r, double rtt)
{
	r->recv++;
	r->rtt_sum += rtt;

	if (!r->have_rtt) {
		r->rtt_min = rtt;
		r->rtt_max = rtt;
		r->have_rtt = 1;
	} else {
		if (rtt < r->rtt_min)
			r->rtt_min = rtt;
		if (rtt > r->rtt_max)
			r->rtt_max = rtt;
	}
}

/* ------------------------------------------------------------------ */
/* ICMP                                                               */
/* ------------------------------------------------------------------ */

static int probe_icmp(const struct probe_opts *o, const char *target,
		      struct probe_result *r)
{
	struct sockaddr_storage ss;
	socklen_t slen = 0;
	unsigned short ident;
	unsigned int i;
	int proto;
	int fd;

	if (resolve_addr(target, o->family, &ss, &slen) < 0) {
		fprintf(stderr, "smartwan-probe: 无法解析目标 %s\n", target);
		return -1;
	}

	proto = (o->family == AF_INET6) ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
	fd = socket(o->family, SOCK_RAW | SOCK_CLOEXEC, proto);
	if (fd < 0) {
		if (errno == EACCES || errno == EPERM) {
			fprintf(stderr,
				"smartwan-probe: ICMP 原始套接字需要 root 权限（%s）\n",
				strerror(errno));
			return -2;
		}
		fprintf(stderr, "smartwan-probe: socket(ICMP) 失败: %s\n", strerror(errno));
		return -2;
	}

	if (apply_socket_opts(fd, o) < 0) {
		close(fd);
		return -2;
	}

	if (set_nonblocking(fd) < 0) {
		fprintf(stderr, "smartwan-probe: 设置非阻塞失败: %s\n", strerror(errno));
		close(fd);
		return -2;
	}

	ident = (unsigned short)(getpid() & 0xffff);

	for (i = 0; i < o->count; i++) {
		unsigned char pkt[64];
		unsigned short seq = (unsigned short)(i + 1);
		size_t plen;
		double t0;
		double deadline;
		int got = 0;

		memset(pkt, 0, sizeof(pkt));

		if (o->family == AF_INET) {
			struct icmphdr *icmp = (struct icmphdr *)pkt;

			icmp->type = ICMP_ECHO;
			icmp->code = 0;
			icmp->un.echo.id = htons(ident);
			icmp->un.echo.sequence = htons(seq);
			memcpy(pkt + sizeof(*icmp), "smartwan", ICMP_PAYLOAD);
			plen = sizeof(*icmp) + ICMP_PAYLOAD;
			icmp->checksum = 0;
			icmp->checksum = icmp_checksum(pkt, plen);
		} else {
			struct icmp6_hdr *icmp6 = (struct icmp6_hdr *)pkt;

			icmp6->icmp6_type = ICMP6_ECHO_REQUEST;
			icmp6->icmp6_code = 0;
			icmp6->icmp6_id = htons(ident);
			icmp6->icmp6_seq = htons(seq);
			memcpy(pkt + sizeof(*icmp6), "smartwan", ICMP_PAYLOAD);
			plen = sizeof(*icmp6) + ICMP_PAYLOAD;
			/* ICMPv6 原始套接字的校验和由内核负责（IPV6_CHECKSUM） */
		}

		t0 = now_ms();
		r->sent++;

		if (sendto(fd, pkt, plen, 0, (struct sockaddr *)&ss, slen) < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
				continue;
			/* EACCES/EPERM 等属于权限问题，整体失败 */
			if (errno == EACCES || errno == EPERM) {
				fprintf(stderr, "smartwan-probe: sendto 被拒绝: %s\n",
					strerror(errno));
				close(fd);
				return -2;
			}
			continue;
		}

		deadline = t0 + o->timeout * 1000.0;

		while (!got) {
			double remain = deadline - now_ms();
			struct pollfd pfd;
			int pr;

			if (remain <= 0.0)
				break;

			pfd.fd = fd;
			pfd.events = POLLIN;
			pfd.revents = 0;

			pr = poll(&pfd, 1, (int)remain + 1);
			if (pr < 0) {
				if (errno == EINTR)
					continue;	/* 被信号打断：重算剩余时间继续等 */
				break;
			}
			if (pr == 0)
				break;

			if (pfd.revents & (POLLERR | POLLNVAL))
				break;

			if (pfd.revents & POLLIN) {
				unsigned char buf[RECV_BUF];
				ssize_t n = recv(fd, buf, sizeof(buf), 0);

				if (n < 0) {
					if (errno == EINTR || errno == EAGAIN ||
					    errno == EWOULDBLOCK)
						continue;
					break;
				}

				if (o->family == AF_INET) {
					struct ip *iph;
					struct icmphdr *icmp;
					size_t ihl;

					if (n < (ssize_t)sizeof(struct ip))
						continue;

					iph = (struct ip *)buf;
					ihl = (size_t)iph->ip_hl * 4;
					if (ihl < sizeof(struct ip))
						continue;
					if ((size_t)n < ihl + sizeof(struct icmphdr))
						continue;

					icmp = (struct icmphdr *)(buf + ihl);
					if (icmp->type != ICMP_ECHOREPLY)
						continue;
					if (ntohs(icmp->un.echo.id) != ident)
						continue;
					if (ntohs(icmp->un.echo.sequence) != seq)
						continue;
				} else {
					struct icmp6_hdr *icmp6;

					if (n < (ssize_t)sizeof(struct icmp6_hdr))
						continue;

					icmp6 = (struct icmp6_hdr *)buf;
					if (icmp6->icmp6_type != ICMP6_ECHO_REPLY)
						continue;
					if (ntohs(icmp6->icmp6_id) != ident)
						continue;
					if (ntohs(icmp6->icmp6_seq) != seq)
						continue;
				}

				record_rtt(r, now_ms() - t0);
				got = 1;
			}
		}
	}

	close(fd);

	r->ok = (r->recv > 0);
	return 0;
}

/* ------------------------------------------------------------------ */
/* TCP                                                                */
/* ------------------------------------------------------------------ */

static int probe_tcp(const struct probe_opts *o, const char *target,
		     struct probe_result *r)
{
	struct sockaddr_storage ss;
	socklen_t slen = 0;
	unsigned int i;

	if (resolve_addr(target, o->family, &ss, &slen) < 0) {
		fprintf(stderr, "smartwan-probe: 无法解析目标 %s\n", target);
		return -1;
	}
	set_family_port(&ss, o->port);

	for (i = 0; i < o->count; i++) {
		double t0;
		double deadline;
		int fd;
		int rc;
		int connected = 0;

		fd = socket(o->family, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (fd < 0) {
			if (errno == EACCES || errno == EPERM) {
				fprintf(stderr, "smartwan-probe: socket(TCP) 被拒绝: %s\n",
					strerror(errno));
				return -2;
			}
			continue;
		}

		if (apply_socket_opts(fd, o) < 0 || set_nonblocking(fd) < 0) {
			close(fd);
			return -2;
		}

		t0 = now_ms();
		r->sent++;

		rc = connect(fd, (struct sockaddr *)&ss, slen);
		if (rc == 0) {
			connected = 1;
		} else if (errno == EINPROGRESS || errno == EINTR) {
			deadline = t0 + o->timeout * 1000.0;

			while (!connected) {
				double remain = deadline - now_ms();
				struct pollfd pfd;
				int pr;

				if (remain <= 0.0)
					break;

				pfd.fd = fd;
				pfd.events = POLLOUT;
				pfd.revents = 0;

				pr = poll(&pfd, 1, (int)remain + 1);
				if (pr < 0) {
					if (errno == EINTR)
						continue;
					break;
				}
				if (pr == 0)
					break;

				{
					int soerr = 0;
					socklen_t elen = sizeof(soerr);

					if (getsockopt(fd, SOL_SOCKET, SO_ERROR,
						       &soerr, &elen) < 0)
						break;
					if (soerr == 0)
						connected = 1;
					else
						break;	/* ECONNREFUSED 等：算失败 */
				}
			}
		}

		if (connected)
			record_rtt(r, now_ms() - t0);

		close(fd);
	}

	r->ok = (r->recv > 0);
	return 0;
}

/* ------------------------------------------------------------------ */
/* DNS（UDP A 查询，收到任意应答即判定连通）                            */
/* ------------------------------------------------------------------ */

static int dns_build_query(unsigned char *buf, size_t buflen, unsigned short id)
{
	size_t p = 0;

	if (buflen < 12 + 5 + 4)
		return -1;

	memset(buf, 0, buflen);
	buf[0] = (unsigned char)(id >> 8);
	buf[1] = (unsigned char)(id & 0xff);
	buf[2] = 0x01;			/* RD=1 */
	buf[3] = 0x00;
	buf[4] = 0x00;			/* QDCOUNT 高字节 */
	buf[5] = 0x01;			/* QDCOUNT=1 */
	p = 12;

	/* 单标签根下名字 "a"：有些解析器对 "." 查询行为不一致，这里用最小合法名 */
	buf[p++] = 0x01;
	buf[p++] = 'a';
	buf[p++] = 0x00;
	buf[p++] = 0x00;		/* QTYPE A */
	buf[p++] = 0x01;
	buf[p++] = 0x00;		/* QCLASS IN */
	buf[p++] = 0x01;

	return (int)p;
}

static int probe_dns(const struct probe_opts *o, const char *target,
		     struct probe_result *r)
{
	struct sockaddr_storage ss;
	socklen_t slen = 0;
	unsigned short id;
	unsigned int i;
	int qlen;
	unsigned char query[64];

	if (resolve_addr(target, o->family, &ss, &slen) < 0) {
		fprintf(stderr, "smartwan-probe: 无法解析目标 %s\n", target);
		return -1;
	}
	set_family_port(&ss, o->port);

	id = (unsigned short)(getpid() & 0xffff);
	qlen = dns_build_query(query, sizeof(query), id);
	if (qlen < 0)
		return -2;

	for (i = 0; i < o->count; i++) {
		int fd;
		double t0;
		double deadline;
		int got = 0;

		fd = socket(o->family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (fd < 0) {
			if (errno == EACCES || errno == EPERM) {
				fprintf(stderr, "smartwan-probe: socket(UDP) 被拒绝: %s\n",
					strerror(errno));
				return -2;
			}
			continue;
		}

		if (apply_socket_opts(fd, o) < 0 || set_nonblocking(fd) < 0) {
			close(fd);
			return -2;
		}

		t0 = now_ms();
		r->sent++;

		if (sendto(fd, query, (size_t)qlen, 0,
			   (struct sockaddr *)&ss, slen) < 0) {
			close(fd);
			if (errno == EACCES || errno == EPERM)
				return -2;
			continue;
		}

		deadline = t0 + o->timeout * 1000.0;

		while (!got) {
			double remain = deadline - now_ms();
			struct pollfd pfd;
			int pr;

			if (remain <= 0.0)
				break;

			pfd.fd = fd;
			pfd.events = POLLIN;
			pfd.revents = 0;

			pr = poll(&pfd, 1, (int)remain + 1);
			if (pr < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			if (pr == 0)
				break;

			if (pfd.revents & POLLIN) {
				unsigned char buf[RECV_BUF];
				ssize_t n = recv(fd, buf, sizeof(buf), 0);

				if (n < 0) {
					if (errno == EINTR || errno == EAGAIN ||
					    errno == EWOULDBLOCK)
						continue;
					break;
				}

				if (n < 12)
					continue;

				/* 校验 id 与 QR 位：任意 RCODE 都算"线路可通" */
				if ((unsigned short)((buf[0] << 8) | buf[1]) != id)
					continue;
				if (!(buf[2] & 0x80))
					continue;

				record_rtt(r, now_ms() - t0);
				got = 1;
			}
		}

		close(fd);
	}

	r->ok = (r->recv > 0);
	return 0;
}

/* ------------------------------------------------------------------ */
/* 输出                                                               */
/* ------------------------------------------------------------------ */

static unsigned int calc_loss(const struct probe_result *r)
{
	unsigned int lost;

	if (r->sent == 0)
		return 100;

	if (r->recv >= r->sent)
		return 0;

	lost = r->sent - r->recv;

	return (unsigned int)((lost * 100 + r->sent / 2) / r->sent);
}

static void json_escape(const char *in, char *out, size_t outlen)
{
	size_t o = 0;

	if (outlen == 0)
		return;

	for (; *in != '\0' && o + 2 < outlen; in++) {
		unsigned char c = (unsigned char)*in;

		if (c == '"' || c == '\\') {
			out[o++] = '\\';
			out[o++] = (char)c;
		} else if (c < 0x20) {
			out[o++] = ' ';
		} else {
			out[o++] = (char)c;
		}
	}

	out[o] = '\0';
}

static void print_json(const struct probe_opts *o, const struct probe_result *res,
		       int ntargets)
{
	char esc[512];
	int i;

	printf("{");

	printf("\"ifname\":");
	if (o->ifname != NULL && o->ifname[0] != '\0') {
		json_escape(o->ifname, esc, sizeof(esc));
		printf("\"%s\"", esc);
	} else {
		printf("null");
	}

	printf(",\"mark\":");
	if (o->mark_set)
		printf("\"0x%x\"", o->mark);
	else
		printf("null");

	printf(",\"results\":[");

	for (i = 0; i < ntargets; i++) {
		const struct probe_result *r = &res[i];

		if (i > 0)
			printf(",");

		json_escape(r->target, esc, sizeof(esc));
		printf("{\"target\":\"%s\",\"ok\":%s,\"sent\":%u,\"recv\":%u,\"loss\":%u",
		       esc, r->ok ? "true" : "false",
		       r->sent, r->recv, calc_loss(r));

		if (r->have_rtt) {
			printf(",\"rtt_avg\":%.1f,\"rtt_min\":%.1f,\"rtt_max\":%.1f",
			       r->rtt_sum / (double)r->recv, r->rtt_min, r->rtt_max);
		} else {
			printf(",\"rtt_avg\":null,\"rtt_min\":null,\"rtt_max\":null");
		}

		printf("}");
	}

	printf("]}\n");
}

static void print_human(const struct probe_opts *o, const struct probe_result *res,
			int ntargets)
{
	int i;

	for (i = 0; i < ntargets; i++) {
		const struct probe_result *r = &res[i];
		const char *mname = (o->method == METHOD_ICMP) ? "icmp" :
				    (o->method == METHOD_TCP) ? "tcp" : "dns";

		printf("%s %s (%s): %s sent=%u recv=%u loss=%u%%",
		       (o->ifname != NULL && o->ifname[0] != '\0') ? o->ifname : "-",
		       r->target, mname, r->ok ? "ok" : "FAIL",
		       r->sent, r->recv, calc_loss(r));

		if (r->have_rtt) {
			printf(" rtt=%.1f/%.1f/%.1f ms (avg/min/max)",
			       r->rtt_sum / (double)r->recv, r->rtt_min, r->rtt_max);
		}

		printf("\n");
	}
}

static void usage(FILE *fp)
{
	fprintf(fp,
		"用法: smartwan-probe [选项] <target>...\n"
		"  -4, --ipv4             IPv4（默认）\n"
		"  -6, --ipv6             IPv6\n"
		"  -i, --ifname NAME      绑定出口设备（SO_BINDTODEVICE）\n"
		"  -m, --mark 0xNNNN      设置 fwmark（SO_MARK）\n"
		"  -M, --method M         icmp | tcp | dns（默认 icmp）\n"
		"  -p, --port N           tcp/dns 端口（默认 443 / 53）\n"
		"  -c, --count N          每目标探测次数（默认 1，最大 %d）\n"
		"  -t, --timeout S        单次超时秒（默认 2）\n"
		"  -s, --src ADDR         绑定源地址（可选）\n"
		"  -J, --json             输出 JSON\n"
		"  -h, --help             显示本帮助\n"
		"退出码: 0=至少一个目标通, 1=全部不通, 2=参数或权限错误\n",
		MAX_COUNT);
}

/* ------------------------------------------------------------------ */
/* main                                                               */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
	static const struct option longopts[] = {
		{ "ipv4",	no_argument,		NULL, '4' },
		{ "ipv6",	no_argument,		NULL, '6' },
		{ "ifname",	required_argument,	NULL, 'i' },
		{ "mark",	required_argument,	NULL, 'm' },
		{ "method",	required_argument,	NULL, 'M' },
		{ "port",	required_argument,	NULL, 'p' },
		{ "count",	required_argument,	NULL, 'c' },
		{ "timeout",	required_argument,	NULL, 't' },
		{ "src",	required_argument,	NULL, 's' },
		{ "json",	no_argument,		NULL, 'J' },
		{ "help",	no_argument,		NULL, 'h' },
		{ NULL,		0,			NULL,  0  }
	};

	struct probe_opts o;
	static struct probe_result results[MAX_TARGETS];
	int ntargets = 0;
	int ok_count = 0;
	int opt;
	int i;

	memset(&o, 0, sizeof(o));
	o.family = AF_INET;
	o.method = METHOD_ICMP;
	o.count = 1;
	o.timeout = 2.0;
	o.port = 0;

	/* 进程默认忽略 SIGPIPE（UDP/TCP 对端关闭时不要被信号打断） */
	signal(SIGPIPE, SIG_IGN);

	while ((opt = getopt_long(argc, argv, "46i:m:M:p:c:t:s:Jh",
				  longopts, NULL)) != -1) {
		switch (opt) {
		case '4':
			o.family = AF_INET;
			break;
		case '6':
			o.family = AF_INET6;
			break;
		case 'i':
			o.ifname = optarg;
			break;
		case 'm': {
			char *end = NULL;
			unsigned long v;

			errno = 0;
			v = strtoul(optarg, &end, 0);
			if (errno != 0 || end == optarg || (end != NULL && *end != '\0') ||
			    v > 0xffffffffUL) {
				fprintf(stderr, "smartwan-probe: 非法 mark: %s\n", optarg);
				return RC_USAGE;
			}
			o.mark = (unsigned int)v;
			o.mark_set = 1;
			break;
		}
		case 'M':
			if (strcmp(optarg, "icmp") == 0) {
				o.method = METHOD_ICMP;
			} else if (strcmp(optarg, "tcp") == 0) {
				o.method = METHOD_TCP;
			} else if (strcmp(optarg, "dns") == 0) {
				o.method = METHOD_DNS;
			} else {
				fprintf(stderr, "smartwan-probe: 未知探测方式: %s\n", optarg);
				return RC_USAGE;
			}
			break;
		case 'p': {
			long v;

			errno = 0;
			v = strtol(optarg, NULL, 10);
			if (errno != 0 || v < 1 || v > 65535) {
				fprintf(stderr, "smartwan-probe: 非法端口: %s\n", optarg);
				return RC_USAGE;
			}
			o.port = (unsigned int)v;
			break;
		}
		case 'c': {
			long v;

			errno = 0;
			v = strtol(optarg, NULL, 10);
			if (errno != 0 || v < 1 || v > MAX_COUNT) {
				fprintf(stderr, "smartwan-probe: 非法次数: %s（1..%d）\n",
					optarg, MAX_COUNT);
				return RC_USAGE;
			}
			o.count = (unsigned int)v;
			break;
		}
		case 't': {
			double v = strtod(optarg, NULL);

			if (!(v > 0.0) || v > 60.0) {
				fprintf(stderr, "smartwan-probe: 非法超时: %s（0 < t <= 60）\n",
					optarg);
				return RC_USAGE;
			}
			o.timeout = v;
			break;
		}
		case 's':
			o.src = optarg;
			break;
		case 'J':
			o.json = 1;
			break;
		case 'h':
			usage(stdout);
			return RC_ANY_OK;
		default:
			usage(stderr);
			return RC_USAGE;
		}
	}

	if (optind >= argc) {
		fprintf(stderr, "smartwan-probe: 至少需要一个探测目标\n");
		usage(stderr);
		return RC_USAGE;
	}

	if (o.port == 0)
		o.port = (o.method == METHOD_DNS) ? 53 : 443;

	/* 命令行里目标过多时截断（v1 上限 MAX_TARGETS 足够） */
	for (i = optind; i < argc && ntargets < MAX_TARGETS; i++) {
		memset(&results[ntargets], 0, sizeof(results[ntargets]));
		snprintf(results[ntargets].target, sizeof(results[ntargets].target),
			 "%s", argv[i]);
		ntargets++;
	}

	for (i = 0; i < ntargets; i++) {
		int rc;

		if (o.method == METHOD_ICMP)
			rc = probe_icmp(&o, results[i].target, &results[i]);
		else if (o.method == METHOD_TCP)
			rc = probe_tcp(&o, results[i].target, &results[i]);
		else
			rc = probe_dns(&o, results[i].target, &results[i]);

		if (rc == -2) {
			/* 权限/参数级错误：先把已有结果打出来，再用退出码 2 结束 */
			if (o.json)
				print_json(&o, results, ntargets);
			else
				print_human(&o, results, ntargets);

			return RC_USAGE;
		}

		if (results[i].ok)
			ok_count++;
	}

	if (o.json)
		print_json(&o, results, ntargets);
	else
		print_human(&o, results, ntargets);

	return (ok_count > 0) ? RC_ANY_OK : RC_ALL_FAIL;
}
