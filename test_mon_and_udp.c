#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <event2/buffer.h>
#include <event2/bufferevent.h>
#include <event2/event.h>
#include <event2/listener.h>
#include <event2/util.h>

#include "fec.h"
#include "ikcp.h"
#include "jwHash.h"
#include "udp_proxy.h"
#include "udp_server.h"
#include "xkcp_auth.h"
#include "xkcp_config.h"
#include "xkcp_mon.h"
#include "xkcp_server.h"
#include "xkcp_udp.h"
#include "xkcp_util.h"

struct fec_conn *get_peer_fec(struct xkcp_tunnel *tunnel, const char *key)
{
	(void)tunnel;
	(void)key;
	return NULL;
}

void xkcp_server_drop_peer_fec(struct xkcp_tunnel *tunnel, const char *key)
{
	(void)tunnel;
	(void)key;
}

void clean_useless_client(struct xkcp_tunnel *tunnel)
{
	(void)tunnel;
}

int server_main_loop(void)
{
	return 0;
}

static uint16_t pick_free_tcp_port(void)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	assert(fd >= 0);
	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = 0;
	assert(bind(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
	socklen_t len = sizeof(sin);
	assert(getsockname(fd, (struct sockaddr *)&sin, &len) == 0);
	uint16_t port = ntohs(sin.sin_port);
	close(fd);
	return port;
}

static void pump_base(struct event_base *base, int iterations)
{
	for (int i = 0; i < iterations; i++) {
		event_base_loop(base, EVLOOP_NONBLOCK);
		usleep(2000);
	}
}

static int connect_loopback_nb(uint16_t port)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	assert(fd >= 0);
	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = htons(port);
	assert(connect(fd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
	evutil_make_socket_nonblocking(fd);
	return fd;
}

static size_t query_mon(struct event_base *base, uint16_t port, const char *cmd,
			char *out, size_t cap)
{
	int fd = connect_loopback_nb(port);
	pump_base(base, 5);
	ssize_t nw = send(fd, cmd, strlen(cmd), 0);
	assert(nw == (ssize_t)strlen(cmd));

	size_t total = 0;
	for (int round = 0; round < 50; round++) {
		event_base_loop(base, EVLOOP_NONBLOCK);
		ssize_t nr = recv(fd, out + total, cap - 1 - total, 0);
		if (nr > 0) {
			total += (size_t)nr;
		} else if (nr == 0) {
			break;
		} else if (errno != EAGAIN && errno != EWOULDBLOCK) {
			break;
		}
		usleep(2000);
	}
	out[total] = '\0';
	close(fd);
	return total;
}

static void init_dummy_tunnel(struct xkcp_tunnel *t, const char *name,
			      const char *proto, const char *proxy_type, int local_port)
{
	memset(t, 0, sizeof(*t));
	snprintf(t->name, sizeof(t->name), "%s", name);
	xkcp_param_init(&t->param);
	free(t->param.proto);
	t->param.proto = strdup(proto);
	t->param.proxy_type = strdup(proxy_type);
	t->param.local_port = local_port;
	t->param.remote_port = 9089;
	t->xkcp_fd = -1;
	t->udp_local_fd = -1;
	iqueue_init(&t->client_task_list);
	iqueue_init(&t->udp_client_sessions);
	iqueue_init(&t->udp_server_sessions);
	iqueue_init(&t->udp_dns_ctxs);
}

/* ---------- 1. xkcp_mon JSON schema, proxy_type accuracy, >4096B & >64 conns ---------- */
static void test_mon_json_and_limits(void)
{
	struct event_base *base = event_base_new();
	assert(base != NULL);

	struct xkcp_manager mgr;
	memset(&mgr, 0, sizeof(mgr));
	mgr.base = base;
	mgr.is_server = 0;
	iqueue_init(&mgr.tunnel_list);

	struct xkcp_tunnel t1, t2, t3;
	init_dummy_tunnel(&t1, "tun_redir", "tcp", "redir", 12345);
	init_dummy_tunnel(&t2, "tun_socks5", "tcp", "socks5", 1080);
	init_dummy_tunnel(&t3, "tun_udp_redir", "udp", "redir", 5353);
	iqueue_add_tail(&t1.node, &mgr.tunnel_list);
	iqueue_add_tail(&t2.node, &mgr.tunnel_list);
	iqueue_add_tail(&t3.node, &mgr.tunnel_list);
	mgr.num_tunnels = 3;

	uint16_t mon_port = pick_free_tcp_port();
	struct evconnlistener *listener = set_xkcp_mon_listener(base, (short)mon_port, &mgr);
	assert(listener != NULL);

	/* 1a. Client JSON output emits real proxy_type ("redir", "socks5") rather than hardcoded "forward" */
	char resp[16384];
	size_t n = query_mon(base, mon_port, "json\n", resp, sizeof(resp));
	assert(n > 0);
	assert(strstr(resp, "\"role\": \"client\"") != NULL);
	assert(strstr(resp, "\"name\": \"tun_redir\"") != NULL);
	assert(strstr(resp, "\"proxy_type\": \"redir\"") != NULL);
	assert(strstr(resp, "\"proxy_type\": \"socks5\"") != NULL);
	assert(resp[0] == '{' && strstr(resp, "}\n") != NULL);

	/* 1b. Server JSON & list output */
	mgr.is_server = 1;
	n = query_mon(base, mon_port, "json\n", resp, sizeof(resp));
	assert(n > 0 && strstr(resp, "\"role\": \"server\"") != NULL);
	n = query_mon(base, mon_port, "list\n", resp, sizeof(resp));
	assert(n > 0 && strstr(resp, "xkcptun server tunnels (3 total)") != NULL);
	mgr.is_server = 0;

	/* 1c. Oversized command (> 4096 bytes) must disconnect immediately */
	int big_fd = connect_loopback_nb(mon_port);
	pump_base(base, 5);
	char big_cmd[5000];
	memset(big_cmd, 'A', sizeof(big_cmd));
	ssize_t sent = send(big_fd, big_cmd, sizeof(big_cmd), 0);
	assert(sent > 4096);
	pump_base(base, 15);
	char tmp[64];
	ssize_t r = recv(big_fd, tmp, sizeof(tmp), 0);
	assert(r == 0 || (r < 0 && errno == ECONNRESET)); /* closed by xkcp_mon */
	close(big_fd);

	/* 1d. > 64 concurrent connections evicts oldest idle connection */
	int fds[70];
	for (int i = 0; i < 70; i++) {
		fds[i] = connect_loopback_nb(mon_port);
		event_base_loop(base, EVLOOP_NONBLOCK);
	}
	pump_base(base, 10);

	/* Oldest connection fds[0] MUST have been evicted (EOF or ECONNRESET) */
	r = recv(fds[0], tmp, sizeof(tmp), 0);
	assert(r == 0 || (r < 0 && errno == ECONNRESET));

	/* Newest connection fds[69] MUST still be active and answer "json\n" */
	assert(send(fds[69], "json\n", 5, 0) == 5);
	size_t tail_len = 0;
	for (int round = 0; round < 30; round++) {
		event_base_loop(base, EVLOOP_NONBLOCK);
		ssize_t nr = recv(fds[69], resp + tail_len, sizeof(resp) - 1 - tail_len, 0);
		if (nr > 0)
			tail_len += (size_t)nr;
		else if (nr == 0)
			break;
		usleep(2000);
	}
	resp[tail_len] = '\0';
	assert(tail_len > 0 && strstr(resp, "\"role\": \"client\"") != NULL);

	for (int i = 0; i < 70; i++)
		close(fds[i]);

	evconnlistener_free(listener);
	xkcp_mon_cleanup();
	xkcp_param_free(&t1.param);
	xkcp_param_free(&t2.param);
	xkcp_param_free(&t3.param);
	event_base_free(base);
	printf("[PASS] test_mon_json_and_limits\n");
}

/* ---------- 2. UDP 4096 session LRU cap & 3s port-53 post-reply TTL ---------- */
static void test_udp_lru_and_dns_ttl(void)
{
	struct event_base *base = event_base_new();
	assert(base != NULL);

	struct xkcp_tunnel srv;
	init_dummy_tunnel(&srv, "udp_srv", "udp", "forward", 9089);
	srv.base = base;
	free(srv.param.key);
	srv.param.key = strdup("lru-secret-key");
	srv.param.fec = 0;
	srv.replay_cache = xkcp_replay_cache_new();

	int dummy_fd = socket(AF_INET, SOCK_DGRAM, 0);
	assert(dummy_fd >= 0);
	evutil_make_socket_nonblocking(dummy_fd);

	/* Raise soft RLIMIT_NOFILE so 4096 UDP target sockets fit comfortably */
	xkcp_raise_nofile_limit(65535);

	struct sockaddr_in peer;
	memset(&peer, 0, sizeof(peer));
	peer.sin_family = AF_INET;
	peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	peer.sin_port = htons(40000);

	/* Pick an unused local UDP sink port */
	int sink_fd = socket(AF_INET, SOCK_DGRAM, 0);
	assert(sink_fd >= 0);
	struct sockaddr_in sink_sa;
	memset(&sink_sa, 0, sizeof(sink_sa));
	sink_sa.sin_family = AF_INET;
	sink_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sink_sa.sin_port = 0;
	assert(bind(sink_fd, (struct sockaddr *)&sink_sa, sizeof(sink_sa)) == 0);
	socklen_t slen = sizeof(sink_sa);
	assert(getsockname(sink_fd, (struct sockaddr *)&sink_sa, &slen) == 0);
	uint16_t sink_port = ntohs(sink_sa.sin_port);

	char pkt[256];
	for (uint32_t sid = 1; sid <= (uint32_t)(XKCP_UDP_MAX_SESSIONS + 8); sid++) {
		int n = xkcp_udp_encode_req(pkt, sizeof(pkt), sid, "127.0.0.1", sink_port,
					    srv.param.key, "Q", 1);
		assert(n > 0);
		udp_server_handle_packet(&srv, dummy_fd, base, pkt, n, &peer, sizeof(peer));
	}
	assert(srv.udp_server_session_count == XKCP_UDP_MAX_SESSIONS);

	/* Verify oldest sessions (sid 1..8) were evicted while newest remains */
	struct udp_server_session *oldest = iqueue_entry(
		srv.udp_server_sessions.prev, struct udp_server_session, node);
	assert(oldest->session_id == 9U);

	udp_server_cleanup(&srv);
	assert(srv.udp_server_session_count == 0);

	/* Port-53 post-reply 3s TTL vs 60s normal TTL */
	int n1 = xkcp_udp_encode_req(pkt, sizeof(pkt), 501, "127.0.0.1", 53,
				     srv.param.key, "DNS1", 4);
	int n2 = xkcp_udp_encode_req(pkt + 128, 128, 502, "127.0.0.1", 53,
				     srv.param.key, "DNS2", 4);
	assert(n1 > 0 && n2 > 0);
	udp_server_handle_packet(&srv, dummy_fd, base, pkt, n1, &peer, sizeof(peer));
	udp_server_handle_packet(&srv, dummy_fd, base, pkt + 128, n2, &peer, sizeof(peer));
	int n3 = xkcp_udp_encode_req(pkt, sizeof(pkt), 503, "127.0.0.1", sink_port,
				     srv.param.key, "APP", 3);
	assert(n3 > 0);
	udp_server_handle_packet(&srv, dummy_fd, base, pkt, n3, &peer, sizeof(peer));
	assert(srv.udp_server_session_count == 3);

	IUINT32 back4s = iclock() - 4000U;
	struct udp_server_session *s;
	iqueue_foreach(s, &srv.udp_server_sessions, struct udp_server_session, node) {
		s->last_active = back4s;
		if (s->session_id == 501 || s->session_id == 503)
			s->replied = 1;
	}
	udp_server_check_timeout(&srv);
	/* Only sid 501 (port 53 && replied==1) should expire after 4s (> 3s DNS TTL, < 60s session TTL) */
	assert(srv.udp_server_session_count == 2);
	iqueue_foreach(s, &srv.udp_server_sessions, struct udp_server_session, node) {
		assert(s->session_id != 501U);
	}

	udp_server_cleanup(&srv);
	xkcp_replay_cache_free(srv.replay_cache);
	xkcp_param_free(&srv.param);
	close(sink_fd);
	close(dummy_fd);
	event_base_free(base);
	xkcp_cleanup_udp_queue();
	printf("[PASS] test_udp_lru_and_dns_ttl\n");
}

/* ---------- 3. Loopback IPv4 & IPv6 UDP v2 authenticated forwarding ---------- */
struct udp_bridge_ctx {
	struct event_base *base;
	struct xkcp_tunnel *srv_tun;
	struct xkcp_tunnel *cli_tun;
};

static void echo4_cb(evutil_socket_t fd, short what, void *arg)
{
	(void)what;
	(void)arg;
	char buf[512];
	struct sockaddr_in from;
	socklen_t flen = sizeof(from);
	ssize_t n = recvfrom(fd, buf, sizeof(buf) - 16, 0, (struct sockaddr *)&from, &flen);
	if (n > 0) {
		char out[540];
		int olen = snprintf(out, sizeof(out), "ECHO4:%.*s", (int)n, buf);
		sendto(fd, out, (size_t)olen, 0, (struct sockaddr *)&from, flen);
	}
}

static void echo6_cb(evutil_socket_t fd, short what, void *arg)
{
	(void)what;
	(void)arg;
	char buf[512];
	struct sockaddr_in6 from6;
	socklen_t flen = sizeof(from6);
	ssize_t n = recvfrom(fd, buf, sizeof(buf) - 16, 0, (struct sockaddr *)&from6, &flen);
	if (n > 0) {
		char out[540];
		int olen = snprintf(out, sizeof(out), "ECHO6:%.*s", (int)n, buf);
		sendto(fd, out, (size_t)olen, 0, (struct sockaddr *)&from6, flen);
	}
}

static void srv_xkcp_read_cb(evutil_socket_t fd, short what, void *arg)
{
	(void)what;
	struct udp_bridge_ctx *b = arg;
	char buf[2048];
	struct sockaddr_in from;
	socklen_t flen = sizeof(from);
	ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &flen);
	if (n > 0) {
		udp_server_handle_packet(b->srv_tun, fd, b->base, buf, (int)n, &from, (int)flen);
	}
}

static void cli_xkcp_read_cb(evutil_socket_t fd, short what, void *arg)
{
	(void)what;
	struct xkcp_tunnel *cli = arg;
	char buf[2048];
	ssize_t n = recv(fd, buf, sizeof(buf), 0);
	if (n > 0) {
		udp_proxy_handle_server_packet(cli, buf, (int)n);
	}
}

static void run_one_udp_roundtrip(struct event_base *base, const char *target_host,
				  uint16_t target_port, const char *msg, const char *expected)
{
	struct xkcp_tunnel srv, cli;
	init_dummy_tunnel(&srv, "srv_udp", "udp", "forward", 0);
	init_dummy_tunnel(&cli, "cli_udp", "udp", "forward", 0);
	srv.base = base;
	cli.base = base;
	free(srv.param.key); srv.param.key = strdup("v2-loopback-key");
	free(cli.param.key); cli.param.key = strdup("v2-loopback-key");
	srv.param.fec = 0;
	cli.param.fec = 0;
	srv.replay_cache = xkcp_replay_cache_new();
	cli.replay_cache = xkcp_replay_cache_new();

	int srv_fd = socket(AF_INET, SOCK_DGRAM, 0);
	assert(srv_fd >= 0);
	evutil_make_socket_nonblocking(srv_fd);
	struct sockaddr_in srv_sa;
	memset(&srv_sa, 0, sizeof(srv_sa));
	srv_sa.sin_family = AF_INET;
	srv_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	srv_sa.sin_port = 0;
	assert(bind(srv_fd, (struct sockaddr *)&srv_sa, sizeof(srv_sa)) == 0);
	socklen_t slen = sizeof(srv_sa);
	assert(getsockname(srv_fd, (struct sockaddr *)&srv_sa, &slen) == 0);
	srv.xkcp_fd = srv_fd;

	int cli_xkcp_fd = socket(AF_INET, SOCK_DGRAM, 0);
	assert(cli_xkcp_fd >= 0);
	evutil_make_socket_nonblocking(cli_xkcp_fd);
	struct sockaddr_in cli_xsa;
	memset(&cli_xsa, 0, sizeof(cli_xsa));
	cli_xsa.sin_family = AF_INET;
	cli_xsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	cli_xsa.sin_port = 0;
	assert(bind(cli_xkcp_fd, (struct sockaddr *)&cli_xsa, sizeof(cli_xsa)) == 0);
	cli.xkcp_fd = cli_xkcp_fd;
	cli.client_proxy_param.sockaddr = srv_sa;

	free(cli.param.local_interface);
	cli.param.local_interface = strdup("127.0.0.1");
	cli.param.local_port = 0;
	cli.param.target_addr = strdup(target_host);
	cli.param.target_port = target_port;
	cli.param.sock_buf = 65536;
	assert(init_udp_proxy(&cli) == 0);

	struct sockaddr_in proxy_sa;
	socklen_t plen = sizeof(proxy_sa);
	assert(getsockname(cli.udp_local_fd, (struct sockaddr *)&proxy_sa, &plen) == 0);

	struct udp_bridge_ctx bctx = { .base = base, .srv_tun = &srv, .cli_tun = &cli };
	struct event *srv_ev = event_new(base, srv_fd, EV_READ | EV_PERSIST, srv_xkcp_read_cb, &bctx);
	struct event *cli_ev = event_new(base, cli_xkcp_fd, EV_READ | EV_PERSIST, cli_xkcp_read_cb, &cli);
	assert(srv_ev != NULL && cli_ev != NULL);
	event_add(srv_ev, NULL);
	event_add(cli_ev, NULL);

	int app_fd = socket(AF_INET, SOCK_DGRAM, 0);
	assert(app_fd >= 0);
	evutil_make_socket_nonblocking(app_fd);
	assert(sendto(app_fd, msg, strlen(msg), 0, (struct sockaddr *)&proxy_sa, sizeof(proxy_sa)) ==
	       (ssize_t)strlen(msg));

	char rbuf[256] = {0};
	ssize_t got = -1;
	for (int i = 0; i < 80; i++) {
		event_base_loop(base, EVLOOP_NONBLOCK);
		got = recv(app_fd, rbuf, sizeof(rbuf) - 1, 0);
		if (got > 0)
			break;
		usleep(2000);
	}
	assert(got == (ssize_t)strlen(expected));
	rbuf[got] = '\0';
	assert(strcmp(rbuf, expected) == 0);

	close(app_fd);
	event_del(srv_ev); event_free(srv_ev);
	event_del(cli_ev); event_free(cli_ev);
	udp_proxy_cleanup(&cli);
	udp_server_cleanup(&srv);
	close(cli_xkcp_fd);
	close(srv_fd);
	xkcp_replay_cache_free(cli.replay_cache);
	xkcp_replay_cache_free(srv.replay_cache);
	xkcp_param_free(&cli.param);
	xkcp_param_free(&srv.param);
}

static void test_udp_v4_v6_loopback_forwarding(void)
{
	struct event_base *base = event_base_new();
	assert(base != NULL);

	/* IPv4 echo server */
	int e4 = socket(AF_INET, SOCK_DGRAM, 0);
	assert(e4 >= 0);
	evutil_make_socket_nonblocking(e4);
	struct sockaddr_in sa4;
	memset(&sa4, 0, sizeof(sa4));
	sa4.sin_family = AF_INET;
	sa4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa4.sin_port = 0;
	assert(bind(e4, (struct sockaddr *)&sa4, sizeof(sa4)) == 0);
	socklen_t l4 = sizeof(sa4);
	assert(getsockname(e4, (struct sockaddr *)&sa4, &l4) == 0);
	struct event *ev4 = event_new(base, e4, EV_READ | EV_PERSIST, echo4_cb, NULL);
	assert(ev4 != NULL);
	event_add(ev4, NULL);

	run_one_udp_roundtrip(base, "127.0.0.1", ntohs(sa4.sin_port),
			      "HELLO_V4", "ECHO4:HELLO_V4");

	event_del(ev4); event_free(ev4);
	close(e4);

	/* IPv6 echo server on [::1] */
	int e6 = socket(AF_INET6, SOCK_DGRAM, 0);
	if (e6 >= 0) {
		evutil_make_socket_nonblocking(e6);
		struct sockaddr_in6 sa6;
		memset(&sa6, 0, sizeof(sa6));
		sa6.sin6_family = AF_INET6;
		sa6.sin6_addr = in6addr_loopback;
		sa6.sin6_port = 0;
		if (bind(e6, (struct sockaddr *)&sa6, sizeof(sa6)) == 0) {
			socklen_t l6 = sizeof(sa6);
			assert(getsockname(e6, (struct sockaddr *)&sa6, &l6) == 0);
			struct event *ev6 = event_new(base, e6, EV_READ | EV_PERSIST, echo6_cb, NULL);
			assert(ev6 != NULL);
			event_add(ev6, NULL);

			run_one_udp_roundtrip(base, "::1", ntohs(sa6.sin6_port),
					      "HELLO_V6", "ECHO6:HELLO_V6");

			event_del(ev6); event_free(ev6);
		}
		close(e6);
	}

	event_base_free(base);
	xkcp_cleanup_udp_queue();
	printf("[PASS] test_udp_v4_v6_loopback_forwarding\n");
}

int main(void)
{
	test_mon_json_and_limits();
	test_udp_lru_and_dns_ttl();
	test_udp_v4_v6_loopback_forwarding();
	printf("All test_mon_and_udp suites PASSED!\n");
	return 0;
}
