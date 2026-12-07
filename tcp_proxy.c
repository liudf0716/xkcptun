/********************************************************************\
 * This program is free software; you can redistribute it and/or    *
 * modify it under the terms of the GNU General Public License as   *
 * published by the Free Software Foundation; either version 2 of   *
 * the License, or (at your option) any later version.              *
 *                                                                  *
 * This program is distributed in the hope that it will be useful,  *
 * but WITHOUT ANY WARRANTY; without even the implied warranty of   *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the    *
 * GNU General Public License for more details.                     *
 *                                                                  *
 * You should have received a copy of the GNU General Public License*
 * along with this program; if not, contact:                        *
 *                                                                  *
 * Free Software Foundation           Voice:  +1-617-542-5942       *
 * 59 Temple Place - Suite 330        Fax:    +1-617-542-2652       *
 * Boston, MA  02111-1307,  USA       gnu@gnu.org                   *
 *                                                                  *
\********************************************************************/

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <syslog.h>

#include <event2/bufferevent.h>
#include <event2/buffer.h>
#include <event2/listener.h>
#include <event2/util.h>

#include "xkcp_util.h"
#include "xkcp_proto.h"
#include "xkcp_auth.h"
#include "tcp_proxy.h"
#include "xkcp_client.h"
#include "debug.h"

#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>

static uint32_t gen_conv_id(void *tunnel)
{
	uint32_t conv;

	do {
		conv = xkcp_random_u32();
		uint16_t lo = (uint16_t)(conv & 0xFFFFU);
		uint16_t hi = (uint16_t)((conv >> 16) & 0xFFFFU);
		if (lo == 0x5558U || lo == 0x5855U || hi == 0x5558U || hi == 0x5855U)
			continue;
	} while (conv == 0 || xkcp_find_task((IUINT32)conv, NULL, tunnel) != NULL);

	return conv;
}

#include <arpa/inet.h>
#ifndef SO_ORIGINAL_DST
#define SO_ORIGINAL_DST 80
#endif

static void
tcp_proxy_read_cb(struct bufferevent *bev, void *ctx)
{
	struct xkcp_task *task = ctx;
	if (!task || !task->kcp)
		return;
	xkcp_tcp_read_cb(bev, task);
	task->last_keepalive = task->last_active = task->last_recv = iclock();
	xkcp_forward_data(task);
}

static void
tcp_proxy_event_cb(struct bufferevent *bev, short what, void *ctx)
{
	xkcp_tcp_event_cb(bev, what, ctx);
}

static uint16_t read_be16(const unsigned char *p)
{
	uint16_t net;
	memcpy(&net, p, sizeof(net));
	return ntohs(net);
}

static void socks5_reject_and_close(struct bufferevent *bev, struct xkcp_task *task,
				    const uint8_t *rep, size_t rep_len)
{
	if (rep && rep_len > 0)
		bufferevent_write(bev, rep, rep_len);
	del_task(task);
	if (task->kcp) {
		ikcp_release(task->kcp);
		task->kcp = NULL;
	}
	task->bev = NULL;
	free(task);
	xkcp_bev_close_graceful(bev);
}

static void
tcp_proxy_socks5_read_cb(struct bufferevent *bev, void *ctx)
{
	struct xkcp_task *task = ctx;
	struct xkcp_tunnel *tunnel = task ? task->tunnel : NULL;
	struct evbuffer *input = bufferevent_get_input(bev);
	size_t len = evbuffer_get_length(input);
	unsigned char buf[512];

	if (!task || !tunnel || !task->kcp)
		return;

	if (task->socks5_state == XKCP_S5_GREETING) {
		if (len < 2)
			return;
		evbuffer_copyout(input, buf, 2);
		uint8_t ver = buf[0];
		uint8_t nmethods = buf[1];
		if (ver != 5) {
			debug(LOG_WARNING, "[%s] invalid SOCKS5 version [%u], closing", tunnel->name, ver);
			socks5_reject_and_close(bev, task, NULL, 0);
			return;
		}
		if (len < (size_t)(2 + nmethods))
			return;
		evbuffer_drain(input, 2 + nmethods);

		/* Reply: VER 5, METHOD 0 (No authentication required) */
		uint8_t reply[2] = {0x05, 0x00};
		bufferevent_write(bev, reply, 2);
		task->socks5_state = XKCP_S5_REQUEST;

		len = evbuffer_get_length(input);
		if (len == 0)
			return;
	}

	if (task->socks5_state == XKCP_S5_REQUEST) {
		if (len < 4)
			return;
		evbuffer_copyout(input, buf, 4);
		uint8_t ver = buf[0];
		uint8_t cmd = buf[1];
		uint8_t atyp = buf[3];

		if (ver != 5 || cmd != 1 /* CONNECT */) {
			debug(LOG_WARNING, "[%s] unsupported SOCKS5 cmd [%u]", tunnel->name, cmd);
			uint8_t err_rep[10] = {0x05, 0x07, 0x00, 0x01, 0,0,0,0, 0,0};
			socks5_reject_and_close(bev, task, err_rep, sizeof(err_rep));
			return;
		}

		char thost[256] = {0};
		uint16_t tport = 0;
		size_t req_len = 0;

		if (atyp == 1) { /* IPv4 */
			req_len = 4 + 4 + 2;
			if (len < req_len)
				return;
			evbuffer_copyout(input, buf, req_len);
			struct in_addr in;
			memcpy(&in.s_addr, buf + 4, 4);
			inet_ntop(AF_INET, &in, thost, sizeof(thost));
			tport = read_be16(buf + 8);
		} else if (atyp == 3) { /* Domain name */
			if (len < 5)
				return;
			evbuffer_copyout(input, buf, 5);
			uint8_t dlen = buf[4];
			req_len = 4 + 1 + dlen + 2;
			if (len < req_len)
				return;
			evbuffer_copyout(input, buf, req_len);
			size_t copy_len = (size_t)dlen;
			if (copy_len >= sizeof(thost))
				copy_len = sizeof(thost) - 1;
			memcpy(thost, buf + 5, copy_len);
			thost[copy_len] = '\0';
			tport = read_be16(buf + 5 + dlen);
		} else if (atyp == 4) { /* IPv6 */
			req_len = 4 + 16 + 2;
			if (len < req_len)
				return;
			evbuffer_copyout(input, buf, req_len);
			struct in6_addr in6;
			memcpy(&in6, buf + 4, 16);
			inet_ntop(AF_INET6, &in6, thost, sizeof(thost));
			tport = read_be16(buf + 20);
		} else {
			debug(LOG_WARNING, "[%s] unsupported SOCKS5 atyp [%u]", tunnel->name, atyp);
			uint8_t err_rep[10] = {0x05, 0x08, 0x00, 0x01, 0,0,0,0, 0,0};
			socks5_reject_and_close(bev, task, err_rep, sizeof(err_rep));
			return;
		}

		evbuffer_drain(input, req_len);

		/* Send authenticated dynamic target header to KCP */
		char hdr_buf[XKCP_MAX_HDR_LEN];
		int hlen = -1;
		if (tunnel->param.key && tunnel->param.key[0] != '\0') {
			hlen = xkcp_auth_encode_header(hdr_buf, sizeof(hdr_buf), thost, tport,
						       tunnel->param.key, task->conv, (uint32_t)time(NULL));
		} else if (tunnel->param.allow_legacy_unauth) {
			hlen = xkcp_proto_encode_header(hdr_buf, sizeof(hdr_buf), thost, tport);
		}
		if (hlen <= 0) {
			debug(LOG_ERR, "[%s] conv [%u] encode dynamic target [%s]:[%u] failed",
			      tunnel->name, task->conv, thost, tport);
			uint8_t err_rep[10] = {0x05, 0x01, 0x00, 0x01, 0,0,0,0, 0,0};
			socks5_reject_and_close(bev, task, err_rep, sizeof(err_rep));
			return;
		}
		/* Reply: Success (0x00), BND.ADDR 0.0.0.0:0 */
		uint8_t succ_rep[10] = {0x05, 0x00, 0x00, 0x01, 0,0,0,0, 0,0};
		bufferevent_write(bev, succ_rep, sizeof(succ_rep));
		ikcp_send(task->kcp, hdr_buf, hlen);
		debug(LOG_INFO, "[%s] conv [%u] SOCKS5 connected to target [%s]:[%u]",
		      tunnel->name, task->conv, thost, tport);
		snprintf(task->target_host, sizeof(task->target_host), "%s", thost);
		task->target_port = tport;

		/* Switch to standard stream relay */
		task->socks5_state = XKCP_S5_CONNECTED;
		bufferevent_setcb(bev, tcp_proxy_read_cb, NULL, tcp_proxy_event_cb, task);

		/* Forward any early data */
		if (evbuffer_get_length(input) > 0) {
			tcp_proxy_read_cb(bev, task);
		}
	}
}

#ifdef __linux__
struct xkcp_bpf_tcp_session_key {
	uint32_t client_ip;
	uint16_t client_port;
	uint16_t pad;
};

struct xkcp_bpf_tcp_session_val {
	uint32_t orig_dst_ip;
	uint16_t orig_dst_port;
	uint16_t pad;
	uint64_t timestamp;
	uint64_t packets;
	uint64_t bytes;
	uint32_t cur_s_bytes;
	uint32_t prev_s_bytes;
	uint32_t est_slot;
	uint32_t reserved;
};

_Static_assert(sizeof(struct xkcp_bpf_tcp_session_key) == 8, "xkcp_bpf_tcp_session_key size");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_tcp_session_key, client_ip) == 0, "tcp key client_ip");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_tcp_session_key, client_port) == 4, "tcp key client_port");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_tcp_session_key, pad) == 6, "tcp key pad");
_Static_assert(sizeof(struct xkcp_bpf_tcp_session_val) == 48, "xkcp_bpf_tcp_session_val size");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_tcp_session_val, orig_dst_ip) == 0, "tcp val orig_dst_ip");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_tcp_session_val, orig_dst_port) == 4, "tcp val orig_dst_port");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_tcp_session_val, pad) == 6, "tcp val pad");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_tcp_session_val, timestamp) == 8, "tcp val timestamp");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_tcp_session_val, packets) == 16, "tcp val packets");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_tcp_session_val, bytes) == 24, "tcp val bytes");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_tcp_session_val, cur_s_bytes) == 32, "tcp val cur_s_bytes");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_tcp_session_val, prev_s_bytes) == 36, "tcp val prev_s_bytes");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_tcp_session_val, est_slot) == 40, "tcp val est_slot");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_tcp_session_val, reserved) == 44, "tcp val reserved");

static int xkcp_lookup_xdns_tcp_session(struct in_addr client_ip, uint16_t client_port, struct sockaddr_in *orig_dst)
{
	static struct xkcp_bpf_map_cache cache = {
		.fd = -1,
		.map_name = "xdns_tcp_sessions",
		.key_size = sizeof(struct xkcp_bpf_tcp_session_key),
		.min_val_size = 16,
		.max_val_size = sizeof(struct xkcp_bpf_tcp_session_val)
	};

	struct xkcp_bpf_tcp_session_key key;
	memset(&key, 0, sizeof(key));
	key.client_ip = client_ip.s_addr;
	key.client_port = client_port;

	struct xkcp_bpf_tcp_session_val val;
	if (xkcp_bpf_map_lookup(&cache, &key, &val, sizeof(val)) == 0) {
		memset(orig_dst, 0, sizeof(*orig_dst));
		orig_dst->sin_family = AF_INET;
		orig_dst->sin_addr.s_addr = val.orig_dst_ip;
		orig_dst->sin_port = val.orig_dst_port;
		return 0;
	}
	return -1;
}

static int tcp_proxy_ebpf_lookup_cb(void *ctx, struct sockaddr_in *orig_dst)
{
	const struct sockaddr_in *client_peer = ctx;
	return xkcp_lookup_xdns_tcp_session(client_peer->sin_addr, client_peer->sin_port, orig_dst);
}
#endif

static int tcp_proxy_so_orig_dst_cb(void *ctx, struct sockaddr_in *orig_dst)
{
	evutil_socket_t fd = *(evutil_socket_t *)ctx;
	socklen_t dlen = sizeof(*orig_dst);
	if (getsockopt(fd, SOL_IP, SO_ORIGINAL_DST, orig_dst, &dlen) == 0 &&
	    dlen >= (socklen_t)sizeof(*orig_dst))
		return 0;
	return -1;
}

void
tcp_proxy_accept_cb(struct evconnlistener *listener, evutil_socket_t fd,
    struct sockaddr *a, int slen, void *param)
{
	(void)a;
	(void)slen;
	struct xkcp_proxy_param *p = param;
	struct xkcp_tunnel *tunnel = p ? p->tunnel : NULL;
	struct bufferevent *b_in = NULL;
	struct event_base *base = evconnlistener_get_base(listener);

	if (!tunnel) {
		/* no tunnel context: cannot route this connection anywhere */
		debug(LOG_ERR, "accept without tunnel context, closing fd [%d]", fd);
		evutil_closesocket(fd);
		return;
	}

	xkcp_set_tcp_nodelay(fd);
	b_in = bufferevent_socket_new(base, fd,
	    BEV_OPT_CLOSE_ON_FREE|BEV_OPT_DEFER_CALLBACKS);
	if (!b_in) {
		debug(LOG_ERR, "[%s] bufferevent_socket_new failed, closing fd [%d]",
		      tunnel->name, fd);
		evutil_closesocket(fd);
		return;
	}

	IUINT32 conv = gen_conv_id(tunnel);
	ikcpcb *kcp_client = ikcp_create(conv, p);
	if (!kcp_client) {
		debug(LOG_ERR, "[%s] ikcp_create failed, closing fd [%d]", tunnel->name, fd);
		bufferevent_free(b_in);
		return;
	}
	xkcp_set_tunnel_config_param(kcp_client, &tunnel->param);

	debug(LOG_INFO, "[%s] accept new client [%d] in, conv [%u]",
	      tunnel->name, fd, conv);

	struct xkcp_task *task = calloc(1, sizeof(struct xkcp_task));
	if (!task) {
		debug(LOG_ERR, "[%s] alloc task failed, closing fd [%d]", tunnel->name, fd);
		ikcp_release(kcp_client);
		bufferevent_free(b_in);
		return;
	}
	task->kcp = kcp_client;
	task->bev = b_in;
	task->sockaddr = &p->sockaddr;
	task->last_active = iclock();
	task->last_keepalive = task->last_active = task->last_recv = iclock();
	task->user_owned = 0;
	task->conv = conv;
	task->tunnel = tunnel;
	task->handshake_done = 1;
	task->target_host[0] = '\0';
	task->target_port = 0;
	task->socks5_state = XKCP_S5_NONE;
	task->pending_buf = NULL;
	task->egress_state = XKCP_EGRESS_DIRECT;

	/* Metrics & Session tracking */
	tunnel->total_conns++;
	task->create_time = (uint64_t)time(NULL);
	task->client_host[0] = '\0';
	task->client_port = 0;
	struct sockaddr_in client_peer;
	socklen_t plen = sizeof(client_peer);
	int has_client_peer = 0;
	if (getpeername(fd, (struct sockaddr *)&client_peer, &plen) == 0 &&
	    plen >= (socklen_t)sizeof(client_peer) &&
	    client_peer.sin_family == AF_INET) {
		inet_ntop(AF_INET, &client_peer.sin_addr, task->client_host, sizeof(task->client_host));
		task->client_port = ntohs(client_peer.sin_port);
		has_client_peer = 1;
	}

	int is_socks5 = (tunnel->param.proxy_type &&
			 !strcasecmp(tunnel->param.proxy_type, "socks5"));
	int is_redir = (tunnel->param.proxy_type &&
			!strcasecmp(tunnel->param.proxy_type, "redir"));

	if (is_socks5) {
		task->socks5_state = XKCP_S5_GREETING;
		add_task_tail(task, &tunnel->client_task_list);
		bufferevent_setcb(b_in, tcp_proxy_socks5_read_cb, NULL, tcp_proxy_event_cb, task);
		bufferevent_enable(b_in, EV_READ | EV_WRITE);
		return;
	}

	char thost[256] = "127.0.0.1";
	uint16_t tport = (uint16_t)tunnel->param.target_port;
	int has_key = (tunnel->param.key && tunnel->param.key[0] != '\0');
	int is_static_auth = (!is_redir && !tunnel->param.dynamic_target &&
			      tport == 0 && has_key && !tunnel->param.allow_legacy_unauth);
	int need_header = (tunnel->param.dynamic_target || tunnel->param.target_port > 0 || is_redir || is_static_auth);

	if (is_redir) {
		xkcp_redir_lookup_fn ebpf_fn = NULL;
		void *ebpf_ctx = NULL;
#ifdef __linux__
		if (has_client_peer) {
			ebpf_fn = tcp_proxy_ebpf_lookup_cb;
			ebpf_ctx = &client_peer;
		}
#endif
		int found = xkcp_resolve_redir_target(ebpf_fn, ebpf_ctx,
						      tcp_proxy_so_orig_dst_cb, &fd,
						      (uint16_t)tunnel->param.local_port,
						      thost, sizeof(thost), &tport);
		if (found == 1) {
			debug(LOG_INFO, "[%s] conv [%u] eBPF session target [%s]:[%u]",
			      tunnel->name, conv, thost, tport);
		} else if (found == 2) {
			debug(LOG_INFO, "[%s] conv [%u] SO_ORIGINAL_DST target [%s]:[%u]",
			      tunnel->name, conv, thost, tport);
		} else {
			debug(LOG_WARNING, "[%s] conv [%u] failed to resolve transparent original destination",
			      tunnel->name, conv);
			if (tunnel->param.target_addr)
				snprintf(thost, sizeof(thost), "%s", tunnel->param.target_addr);
		}
	} else if (tunnel->param.target_addr) {
		snprintf(thost, sizeof(thost), "%s", tunnel->param.target_addr);
	}

	if (need_header) {
		char hdr_buf[XKCP_MAX_HDR_LEN];
		int hlen = -1;
		if (is_static_auth) {
			hlen = xkcp_auth_encode_static_header(hdr_buf, sizeof(hdr_buf),
							      tunnel->param.key, conv, (uint32_t)time(NULL));
		} else if (has_key) {
			hlen = xkcp_auth_encode_header(hdr_buf, sizeof(hdr_buf), thost, tport,
						       tunnel->param.key, conv, (uint32_t)time(NULL));
		} else if (tunnel->param.allow_legacy_unauth) {
			hlen = xkcp_proto_encode_header(hdr_buf, sizeof(hdr_buf), thost, tport);
		}
		if (hlen > 0) {
			ikcp_send(kcp_client, hdr_buf, hlen);
			debug(LOG_INFO, "[%s] conv [%u] sent authenticated target header [%s]:[%u]",
			      tunnel->name, conv, is_static_auth ? "0.0.0.0" : thost, tport);
		} else {
			debug(LOG_ERR, "[%s] conv [%u] encode target header [%s]:[%u] failed, closing",
			      tunnel->name, conv, thost, tport);
			ikcp_release(kcp_client);
			bufferevent_free(b_in);
			free(task);
			return;
		}
	}

	snprintf(task->target_host, sizeof(task->target_host), "%s", thost);
	task->target_port = tport;

	add_task_tail(task, &tunnel->client_task_list);

	bufferevent_setcb(b_in, tcp_proxy_read_cb, NULL, tcp_proxy_event_cb, task);
	bufferevent_enable(b_in,  EV_READ | EV_WRITE );
}
