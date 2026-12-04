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

#include <stdio.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>

#include <netdb.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <syslog.h>
#include <signal.h>

#include <event2/event.h>
#include <event2/event_struct.h>
#include <event2/bufferevent.h>
#include <event2/buffer.h>
#include <event2/listener.h>
#include <event2/dns.h>
#include <event2/util.h>

#include "ikcp.h"
#include "fec.h"
#include "debug.h"
#include "jwHash.h"
#include "xkcp_server.h"
#include "xkcp_config.h"
#include "xkcp_util.h"
#include "xkcp_proto.h"
#include "xkcp_auth.h"
#include "xkcp_mon.h"
#include "tcp_client.h"
#include "udp_server.h"
#include "xkcp_udp.h"

extern struct event_base *g_exit_base;

static int peer_has_active_fec_refs(struct xkcp_tunnel *tunnel, const char *fkey,
				    const struct fec_conn *f);
static void sweep_idle_peer_fec(struct xkcp_tunnel *tunnel);
static int evict_oldest_unauth_session(struct xkcp_tunnel *tunnel);

static int evict_lru_unreferenced_fec(struct xkcp_tunnel *tunnel)
{
	if (!tunnel || !tunnel->server_fec_hash)
		return 0;

	jwHashTable *fec_hash = tunnel->server_fec_hash;
	jwHashEntry **best_pp = NULL;
	uint32_t max_idle = 0;

	for (size_t b = 0; b < fec_hash->buckets; b++) {
		jwHashEntry **pp = &fec_hash->bucket[b];
		while (*pp) {
			jwHashEntry *e = *pp;
			struct fec_conn *f = e->value.ptrValue;
			if (f && !peer_has_active_fec_refs(tunnel, e->key.strValue, f)) {
				uint32_t idle = fec_conn_idle_ms(f);
				if (!best_pp || idle >= max_idle) {
					best_pp = pp;
					max_idle = idle;
				}
			}
			pp = &e->next;
		}
	}

	if (!best_pp)
		return 0;

	jwHashEntry *victim = *best_pp;
	*best_pp = victim->next;
	fec_conn_free((struct fec_conn *)victim->value.ptrValue);
	free(victim->key.strValue);
	free(victim);
	if (tunnel->server_fec_count > 0)
		tunnel->server_fec_count--;
	return 1;
}

struct fec_conn *get_peer_fec(struct xkcp_tunnel *tunnel, const char *key)
{
	struct fec_conn *f = NULL;
	int cap;

	if (!tunnel || !tunnel->server_fec_hash || !key)
		return NULL;
	if (get_ptr_by_str(tunnel->server_fec_hash, (char *)key, (void **)&f) == HASHOK)
		return f;

	if (tunnel->server_fec_count >= XKCP_SERVER_MAX_FEC_PEERS) {
		clean_useless_client(tunnel);
		sweep_idle_peer_fec(tunnel);
		while (tunnel->server_fec_count >= XKCP_SERVER_MAX_FEC_PEERS) {
			if (evict_lru_unreferenced_fec(tunnel))
				continue;
			if (evict_oldest_unauth_session(tunnel)) {
				clean_useless_client(tunnel);
				continue;
			}
			break;
		}
		if (tunnel->server_fec_count >= XKCP_SERVER_MAX_FEC_PEERS) {
			debug(LOG_WARNING, "[%s] server_fec_hash capacity (%d) reached, dropping peer [%s]",
			      tunnel->name, XKCP_SERVER_MAX_FEC_PEERS, key);
			return NULL;
		}
	}

	cap = tunnel->param.mtu > 0 ? tunnel->param.mtu : 1350;
	if (cap < 4096)
		cap = 4096;
	f = fec_conn_new(tunnel->param.data_shard, tunnel->param.parity_shard, cap);
	if (!f) {
		debug(LOG_ERR, "[%s] fec_conn_new failed for [%s], FEC off for this peer",
		      tunnel->name, key);
		return NULL;
	}
	if (add_ptr_by_str(tunnel->server_fec_hash, (char *)key, f) != HASHOK) {
		fec_conn_free(f);
		return NULL;
	}
	tunnel->server_fec_count++;
	return f;
}

static int peer_has_active_fec_refs(struct xkcp_tunnel *tunnel, const char *fkey,
				    const struct fec_conn *f)
{
	if (!tunnel)
		return 0;

	if (tunnel->server_xkcp_hash && fkey) {
		iqueue_head *list = NULL;
		if (get_ptr_by_str(tunnel->server_xkcp_hash, (char *)fkey, (void **)&list) == HASHOK &&
		    list && !iqueue_is_empty(list))
			return 1;
	}

	struct udp_server_session *s;
	iqueue_foreach(s, &tunnel->udp_server_sessions, struct udp_server_session, node) {
		if (s->fec == f)
			return 1;
	}
	return 0;
}

void xkcp_server_drop_peer_fec(struct xkcp_tunnel *tunnel, const char *key)
{
	struct fec_conn *f = NULL;

	if (!tunnel || !tunnel->server_fec_hash || !key)
		return;
	if (get_ptr_by_str(tunnel->server_fec_hash, (char *)key, (void **)&f) != HASHOK || !f)
		return;
	if (peer_has_active_fec_refs(tunnel, key, f))
		return;
	if (del_by_str(tunnel->server_fec_hash, (char *)key) == HASHDELETED) {
		if (tunnel->server_fec_count > 0)
			tunnel->server_fec_count--;
	}
	fec_conn_free(f);
}

void clean_useless_client(struct xkcp_tunnel *tunnel)
{
	if (!tunnel || !tunnel->server_xkcp_hash)
		return;
	jwHashTable *table = tunnel->server_xkcp_hash;
	for (size_t b = 0; b < table->buckets; b++) {
		jwHashEntry **pp = &table->bucket[b];
		while (*pp) {
			jwHashEntry *e = *pp;
			iqueue_head *list = e->value.ptrValue;
			if (list && iqueue_is_empty(list)) {
				*pp = e->next;
				free(list);
				if (tunnel->server_xkcp_peers > 0)
					tunnel->server_xkcp_peers--;
				xkcp_server_drop_peer_fec(tunnel, e->key.strValue);
				free(e->key.strValue);
				free(e);
				continue;
			}
			pp = &e->next;
		}
	}
}

#define FEC_PEER_IDLE_MS	(120 * 1000)

static void sweep_idle_peer_fec(struct xkcp_tunnel *tunnel)
{
	if (!tunnel || !tunnel->server_fec_hash)
		return;
	jwHashTable *fec_hash = tunnel->server_fec_hash;
	for (size_t b = 0; b < fec_hash->buckets; b++) {
		jwHashEntry **pp = &fec_hash->bucket[b];
		while (*pp) {
			jwHashEntry *e = *pp;
			struct fec_conn *f = e->value.ptrValue;

			if (f && fec_conn_idle_ms(f) > FEC_PEER_IDLE_MS &&
			    !peer_has_active_fec_refs(tunnel, e->key.strValue, f)) {
				*pp = e->next;
				debug(LOG_INFO, "[%s] reclaimed idle FEC codec for [%s]",
				      tunnel->name, e->key.strValue);
				fec_conn_free(f);
				free(e->key.strValue);
				free(e);
				if (tunnel->server_fec_count > 0)
					tunnel->server_fec_count--;
				continue;
			}
			pp = &e->next;
		}
	}
}

static int evict_oldest_unauth_session(struct xkcp_tunnel *tunnel)
{
	if (!tunnel || !tunnel->server_xkcp_hash)
		return 0;

	jwHashTable *table = tunnel->server_xkcp_hash;
	struct xkcp_task *oldest = NULL;
	IUINT32 now = iclock();
	IINT32 max_age = -1;

	for (size_t b = 0; b < table->buckets; b++) {
		for (jwHashEntry *e = table->bucket[b]; e; e = e->next) {
			iqueue_head *list = (iqueue_head *)e->value.ptrValue;
			if (!list) continue;
			struct xkcp_task *t;
			iqueue_foreach(t, list, xkcp_task_type, head) {
				if (t->user_owned && !t->handshake_done) {
					IINT32 age = _itimediff(now, t->last_active);
					if (!oldest || age > max_age) {
						oldest = t;
						max_age = age;
					}
				}
			}
		}
	}

	if (!oldest)
		return 0;

	xkcp_forward_close_session(oldest);
	return 1;
}

/* per-tunnel tick: update/keepalive/forward every session, then reap timeouts */
static void server_tick_tunnel(struct xkcp_tunnel *tunnel)
{
	udp_server_check_timeout(tunnel);

	jwHashTable *table = tunnel->server_xkcp_hash;
	size_t b;

	for (b = 0; b < table->buckets; b++) {
		jwHashEntry *e;
		for (e = table->bucket[b]; e; e = e->next) {
			iqueue_head *list = (iqueue_head *)e->value.ptrValue;
			xkcp_update_task_list(list, &tunnel->param);
			xkcp_task_check_timeout_val(list, tunnel->param.conn_timeout);
		}
	}
}

static void timer_event_cb(evutil_socket_t fd, short event, void *arg)
{
	struct xkcp_tunnel *tunnel = arg;
	if (!tunnel) return;

	(void)fd;
	(void)event;

	if (tunnel->server_xkcp_hash) {
		server_tick_tunnel(tunnel);
		IUINT32 now = iclock();
		if ((IINT32)(now - tunnel->last_cleanup) >= 1000) {
			clean_useless_client(tunnel);
			sweep_idle_peer_fec(tunnel);
			tunnel->last_cleanup = now;
		}
	}

	set_timer_interval_ms(&tunnel->timer_event, tunnel->param.interval);
}

static struct xkcp_task *create_new_server_session(struct xkcp_tunnel *tunnel, const int xkcpfd,
			struct event_base *base, struct sockaddr_in *from, int from_len,
			IUINT32 conv, iqueue_head *task_list)
{
	(void)base;
	struct xkcp_proxy_param *param = malloc(sizeof(struct xkcp_proxy_param));
	if (!param) {
		debug(LOG_ERR, "[%s] alloc session param for conv [%u] failed", tunnel->name, conv);
		return NULL;
	}
	memset(param, 0, sizeof(struct xkcp_proxy_param));
	memcpy(&param->sockaddr, from, from_len);
	param->xkcpfd = xkcpfd;
	param->addr_len = from_len;
	param->tunnel = tunnel;

	ikcpcb *kcp_server = ikcp_create(conv, param);
	if (!kcp_server) {
		debug(LOG_ERR, "[%s] ikcp_create for conv [%u] failed", tunnel->name, conv);
		free(param);
		return NULL;
	}
	xkcp_set_tunnel_config_param(kcp_server, &tunnel->param);
	/* Restrict pre-handshake receive window until auth succeeds */
	ikcp_wndsize(kcp_server, -1, 2);

	if (tunnel->param.fec) {
		char fkey[32];
		snprintf(fkey, sizeof(fkey), "%u:%u",
			 ntohl(from->sin_addr.s_addr), ntohs(from->sin_port));
		param->fec = get_peer_fec(tunnel, fkey);
	}

	struct xkcp_task *task = calloc(1, sizeof(struct xkcp_task));
	if (!task) {
		debug(LOG_ERR, "[%s] alloc task for conv [%u] failed", tunnel->name, conv);
		ikcp_release(kcp_server);
		free(param);
		return NULL;
	}
	task->kcp = kcp_server;
	task->bev = NULL;
	task->sockaddr = &param->sockaddr;
	task->last_active = iclock();
	task->last_keepalive = task->last_active = task->last_recv = iclock();
	task->user_owned = 1;
	task->conv = conv;
	task->tunnel = tunnel;
	task->handshake_done = 0;
	task->target_host[0] = '\0';
	task->target_port = 0;
	task->socks5_state = XKCP_S5_NONE;
	task->pending_buf = NULL;
	task->egress_state = XKCP_EGRESS_DIRECT;

	/* Metrics & Session tracking */
	tunnel->total_conns++;
	inet_ntop(AF_INET, &from->sin_addr, task->client_host, sizeof(task->client_host));
	task->client_port = ntohs(from->sin_port);
	task->create_time = (uint64_t)time(NULL);

	add_task_tail(task, task_list);
	debug(LOG_INFO, "[%s] new session conv [%u] created (awaiting dynamic target / data)",
	      tunnel->name, conv);
	return task;
}

static int server_max_preauth_pkt(const struct xkcp_tunnel *tunnel)
{
	return (tunnel->param.mtu > 1500) ? (tunnel->param.mtu + 64) : 2048;
}

static iqueue_head *server_get_or_create_peer_list(struct xkcp_tunnel *tunnel,
						   const struct sockaddr_in *from)
{
	char ipstr[32];
	snprintf(ipstr, sizeof(ipstr), "%u:%u",
		 ntohl(from->sin_addr.s_addr), ntohs(from->sin_port));

	iqueue_head *task_list = NULL;
	if (get_ptr_by_str(tunnel->server_xkcp_hash, ipstr, (void **)&task_list) == HASHOK &&
	    task_list)
		return task_list;

	if (tunnel->server_xkcp_peers >= XKCP_SERVER_MAX_PEERS) {
		clean_useless_client(tunnel);
		if (tunnel->server_xkcp_peers >= XKCP_SERVER_MAX_PEERS) {
			evict_oldest_unauth_session(tunnel);
			clean_useless_client(tunnel);
		}
		if (tunnel->server_xkcp_peers >= XKCP_SERVER_MAX_PEERS)
			return NULL;
	}

	task_list = malloc(sizeof(iqueue_head));
	if (!task_list)
		return NULL;
	iqueue_init(task_list);
	if (add_ptr_by_str(tunnel->server_xkcp_hash, ipstr, task_list) != HASHOK) {
		free(task_list);
		return NULL;
	}
	tunnel->server_xkcp_peers++;
	return task_list;
}

static struct xkcp_task *server_accept_new_session(struct xkcp_tunnel *tunnel,
						   const int xkcpfd,
						   struct event_base *base,
						   const char *buf, int nrecv,
						   struct sockaddr_in *from,
						   int from_len, IUINT32 conv)
{
	uint8_t cmd = (uint8_t)buf[4];
	IUINT32 sn = 0;
	ikcp_decode32u(buf + 12, &sn);

	/* Only create new session for initial data push packet */
	if (cmd != IKCP_CMD_PUSH || sn != 0)
		return NULL;
	if (nrecv > server_max_preauth_pkt(tunnel))
		return NULL;

	while (tunnel->server_unauth_count >= XKCP_SERVER_MAX_UNAUTH_SESSIONS ||
	       tunnel->server_session_count >= XKCP_SERVER_MAX_SESSIONS) {
		if (!evict_oldest_unauth_session(tunnel))
			break;
	}
	if (tunnel->server_session_count >= XKCP_SERVER_MAX_SESSIONS)
		return NULL;

	iqueue_head *task_list = server_get_or_create_peer_list(tunnel, from);
	if (!task_list)
		return NULL;

	return create_new_server_session(tunnel, xkcpfd, base, from, from_len, conv, task_list);
}

static int server_preauth_head_invalid(const struct xkcp_tunnel *tunnel, ikcpcb *kcp)
{
	if (tunnel->param.allow_legacy_unauth)
		return 0;

	IUINT32 head_frg = 0, head_len = 0;
	return ikcp_rcv_head_info(kcp, &head_frg, &head_len) == 0 &&
	       (head_frg > 0 || head_len > XKCP_MAX_HDR_LEN);
}

static int server_preauth_queue_exceeded(const struct xkcp_tunnel *tunnel, ikcpcb *kcp)
{
	int max_qbytes = tunnel->param.allow_legacy_unauth ? 4096 : XKCP_MAX_HDR_LEN;
	return ikcp_rcvbuf_count(kcp) > 2 ||
	       ikcp_rcv_queued_bytes(kcp) > max_qbytes;
}

static void server_handle_preauth_kcp(struct xkcp_tunnel *tunnel,
				      struct xkcp_task *task, IUINT32 conv,
				      const char *buf, int nrecv)
{
	if (nrecv > server_max_preauth_pkt(tunnel))
		return;
	if (ikcp_input(task->kcp, buf, nrecv) < 0) {
		debug(LOG_INFO, "[%s] conv [%u] ikcp_input failed", tunnel->name, conv);
		return;
	}
	if (server_preauth_head_invalid(tunnel, task->kcp)) {
		xkcp_forward_close_session(task);
		return;
	}
	if (!xkcp_forward_data(task))
		return;
	if (!task->handshake_done && server_preauth_queue_exceeded(tunnel, task->kcp))
		xkcp_forward_close_session(task);
}

static void server_handle_packet(struct xkcp_tunnel *tunnel, const int xkcpfd,
				 struct event_base *base, char *buf, int nrecv,
				 struct sockaddr_in *from, int from_len)
{
	if (xkcp_udp_is_req_pkt(buf, nrecv)) {
		udp_server_handle_packet(tunnel, xkcpfd, base, buf, nrecv, from, from_len);
		return;
	}

	if (nrecv < 24)
		return;
	IUINT32 conv = ikcp_getconv(buf);
	if (conv == 0)
		return;

	struct xkcp_task *task = xkcp_find_task(conv, from, tunnel);
	if (!task) {
		task = server_accept_new_session(tunnel, xkcpfd, base, buf, nrecv,
						 from, from_len, conv);
		if (!task)
			return;
	}

	if (!task->kcp)
		return;

	if (!task->handshake_done) {
		server_handle_preauth_kcp(tunnel, task, conv, buf, nrecv);
		return;
	}

	task->last_recv = iclock();
	if (ikcp_input(task->kcp, buf, nrecv) < 0)
		debug(LOG_INFO, "[%s] conv [%u] ikcp_input failed", tunnel->name, conv);
	xkcp_forward_data(task);
}

struct fec_rx_ctx {
	struct xkcp_tunnel *tunnel;
	int xkcpfd;
	struct event_base *base;
	struct sockaddr_in *from;
	int from_len;
};

static void fec_server_deliver_pkt(void *user, const char *pkt, int len)
{
	struct fec_rx_ctx *ctx = user;
	server_handle_packet(ctx->tunnel, ctx->xkcpfd, ctx->base, (char *)pkt, len,
			     ctx->from, ctx->from_len);
}

static void xkcp_server_rcv_cb(const int sock, short int which, void *arg)
{
	struct xkcp_tunnel *tunnel = arg;
	char buf[XKCP_RECV_BUF_LEN];
	struct sockaddr_in from;
	socklen_t from_len;
	int nrecv;

	(void)which;

	while (1) {
		from_len = sizeof(from);
		nrecv = recvfrom(sock, buf, sizeof(buf), 0,
				 (struct sockaddr *)&from, &from_len);
		if (nrecv <= 0)
			break;
		if (from_len < (socklen_t)sizeof(from) || from.sin_family != AF_INET)
			continue;

		if (tunnel->param.fec) {
			int cap = tunnel->param.mtu > 0 ? tunnel->param.mtu : 1350;
			if (cap < 4096)
				cap = 4096;
			if (fec_validate_hdr(buf, nrecv, tunnel->param.data_shard,
					     tunnel->param.parity_shard, cap) < 0)
				continue;

			char fkey[32];
			snprintf(fkey, sizeof(fkey), "%u:%u",
				 ntohl(from.sin_addr.s_addr), ntohs(from.sin_port));
			struct fec_conn *f = get_peer_fec(tunnel, fkey);
			if (f) {
				struct fec_rx_ctx ctx = {
					.tunnel = tunnel,
					.xkcpfd = sock,
					.base = tunnel->base,
					.from = &from,
					.from_len = (int)from_len
				};
				fec_conn_decode(f, buf, nrecv, fec_server_deliver_pkt, &ctx);
			}
			continue;
		}

		server_handle_packet(tunnel, sock, tunnel->base, buf, nrecv, &from, (int)from_len);
	}
}

static int set_xkcp_listener(struct xkcp_tunnel *tunnel)
{
	struct sockaddr_in sin;
	char *addr = get_iface_ip(tunnel->param.local_interface);
	if (!addr) {
		debug(LOG_ERR, "[%s] get_iface_ip [%s] failed",
		      tunnel->name, tunnel->param.local_interface);
		return -1;
	}

	int xkcp_fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (xkcp_fd < 0) {
		debug(LOG_ERR, "[%s] socket(): %s", tunnel->name, strerror(errno));
		free(addr);
		return -1;
	}

	evutil_make_socket_nonblocking(xkcp_fd);
	xkcp_apply_sockbuf_param(xkcp_fd, &tunnel->param);

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = inet_addr(addr);
	sin.sin_port = htons(tunnel->param.local_port);

	if (bind(xkcp_fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
		debug(LOG_ERR, "[%s] xkcp_fd bind(%s:%d) failed: %s",
		      tunnel->name, addr, tunnel->param.local_port, strerror(errno));
		close(xkcp_fd);
		free(addr);
		return -1;
	}

	if (tunnel->param.remote_port > 0) {
		debug(LOG_INFO, "[%s] UDP KCP server listening on %s:%d -> Fallback Target %s:%d",
		      tunnel->name, addr, tunnel->param.local_port,
		      tunnel->param.remote_addr, tunnel->param.remote_port);
	} else {
		debug(LOG_INFO, "[%s] UDP KCP server listening on %s:%d (dynamic gateway)",
		      tunnel->name, addr, tunnel->param.local_port);
	}
	free(addr);
	return xkcp_fd;
}

static void task_list_free(iqueue_head *task_list)
{
	if (!task_list) return;
	struct xkcp_task *task;
	iqueue_head *p, *n;
	for (p = task_list->next, n = p->next; p != task_list; p = n, n = p->next) {
		task = iqueue_entry(p, struct xkcp_task, head);
		if (task->bev) bufferevent_free(task->bev);
		del_task(task);
		if (task->kcp) {
			void *puser = task->kcp->user;
			ikcp_release(task->kcp);
			if (puser) free(puser);
		}
		free(task);
	}
	free(task_list);
}

int server_main_loop(void)
{
	struct event_base *base = NULL;
	struct xkcp_manager mgr;
	struct xkcp_config *cfg = xkcp_get_config();

	xkcp_raise_nofile_limit(65535);

	base = event_base_new();
	if (!base) {
		debug(LOG_ERR, "event_base_new() failed");
		exit(EXIT_FAILURE);
	}

	g_exit_base = base;
	xkcp_set_event_base(base);

	memset(&mgr, 0, sizeof(mgr));
	mgr.base = base;
	mgr.is_server = 1;
	iqueue_init(&mgr.tunnel_list);

	int num_tunnels = (cfg->num_tunnels > 0 && cfg->tunnels) ? cfg->num_tunnels : 1;
	struct xkcp_param *params = (cfg->num_tunnels > 0 && cfg->tunnels) ? cfg->tunnels : &cfg->param;

	for (int i = 0; i < num_tunnels; i++) {
		struct xkcp_param *p = &params[i];
		struct xkcp_tunnel *tunnel = calloc(1, sizeof(struct xkcp_tunnel));
		if (!tunnel) continue;

		snprintf(tunnel->name, sizeof(tunnel->name), "%s", p->name ? p->name : "default");
		xkcp_param_clone(&tunnel->param, p);
		xkcp_warn_default_key(tunnel->name, tunnel->param.key);
		tunnel->base = base;
		tunnel->mgr = &mgr;
		tunnel->xkcp_fd = -1;
		tunnel->udp_local_fd = -1;
		tunnel->server_xkcp_hash = create_hash(1024);
		tunnel->server_fec_hash = create_hash(1024);
		tunnel->replay_cache = xkcp_replay_cache_new();
		tunnel->connect_target = xkcp_server_connect_target;
		init_server_udp(tunnel);

		if (!tunnel->server_xkcp_hash || !tunnel->server_fec_hash || !tunnel->replay_cache) {
			delete_hash(tunnel->server_fec_hash, (void *)fec_conn_free, HASHSTRING, HASHPTR);
			delete_hash(tunnel->server_xkcp_hash, (void *)task_list_free, HASHSTRING, HASHPTR);
			xkcp_replay_cache_free(tunnel->replay_cache);
			xkcp_param_free(&tunnel->param);
			free(tunnel);
			continue;
		}

		tunnel->xkcp_fd = set_xkcp_listener(tunnel);
		if (tunnel->xkcp_fd < 0) {
			delete_hash(tunnel->server_fec_hash, (void *)fec_conn_free, HASHSTRING, HASHPTR);
			delete_hash(tunnel->server_xkcp_hash, (void *)task_list_free, HASHSTRING, HASHPTR);
			xkcp_replay_cache_free(tunnel->replay_cache);
			xkcp_param_free(&tunnel->param);
			free(tunnel);
			continue;
		}

		event_assign(&tunnel->timer_event, base, -1, EV_PERSIST, timer_event_cb, tunnel);
		set_timer_interval_ms(&tunnel->timer_event, p->interval);

		tunnel->xkcp_event = event_new(base, tunnel->xkcp_fd, EV_READ|EV_PERSIST,
					       xkcp_server_rcv_cb, tunnel);
		if (tunnel->xkcp_event)
			event_add(tunnel->xkcp_event, NULL);

		iqueue_add_tail(&tunnel->node, &mgr.tunnel_list);
		mgr.num_tunnels++;
	}

	if (mgr.num_tunnels == 0) {
		debug(LOG_ERR, "No active server tunnels could be initialized. Exiting.");
		event_base_free(base);
		return 1;
	}

	short mport = cfg->mon_port > 0 ? (short)cfg->mon_port : 9087;
	mgr.mon_listener = set_xkcp_mon_listener(base, mport, &mgr);

	mgr.dns_base = evdns_base_new(base, 1);
	if (!mgr.dns_base)
		debug(LOG_WARNING, "evdns_base_new failed, async DNS unavailable");

	xkcp_setup_signals(base);

	debug(LOG_INFO, "xkcptun server started with %d active tunnel(s), mon_port %d",
	      mgr.num_tunnels, mport);

	event_base_dispatch(base);

	/* Cleanup */
	xkcp_cleanup_signals();
	if (mgr.mon_listener) {
		evconnlistener_free(mgr.mon_listener);
		mgr.mon_listener = NULL;
	}
	xkcp_mon_cleanup();

	iqueue_head *p, *n;
	for (p = mgr.tunnel_list.next, n = p->next; p != &mgr.tunnel_list; p = n, n = p->next) {
		struct xkcp_tunnel *t = iqueue_entry(p, struct xkcp_tunnel, node);
		event_del(&t->timer_event);
		if (t->xkcp_event) {
			event_del(t->xkcp_event);
			event_free(t->xkcp_event);
			t->xkcp_event = NULL;
		}
		if (t->udp_wev) {
			event_del(t->udp_wev);
			event_free(t->udp_wev);
			t->udp_wev = NULL;
		}
		if (t->udp_pend) {
			evbuffer_free(t->udp_pend);
			t->udp_pend = NULL;
		}
		if (t->xkcp_fd >= 0) {
			close(t->xkcp_fd);
			t->xkcp_fd = -1;
		}
		delete_hash(t->server_xkcp_hash, (void *)task_list_free, HASHSTRING, HASHPTR);
		t->server_xkcp_hash = NULL;
		udp_server_close_sessions(t);
	}

	if (mgr.dns_base) {
		evdns_base_free(mgr.dns_base, 1);
		mgr.dns_base = NULL;
	}
	xkcp_cleanup_udp_queue();
	event_base_loop(base, EVLOOP_NONBLOCK);

	for (p = mgr.tunnel_list.next, n = p->next; p != &mgr.tunnel_list; p = n, n = p->next) {
		struct xkcp_tunnel *t = iqueue_entry(p, struct xkcp_tunnel, node);
		udp_server_cleanup(t);
		delete_hash(t->server_fec_hash, (void *)fec_conn_free, HASHSTRING, HASHPTR);
		xkcp_replay_cache_free(t->replay_cache);
		xkcp_param_free(&t->param);
		iqueue_del(&t->node);
		free(t);
	}

	event_base_free(base);
	debug(LOG_INFO, "xkcptun server stopped cleanly");
	return 0;
}

int main(int argc, char **argv)
{
	struct xkcp_config *config = xkcp_get_config();
	config->is_server = 1;
	config->main_loop = server_main_loop;

	return xkcp_main(argc, argv);
}
