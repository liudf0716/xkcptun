#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <netdb.h>
#include <syslog.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include <event2/event.h>
#include <event2/buffer.h>
#include <event2/dns.h>
#include <event2/util.h>

#include "udp_server.h"
#include "xkcp_server.h"
#include "xkcp_udp.h"
#include "debug.h"

#define UDP_DNS_PENDING_MAX (64 * 1024)

struct udp_dns_ctx {
	iqueue_head node;
	struct udp_server_session *session;
	struct xkcp_tunnel *tunnel;
};

static size_t hash_server_session(const struct sockaddr_in *client_sa, uint32_t session_id)
{
	uint32_t h = 2166136261U;
	h = (h ^ (uint32_t)client_sa->sin_addr.s_addr) * 16777619U;
	h = (h ^ (uint32_t)client_sa->sin_port) * 16777619U;
	h = (h ^ session_id) * 16777619U;
	return (size_t)(h & (XKCP_UDP_HASH_BUCKETS - 1));
}

static struct udp_server_session *find_server_session(struct xkcp_tunnel *tunnel,
						      const struct sockaddr_in *client_sa,
						      uint32_t session_id)
{
	size_t b = hash_server_session(client_sa, session_id);
	struct udp_server_session *s;
	for (s = tunnel->udp_server_buckets[b]; s; s = s->hnext) {
		if (s->session_id == session_id &&
		    s->client_sa.sin_addr.s_addr == client_sa->sin_addr.s_addr &&
		    s->client_sa.sin_port == client_sa->sin_port) {
			return s;
		}
	}
	return NULL;
}

static void server_session_touch_lru(struct xkcp_tunnel *tunnel, struct udp_server_session *s)
{
	iqueue_del(&s->node);
	iqueue_add(&s->node, &tunnel->udp_server_sessions);
}

static void server_session_insert(struct xkcp_tunnel *tunnel, struct udp_server_session *s)
{
	size_t b = hash_server_session(&s->client_sa, s->session_id);
	s->hnext = tunnel->udp_server_buckets[b];
	tunnel->udp_server_buckets[b] = s;
	iqueue_add(&s->node, &tunnel->udp_server_sessions);
	tunnel->udp_server_session_count++;
}

static void udp_server_session_detach_dns(struct udp_server_session *s)
{
	if (s->dns_ctx) {
		if (s->dns_ctx->session && s->tunnel && s->tunnel->udp_dns_pending > 0)
			s->tunnel->udp_dns_pending--;
		if (!s->dns_req) {
			iqueue_del(&s->dns_ctx->node);
			free(s->dns_ctx);
		} else {
			s->dns_ctx->session = NULL;
		}
		s->dns_ctx = NULL;
	}
	if (s->dns_req) {
		if (s->tunnel && s->tunnel->mgr && s->tunnel->mgr->dns_base)
			evdns_getaddrinfo_cancel(s->dns_req);
		s->dns_req = NULL;
	}
}

static void udp_server_session_unlink_hash(struct udp_server_session *s)
{
	if (!s->tunnel)
		return;
	size_t b = hash_server_session(&s->client_sa, s->session_id);
	struct udp_server_session **pp = &s->tunnel->udp_server_buckets[b];
	while (*pp) {
		if (*pp == s) {
			*pp = s->hnext;
			break;
		}
		pp = &(*pp)->hnext;
	}
	if (s->tunnel->udp_server_session_count > 0)
		s->tunnel->udp_server_session_count--;
}

static void udp_server_session_free(struct udp_server_session *s)
{
	if (!s)
		return;
	udp_server_session_detach_dns(s);
	if (s->pending_pkts) {
		evbuffer_free(s->pending_pkts);
		s->pending_pkts = NULL;
	}
	if (s->target_ev) {
		event_del(s->target_ev);
		event_free(s->target_ev);
		s->target_ev = NULL;
	}
	if (s->target_fd >= 0) {
		close(s->target_fd);
		s->target_fd = -1;
	}
	udp_server_session_unlink_hash(s);
	iqueue_del(&s->node);
	free(s);
}

static void udp_server_queue_pending(struct udp_server_session *session,
				     const char *payload, size_t payload_len)
{
	if (!session || !payload || payload_len == 0 || payload_len > 65535)
		return;
	if (!session->pending_pkts) {
		session->pending_pkts = evbuffer_new();
		if (!session->pending_pkts)
			return;
	}
	if (evbuffer_get_length(session->pending_pkts) + sizeof(uint16_t) + payload_len > UDP_DNS_PENDING_MAX)
		return;
	uint16_t plen = (uint16_t)payload_len;
	evbuffer_add(session->pending_pkts, &plen, sizeof(plen));
	evbuffer_add(session->pending_pkts, payload, payload_len);
}

static void udp_server_flush_pending(struct udp_server_session *session)
{
	if (!session || !session->pending_pkts || session->target_fd < 0)
		return;

	char sbuf[2048];
	while (evbuffer_get_length(session->pending_pkts) >= sizeof(uint16_t)) {
		uint16_t plen = 0;
		evbuffer_remove(session->pending_pkts, &plen, sizeof(plen));
		if (evbuffer_get_length(session->pending_pkts) < plen)
			break;
		char *buf = sbuf;
		char *heap = NULL;
		if (plen > sizeof(sbuf)) {
			heap = malloc(plen);
			if (!heap) {
				evbuffer_drain(session->pending_pkts, plen);
				continue;
			}
			buf = heap;
		}
		evbuffer_remove(session->pending_pkts, buf, plen);
		sendto(session->target_fd, buf, plen, 0,
		       (struct sockaddr *)&session->target_sa, session->target_sa_len);
		session->bytes_in += plen;
		if (session->tunnel)
			session->tunnel->bytes_in += plen;
		free(heap);
	}
	evbuffer_free(session->pending_pkts);
	session->pending_pkts = NULL;
}

static int sockaddr_matches(const struct sockaddr_storage *a, const struct sockaddr_storage *b)
{
	if (a->ss_family != b->ss_family)
		return 0;
	if (a->ss_family == AF_INET) {
		const struct sockaddr_in *a4 = (const struct sockaddr_in *)a;
		const struct sockaddr_in *b4 = (const struct sockaddr_in *)b;
		return a4->sin_port == b4->sin_port &&
		       a4->sin_addr.s_addr == b4->sin_addr.s_addr;
	}
	if (a->ss_family == AF_INET6) {
		const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)a;
		const struct sockaddr_in6 *b6 = (const struct sockaddr_in6 *)b;
		return a6->sin6_port == b6->sin6_port &&
		       memcmp(&a6->sin6_addr, &b6->sin6_addr, sizeof(a6->sin6_addr)) == 0;
	}
	return 0;
}

static void udp_server_target_cb(evutil_socket_t fd, short what, void *arg)
{
	struct udp_server_session *session = arg;
	if (!session || !session->tunnel) return;

	char buf[XKCP_RECV_BUF_LEN];
	char enc_buf[XKCP_RECV_BUF_LEN + 128];
	struct sockaddr_storage peer_sa;
	socklen_t peer_len;
	int nrecv;

	(void)what;

	while (1) {
		peer_len = sizeof(peer_sa);
		memset(&peer_sa, 0, sizeof(peer_sa));
		nrecv = recvfrom(fd, buf, sizeof(buf), 0,
				 (struct sockaddr *)&peer_sa, &peer_len);
		if (nrecv <= 0)
			break;

		if (!sockaddr_matches(&peer_sa, &session->target_sa))
			continue;

		int legacy_resp = (session->proto_ver == XKCP_UDP_VER &&
				   session->tunnel->param.allow_legacy_udp);
		int enc_len = xkcp_udp_encode_resp_ex(enc_buf, sizeof(enc_buf),
						      session->session_id,
						      session->tunnel->param.key,
						      legacy_resp,
						      buf, (size_t)nrecv);
		if (enc_len > 0) {
			xkcp_send_tunnel_packet(session->xkcpfd, &session->client_sa,
						session->fec, enc_buf, enc_len, session->tunnel);
			session->last_active = iclock();
			if (session->target_port == 53)
				session->replied = 1;
			server_session_touch_lru(session->tunnel, session);
			session->bytes_out += nrecv;
			session->tunnel->bytes_out += nrecv;
		}
	}
}

static struct udp_server_session *udp_dns_ctx_take_session(struct udp_dns_ctx *ctx)
{
	if (!ctx)
		return NULL;
	iqueue_del(&ctx->node);
	struct udp_server_session *session = ctx->session;
	if (session && ctx->tunnel && ctx->tunnel->udp_dns_pending > 0)
		ctx->tunnel->udp_dns_pending--;
	free(ctx);
	return session;
}

static struct evutil_addrinfo *udp_dns_pick_addr(struct evutil_addrinfo *res, size_t max_len)
{
	struct evutil_addrinfo *ai;

	for (ai = res; ai; ai = ai->ai_next) {
		if ((ai->ai_family == AF_INET || ai->ai_family == AF_INET6) &&
		    ai->ai_addr && ai->ai_addrlen <= max_len)
			return ai;
	}
	return NULL;
}

static int udp_server_bind_resolved_target(struct udp_server_session *session,
					   const struct evutil_addrinfo *ai)
{
	int target_fd = socket(ai->ai_family, SOCK_DGRAM, 0);
	if (target_fd < 0)
		return -1;

	int flags = fcntl(target_fd, F_GETFD);
	if (flags >= 0)
		fcntl(target_fd, F_SETFD, flags | FD_CLOEXEC);
	evutil_make_socket_nonblocking(target_fd);

	memset(&session->target_sa, 0, sizeof(session->target_sa));
	memcpy(&session->target_sa, ai->ai_addr, ai->ai_addrlen);
	session->target_sa_len = (socklen_t)ai->ai_addrlen;
	session->target_family = ai->ai_family;
	if (ai->ai_family == AF_INET) {
		((struct sockaddr_in *)&session->target_sa)->sin_port =
			htons(session->target_port);
	} else {
		((struct sockaddr_in6 *)&session->target_sa)->sin6_port =
			htons(session->target_port);
	}

	session->target_fd = target_fd;
	session->target_ev = event_new(session->tunnel->base, target_fd,
				       EV_READ | EV_PERSIST,
				       udp_server_target_cb, session);
	if (!session->target_ev) {
		close(target_fd);
		session->target_fd = -1;
		return -1;
	}
	event_add(session->target_ev, NULL);
	session->dns_resolved = 1;
	udp_server_flush_pending(session);
	return 0;
}

static void udp_server_dns_fail(struct udp_server_session *session, int result)
{
	debug(LOG_ERR, "[%s] async resolve UDP target host [%s] failed (err=%d)",
	      session->tunnel ? session->tunnel->name : "server",
	      session->target_host, result);
	session->dns_failed = 1;
	if (session->pending_pkts) {
		evbuffer_free(session->pending_pkts);
		session->pending_pkts = NULL;
	}
}

static void udp_server_dns_cb(int result, struct evutil_addrinfo *res, void *arg)
{
	struct udp_server_session *session = udp_dns_ctx_take_session(arg);
	if (!session) {
		if (res) evutil_freeaddrinfo(res);
		return;
	}

	session->dns_req = NULL;
	session->dns_ctx = NULL;

	struct evutil_addrinfo *ai = NULL;
	if (result == 0 && res)
		ai = udp_dns_pick_addr(res, sizeof(session->target_sa));
	int ok = (ai != NULL && udp_server_bind_resolved_target(session, ai) == 0);
	if (res)
		evutil_freeaddrinfo(res);
	if (!ok)
		udp_server_dns_fail(session, result);
}

int init_server_udp(struct xkcp_tunnel *tunnel)
{
	if (!tunnel) return -1;
	iqueue_init(&tunnel->udp_server_sessions);
	iqueue_init(&tunnel->udp_dns_ctxs);
	return 0;
}

void udp_server_handle_packet(struct xkcp_tunnel *tunnel, const int xkcpfd,
			      struct event_base *base, const char *buf, int nrecv,
			      const struct sockaddr_in *from, int from_len)
{
	if (!tunnel || !buf || nrecv < (int)sizeof(struct xkcp_udp_req_hdr) || !from) return;
	if (from_len < (int)sizeof(struct sockaddr_in) || from->sin_family != AF_INET) return;

	uint32_t session_id = 0;
	char target_host[XKCP_AUTH_ADDR_MAX] = {0};
	uint16_t target_port = 0;
	uint8_t req_ver = 0;
	const char *payload = NULL;
	size_t payload_len = 0;

	if (xkcp_udp_decode_req_ex(buf, nrecv, &session_id, target_host, sizeof(target_host),
				   &target_port, tunnel->param.key, tunnel->param.allow_legacy_udp,
				   tunnel->replay_cache, &req_ver, &payload, &payload_len) != 0) {
		debug(LOG_WARNING, "[%s] Direct UDP packet decode/auth/replay failed from %s:%d",
		      tunnel->name, inet_ntoa(from->sin_addr), ntohs(from->sin_port));
		return;
	}

	struct udp_server_session *session = find_server_session(tunnel, from, session_id);
	if (session && session->dns_failed) {
		udp_server_session_free(session);
		return;
	}

	if (!session) {
		struct sockaddr_storage target_sa;
		socklen_t target_sa_len = 0;
		int target_family = AF_UNSPEC;
		int is_ip = 0;
		struct in_addr in4;
		struct in6_addr in6;

		memset(&target_sa, 0, sizeof(target_sa));
		if (inet_pton(AF_INET, target_host, &in4) == 1) {
			struct sockaddr_in *sin = (struct sockaddr_in *)&target_sa;
			sin->sin_family = AF_INET;
			sin->sin_port = htons(target_port);
			sin->sin_addr = in4;
			target_sa_len = sizeof(*sin);
			target_family = AF_INET;
			is_ip = 1;
		} else if (inet_pton(AF_INET6, target_host, &in6) == 1) {
			struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&target_sa;
			sin6->sin6_family = AF_INET6;
			sin6->sin6_port = htons(target_port);
			sin6->sin6_addr = in6;
			target_sa_len = sizeof(*sin6);
			target_family = AF_INET6;
			is_ip = 1;
		}

		struct evdns_base *dns_base = (tunnel->mgr) ? tunnel->mgr->dns_base : NULL;
		if (!is_ip && !dns_base) {
			debug(LOG_ERR, "[%s] async DNS unavailable for UDP target [%s]",
			      tunnel->name, target_host);
			return;
		}

		while (tunnel->udp_server_session_count >= XKCP_UDP_MAX_SESSIONS &&
		       !iqueue_is_empty(&tunnel->udp_server_sessions)) {
			struct udp_server_session *lru = iqueue_entry(
				tunnel->udp_server_sessions.prev,
				struct udp_server_session, node);
			udp_server_session_free(lru);
		}

		int target_fd = -1;
		if (is_ip) {
			target_fd = socket(target_family, SOCK_DGRAM, 0);
			if (target_fd < 0) {
				debug(LOG_ERR, "[%s] create UDP target socket failed: %s",
				      tunnel->name, strerror(errno));
				return;
			}
			int flags = fcntl(target_fd, F_GETFD);
			if (flags >= 0)
				fcntl(target_fd, F_SETFD, flags | FD_CLOEXEC);
			evutil_make_socket_nonblocking(target_fd);
		}

		session = calloc(1, sizeof(*session));
		if (!session) {
			if (target_fd >= 0) close(target_fd);
			return;
		}

		session->session_id = session_id;
		session->client_sa = *from;
		session->target_sa = target_sa;
		session->target_sa_len = target_sa_len;
		session->target_family = target_family;
		snprintf(session->target_host, sizeof(session->target_host), "%s", target_host);
		session->target_port = target_port;
		session->proto_ver = req_ver;
		session->target_fd = target_fd;
		session->tunnel = tunnel;
		session->xkcpfd = xkcpfd;
		session->last_active = iclock();
		session->create_time = (uint64_t)time(NULL);
		session->dns_resolved = is_ip;

		if (tunnel->param.fec) {
			char fkey[32];
			snprintf(fkey, sizeof(fkey), "%u:%u",
				 ntohl(from->sin_addr.s_addr), ntohs(from->sin_port));
			session->fec = get_peer_fec(tunnel, fkey);
		}

		if (is_ip) {
			session->target_ev = event_new(base, target_fd, EV_READ | EV_PERSIST,
						       udp_server_target_cb, session);
			if (!session->target_ev) {
				close(target_fd);
				free(session);
				return;
			}
			event_add(session->target_ev, NULL);
		}

		server_session_insert(tunnel, session);
		tunnel->total_conns++;

		debug(LOG_INFO, "[%s] Direct UDP session [%u] from %s:%d -> Target %s:%d created",
		      tunnel->name, session_id, inet_ntoa(from->sin_addr), ntohs(from->sin_port),
		      target_host, target_port);

		if (!is_ip) {
			while (tunnel->udp_dns_pending >= XKCP_UDP_MAX_PENDING_DNS) {
				struct udp_server_session *victim = NULL;
				struct udp_dns_ctx *c;
				iqueue_foreach(c, &tunnel->udp_dns_ctxs, struct udp_dns_ctx, node) {
					if (c->session && c->session != session) {
						victim = c->session;
						break;
					}
				}
				if (!victim)
					break;
				udp_server_session_free(victim);
			}

			struct udp_dns_ctx *ctx = calloc(1, sizeof(*ctx));
			if (!ctx) {
				udp_server_session_free(session);
				return;
			}
			ctx->session = session;
			ctx->tunnel = tunnel;
			iqueue_add_tail(&ctx->node, &tunnel->udp_dns_ctxs);
			tunnel->udp_dns_pending++;
			session->dns_ctx = ctx;

			udp_server_queue_pending(session, payload, payload_len);

			struct evutil_addrinfo hints;
			memset(&hints, 0, sizeof(hints));
			hints.ai_family = AF_UNSPEC;
			hints.ai_socktype = SOCK_DGRAM;
			hints.ai_protocol = IPPROTO_UDP;
			session->dns_req = evdns_getaddrinfo(dns_base, target_host, NULL, &hints,
							     udp_server_dns_cb, ctx);
			if (!session->dns_req && !session->dns_resolved) {
				udp_server_session_free(session);
			}
			return;
		}
	} else {
		session->last_active = iclock();
		server_session_touch_lru(tunnel, session);
	}

	if (payload && payload_len > 0) {
		if (session->dns_resolved && session->target_fd >= 0) {
			sendto(session->target_fd, payload, payload_len, 0,
			       (struct sockaddr *)&session->target_sa, session->target_sa_len);
			session->bytes_in += payload_len;
			tunnel->bytes_in += payload_len;
		} else {
			udp_server_queue_pending(session, payload, payload_len);
		}
	}
}

void udp_server_check_timeout(struct xkcp_tunnel *tunnel)
{
	if (!tunnel) return;

	IUINT32 now = iclock();

	iqueue_head *p, *n;
	for (p = tunnel->udp_server_sessions.next, n = p->next;
	     p != &tunnel->udp_server_sessions; p = n, n = p->next) {
		struct udp_server_session *s = iqueue_entry(p, struct udp_server_session, node);
		int ttl_sec = (s->target_port == 53 && s->replied) ? XKCP_UDP_DNS_REPLY_TTL : XKCP_UDP_SESSION_TTL;
		IUINT32 timeout_ms = (IUINT32)ttl_sec * 1000;
		if (s->dns_failed || _itimediff(now, s->last_active) > (IINT32)timeout_ms) {
			udp_server_session_free(s);
		} else if (s->fec) {
			xkcp_fec_conn_tick(s->fec, s->xkcpfd, &s->client_sa, s->tunnel);
		}
	}
}

void udp_server_close_sessions(struct xkcp_tunnel *tunnel)
{
	if (!tunnel) return;

	iqueue_head *p, *n;
	for (p = tunnel->udp_server_sessions.next, n = p->next;
	     p != &tunnel->udp_server_sessions; p = n, n = p->next) {
		struct udp_server_session *s = iqueue_entry(p, struct udp_server_session, node);
		udp_server_session_free(s);
	}
}

void udp_server_cleanup(struct xkcp_tunnel *tunnel)
{
	if (!tunnel) return;

	udp_server_close_sessions(tunnel);

	iqueue_head *p, *n;
	for (p = tunnel->udp_dns_ctxs.next, n = p->next;
	     p != &tunnel->udp_dns_ctxs; p = n, n = p->next) {
		struct udp_dns_ctx *ctx = iqueue_entry(p, struct udp_dns_ctx, node);
		iqueue_del(&ctx->node);
		free(ctx);
	}
	tunnel->udp_dns_pending = 0;
}
