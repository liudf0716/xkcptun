#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <syslog.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include <event2/event.h>
#include <event2/util.h>

#include "udp_proxy.h"
#include "xkcp_udp.h"
#include "debug.h"

#ifdef __linux__
struct xkcp_bpf_udp_nat_val {
	uint32_t client_ip;
	uint32_t orig_dst_ip;
	uint16_t client_port;
	uint16_t orig_dst_port;
	uint16_t mapped_sport;
	uint16_t pad;
	uint64_t timestamp;
};

_Static_assert(sizeof(struct xkcp_bpf_udp_nat_val) == 24, "xkcp_bpf_udp_nat_val size");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_udp_nat_val, client_ip) == 0, "udp val client_ip");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_udp_nat_val, orig_dst_ip) == 4, "udp val orig_dst_ip");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_udp_nat_val, client_port) == 8, "udp val client_port");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_udp_nat_val, orig_dst_port) == 10, "udp val orig_dst_port");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_udp_nat_val, mapped_sport) == 12, "udp val mapped_sport");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_udp_nat_val, pad) == 14, "udp val pad");
_Static_assert(__builtin_offsetof(struct xkcp_bpf_udp_nat_val, timestamp) == 16, "udp val timestamp");

static int xkcp_lookup_xdns_udp_session(struct in_addr client_ip, uint16_t mapped_sport, struct sockaddr_in *orig_dst)
{
	static struct xkcp_bpf_map_cache cache = {
		.fd = -1,
		.map_name = "xdns_udp_rev_map",
		.key_size = sizeof(uint16_t),
		.min_val_size = sizeof(struct xkcp_bpf_udp_nat_val),
		.max_val_size = sizeof(struct xkcp_bpf_udp_nat_val)
	};

	struct xkcp_bpf_udp_nat_val val;
	if (xkcp_bpf_map_lookup(&cache, &mapped_sport, &val, sizeof(val)) == 0) {
		if (val.client_ip != client_ip.s_addr)
			return -1;
		memset(orig_dst, 0, sizeof(*orig_dst));
		orig_dst->sin_family = AF_INET;
		orig_dst->sin_addr.s_addr = val.orig_dst_ip;
		orig_dst->sin_port = val.orig_dst_port;
		return 0;
	}
	return -1;
}
#endif

static size_t hash_client_sa(const struct sockaddr_in *sa)
{
	uint32_t h = 2166136261U;
	h = (h ^ (uint32_t)sa->sin_addr.s_addr) * 16777619U;
	h = (h ^ (uint32_t)sa->sin_port) * 16777619U;
	return (size_t)(h & (XKCP_UDP_HASH_BUCKETS - 1));
}

static size_t hash_session_id(uint32_t sid)
{
	uint32_t h = sid * 2654435761U;
	h ^= h >> 16;
	return (size_t)(h & (XKCP_UDP_HASH_BUCKETS - 1));
}

static struct udp_client_session *find_client_session_by_sa(struct xkcp_tunnel *tunnel,
							    const struct sockaddr_in *sa)
{
	size_t b = hash_client_sa(sa);
	struct udp_client_session *s;
	for (s = tunnel->udp_client_sa_buckets[b]; s; s = s->sa_next) {
		if (s->client_sa.sin_addr.s_addr == sa->sin_addr.s_addr &&
		    s->client_sa.sin_port == sa->sin_port) {
			return s;
		}
	}
	return NULL;
}

static struct udp_client_session *find_client_session_by_id(struct xkcp_tunnel *tunnel,
							    uint32_t session_id)
{
	size_t b = hash_session_id(session_id);
	struct udp_client_session *s;
	for (s = tunnel->udp_client_id_buckets[b]; s; s = s->id_next) {
		if (s->session_id == session_id)
			return s;
	}
	return NULL;
}

static void client_session_touch_lru(struct xkcp_tunnel *tunnel, struct udp_client_session *s)
{
	iqueue_del(&s->node);
	iqueue_add(&s->node, &tunnel->udp_client_sessions);
}

static void client_session_insert(struct xkcp_tunnel *tunnel, struct udp_client_session *s)
{
	size_t b_sa = hash_client_sa(&s->client_sa);
	size_t b_id = hash_session_id(s->session_id);

	s->sa_next = tunnel->udp_client_sa_buckets[b_sa];
	tunnel->udp_client_sa_buckets[b_sa] = s;

	s->id_next = tunnel->udp_client_id_buckets[b_id];
	tunnel->udp_client_id_buckets[b_id] = s;

	iqueue_add(&s->node, &tunnel->udp_client_sessions);
	tunnel->udp_client_session_count++;
}

static void client_session_free(struct xkcp_tunnel *tunnel, struct udp_client_session *s)
{
	if (!tunnel || !s)
		return;

	size_t b_sa = hash_client_sa(&s->client_sa);
	struct udp_client_session **pp = &tunnel->udp_client_sa_buckets[b_sa];
	while (*pp) {
		if (*pp == s) {
			*pp = s->sa_next;
			break;
		}
		pp = &(*pp)->sa_next;
	}

	size_t b_id = hash_session_id(s->session_id);
	pp = &tunnel->udp_client_id_buckets[b_id];
	while (*pp) {
		if (*pp == s) {
			*pp = s->id_next;
			break;
		}
		pp = &(*pp)->id_next;
	}

	iqueue_del(&s->node);
	if (tunnel->udp_client_session_count > 0)
		tunnel->udp_client_session_count--;
	free(s);
}

static uint32_t gen_udp_session_id(struct xkcp_tunnel *tunnel)
{
	uint32_t sid;
	do {
		sid = xkcp_random_u32();
		uint16_t lo = (uint16_t)(sid & 0xFFFFU);
		uint16_t hi = (uint16_t)((sid >> 16) & 0xFFFFU);
		if (lo == 0x5558U || lo == 0x5855U || hi == 0x5558U || hi == 0x5855U)
			continue;
	} while (sid == 0 || find_client_session_by_id(tunnel, sid) != NULL);
	return sid;
}

static void udp_proxy_read_cb(evutil_socket_t fd, short what, void *arg)
{
	struct xkcp_tunnel *tunnel = arg;
	if (!tunnel) return;

	char buf[XKCP_RECV_BUF_LEN];
	char enc_buf[XKCP_RECV_BUF_LEN + 512];
	struct sockaddr_in client_sa;
	socklen_t sa_len;
	int nrecv;

	(void)what;

	while (1) {
		sa_len = sizeof(client_sa);
		nrecv = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&client_sa, &sa_len);
		if (nrecv <= 0)
			break;
		if (sa_len < (socklen_t)sizeof(client_sa) || client_sa.sin_family != AF_INET)
			continue;

		char dyn_host[INET_ADDRSTRLEN];
		const char *target_host = tunnel->param.target_addr ? tunnel->param.target_addr : "127.0.0.1";
		uint16_t target_port = tunnel->param.target_port > 0 ? (uint16_t)tunnel->param.target_port : 53;

		if (tunnel->param.proxy_type &&
		    strcasecmp(tunnel->param.proxy_type, "redir") == 0) {
#ifdef __linux__
			struct sockaddr_in orig_dst;
			if (xkcp_lookup_xdns_udp_session(client_sa.sin_addr, client_sa.sin_port, &orig_dst) == 0) {
				inet_ntop(AF_INET, &orig_dst.sin_addr, dyn_host, sizeof(dyn_host));
				target_host = dyn_host;
				target_port = ntohs(orig_dst.sin_port);
			} else {
				continue;
			}
#else
			continue;
#endif
		}

		struct udp_client_session *session = find_client_session_by_sa(tunnel, &client_sa);
		if (session && (session->target_port != target_port || strcmp(session->target_host, target_host) != 0)) {
			client_session_free(tunnel, session);
			session = NULL;
		}
		if (!session) {
			while (tunnel->udp_client_session_count >= XKCP_UDP_MAX_SESSIONS &&
			       !iqueue_is_empty(&tunnel->udp_client_sessions)) {
				struct udp_client_session *lru = iqueue_entry(
					tunnel->udp_client_sessions.prev,
					struct udp_client_session, node);
				client_session_free(tunnel, lru);
			}
			session = calloc(1, sizeof(*session));
			if (!session) continue;
			session->session_id = gen_udp_session_id(tunnel);
			session->client_sa = client_sa;
			session->create_time = (uint64_t)time(NULL);
			session->last_active = iclock();
			snprintf(session->target_host, sizeof(session->target_host), "%s", target_host);
			session->target_port = target_port;
			client_session_insert(tunnel, session);
			tunnel->total_conns++;
		} else {
			session->last_active = iclock();
			client_session_touch_lru(tunnel, session);
		}

		int enc_len = xkcp_udp_encode_req(enc_buf, sizeof(enc_buf),
						  session->session_id,
						  target_host, target_port,
						  tunnel->param.key,
						  buf, nrecv);
		if (enc_len > 0) {
			xkcp_send_tunnel_packet(tunnel->xkcp_fd, &tunnel->client_proxy_param.sockaddr,
						tunnel->client_fec, enc_buf, enc_len, tunnel);
			session->bytes_in += nrecv;
			tunnel->bytes_in += nrecv;
		}
	}
}

int init_udp_proxy(struct xkcp_tunnel *tunnel)
{
	if (!tunnel) return -1;

	iqueue_init(&tunnel->udp_client_sessions);

	char *addr = get_iface_ip(tunnel->param.local_interface);
	if (!addr) {
		debug(LOG_ERR, "[%s] get_iface_ip [%s] failed",
		      tunnel->name, tunnel->param.local_interface);
		return -1;
	}

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		debug(LOG_ERR, "[%s] create UDP proxy socket failed: %s",
		      tunnel->name, strerror(errno));
		free(addr);
		return -1;
	}

	evutil_make_socket_nonblocking(fd);
	evutil_make_listen_socket_reuseable(fd);

	xkcp_apply_sockbuf_param(fd, &tunnel->param);

	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = inet_addr(addr);
	sin.sin_port = htons(tunnel->param.local_port);

	if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
		debug(LOG_ERR, "[%s] bind UDP proxy socket to %s:%d failed: %s",
		      tunnel->name, addr, tunnel->param.local_port, strerror(errno));
		close(fd);
		free(addr);
		return -1;
	}

	tunnel->udp_local_fd = fd;
	tunnel->udp_local_ev = event_new(tunnel->base, fd, EV_READ | EV_PERSIST,
					 udp_proxy_read_cb, tunnel);
	if (!tunnel->udp_local_ev) {
		debug(LOG_ERR, "[%s] event_new failed for UDP proxy", tunnel->name);
		close(fd);
		tunnel->udp_local_fd = -1;
		free(addr);
		return -1;
	}
	event_add(tunnel->udp_local_ev, NULL);

	debug(LOG_INFO, "[%s] UDP Proxy listening on %s:%d -> Remote %s:%d -> Target %s:%d",
	      tunnel->name, addr, tunnel->param.local_port,
	      tunnel->param.remote_addr, tunnel->param.remote_port,
	      tunnel->param.target_addr ? tunnel->param.target_addr : "127.0.0.1",
	      tunnel->param.target_port);

	free(addr);
	return 0;
}

void udp_proxy_handle_server_packet(struct xkcp_tunnel *tunnel, const char *buf, int nrecv)
{
	if (!tunnel || !buf || nrecv < 8) return;

	uint32_t session_id = 0;
	const char *payload = NULL;
	size_t payload_len = 0;

	if (xkcp_udp_decode_resp_ex(buf, nrecv, &session_id,
				    tunnel->param.key,
				    tunnel->replay_cache,
				    &payload, &payload_len) != 0)
		return;

	struct udp_client_session *session = find_client_session_by_id(tunnel, session_id);
	if (session && payload && payload_len > 0) {
		sendto(tunnel->udp_local_fd, payload, payload_len, 0,
		       (struct sockaddr *)&session->client_sa, sizeof(session->client_sa));
		session->last_active = iclock();
		if (session->target_port == 53)
			session->replied = 1;
		client_session_touch_lru(tunnel, session);
		session->bytes_out += payload_len;
		tunnel->bytes_out += payload_len;
	}
}

void udp_proxy_check_timeout(struct xkcp_tunnel *tunnel)
{
	if (!tunnel) return;

	IUINT32 now = iclock();

	iqueue_head *p, *n;
	for (p = tunnel->udp_client_sessions.next, n = p->next;
	     p != &tunnel->udp_client_sessions; p = n, n = p->next) {
		struct udp_client_session *s = iqueue_entry(p, struct udp_client_session, node);
		int ttl_sec = (s->target_port == 53 && s->replied) ? XKCP_UDP_DNS_REPLY_TTL : XKCP_UDP_SESSION_TTL;
		IUINT32 timeout_ms = (IUINT32)ttl_sec * 1000;
		if (_itimediff(now, s->last_active) > (IINT32)timeout_ms) {
			client_session_free(tunnel, s);
		}
	}
}

void udp_proxy_cleanup(struct xkcp_tunnel *tunnel)
{
	if (!tunnel) return;

	if (tunnel->udp_local_ev) {
		event_del(tunnel->udp_local_ev);
		event_free(tunnel->udp_local_ev);
		tunnel->udp_local_ev = NULL;
	}
	if (tunnel->udp_local_fd >= 0) {
		close(tunnel->udp_local_fd);
		tunnel->udp_local_fd = -1;
	}

	iqueue_head *p, *n;
	for (p = tunnel->udp_client_sessions.next, n = p->next;
	     p != &tunnel->udp_client_sessions; p = n, n = p->next) {
		struct udp_client_session *s = iqueue_entry(p, struct udp_client_session, node);
		client_session_free(tunnel, s);
	}
}
