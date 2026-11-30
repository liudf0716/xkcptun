#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <syslog.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#ifdef __linux__
#include <linux/bpf.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#endif

#include <event2/event.h>
#include <event2/util.h>

#include "udp_proxy.h"
#include "xkcp_udp.h"
#include "debug.h"

static uint32_t g_client_session_seq = 1;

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

static int xkcp_lookup_xdns_udp_session(struct in_addr client_ip, uint16_t mapped_sport, struct sockaddr_in *orig_dst)
{
	static int bpf_map_fd = -1;
	static ino_t bpf_map_ino = 0;
	static time_t last_stat_ts = 0;
	const char *paths[2] = {
		"/sys/fs/bpf/tc/globals/xdns_udp_rev_map",
		"/sys/fs/bpf/xdns_udp_rev_map"
	};

	time_t now_ts = time(NULL);
	if (bpf_map_fd < 0 || (now_ts - last_stat_ts) >= 5) {
		last_stat_ts = now_ts;
		struct stat st;
		int found_path = -1;
		for (int i = 0; i < 2; i++) {
			if (stat(paths[i], &st) == 0) {
				found_path = i;
				break;
			}
		}
		if (found_path >= 0 && (bpf_map_fd < 0 || st.st_ino != bpf_map_ino)) {
			if (bpf_map_fd >= 0) {
				close(bpf_map_fd);
				bpf_map_fd = -1;
			}
			union bpf_attr attr;
			memset(&attr, 0, sizeof(attr));
			attr.pathname = (uint64_t)(uintptr_t)paths[found_path];
			bpf_map_fd = syscall(__NR_bpf, BPF_OBJ_GET, &attr, sizeof(attr));
			if (bpf_map_fd >= 0)
				bpf_map_ino = st.st_ino;
		}
	}
	if (bpf_map_fd < 0)
		return -1;

	struct xkcp_bpf_udp_nat_val val;
	union bpf_attr lookup_attr;
	memset(&lookup_attr, 0, sizeof(lookup_attr));
	lookup_attr.map_fd = bpf_map_fd;
	lookup_attr.key = (uint64_t)(uintptr_t)&mapped_sport;
	lookup_attr.value = (uint64_t)(uintptr_t)&val;

	if (syscall(__NR_bpf, BPF_MAP_LOOKUP_ELEM, &lookup_attr, sizeof(lookup_attr)) == 0) {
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

static struct udp_client_session *find_client_session_by_sa(struct xkcp_tunnel *tunnel,
							    const struct sockaddr_in *sa)
{
	struct udp_client_session *s;
	iqueue_foreach(s, &tunnel->udp_client_sessions, struct udp_client_session, node) {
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
	struct udp_client_session *s;
	iqueue_foreach(s, &tunnel->udp_client_sessions, struct udp_client_session, node) {
		if (s->session_id == session_id)
			return s;
	}
	return NULL;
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

		char dyn_host[INET_ADDRSTRLEN];
		const char *target_host = tunnel->param.target_addr ? tunnel->param.target_addr : "127.0.0.1";
		uint16_t target_port = tunnel->param.target_port > 0 ? (uint16_t)tunnel->param.target_port : 53;

		if (tunnel->param.proxy_type &&
		    (strcasecmp(tunnel->param.proxy_type, "redir") == 0 ||
		     strcasecmp(tunnel->param.proxy_type, "transparent") == 0)) {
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
			iqueue_del(&session->node);
			free(session);
			session = NULL;
		}
		if (!session) {
			session = calloc(1, sizeof(*session));
			if (!session) continue;
			session->session_id = g_client_session_seq++;
			if (g_client_session_seq == 0) g_client_session_seq = 1;
			session->client_sa = client_sa;
			session->create_time = (uint64_t)time(NULL);
			session->last_active = iclock();
			snprintf(session->target_host, sizeof(session->target_host), "%s", target_host);
			session->target_port = target_port;
			iqueue_add(&session->node, &tunnel->udp_client_sessions);
			tunnel->total_conns++;
		} else {
			session->last_active = iclock();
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

	if (tunnel->param.sock_buf > 0) {
		int opt = tunnel->param.sock_buf;
		setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &opt, sizeof(opt));
		setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &opt, sizeof(opt));
	}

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

	if (xkcp_udp_decode_resp(buf, nrecv, &session_id, &payload, &payload_len) != 0)
		return;

	struct udp_client_session *session = find_client_session_by_id(tunnel, session_id);
	if (session && payload && payload_len > 0) {
		sendto(tunnel->udp_local_fd, payload, payload_len, 0,
		       (struct sockaddr *)&session->client_sa, sizeof(session->client_sa));
		session->last_active = iclock();
		session->bytes_out += payload_len;
		tunnel->bytes_out += payload_len;
	}
}

void udp_proxy_check_timeout(struct xkcp_tunnel *tunnel)
{
	if (!tunnel) return;

	IUINT32 now = iclock();
	IUINT32 timeout_ms = (IUINT32)XKCP_UDP_SESSION_TTL * 1000;

	iqueue_head *p, *n;
	for (p = tunnel->udp_client_sessions.next, n = p->next;
	     p != &tunnel->udp_client_sessions; p = n, n = p->next) {
		struct udp_client_session *s = iqueue_entry(p, struct udp_client_session, node);
		if (_itimediff(now, s->last_active) > (IINT32)timeout_ms) {
			iqueue_del(&s->node);
			free(s);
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
		iqueue_del(&s->node);
		free(s);
	}
}
