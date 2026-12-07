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
#include <strings.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>

#include <sys/time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <net/if.h>
#ifdef __linux__
#include <linux/bpf.h>
#include <sys/syscall.h>
#endif

#include <event2/event.h>
#include <event2/bufferevent.h>
#include <event2/buffer.h>
#include <event2/listener.h>
#include <event2/util.h>

#include <syslog.h>
#include <signal.h>

#include "ikcp.h"
#include "fec.h"
#include "xkcp_proto.h"
#include "xkcp_auth.h"
#include "xkcp_util.h"
#include "xkcp_config.h"
#include "commandline.h"
#include "debug.h"
#include "jwHash.h"

struct event_base *g_exit_base = NULL;
static struct event_base *g_evbase = NULL;

void itimeofday(long *sec, long *usec)
{
	struct timeval time;
	gettimeofday(&time, NULL);
	if (sec) *sec = time.tv_sec;
	if (usec) *usec = time.tv_usec;
}

IINT64 iclock64(void)
{
	long s, u;
	IINT64 value;
	itimeofday(&s, &u);
	value = ((IINT64)s) * 1000 + (u / 1000);
	return value;
}

IUINT32 iclock(void)
{
	return (IUINT32)(iclock64() & 0xfffffffful);
}

char *get_iface_ip(const char *ifname)
{
	struct in_addr in;

	if (!ifname || ifname[0] == '\0' ||
	    strcasecmp(ifname, "any") == 0 ||
	    strcmp(ifname, "0.0.0.0") == 0) {
		return strdup("0.0.0.0");
	}

	/* Accept direct IPv4 bind addresses (works on Linux, Cygwin, BSD, etc.) */
	if (inet_pton(AF_INET, ifname, &in) == 1) {
		return strdup(ifname);
	}

#ifdef SIOCGIFADDR
	struct ifreq if_data;
	char *ip_str;
	int sockd;
	u_int32_t ip;

	if (strlen(ifname) >= sizeof(if_data.ifr_name)) {
		debug(LOG_ERR, "interface name [%s] too long", ifname);
		return NULL;
	}

	/* Create a socket */
	if ((sockd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
		debug(LOG_ERR, "socket(): %s", strerror(errno));
		return NULL;
	}

	/* Get IP of internal interface */
	memset(&if_data, 0, sizeof(if_data));
	snprintf(if_data.ifr_name, sizeof(if_data.ifr_name), "%s", ifname);

	/* Get the IP address */
	if (ioctl(sockd, SIOCGIFADDR, &if_data) < 0) {
		debug(LOG_ERR, "ioctl(): SIOCGIFADDR for [%s] failed (%s)",
		      ifname, strerror(errno));
		close(sockd);
		return NULL;
	}
	memcpy((void *)&ip, (void *)&if_data.ifr_addr.sa_data + 2, 4);
	in.s_addr = ip;

	close(sockd);
	ip_str = malloc(HTTP_IP_ADDR_LEN);
	if (ip_str && inet_ntop(AF_INET, &in, ip_str, HTTP_IP_ADDR_LEN))
		return ip_str;

	if (ip_str) free(ip_str);
#else
	debug(LOG_ERR, "SIOCGIFADDR not supported for [%s]", ifname);
#endif
	return NULL;
}

uint32_t xkcp_random_u32(void)
{
	return xkcp_auth_nonce32();
}

void xkcp_raise_nofile_limit(unsigned long target)
{
	struct rlimit rl;
	if (getrlimit(RLIMIT_NOFILE, &rl) != 0)
		return;
	if (rl.rlim_cur >= (rlim_t)target)
		return;

	struct rlimit want = rl;
	if (want.rlim_max < (rlim_t)target)
		want.rlim_max = (rlim_t)target;
	want.rlim_cur = (rlim_t)target;
	if (setrlimit(RLIMIT_NOFILE, &want) == 0)
		return;

	/* Unprivileged fallback: raise soft limit up to existing hard limit */
	if (rl.rlim_max > rl.rlim_cur) {
		want.rlim_cur = (rl.rlim_max > (rlim_t)target) ? (rlim_t)target : rl.rlim_max;
		want.rlim_max = rl.rlim_max;
		setrlimit(RLIMIT_NOFILE, &want);
	}
}

#ifdef __linux__
static int bpf_open_verified(struct xkcp_bpf_map_cache *m, const char *path, int is_tc)
{
	struct stat pst, fst;
	if (stat(path, &pst) < 0)
		return -1;

	union bpf_attr attr;
	memset(&attr, 0, sizeof(attr));
	attr.pathname = (uint64_t)(uintptr_t)path;
	int fd = (int)syscall(__NR_bpf, BPF_OBJ_GET, &attr, sizeof(attr));
	if (fd < 0)
		return -1;

	int flags = fcntl(fd, F_GETFD);
	if (flags >= 0)
		fcntl(fd, F_SETFD, flags | FD_CLOEXEC);

	struct bpf_map_info info;
	memset(&info, 0, sizeof(info));
	memset(&attr, 0, sizeof(attr));
	attr.info.bpf_fd = (uint32_t)fd;
	attr.info.info_len = sizeof(info);
	attr.info.info = (uint64_t)(uintptr_t)&info;
	int info_rc = (int)syscall(__NR_bpf, BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr));
	if (info_rc < 0 ||
	    info.key_size != m->key_size ||
	    info.value_size < m->min_val_size ||
	    info.value_size > m->max_val_size) {
		debug(LOG_WARNING, "BPF map [%s] info mismatch (key=%u/%u val=%u/[%u..%u]): %s",
		      path, info.key_size, m->key_size, info.value_size,
		      m->min_val_size, m->max_val_size,
		      info_rc < 0 ? strerror(errno) : "size validation failed");
		close(fd);
		return -1;
	}

	if (fstat(fd, &fst) < 0) {
		close(fd);
		return -1;
	}

	m->fd = fd;
	m->path_dev = pst.st_dev;
	m->path_ino = pst.st_ino;
	m->fd_dev = fst.st_dev;
	m->fd_ino = fst.st_ino;
	m->using_tc_path = is_tc;
	m->last_check = time(NULL);
	return 0;
}

static void bpf_close_cache(struct xkcp_bpf_map_cache *m)
{
	if (m->fd >= 0) {
		close(m->fd);
		m->fd = -1;
	}
	m->path_dev = 0;
	m->path_ino = 0;
	m->fd_dev = 0;
	m->fd_ino = 0;
	m->using_tc_path = 0;
}

static int bpf_cache_needs_reopen(struct xkcp_bpf_map_cache *m, const char *tc_path, const char *root_path)
{
	struct stat pst, fst;
	if (m->fd < 0)
		return 1;

	/* If currently using fallback root path, check if tc path appeared */
	if (!m->using_tc_path && stat(tc_path, &pst) == 0)
		return 1;

	const char *active_path = m->using_tc_path ? tc_path : root_path;
	if (stat(active_path, &pst) < 0 ||
	    pst.st_dev != m->path_dev || pst.st_ino != m->path_ino)
		return 1;

	if (fstat(m->fd, &fst) < 0 ||
	    fst.st_dev != m->fd_dev || fst.st_ino != m->fd_ino)
		return 1;

	return 0;
}

static int bpf_ensure_open(struct xkcp_bpf_map_cache *m, const char *tc_path, const char *root_path)
{
	if (bpf_open_verified(m, tc_path, 1) == 0)
		return 0;
	if (bpf_open_verified(m, root_path, 0) == 0)
		return 0;
	return -1;
}

static int bpf_prepare_cache(struct xkcp_bpf_map_cache *m, const char *tc_path, const char *root_path)
{
	time_t now = time(NULL);
	if (m->fd >= 0 && now != m->last_check) {
		m->last_check = now;
		if (bpf_cache_needs_reopen(m, tc_path, root_path))
			bpf_close_cache(m);
	}
	if (m->fd < 0)
		return bpf_ensure_open(m, tc_path, root_path);
	return 0;
}

static int bpf_lookup_once(int fd, const void *key, void *val, size_t val_size)
{
	union bpf_attr lookup_attr;

	memset(val, 0, val_size);
	memset(&lookup_attr, 0, sizeof(lookup_attr));
	lookup_attr.map_fd = (uint32_t)fd;
	lookup_attr.key = (uint64_t)(uintptr_t)key;
	lookup_attr.value = (uint64_t)(uintptr_t)val;

	return (int)syscall(__NR_bpf, BPF_MAP_LOOKUP_ELEM, &lookup_attr, sizeof(lookup_attr));
}

static int bpf_lookup_with_retry(struct xkcp_bpf_map_cache *m, const char *tc_path,
				 const char *root_path, const void *key,
				 void *val, size_t val_size)
{
	if (bpf_lookup_once(m->fd, key, val, val_size) == 0)
		return 0;

	if (errno != EBADF && !bpf_cache_needs_reopen(m, tc_path, root_path))
		return -1;

	bpf_close_cache(m);
	if (bpf_ensure_open(m, tc_path, root_path) < 0)
		return -1;

	return bpf_lookup_once(m->fd, key, val, val_size) == 0 ? 0 : -1;
}

int xkcp_bpf_map_lookup(struct xkcp_bpf_map_cache *m, const void *key,
			void *val, size_t val_size)
{
	char tc_path[256];
	char root_path[256];

	if (!m || !m->map_name || !key || !val || val_size < m->max_val_size)
		return -1;

	snprintf(tc_path, sizeof(tc_path), "/sys/fs/bpf/tc/globals/%s", m->map_name);
	snprintf(root_path, sizeof(root_path), "/sys/fs/bpf/%s", m->map_name);

	if (bpf_prepare_cache(m, tc_path, root_path) < 0)
		return -1;

	return bpf_lookup_with_retry(m, tc_path, root_path, key, val, val_size);
}
#endif

static void
__list_add(iqueue_head *entry,
	iqueue_head *prev,
	iqueue_head *next)
{
	next->prev = entry;
	entry->next = next;
	entry->prev = prev;
	prev->next = entry;
}

static void
__list_del(iqueue_head *prev, iqueue_head *next)
{
	next->prev = prev;
	prev->next = next;
}

/* conv -> task index backed by scoped hash.
 * Scoped by tunnel pointer to guarantee multi-tunnel isolation. */
static jwHashTable *conv_hash = NULL;

static void conv_build_key(char *key, size_t klen, IUINT32 conv,
			   const struct sockaddr_in *peer, void *tunnel)
{
	if (peer)
		snprintf(key, klen, "s:%p:%u:%u:%u", tunnel,
			 ntohl(peer->sin_addr.s_addr), ntohs(peer->sin_port),
			 conv);
	else
		snprintf(key, klen, "c:%p:%u", tunnel, conv);
}

void
add_task_tail(struct xkcp_task *task, iqueue_head *head) {
	iqueue_head *entry = &task->head;

	__list_add(entry, head->prev, head);

	if (task->user_owned && task->tunnel) {
		task->tunnel->server_session_count++;
		if (!task->handshake_done) {
			task->counted_unauth = 1;
			task->tunnel->server_unauth_count++;
		}
	}

	if (!task->kcp)
		return;
	task->conv = task->kcp->conv;
	if (!conv_hash)
		conv_hash = create_hash(1024);
	if (conv_hash) {
		char key[64];
		conv_build_key(key, sizeof(key), task->conv,
			       task->user_owned ? task->sockaddr : NULL,
			       task->tunnel);
		add_ptr_by_str(conv_hash, key, task);
	}
}

void
del_task(struct xkcp_task *task) {
	iqueue_head *entry = &task->head;

	if (entry->prev && entry->next) {
		__list_del(entry->prev, entry->next);
		entry->prev = NULL;
		entry->next = NULL;
	}

	if (task->user_owned && task->tunnel) {
		if (task->tunnel->server_session_count > 0)
			task->tunnel->server_session_count--;
		if (task->counted_unauth) {
			if (task->tunnel->server_unauth_count > 0)
				task->tunnel->server_unauth_count--;
			task->counted_unauth = 0;
		}
	}

	if (task->pending_buf) {
		evbuffer_free(task->pending_buf);
		task->pending_buf = NULL;
	}

	if (conv_hash && task->conv) {
		char key[64];
		struct xkcp_task *cur = NULL;

		conv_build_key(key, sizeof(key), task->conv,
			       task->user_owned ? task->sockaddr : NULL,
			       task->tunnel);
		if (get_ptr_by_str(conv_hash, key, (void **)&cur) == HASHOK &&
		    cur == task)
			del_by_str(conv_hash, key);
	}
}

struct xkcp_task *xkcp_find_task(IUINT32 conv, const struct sockaddr_in *peer, void *tunnel)
{
	if (!conv_hash || conv == 0)
		return NULL;

	char key[64];
	struct xkcp_task *task = NULL;
	conv_build_key(key, sizeof(key), conv, peer, tunnel);
	if (get_ptr_by_str(conv_hash, key, (void **)&task) == HASHOK)
		return task;
	return NULL;
}

struct fec_send_ctx {
	int fd;
	const struct sockaddr_in *addr;
	struct xkcp_tunnel *tunnel;
};

static void fec_send_pkt(void *user, const char *pkt, int len)
{
	struct fec_send_ctx *ctx = user;
	int nret = sendto(ctx->fd, pkt, len, 0, (struct sockaddr *)ctx->addr,
			  sizeof(*ctx->addr));

	if (nret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
		xkcp_enqueue_udp_at(ctx->fd, ctx->addr, pkt, len, ctx->tunnel);
	else if (nret < 0)
		debug(LOG_ERR, "fec sendto: %s", strerror(errno));
}

void xkcp_send_tunnel_packet(int fd, const struct sockaddr_in *addr, struct fec_conn *fec,
			     const char *buf, int len, struct xkcp_tunnel *tunnel)
{
	if (!buf || len <= 0 || !addr) return;

	if (fec) {
		struct fec_send_ctx ctx = { fd, addr, tunnel };
		fec_conn_encode(fec, buf, len, fec_send_pkt, &ctx);
		return;
	}

	int nret = sendto(fd, buf, len, 0, (struct sockaddr *)addr, sizeof(*addr));
	if (nret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
		xkcp_enqueue_udp_at(fd, addr, buf, len, tunnel);
	} else if (nret < 0) {
		debug(LOG_ERR, "sendto: %s", strerror(errno));
	}
}

/* ---- UDP egress queue ------------------------------------------------ */
static struct evbuffer *g_udp_pend = NULL;
static struct event *g_udp_wev = NULL;
static int g_udp_wev_active = 0;

void xkcp_set_event_base(struct event_base *base)
{
	g_evbase = base;
}

#define UDP_PEND_HDR	(sizeof(struct sockaddr_in) + 2)
#define UDP_PEND_MAX	(4 * 1024 * 1024)

static void udp_pend_drain_cb(evutil_socket_t fd, short what, void *arg)
{
	struct xkcp_tunnel *tunnel = arg;
	struct evbuffer **p_pend = tunnel ? &tunnel->udp_pend : &g_udp_pend;
	struct event **p_wev = tunnel ? &tunnel->udp_wev : &g_udp_wev;
	int *p_active = tunnel ? &tunnel->udp_wev_active : &g_udp_wev_active;
	char sbuf[2048];

	(void)what;

	if (!*p_pend) return;

	while (evbuffer_get_length(*p_pend) >= UDP_PEND_HDR) {
		struct sockaddr_in sa;
		uint16_t len;
		int nret;
		char *buf = sbuf;
		char *heapbuf = NULL;

		evbuffer_remove(*p_pend, &sa, sizeof(sa));
		evbuffer_remove(*p_pend, &len, sizeof(len));
		if (len > sizeof(sbuf)) {
			heapbuf = malloc(len);
			if (!heapbuf) {
				evbuffer_drain(*p_pend, len);
				continue;
			}
			buf = heapbuf;
		}
		evbuffer_remove(*p_pend, buf, len);

		nret = sendto(fd, buf, len, 0, (struct sockaddr *)&sa, sizeof(sa));
		if (nret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			evbuffer_prepend(*p_pend, buf, len);
			evbuffer_prepend(*p_pend, &len, sizeof(len));
			evbuffer_prepend(*p_pend, &sa, sizeof(sa));
			free(heapbuf);
			return;
		}
		free(heapbuf);
	}

	if (*p_active && *p_wev) {
		event_del(*p_wev);
		*p_active = 0;
	}
}

void xkcp_enqueue_udp_at(evutil_socket_t fd, const struct sockaddr_in *sa,
			 const char *buf, int len, struct xkcp_tunnel *tunnel)
{
	uint16_t l = (uint16_t)len;
	struct evbuffer **p_pend = tunnel ? &tunnel->udp_pend : &g_udp_pend;
	struct event **p_wev = tunnel ? &tunnel->udp_wev : &g_udp_wev;
	int *p_active = tunnel ? &tunnel->udp_wev_active : &g_udp_wev_active;
	struct event_base *base = tunnel ? tunnel->base : g_evbase;

	if (!*p_pend) {
		*p_pend = evbuffer_new();
		if (!*p_pend) return;
		*p_wev = event_new(base, fd, EV_WRITE|EV_PERSIST, udp_pend_drain_cb, tunnel);
		if (!*p_wev) {
			evbuffer_free(*p_pend);
			*p_pend = NULL;
			return;
		}
	}

	if (evbuffer_get_length(*p_pend) > UDP_PEND_MAX)
		return;

	evbuffer_add(*p_pend, sa, sizeof(*sa));
	evbuffer_add(*p_pend, &l, sizeof(l));
	evbuffer_add(*p_pend, buf, len);

	if (!*p_active && *p_wev) {
		event_add(*p_wev, NULL);
		*p_active = 1;
	}
}

void xkcp_fec_tick(struct xkcp_proxy_param *ptr)
{
	if (!ptr || !ptr->fec)
		return;

	struct fec_send_ctx ctx = { ptr->xkcpfd, &ptr->sockaddr, ptr->tunnel };
	fec_conn_tick(ptr->fec, fec_send_pkt, &ctx);
}

void xkcp_fec_conn_tick(struct fec_conn *fec, int fd, const struct sockaddr_in *addr, struct xkcp_tunnel *tunnel)
{
	if (!fec || !addr)
		return;

	struct fec_send_ctx ctx = { fd, addr, tunnel };
	fec_conn_tick(fec, fec_send_pkt, &ctx);
}

static int xkcp_output(const char *buf, int len, ikcpcb *kcp, void *user)
{
	struct xkcp_proxy_param *ptr = user;
	int nret;

	if (ptr->fec) {
		struct fec_send_ctx ctx = { ptr->xkcpfd, &ptr->sockaddr, ptr->tunnel };
		fec_conn_encode(ptr->fec, buf, len, fec_send_pkt, &ctx);
		return len;
	}

	nret = sendto(ptr->xkcpfd, buf, len, 0, (struct sockaddr *)&ptr->sockaddr, sizeof(ptr->sockaddr));
	if (nret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
		xkcp_enqueue_udp_at(ptr->xkcpfd, &ptr->sockaddr, buf, len, ptr->tunnel);
		return len;
	}
	if (nret < 0)
		debug(LOG_ERR, "xkcp_output conv [%u] fd [%d] sendto: %s",
			  kcp->conv, ptr->xkcpfd, strerror(errno));

	return nret;
}

void xkcp_set_tunnel_config_param(ikcpcb *kcp, struct xkcp_param *param)
{
	kcp->output = xkcp_output;
	ikcp_wndsize(kcp, param->sndwnd, param->rcvwnd);
	kcp->loss_wnd = (param->loss_ctrl != 0) ? kcp->snd_wnd : 0;
	kcp->pacing = param->pacing;
	ikcp_nodelay(kcp, param->nodelay, param->interval, param->resend, param->nc);
	if (param->fastlimit >= 0)
		ikcp_setfastlimit(kcp, param->fastlimit);
	if (param->dead_link > 0)
		ikcp_setdeadlink(kcp, param->dead_link);
	if (param->mtu > 0) {
		int mtu = param->mtu;
		if (param->fec && mtu > FEC_HDR_SIZE)
			mtu -= FEC_HDR_SIZE;
		ikcp_setmtu(kcp, mtu);
	}
}

void xkcp_set_tcp_nodelay(int fd)
{
	int one = 1;
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}



void *xkcp_tcp_event_cb(struct bufferevent *bev, short what, struct xkcp_task *task)
{
	void *puser = NULL;

	if (!task)
		return NULL;

	if (what & (BEV_EVENT_EOF|BEV_EVENT_ERROR)) {
		debug(LOG_INFO, "tcp closed conv [%u] what [%d] fd [%d]",
			  task->conv, what, bev ? bufferevent_getfd(bev) : -1);
		if (task->kcp) {
			ikcp_send(task->kcp, XKCP_CLOSE_SIGNAL, XKCP_CLOSE_SIGNAL_LEN);
			/* ikcp_flush alone is a no-op before the first ikcp_update */
			ikcp_update(task->kcp, iclock());
			puser = task->user_owned ? task->kcp->user : NULL;
			ikcp_release(task->kcp);
			task->kcp = NULL;
		}
		del_task(task);
		if (bev)
			bufferevent_free(bev);
		free(task);
	}
	return puser;
}

#define XKCP_SND_QUE_HIGH	256	/* queued KCP segments */
#define XKCP_SND_QUE_LOW	64

void xkcp_human_bytes(uint64_t bytes, char *out, size_t outlen)
{
	if (!out || outlen == 0) return;
	if (bytes < 1024) {
		snprintf(out, outlen, "%llu B", (unsigned long long)bytes);
	} else if (bytes < 1024ULL * 1024) {
		snprintf(out, outlen, "%.1f KB", (double)bytes / 1024.0);
	} else if (bytes < 1024ULL * 1024 * 1024) {
		snprintf(out, outlen, "%.2f MB", (double)bytes / (1024.0 * 1024.0));
	} else {
		snprintf(out, outlen, "%.2f GB", (double)bytes / (1024.0 * 1024.0 * 1024.0));
	}
}

static void calc_rate_ewma(uint64_t bytes_in, uint64_t bytes_out,
			   uint64_t *last_bytes_in, uint64_t *last_bytes_out,
			   uint64_t *last_calc_time,
			   uint32_t *rx_rate_bps, uint32_t *tx_rate_bps)
{
	uint64_t now_ms = iclock64();
	if (*last_calc_time == 0) {
		*last_calc_time = now_ms;
		*last_bytes_in = bytes_in;
		*last_bytes_out = bytes_out;
		*rx_rate_bps = 0;
		*tx_rate_bps = 0;
		return;
	}
	uint64_t diff_ms = (now_ms > *last_calc_time) ? (now_ms - *last_calc_time) : 0;
	if (diff_ms >= 500) {
		uint64_t in_delta = (bytes_in >= *last_bytes_in) ? (bytes_in - *last_bytes_in) : 0;
		uint64_t out_delta = (bytes_out >= *last_bytes_out) ? (bytes_out - *last_bytes_out) : 0;
		uint32_t inst_rx = (uint32_t)((in_delta * 1000) / diff_ms);
		uint32_t inst_tx = (uint32_t)((out_delta * 1000) / diff_ms);
		*rx_rate_bps = (*rx_rate_bps == 0) ? inst_rx : (*rx_rate_bps * 3 + inst_rx) / 4;
		*tx_rate_bps = (*tx_rate_bps == 0) ? inst_tx : (*tx_rate_bps * 3 + inst_tx) / 4;
		*last_bytes_in = bytes_in;
		*last_bytes_out = bytes_out;
		*last_calc_time = now_ms;
	}
}

void xkcp_calc_tunnel_rates(struct xkcp_tunnel *t)
{
	if (!t) return;
	calc_rate_ewma(t->bytes_in, t->bytes_out,
		       &t->last_bytes_in, &t->last_bytes_out,
		       &t->last_calc_time,
		       &t->rx_rate_bps, &t->tx_rate_bps);
}

void xkcp_calc_task_rates(struct xkcp_task *task)
{
	if (!task) return;
	calc_rate_ewma(task->bytes_in, task->bytes_out,
		       &task->last_bytes_in, &task->last_bytes_out,
		       &task->last_calc_time,
		       &task->rx_rate_bps, &task->tx_rate_bps);
}

/* teardown a session when data is in flight but the peer has gone completely
 * silent (no data, no ACKs) for this long */
#define XKCP_DEAD_LINK_TIMEOUT_MS	30000

void xkcp_tcp_read_cb(struct bufferevent *bev, struct xkcp_task *task)
{
	if (!task || !task->kcp)
		return;
	ikcpcb *kcp = task->kcp;
	char buf[2048];
	int len, nret;
	struct evbuffer *input = bufferevent_get_input(bev);
	IUINT32 snd_que_high = (kcp->snd_wnd > 256) ? kcp->snd_wnd : 256U;

	if (kcp->nsnd_que > snd_que_high) {
		bufferevent_disable(bev, EV_READ);
		return;
	}

	while ((len = evbuffer_remove(input, buf, sizeof(buf))) > 0) {
		nret = ikcp_send(kcp, buf, len);
		if (nret < 0) {
			debug(LOG_INFO, "ikcp_send conv [%u] failed [%d] len [%d]",
				  kcp->conv, nret, len);
		} else {
			task->bytes_in += len;
			if (task->tunnel) {
				task->tunnel->bytes_in += len;
			}
		}
		if (kcp->nsnd_que > snd_que_high) {
			bufferevent_disable(bev, EV_READ);
			break;
		}
	}
	ikcp_flush(kcp);
}

void xkcp_update_task_list(iqueue_head *task_list, const struct xkcp_param *param)
{
	iqueue_head *p, *n;

	/* safe iteration: xkcp_forward_data may free the current task */
	for (p = task_list->next, n = p->next; p != task_list; p = n, n = p->next) {
		struct xkcp_task *task = iqueue_entry(p, struct xkcp_task, head);
		IUINT32 now = iclock();
		int alive;

		if (!task->kcp)
			continue;

		xkcp_calc_task_rates(task);

		/* dead-link teardown: we still have unacked/queued data but the peer
		 * has sent nothing (not even ACKs) for XKCP_DEAD_LINK_TIMEOUT_MS.
		 * Without this, a session whose peer died pumps retransmissions
		 * forever, flooding the link (observed: >100k UDP packets per
		 * zombie conv). kcp->state == (IUINT32)-1 is KCP's own
		 * dead_link verdict (a segment retransmitted IKCP_DEADLINK times). */
		if ((task->kcp->state == (IUINT32)-1) ||
		    ((task->kcp->nsnd_buf > 0 || task->kcp->nsnd_que > 0) &&
		     _itimediff(now, task->last_recv) > (IINT32)XKCP_DEAD_LINK_TIMEOUT_MS)) {
			debug(LOG_WARNING, "dead link: conv [%u] reason=%s with %d/%d segments in flight, tearing down "
				  "(now=%u last_recv=%u idle=%dms state=%u)",
				  task->conv,
				  (task->kcp->state == (IUINT32)-1) ? "xmit_limit" : "peer_timeout",
				  (int)task->kcp->nsnd_buf, (int)task->kcp->nsnd_que,
				  now, task->last_recv, (int)_itimediff(now, task->last_recv), task->kcp->state);
			xkcp_teardown_dead_task(task);
			continue;
		}

		/* in-band keepalive when the session has gone quiet */
		if (param && param->keepalive > 0) {
			IUINT32 idle_ms = (IUINT32)param->keepalive * 1000;
			if (_itimediff(now, task->last_active) > (IINT32)idle_ms &&
			    _itimediff(now, task->last_keepalive) > (IINT32)idle_ms) {
				ikcp_send(task->kcp, XKCP_NOP_SIGNAL, XKCP_NOP_SIGNAL_LEN);
				task->last_keepalive = now;
			}
		}

		ikcp_update(task->kcp, now);
		alive = xkcp_forward_data(task);

		if (alive && task->kcp)
			xkcp_fec_tick((struct xkcp_proxy_param *)task->kcp->user);

		if (alive && task->bev && task->kcp) {
			IUINT32 snd_que_low = task->kcp->snd_wnd > 256 ? (task->kcp->snd_wnd / 4U) : (IUINT32)XKCP_SND_QUE_LOW;
			if (task->kcp->nsnd_que < snd_que_low &&
			    !(bufferevent_get_enabled(task->bev) & EV_READ)) {
				bufferevent_enable(task->bev, EV_READ);
			}
		}
	}
}

/* tear down a session whose peer has gone silent while data is in flight.
 * the local TCP side is closed immediately (client sees a reset), a close
 * signal is sent best-effort (usually lost, since the link is dead), and the
 * kcp session is released so retransmissions stop. */
void xkcp_teardown_dead_task(struct xkcp_task *task)
{
	if (task->bev) {
		bufferevent_free(task->bev);
		task->bev = NULL;
	}
	del_task(task);
	if (task->kcp) {
		ikcp_send(task->kcp, XKCP_CLOSE_SIGNAL, XKCP_CLOSE_SIGNAL_LEN);
		ikcp_update(task->kcp, iclock());
		void *puser = task->kcp->user;
		ikcp_release(task->kcp);
		task->kcp = NULL;
		if (task->user_owned && puser)
			free(puser);
	}
	free(task);
}

static void xkcp_bev_drain_cb(struct bufferevent *bev, void *ctx)
{
	(void)ctx;
	struct evbuffer *output = bufferevent_get_output(bev);
	if (evbuffer_get_length(output) == 0) {
		bufferevent_free(bev);
	}
}

static void xkcp_bev_drain_event_cb(struct bufferevent *bev, short what, void *ctx)
{
	(void)what;
	(void)ctx;
	bufferevent_free(bev);
}

void xkcp_bev_close_graceful(struct bufferevent *bev)
{
	if (!bev)
		return;
	struct evbuffer *out = bufferevent_get_output(bev);
	if (evbuffer_get_length(out) > 0) {
		bufferevent_disable(bev, EV_READ);
		bufferevent_setcb(bev, NULL, xkcp_bev_drain_cb, xkcp_bev_drain_event_cb, NULL);
	} else {
		bufferevent_free(bev);
	}
}

#define XKCP_TCP_OUTBUF_LIMIT	(4 * 1024 * 1024)

/* tear a session down: notify peer, unlink and release everything.
 * used for handshake/auth rejects where no TCP payload is pending. */
int xkcp_forward_close_session(struct xkcp_task *task)
{
	del_task(task);
	if (task->bev) {
		bufferevent_free(task->bev);
		task->bev = NULL;
	}
	if (task->kcp) {
		ikcp_send(task->kcp, XKCP_CLOSE_SIGNAL, XKCP_CLOSE_SIGNAL_LEN);
		/* ikcp_flush alone is a no-op before the first ikcp_update
		 * (kcp->updated == 0), e.g. for sessions rejected on the very
		 * first packet; ikcp_update both marks updated and flushes */
		ikcp_update(task->kcp, iclock());
		void *puser = task->kcp->user;
		ikcp_release(task->kcp);
		task->kcp = NULL;
		if (task->user_owned && puser)
			free(puser);
	}
	free(task);
	return 0;
}

static int task_write_or_queue(struct xkcp_task *task, const void *data, size_t len)
{
	if (len == 0)
		return 0;

	if (task->bev &&
	    (!task->user_owned ||
	     task->egress_state == XKCP_EGRESS_DIRECT ||
	     task->egress_state == XKCP_EGRESS_READY)) {
		if (evbuffer_add(bufferevent_get_output(task->bev), data, len) != 0)
			return -1;
	} else {
		if (!task->pending_buf) {
			task->pending_buf = evbuffer_new();
			if (!task->pending_buf)
				return -1;
		}
		if (evbuffer_add(task->pending_buf, data, len) != 0)
			return -1;
	}

	task->bytes_out += len;
	if (task->tunnel)
		task->tunnel->bytes_out += len;
	return 0;
}

static void task_mark_handshake_done(struct xkcp_task *task)
{
	task->handshake_done = 1;
	if (task->counted_unauth && task->tunnel) {
		if (task->tunnel->server_unauth_count > 0)
			task->tunnel->server_unauth_count--;
		task->counted_unauth = 0;
	}
	if (task->kcp && task->tunnel && task->tunnel->param.rcvwnd > 0)
		ikcp_wndsize(task->kcp, -1, task->tunnel->param.rcvwnd);
}

int xkcp_forward_data(struct xkcp_task *task)
{
	char sbuf[OBUF_SIZE];

	size_t out_len = task->bev ? evbuffer_get_length(bufferevent_get_output(task->bev)) : 0;
	size_t pend_len = task->pending_buf ? evbuffer_get_length(task->pending_buf) : 0;
	if (out_len > XKCP_TCP_OUTBUF_LIMIT || pend_len > XKCP_TCP_OUTBUF_LIMIT - out_len)
		return 1;

	while (1) {
		int peeksize = ikcp_peeksize(task->kcp);
		if (peeksize < 0)
			break;

		char *obuf = sbuf;
		char *heapbuf = NULL;
		if (peeksize > (int)sizeof(sbuf)) {
			heapbuf = malloc(peeksize);
			if (!heapbuf) {
				debug(LOG_ERR, "conv [%u] alloc %d bytes for recv failed",
					  task->kcp->conv, peeksize);
				break;
			}
			obuf = heapbuf;
		}

		int nrecv = ikcp_recv(task->kcp, obuf, peeksize);
		if (nrecv < 0) {
			free(heapbuf);
			break;
		}

		if (nrecv == XKCP_CLOSE_SIGNAL_LEN &&
			memcmp(obuf, XKCP_CLOSE_SIGNAL, XKCP_CLOSE_SIGNAL_LEN) == 0) {
			debug(LOG_INFO, "conv [%u] received close signal, closing tcp connection", task->conv);
			free(heapbuf);
			if (task->bev) {
				xkcp_bev_close_graceful(task->bev);
				task->bev = NULL;
			}
			del_task(task);
			if (task->user_owned && task->kcp) {
				void *puser = task->kcp->user;
				ikcp_release(task->kcp);
				if (puser) free(puser);
			} else if (task->kcp) {
				ikcp_release(task->kcp);
			}
			free(task);
			return 0;
		}

		/* in-band keepalive: activity only, never forwarded to TCP or handshake */
		if (nrecv == XKCP_NOP_SIGNAL_LEN &&
			memcmp(obuf, XKCP_NOP_SIGNAL, XKCP_NOP_SIGNAL_LEN) == 0) {
			free(heapbuf);
			if (task->user_owned && !task->handshake_done) {
				/* Ignore pre-handshake NOP so unauth sessions expire on TTL */
				continue;
			}
			task->last_active = task->last_recv = iclock();
			continue;
		}

		/* Server side: perform dynamic destination handshake if not done yet */
		if (task->user_owned && !task->handshake_done) {
			char target_host[256] = {0};
			uint16_t target_port = 0;
			uint8_t ver = 0;
			const uint8_t *ts = NULL;
			const uint8_t *token = NULL;
			int hdr_len = xkcp_proto_decode_header_ex(obuf, nrecv, target_host,
					sizeof(target_host), &target_port, &ver, &ts, &token);
			int (*conn_fn)(struct xkcp_task *, const char *, uint16_t) =
				task->tunnel ? task->tunnel->connect_target : NULL;
			const char *key = (task->tunnel && task->tunnel->param.key) ?
				task->tunnel->param.key : xkcp_get_param()->key;
			int allow_legacy = task->tunnel ?
				task->tunnel->param.allow_legacy_unauth :
				xkcp_get_param()->allow_legacy_unauth;

			if (hdr_len > 0 && ver >= XKCP_PROTO_VER_2) {
				uint32_t now_sec = (uint32_t)time(NULL);
				struct xkcp_replay_cache *rc = task->tunnel ? task->tunnel->replay_cache : NULL;

				if (xkcp_auth_verify_replay_ex(rc, key, task->conv, target_host,
							       target_port, ts, token, now_sec, 1) < 0) {
					debug(LOG_WARNING, "[%s] conv [%u] authentication/replay failed for target [%s]:[%u]",
					      task->tunnel ? task->tunnel->name : "server",
					      task->conv, target_host, target_port);
					free(heapbuf);
					return xkcp_forward_close_session(task);
				}

				if (target_port == 0) {
					const char *fb_host = task->tunnel && task->tunnel->param.remote_addr &&
							      task->tunnel->param.remote_addr[0] ?
							      task->tunnel->param.remote_addr : NULL;
					uint16_t fb_port = task->tunnel ?
							   (uint16_t)task->tunnel->param.remote_port : 0;
					if (!fb_host || fb_port == 0) {
						debug(LOG_WARNING, "[%s] conv [%u] authenticated static header but no static backend configured, dropping",
						      task->tunnel ? task->tunnel->name : "server", task->conv);
						free(heapbuf);
						return xkcp_forward_close_session(task);
					}
					snprintf(target_host, sizeof(target_host), "%s", fb_host);
					target_port = fb_port;
				}

				task_mark_handshake_done(task);
				snprintf(task->target_host, sizeof(task->target_host), "%s", target_host);
				task->target_port = target_port;
				if (!conn_fn || conn_fn(task, target_host, target_port) < 0) {
					debug(LOG_ERR, "[%s] conv [%u] connect to target [%s]:[%u] failed",
					      task->tunnel ? task->tunnel->name : "server", task->conv, target_host, target_port);
					free(heapbuf);
					return xkcp_forward_close_session(task);
				}
				if (nrecv > hdr_len &&
				    task_write_or_queue(task, obuf + hdr_len, (size_t)(nrecv - hdr_len)) < 0) {
					free(heapbuf);
					return xkcp_forward_close_session(task);
				}
			} else if (hdr_len > 0 && ver == XKCP_PROTO_VER_1 && allow_legacy) {
				task_mark_handshake_done(task);
				snprintf(task->target_host, sizeof(task->target_host), "%s", target_host);
				task->target_port = target_port;
				if (!conn_fn || conn_fn(task, target_host, target_port) < 0) {
					debug(LOG_ERR, "[%s] conv [%u] connect to legacy v1 target [%s]:[%u] failed",
					      task->tunnel ? task->tunnel->name : "server", task->conv, target_host, target_port);
					free(heapbuf);
					return xkcp_forward_close_session(task);
				}
				if (nrecv > hdr_len &&
				    task_write_or_queue(task, obuf + hdr_len, (size_t)(nrecv - hdr_len)) < 0) {
					free(heapbuf);
					return xkcp_forward_close_session(task);
				}
			} else if (hdr_len != 0 || !allow_legacy) {
				debug(LOG_WARNING, "[%s] conv [%u] invalid or unauthenticated header (%d, ver=%u, legacy=%d) rejected",
				      task->tunnel ? task->tunnel->name : "server", task->conv, hdr_len, ver, allow_legacy);
				free(heapbuf);
				return xkcp_forward_close_session(task);
			} else {
				/* Explicit allow_legacy_unauth fallback to the tunnel's static backend */
				const char *fb_host = task->tunnel && task->tunnel->param.remote_addr &&
				                      task->tunnel->param.remote_addr[0] ?
						      task->tunnel->param.remote_addr : NULL;
				uint16_t fb_port = task->tunnel ?
				                   (uint16_t)task->tunnel->param.remote_port : 0;

				if (!fb_host || fb_port == 0) {
					debug(LOG_WARNING, "[%s] conv [%u] no dynamic header and no static backend, dropping",
					      task->tunnel ? task->tunnel->name : "server", task->conv);
					free(heapbuf);
					return xkcp_forward_close_session(task);
				}
				task_mark_handshake_done(task);
				snprintf(task->target_host, sizeof(task->target_host), "%s", fb_host);
				task->target_port = fb_port;
				if (!conn_fn || conn_fn(task, fb_host, fb_port) < 0) {
					debug(LOG_ERR, "[%s] conv [%u] connect to fallback target [%s]:[%u] failed",
					      task->tunnel ? task->tunnel->name : "server", task->conv, fb_host, fb_port);
					free(heapbuf);
					return xkcp_forward_close_session(task);
				}
				if (task_write_or_queue(task, obuf, (size_t)nrecv) < 0) {
					free(heapbuf);
					return xkcp_forward_close_session(task);
				}
			}
			free(heapbuf);
			task->last_keepalive = task->last_active = task->last_recv = iclock();
			continue;
		}

		/* Post-handshake or client side */
		task->last_active = task->last_recv = iclock();
		if (task->bev || (task->user_owned && task->target_port > 0)) {
			if (task_write_or_queue(task, obuf, (size_t)nrecv) < 0) {
				free(heapbuf);
				return xkcp_forward_close_session(task);
			}
		}

		free(heapbuf);
		task->last_keepalive = task->last_active = iclock();
	}

	return 1;
}

void set_timer_interval_ms(struct event *timeout, int interval_ms)
{
	struct timeval tv;
	if (interval_ms <= 0) interval_ms = 20;
	tv.tv_sec = interval_ms / 1000;
	tv.tv_usec = (interval_ms % 1000) * 1000;
	evtimer_add(timeout, &tv);
}

int get_queue_size(iqueue_head *head)
{
	if (!head || !head->next) return 0;
	int count = 0;
	iqueue_head *p;
	for (p = head->next; p && p != head; p = p->next)
		count++;
	return count;
}

int get_task_list_size(iqueue_head *task_list)
{
	return get_queue_size(task_list);
}

void dump_task_list(iqueue_head *task_list, struct bufferevent *bev)
{
	struct xkcp_task *task;
	struct evbuffer *output = bufferevent_get_output(bev);
	int count = 0;
	uint64_t now_ts = (uint64_t)time(NULL);

	iqueue_foreach(task, task_list, xkcp_task_type, head) {
		count++;
		uint64_t uptime = (now_ts >= task->create_time && task->create_time > 0) ? (now_ts - task->create_time) : 0;
		uint32_t rtt = task->kcp ? (uint32_t)task->kcp->rx_srtt : 0;
		char in_str[32] = {0}, out_str[32] = {0};
		xkcp_human_bytes(task->bytes_in, in_str, sizeof(in_str));
		xkcp_human_bytes(task->bytes_out, out_str, sizeof(out_str));

		const char *chost = task->client_host[0] ? task->client_host : "127.0.0.1";
		if (task->target_port > 0) {
			evbuffer_add_printf(output, "\t[%d] conv [%u] %s:%u -> [%s]:[%u] (in: %s, out: %s, rtt: %ums, age: %llus)\n",
					    count, task->conv, chost, task->client_port,
					    task->target_host, task->target_port,
					    in_str, out_str, rtt, (unsigned long long)uptime);
		} else {
			evbuffer_add_printf(output, "\t[%d] conv [%u] %s:%u (in: %s, out: %s, rtt: %ums, age: %llus)\n",
					    count, task->conv, chost, task->client_port,
					    in_str, out_str, rtt, (unsigned long long)uptime);
		}
	}
	if (count == 0)
		evbuffer_add_printf(output, "\tno active connections\n");
}

void xkcp_task_check_timeout_val(iqueue_head *task_list, int timeout_sec)
{
	IUINT32 now = iclock();
	iqueue_head *p, *n;

	for (p = task_list->next, n = p->next; p != task_list; p = n, n = p->next) {
		struct xkcp_task *task = iqueue_entry(p, struct xkcp_task, head);
		int eff_sec = timeout_sec;
		if (task->user_owned && !task->handshake_done) {
			if (eff_sec <= 0 || eff_sec > XKCP_UNAUTH_TIMEOUT_SEC)
				eff_sec = XKCP_UNAUTH_TIMEOUT_SEC;
		}
		if (eff_sec <= 0)
			continue;
		IUINT32 timeout_ms = (IUINT32)eff_sec * 1000;
		if (_itimediff(now, task->last_active) > (IINT32)timeout_ms) {
			debug(LOG_INFO, "task conv [%u] timed out after %d seconds, closing",
			      task->conv, eff_sec);
			if (task->bev)
				bufferevent_free(task->bev);
			del_task(task);
			if (task->kcp) {
				void *puser = task->user_owned ? task->kcp->user : NULL;
				ikcp_release(task->kcp);
				if (puser) free(puser);
			}
			free(task);
		}
	}
}

static struct event *g_sigterm_ev = NULL;
static struct event *g_sigint_ev = NULL;

static void sigterm_cb(evutil_socket_t sig, short events, void *user_data)
{
	(void)events;
	struct event_base *base = user_data;
	debug(LOG_INFO, "Caught signal %d, shutting down", sig);
	event_base_loopbreak(base);
}

void xkcp_setup_signals(struct event_base *base)
{
	signal(SIGPIPE, SIG_IGN);
	signal(SIGUSR1, SIG_IGN);
	signal(SIGUSR2, SIG_IGN);
	g_sigterm_ev = evsignal_new(base, SIGTERM, sigterm_cb, base);
	g_sigint_ev = evsignal_new(base, SIGINT, sigterm_cb, base);
	if (g_sigterm_ev)
		event_add(g_sigterm_ev, NULL);
	if (g_sigint_ev)
		event_add(g_sigint_ev, NULL);
}

void xkcp_cleanup_signals(void)
{
	if (g_sigterm_ev) {
		event_del(g_sigterm_ev);
		event_free(g_sigterm_ev);
		g_sigterm_ev = NULL;
	}
	if (g_sigint_ev) {
		event_del(g_sigint_ev);
		event_free(g_sigint_ev);
		g_sigint_ev = NULL;
	}
}

void xkcp_cleanup_udp_queue(void)
{
	if (g_udp_wev) {
		event_del(g_udp_wev);
		event_free(g_udp_wev);
		g_udp_wev = NULL;
		g_udp_wev_active = 0;
	}
	if (g_udp_pend) {
		evbuffer_free(g_udp_pend);
		g_udp_pend = NULL;
	}
	if (conv_hash) {
		delete_hash(conv_hash, NULL, HASHSTRING, HASHPTR);
		conv_hash = NULL;
	}
}

int xkcp_resolve_redir_target(xkcp_redir_lookup_fn ebpf_fn, void *ebpf_ctx,
			      xkcp_redir_lookup_fn so_orig_fn, void *so_orig_ctx,
			      uint16_t local_port,
			      char *thost, size_t thost_sz, uint16_t *tport_out)
{
	struct sockaddr_in orig_dst;

	if (!thost || thost_sz == 0 || !tport_out)
		return 0;

	/* 1. Try querying xdns_tcp_sessions eBPF map first */
	if (ebpf_fn) {
		memset(&orig_dst, 0, sizeof(orig_dst));
		if (ebpf_fn(ebpf_ctx, &orig_dst) == 0 && orig_dst.sin_family == AF_INET) {
			if (inet_ntop(AF_INET, &orig_dst.sin_addr, thost, (socklen_t)thost_sz)) {
				*tport_out = ntohs(orig_dst.sin_port);
				return 1;
			}
		}
	}

	/* 2. Fallback to Netfilter SO_ORIGINAL_DST (rejecting self-redirect to local_port) */
	if (so_orig_fn) {
		memset(&orig_dst, 0, sizeof(orig_dst));
		if (so_orig_fn(so_orig_ctx, &orig_dst) == 0 && orig_dst.sin_family == AF_INET) {
			uint16_t port = ntohs(orig_dst.sin_port);
			if (port != local_port &&
			    inet_ntop(AF_INET, &orig_dst.sin_addr, thost, (socklen_t)thost_sz)) {
				*tport_out = port;
				return 2;
			}
		}
	}

	return 0;
}

int xkcp_main(int argc, char **argv)
{
	config_init();
	parse_commandline(argc, argv);
	xkcp_raise_nofile_limit(65535);

	if (xkcp_get_config()->syslog) {
		debugconf.log_syslog = 1;
	}

	if (xkcp_get_config()->daemon) {
		if (daemon(1, 1)) {
			debug(LOG_ERR, "daemon failed: %s", strerror(errno));
			exit(EXIT_FAILURE);
		}
	}

	if (!xkcp_get_config()->main_loop) {
		debug(LOG_ERR, "main_loop is NULL!");
		return 1;
	}

	int ret = xkcp_get_config()->main_loop();
	xkcp_free_config();
	return ret;
}
