#ifndef _XKCP_UDP_H_
#define _XKCP_UDP_H_

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>
#include "xkcp_proto.h"
#include "xkcp_auth.h"

#define XKCP_UDP_MAGIC_0        'X'
#define XKCP_UDP_MAGIC_1        'U'
#define XKCP_UDP_VER_V2         0x02

#define XKCP_UDP_CMD_REQ        0x01    /* Client -> Server: UDP payload with target */
#define XKCP_UDP_CMD_RESP       0x02    /* Server -> Client: UDP payload reply */

#define XKCP_UDP_SESSION_TTL        30  /* Seconds before inactive UDP session is reaped */
#define XKCP_UDP_DNS_REPLY_TTL      3   /* Short TTL for port-53 DNS sessions after reply */

#pragma pack(push, 1)

/* Fixed prefix for client request */
struct xkcp_udp_req_hdr {
	uint8_t  magic[2];      /* 'X', 'U' */
	uint8_t  ver;           /* 0x02 (XKCP_UDP_VER_V2) */
	uint8_t  cmd;           /* 0x01 (XKCP_UDP_CMD_REQ) */
	uint32_t session_id;    /* Session identifier allocated by client */
	uint8_t  atype;         /* 0x01 IPv4, 0x03 Domain, 0x04 IPv6 */
};

/* Fixed prefix for server response */
struct xkcp_udp_resp_hdr {
	uint8_t  magic[2];      /* 'X', 'U' */
	uint8_t  ver;           /* 0x02 (XKCP_UDP_VER_V2) */
	uint8_t  cmd;           /* 0x02 (XKCP_UDP_CMD_RESP) */
	uint32_t session_id;    /* Session identifier matching the request */
};

#pragma pack(pop)

static inline void xkcp_udp_put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

static inline uint32_t xkcp_udp_get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline int xkcp_udp_is_req_pkt(const char *buf, int nrecv)
{
	return buf && nrecv >= (int)sizeof(struct xkcp_udp_req_hdr) &&
	       (uint8_t)buf[0] == XKCP_UDP_MAGIC_0 &&
	       (uint8_t)buf[1] == XKCP_UDP_MAGIC_1 &&
	       (uint8_t)buf[2] == XKCP_UDP_VER_V2 &&
	       (uint8_t)buf[3] == XKCP_UDP_CMD_REQ;
}

static inline int xkcp_udp_is_resp_pkt(const char *buf, int nrecv)
{
	return buf && nrecv >= (int)sizeof(struct xkcp_udp_resp_hdr) &&
	       (uint8_t)buf[0] == XKCP_UDP_MAGIC_0 &&
	       (uint8_t)buf[1] == XKCP_UDP_MAGIC_1 &&
	       (uint8_t)buf[2] == XKCP_UDP_VER_V2 &&
	       (uint8_t)buf[3] == XKCP_UDP_CMD_RESP;
}

static inline void xkcp_udp_write_v2_auth(char *dst, uint32_t ts,
					  uint32_t nonce,
					  const uint8_t digest[32])
{
	xkcp_udp_put_le32((uint8_t *)dst, ts);
	xkcp_udp_put_le32((uint8_t *)dst + XKCP_AUTH_TS_LEN, nonce);
	memcpy(dst + XKCP_AUTH_TS_LEN + XKCP_AUTH_NONCE_LEN,
	       digest, XKCP_AUTH_TOKEN_LEN);
}

struct xkcp_udp_addr_enc {
	uint8_t atype;
	size_t addr_len;
	size_t host_len;
	struct in_addr in4;
	struct in6_addr in6;
};

static inline int xkcp_udp_prepare_addr(const char *target_host,
					struct xkcp_udp_addr_enc *enc)
{
	enc->host_len = strlen(target_host);
	if (enc->host_len == 0 || enc->host_len >= XKCP_AUTH_ADDR_MAX)
		return -1;

	if (inet_pton(AF_INET, target_host, &enc->in4) == 1) {
		enc->atype = XKCP_ATYPE_IPV4;
		enc->addr_len = 4;
	} else if (inet_pton(AF_INET6, target_host, &enc->in6) == 1) {
		enc->atype = XKCP_ATYPE_IPV6;
		enc->addr_len = 16;
	} else {
		enc->atype = XKCP_ATYPE_DOMAIN;
		enc->addr_len = 1 + enc->host_len;
	}
	return 0;
}

static inline size_t xkcp_udp_write_addr(char *dst, const char *target_host,
					 const struct xkcp_udp_addr_enc *enc)
{
	if (enc->atype == XKCP_ATYPE_IPV4) {
		memcpy(dst, &enc->in4, 4);
		return 4;
	}
	if (enc->atype == XKCP_ATYPE_IPV6) {
		memcpy(dst, &enc->in6, 16);
		return 16;
	}
	dst[0] = (char)(uint8_t)enc->host_len;
	memcpy(dst + 1, target_host, enc->host_len);
	return 1 + enc->host_len;
}

static inline int xkcp_udp_encode_req_auth(char *dst,
					   const char *key, uint32_t session_id,
					   const char *target_host, uint16_t target_port,
					   const char *payload, size_t payload_len)
{
	uint8_t digest[32];
	uint32_t now_ts = (uint32_t)time(NULL);
	uint32_t nonce = xkcp_auth_nonce32();

	if (xkcp_auth_udp_req_digest(key, session_id, now_ts, nonce,
				     target_host, target_port,
				     payload, payload_len, digest) < 0)
		return -1;
	xkcp_udp_write_v2_auth(dst, now_ts, nonce, digest);
	return XKCP_AUTH_TS_LEN + XKCP_AUTH_NONCE_LEN + XKCP_AUTH_TOKEN_LEN;
}

/*
 * Encode a client UDP tunnel v2 request datagram into buf.
 * Requires a non-empty key and non-zero target_port.
 * Returns the total encoded length on success, or -1 on failure.
 */
static inline int xkcp_udp_encode_req(char *buf, size_t buflen,
				      uint32_t session_id,
				      const char *target_host, uint16_t target_port,
				      const char *key,
				      const char *payload, size_t payload_len)
{
	if (!buf || !target_host || target_port == 0 || !key || key[0] == '\0')
		return -1;
	if (!payload && payload_len > 0)
		return -1;

	struct xkcp_udp_addr_enc addr;
	if (xkcp_udp_prepare_addr(target_host, &addr) < 0)
		return -1;

	size_t hdr_len = sizeof(struct xkcp_udp_req_hdr) + addr.addr_len +
			 sizeof(uint16_t) +
			 XKCP_AUTH_TS_LEN + XKCP_AUTH_NONCE_LEN + XKCP_AUTH_TOKEN_LEN;
	if (buflen < hdr_len || payload_len > buflen - hdr_len)
		return -1;

	struct xkcp_udp_req_hdr *hdr = (struct xkcp_udp_req_hdr *)buf;
	hdr->magic[0] = XKCP_UDP_MAGIC_0;
	hdr->magic[1] = XKCP_UDP_MAGIC_1;
	hdr->ver = XKCP_UDP_VER_V2;
	hdr->cmd = XKCP_UDP_CMD_REQ;
	hdr->session_id = htonl(session_id);
	hdr->atype = addr.atype;

	size_t offset = sizeof(struct xkcp_udp_req_hdr);
	offset += xkcp_udp_write_addr(buf + offset, target_host, &addr);

	uint16_t nport = htons(target_port);
	memcpy(buf + offset, &nport, sizeof(nport));
	offset += sizeof(nport);

	int auth_written = xkcp_udp_encode_req_auth(buf + offset, key, session_id,
						    target_host, target_port,
						    payload, payload_len);
	if (auth_written < 0)
		return -1;
	offset += (size_t)auth_written;

	if (payload_len > 0) {
		memcpy(buf + offset, payload, payload_len);
		offset += payload_len;
	}

	return (int)offset;
}

static inline int xkcp_udp_decode_req_hdr(const char *buf, size_t buflen,
					  const struct xkcp_udp_req_hdr **hdr_out)
{
	if (!buf || buflen < sizeof(struct xkcp_udp_req_hdr))
		return -1;

	const struct xkcp_udp_req_hdr *hdr = (const struct xkcp_udp_req_hdr *)buf;
	if (hdr->magic[0] != XKCP_UDP_MAGIC_0 || hdr->magic[1] != XKCP_UDP_MAGIC_1 ||
	    hdr->cmd != XKCP_UDP_CMD_REQ ||
	    hdr->ver != XKCP_UDP_VER_V2)
		return -1;

	*hdr_out = hdr;
	return 0;
}

static inline int xkcp_udp_decode_addr(const char *buf, size_t buflen,
				       uint8_t atype, size_t *offset_io,
				       char *host_out, size_t host_cap)
{
	size_t offset = *offset_io;

	if (atype == XKCP_ATYPE_IPV4) {
		if (buflen < offset + 4) return -1;
		inet_ntop(AF_INET, buf + offset, host_out, (socklen_t)host_cap);
		*offset_io = offset + 4;
		return 0;
	}
	if (atype == XKCP_ATYPE_IPV6) {
		if (buflen < offset + 16) return -1;
		inet_ntop(AF_INET6, buf + offset, host_out, (socklen_t)host_cap);
		*offset_io = offset + 16;
		return 0;
	}
	if (atype == XKCP_ATYPE_DOMAIN) {
		if (buflen < offset + 1) return -1;
		uint8_t dlen = (uint8_t)buf[offset++];
		if (dlen == 0 || buflen < offset + dlen || dlen >= host_cap) return -1;
		memcpy(host_out, buf + offset, dlen);
		host_out[dlen] = '\0';
		*offset_io = offset + dlen;
		return 0;
	}
	return -1;
}

static inline int xkcp_udp_decode_port(const char *buf, size_t buflen,
				       size_t *offset_io, uint16_t *port_out)
{
	size_t offset = *offset_io;
	if (buflen < offset + sizeof(uint16_t))
		return -1;

	uint16_t nport;
	memcpy(&nport, buf + offset, sizeof(nport));
	uint16_t port = ntohs(nport);
	if (port == 0)
		return -1;

	*offset_io = offset + sizeof(nport);
	*port_out = port;
	return 0;
}

static inline int xkcp_udp_verify_req_v2(const char *buf, size_t buflen,
					 size_t *offset_io, uint32_t session_id,
					 const char *host, uint16_t port,
					 const char *key, struct xkcp_replay_cache *rc,
					 uint32_t now_sec)
{
	size_t offset = *offset_io;
	if (!key || key[0] == '\0')
		return -1;
	if (buflen < offset + XKCP_AUTH_TS_LEN + XKCP_AUTH_NONCE_LEN + XKCP_AUTH_TOKEN_LEN)
		return -1;

	uint32_t ts_val = xkcp_udp_get_le32((const uint8_t *)(buf + offset));
	offset += XKCP_AUTH_TS_LEN;
	uint32_t nonce_val = xkcp_udp_get_le32((const uint8_t *)(buf + offset));
	offset += XKCP_AUTH_NONCE_LEN;
	const uint8_t *token = (const uint8_t *)(buf + offset);
	offset += XKCP_AUTH_TOKEN_LEN;

	if (xkcp_auth_ts_valid(ts_val, now_sec) < 0)
		return -1;

	uint8_t digest[32];
	if (xkcp_auth_udp_req_digest(key, session_id, ts_val, nonce_val,
				     host, port, buf + offset, buflen - offset,
				     digest) < 0)
		return -1;
	if (xkcp_auth_ct_cmp16(digest, token) != 0)
		return -1;
	if (rc && xkcp_replay_cache_check(rc, XKCP_REPLAY_UDP_REQ, session_id,
					  ts_val, token, now_sec) < 0)
		return -1;

	*offset_io = offset;
	return 0;
}

static inline void xkcp_udp_copy_host(char *dst, size_t dst_len, const char *src)
{
	if (!dst || dst_len == 0)
		return;
	size_t hlen = strlen(src);
	if (hlen >= dst_len)
		hlen = dst_len - 1;
	memcpy(dst, src, hlen);
	dst[hlen] = '\0';
}

/*
 * Decode and verify a client UDP tunnel v2 request datagram from buf.
 * Returns 0 on success, or -1 on error/auth-failure/replay.
 */
static inline int xkcp_udp_decode_req_ex(const char *buf, size_t buflen,
					 uint32_t *session_id_out,
					 char *target_host_out, size_t host_out_len,
					 uint16_t *target_port_out,
					 const char *key,
					 struct xkcp_replay_cache *rc,
					 const char **payload_out, size_t *payload_len_out)
{
	const struct xkcp_udp_req_hdr *hdr = NULL;
	if (xkcp_udp_decode_req_hdr(buf, buflen, &hdr) < 0)
		return -1;

	uint32_t session_id = ntohl(hdr->session_id);
	if (session_id_out)
		*session_id_out = session_id;

	size_t offset = sizeof(struct xkcp_udp_req_hdr);
	char host[XKCP_AUTH_ADDR_MAX] = {0};
	if (xkcp_udp_decode_addr(buf, buflen, hdr->atype, &offset, host, sizeof(host)) < 0)
		return -1;

	uint16_t port = 0;
	if (xkcp_udp_decode_port(buf, buflen, &offset, &port) < 0)
		return -1;

	uint32_t now_sec = (uint32_t)time(NULL);
	if (xkcp_udp_verify_req_v2(buf, buflen, &offset, session_id,
				   host, port, key, rc, now_sec) < 0)
		return -1;

	xkcp_udp_copy_host(target_host_out, host_out_len, host);
	if (target_port_out)
		*target_port_out = port;
	if (payload_out)
		*payload_out = buf + offset;
	if (payload_len_out)
		*payload_len_out = buflen - offset;

	return 0;
}

static inline int xkcp_udp_decode_req(const char *buf, size_t buflen,
				      uint32_t *session_id_out,
				      char *target_host_out, size_t host_out_len,
				      uint16_t *target_port_out,
				      const char *key,
				      const char **payload_out, size_t *payload_len_out)
{
	return xkcp_udp_decode_req_ex(buf, buflen, session_id_out,
				      target_host_out, host_out_len,
				      target_port_out, key, NULL,
				      payload_out, payload_len_out);
}

static inline int xkcp_udp_encode_resp_v2_auth(char *dst, uint32_t session_id,
					       const char *key,
					       const char *payload, size_t payload_len)
{
	uint32_t now_ts = (uint32_t)time(NULL);
	uint32_t nonce = xkcp_auth_nonce32();
	uint8_t digest[32];

	if (xkcp_auth_udp_resp_digest(key, session_id, now_ts, nonce,
				      payload, payload_len, digest) < 0)
		return -1;
	xkcp_udp_write_v2_auth(dst, now_ts, nonce, digest);
	return XKCP_AUTH_TS_LEN + XKCP_AUTH_NONCE_LEN + XKCP_AUTH_TOKEN_LEN;
}

/*
 * Encode a server UDP v2 response datagram into buf.
 * Carries ts + nonce + HMAC-SHA256 covering session_id, ts, nonce, SHA-256(payload).
 */
static inline int xkcp_udp_encode_resp_v2(char *buf, size_t buflen,
					  uint32_t session_id,
					  const char *key,
					  const char *payload, size_t payload_len)
{
	if (!buf || (!payload && payload_len > 0) || !key || key[0] == '\0')
		return -1;

	size_t hdr_len = sizeof(struct xkcp_udp_resp_hdr) +
			 XKCP_AUTH_TS_LEN + XKCP_AUTH_NONCE_LEN + XKCP_AUTH_TOKEN_LEN;
	if (buflen < hdr_len || payload_len > buflen - hdr_len)
		return -1;

	struct xkcp_udp_resp_hdr *hdr = (struct xkcp_udp_resp_hdr *)buf;
	hdr->magic[0] = XKCP_UDP_MAGIC_0;
	hdr->magic[1] = XKCP_UDP_MAGIC_1;
	hdr->ver = XKCP_UDP_VER_V2;
	hdr->cmd = XKCP_UDP_CMD_RESP;
	hdr->session_id = htonl(session_id);

	size_t offset = sizeof(struct xkcp_udp_resp_hdr);
	int auth_written = xkcp_udp_encode_resp_v2_auth(buf + offset, session_id,
							key, payload, payload_len);
	if (auth_written < 0)
		return -1;
	offset += (size_t)auth_written;

	if (payload_len > 0) {
		memcpy(buf + offset, payload, payload_len);
		offset += payload_len;
	}

	return (int)offset;
}

static inline int xkcp_udp_encode_resp(char *buf, size_t buflen,
				       uint32_t session_id,
				       const char *key,
				       const char *payload, size_t payload_len)
{
	return xkcp_udp_encode_resp_v2(buf, buflen, session_id, key,
				       payload, payload_len);
}

static inline int xkcp_udp_decode_resp_hdr(const char *buf, size_t buflen,
					   const struct xkcp_udp_resp_hdr **hdr_out)
{
	if (!buf || buflen < sizeof(struct xkcp_udp_resp_hdr))
		return -1;

	const struct xkcp_udp_resp_hdr *hdr = (const struct xkcp_udp_resp_hdr *)buf;
	if (hdr->magic[0] != XKCP_UDP_MAGIC_0 || hdr->magic[1] != XKCP_UDP_MAGIC_1 ||
	    hdr->cmd != XKCP_UDP_CMD_RESP ||
	    hdr->ver != XKCP_UDP_VER_V2)
		return -1;

	*hdr_out = hdr;
	return 0;
}

static inline int xkcp_udp_verify_resp_v2(const char *buf, size_t buflen,
					  size_t *offset_io, uint32_t session_id,
					  const char *key, struct xkcp_replay_cache *rc)
{
	size_t offset = *offset_io;
	if (!key || key[0] == '\0')
		return -1;
	if (buflen < offset + XKCP_AUTH_TS_LEN + XKCP_AUTH_NONCE_LEN + XKCP_AUTH_TOKEN_LEN)
		return -1;

	uint32_t ts_val = xkcp_udp_get_le32((const uint8_t *)(buf + offset));
	offset += XKCP_AUTH_TS_LEN;
	uint32_t nonce_val = xkcp_udp_get_le32((const uint8_t *)(buf + offset));
	offset += XKCP_AUTH_NONCE_LEN;
	const uint8_t *token = (const uint8_t *)(buf + offset);
	offset += XKCP_AUTH_TOKEN_LEN;

	uint32_t now_sec = (uint32_t)time(NULL);
	if (xkcp_auth_ts_valid(ts_val, now_sec) < 0)
		return -1;

	uint8_t digest[32];
	if (xkcp_auth_udp_resp_digest(key, session_id, ts_val, nonce_val,
				      buf + offset, buflen - offset, digest) < 0)
		return -1;
	if (xkcp_auth_ct_cmp16(digest, token) != 0)
		return -1;
	if (rc && xkcp_replay_cache_check(rc, XKCP_REPLAY_UDP_RESP, session_id,
					  ts_val, token, now_sec) < 0)
		return -1;

	*offset_io = offset;
	return 0;
}

/*
 * Decode and verify a server UDP v2 response datagram from buf.
 */
static inline int xkcp_udp_decode_resp_ex(const char *buf, size_t buflen,
					  uint32_t *session_id_out,
					  const char *key,
					  struct xkcp_replay_cache *rc,
					  const char **payload_out, size_t *payload_len_out)
{
	const struct xkcp_udp_resp_hdr *hdr = NULL;
	if (xkcp_udp_decode_resp_hdr(buf, buflen, &hdr) < 0)
		return -1;

	uint32_t session_id = ntohl(hdr->session_id);
	if (session_id_out)
		*session_id_out = session_id;

	size_t offset = sizeof(struct xkcp_udp_resp_hdr);
	if (xkcp_udp_verify_resp_v2(buf, buflen, &offset, session_id, key, rc) < 0)
		return -1;

	if (payload_out)
		*payload_out = buf + offset;
	if (payload_len_out)
		*payload_len_out = buflen - offset;

	return 0;
}

static inline int xkcp_udp_decode_resp(const char *buf, size_t buflen,
				       uint32_t *session_id_out,
				       const char *key,
				       const char **payload_out, size_t *payload_len_out)
{
	return xkcp_udp_decode_resp_ex(buf, buflen, session_id_out, key, NULL,
				       payload_out, payload_len_out);
}

#endif /* _XKCP_UDP_H_ */
