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
#define XKCP_UDP_VER            0x01
#define XKCP_UDP_VER_V2         0x02

#define XKCP_UDP_CMD_REQ        0x01    /* Client -> Server: UDP payload with target */
#define XKCP_UDP_CMD_RESP       0x02    /* Server -> Client: UDP payload reply */

#define XKCP_UDP_SESSION_TTL        30  /* Seconds before inactive UDP session is reaped */
#define XKCP_UDP_DNS_REPLY_TTL      3   /* Short TTL for port-53 DNS sessions after reply */

#pragma pack(push, 1)

/* Fixed prefix for client request */
struct xkcp_udp_req_hdr {
	uint8_t  magic[2];      /* 'X', 'U' */
	uint8_t  ver;           /* 0x01 or 0x02 */
	uint8_t  cmd;           /* 0x01 (XKCP_UDP_CMD_REQ) */
	uint32_t session_id;    /* Session identifier allocated by client */
	uint8_t  atype;         /* 0x01 IPv4, 0x03 Domain, 0x04 IPv6 */
};

/* Fixed prefix for server response */
struct xkcp_udp_resp_hdr {
	uint8_t  magic[2];      /* 'X', 'U' */
	uint8_t  ver;           /* 0x01 or 0x02 */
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

/*
 * Encode a client UDP tunnel request datagram into buf.
 * Emits XKCP_UDP_VER_V2 when key is non-empty; rejects empty key and port == 0
 * unless allow_legacy_udp is non-zero (for empty-key legacy v1 compat).
 * Returns the total encoded length on success, or -1 on failure.
 */
static inline int xkcp_udp_encode_req_ex(char *buf, size_t buflen,
					 uint32_t session_id,
					 const char *target_host, uint16_t target_port,
					 const char *key, int allow_legacy_udp,
					 const char *payload, size_t payload_len)
{
	if (!buf || !target_host || target_port == 0)
		return -1;
	if (!payload && payload_len > 0)
		return -1;

	int has_key = (key && key[0] != '\0');
	if (!has_key && !allow_legacy_udp)
		return -1;

	size_t host_len = strlen(target_host);
	if (host_len == 0 || host_len >= XKCP_AUTH_ADDR_MAX)
		return -1;

	/* Determine address type */
	uint8_t atype = XKCP_ATYPE_DOMAIN;
	struct in_addr in4;
	struct in6_addr in6;
	size_t addr_len = 0;

	if (inet_pton(AF_INET, target_host, &in4) == 1) {
		atype = XKCP_ATYPE_IPV4;
		addr_len = 4;
	} else if (inet_pton(AF_INET6, target_host, &in6) == 1) {
		atype = XKCP_ATYPE_IPV6;
		addr_len = 16;
	} else {
		atype = XKCP_ATYPE_DOMAIN;
		addr_len = 1 + host_len;
	}

	uint8_t ver = (has_key && !allow_legacy_udp) ? XKCP_UDP_VER_V2 : XKCP_UDP_VER;
	size_t hdr_len = sizeof(struct xkcp_udp_req_hdr) + addr_len + sizeof(uint16_t);
	if (ver == XKCP_UDP_VER_V2)
		hdr_len += XKCP_AUTH_TS_LEN + XKCP_AUTH_NONCE_LEN + XKCP_AUTH_TOKEN_LEN;
	else if (has_key)
		hdr_len += XKCP_AUTH_TS_LEN + XKCP_AUTH_TOKEN_LEN;

	if (buflen < hdr_len || payload_len > buflen - hdr_len)
		return -1;

	struct xkcp_udp_req_hdr *hdr = (struct xkcp_udp_req_hdr *)buf;
	hdr->magic[0] = XKCP_UDP_MAGIC_0;
	hdr->magic[1] = XKCP_UDP_MAGIC_1;
	hdr->ver = ver;
	hdr->cmd = XKCP_UDP_CMD_REQ;
	hdr->session_id = htonl(session_id);
	hdr->atype = atype;

	size_t offset = sizeof(struct xkcp_udp_req_hdr);

	if (atype == XKCP_ATYPE_IPV4) {
		memcpy(buf + offset, &in4, 4);
		offset += 4;
	} else if (atype == XKCP_ATYPE_IPV6) {
		memcpy(buf + offset, &in6, 16);
		offset += 16;
	} else {
		buf[offset++] = (uint8_t)host_len;
		memcpy(buf + offset, target_host, host_len);
		offset += host_len;
	}

	uint16_t nport = htons(target_port);
	memcpy(buf + offset, &nport, sizeof(nport));
	offset += sizeof(nport);

	if (ver == XKCP_UDP_VER_V2) {
		uint32_t now_ts = (uint32_t)time(NULL);
		uint32_t nonce = xkcp_auth_nonce32();
		uint8_t digest[32];

		if (xkcp_auth_udp_req_digest(key, session_id, now_ts, nonce,
					     target_host, target_port,
					     payload, payload_len, digest) < 0)
			return -1;

		xkcp_udp_put_le32((uint8_t *)buf + offset, now_ts);
		offset += XKCP_AUTH_TS_LEN;
		xkcp_udp_put_le32((uint8_t *)buf + offset, nonce);
		offset += XKCP_AUTH_NONCE_LEN;
		memcpy(buf + offset, digest, XKCP_AUTH_TOKEN_LEN);
		offset += XKCP_AUTH_TOKEN_LEN;
	} else if (has_key) {
		uint32_t now_ts = (uint32_t)time(NULL);
		uint8_t digest[32];

		if (xkcp_auth_digest(key, session_id, now_ts, target_host,
				     target_port, digest) < 0)
			return -1;

		xkcp_udp_put_le32((uint8_t *)buf + offset, now_ts);
		offset += XKCP_AUTH_TS_LEN;
		memcpy(buf + offset, digest, XKCP_AUTH_TOKEN_LEN);
		offset += XKCP_AUTH_TOKEN_LEN;
	}

	if (payload && payload_len > 0) {
		memcpy(buf + offset, payload, payload_len);
		offset += payload_len;
	}

	return (int)offset;
}

static inline int xkcp_udp_encode_req(char *buf, size_t buflen,
				      uint32_t session_id,
				      const char *target_host, uint16_t target_port,
				      const char *key,
				      const char *payload, size_t payload_len)
{
	return xkcp_udp_encode_req_ex(buf, buflen, session_id, target_host,
				      target_port, key, 0, payload, payload_len);
}

/*
 * Decode and verify a client UDP tunnel request datagram from buf.
 * Returns 0 on success, or -1 on error/auth-failure/replay.
 */
static inline int xkcp_udp_decode_req_ex(const char *buf, size_t buflen,
					 uint32_t *session_id_out,
					 char *target_host_out, size_t host_out_len,
					 uint16_t *target_port_out,
					 const char *key, int allow_legacy_udp,
					 struct xkcp_replay_cache *rc,
					 uint8_t *ver_out,
					 const char **payload_out, size_t *payload_len_out)
{
	if (!buf || buflen < sizeof(struct xkcp_udp_req_hdr))
		return -1;

	const struct xkcp_udp_req_hdr *hdr = (const struct xkcp_udp_req_hdr *)buf;
	if (hdr->magic[0] != XKCP_UDP_MAGIC_0 || hdr->magic[1] != XKCP_UDP_MAGIC_1 ||
	    hdr->cmd != XKCP_UDP_CMD_REQ)
		return -1;

	if (hdr->ver == XKCP_UDP_VER_V2) {
		/* always supported */
	} else if (hdr->ver == XKCP_UDP_VER && allow_legacy_udp) {
		/* explicit legacy v1 compat */
	} else {
		return -1;
	}

	if (ver_out)
		*ver_out = hdr->ver;

	uint32_t session_id = ntohl(hdr->session_id);
	if (session_id_out)
		*session_id_out = session_id;

	size_t offset = sizeof(struct xkcp_udp_req_hdr);
	char host[XKCP_AUTH_ADDR_MAX] = {0};

	if (hdr->atype == XKCP_ATYPE_IPV4) {
		if (buflen < offset + 4) return -1;
		inet_ntop(AF_INET, buf + offset, host, sizeof(host));
		offset += 4;
	} else if (hdr->atype == XKCP_ATYPE_IPV6) {
		if (buflen < offset + 16) return -1;
		inet_ntop(AF_INET6, buf + offset, host, sizeof(host));
		offset += 16;
	} else if (hdr->atype == XKCP_ATYPE_DOMAIN) {
		if (buflen < offset + 1) return -1;
		uint8_t dlen = (uint8_t)buf[offset++];
		if (dlen == 0 || buflen < offset + dlen || dlen >= sizeof(host)) return -1;
		memcpy(host, buf + offset, dlen);
		host[dlen] = '\0';
		offset += dlen;
	} else {
		return -1;
	}

	if (buflen < offset + sizeof(uint16_t))
		return -1;

	uint16_t nport;
	memcpy(&nport, buf + offset, sizeof(nport));
	uint16_t port = ntohs(nport);
	offset += sizeof(nport);

	if (port == 0)
		return -1;

	int has_key = (key && key[0] != '\0');
	uint32_t now_sec = (uint32_t)time(NULL);

	if (hdr->ver == XKCP_UDP_VER_V2) {
		if (!has_key)
			return -1;
		if (buflen < offset + XKCP_AUTH_TS_LEN + XKCP_AUTH_NONCE_LEN + XKCP_AUTH_TOKEN_LEN)
			return -1;

		uint32_t ts_val = xkcp_udp_get_le32((const uint8_t *)(buf + offset));
		offset += XKCP_AUTH_TS_LEN;
		uint32_t nonce_val = xkcp_udp_get_le32((const uint8_t *)(buf + offset));
		offset += XKCP_AUTH_NONCE_LEN;
		const uint8_t *token = (const uint8_t *)(buf + offset);
		offset += XKCP_AUTH_TOKEN_LEN;

		const char *pld = buf + offset;
		size_t pld_len = buflen - offset;

		if (xkcp_auth_ts_valid(ts_val, now_sec) < 0)
			return -1;

		uint8_t digest[32];
		if (xkcp_auth_udp_req_digest(key, session_id, ts_val, nonce_val,
					     host, port, pld, pld_len, digest) < 0)
			return -1;
		if (xkcp_auth_ct_cmp16(digest, token) != 0)
			return -1;
		if (rc && xkcp_replay_cache_check(rc, XKCP_REPLAY_UDP_REQ, session_id,
						  ts_val, token, now_sec) < 0)
			return -1;
	} else {
		/* Legacy v1 (only reachable when allow_legacy_udp != 0):
		 * v1 carries no per-packet nonce or payload hash, so datagrams sent
		 * within the same 1-second timestamp on the same session_id share
		 * an identical HMAC token and must not be inserted into replay_cache. */
		if (has_key) {
			if (buflen < offset + XKCP_AUTH_TS_LEN + XKCP_AUTH_TOKEN_LEN)
				return -1;

			const uint8_t *ts_ptr = (const uint8_t *)(buf + offset);
			offset += XKCP_AUTH_TS_LEN;
			const uint8_t *token = (const uint8_t *)(buf + offset);
			offset += XKCP_AUTH_TOKEN_LEN;

			if (xkcp_auth_verify(key, session_id, host, port,
					     ts_ptr, token, now_sec) != 0)
				return -1;
		}
	}

	if (target_host_out && host_out_len > 0) {
		size_t hlen = strlen(host);
		if (hlen >= host_out_len) hlen = host_out_len - 1;
		memcpy(target_host_out, host, hlen);
		target_host_out[hlen] = '\0';
	}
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
				      target_port_out, key, 0, NULL, NULL,
				      payload_out, payload_len_out);
}

/*
 * Encode a server UDP response datagram into buf.
 * v2 carries ts + nonce + HMAC-SHA256 covering session_id, ts, nonce, SHA-256(payload).
 */
static inline int xkcp_udp_encode_resp_ex(char *buf, size_t buflen,
					  uint32_t session_id,
					  const char *key, int allow_legacy_udp,
					  const char *payload, size_t payload_len)
{
	if (!buf)
		return -1;
	if (!payload && payload_len > 0)
		return -1;

	int has_key = (key && key[0] != '\0');
	if (!has_key && !allow_legacy_udp)
		return -1;

	uint8_t ver = (has_key && !allow_legacy_udp) ? XKCP_UDP_VER_V2 : XKCP_UDP_VER;
	size_t hdr_len = sizeof(struct xkcp_udp_resp_hdr);
	if (ver == XKCP_UDP_VER_V2)
		hdr_len += XKCP_AUTH_TS_LEN + XKCP_AUTH_NONCE_LEN + XKCP_AUTH_TOKEN_LEN;

	if (buflen < hdr_len || payload_len > buflen - hdr_len)
		return -1;

	struct xkcp_udp_resp_hdr *hdr = (struct xkcp_udp_resp_hdr *)buf;
	hdr->magic[0] = XKCP_UDP_MAGIC_0;
	hdr->magic[1] = XKCP_UDP_MAGIC_1;
	hdr->ver = ver;
	hdr->cmd = XKCP_UDP_CMD_RESP;
	hdr->session_id = htonl(session_id);

	size_t offset = sizeof(struct xkcp_udp_resp_hdr);
	if (ver == XKCP_UDP_VER_V2) {
		uint32_t now_ts = (uint32_t)time(NULL);
		uint32_t nonce = xkcp_auth_nonce32();
		uint8_t digest[32];

		if (xkcp_auth_udp_resp_digest(key, session_id, now_ts, nonce,
					      payload, payload_len, digest) < 0)
			return -1;

		xkcp_udp_put_le32((uint8_t *)buf + offset, now_ts);
		offset += XKCP_AUTH_TS_LEN;
		xkcp_udp_put_le32((uint8_t *)buf + offset, nonce);
		offset += XKCP_AUTH_NONCE_LEN;
		memcpy(buf + offset, digest, XKCP_AUTH_TOKEN_LEN);
		offset += XKCP_AUTH_TOKEN_LEN;
	}

	if (payload && payload_len > 0) {
		memcpy(buf + offset, payload, payload_len);
		offset += payload_len;
	}

	return (int)offset;
}

static inline int xkcp_udp_encode_resp_v2(char *buf, size_t buflen,
					  uint32_t session_id,
					  const char *key,
					  const char *payload, size_t payload_len)
{
	return xkcp_udp_encode_resp_ex(buf, buflen, session_id, key, 0,
				       payload, payload_len);
}

static inline int xkcp_udp_encode_resp(char *buf, size_t buflen,
				       uint32_t session_id,
				       const char *payload, size_t payload_len)
{
	return xkcp_udp_encode_resp_ex(buf, buflen, session_id, NULL, 1,
				       payload, payload_len);
}

/*
 * Decode and verify a server UDP response datagram from buf.
 */
static inline int xkcp_udp_decode_resp_ex(const char *buf, size_t buflen,
					  uint32_t *session_id_out,
					  const char *key, int allow_legacy_udp,
					  struct xkcp_replay_cache *rc,
					  const char **payload_out, size_t *payload_len_out)
{
	if (!buf || buflen < sizeof(struct xkcp_udp_resp_hdr))
		return -1;

	const struct xkcp_udp_resp_hdr *hdr = (const struct xkcp_udp_resp_hdr *)buf;
	if (hdr->magic[0] != XKCP_UDP_MAGIC_0 || hdr->magic[1] != XKCP_UDP_MAGIC_1 ||
	    hdr->cmd != XKCP_UDP_CMD_RESP)
		return -1;

	uint32_t session_id = ntohl(hdr->session_id);
	if (session_id_out)
		*session_id_out = session_id;

	size_t offset = sizeof(struct xkcp_udp_resp_hdr);

	if (hdr->ver == XKCP_UDP_VER_V2) {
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

		const char *pld = buf + offset;
		size_t pld_len = buflen - offset;
		uint32_t now_sec = (uint32_t)time(NULL);

		if (xkcp_auth_ts_valid(ts_val, now_sec) < 0)
			return -1;

		uint8_t digest[32];
		if (xkcp_auth_udp_resp_digest(key, session_id, ts_val, nonce_val,
					      pld, pld_len, digest) < 0)
			return -1;
		if (xkcp_auth_ct_cmp16(digest, token) != 0)
			return -1;
		if (rc && xkcp_replay_cache_check(rc, XKCP_REPLAY_UDP_RESP, session_id,
						  ts_val, token, now_sec) < 0)
			return -1;
	} else if (hdr->ver == XKCP_UDP_VER && allow_legacy_udp) {
		/* explicit legacy v1 compat */
	} else {
		return -1;
	}

	if (payload_out)
		*payload_out = buf + offset;
	if (payload_len_out)
		*payload_len_out = buflen - offset;

	return 0;
}

static inline int xkcp_udp_decode_resp(const char *buf, size_t buflen,
				       uint32_t *session_id_out,
				       const char **payload_out, size_t *payload_len_out)
{
	return xkcp_udp_decode_resp_ex(buf, buflen, session_id_out, NULL, 1, NULL,
				       payload_out, payload_len_out);
}

#endif /* _XKCP_UDP_H_ */
