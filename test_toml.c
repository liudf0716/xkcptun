#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <time.h>

#include "xkcp_config.h"
#include "xkcp_proto.h"
#include "xkcp_auth.h"

#ifndef XKCP_SOURCE_DIR
#define XKCP_SOURCE_DIR "."
#endif

static void test_proto_handshake(void)
{
	char buf[XKCP_MAX_HDR_LEN];
	char host_out[128];
	uint16_t port_out = 0;

	/* 1. IPv4 test */
	int len = xkcp_proto_encode_header(buf, sizeof(buf), "127.0.0.1", 22);
	assert(len > 0);
	int parsed = xkcp_proto_decode_header(buf, len, host_out, sizeof(host_out), &port_out);
	assert(parsed == len);
	assert(strcmp(host_out, "127.0.0.1") == 0);
	assert(port_out == 22);

	/* 2. Domain name test */
	len = xkcp_proto_encode_header(buf, sizeof(buf), "my-server.local", 8080);
	assert(len > 0);
	parsed = xkcp_proto_decode_header(buf, len, host_out, sizeof(host_out), &port_out);
	assert(parsed == len);
	assert(strcmp(host_out, "my-server.local") == 0);
	assert(port_out == 8080);

	/* 3. Non-proto raw data test */
	const char *raw_data = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
	parsed = xkcp_proto_decode_header(raw_data, strlen(raw_data), host_out, sizeof(host_out), &port_out);
	assert(parsed == 0); /* returns 0 for non-handshake data */

	printf("test_proto_handshake PASSED!\n");
}

static void test_auth_roundtrip(void)
{
	char buf[XKCP_MAX_HDR_LEN];
	char host_out[128];
	uint16_t port_out = 0;
	uint8_t ver = 0;
	const uint8_t *ts = NULL;
	const uint8_t *token = NULL;
	uint32_t now = (uint32_t)time(NULL);

	/* v2 header round-trip: encode -> decode -> verify */
	int len = xkcp_auth_encode_header(buf, sizeof(buf), "127.0.0.1", 22,
					   "secret-key", 12345, now);
	assert(len > 0);
	int parsed = xkcp_proto_decode_header_ex(buf, len, host_out, sizeof(host_out),
						 &port_out, &ver, &ts, &token);
	assert(parsed == len);
	assert(ver == XKCP_PROTO_VER_2);
	assert(strcmp(host_out, "127.0.0.1") == 0 && port_out == 22);
	assert(ts != NULL && token != NULL);
	assert(xkcp_auth_verify("secret-key", 12345, host_out, port_out, ts, token, now) == 0);

	/* negative cases */
	assert(xkcp_auth_verify("wrong-key", 12345, host_out, port_out, ts, token, now) < 0);
	assert(xkcp_auth_verify("secret-key", 999, host_out, port_out, ts, token, now) < 0);
	assert(xkcp_auth_verify("secret-key", 12345, "10.0.0.1", port_out, ts, token, now) < 0);
	assert(xkcp_auth_verify("secret-key", 12345, host_out, 23, ts, token, now) < 0);
	assert(xkcp_auth_verify("secret-key", 12345, host_out, port_out, ts, token,
				now + XKCP_AUTH_WINDOW_SEC + 10) < 0);

	/* domain target + verify */
	len = xkcp_auth_encode_header(buf, sizeof(buf), "example.test", 443, "k", 7, now);
	assert(len > 0);
	parsed = xkcp_proto_decode_header_ex(buf, len, host_out, sizeof(host_out),
					     &port_out, &ver, &ts, &token);
	assert(parsed == len && ver == XKCP_PROTO_VER_2);
	assert(strcmp(host_out, "example.test") == 0 && port_out == 443);
	assert(xkcp_auth_verify("k", 7, host_out, port_out, ts, token, now) == 0);

	/* legacy v1 header still decodes, without auth fields */
	len = xkcp_proto_encode_header(buf, sizeof(buf), "10.1.2.3", 99);
	assert(len > 0);
	parsed = xkcp_proto_decode_header_ex(buf, len, host_out, sizeof(host_out),
					     &port_out, &ver, &ts, &token);
	assert(parsed == len && ver == XKCP_PROTO_VER_1 && ts == NULL && token == NULL);

	/* buffer too small for domain: decode must fail safely with -1 */
	len = xkcp_proto_encode_header(buf, sizeof(buf), "very-long-domain-name.test", 80);
	assert(len > 0);
	char small_host[8];
	assert(xkcp_proto_decode_header_ex(buf, len, small_host, sizeof(small_host),
					   &port_out, &ver, &ts, &token) < 0);

	printf("test_auth_roundtrip PASSED!\n");
}

#include "xkcp_udp.h"

static void test_direct_udp(void)
{
	char buf[512];
	const char *key = "secret-test-key-123";
	const char *payload = "DNS_QUERY_PAYLOAD_HERE";
	size_t payload_len = strlen(payload);

	/* 1. Request with IPv4 target */
	int enc_len = xkcp_udp_encode_req(buf, sizeof(buf), 1001, "8.8.8.8", 53, key, payload, payload_len);
	assert(enc_len > 0);

	uint32_t session_id_out = 0;
	char host_out[128] = {0};
	uint16_t port_out = 0;
	const char *dec_payload = NULL;
	size_t dec_payload_len = 0;

	int rc = xkcp_udp_decode_req(buf, enc_len, &session_id_out, host_out, sizeof(host_out),
				     &port_out, key, &dec_payload, &dec_payload_len);
	assert(rc == 0);
	assert(session_id_out == 1001);
	assert(strcmp(host_out, "8.8.8.8") == 0);
	assert(port_out == 53);
	assert(dec_payload_len == payload_len);
	assert(memcmp(dec_payload, payload, payload_len) == 0);

	/* 2. Decode with wrong key must fail */
	assert(xkcp_udp_decode_req(buf, enc_len, &session_id_out, host_out, sizeof(host_out),
				   &port_out, "wrong-key", &dec_payload, &dec_payload_len) < 0);

	/* 3. Request with domain target */
	enc_len = xkcp_udp_encode_req(buf, sizeof(buf), 1002, "dns.google", 5353, key, payload, payload_len);
	assert(enc_len > 0);
	rc = xkcp_udp_decode_req(buf, enc_len, &session_id_out, host_out, sizeof(host_out),
				 &port_out, key, &dec_payload, &dec_payload_len);
	assert(rc == 0);
	assert(session_id_out == 1002);
	assert(strcmp(host_out, "dns.google") == 0);
	assert(port_out == 5353);

	/* 4. Response encode and decode */
	const char *resp_payload = "DNS_RESPONSE_ANSWER";
	enc_len = xkcp_udp_encode_resp(buf, sizeof(buf), 1001, key, resp_payload, strlen(resp_payload));
	assert(enc_len > 0);

	rc = xkcp_udp_decode_resp(buf, enc_len, &session_id_out, key, &dec_payload, &dec_payload_len);
	assert(rc == 0);
	assert(session_id_out == 1001);
	assert(dec_payload_len == strlen(resp_payload));
	assert(memcmp(dec_payload, resp_payload, dec_payload_len) == 0);

	printf("test_direct_udp PASSED!\n");
}

int main(void)
{
	test_proto_handshake();
	test_auth_roundtrip();
	test_direct_udp();

	const char *test_toml = "/tmp/test_xkcp.toml";
	FILE *fp = fopen(test_toml, "w");
	assert(fp != NULL);

	fprintf(fp,
		"# Global test section with common connection info\n"
		"[global]\n"
		"syslog = true\n"
		"mon_port = 9086\n"
		"debug = 7\n"
		"remote_addr = \"172.96.252.145\"\n"
		"remote_port = 9089\n"
		"mode = \"fast3\"\n"
		"mtu = 1350\n"
		"sndwnd = 2048\n"
		"rcvwnd = 2048\n"
		"fec = 1\n"
		"datashard = 10\n"
		"parityshard = 3\n"
		"pacing = 128\n"
		"\n"
		"# Simplified tunnel 1 (inherits global, only specifies local_port and target_port)\n"
		"[[tunnel]]\n"
		"name = \"ssh_dyn\"\n"
		"local_port = 2222\n"
		"target_port = 22\n"
		"\n"
		"# Simplified tunnel 2 (inherits global, specifies target_addr and target_port)\n"
		"[[tunnel]]\n"
		"name = \"web_dyn\"\n"
		"proto = \"udp\"\n"
		"local_port = 8080\n"
		"target_addr = \"192.168.1.50\"\n"
		"target_port = 80\n"
		"fastlimit = 8\n"
		"dead_link = 80\n"
	);
	fclose(fp);

	config_init();
	int rc = xkcp_parse_param(test_toml);
	assert(rc == 0);

	struct xkcp_config *cfg = xkcp_get_config();
	assert(cfg->syslog == 1);
	assert(cfg->mon_port == 9086);
	assert(cfg->num_tunnels == 2);
	assert(cfg->tunnels != NULL);

	/* Tunnel 1 check (inherited values + dynamic target) */
	struct xkcp_param *t1 = &cfg->tunnels[0];
	assert(strcmp(t1->name, "ssh_dyn") == 0);
	assert(strcmp(t1->proto, "tcp") == 0);
	assert(t1->local_port == 2222);
	assert(strcmp(t1->remote_addr, "172.96.252.145") == 0);
	assert(t1->remote_port == 9089);
	assert(t1->dynamic_target == 1);
	assert(strcmp(t1->target_addr, "127.0.0.1") == 0);
	assert(t1->target_port == 22);
	assert(t1->nodelay == 1 && t1->interval == 10 && t1->resend == 2 && t1->nc == 1); // inherited fast3 preset
	assert(t1->mtu == 1350);
	assert(t1->sndwnd == 2048);
	assert(t1->rcvwnd == 2048);
	assert(t1->fec == 1);
	assert(t1->data_shard == 10);
	assert(t1->parity_shard == 3);
	assert(t1->pacing == 128);
	assert(t1->fastlimit == 5);
	assert(t1->dead_link == 50);

	/* Tunnel 2 check */
	struct xkcp_param *t2 = &cfg->tunnels[1];
	assert(strcmp(t2->name, "web_dyn") == 0);
	assert(strcmp(t2->proto, "udp") == 0);
	assert(t2->local_port == 8080);
	assert(strcmp(t2->remote_addr, "172.96.252.145") == 0);
	assert(t2->remote_port == 9089);
	assert(t2->dynamic_target == 1);
	assert(strcmp(t2->target_addr, "192.168.1.50") == 0);
	assert(t2->target_port == 80);
	assert(t2->fec == 1);
	assert(t2->fastlimit == 8);
	assert(t2->dead_link == 80);

	xkcp_free_config();
	remove(test_toml);

	/* 5. Test Egress Proxy configuration and fallback defaults */
	const char *egress_toml = "/tmp/test_xkcp_egress.toml";
	fp = fopen(egress_toml, "w");
	assert(fp != NULL);
	fprintf(fp,
		"[global]\n"
		"local_port = 9089\n"
		"key = \"colab-key\"\n"
		"mode = \"fast3\"\n"
		"egress_proxy = \"127.0.0.1:1080\"\n"
		"egress_fallback_direct = true\n"
	);
	fclose(fp);

	config_init();
	rc = xkcp_parse_param(egress_toml);
	assert(rc == 0);
	cfg = xkcp_get_config();
	assert(cfg->param.egress_proxy != NULL);
	assert(strcmp(cfg->param.egress_proxy, "127.0.0.1:1080") == 0);
	assert(cfg->param.egress_fallback_direct == 1);

	xkcp_free_config();
	remove(egress_toml);
	printf("test_egress_proxy_config PASSED!\n");

	/* 6. Test local_addr / local_address / local_interface aliases */
	const char *addr_toml = "/tmp/test_xkcp_local_addr.toml";
	fp = fopen(addr_toml, "w");
	assert(fp != NULL);
	fprintf(fp,
		"[global]\n"
		"remote_addr = \"127.0.0.1\"\n"
		"remote_port = 9089\n"
		"[[tunnel]]\n"
		"name = \"t_addr\"\n"
		"local_addr = \"127.0.0.1\"\n"
		"local_port = 2223\n"
		"[[tunnel]]\n"
		"name = \"t_address\"\n"
		"local_address = \"127.0.0.2\"\n"
		"local_port = 2224\n"
		"[[tunnel]]\n"
		"name = \"t_iface\"\n"
		"local_interface = \"lo\"\n"
		"local_port = 2225\n"
	);
	fclose(fp);

	config_init();
	rc = xkcp_parse_param(addr_toml);
	assert(rc == 0);
	cfg = xkcp_get_config();
	assert(cfg->num_tunnels == 3);
	assert(strcmp(cfg->tunnels[0].local_interface, "127.0.0.1") == 0);
	assert(strcmp(cfg->tunnels[1].local_interface, "127.0.0.2") == 0);
	assert(strcmp(cfg->tunnels[2].local_interface, "lo") == 0);
	xkcp_free_config();
	remove(addr_toml);
	printf("test_local_address_aliases PASSED!\n");

	/* 7. Reject unknown/misspelled TOML keys (e.g. BENCHMARK.md's "losscntl") */
	{
		const char *bad_keys[] = {
			"[global]\nlosscntl = 1\n",
			"[global]\nremote_addr = \"127.0.0.1\"\n[[tunnel]]\nlocal_port = 2222\nunknown_knob = 42\n",
			"bogus_root_key = \"nope\"\n",
			"[global]\nallow_legacy_udp = 1\n",
			"[global]\nremote_addr = \"127.0.0.1\"\n[[tunnel]]\nlocal_port = 2222\nallowlegacyudp = true\n",
		};
		const char *bad_path = "/tmp/test_xkcp_bad_key.toml";
		for (size_t i = 0; i < sizeof(bad_keys) / sizeof(bad_keys[0]); i++) {
			fp = fopen(bad_path, "w");
			assert(fp != NULL);
			fputs(bad_keys[i], fp);
			fclose(fp);
			config_init();
			assert(xkcp_parse_param(bad_path) != 0);
			xkcp_free_config();
		}
		remove(bad_path);
	}
	printf("test_unknown_toml_keys PASSED!\n");

	/* 8. Validate FEC shard bounds (data_shard >= 1, parity_shard >= 0, data_shard + parity_shard <= 64) */
	{
		const char *fec_path = "/tmp/test_xkcp_fec_bounds.toml";
		const char *bad_fec[] = {
			"[global]\nfec = 1\ndata_shard = 50\nparity_shard = 20\n",
			"[global]\nfec = 1\ndata_shard = 0\nparity_shard = 3\n",
			"[global]\nfec = 1\ndata_shard = 10\nparity_shard = -1\n",
			"[global]\nremote_addr = \"127.0.0.1\"\nremote_port = 9089\n[[tunnel]]\nlocal_port = 2222\nfec = 1\ndata_shard = 64\nparity_shard = 1\n",
		};
		for (size_t i = 0; i < sizeof(bad_fec) / sizeof(bad_fec[0]); i++) {
			fp = fopen(fec_path, "w");
			assert(fp != NULL);
			fputs(bad_fec[i], fp);
			fclose(fp);
			config_init();
			assert(xkcp_parse_param(fec_path) != 0);
			xkcp_free_config();
		}

		/* Exact 64-shard boundary (32 + 32) succeeds */
		fp = fopen(fec_path, "w");
		assert(fp != NULL);
		fputs("[global]\nfec = 1\ndata_shard = 32\nparity_shard = 32\n", fp);
		fclose(fp);
		config_init();
		assert(xkcp_parse_param(fec_path) == 0);
		cfg = xkcp_get_config();
		assert(cfg->param.data_shard == 32 && cfg->param.parity_shard == 32);
		xkcp_free_config();
		remove(fec_path);
	}
	printf("test_fec_shard_bounds PASSED!\n");

	/* 9. Custom KCP timing without mode is preserved (not clobbered by fast3) + mode="manual" + bad mode reject */
	{
		const char *mode_path = "/tmp/test_xkcp_custom_mode.toml";
		fp = fopen(mode_path, "w");
		assert(fp != NULL);
		fprintf(fp,
			"[global]\n"
			"remote_addr = \"127.0.0.1\"\n"
			"remote_port = 9089\n"
			"nodelay = 0\n"
			"interval = 40\n"
			"resend = 1\n"
			"nc = 0\n"
			"[[tunnel]]\n"
			"name = \"inherit_custom\"\n"
			"local_port = 3001\n"
			"[[tunnel]]\n"
			"name = \"preset_plus_override\"\n"
			"local_port = 3002\n"
			"mode = \"fast2\"\n"
			"interval = 15\n"
			"[[tunnel]]\n"
			"name = \"explicit_manual\"\n"
			"local_port = 3003\n"
			"mode = \"manual\"\n"
			"nodelay = 1\n"
			"interval = 25\n"
			"resend = 3\n"
			"nc = 1\n"
		);
		fclose(fp);

		config_init();
		assert(xkcp_parse_param(mode_path) == 0);
		cfg = xkcp_get_config();
		assert(cfg->num_tunnels == 3);
		assert(strcmp(cfg->tunnels[0].mode, "manual") == 0);
		assert(cfg->tunnels[0].nodelay == 0 && cfg->tunnels[0].interval == 40 &&
		       cfg->tunnels[0].resend == 1 && cfg->tunnels[0].nc == 0);
		assert(strcmp(cfg->tunnels[1].mode, "fast2") == 0);
		assert(cfg->tunnels[1].nodelay == 1 && cfg->tunnels[1].interval == 15 &&
		       cfg->tunnels[1].resend == 2 && cfg->tunnels[1].nc == 0);
		assert(strcmp(cfg->tunnels[2].mode, "manual") == 0);
		assert(cfg->tunnels[2].nodelay == 1 && cfg->tunnels[2].interval == 25 &&
		       cfg->tunnels[2].resend == 3 && cfg->tunnels[2].nc == 1);
		xkcp_free_config();

		/* Invalid mode name must fail parse */
		fp = fopen(mode_path, "w");
		assert(fp != NULL);
		fputs("[global]\nmode = \"turbo_nonexistent\"\n", fp);
		fclose(fp);
		config_init();
		assert(xkcp_parse_param(mode_path) != 0);
		xkcp_free_config();
		remove(mode_path);
	}
	printf("test_custom_mode_precedence PASSED!\n");

	/* 10. Parse all 18 repository .toml configs and verify golden preset invariants */
	{
		static const struct {
			const char *rel;
			int is_server;
		} repo_tomls[] = {
			{ "client.toml", 0 },
			{ "server.toml", 1 },
			{ "benchmark_configs/01_normal/client.toml", 0 },
			{ "benchmark_configs/01_normal/server.toml", 1 },
			{ "benchmark_configs/02_fast/client.toml", 0 },
			{ "benchmark_configs/02_fast/server.toml", 1 },
			{ "benchmark_configs/03_fast2/client.toml", 0 },
			{ "benchmark_configs/03_fast2/server.toml", 1 },
			{ "benchmark_configs/04_fast3_nofec/client.toml", 0 },
			{ "benchmark_configs/04_fast3_nofec/server.toml", 1 },
			{ "benchmark_configs/05_fast3_fec10_3_golden/client.toml", 0 },
			{ "benchmark_configs/05_fast3_fec10_3_golden/server.toml", 1 },
			{ "benchmark_configs/06_fast3_fec5_2_high_loss/client.toml", 0 },
			{ "benchmark_configs/06_fast3_fec5_2_high_loss/server.toml", 1 },
			{ "benchmark_configs/07_fast3_fec10_3_wnd512/client.toml", 0 },
			{ "benchmark_configs/07_fast3_fec10_3_wnd512/server.toml", 1 },
			{ "benchmark_configs/08_fast3_fec10_3_wnd2048/client.toml", 0 },
			{ "benchmark_configs/08_fast3_fec10_3_wnd2048/server.toml", 1 },
		};
		for (size_t i = 0; i < sizeof(repo_tomls) / sizeof(repo_tomls[0]); i++) {
			char full[512];
			snprintf(full, sizeof(full), "%s/%s", XKCP_SOURCE_DIR, repo_tomls[i].rel);
			cfg = xkcp_get_config();
			cfg->is_server = repo_tomls[i].is_server;
			config_init();
			assert(xkcp_parse_param(full) == 0);
			if (strstr(repo_tomls[i].rel, "05_fast3_fec10_3_golden") != NULL) {
				struct xkcp_param *gp = cfg->tunnels ? &cfg->tunnels[0] : &cfg->param;
				assert(strcmp(gp->mode, "fast3") == 0);
				assert(gp->fec == 1);
				assert(gp->data_shard == 10);
				assert(gp->parity_shard == 3);
				assert(gp->sndwnd == 1024);
				assert(gp->rcvwnd == 1024);
				assert(gp->pacing == 128);
			}
			xkcp_free_config();
		}
		xkcp_get_config()->is_server = 0;
	}
	printf("test_all_repo_tomls PASSED!\n");

	printf("All TOML parser & Dynamic Destination unit tests PASSED successfully!\n");
	return 0;
}
