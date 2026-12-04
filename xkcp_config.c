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
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <strings.h>
#include <syslog.h>

#include "xkcp_config.h"
#include "toml.h"
#include "debug.h"

static struct xkcp_config config;

struct xkcp_config *xkcp_get_config(void)
{
	return &config;
}

struct xkcp_param *xkcp_get_param(void)
{
	return &config.param;
}

void xkcp_param_init(struct xkcp_param *param)
{
	memset(param, 0, sizeof(struct xkcp_param));
	param->name = NULL;
	param->local_interface = strdup("");
	param->local_port = 0;
	param->remote_addr = strdup("");
	param->remote_port = 0;
	param->target_addr = NULL;
	param->target_port = 0;
	param->dynamic_target = 0;
	param->proto = strdup("tcp");
	param->proxy_type = NULL;
	param->egress_proxy = NULL;
	param->egress_fallback_direct = 1;
	param->key = strdup("it's a secret");
	param->crypt = strdup("none");
	param->mode = strdup("fast3");
	param->conn = 1;
	param->auto_expire = 0;
	param->scavenge_ttl = 120;
	param->mtu = 1350;
	if (config.is_server) {
		param->local_port = 9089;
		param->sndwnd = 4096;
		param->rcvwnd = 1024;
	} else {
		param->sndwnd = 1024;
		param->rcvwnd = 4096;
	}
	param->data_shard = 10;
	param->parity_shard = 3;
	param->dscp = 0;
	param->nocomp = 0;
	param->ack_nodelay = 0;
	param->nodelay = 1;
	param->interval = 10;
	param->resend = 2;
	param->nc = 1;
	param->loss_ctrl = 0;
	param->pacing = 0;
	param->fastlimit = 5;
	param->dead_link = 50;
	param->fec = 1;
	param->sock_buf = 16777216;
	param->keepalive = 10;
	param->conn_timeout = 60;
	param->allow_legacy_unauth = 0;
}

void xkcp_param_clone(struct xkcp_param *dst, const struct xkcp_param *src)
{
	if (!dst || !src) return;
	memcpy(dst, src, sizeof(struct xkcp_param));
	dst->name = src->name ? strdup(src->name) : NULL;
	dst->local_interface = src->local_interface ? strdup(src->local_interface) : NULL;
	dst->remote_addr = src->remote_addr ? strdup(src->remote_addr) : NULL;
	dst->target_addr = src->target_addr ? strdup(src->target_addr) : NULL;
	dst->proto = src->proto ? strdup(src->proto) : NULL;
	dst->proxy_type = src->proxy_type ? strdup(src->proxy_type) : NULL;
	dst->egress_proxy = src->egress_proxy ? strdup(src->egress_proxy) : NULL;
	dst->key = src->key ? strdup(src->key) : NULL;
	dst->crypt = src->crypt ? strdup(src->crypt) : NULL;
	dst->mode = src->mode ? strdup(src->mode) : NULL;
}

void xkcp_param_free(struct xkcp_param *param)
{
	if (!param) return;
	if (param->name) { free(param->name); param->name = NULL; }
	if (param->local_interface) { free(param->local_interface); param->local_interface = NULL; }
	if (param->remote_addr) { free(param->remote_addr); param->remote_addr = NULL; }
	if (param->target_addr) { free(param->target_addr); param->target_addr = NULL; }
	if (param->proto) { free(param->proto); param->proto = NULL; }
	if (param->proxy_type) { free(param->proxy_type); param->proxy_type = NULL; }
	if (param->egress_proxy) { free(param->egress_proxy); param->egress_proxy = NULL; }
	if (param->key) { free(param->key); param->key = NULL; }
	if (param->crypt) { free(param->crypt); param->crypt = NULL; }
	if (param->mode) { free(param->mode); param->mode = NULL; }
}

void config_init(void)
{
	int (*saved_loop)(void) = config.main_loop;
	int saved_server = config.is_server;
	xkcp_free_config();
	memset(&config, 0, sizeof(struct xkcp_config));
	config.daemon = 1;
	config.is_server = saved_server;
	config.syslog = 0;
	config.mon_port = 0;
	config.num_tunnels = 0;
	config.tunnels = NULL;
	config.main_loop = saved_loop;

	xkcp_param_init(&config.param);
}

void xkcp_apply_mode_param(struct xkcp_param *param)
{
	if (!param || !param->mode)
		return;

	if (!strcasecmp(param->mode, "fast3")) {
		param->nodelay = 1; param->interval = 10; param->resend = 2; param->nc = 1;
	} else if (!strcasecmp(param->mode, "fast2")) {
		param->nodelay = 1; param->interval = 10; param->resend = 2; param->nc = 0;
	} else if (!strcasecmp(param->mode, "fast")) {
		param->nodelay = 0; param->interval = 20; param->resend = 2; param->nc = 0;
	} else if (!strcasecmp(param->mode, "normal")) {
		param->nodelay = 0; param->interval = 30; param->resend = 2; param->nc = 0;
	} else if (!strcasecmp(param->mode, "manual")) {
		/* user-specified custom knobs, do not override */
	} else {
		debug(LOG_ERR, "unknown mode [%s], ignored (valid: fast3/fast2/fast/normal/manual)",
			  param->mode);
	}
}

void xkcp_apply_mode(void)
{
	if (config.num_tunnels > 0 && config.tunnels) {
		for (int i = 0; i < config.num_tunnels; i++) {
			xkcp_apply_mode_param(&config.tunnels[i]);
		}
	} else {
		xkcp_apply_mode_param(&config.param);
	}
}

static void parse_string_opt(toml_table_t *tab, const char *key1, const char *key2, char **dst)
{
	toml_datum_t d = toml_string_in(tab, key1);
	if (!d.ok && key2) d = toml_string_in(tab, key2);
	if (d.ok) {
		if (*dst) free(*dst);
		*dst = d.u.s;
	}
}

static void parse_int_opt(toml_table_t *tab, const char *key1, const char *key2, int *dst)
{
	toml_datum_t d = toml_int_in(tab, key1);
	if (!d.ok && key2) d = toml_int_in(tab, key2);
	if (d.ok) {
		*dst = (int)d.u.i;
		return;
	}
	/* Also check bool in case user used true/false for 1/0 */
	d = toml_bool_in(tab, key1);
	if (!d.ok && key2) d = toml_bool_in(tab, key2);
	if (d.ok) {
		*dst = d.u.b ? 1 : 0;
	}
}

static int table_has_int_or_bool(toml_table_t *tab, const char *key1, const char *key2)
{
	if (!tab) return 0;
	if (toml_int_in(tab, key1).ok || toml_bool_in(tab, key1).ok)
		return 1;
	if (key2 && (toml_int_in(tab, key2).ok || toml_bool_in(tab, key2).ok))
		return 1;
	return 0;
}

static void parse_tunnel_table(toml_table_t *tab, struct xkcp_param *param,
			       int infer_defaults, int has_global_dt)
{
	if (!tab || !param) return;

	parse_string_opt(tab, "name", NULL, &param->name);
	parse_string_opt(tab, "local_addr", "localaddr", &param->local_interface);
	parse_string_opt(tab, "local_address", "localaddress", &param->local_interface);
	parse_string_opt(tab, "local_interface", "localinterface", &param->local_interface);
	parse_int_opt(tab, "local_port", "localport", &param->local_port);
	parse_string_opt(tab, "remote_addr", "remoteaddr", &param->remote_addr);
	parse_int_opt(tab, "remote_port", "remoteport", &param->remote_port);

	/* Dynamic destination options (alias parsed first so canonical key wins within same table,
	 * while either key in a child [[tunnel]] overrides an inherited [global] value) */
	parse_string_opt(tab, "target_host", "targethost", &param->target_addr);
	parse_string_opt(tab, "target_addr", "targetaddr", &param->target_addr);
	parse_int_opt(tab, "target_port", "targetport", &param->target_port);
	{
		/* dynamic_target defaults to on whenever a target port is set,
		 * unless the operator explicitly configured it in this table or [global]. */
		if (table_has_int_or_bool(tab, "dynamic_target", "dynamictarget")) {
			parse_int_opt(tab, "dynamic_target", "dynamictarget", &param->dynamic_target);
		} else if (infer_defaults && !has_global_dt) {
			param->dynamic_target = param->target_port > 0 ? 1 : 0;
		}
	}

	/* target-only tunnels target the server's own loopback (classic usage) */
	if (infer_defaults && !param->target_addr && param->target_port > 0)
		param->target_addr = strdup("127.0.0.1");

	parse_string_opt(tab, "proto", "protocol", &param->proto);
	parse_string_opt(tab, "proxy_type", "proxytype", &param->proxy_type);

	if (infer_defaults) {
		/* UDP supports 'forward' (fixed target) and 'redir' (xdns-bpf dynamic target).
		 * 'both' / 'tcp+udp' / 'all' spawns both TCP and UDP on the same local_port. */
		if (param->proto &&
		    (!strcasecmp(param->proto, "both") ||
		     !strcasecmp(param->proto, "tcp+udp") ||
		     !strcasecmp(param->proto, "all"))) {
			if (!param->proxy_type) {
				param->proxy_type = strdup(param->target_port > 0 ? "forward" : "redir");
			}
			if (param->proxy_type && !strcasecmp(param->proxy_type, "redir")) {
				param->dynamic_target = 1;
			}
		} else if (param->proto && !strcasecmp(param->proto, "udp")) {
			if (param->proxy_type && !strcasecmp(param->proxy_type, "redir")) {
				param->dynamic_target = 1;
			} else if (param->proxy_type && strcasecmp(param->proxy_type, "forward") != 0) {
				debug(LOG_WARNING, "[%s] UDP only supports 'forward' or 'redir' proxy mode; correcting proxy_type from [%s] to 'forward'",
				      param->name ? param->name : "tunnel", param->proxy_type);
				free(param->proxy_type);
				param->proxy_type = strdup("forward");
			} else if (!param->proxy_type) {
				param->proxy_type = strdup("forward");
			}
		} else if (param->proxy_type &&
		    (!strcasecmp(param->proxy_type, "socks5") ||
		     !strcasecmp(param->proxy_type, "redir"))) {
			param->dynamic_target = 1;
		} else if (!param->proxy_type) {
			if (param->target_port > 0) {
				param->proxy_type = strdup("forward");
			} else {
				param->proxy_type = strdup("redir");
				param->dynamic_target = 1;
			}
		}
	}

	parse_string_opt(tab, "socks5_proxy", "socks5proxy", &param->egress_proxy);
	parse_string_opt(tab, "egress_proxy", "egressproxy", &param->egress_proxy);
	parse_int_opt(tab, "egress_fallback_direct", "egressfallbackdirect", &param->egress_fallback_direct);

	parse_string_opt(tab, "key", NULL, &param->key);
	parse_string_opt(tab, "crypt", NULL, &param->crypt);
	parse_string_opt(tab, "mode", NULL, &param->mode);

	parse_int_opt(tab, "conn", NULL, &param->conn);
	parse_int_opt(tab, "auto_expire", "autoexpire", &param->auto_expire);
	parse_int_opt(tab, "scavenge_ttl", "scavengettl", &param->scavenge_ttl);
	parse_int_opt(tab, "mtu", NULL, &param->mtu);
	parse_int_opt(tab, "sndwnd", NULL, &param->sndwnd);
	parse_int_opt(tab, "rcvwnd", NULL, &param->rcvwnd);
	parse_int_opt(tab, "data_shard", "datashard", &param->data_shard);
	parse_int_opt(tab, "parity_shard", "parityshard", &param->parity_shard);
	parse_int_opt(tab, "dscp", NULL, &param->dscp);
	parse_int_opt(tab, "nocomp", NULL, &param->nocomp);
	parse_int_opt(tab, "ack_nodelay", "acknodelay", &param->ack_nodelay);
	parse_int_opt(tab, "nodelay", NULL, &param->nodelay);
	parse_int_opt(tab, "interval", NULL, &param->interval);
	parse_int_opt(tab, "resend", NULL, &param->resend);
	parse_int_opt(tab, "nc", NULL, &param->nc);
	parse_int_opt(tab, "loss_ctrl", "lossctrl", &param->loss_ctrl);
	parse_int_opt(tab, "pacing", NULL, &param->pacing);
	parse_int_opt(tab, "fastlimit", NULL, &param->fastlimit);
	parse_int_opt(tab, "dead_link", "deadlink", &param->dead_link);
	parse_int_opt(tab, "fec", NULL, &param->fec);
	parse_int_opt(tab, "sock_buf", "sockbuf", &param->sock_buf);
	parse_int_opt(tab, "keepalive", NULL, &param->keepalive);
	parse_int_opt(tab, "conn_timeout", "conntimeout", &param->conn_timeout);
	parse_int_opt(tab, "allow_legacy_unauth", "allowlegacyunauth", &param->allow_legacy_unauth);

	xkcp_apply_mode_param(param);
}

int xkcp_parse_param(const char *filename)
{
	if (!filename) return 1;

	FILE *fp = fopen(filename, "r");
	if (!fp) {
		debug(LOG_ERR, "Open config file [%s] failed: %s", filename, strerror(errno));
		return 1;
	}

	char errbuf[256] = {0};
	toml_table_t *root = toml_parse_file(fp, errbuf, sizeof(errbuf));
	fclose(fp);

	if (!root) {
		debug(LOG_ERR, "TOML parse [%s] error: %s", filename, errbuf);
		return 1;
	}

	/* 1. Parse [global] section if present: parses daemon/syslog/mon_port + common KCP/server parameters */
	toml_table_t *global_tab = toml_table_in(root, "global");
	int has_global_dt = 0;
	if (global_tab) {
		parse_int_opt(global_tab, "syslog", NULL, &config.syslog);
		parse_int_opt(global_tab, "mon_port", "monport", &config.mon_port);
		int dbglvl = -1;
		parse_int_opt(global_tab, "debug", NULL, &dbglvl);
		if (dbglvl >= 0) debugconf.debuglevel = dbglvl;

		has_global_dt = table_has_int_or_bool(global_tab, "dynamic_target", "dynamictarget");

		/* Also populate default config.param from [global] without inferring proxy_type */
		parse_tunnel_table(global_tab, &config.param, 0, 0);
	}

	/* 2. Check for [[tunnel]] or [[client]] or [[server]] array of tables */
	toml_array_t *tunnels_arr = toml_array_in(root, "tunnel");
	if (!tunnels_arr) tunnels_arr = toml_array_in(root, "tunnels");
	if (!tunnels_arr) tunnels_arr = toml_array_in(root, config.is_server ? "server" : "client");

	if (tunnels_arr && toml_array_nelem(tunnels_arr) > 0) {
		int n = toml_array_nelem(tunnels_arr);
		config.num_tunnels = n;
		config.tunnels = calloc(n, sizeof(struct xkcp_param));
		if (!config.tunnels) {
			debug(LOG_ERR, "Memory allocation failed for %d tunnels", n);
			toml_free(root);
			return 1;
		}
		for (int i = 0; i < n; i++) {
			/* Clone settings from [global] template */
			xkcp_param_clone(&config.tunnels[i], &config.param);
			toml_table_t *tt = toml_table_at(tunnels_arr, i);
			parse_tunnel_table(tt, &config.tunnels[i], 1, has_global_dt);
			if (!config.tunnels[i].name) {
				char auto_name[32];
				snprintf(auto_name, sizeof(auto_name), "tunnel_%d", i + 1);
				config.tunnels[i].name = strdup(auto_name);
			}
		}
	} else {
		/* 3. Fallback: Parse root table directly as single-tunnel configuration */
		parse_tunnel_table(root, &config.param, 1, has_global_dt);
		if (!config.param.name)
			config.param.name = strdup("default");
		config.num_tunnels = 1;
		config.tunnels = NULL;
	}

	toml_free(root);
	return 0;
}

void xkcp_warn_default_key(const char *tunnel_name, const char *key)
{
	if (key && strcmp(key, "it's a secret") == 0) {
		debug(LOG_WARNING,
		      "[%s] Using default shared key \"it's a secret\" — "
		      "change 'key' in production so MACs cannot be forged across deployments",
		      tunnel_name ? tunnel_name : "default");
	}
}

void xkcp_free_config(void)
{
	if (config.config_file) {
		free(config.config_file);
		config.config_file = NULL;
	}
	if (config.tunnels) {
		for (int i = 0; i < config.num_tunnels; i++) {
			xkcp_param_free(&config.tunnels[i]);
		}
		free(config.tunnels);
		config.tunnels = NULL;
	}
	xkcp_param_free(&config.param);
	config.num_tunnels = 0;
}
