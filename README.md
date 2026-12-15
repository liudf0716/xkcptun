<p align="center">
  <img src="logo.png" alt="xkcptun" width="680">
</p>

# xkcptun

[English](README.md) | [中文文档](README_zh.md)

## What is xkcptun?

**xkcptun** is a C implementation of a TCP/UDP tunnel for Linux and OpenWrt, built with libevent. It provides the `xkcp_client` and `xkcp_server` executables and the `xkcp_spy` monitoring tool. TCP streams use KCP over UDP; UDP forwarding uses a separate authenticated datagram format. Optional Reed–Solomon FEC adds redundant packets to help recover losses.

> **Security:** the shared key authenticates connection setup and UDP datagrams; it does **not** encrypt traffic. TCP stream payloads are not authenticated by the tunnel after connection setup. Use SSH, TLS, or another authenticated encryption layer for sensitive traffic. The protocol is specific to xkcptun; do not assume interoperability with Go kcptun.

---

## Features and limits

| Category | Support |
| :--- | :--- |
| TCP | Fixed-target forwarding, SOCKS5 CONNECT, and Linux transparent redirect (`redir`) |
| UDP | Fixed-target forwarding and Linux `redir` with xdns-bpf session lookup; not SOCKS5 UDP ASSOCIATE |
| Tunnel | TCP-over-KCP and UDP datagram forwarding; optional Reed–Solomon FEC |
| Authentication | Shared-key HMAC-SHA256-based v2 connection headers and authenticated UDP datagrams; replay checks |
| Configuration | TOML, multiple client tunnels, command-line overrides |
| Monitoring | Loopback-only monitor, `xkcp_spy` and JSON statistics |
| Server TCP egress | Optional SOCKS5 upstream and configurable direct fallback |

The local SOCKS5 listener has **no authentication**: bind it to loopback or restrict access with a firewall. Transparent proxying requires external redirect rules; UDP `redir` specifically requires the xdns-bpf session map. The tunnel transport uses IPv4, even though a dynamic target may be specified as a domain or IPv6 address.

Legacy unauthenticated TCP compatibility is disabled by default (`allow_legacy_unauth = false`). Enabling it weakens access control. The `crypt` option is reserved and does not enable encryption; do not rely on kcptun-compatible compression or encryption settings.

---

## Architecture

```text
Application
   | TCP / UDP
   v
xkcp_client (forward / SOCKS5 TCP / redir)
   | UDP: TCP streams via KCP; UDP datagrams via xkcptun framing
   | optional FEC + shared-key authentication
   v
xkcp_server
   | TCP / UDP
   v
Target service
```

The client supplies the target for these examples, so the server needs no per-target configuration. Protect the server UDP port and the client listeners with appropriate firewall rules.

---

## Build

### Dependencies (Debian / Ubuntu)

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config libevent-dev python3
```

Python 3 is required for the default test suite. Configure with `AUTO_INSTALL_DEPS=OFF` to prevent CMake from attempting to install packages automatically.

```bash
git clone https://github.com/liudf0716/xkcptun.git
cd xkcptun
cmake -B build -DAUTO_INSTALL_DEPS=OFF
cmake --build build -j4
ctest --test-dir build --output-on-failure
```

Executables are in `build/`. To install them under the configured CMake prefix, use `sudo cmake --install build`.

| CMake option | Default | Description |
| :--- | :--- | :--- |
| `AUTO_INSTALL_DEPS` | `ON` | Attempt to install missing Debian/Ubuntu dependencies during configuration |
| `BUILD_TESTING` | `ON` | Build and register tests; requires Python 3 |
| `XKCP_SANITIZE` | `OFF` | Enable AddressSanitizer and UndefinedBehaviorSanitizer |

### Recommended firmware: ChaWrt

For a more integrated router setup, consider [ChaWrt](https://github.com/liudf0716/chawrt), an OpenWrt-based firmware. Compared with installing and configuring packages yourself on OpenWrt, relevant ChaWrt builds include **xkcptun, its LuCI interface, and xdns-bpf**. Manage tunnels under LuCI's Services → xkcptun and use xdns-bpf for transparent routing.

ChaWrt tracks xkcptun updates. For example, the 2026-12-11 Filogic build includes source revision `1098093d`, which follows the `1.12.587` release. **Components and versions vary by device and build**; check the firmware manifest. OpenWrt's official feed also provides xkcptun, with versions depending on the branch and repository.

Before flashing, check device support and back up your configuration. Both tunnel ends still need matching strong keys, and the security warning above also applies to ChaWrt.

### OpenWrt

`xkcptun` is in the [official OpenWrt packages feed](https://github.com/openwrt/packages/tree/master/net/xkcptun). Where the package is available in your configured repository:

```sh
apk update
apk add xkcptun
```

The package provides `/etc/config/xkcptun` and `/etc/init.d/xkcptun`; client and server sections are disabled in the default configuration. Configure and enable the desired sections before starting the service. Package versions and availability depend on the OpenWrt release and feed.

---

## Quick start: TCP forwarding

For a simple connectivity test, run a temporary HTTP service **on the server host**:

```bash
python3 -m http.server 18080 --bind 127.0.0.1
```

Use the following configurations on their respective hosts. Replace `REPLACE_WITH_SAME_RANDOM_KEY` on both sides with the same newly generated secret, and replace `SERVER_PUBLIC_IPV4` with the server's reachable IPv4 address. For example, generate a secret with `openssl rand -hex 32` and transfer it securely.

**Server (`server.toml`):**

```toml
[global]
local_port = 9089
key = "REPLACE_WITH_SAME_RANDOM_KEY"
```

**Client (`client.toml`):**

```toml
[global]
remote_addr = "SERVER_PUBLIC_IPV4"
remote_port = 9089
key = "REPLACE_WITH_SAME_RANDOM_KEY"

[[tunnel]]
name = "web_test"
local_interface = "127.0.0.1"
local_port = 8080
proto = "tcp"
proxy_type = "forward"
target_addr = "127.0.0.1"
target_port = 18080
```

`target_addr` is resolved **on the server side**. Restrict each configuration file, e.g. `chmod 600 server.toml` on the server and `chmod 600 client.toml` on the client. Allow UDP port `9089` through the server firewall and any cloud security group.

Run in separate terminals:

```bash
# On the server
./build/xkcp_server -c server.toml -f

# On the client
./build/xkcp_client -c client.toml -f
curl http://127.0.0.1:8080/
```

The HTTP service is only a connectivity example; its traffic is not confidential. For real deployments use an encrypted application protocol such as SSH or HTTPS. Stop the test HTTP service when finished.

### Other client modes

Add a SOCKS5 TCP listener to the client TOML; it inherits `[global]`:

```toml
[[tunnel]]
name = "socks"
local_interface = "127.0.0.1"
local_port = 1080
proto = "tcp"
proxy_type = "socks5"
```

For fixed-target UDP forwarding, use `proto = "udp"` and `proxy_type = "forward"` with `target_addr` and `target_port`. `proto = "both"` creates TCP and UDP listeners on the same local port. SOCKS5 only implements TCP CONNECT.

---

## Configuration and operations

Client `[[tunnel]]` sections inherit `[global]` settings and can override them; command-line options override the corresponding settings for all tunnels. Always set `remote_addr` and `remote_port` on the client and a strong matching `key` on both sides. Do not use the built-in default key in production.

| Option | Meaning |
| :--- | :--- |
| `local_interface`, `local_port` | Local listen address/interface and port |
| `remote_addr`, `remote_port` | Client's xkcp server address and UDP port |
| `target_addr`, `target_port` | Target reached from the server for fixed forwarding |
| `proto`, `proxy_type` | Client protocol (`tcp`, `udp`, `both`) and mode (`forward`, `socks5`, `redir`) |
| `mode` | `fast3`, `fast2`, `fast`, `normal`, or `manual` |
| `fec`, `data_shard`, `parity_shard` | FEC enable and shard counts; use matching settings on both ends |
| `mtu`, `sndwnd`, `rcvwnd` | KCP packet size and send/receive windows |
| `keepalive`, `conn_timeout` | Keepalive interval and connection timeout in seconds |
| `mon_port` | Loopback TCP monitor port; defaults to 9086 client / 9087 server when unset or nonpositive |
| `egress_proxy`, `egress_fallback_direct` | Server-side TCP SOCKS5 upstream and direct fallback; fallback defaults to enabled |

FEC defaults to enabled with 10 data and 3 parity shards. FEC costs additional bandwidth; test its effects on your network. To disable it, set `fec = false` on **both** endpoints. A server-side `egress_proxy` applies to TCP connections, not UDP; set `egress_fallback_direct = false` if direct egress is not acceptable. The configuration examples in this README use placeholder keys; never deploy sample credentials.

```bash
./build/xkcp_client --help        # CLI options
./build/xkcp_spy -c list         # Client tunnels (127.0.0.1:9086)
./build/xkcp_spy -s status       # Server sessions (127.0.0.1:9087)
./build/xkcp_spy -c -j           # Client statistics as JSON
./build/xkcp_spy -p 9090 json   # A custom local monitor port
```

The monitor has no authentication and listens on loopback only. Keep it private. Synchronize client and server clocks: v2 authentication rejects timestamps outside its 600-second window.

## Troubleshooting

* **Cannot connect:** check the server's UDP port, cloud firewall, client address, matching key and FEC settings, and system clocks.
* **Target unreachable:** `target_addr = "127.0.0.1"` means loopback on the server, not the client; check the target service there.
* **Monitor unavailable:** check for a monitor-port conflict; it listens on loopback and is separate from the UDP tunnel port.
* **No speedup:** results depend on loss, latency, CPU, bandwidth, MTU and KCP/FEC settings; FEC can increase traffic.

## License

[GNU General Public License v3.0 or later](LICENSE).
