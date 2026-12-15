<p align="center">
  <img src="logo.png" alt="xkcptun" width="680">
</p>

# xkcptun

[English](README.md) | [中文文档](README_zh.md)

## 什么是 xkcptun？

**xkcptun** 是使用 C 和 libevent 实现的 TCP/UDP 隧道，适用于 Linux 和 OpenWrt。项目包含客户端 `xkcp_client`、服务端 `xkcp_server` 和监控工具 `xkcp_spy`。TCP 流通过 UDP 上的 KCP 传输；UDP 转发使用独立的认证数据报格式。可选的 Reed–Solomon FEC 通过增加冗余包辅助恢复丢包。

> **安全提示**：共享密钥用于连接建立和 UDP 数据报认证，**不加密传输内容**；TCP 连接建立后的数据流也不由隧道认证。敏感业务请使用 SSH、TLS 等具备认证加密的协议。xkcptun 使用自身协议，不应假设与 Go 版 kcptun 互通。

---

## 功能与限制

| 分类 | 支持情况 |
| :--- | :--- |
| TCP | 固定目标转发、SOCKS5 CONNECT、Linux 透明重定向（`redir`） |
| UDP | 固定目标转发；基于 xdns-bpf 会话映射的 Linux `redir`，不支持 SOCKS5 UDP ASSOCIATE |
| 隧道 | TCP-over-KCP、UDP 数据报转发；可选 Reed–Solomon FEC |
| 认证 | 基于共享密钥 HMAC-SHA256 的 v2 连接头、UDP 数据报认证及重放检查 |
| 配置 | TOML、多客户端隧道和命令行覆盖 |
| 监控 | 仅本机访问的监控接口、`xkcp_spy` 与 JSON 统计 |
| 服务端 TCP 出口 | 可选 SOCKS5 上游，支持配置失败后是否直连 |

本地 SOCKS5 监听器**没有认证**，请绑定本机回环地址或使用防火墙限制访问。透明代理需要另外配置重定向规则；UDP `redir` 依赖 xdns-bpf 会话映射。隧道传输使用 IPv4；动态目标可以是域名或 IPv6 地址。

默认关闭旧版无认证 TCP 兼容模式（`allow_legacy_unauth = false`）；启用会降低访问控制强度。`crypt` 是保留选项，不能启用加密；不要将其当成 Go kcptun 的加密或压缩配置。

---

## 架构

```text
应用
  | TCP / UDP
  v
xkcp_client（固定转发 / SOCKS5 TCP / 透明代理）
  | UDP：TCP 流经 KCP，UDP 数据报经 xkcptun 协议封装
  | 可选 FEC + 共享密钥认证
  v
xkcp_server
  | TCP / UDP
  v
目标服务
```

以下示例由客户端提供目标地址，服务端无需为每个目标单独配置。请用防火墙限制服务端 UDP 端口和客户端监听端口的访问。

---

## 编译指南

### 安装依赖（Debian / Ubuntu）

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config libevent-dev python3
```

默认测试套件需要 Python 3。设置 `AUTO_INSTALL_DEPS=OFF` 可防止 CMake 在配置时尝试自动安装依赖。

```bash
git clone https://github.com/liudf0716/xkcptun.git
cd xkcptun
cmake -B build -DAUTO_INSTALL_DEPS=OFF
cmake --build build -j4
ctest --test-dir build --output-on-failure
```

程序位于 `build/`。如需安装到 CMake 配置的安装前缀，可执行 `sudo cmake --install build`。

| CMake 选项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `AUTO_INSTALL_DEPS` | `ON` | 配置时尝试安装缺失的 Debian/Ubuntu 依赖 |
| `BUILD_TESTING` | `ON` | 编译并注册测试，需要 Python 3 |
| `XKCP_SANITIZE` | `OFF` | 启用 AddressSanitizer 和 UndefinedBehaviorSanitizer |

### 推荐固件：ChaWrt

希望在路由器上开箱配置 xkcptun 的用户，可考虑使用基于 OpenWrt 的 [ChaWrt 固件](https://github.com/liudf0716/chawrt)。相比在 OpenWrt 上自行安装和配置软件包，ChaWrt 的相关构建预集成了 **xkcptun、LuCI 管理界面和 xdns-bpf**，可在 LuCI「服务 → xkcptun」中管理隧道，并配合 xdns-bpf 使用透明分流。

ChaWrt 持续跟进 xkcptun 的更新。例如，2026-12-11 的 Filogic 构建包含 `1.12.587` 发布后的 `1098093d` 源码修订。**并非所有设备和固件构建都一定包含相同组件或最新版本**，请以所选固件的构建清单为准。OpenWrt 官方软件源也提供 xkcptun，版本取决于所用分支和软件源。

刷机前请确认设备型号受支持并备份配置；客户端和服务端仍需配置一致的强密钥。上方的传输安全提示同样适用于 ChaWrt。

### OpenWrt

`xkcptun` 已进入 [OpenWrt 官方 packages 软件源](https://github.com/openwrt/packages/tree/master/net/xkcptun)。若当前配置的软件源提供该包，可执行：

```sh
apk update
apk add xkcptun
```

软件包提供 `/etc/config/xkcptun` 和 `/etc/init.d/xkcptun`；默认客户端及服务端配置均处于禁用状态，需要按需配置并启用。包版本及可用性取决于 OpenWrt 版本和软件源。

---

## 快速上手：TCP 端口转发

先在**服务端主机**上启动一个临时 HTTP 服务，用于测试连通性：

```bash
python3 -m http.server 18080 --bind 127.0.0.1
```

分别在两端创建以下配置。将两处 `REPLACE_WITH_SAME_RANDOM_KEY` 替换为同一个新生成的随机密钥，将 `SERVER_PUBLIC_IPV4` 替换为客户端可访问的服务端 IPv4 地址。例如可用 `openssl rand -hex 32` 生成密钥，再通过安全渠道传递。

**服务端（`server.toml`）**：

```toml
[global]
local_port = 9089
key = "REPLACE_WITH_SAME_RANDOM_KEY"
```

**客户端（`client.toml`）**：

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

`target_addr` 在**服务端一侧**解析和连接。请分别限制配置文件权限，例如在服务端执行 `chmod 600 server.toml`，在客户端执行 `chmod 600 client.toml`。在服务端防火墙及云安全组中放行 UDP `9089`。

分别在终端运行：

```bash
# 服务端
./build/xkcp_server -c server.toml -f

# 客户端
./build/xkcp_client -c client.toml -f
curl http://127.0.0.1:8080/
```

HTTP 服务仅用于验证连通性，流量没有保密性；实际业务请使用 SSH、HTTPS 等加密应用协议。测试后关闭临时 HTTP 服务。

### 其他客户端模式

在客户端 TOML 中增加一个 SOCKS5 TCP 监听器，它会继承 `[global]` 配置：

```toml
[[tunnel]]
name = "socks"
local_interface = "127.0.0.1"
local_port = 1080
proto = "tcp"
proxy_type = "socks5"
```

固定目标 UDP 转发可使用 `proto = "udp"`、`proxy_type = "forward"`，并设置 `target_addr` 和 `target_port`。`proto = "both"` 在同一个本地端口分别建立 TCP 和 UDP 监听。SOCKS5 只实现 TCP CONNECT。

---

## 配置与运维

客户端 `[[tunnel]]` 继承 `[global]` 并可覆盖其中的设置；命令行选项会覆盖所有隧道对应的设置。客户端必须设置 `remote_addr`、`remote_port`，两端必须使用相同的强 `key`。不要在生产环境使用内置默认密钥。

| 选项 | 说明 |
| :--- | :--- |
| `local_interface`、`local_port` | 本地监听地址或网卡、监听端口 |
| `remote_addr`、`remote_port` | 客户端连接的 xkcp 服务端地址和 UDP 端口 |
| `target_addr`、`target_port` | 固定转发时由服务端访问的目标 |
| `proto`、`proxy_type` | 客户端协议（`tcp`、`udp`、`both`）与模式（`forward`、`socks5`、`redir`） |
| `mode` | `fast3`、`fast2`、`fast`、`normal` 或 `manual` |
| `fec`、`data_shard`、`parity_shard` | FEC 开关及分片数，两端应保持一致 |
| `mtu`、`sndwnd`、`rcvwnd` | KCP 包大小、发送和接收窗口 |
| `keepalive`、`conn_timeout` | 保活间隔和连接超时，单位为秒 |
| `mon_port` | 本机回环 TCP 监控端口；未设置或非正数时客户端默认 9086、服务端默认 9087 |
| `egress_proxy`、`egress_fallback_direct` | 服务端 TCP SOCKS5 上游及失败后是否直连；默认允许回退直连 |

FEC 默认启用，数据分片为 10、校验分片为 3；冗余包会增加带宽消耗，应结合网络实测。如需关闭，请在**两端**均设置 `fec = false`。服务端 `egress_proxy` 仅用于 TCP，不作用于 UDP；不允许直连时应设置 `egress_fallback_direct = false`。本 README 配置中的密钥均为占位符，切勿直接用于部署。

```bash
./build/xkcp_client --help        # 查看命令行选项
./build/xkcp_spy -c list         # 客户端隧道（127.0.0.1:9086）
./build/xkcp_spy -s status       # 服务端会话（127.0.0.1:9087）
./build/xkcp_spy -c -j           # JSON 格式客户端统计
./build/xkcp_spy -p 9090 json   # 指定本机监控端口
```

监控接口没有认证，仅监听回环地址，请勿将其暴露到公网。请同步客户端与服务端系统时间：v2 认证会拒绝超出 600 秒窗口的时间戳。

## 常见问题

* **无法连接**：检查服务端 UDP 端口、云防火墙、客户端地址、两端密钥及 FEC 配置和系统时间。
* **目标不可达**：`target_addr = "127.0.0.1"` 指服务端本机而非客户端；检查服务端上的目标服务。
* **监控不可用**：检查监控端口冲突；监控监听回环地址，与 UDP 隧道端口不同。
* **效果不明显**：性能受丢包、延迟、CPU、带宽、MTU 和 KCP/FEC 参数影响，FEC 可能增加流量。

## 开源许可证

[GNU General Public License v3.0 或更高版本](LICENSE)。
