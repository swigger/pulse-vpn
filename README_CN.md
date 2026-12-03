# Pulse — 轻量级用户态 L7 代理与跨平台 TUN VPN

[English](README.md) | 简体中文

Pulse 是一套使用 Rust 编写（附带 TypeScript Cloudflare Workers 应急服务端）的低内存、高吞吐用户态 L7 代理与 VPN 系统，完整实现 [design.md](design.md) 中的协议与路由架构。适用于 **Windows / macOS / Linux 桌面端**、**ARM64 OpenWrt 路由器** 与 **VPS 服务端**。

---

## 核心特性与架构

### 1. 三种出站传输模式（支持自动健康检查与 Failover 切换）
- **Mode 1 — VPS 原生协议（`pulse-native`）**：0-RTT AEAD 加密 TCP + 单端口原生 UDP / ICMP Echo，支持 Full-Cone NAT、移动网络 NAT 漫游（`[ROAM]`）与 128 位滑动窗口防重放。
- **Mode 2 — Cloudflare 中转（`pulse-ws`）**：基于 TLS WebSocket 走 Cloudflare CDN（橙云，支持自选优选 `edge_ip` 与自定义 SNI/Host）或 Cloudflare Tunnel（`cloudflared`）：
  - TCP 每条流独立 WSS（`Cmd = 0x01`），低延迟无队头阻塞；
  - UDP 复用持久化 UoT 通道（`Cmd = 0x02`），内置三重拥塞与防卡死保护：
    - 确定性 `udp = true | false` 开关（不做黑洞探测）；
    - 协议层 QUIC 识别与入口静默丢弃（IETF QUIC v1/v2/Draft/Q050 + RFC 9287 Grease + Legacy gQUIC + Negative Flow Cache），引导浏览器自动回落 TCP；
    - 对称浅队列拥塞控制（`TCP_NODELAY`、紧 `SO_SNDBUF`、`TCP_NOTSENT_LOWAT`、75% 软水位为 DNS/心跳保留 25% 通道、满队非阻塞丢弃、断链重连自动 `SessionID` 无缝重绑 `[UOT-REBIND]`）。
- **Mode 3 — Cloudflare Workers 应急兜底（`worker/`）**：纯 TypeScript Worker，使用 WebCrypto（`HKDF-SHA256` + `AES-128-GCM`）与 `cloudflare:sockets` 提供纯 TCP 应急通道（支持直连出站或通过允许的边缘节点接力上游 SOCKS5）。

### 2. 全平台入站与 `utun#` TUN 引擎
- **跨平台统一 `utun#` TUN（默认 `utun100`）**：
  - **Windows**：直接 FFI 加载 `wintun.dll`（零额外 crate），确定性网卡 GUID、`IP_UNICAST_IF` 防环路、`netsh ... store=active` 临时路由；原生支持 **全机接管** 与 **零侵入纯热点共享模式**（不修改主电脑 DNS 与默认出口）；
  - **macOS**：原生 `com.apple.net.utun_control` 套接字、4 字节 BSD PI 头封装、`IP_BOUND_IF` 防环路、冲突时自动分配下一个可用 `utun#`；
  - **Linux 桌面与 ARM64 OpenWrt 路由器**：`/dev/net/tun`、`SO_MARK` 策略路由（自动兼容 `iproute2` 与精简 BusyBox `ip`）、自动开启 `ip_forward=1` 并放宽 `rp_filter=0`。
- **高性能用户态协议栈**：事件驱动 `smoltcp` TCP（128KB 收发缓冲、关闭 Nagle 与延迟 ACK、单调时钟、TLS SNI / HTTP Host 嗅探）、多设备热点隔离的有状态 UDP 直通表、UDP+TCP `:53` DNS 劫持、网关/DNS ICMP Ping 响应、`Ctrl+C` / `SIGTERM` 退出时 RAII 自动清理全部路由与防火墙规则。
- **单端口 Mixed 代理**：同时兼容 SOCKS4/4a、SOCKS5（`CONNECT` 与 `UDP ASSOCIATE`）、HTTP `CONNECT`、透明 HTTP `Host` 与透明 HTTPS TLS SNI。
- **Linux `TPROXY`**：支持 TCP 与 UDP（`IP_RECVORIGDSTADDR`）透明代理。

### 3. 内置 DNS、Fake-IP 与零隐式查询路由器
- 内置 `localhost` / `*.localhost` 防泄漏保护、`fixed_hosts_map` 静态映射、可自定义网段的 Fake-IP 池（默认 `198.18.0.0/16`，也可由用户自定义任意无冲突 IPv4 网段），支持 Fake-IP 反向 UDP/ICMP NAT 还原与 Cache Miss 严格拒绝（立即 TCP RST）。
- 严格类型 L7 规则路由，匹配阶段绝不触发隐式阻塞 DNS 查询。

### 4. 服务端上游分发（`pulse-server`）
- 支持 `direct`（直连 + Full-Cone NAT + 非特权 ICMP Echo）与带账号密码认证的 RFC 1928 `socks5`（`CONNECT` + `UDP ASSOCIATE`，自动替换 `0.0.0.0` `BND.ADDR`）。
- WS 入站对非授权路径/普通 HTTP 请求返回标准 404 伪装响应。

---

## 目录结构

```text
pulse/
├── crates/
│   ├── pulse-core/        # 协议编解码、HKDF/AEAD 加密、防重放、Slab 池、QUIC 识别、UoT 队列、跨平台防环路 Socket、配置校验
│   ├── pulse-server/      # VPS 服务端（Native TCP/UDP、WS + 404 伪装、UoT SessionID 重绑、Direct/SOCKS5/ICMP 上游）
│   ├── pulse-client/      # 客户端（Mixed/TPROXY/TUN、tun_driver/{windows,macos,linux}.rs、内置 DNS/Fake-IP、路由器、控制 API）
│   └── pulse-cli/         # 统一 CLI 二进制 `pulse`（run / server / check / doctor / status / keygen）
├── worker/                # Cloudflare Workers TypeScript 应急服务端
├── examples/
│   ├── pulse.toml         # 通用客户端配置参考
│   ├── server.toml        # VPS 服务端配置参考
│   └── openwrt-router.toml# ARM64 OpenWrt 路由器配置参考
└── scripts/
    └── windows-hotspot-tun.ps1 # Windows 10/11 移动热点原生绑定 `utun#` 管理员脚本
```

---

## 编译与交叉编译

需要 Rust 工具链（`cargo` / `rustc`）。Release 配置已开启 LTO 与 strip，单文件体积约 **3.8 MB ~ 4.8 MB**。

```bash
# 1. 本机 Release 编译（Windows x86_64 / macOS / Linux）
cargo build --release -p pulse-cli
# Windows 产物: target/release/pulse.exe
# macOS/Linux 产物: target/release/pulse

# 2. Linux x86_64 全静态 musl 编译（适用于 VPS / 通用 Linux）
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p pulse-cli

# 3. ARM64 Linux / OpenWrt 路由器全静态 musl 编译（约 3.8MB，零 libc 依赖）
# 需提前准备 aarch64-linux-musl 交叉 C 编译器（如 Zig cc 包装脚本）以编译 ring
rustup target add aarch64-unknown-linux-musl
CC_aarch64_unknown_linux_musl=/path/to/zig-cc-arm64-musl \
AR_aarch64_unknown_linux_musl=/path/to/zig-ar \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=/path/to/zig-cc-arm64-musl \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C link-self-contained=no" \
cargo build --release --target aarch64-unknown-linux-musl -p pulse-cli
```

---

## 快速上手

### 1. 生成预共享密钥（PSK）

```bash
pulse keygen
# 输出 32 字节 Base64 PSK，同时填入服务端 server.toml 与客户端 pulse.toml
```

### 2. 部署 VPS 服务端

1. 复制静态二进制至 `/usr/local/bin/pulse`，参考 [examples/server.toml](examples/server.toml) 编写 `/opt/pulse/server.toml`（建议权限 `chmod 600`）。
2. 校验配置并启动：
   ```bash
   pulse check -c /opt/pulse/server.toml
   pulse server -c /opt/pulse/server.toml
   ```
3. **VPS 生产优化建议**：
   - 内核开启 `tcp_bbr` + `sch_fq`，增大 `rmem_max`/`wmem_max` 至 16MB，开启 `tcp_mtu_probing=1`、`tcp_slow_start_after_idle=0`；
   - 若需要非 root ICMP 转发，设置 `net.ipv4.ping_group_range = 0 2147483647`；
   - 使用 `systemd` 托管 `pulse-server.service`（如需走 Cloudflare Tunnel 中转，同步托管 `cloudflared` 指向 `http://127.0.0.1:8443`）。

### 3. 运行客户端（Mixed 代理模式）

```bash
pulse check -c pulse.toml
pulse run -c pulse.toml
```

---

## 跨平台 TUN (`utun#`) 与 Wi-Fi 热点共享指南

Pulse 在所有平台上均默认使用 **`utun100`**（可改为任意 `utun#` 如 `utun88`），兼顾 macOS 内核限制与自动化脚本友好性。

### 1. Windows（Wintun + 移动热点共享）

#### 准备工作
从 [wintun.net](https://www.wintun.net/) 下载对应架构的 `wintun.dll`，放到与 `pulse.exe` 同目录，运行诊断确认：
```powershell
.\target\release\pulse.exe doctor
# 输出 Wintun DLL : ...\wintun.dll 即正常
```

#### 模式 A：**纯热点隔离模式（推荐用于给手机共享，完全不影响主电脑网络）**
在配置中设置 `auto_route = false`、`hotspot_share = true`，并指定主电脑物理出口网卡名（如 `outbound_interface = "Ethernet"`）：

```toml
[general]
outbound_interface = "Ethernet"

[inbounds.tun]
enable = true
interface_name = "utun100"
inet4_address = "198.18.0.1/16"   # 也可按需自定义为其他无冲突网段
mtu = 1400
auto_route = false                # 不接管本机路由与系统 DNS
hotspot_share = true              # 仅开启转发与 metric=5000 路由供热点共享
dns_hijack = ["any:53"]
icmp_echo = "fake_reply"

[dns]
enable = true
listen = "198.18.0.2:53"
mode = "fake-ip"
fake_ip_range = "198.18.0.3-198.18.255.254"
```

该模式会自动做到：
1. **主电脑零侵入**：`utun100` 使用 `InterfaceMetric = 5000`、`RouteMetric = 5000`，且**不设置 Windows 系统 DNS**（避免 Windows SMHNR 将主电脑域名解析误发到 TUN），主电脑流量与 DNS 100% 走原有物理网卡；
2. **绕过 Windows ICS 自带 DNS 代理缺陷**：Pulse 自动弹性监听热点网关 **`192.168.137.1:53`（UDP + TCP）** 并自动添加仅限 `192.168.137.0/24` 的防火墙放行规则（退出时自动清理）；手机通过 DHCP 拿到 `192.168.137.1` DNS 后直接由 Pulse 毫秒级响应，开关热点自动重绑。

以**管理员身份**运行一键脚本启动 Pulse 并通过 Windows 10/11 原生 WinRT + `icssvc` 将移动热点绑定到 `utun100`：
```powershell
# 启动 Pulse 并自动绑定移动热点到 utun100（Ctrl+C 退出时自动恢复原出口）
.\scripts\windows-hotspot-tun.ps1 -Config .\pulse.toml

# 若 pulse.exe 已在运行，仅重新绑定移动热点到 utun100：
.\scripts\windows-hotspot-tun.ps1 -BindIcsOnly -TunName utun100

# 恢复移动热点默认物理出口：
.\scripts\windows-hotspot-tun.ps1 -RestoreDefault
```

#### 模式 B：**全机 + 热点同时接管模式**
只需将配置中的 `auto_route = false` 改为 `auto_route = true`，以管理员身份运行 `pulse.exe run -c pulse.toml` 即可。Pulse 会自动安装 `0.0.0.0/1` + `128.0.0.0/1` 路由（保留 `192.168.137.0/24` 等本机直连子网）并通过 `IP_UNICAST_IF` 绑定物理网卡防止环路。

---

### 2. macOS（原生 `utun#`）

```bash
sudo ./pulse run -c pulse.toml
```
- 自动创建配置中指定的 `utun#`（若已被其他 VPN 占用，自动回退分配下一个可用 `utun#`）；
- 自动检测默认物理出口并通过 `IP_BOUND_IF` 防环路；
- 开启 `auto_route = true` 时自动添加 `0.0.0.0/1` + `128.0.0.0/1` 路由，开启 `hotspot_share = true` 时自动设置 `net.inet.ip.forwarding=1`，退出时自动恢复。

---

### 3. Linux 桌面与 ARM64 OpenWrt 路由器

1. 在 OpenWrt 上确保已安装 TUN 内核模块：
   ```bash
   opkg update && opkg install kmod-tun
   ```
2. 上传静态编译产物 `pulse-linux-arm64` 至 `/usr/bin/pulse`（`chmod +x /usr/bin/pulse`），参考 [examples/openwrt-router.toml](examples/openwrt-router.toml) 编写 `/etc/pulse/pulse.toml`。
3. 运行：
   ```bash
   /usr/bin/pulse run -c /etc/pulse/pulse.toml
   ```
- 自动创建 `utun100`，通过 `outbound_fwmark = 256` + 策略路由（`pref 990/1000/1005/1010`，无 `not fwmark` 依赖，兼容 BusyBox `ip` 与 `iproute2`）防止环路；
- `hotspot_share = true` 时自动启用 `ip_forward=1` 并将 `utun100` 的 `rp_filter` 设为 `0`，避免局域网/Wi-Fi 转发丢包；
- 收到 `Ctrl+C` 或 `SIGTERM`（如 `procd` / `systemd` 停止）时自动清理所有 `ip rule` 与 `table 100` 路由。

---

### 4. 自定义 TUN / Fake-IP 网段

Pulse 不强制锁定 `198.18.0.0/16`。若某些设备或应用对 `198.18.0.0/15` 保留段有特殊处理，只需保证 `tun.inet4_address`、`dns.listen` 与 `dns.fake_ip_range` 三者互不重叠即可（例如使用 `198.19.0.1/16` 或用户自行授权的任意 `/16` 网段）。

---

## 常用 CLI 与控制 API

### CLI 命令
```bash
pulse keygen                       # 生成 32 字节 Base64 PSK
pulse check -c pulse.toml          # 校验客户端或服务端配置（自动识别）
pulse doctor -c pulse.toml         # 诊断系统环境（TUN/Wintun/ip_forward/SO_MARK 等）
pulse status --api http://127.0.0.1:9090  # 查看运行中客户端的状态、节点与流量
pulse --json-log run -c pulse.toml # 以 JSON 格式输出日志
```

### 本地控制 API（默认 `127.0.0.1:9090`）
| 方法与路径 | 说明 |
|---|---|
| `GET /api/v1/status` | 获取当前入站模式、活跃节点、健康状态、UoT 状态与累计流量/内存指标 |
| `GET /api/v1/traffic` | WebSocket 实时每秒上下行速率推送 |
| `GET /api/v1/connections` | 列出当前所有活跃 TCP/UDP 连接及命中规则 |
| `DELETE /api/v1/connections/{id}` | 主动断开指定连接 |
| `POST /api/v1/nodes/switch` | 热切换出站节点，请求体如 `{"group": "failover", "node": "cf-vps-relay"}` |
| `POST /api/v1/reload` | 热重载配置文件中的路由与 DNS 规则 |

---

## 运行自动化测试

```bash
cargo test --workspace
```
包含核心协议/加解密/防重放/QUIC 识别/UoT 队列单元测试，以及 Native + WS UoT + 上游 SOCKS5 + TUN/DNS/多设备热点 UDP 隔离端到端集成测试。
