# Pulse 用户态 L7 代理与 VPN 系统总体架构设计文档

## 1. 设计目标与核心权衡

Pulse 旨在构建一套兼顾**现代路由器（ARM64/x86，256MB+ RAM）低内存高吞吐**与**桌面端全流量接管**的用户态 L7 代理/VPN 系统，核心架构遵循以下工程原则：

1. **传输层分离与多形态适配（规避弱网 UDP QoS 与 TCP-over-TCP 拥塞）**
   * **VPS 原生直连模式（Primary）**：TCP 流量走原生 TCP，复用操作系统内核成熟的拥塞控制与丢包恢复机制；UDP 与 ICMP Echo 走单端口纯 UDP，彻底抛弃客户端侧 SOCKS5 辅助 TCP 控制通道（`UDP ASSOCIATE`），原生支持跨网切换的 NAT 漫游。
   * **Cloudflare 中转模式（CF Relay -> VPS）**：当 VPS 直连受阻、线路不佳或需隐藏源站 IP 时，客户端通过 **TLS WebSocket（支持优选 Edge IP / 自定义 SNI & Host）**经由 **Cloudflare CDN（Orange Cloud）或 Cloudflare Tunnel（`cloudflared`）**转发至自有 VPS。TCP 流量按独立连接映射避免多路复用队头阻塞；UDP 流量（若用户开启）复用专用 **UDP-over-TCP（UoT）长连接隧道**经 VPS 出站。
   * **Cloudflare Workers 应急模式（Fallback）**：无 VPS 或 VPS 彻底宕机时的纯 TCP 兜底方案。
2. **UoT 通道双防线（QUIC 入口直丢 + 拥塞入口直丢）**
   * 在通过 TCP/WebSocket 通道转发 UDP（UoT）时，由于 TCP 队列堆积特性与 UDP 实时丢包语义根本冲突，且 UoT 通道资源宝贵：
     * **协议层 QUIC 拦截直丢**：在入口处精准识别 QUIC（含 Chrome/浏览器默认 HTTP/3）数据报并直接丢弃，不进入中转隧道，促使浏览器自动无缝回退至原生 TCP，彻底避免 `QUIC-over-UDP-over-TCP` 双重拥塞控制拖垮网速。
     * **拥塞检测与入口非阻塞直丢**：结合内核发送缓冲水位控制与用户态极浅有界队列，一旦检测到 UoT 通道拥塞，直接在入口处丢弃待发 UDP 包（双向对称保护），杜绝缓冲区膨胀（Bufferbloat）与内存 OOM。
3. **确定性 UDP 能力配置（零黑洞探测）**
   * 后端出站代理（尤其是上级 SOCKS5 Proxy）未必支持 UDP。Pulse 不依赖易误判的自动探测机制，而是由用户在配置中**显式声明是否启用 UDP（`udp = true / false`）**：
     * 配置为 `true` 时，系统默认后端代理完整支持 UDP，直接执行转发；
     * 配置为 `false` 时，客户端在入口侧即按策略拦截（默认 `drop`，可选 `direct`），避免无效 UDP 流量消耗中转隧道带宽。
4. **极简 0-RTT 私有加密与硬件加速对齐**
   * 基于预共享密钥（PSK）与 AEAD 认证加密，首包即携带目标地址与应用层载荷，无协议层额外握手 RTT。
   * **必选基准算法：`AES-128-GCM`**（现代路由器 ARMv8 Crypto / x86 AES-NI 原生加速，且为 Cloudflare Workers WebCrypto API 原生 C++ 极速路径）；可选扩展 `ChaCha20-Poly1305`。
5. **双模接入与灵活服务端出站链**
   * **客户端双模**：支持 **Proxy / Linux TPROXY**（零用户态协议栈、极低内存）与 **TUN 虚拟网卡**（支持 ICMP Echo 转发与 Wi-Fi 热点无感共享）并存或独立切换。
   * **服务端出站链**：VPS 支持直出（`direct`）与前置 **SOCKS5 Upstream Proxy**（支持认证与 `UDP ASSOCIATE` 桥接）；对于 SOCKS5 不支持的 ICMP Echo，允许绕过前置代理从服务端本地网卡旁路直出或严格丢弃。

---

## 2. 总体系统架构

```text
+---------------------------------------------------------------------------------+
|                         Client (Modern Router / Desktop)                        |
|                                                                                 |
|  +----------------------------------+   +------------------------------------+  |
|  | Inbound Mode A: Proxy / TPROXY   |   | Inbound Mode B: TUN (pulse0)       |  |
|  | - Mixed Port (HTTP/SOCKS4/5/SNI) |   | - 198.18.0.1 (Gateway)             |  |
|  | - Linux TPROXY (TCP + UDP)       |   | - 198.18.0.2 (Built-in DNS)        |  |
|  +----------------+-----------------+   | - 198.18.0.3+ (Fake-IP Pool)       |  |
|                   |                     | - smoltcp/lwIP (TCP) + Direct      |  |
|                   |                     |   Bypass (UDP/ICMP/Hotspot Share)  |  |
|                   +----------+----------+-----------------+------------------+  |
|                              v                            |                     |
|  +---------------------------------------------------------------------------+  |
|  |              L7 Router & Built-in DNS Engine (Zero-Lookup)                |  |
|  |  - Hardcoded localhost + fixed_hosts_map | Strict Type Rule Matching      |  |
|  |  - Fake-IP Bi-directional NAT Restore (TCP / UDP / ICMP)                  |  |
|  +-----------------------------------+---------------------------------------+  |
|                                      v                                          |
|  +---------------------------------------------------------------------------+  |
|  |                  Pulse Protocol & AEAD Crypto Layer                       |  |
|  |    0-RTT Framing | SessionID Roaming/Rebind | Outbound Loop Prevention    |  |
|  |    +------------------------------------------------------------------+   |  |
|  |    | UoT Ingress Guard (仅 UoT/TCP 封装 UDP 时启用):                    |   |  |
|  |    | 1) udp=false 拦截 -> 2) QUIC 特征直丢 -> 3) 通道拥塞非阻塞直丢      |   |  |
|  |    +------------------------------------------------------------------+   |  |
|  +-------------+-----------------------------+-------------------------------+  |
|                |                             |                               |  |
|   (Mode 1:     |                 (Mode 2:    |                   (Mode 3:    |  |
|    VPS Native) |                  CF Relay)  |                    CF Worker) |  |
| Native TCP+UDP |               WSS (TCP+UoT) |                WSS (TCP Only) |  |
+----------------+-----------------------------+-------------------------------+--+
                 |                             |                               |
                 |                             v                               |
                 |         +---------------------------------------+           |
                 |         |  Cloudflare Edge (CDN / CF Tunnel)    |           |
                 |         |  - 优选 Edge IP / Custom SNI & Host   |           |
                 |         |  - WSS Transparent Forwarding to VPS  |           |
                 |         +-------------------+-------------------+           |
                 |                             |                               |
                 v                             v                               v
+-------------------------------------------------------------+  +-----------------------------+
|                 VPS Server (Linux Native)                   |  | Cloudflare Workers (应急)    |
|  - Native Inbound (TCP + Single-Port UDP)                   |  | - WSS Upgrade -> Decode     |
|  - WS Inbound (直听 TLS 或置于 Nginx/Caddy/cloudflared 后)   |  | - Outbound: Direct TCP or   |
|  - UoT Server Engine (SessionID Rebind + 下行对称拥塞直丢)    |  |   Upstream SOCKS5 (TCP)     |
|  - Upstream Dispatcher (确定性配置 udp = true / false):      |  | - No UDP / ICMP             |
|    * Direct (Full-Cone NAT + ICMP)                          |  +-----------------------------+
|    * Upstream SOCKS5 (CONNECT + 可选 UDP ASSOCIATE)          |
|    * ICMP Bypass -> Local Direct NIC or Drop                |
+-------------------------------------------------------------+
```

---

## 3. 密码学与 0-RTT 防重放模型

* **主密钥（PSK）**：32 字节高熵随机密钥（配置中以 Base64 编码）。
* **密钥派生（KDF）**：统一使用 `HKDF-SHA256`。
* **Nonce 规范**：
  * 流协议（TCP / WebSocket）：12 字节固定格式 `[0x00000000(4B) | Counter(8B, Big-Endian)]`，`Counter` 从 `0` 开始每执行一次 AEAD 加密加 `1`。若达到上限（`2^64 - 1`）必须立即断开连接，严禁复用 Nonce。
  * 单端口纯 UDP：`[Dir(1B) | 0x000000(3B) | PacketID(8B, Big-Endian)]`（`Dir`: `0x00` 为 C2S，`0x01` 为 S2C），防止反射攻击与双向 Nonce 碰撞。
* **双向会话绑定**：
  * 流协议中服务端下行密钥将 `ClientSalt` 与 `ServerSalt` 共同混入派生（`S2C_Key = HKDF(PSK, ClientSalt || ServerSalt, "pulse-tcp-s2c")`），从密码学层面阻断攻击者将其他连接的 S2C 密文重放至当前客户端。
* **防重放机制**：
  1. **时间戳校验**：流协议首包与每个原生 UDP 包均携带 32 位 Unix 秒级时间戳，服务端校验时钟偏差在 $\pm 30$ **秒内**，超出即丢弃。
  2. **流协议防重放（VPS 原生 TCP 与 WS 入站共享）**：服务端维护双缓冲时间轮集合（每 60 秒轮换清空），记录过去 60 秒内已出现的 16 字节 `ClientSalt`，重复直接拒绝。
  3. **原生 UDP 防重放**：服务端为每个 `SessionID` 维护一个 **128-bit 滑动窗口位图（Sliding Window Bitmap）**，追踪单调递增的 `PacketID`，拒绝过期或重复报文。首次见到未知 `SessionID` 时依赖时间戳校验防跨重启历史重放；客户端每次进程重启必须重新随机生成 `SessionID`。
* **抗主动探测行为（Anti-Probing）**：
  * 任何 AEAD 校验失败、时间戳超限或重放异常**严禁返回明文协议错误信息**。
  * 原生 TCP 端口在校验失败时静默关闭连接（可选随机短延迟读取吸收探测载荷）；
  * WebSocket 监听端口（Cloudflare 中转入站）遇到非 WebSocket 请求、路径不匹配或校验失败时，返回常规伪装 HTTP 响应（如 `404 Not Found` 静态页或反代伪装站点）。

---

## 4. 线缆协议规范（Wire Protocol）

### 4.1 TCP / WebSocket 流协议（适用于 VPS 原生 TCP、CF 中转 WS 与 CF Workers）

协议层完全自描述，**不依赖底层 TCP 分段或 WebSocket 帧边界**（可无缝穿透 Cloudflare Edge 的合并与分片处理）。客户端建立底层连接后无需等待服务端应用层握手，首包即携带请求头与首批载荷（0-RTT）。

* **双向独立密钥派生**：
  * 客户端生成 16 字节随机 `ClientSalt`，派生 `C2S_Key = HKDF(PSK, ClientSalt, "pulse-tcp-c2s")`。
  * 服务端首次回包前生成 16 字节随机 `ServerSalt`，派生 `S2C_Key = HKDF(PSK, ClientSalt || ServerSalt, "pulse-tcp-s2c")`。

* **Client -> Server 首包格式（统一长度前缀 AEAD 帧）**：

```text
+------------------+-------------------------------+----------------------------------------+
| ClientSalt (16B) | AEAD(HeaderLen: 2B) + Tag16B  | AEAD(ReqHeader: M Bytes) + Tag16B      |
+------------------+-------------------------------+----------------------------------------+
                     Nonce = 0                       Nonce = 1
```

  * `HeaderLen` 为 2 字节大端无符号整数（限制 `<= 16384`），标明 `ReqHeader` 明文长度；服务端必须先验证 `HeaderLen` 的 AEAD Tag 后再读取后续字节，彻底消除粘包歧义并防止大包内存攻击。

* **Server -> Client 首包格式**：

```text
+------------------+-------------------------------+----------------------------------------+
| ServerSalt (16B) | AEAD(PayloadLen: 2B) + Tag16B | AEAD(Payload: N Bytes) + Tag16B        |
+------------------+-------------------------------+----------------------------------------+
                     Nonce = 0                       Nonce = 1
```

* **后续双向数据流格式（单块明文最大 `16KB`，防止内存峰值与阻塞）**：

```text
+-------------------------------+----------------------------------------+
| AEAD(PayloadLen: 2B) + Tag16B | AEAD(Payload: N Bytes) + Tag16B        |
+-------------------------------+----------------------------------------+
```

* **`ReqHeader` 明文结构按 `Cmd` 区分两种模式**：

#### 模式 1：`Cmd = 0x01`（TCP 字节流代理，一连接一通道）

```text
+--------+--------+---------------+----------+----------+----------+------------+
| Ver(1B)| Cmd(1B)| Timestamp(4B) | ATYP(1B) | DstAddr  | DstPort  | InitData.. |
+--------+--------+---------------+----------+----------+----------+------------+
| 0x01   | 0x01   | Unix Epoch    | 1:IPv4   | 4B / 16B | 2B (BE)  | 首包应用   |
|        | (TCP)  |               | 3:Domain | /1B+Name |          | 层载荷     |
|        |        |               | 4:IPv6   |          |          |            |
+--------+--------+---------------+----------+----------+----------+------------+
```

每条用户 TCP 连接独立建立一条原生 TCP 或 WebSocket 通道，避免多条 TCP 业务流在单一隧道中发生全局队头阻塞（HOL Blocking）。

#### 模式 2：`Cmd = 0x02`（UDP-over-TCP 复用隧道 / UoT，用于 Cloudflare 中转模式）

仅 VPS 服务端支持（CF Workers 应急模式收到 `Cmd = 0x02` 直接拒绝）。客户端通过一条长驻 WebSocket 通道复用承载所有允许的 UDP（及可选 ICMP Echo）数据报。

* **UoT `ReqHeader` 明文结构**：

```text
+--------+--------+---------------+----------------+
| Ver(1B)| Cmd(1B)| Timestamp(4B) | SessionID (8B) |
+--------+--------+---------------+----------------+
| 0x01   | 0x02   | Unix Epoch    | 会话标识        |
+--------+--------+---------------+----------------+
```

* **UoT 双向数据帧结构（1 个 AEAD Payload 块严格对应 1 个完整 UoT 帧，零跨块粘包）**：

```text
+---------+---------+------------+----------+------------+------------+-----------+
| Type(1B)| Flag(1B)| ClientPort | ATYP(1B) | RemoteAddr | RemotePort | Data ...  |
|         |         | (2B, BE)   |          |            | (2B, BE)   |           |
+---------+---------+------------+----------+------------+------------+-----------+
```

  * **`Type` 定义**：
    * `0x01`：**UDP 数据报**。`ClientPort` 固定为客户端本地源端口；C2S 方向 `RemoteAddr/RemotePort` 为目标地址与端口，S2C 方向为远端实际响应源地址与端口（完整支持 Full-Cone NAT）。
    * `0x02`：**ICMP Echo Request / Reply**（可选）。`ClientPort` 复用为 `ICMP Identifier (2B)`，`RemotePort` 复用为 `ICMP Sequence (2B)`，`Data` 为 ICMP 载荷。
    * `0x03`：**Keepalive Ping**（仅含 `Type(1B) + Flag(1B) + TimestampMs(8B)`，不含地址字段）。
    * `0x04`：**Keepalive Pong**（原样回显 `TimestampMs(8B)`，用于保活 Cloudflare 100 秒空闲超时及测算 UoT 实时 RTT）。
  * **断链无感重连迁移（SessionID Rebind）**：由于流协议已通过递增 Nonce 提供防重放保护，UoT 帧内无需重复携带 `PacketID` 与 `Timestamp`。当 Cloudflare 边缘节点因超时或网络抖动断开 UoT WebSocket 后，客户端携带原 `SessionID` 重建 `Cmd = 0x02` 隧道，服务端将存量 `(SessionID, ClientPort)` NAT 映射及上游 SOCKS5 `UDP ASSOCIATE` 会话直接重新绑定（Rebind）到新通道上，业务会话无感续命。

---

### 4.2 单端口纯 UDP 与 ICMP Echo 协议（仅 VPS 原生直连模式）

所有客户端的原生 UDP 与 ICMP Echo 流量复用 VPS 服务端**同一个 UDP 端口**，零辅助 TCP 连接。

* **密钥与 Nonce 构造**：
  * 客户端启动时生成 8 字节随机 `SessionID`（网络切换保持不变，进程重启重新生成）。
  * `SessionKey = HKDF(PSK, SessionID, "pulse-udp")`（服务端按 `SessionID` 缓存派生密钥）。
  * **12 字节 Nonce**：`[Dir(1B) | 0x000000(3B) | PacketID(8B, BE)]`（`Dir`: `0x00` 为 C2S，`0x01` 为 S2C）。

* **UDP 数据报格式（每包仅 32 字节控制与认证开销）**：

```text
+----------------+----------------+-----------------------------------------------+
| SessionID (8B) | PacketID (8B)  | AEAD_Encrypt(InnerHeader + Payload) + Tag(16B)|
+----------------+----------------+-----------------------------------------------+
  |<-------- AAD (明文认证) ----->|
```

其中 `InnerHeader` 明文结构：

```text
+---------+---------+---------------+------------+----------+------------+------------+
| Type(1B)| Flag(1B)| Timestamp(4B) | ClientPort | ATYP(1B) | RemoteAddr | RemotePort |
|         |         |               | (2B, BE)   |          |            | (2B, BE)   |
+---------+---------+---------------+------------+----------+------------+------------+
```

* **`Type` 与双向字段语义**：
  * `0x01`：**UDP 数据报**。`ClientPort` 始终标识客户端本地源端口；C2S 方向 `RemoteAddr/RemotePort` 为目标地址端口，S2C 方向为远端实际回包源地址端口（保障 Full-Cone NAT 语义）。
  * `0x02`：**ICMP Echo Request / Reply**。`ClientPort` 复用为 `ICMP Identifier (2B)`，`RemotePort` 复用为 `ICMP Sequence (2B)`，`RemoteAddr` 在 C2S 为目标地址/域名、在 S2C 为实际回复源 IP，`Payload` 为 ICMP 载荷。
  * `0x03`：**Keepalive**（可选 NAT 映射保活心跳）。
* **无感 NAT 漫游**：服务端收到 UDP 包后，按 `SessionID` 校验 AEAD Tag、时间戳与 128-bit 滑动窗口。**校验通过后立即将该会话的回包目标更新为当前包的 `(OuterSrcIP, OuterSrcPort)`**，跨 Wi-Fi / 蜂窝网络切换零中断。
* **MTU 预算约束**：原生 UDP 外层封装（IP + UDP + 32B 认证头 + `InnerHeader`）开销约 `74 ~ 106` 字节。推荐 TUN 默认 `MTU = 1360`（兼容 PPPoE `1492` 与 IPv6 链路避免外层 IP 分片，普通千兆以太网最高可设为 `1400`）。

---

## 5. 核心子系统设计

### 5.1 客户端双模接入层与防环机制

1. **Mode A-1：单端口混合代理（`inbounds.mixed`）**
   * 监听单一 TCP/UDP 端口，TCP 接入时通过 `peek()` 预读前几个字节零延迟分发：
     * `0x04` -> **SOCKS4 / 4a**
     * `0x05` -> **SOCKS5**（支持 `CONNECT` 及兼容传统应用的本地 `UDP ASSOCIATE`）
     * `CONNECT ` -> **HTTP CONNECT** 隧道
     * `GET / POST / HEAD / ...` -> **透明 HTTP**（提取 `Host` 头作为目标域名）
     * `0x16 0x03`（TLS ClientHello）-> **透明 HTTPS**（提取明文 **SNI** 作为目标域名，随后将原始字节流透传）
2. **Mode A-2：Linux 透明代理（`inbounds.tproxy`，路由器主力）**
   * 配合 `nftables` `TPROXY`，直接复用内核 TCP/UDP 协议栈（UDP 侧开启 `IP_TRANSPARENT` 与 `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR` 以获取真实目的地址并伪装回包源地址），零用户态协议栈开销，单核可跑满千兆，常驻内存控制在 **10MB ~ 20MB**。
3. **Mode B：TUN 虚拟网卡与 Wi-Fi 热点无感共享（`inbounds.tun`）**
   * 创建 `pulse0`（推荐默认 `MTU = 1360`），TCP 流量送入轻量级用户态协议栈（`smoltcp` / `lwIP`），**UDP 与 ICMP Echo 旁路直通**，直接解析 IP 头封装发送以消除状态机延迟。
   * **热点共享机制（`hotspot_share = true`）**：
     * 放行非本机源 IP（如 Windows ICS `192.168.137.0/24`、macOS 共享网段或 Linux `hostapd` 子网）。
     * 强制劫持所有发往 `53` 端口的 UDP/TCP 流量（`dns_hijack = ["any:53"]`），使接入热点的设备无需任何代理配置即可无感走 TUN 隧道。
     * Linux 下自动校验 `ip_forward=1` 与转发链放行；Windows/macOS 下注册为标准可共享网络适配器。
4. **出站路由防环机制（Routing Loop Prevention）**
   * 开启 TUN 全局路由或 TPROXY 时，Pulse 客户端自身发起的代理隧道连接（连向 VPS、Cloudflare Edge IP）、`DIRECT` 直连流量及 `upstream_direct` DNS 请求必须绕过接管，防止死循环：
     * **Linux**：所有 Pulse 主动出站 Socket 统一标记 `SO_MARK`（默认 `0x100`，可配置），由策略路由（`ip rule`）或 `nftables` 直接放行。
     * **macOS / Windows**：自动探测物理默认出口网卡并通过 `IP_BOUND_IF` / `IP_UNICAST_IF` 绑定出站接口。

### 5.2 内置 DNS 引擎与保留地址规划

为避免与系统保留地址及本地服务冲突，`198.18.0.0/16` 网段严格划分如下：

* **`198.18.0.1`**：TUN 虚拟网卡接口 IP（同时作为热点客户端的默认网关）。
* **`198.18.0.2`**：内置 DNS 服务绑定地址（热点 DHCP 下发此 IP 作为 Wi-Fi 客户端的 DNS 服务器）。
* **`198.18.0.3 ~ 198.18.255.254`**：Fake-IP 动态分配池（65,532 个地址）。

**DNS 查询解析管线（严格按序执行）**：

1. **硬编码回环保护与静态映射（最高优先级）**：
   * **不读取操作系统 `hosts` 文件**，避免宿主机开发测试条目污染代理行为。
   * 程序内部硬编码拦截 `localhost` 与 `*.localhost`（RFC 6761），**强制直接返回 `127.0.0.1` / `::1`**，杜绝本地进程绑定 `localhost` 拿到 Fake-IP 报 `EADDRNOTAVAIL`。
   * 随后匹配配置文件中的 `fixed_hosts_map`，命中则直接返回静态 IP。
2. **过滤器检查（`fake_ip_filter`）**：命中列表的域名直接转发至 `upstream_direct` 返回真实 IP。
3. **遵守分流规则（`follow_routing_rules = true`）**：
   * 将查询域名投入 `[routing].rules`（跳过所有 IP 类规则）：
   * **命中 `DIRECT`**（如 `GEOSITE,CN,DIRECT`）：走 `upstream_direct` 返回**真实 IP**（保障国内 CDN 调度最优）。
   * **命中代理出口**：`fake-ip` 模式下从 `198.18.0.3+` 池分配（或复用）IP 并写入双向 LRU 表；`real-ip` 模式下走 `upstream_proxy` 解析（**推荐优先配置 DoH / DoT / TCP DNS**，当活跃出口配置 `udp = false` 时自动跳过其中的纯 UDP DNS 上游）。
4. **IPv6 策略**：当 `general.ipv6 = false` 时，对非 `localhost` 的 `AAAA` 查询直接返回 `NODATA`。
5. **Fake-IP 异常保护与双向地址还原**：
   * **Cache Miss 严格拒绝**：若入站连接的目标 IP 落在 `198.18.0.3 ~ 198.18.255.254` 但双向 LRU 表中无映射（例如客户端重启后操作系统仍缓存旧 Fake-IP），**严禁当作真实外网 IP 转发**，TCP 直接回 RST、UDP/ICMP 直接丢弃，迫使应用重新解析。
   * **UDP 与 ICMP 反向地址还原**：当应用通过 Fake-IP 发起 UDP 或 ICMP Echo 时，客户端将还原出的域名发送给服务端；服务端回包携带远端真实源 IP 返回后，客户端依据 `(ClientLocalAddr, ClientPort / ICMP_ID)` 映射表将回包源 IP 重写回原始 Fake-IP 再注入内核/应用，防止连接态 UDP Socket 或 `ping` 进程丢弃回包。

### 5.3 “零隐式解析” L7 路由分流引擎

连接进入路由分发器时，若目标 IP 落在 `198.18.0.3 ~ 198.18.255.254` 内，先从 LRU 表还原出原始域名。规则匹配阶段**严禁发起任何阻塞式 DNS 查询或反向 PTR 查询**，执行严格类型匹配：

| 目标携带的元数据 | 遇到域名规则 (`DOMAIN` / `DOMAIN-SUFFIX` / `GEOSITE`) | 遇到 IP 规则 (`IP-CIDR` / `GEOIP`) | 后续拨号动作 |
| :--- | :--- | :--- | :--- |
| **有域名**（Fake-IP 还原、SNI、HTTP Host、SOCKS5 域名） | **正常匹配** | **直接判定 `Non-Match`**（跳过，不解析 IP） | 命中代理则直接将域名发往远端解析；命中 `DIRECT` 才在拨号阶段查询 `upstream_direct`。 |
| **纯 IP**（无域名元数据，如直连 IP、P2P、ICMP） | **直接判定 `Non-Match`**（跳过，不反查域名） | **正常匹配** | 直接按匹配到的出口转发该 IP。 |

---

### 5.4 Cloudflare 中转模式与 UDP-over-TCP (UoT) 专项设计

本节定义 **Client -> Cloudflare -> VPS -> Direct / Upstream SOCKS5** 中转链路的核心工程机制。该机制同样统一适用于所有基于 `pulse-ws` 传输的节点。

#### 1. Cloudflare 中转接入形态与链路保活
* **两种零改动兼容的 Cloudflare 中转部署方式**：
  1. **Cloudflare CDN 反向代理（Orange Cloud）**：客户端连接 Cloudflare 边缘节点（支持通过 `edge_ip` 指定优选 Anycast IP，同时保持 TLS SNI 与 HTTP `Host` 为用户域名），Cloudflare 以 TLS（推荐 **Full (Strict)** 模式）将 WebSocket 流量转发至 VPS 的 Pulse WS 端口（或前置 Nginx/Caddy）。
  2. **Cloudflare Tunnel（`cloudflared`）**：VPS 本地运行 `cloudflared` 指向 Pulse 本地监听端口（如 `127.0.0.1:8443`），**VPS 无需暴露任何公网端口**，协议层与 CDN 模式 100% 一致。
* **流复用策略**：
  * **TCP 业务流量**：每个用户 TCP 连接独立建立一条 WSS 连接（`Cmd = 0x01`），避免不同网页/下载流互相触发 TCP-over-TCP 全局队头阻塞。
  * **UDP 业务流量**：按需懒建连（Lazy Dial）一条长驻 WSS 隧道（`Cmd = 0x02`，支持配置多条分片池默认 `1` 条），同一客户端的所有 UDP 报文通过该隧道复用传输，消除逐包/逐流 TLS+WS 握手延迟。
* **对抗 Cloudflare 100 秒空闲断连与退避重连**：
  * Cloudflare CDN 在连接静默约 100 秒时会主动断开 WebSocket。UoT 隧道每隔 `uot_keepalive_interval`（默认 `30s`）发送 `Type = 0x03` Ping 帧，VPS 回复 `Type = 0x04` Pong 帧；连续 `uot_keepalive_timeout`（默认 `10s`）未收到回包判定死链并立即重建。
  * 若连续 `uot_idle_close`（默认 `300s`）无真实 UDP 业务报文，客户端主动释放空闲 UoT 隧道，下次有有效 UDP 包到来时再按需重建。
  * 重连时沿用相同 `SessionID`，服务端自动平滑迁移（Rebind）存量 UDP NAT 映射；若建连失败或被服务端拒绝（如两端 `udp` 配置不一致），执行**指数退避重连**（如 `1s -> 2s -> 5s -> 30s`），避免无限空转风暴。

#### 2. 确定性 UDP 能力配置策略（由用户显式配置，无黑洞探测）
* 无论是 VPS 直出还是前置上级 SOCKS5 Proxy，后端是否支持 UDP 完全由用户通过配置项 **`udp = true | false`** 显式指定：
  * **配置为 `udp = true`**：系统默认后端直出或上游 SOCKS5 完整支持 UDP，直接发起转发（UoT 模式下经 `Cmd = 0x02` 隧道送往 VPS）。**彻底移除自动黑洞探针（`udp_probe`）与隐式切直连降级**，杜绝误判与真实 IP 泄露。
  * **配置为 `udp = false`**：
    * 客户端在入口处按出口节点的 `udp_disabled_action` 策略立即处置（默认 `drop` 严格防泄露；可选 `direct` 本地直出），**绝不建立 UoT 隧道、绝不浪费 Cloudflare 通道带宽**。
    * 服务端（`[upstream] udp = false`）同样直接丢弃任何发往该上游的 UDP 数据报。

#### 3. 协议层 QUIC 特征检测与入口直丢（保护 UoT 通道）
在浏览器（Chrome / Edge / Firefox 等）默认开启 HTTP/3 (QUIC) 的场景下，若放任 QUIC 走 `UDP-over-TCP` 中转，外层 TCP 的可靠重传会与内层 QUIC 自身的丢包探测/拥塞控制发生剧烈冲突，导致延迟抖动和吞吐断崖式下跌。当 QUIC 被直接丢弃时，浏览器会通过 Happy Eyeballs 机制在毫秒级自动无缝回退至 TCP（HTTP/2）并在会话内缓存降级状态。

* **触发范围与执行时机**：
  * 对走 **UoT（TCP/WS 通道转发 UDP）** 的流量**默认强制启用**（`uot_drop_quic = true`）；原生纯 UDP 节点默认关闭（可按需手动开启以应对运营商 UDP QoS）。
  * 适用于所有客户端入站（TUN、TPROXY、Mixed SOCKS5 `UDP ASSOCIATE`），在**路由分流确定走目标出口之后、进入 UoT 队列与加密之前**的入口处执行，**O(1) 零内存分配、几十纳秒内完成判定并直接静默 Drop**（不发送任何错误报文，避免触发应用层异常重试风暴）。

* **多维度精确特征判定规则（零误杀设计）**：
  1. **规则 A：IETF QUIC Long Header（覆盖 QUIC v1 / v2 / IETF Drafts 及 RFC 9287 Grease）**
     * **首字节检查**：`(b[0] & 0x80) == 0x80`（Header Form = 1，Long Header；故意**不强求** Bit 6 Fixed Bit 恒为 1，从而兼容 Chrome 复用连接时启用 RFC 9287 `grease_quic_bit` 的场景）。
     * **4 字节版本号精确匹配（`b[1..5]`, Big-Endian）**：
       * QUIC v1（RFC 9000）：`0x00000001`
       * QUIC v2（RFC 9369）：`0x6b3343cf`
       * IETF Drafts：`0xff000000 ~ 0xff0000ff`（`(ver & 0xffffff00) == 0xff000000`）
       * Google QUIC `Q050`：`0x51303530`（与 IETF Long Header 共享分离式 `DCID/SCID Len` 布局）
     * **Packet Type 与尺寸校验**：
       * 针对 **Initial 包**（QUIC v1/Draft/`Q050` 为 `(b[0] & 0x30) == 0x00`，QUIC v2 为 `(b[0] & 0x30) == 0x10`）：校验 **UDP 载荷长度 `>= 1200` 字节**（RFC 9000 §14.1 强制约束）。
       * 针对 **0-RTT / Handshake 包**（v1/Draft 为 `0x10`/`0x20`，v2 为 `0x20`/`0x30`）：允许任意合法长度，进行后续字段结构校验。
     * **结构边界合法性校验（防随机字节碰撞）**：
       * 解析 `DCID Len = b[5]`（约束 `<= 20`）与 `SCID Len = b[6 + DCID_Len]`（约束 `<= 20`），验证不越界；
       * 对于 Initial 包，继续按 QUIC VarInt 解析 `TokenLen`、`Token` 与 `PayloadLen`，验证 `header_end + PayloadLen <= udp_payload_len`（兼容 Coalesced 合并报文）。
  2. **规则 B：遗留 Google QUIC（Legacy gQUIC `Q043` / `Q046`）**
     * `Q046`：校验 `udp_payload_len >= 1200`，`(b[0] & 0x80) == 0x80` 且 `b[1..5] == "Q046"`（`0x51303436`）；
     * `Q043`：校验 `udp_payload_len >= 1200`，`(b[0] & 0x09) == 0x09`（Version Flag + 8B CID）且 `b[9..13] == "Q043"`（`0x51303433`）。
  3. **规则 C：短期流黑名单缓存（QUIC Negative Flow Cache）**
     * 一旦某个五元组 `(SrcIP, SrcPort, DstAddr, DstPort)` 命中规则 A 或 B，将其写入轻量级有界 LRU 缓存（默认 `1024` 条，`TTL = 30s`）。后续该流紧随发出的重传包、0-RTT 包或合并残片直接 O(1) 命中丢弃。
  4. **可选激进兜底项**：提供默认关闭的高级配置 `uot_drop_udp_443 = false`，仅当用户希望一刀切封禁所有非标/未来未知版本 UDP/443 时手动启用。

* **常见非 QUIC UDP 协议零误杀验证**：

| 常见 UDP 协议 | 首字节 / 载荷特征 | 与 QUIC 判定规则的隔离性 |
| :--- | :--- | :--- |
| **DNS (53)** | 载荷通常 `< 512B`，无 QUIC Version | **100% 放行**（长度与头部均不匹配） |
| **STUN / WebRTC** | RFC 5389 规定首字节高 2 位恒为 `00` (`0x00..0x3F`) | **100% 放行**（Bit 7 = 0，与 Long Header 互斥） |
| **DTLS** | 首字节为 `0x14..0x17` | **100% 放行**（Bit 7 = 0，互斥） |
| **WireGuard** | 首字节为 `0x01..0x04` | **100% 放行**（Bit 7 = 0，互斥） |
| **NTP (123)** | 固定 `48B` | **100% 放行**（远小于 1200B 且无匹配版本） |
| **RTP / RTCP** | 首字节 `0x80..0xBF`，但无 QUIC 版本号及合法 CID/VarInt | **误杀率 `< 2^-40`**（实质为零） |

#### 4. UoT 通道拥塞检测与双向入口直接丢弃机制（Ingress Congestion Drop）
单纯在用户态设队列容量无法解决 TCP 拥塞问题——因为操作系统内核默认会将 TCP `SO_SNDBUF` 自动扩张至数 MB，导致用户态队列虽空，但内核发送缓冲已积压数秒的过期 UDP 包（严重 Bufferbloat）。Pulse 采用**三层联动背压 + 入口非阻塞直丢**机制，且**客户端（上行）与 VPS 服务端（下行）双向完全对称部署**：

```text
UDP 入站报文
  │
  ├─► [1] udp == false ? ──────────────► Drop / Direct (不进隧道)
  ├─► [2] 命中 QUIC 特征 / 黑名单 ? ────► 静默 Drop (促使回退 TCP)
  ├─► [3] UoT 通道状态 & 拥塞检查:
  │       • 通道断线 / 重连阻塞中 ?
  │       • 用户态浅队列已满 (try_send == Full) ?
  │       • 队列占用 >= 软水位(75%) 且非 DNS(53)/心跳 ?
  │       • 内核未发送/未确认积压 (TIOCOUTQ) > 阈值 ?
  │       └─► 任一为真 ─────────────────► 入口处直接 Drop (零加密开销、不阻塞入口)
  │
  └─► [4] 压入浅队列 ──► UoT 写协程 AEAD 原地加密 ──► 受控小缓冲 TCP/WS Socket ──► CF/VPS
```

具体四项工程控制手段：
1. **底层 TCP 缓冲紧缩与即时背压（消除内核隐藏堆积）**：
   * 承载 UoT 的底层 TCP Socket 强制开启 **`TCP_NODELAY = 1`**（禁用 Nagle 避免 40ms 合并延迟）。
   * 显式限制较小的 **`SO_SNDBUF`**（默认 `32KB ~ 64KB`），避免内核自动膨胀至 MB 级。
   * 在 Linux / macOS 平台设置 **`TCP_NOTSENT_LOWAT`**（默认 `16KB`），令内核仅在待发送数据低于低水位时才向事件循环报告可写事件，将网络拥塞真实、实时地传导回用户态写协程；Linux 上可叠加 `ioctl(TIOCOUTQ)` 监测内核未确认积压字节数。
2. **极浅用户态队列 + 入口非阻塞 `try_send` 直丢**：
   * UoT 入口与写协程之间仅设置极浅有界环形队列（默认 `uot_queue_packets = 32` 且总字节 `uot_max_backlog_bytes = 32KB`）。
   * 入口收到 UDP 报文时**绝不等待（Non-blocking）**：一旦 `try_send` 满载、字节水位超限或底层写协程处于阻塞态，**直接在入口处 Drop 该报文**（跳过 AEAD 加密与内存拷贝，递增 `uot_dropped_congested` 计数）。
   * **冷启动保护**：若隧道处于首次按需建连中（`Connecting`），仅允许最多缓存 `4` 个首包（最长等待 `500ms`，防止首个 DNS 查询白等 1 秒重试），超出立即丢弃；若处于异常断线重连中，直接丢弃所有过时报文。
3. **关键控制面优先级预留（Early Drop for Bulk UDP）**：
   * 普通 UDP 数据报在队列达到软水位（`75%`，即 `24` 包 / `24KB`）时即触发提前丢弃；
   * 剩余 `25%` 槽位仅预留给 **DNS（目的端口 53）与 UoT Keepalive（`Type = 0x03/0x04`）**，防止大流量 UDP 拥塞把域名解析或隧道心跳饿死（达到 `100%` 硬上限时同样丢弃，永不阻塞）。
4. **写阻塞死链自愈（Stall Watchdog）与双向对称**：
   * 若底层写操作连续阻塞超过 `uot_write_timeout`（默认 `5s`），看门狗判定通道进入僵尸拥塞态，主动关闭旧连接并触发带 `SessionID` 的重连自愈。
   * **VPS 服务端下行（VPS -> Cloudflare -> Client）部署完全对称的浅队列 + 底层缓冲控制 + 入口直丢**，防止客户端弱网或下载型 UDP 回包撑爆 VPS 内存或造成数秒下行延迟。

---

### 5.5 服务端处理机制与出站分发（Upstream Proxy 支持）

VPS 服务端同时支持原生入站（`[server.native]`）与 WebSocket 入站（`[server.ws]`，供 Cloudflare 中转接入），共享同一套 **Upstream Outbound Dispatcher**。各形态下的出站行为矩阵如下：

| 服务端运行形态 | 入站协议 | Upstream 配置 | TCP 出站行为 | UDP 出站行为 | ICMP Echo 出站行为 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **VPS Native** | 原生 TCP + 单端口 UDP | `direct`, `udp=true` | 直接拨号目标 | 本地 Full-Cone NAT 直出 | 本地 `IPPROTO_ICMP` 直出（可配 `drop`） |
| **VPS Native** | 原生 TCP + 单端口 UDP | `socks5`, `udp=true` | SOCKS5 `CONNECT` | SOCKS5 `UDP ASSOCIATE`（默认支持） | **绕过 Upstream** 本地直出（可配 `drop`） |
| **VPS Native** | 原生 TCP + 单端口 UDP | 任意, `udp=false` | 按 `direct`/`socks5` | **直接丢弃**（客户端同步拦截） | 本地直出或 `drop` |
| **VPS via CF Relay** | WebSocket (`Cmd 0x01/0x02`) | `direct`, `udp=true` | 直接拨号目标 | 经 UoT 隧道 + 本地 Full-Cone NAT（含双向拥塞丢弃） | 经 UoT 隧道本地直出或 `drop` |
| **VPS via CF Relay** | WebSocket (`Cmd 0x01/0x02`) | `socks5`, `udp=true` | SOCKS5 `CONNECT` | 经 UoT 隧道 + SOCKS5 `UDP ASSOCIATE`（默认支持，含双向拥塞丢弃） | **绕过 Upstream** 本地直出（可配 `drop`） |
| **VPS via CF Relay** | WebSocket (`Cmd 0x01/0x02`) | 任意, `udp=false` | 按 `direct`/`socks5` | **拒绝 UoT / 直接丢弃** | 无 UoT 通道（客户端本地回退 `fake_reply` / `drop`） |
| **CF Workers (应急)** | WebSocket (`Cmd 0x01`) | `direct` / `socks5` | `cloudflare:sockets` 直连或 SOCKS5 `CONNECT` | 不支持（客户端侧按 `udp=false` 处置） | 不支持（客户端本地 `fake_reply` / `drop`） |

#### 1. VPS 直出模式（`upstream.type = "direct"`）
* **Full-Cone NAT**：为每个 `(SessionID, ClientPort)` 维护独立出口 UDP Socket，实现 Endpoint-Independent Mapping/Filtering，完整支持 STUN、WebRTC 与联机游戏；同时设置单 `SessionID` 最大活跃映射配额（`max_udp_mappings_per_session = 512`，超限按 LRU 回收）防止 FD 耗尽。
* **ICMP Echo 转发**：优先使用非特权 `socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)`（无需 `root` 或 `CAP_NET_RAW`），由内核自动处理 Checksum 与 Identifier 复用。

#### 2. VPS 前置 SOCKS5 模式（`upstream.type = "socks5"`）
Pulse 服务端作为协议转换网关，对客户端保持无状态单端口 UDP / UoT 与 0-RTT TCP 接入，对上游转换为标准 RFC 1928 SOCKS5 客户端行为：
* **TCP 出站（`CONNECT 0x01`）**：
  * 解密首包后直接透传 `ATYP`、`DstAddr`（域名由上游完成 DNS 解析）与 `DstPort`；完成 `0x00`（无认证）或 `0x02`（用户名/密码）协商并建立连接后，立即写入 `InitData` 进入双向零拷贝转发。
* **UDP 出站（`UDP ASSOCIATE 0x03`，仅当用户配置 `upstream.udp = true` 时启用）**：
  * **默认信任原则**：一旦用户配置 `upstream.udp = true`，服务端直接认定上游 SOCKS5 支持 `UDP ASSOCIATE`，不再执行周期性 DNS 黑洞探测，也不做隐式切 `direct` 回退。若运行期上游异常返回非零 `REP` 错误码或断开控制通道，仅记录 `[UPSTREAM]` 错误日志并丢弃对应映射报文，绝不绕过代理泄露服务端真实 IP。
  * **映射、配额与生命周期**：为每个活跃 `(SessionID, ClientPort)` 维护到上游的辅助 TCP 控制连接与本地 `RelaySocket`（同样受 `max_udp_mappings_per_session` 配额保护），一旦控制连接 `EOF/RST` 或超过 `udp_nat_timeout` 空闲超时即清理释放。
  * **中继地址（`BND.ADDR`）修正**：若上游回复的 `BND.ADDR` 为全零未指定地址（`0.0.0.0` 或 `::`），自动替换为**上游 SOCKS5 服务器的实际连接 IP**，端口使用 `BND.PORT`。
  * **零拷贝 Headroom 封装**：利用 Slab 内存池预留的 Headroom，在明文载荷前原地写入 SOCKS5 UDP 头 `[RSV(2B: 0x0000) | FRAG(1B: 0x00) | ATYP(1B) | DST.ADDR | DST.PORT | PAYLOAD]` 发往中继端口；回包丢弃 `FRAG != 0x00` 分片包，剥离头部后封装为 Pulse 原生 UDP 或 UoT 帧回传（UoT 模式下经由服务端下行拥塞检查队列发送）。
* **ICMP Echo 旁路策略**：
  * 因 SOCKS5 不支持 ICMP 原语，收到 `Type = 0x02` 时绕过上游：默认 `icmp_outbound = "direct"` 从服务端本地网卡直出；若需严格隐藏服务端真实 IP，可设为 `drop`。

#### 3. Cloudflare Workers 应急降级服务端
* 通过 WebSocket 接收 4.1 节 `Cmd = 0x01` 二进制流，利用原生 `WebCrypto API` 完成 `HKDF-SHA256` 与 `AES-128-GCM` 加解密；收到 `Cmd = 0x02`（UoT）直接拒绝。
* 通过 `cloudflare:sockets` 的 `connect()` 直连目标，或连接前置 SOCKS5 执行 `CONNECT`（仅要求 TCP）。

---

## 6. 用户界面：配置文件规范

### 6.1 客户端配置文件规范（`pulse.toml`）

```toml
# ==========================================
# 1. 全局配置
# ==========================================
[general]
log_level = "info"                  # trace | debug | info | warn | error
control_listen = "127.0.0.1:9090"   # 本地控制 API（支持 TCP 或 unix:///run/pulse.sock）
ipv6 = false                        # 全局 IPv6 开关
outbound_fwmark = 256               # Linux 防环 SO_MARK（0x100），用于 TUN/TPROXY 策略路由豁免

# ==========================================
# 2. 接入层（Proxy / TPROXY / TUN 双模）
# ==========================================
[inbounds.mixed]
enable = true
listen = "0.0.0.0:7890"             # 单端口混合代理（HTTP/HTTPS/SOCKS4/SOCKS5）
allow_lan = true
sniff_http_sni = true               # 自动嗅探透明传入的 HTTP Host 与 HTTPS TLS SNI

[inbounds.tproxy]
enable = false                      # Linux 路由器主力透明代理模式
listen_tcp = "0.0.0.0:7891"
listen_udp = "0.0.0.0:7891"
sniff_http_sni = true

[inbounds.tun]
enable = true
interface_name = "pulse0"
mtu = 1360                          # 兼顾 PPPoE/IPv6 与封装开销（纯千兆以太网可设为 1400）
inet4_address = "198.18.0.1/16"     # .1 为 TUN 网关，.2 为内置 DNS，.3+ 为 Fake-IP 池
inet6_address = "fdfe:dcba:9876::1/64"
auto_route = true
strict_route = true

hotspot_share = true                # 启用热点共享兼容模式（放行热点子网并接管其流量）
bypass_subnets = [
  "192.168.0.0/16",
  "10.0.0.0/8",
  "172.16.0.0/12"
]

icmp_echo = "proxy"                 # proxy（经活动节点转发，无 UDP/UoT 时自动回退 fake_reply）| fake_reply | drop
dns_hijack = ["any:53"]             # 劫持 TUN 内所有发往 53 端口的 DNS 请求

# ==========================================
# 3. 内置 DNS 引擎
# ==========================================
[dns]
enable = true
listen = "198.18.0.2:53"            # 绑定保留地址 .2，供本机及热点 Wi-Fi 设备使用
mode = "fake-ip"                    # fake-ip | real-ip
fake_ip_range = "198.18.0.3-198.18.255.254"

# 说明：不读取 OS hosts 文件；程序内置硬编码 localhost / *.localhost -> 127.0.0.1 / ::1
# 仅在此处显式声明的静态映射会生效：
[dns.fixed_hosts_map]
"router.local" = "192.168.1.1"
"nas.home" = "192.168.1.100"

[dns.options]
fake_ip_filter = ["*.lan", "*.local", "time.*.com", "ntp.*.com"]
follow_routing_rules = true         # DNS 查询遵守 [routing].rules（如国内域名直连解析）
upstream_direct = ["223.5.5.5:53", "119.29.29.29:53"]
upstream_proxy = ["https://1.1.1.1/dns-query", "8.8.8.8:53"]  # 优先 DoH/TCP，udp=false 时自动跳过 UDP DNS

# ==========================================
# 4. 出口节点（VPS 直连 / Cloudflare 中转至 VPS / CF Workers 应急）
# ==========================================
[[outbounds]]
tag = "vps-main"
type = "pulse-native"               # 模式 1：直连 VPS（原生 TCP + 单端口纯 UDP）
server = "1.2.3.4"
port = 4433
psk = "base64-encoded-32-bytes-key"
cipher = "aes-128-gcm"              # aes-128-gcm | chacha20-poly1305
udp = true                          # 由用户显式配置：true 默认后端支持 UDP；false 不走隧道
udp_disabled_action = "drop"        # 当 udp = false 时的本地 UDP 策略：drop（默认）| direct
drop_quic = false                   # 原生纯 UDP 模式默认允许 QUIC（若遇运营商 UDP QoS 可设为 true）
udp_nat_timeout = 90

[[outbounds]]
tag = "cf-vps-relay"
type = "pulse-ws"                   # 模式 2：Cloudflare 中转至 VPS（CDN Orange Cloud 或 CF Tunnel）
url = "wss://relay.example.com/ws/a8f3e9"
edge_ip = "104.16.132.229"          # 可选：指定 Cloudflare 优选 Edge IP（TLS SNI 与 Host 仍取自 url）
sni = "relay.example.com"           # 可选：默认取自 url 域名
psk = "base64-encoded-32-bytes-key"
cipher = "aes-128-gcm"

# 确定性 UDP 配置（由用户按 VPS 后端出站/上级 SOCKS5 实际能力配置）
udp = true                          # true：启用 UoT 通道且默认后端支持 UDP；false：纯 TCP 模式
udp_disabled_action = "drop"        # udp = false 时的策略：drop（默认防泄露）| direct
icmp_over_uot = true                # 当 udp = true 时是否允许经 UoT 转发 ICMP Echo

# UoT 通道保护参数（仅 pulse-ws 且 udp = true 时生效）
uot_drop_quic = true                # 强烈建议默认 true：入口检测 QUIC 特征并直接丢弃，促使浏览器回退 TCP
uot_drop_udp_443 = false            # 可选激进策略：一刀切丢弃所有目的端口 443 的 UDP（默认 false）
uot_queue_packets = 32              # 入口浅队列硬上限（包数），满则入口直接 Drop
uot_max_backlog_bytes = 32768       # 入口及内核发送积压字节上限（32KB），超出入口直接 Drop
uot_sndbuf_bytes = 49152            # UoT TCP Socket SO_SNDBUF 上限（48KB）
uot_notsent_lowat = 16384           # Linux/macOS TCP_NOTSENT_LOWAT 水位（16KB）
uot_keepalive_interval = 30         # 保活心跳间隔（秒），对抗 Cloudflare 100s 空闲断连
uot_keepalive_timeout = 10          # 心跳超时判定死链（秒）
uot_write_timeout = 5               # 底层写阻塞死链看门狗超时（秒）
uot_idle_close = 300                # 无真实 UDP 流量时的隧道空闲回收时间（秒）

[[outbounds]]
tag = "cf-worker"
type = "pulse-ws"                   # 模式 3：Cloudflare Workers 应急直出（无 VPS 兜底）
url = "wss://my-worker.example.com/tunnel"
edge_ip = ""                        # 可选优选 IP
psk = "base64-encoded-32-bytes-key"
cipher = "aes-128-gcm"
udp = false                         # Workers 运行时仅支持 TCP，必须为 false
udp_disabled_action = "drop"        # 降级至 Workers 时 UDP 策略：drop | direct

# ==========================================
# 5. 出口组与多级故障转移（合法独立表结构）
# ==========================================
[[outbound_groups]]
tag = "failover"
type = "failover"
members = ["vps-main", "cf-vps-relay", "cf-worker"]   # 按优先级自动降级：直连 -> CF 中转 -> Workers
health_check_interval = 15
icmp_fallback_action = "fake_reply" # 活跃节点不支持 ICMP 转发时的策略：fake_reply | drop

# ==========================================
# 6. 分流规则（严格类型匹配，零隐式解析）
# ==========================================
[routing]
default_outbound = "failover"       # 也可直接指定 "cf-vps-relay" 作为主力出口
rules = [
  "GEOSITE,CN,DIRECT",
  "DOMAIN-SUFFIX,cn,DIRECT",
  "IP-CIDR,192.168.0.0/16,DIRECT",
  "GEOIP,CN,DIRECT",
  "MATCH,failover"
]
```

### 6.2 服务端配置文件规范（`server.toml`）

```toml
# ==========================================
# 1. 服务端基础参数与加密配置
# ==========================================
[server]
log_level = "info"
psk = "base64-encoded-32-bytes-key"
cipher = "aes-128-gcm"              # aes-128-gcm | chacha20-poly1305
udp_nat_timeout = 90                # UDP 映射空闲超时（秒）
max_udp_mappings_per_session = 512  # 单 Session 最大并发 UDP 映射数（防 FD 耗尽）

# ICMP Echo 出站策略（SOCKS5 协议不支持 ICMP）
# - direct : 绕过 upstream proxy，由服务端本地网卡直接发出 ICMP Echo（默认）
# - drop   : 丢弃 ICMP 请求（严格隐藏服务端真实 IP）
icmp_outbound = "direct"

# ==========================================
# 2. 入站监听（原生直连 + Cloudflare 中转 WebSocket，可同时或独立开启）
# ==========================================
[server.native]
enable = true
listen_tcp = "0.0.0.0:4433"
listen_udp = "0.0.0.0:4433"         # 与原生 TCP 共用同一端口

[server.ws]
enable = true                       # 开启后即可承接 Cloudflare CDN 或 cloudflared 转发流量
listen = "127.0.0.1:8443"           # 推荐由本机 Caddy/Nginx/cloudflared 终结 TLS；直面 CF 时可监听 0.0.0.0:443
path = "/ws/a8f3e9"                 # 高熵随机路径，非匹配请求返回伪装 404
tls_enable = false                  # true 时使用下方证书直连 CF Full (Strict)；置于反代/cloudflared 后设为 false
tls_cert = ""
tls_key = ""

# 服务端下行 UoT 拥塞控制（与客户端对称，防止回包压垮隧道与内存）
[server.uot]
queue_packets = 32                  # 下行浅队列硬上限（包数），满则直接 Drop 回包
max_backlog_bytes = 32768           # 下行积压上限（32KB）
sndbuf_bytes = 49152                # 下行 TCP Socket SO_SNDBUF 上限（48KB）
notsent_lowat = 16384               # Linux TCP_NOTSENT_LOWAT 水位（16KB）
write_timeout = 5                   # 写阻塞超时（秒）
keepalive_timeout = 75              # 超过该时长无客户端流量或心跳则断开僵尸隧道（低于 CF 100s 阈值）

# ==========================================
# 3. 出站上游代理（Upstream Proxy — 确定性 UDP 配置）
# ==========================================
[upstream]
type = "direct"                     # direct（默认直出）| socks5
udp = true                          # 由用户显式配置：true 默认上游支持 UDP（无黑洞探测）；false 直接丢弃 UDP

[upstream.socks5]
server = "127.0.0.1"
port = 1080
username = ""                       # 留空则使用无认证模式 (0x00)
password = ""
```

> **Cloudflare Workers 应急服务端环境变量**：
> 通过 Workers Secrets/Vars 配置：`PSK`、`CIPHER`（可选，默认 `aes-128-gcm`）；如需链接上游 SOCKS5（仅 TCP），可选配置 `UPSTREAM_SOCKS5_HOST`、`UPSTREAM_SOCKS5_PORT`、`UPSTREAM_SOCKS5_USER`、`UPSTREAM_SOCKS5_PASS`。

---

## 7. 用户界面：运行期输出与可观测性

### 7.1 CLI 命令行接口
* `pulse run -c pulse.toml`（服务端 `pulse server -c server.toml`）：启动核心服务。
* `pulse check -c pulse.toml`：校验 TOML 语法、PSK 长度、`198.18.0.0/16` 保留地址冲突、出口组引用闭环与规则合法性。
* `pulse doctor`：诊断宿主机环境（TUN 驱动、Linux `ip_forward` 与 `SO_MARK` 策略路由、`ping_group_range` 权限、热点转发规则、各节点连通性及 Cloudflare 中转 WSS/UoT RTT）。
* `pulse status`：终端实时状态面板（展示活跃出口、降级层级、UoT 通道状态与队列水位、QUIC 拦截/拥塞丢包统计、实时吞吐与内存占用）。

### 7.2 本地控制 API（REST + WebSocket）

| 端点 | 方法 | 能力说明 |
| :--- | :--- | :--- |
| `/api/v1/status` | `GET` | 返回运行模式（TUN/TPROXY/Mixed）、当前活跃出口与降级状态、UoT 隧道状态（Connected/Idle/Reconnecting、RTT、队列水位）、丢包统计（`uot_dropped_quic` / `uot_dropped_congested` / `uot_dropped_disabled`）、常驻内存占用。 |
| `/api/v1/traffic` | `WS` | 实时推送每秒上下行速率（Byte/s）、TCP / UDP 流量分布及 UoT 实时丢包率。 |
| `/api/v1/connections` | `GET` | 列出所有活跃 TCP 会话与 UDP NAT 映射（含源/目标信息、命中规则、流量统计）。 |
| `/api/v1/connections/{id}` | `DELETE` | 主动断开指定 TCP 连接或回收指定 UDP NAT 映射。 |
| `/api/v1/nodes/switch` | `POST` | 手动切换出口节点（例如切入 `cf-vps-relay` 或 `cf-worker` 进行验证）。 |
| `/api/v1/reload` | `POST` | 热重载 `fixed_hosts_map`、`routing` 规则与 `outbounds` 配置，不断开存量连接。 |

### 7.3 结构化关键事件日志
支持文本与 JSON 格式输出，关键状态变更以标准前缀标记（高频丢包事件按周期聚合汇总，避免刷屏）：
* `[FAILOVER]`：多级节点探测状态变更与切换（如 `vps-main -> cf-vps-relay -> cf-worker`）。
* `[QUIC-BLOCK]`：UoT 入口识别到 QUIC 特征并直接丢弃的流摘要与聚合计数。
* `[UOT-DROP]`：UoT 通道（客户端上行或 VPS 下行）因拥塞在入口直接丢弃 UDP 包的周期性聚合报告（含队列深度与积压字节）。
* `[UOT-REBIND]`：Cloudflare WebSocket 重连后，UoT 隧道携带原 `SessionID` 完成服务端 NAT 映射无缝迁移。
* `[ROAM]`：服务端检测到原生 UDP `SessionID` 对应的客户端外网端点变更，完成无感漫游。
* `[REPLAY]`：服务端拦截到时间戳超限或滑动窗口/`ClientSalt` 重复的异常报文。
* `[UPSTREAM]`：服务端前置 SOCKS5 连接异常或运行时拒绝 `UDP ASSOCIATE` 的错误告警。

---

## 8. 现代路由器工程优化与技术栈建议

1. **Slab 内存池与原地加解密（In-place AEAD）**：预分配固定 `2048B` 数据包缓冲块，头部预留 `64B` Headroom（同时满足 Pulse 原生头、UoT 帧头与服务端 SOCKS5 UDP 封装头的原地写入）、尾部预留 `16B` Tailroom，数据从内核读入后就地加密并填充协议头，全链路零堆分配、零拷贝；被 QUIC 检测器或拥塞保护丢弃的 UDP 报文直接归还 Slab 池，零加密 CPU 浪费。
2. **Linux 内核收发加速**：原生 UDP 通道启用 `recvmmsg` / `sendmmsg` 批量系统调用与 `UDP_SEGMENT` (GSO) / `UDP_GRO` 卸载，配合 `SO_REUSEPORT` 实现多核无锁扩展；UoT TCP 通道配合 `TCP_NODELAY` 与 `TCP_NOTSENT_LOWAT` 实现极低排队延迟。
3. **推荐技术栈**：
   * **客户端与 VPS 服务端**：**Rust**（`tokio` + `smoltcp` + `aws-lc-rs` + `rustls` + `fastwebsockets` + `socket2`）或 **C++20**（`epoll`/`io_uring` + `lwIP` + `BoringSSL`）。经 LTO 与 Strip 后二进制体积约 **3MB ~ 5MB**，现代路由器常驻内存 **10MB ~ 25MB**。
   * **Cloudflare Workers 应急服务端**：**TypeScript**（原生 `WebCrypto API` + `cloudflare:sockets`），单脚本小于 10KB，冷启动时间低于 5ms。
