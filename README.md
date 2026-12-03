# Pulse — Userspace L7 Proxy & VPN

English | [简体中文](README_CN.md)

Pulse is a low-memory, high-throughput userspace L7 proxy and VPN system built in Rust (+ TypeScript for Cloudflare Workers emergency fallback), implementing the architecture specified in [design.md](design.md).

## Architecture Overview

- **Mode 1 — VPS Native (`pulse-native`)**: 0-RTT AEAD native TCP + single-port pure UDP & ICMP Echo with Full-Cone NAT, NAT roaming (`[ROAM]`), and 128-bit sliding-window anti-replay.
- **Mode 2 — Cloudflare Relay (`pulse-ws`)**: TLS WebSocket over Cloudflare CDN (Orange Cloud, with optional preferred `edge_ip` + custom SNI/Host) or Cloudflare Tunnel (`cloudflared`), with independent WSS per TCP flow (`Cmd = 0x01`) and persistent UDP-over-TCP (`Cmd = 0x02`) protected by:
  - Deterministic `udp = true | false` configuration (zero blackhole probing).
  - Protocol-layer QUIC detection & silent ingress drop (IETF QUIC v1/v2/Drafts/Q050 + RFC 9287 Grease + Legacy gQUIC Q046/Q043 + Negative Flow Cache) to force browsers onto native TCP.
  - Symmetric shallow-queue congestion control (`TCP_NODELAY`, tight `SO_SNDBUF`, `TCP_NOTSENT_LOWAT`, 75% soft watermark reserving 25% for DNS/Keepalive, non-blocking ingress drop, stall watchdog).
  - `SessionID` seamless NAT rebinding (`[UOT-REBIND]`) across Cloudflare disconnects and Ping/Pong keepalive.
- **Mode 3 — Cloudflare Workers Emergency Fallback (`worker/`)**: TypeScript Worker using WebCrypto (`HKDF-SHA256` + `AES-128-GCM`) and `cloudflare:sockets` for pure-TCP fallback (`Cmd = 0x01`).
- **Cross-Platform TUN (`utun#`) & Client Inbounds**:
  - **Unified `utun#` naming** (default `utun100`) across **Windows** (Wintun DLL + `IP_UNICAST_IF` loop prevention + `netsh ... store=active` + Windows Mobile Hotspot ICS sharing), **macOS** (native `com.apple.net.utun_control` + 4-byte PI header + `IP_BOUND_IF`), and **Linux / ARM64 OpenWrt routers** (`/dev/net/tun` + `SO_MARK` BusyBox-compatible policy routing + `ip_forward`/`rp_filter`).
  - **High-throughput userspace stack**: event-driven `smoltcp` TCP (128KB buffers, zero polling lag, TLS SNI / HTTP Host sniffing), stateful per-flow UDP bypass (multi-device hotspot port isolation), UDP+TCP `:53` DNS hijack, gateway/DNS ICMP Echo reply, custom TUN/Fake-IP subnets (default `198.18.0.0/16` or any user-chosen CIDR such as `34.8.0.0/16`), and clean RAII route teardown on `Ctrl+C` / `SIGTERM`.
  - **Single-port Mixed Proxy** (SOCKS4/4a, SOCKS5 `CONNECT` & `UDP ASSOCIATE`, HTTP `CONNECT`, transparent HTTP `Host`, transparent HTTPS TLS SNI) and **Linux `TPROXY`** (TCP + UDP `IP_RECVORIGDSTADDR`).
- **Built-in DNS & Zero-Lookup L7 Router**: Hardcoded `localhost` / `*.localhost` protection, `fixed_hosts_map`, Fake-IP pool with strict cache-miss rejection and reverse UDP/ICMP NAT restore, and strict-type routing rules with zero implicit DNS lookups.
- **Server Upstream Dispatcher**: Supports `direct` (Full-Cone NAT + unprivileged ICMP Echo) and authenticated RFC 1928 `socks5` (`CONNECT` + deterministic `UDP ASSOCIATE`, automatic `0.0.0.0` `BND.ADDR` substitution, ICMP bypass or drop).

## Workspace Layout

- `crates/pulse-core` — Wire protocol, HKDF/AEAD crypto (`AES-128-GCM`, `ChaCha20-Poly1305`), anti-replay, 2048B Slab buffer pool, QUIC detector, UoT congestion guard, cross-platform loop-prevention socket binding (`SO_MARK` / `IP_UNICAST_IF` / `IP_BOUND_IF`), SOCKS5 upstream client, config validation, metrics.
- `crates/pulse-server` — VPS server (Native TCP/UDP, WS + 404 camouflage, UoT SessionID rebind engine, Direct/SOCKS5/ICMP upstream dispatcher).
- `crates/pulse-client` — Client (Mixed/TPROXY/TUN inbounds, `tun_driver/{windows,macos,linux}.rs`, Built-in DNS + Fake-IP, Zero-lookup Router, Native/WS/Failover outbounds, REST + WebSocket Control API).
- `crates/pulse-cli` — Unified `pulse` binary (`run`, `server`, `check`, `doctor`, `status`, `keygen`).
- `worker/` — Cloudflare Workers TypeScript emergency fallback server.
- `examples/` — Reference `pulse.toml`, `server.toml`, and `openwrt-router.toml` templates.
- `scripts/` — Windows Administrator Mobile Hotspot ICS helper (`windows-hotspot-tun.ps1`).

## Build & Cross-Compilation

```bash
# Native release build (Windows x86_64 / macOS / Linux)
cargo build --release -p pulse-cli

# Static Linux x86_64 musl build (VPS / Linux desktop)
cargo build --release --target x86_64-unknown-linux-musl -p pulse-cli

# Static Linux ARM64 musl build for OpenWrt / ARM64 routers (~3.8MB, zero libc dependency)
# (using Zig as cross C compiler/linker for ring + musl)
CC_aarch64_unknown_linux_musl=/path/to/zig-cc-arm64-musl \
AR_aarch64_unknown_linux_musl=/path/to/zig-ar \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=/path/to/zig-cc-arm64-musl \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C link-self-contained=no" \
cargo build --release --target aarch64-unknown-linux-musl -p pulse-cli
```

## Cross-Platform TUN Quickstart (`utun#`)

### Windows (Wintun + Mobile Hotspot Wi-Fi Sharing)
1. Place `wintun.dll` (matching arch, from [wintun.net](https://www.wintun.net/)) next to `pulse.exe` and verify with `pulse.exe doctor`.
2. Run in an **Administrator** PowerShell terminal:
   - **Full Host + Hotspot takeover** (`auto_route = true, hotspot_share = true`):
     ```powershell
     .\target\release\pulse.exe run -c pulse-tun.local.toml
     ```
   - **Dedicated Wi-Fi Hotspot-Only ICS sharing** (`auto_route = false, hotspot_share = true`, `0.0.0.0/0` `metric=5000`, Windows host stays on Ethernet while Hotspot phones route through `utun100`):
     ```powershell
     .\scripts\windows-hotspot-tun.ps1 -Config .\pulse-tun.local.toml
     ```

### macOS (`utun#`)
```bash
sudo ./pulse run -c pulse.toml
```
Pulse automatically creates the requested `utun#` (falling back to the next free `utun#` if busy), binds outbound sockets to the physical default interface via `IP_BOUND_IF`, sets split routes (`0.0.0.0/1` + `128.0.0.0/1`), and restores routes cleanly on `Ctrl+C` / `SIGTERM`.

### Linux Desktop & ARM64 OpenWrt Router
```bash
# On OpenWrt, ensure TUN kernel module is installed:
opkg update && opkg install kmod-tun

# Copy static binary `pulse-linux-arm64` -> /usr/bin/pulse and config -> /etc/pulse/pulse.toml
/usr/bin/pulse run -c /etc/pulse/pulse.toml
```
See [examples/openwrt-router.toml](examples/openwrt-router.toml) for a ready-to-use OpenWrt configuration with `utun100`, `outbound_fwmark = 256`, `hotspot_share = true`, and BusyBox-compatible policy routing.

## Tests & Diagnostics

```bash
cargo test --workspace
pulse keygen
pulse check -c examples/pulse.toml
pulse doctor -c examples/pulse.toml
pulse status --api http://127.0.0.1:9090
```
