# Pulse — Userspace L7 Proxy & VPN

Pulse is a low-memory, high-throughput userspace L7 proxy and VPN system built in Rust (+ TypeScript for Cloudflare Workers emergency fallback), implementing the architecture specified in [design.md](design.md).

## Architecture Overview

- **Mode 1 — VPS Native (`pulse-native`)**: 0-RTT AEAD native TCP + single-port pure UDP & ICMP Echo with Full-Cone NAT, NAT roaming (`[ROAM]`), and 128-bit sliding-window anti-replay.
- **Mode 2 — Cloudflare Relay (`pulse-ws`)**: TLS WebSocket over Cloudflare CDN (Orange Cloud, with optional preferred `edge_ip` + custom SNI/Host) or Cloudflare Tunnel (`cloudflared`), with independent WSS per TCP flow (`Cmd = 0x01`) and persistent UDP-over-TCP (`Cmd = 0x02`) protected by:
  - Deterministic `udp = true | false` configuration (zero blackhole probing).
  - Protocol-layer QUIC detection & silent ingress drop (IETF QUIC v1/v2/Drafts/Q050 + RFC 9287 Grease + Legacy gQUIC Q046/Q043 + Negative Flow Cache) to force browsers onto native TCP.
  - Symmetric shallow-queue congestion control (`TCP_NODELAY`, tight `SO_SNDBUF`, `TCP_NOTSENT_LOWAT`, 75% soft watermark reserving 25% for DNS/Keepalive, non-blocking ingress drop, stall watchdog).
  - `SessionID` seamless NAT rebinding (`[UOT-REBIND]`) across Cloudflare disconnects and Ping/Pong keepalive.
- **Mode 3 — Cloudflare Workers Emergency Fallback (`worker/`)**: TypeScript Worker using WebCrypto (`HKDF-SHA256` + `AES-128-GCM`) and `cloudflare:sockets` for pure-TCP fallback (`Cmd = 0x01`).
- **Client Inbounds**: Single-port Mixed Proxy (SOCKS4/4a, SOCKS5 `CONNECT` & `UDP ASSOCIATE`, HTTP `CONNECT`, transparent HTTP `Host`, transparent HTTPS TLS SNI), Linux `TPROXY` (TCP + UDP `IP_RECVORIGDSTADDR`), and TUN (`smoltcp` TCP + direct UDP/ICMP bypass, hotspot share, `any:53` DNS hijack).
- **Built-in DNS & Zero-Lookup L7 Router**: Hardcoded `localhost` / `*.localhost` protection, `fixed_hosts_map`, Fake-IP pool (`198.18.0.3-198.18.255.254`) with strict cache-miss rejection and reverse UDP/ICMP NAT restore, and strict-type routing rules with zero implicit DNS lookups.
- **Server Upstream Dispatcher**: Supports `direct` (Full-Cone NAT + unprivileged ICMP Echo) and authenticated RFC 1928 `socks5` (`CONNECT` + deterministic `UDP ASSOCIATE`, automatic `0.0.0.0` `BND.ADDR` substitution, ICMP bypass or drop).

## Workspace Layout

- `crates/pulse-core` — Wire protocol, HKDF/AEAD crypto (`AES-128-GCM`, `ChaCha20-Poly1305`), anti-replay, 2048B Slab buffer pool, QUIC detector, UoT congestion guard, SOCKS5 upstream client, config validation, metrics.
- `crates/pulse-server` — VPS server (Native TCP/UDP, WS + 404 camouflage, UoT SessionID rebind engine, Direct/SOCKS5/ICMP upstream dispatcher).
- `crates/pulse-client` — Client (Mixed/TPROXY/TUN inbounds, Built-in DNS + Fake-IP, Zero-lookup Router, Native/WS/Failover outbounds, REST + WebSocket Control API).
- `crates/pulse-cli` — Unified `pulse` binary (`run`, `server`, `check`, `doctor`, `status`, `keygen`).
- `worker/` — Cloudflare Workers TypeScript emergency fallback server.
- `examples/` — Reference `pulse.toml` and `server.toml` templates.

## Build & Run

```bash
# Build optimized stripped release binary (~3.8MB Windows / ~4.7MB static Linux musl)
cargo build --release -p pulse-cli

# Static Linux musl build (router / VPS)
cargo build --release --target x86_64-unknown-linux-musl -p pulse-cli

# Generate a 32-byte Base64 PSK
pulse keygen

# Validate configurations
pulse check -c examples/pulse.toml
pulse check -c examples/server.toml

# Run VPS server / Client
pulse server -c server.toml
pulse run -c pulse.toml

# Diagnose host environment & inspect live status
pulse doctor -c pulse.toml
pulse status --api http://127.0.0.1:9090
```

## Tests

```bash
cargo test --workspace
```
