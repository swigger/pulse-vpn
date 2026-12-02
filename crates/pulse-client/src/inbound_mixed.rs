use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use arc_swap::ArcSwap;
use pulse_core::config::MixedInboundConfig;
use pulse_core::protocol::{TargetAddr, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6};
use pulse_core::socks5::{decode_socks5_udp, encode_socks5_udp_into_slab};
use pulse_core::slab::SlabPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tracing::{debug, info};

use crate::connections::ConnectionTracker;
use crate::dns::DnsEngine;
use crate::outbound::{InboundDatagramReply, OutboundManager};
use crate::router::{RouteTarget, Router};
use crate::sniff::{extract_http_host, extract_tls_sni, looks_like_http_method, parse_host_port};

#[derive(Clone)]
pub struct InboundContext {
    pub router: Arc<ArcSwap<Router>>,
    pub dns: Arc<DnsEngine>,
    pub outbounds: Arc<OutboundManager>,
    pub connections: Arc<ConnectionTracker>,
    pub slab_pool: SlabPool,
}

impl InboundContext {
    /// Restores Fake-IP to domain if target is in Fake-IP pool.
    /// Returns `Ok(None)` on Fake-IP Cache Miss (strict reject per design.md §5.2.5!).
    pub fn resolve_fake_ip_target(&self, target: TargetAddr) -> Option<TargetAddr> {
        match &target {
            TargetAddr::Ipv4(ip, port) => {
                if self.dns.fake_ip_pool().is_fake_ip(IpAddr::V4(*ip)) {
                    match self.dns.fake_ip_pool().lookup_domain(*ip) {
                        Some(domain) => Some(TargetAddr::Domain(domain, *port)),
                        None => {
                            debug!("Fake-IP cache miss strict reject for {ip}:{port}");
                            None
                        }
                    }
                } else {
                    Some(target)
                }
            }
            _ => Some(target),
        }
    }

    pub fn route_target(&self, target: &TargetAddr) -> crate::router::RouteDecision {
        let router = self.router.load();
        match target {
            TargetAddr::Domain(d, _) => router.match_target(RouteTarget::Domain(d)),
            TargetAddr::Ipv4(ip, _) => router.match_target(RouteTarget::Ip(IpAddr::V4(*ip))),
            TargetAddr::Ipv6(ip, _) => router.match_target(RouteTarget::Ip(IpAddr::V6(*ip))),
        }
    }
}

pub async fn run_mixed_inbound(cfg: MixedInboundConfig, ctx: InboundContext) -> Result<()> {
    let listener = TcpListener::bind(&cfg.listen).await?;
    info!(
        "Pulse Mixed Inbound listening on {} (SOCKS4/5 + HTTP/CONNECT + Transparent HTTP/SNI)",
        cfg.listen
    );

    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        if !cfg.allow_lan && !peer.ip().is_loopback() {
            continue;
        }
        let ctx = ctx.clone();
        let sniff = cfg.sniff_http_sni;
        tokio::spawn(async move {
            if let Err(e) = handle_mixed_conn(stream, peer, sniff, ctx).await {
                debug!("mixed conn {peer} ended: {e}");
            }
        });
    }
}

async fn handle_mixed_conn(
    stream: TcpStream,
    peer: SocketAddr,
    sniff_http_sni: bool,
    ctx: InboundContext,
) -> Result<()> {
    let mut peek_buf = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_secs(10), stream.peek(&mut peek_buf)).await??;
    if n == 0 {
        return Ok(());
    }

    match peek_buf[0] {
        0x04 => handle_socks4(stream, peer, ctx).await,
        0x05 => handle_socks5(stream, peer, ctx).await,
        0x16 if n >= 2 && peek_buf[1] == 0x03 && sniff_http_sni => {
            handle_transparent_tls(stream, peer, ctx).await
        }
        _ if n >= 8 && &peek_buf[..8] == b"CONNECT " => {
            handle_http_connect(stream, peer, ctx).await
        }
        _ if looks_like_http_method(&peek_buf[..n]) => {
            handle_http_proxy_or_transparent(stream, peer, ctx).await
        }
        _ => {
            debug!("mixed inbound unknown protocol byte {:#x} from {peer}", peek_buf[0]);
            Ok(())
        }
    }
}

async fn handle_socks4(mut stream: TcpStream, peer: SocketAddr, ctx: InboundContext) -> Result<()> {
    let mut hdr = [0u8; 8];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x04 || hdr[1] != 0x01 {
        let _ = stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
        return Ok(());
    }
    let port = u16::from_be_bytes([hdr[2], hdr[3]]);
    let ip = Ipv4Addr::new(hdr[4], hdr[5], hdr[6], hdr[7]);
    // Read null-terminated USERID
    read_c_string(&mut stream).await?;

    let raw_target = if ip.octets()[0] == 0
        && ip.octets()[1] == 0
        && ip.octets()[2] == 0
        && ip.octets()[3] != 0
    {
        // SOCKS4a domain follows USERID
        let domain = read_c_string(&mut stream).await?;
        TargetAddr::Domain(domain, port)
    } else {
        TargetAddr::Ipv4(ip, port)
    };

    let Some(target) = ctx.resolve_fake_ip_target(raw_target) else {
        let _ = stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
        return Ok(());
    };

    // Reply granted
    stream.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]).await?;
    dispatch_tcp_connection(stream, peer, "mixed-socks4", target, Vec::new(), ctx).await
}

async fn read_c_string(stream: &mut TcpStream) -> Result<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        stream.read_exact(&mut b).await?;
        if b[0] == 0 {
            break;
        }
        out.push(b[0]);
        if out.len() > 256 {
            anyhow::bail!("SOCKS4 string too long");
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

async fn handle_socks5(mut stream: TcpStream, peer: SocketAddr, ctx: InboundContext) -> Result<()> {
    let mut g = [0u8; 2];
    stream.read_exact(&mut g).await?;
    if g[0] != 0x05 {
        return Ok(());
    }
    let nmethods = g[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;
    // No auth required
    stream.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Ok(());
    }
    let cmd = req[1];
    let atyp = req[3];

    let raw_target = match atyp {
        ATYP_IPV4 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await?;
            TargetAddr::Ipv4(
                Ipv4Addr::new(b[0], b[1], b[2], b[3]),
                u16::from_be_bytes([b[4], b[5]]),
            )
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await?;
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[..16]);
            TargetAddr::Ipv6(Ipv6Addr::from(o), u16::from_be_bytes([b[16], b[17]]))
        }
        ATYP_DOMAIN => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize + 2];
            stream.read_exact(&mut b).await?;
            let d = String::from_utf8_lossy(&b[..l[0] as usize]).into_owned();
            let p = u16::from_be_bytes([b[l[0] as usize], b[l[0] as usize + 1]]);
            TargetAddr::Domain(d, p)
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    match cmd {
        0x01 => {
            // CONNECT
            let Some(target) = ctx.resolve_fake_ip_target(raw_target) else {
                let _ = stream
                    .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Ok(());
            };
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            // Attempt 0-RTT initial payload opportunistically if client already buffered data?
            // Keep clean: SOCKS5 client sends application bytes right after receiving reply.
            dispatch_tcp_connection(stream, peer, "mixed-socks5", target, Vec::new(), ctx).await
        }
        0x03 => {
            // UDP ASSOCIATE (local legacy compatibility per design.md §5.1.1)
            handle_socks5_udp_associate(stream, peer, ctx).await
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Ok(())
        }
    }
}

async fn handle_socks5_udp_associate(
    mut ctrl: TcpStream,
    peer: SocketAddr,
    ctx: InboundContext,
) -> Result<()> {
    let local_ip = ctrl.local_addr()?.ip();
    let bind_addr = SocketAddr::new(local_ip, 0);
    let udp_sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    let bound = udp_sock.local_addr()?;

    // Reply with BND.ADDR and BND.PORT
    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, 0x00, 0x00]);
    TargetAddr::from_socket_addr(bound).encode(&mut reply)?;
    ctrl.write_all(&reply).await?;

    let client_port_key = bound.port(); // Unique local relay port serves as stable Pulse ClientPort
    let (reply_tx, mut reply_rx) = mpsc::channel::<InboundDatagramReply>(64);
    let last_client_udp: Arc<parking_lot::Mutex<Option<SocketAddr>>> =
        Arc::new(parking_lot::Mutex::new(None));

    let conn_entry = ctx.connections.register(
        "UDP",
        "mixed-socks5-udp",
        peer.to_string(),
        format!("assoc:{bound}"),
        ctx.router.load().default_outbound().to_string(),
        "SOCKS5-UDP".into(),
    );

    let mut ctrl_buf = [0u8; 16];
    let mut udp_buf = vec![0u8; 2048];
    let cancel = conn_entry.cancel.clone();

    loop {
        tokio::select! {
            _ = cancel.notified() => break,
            res = ctrl.read(&mut ctrl_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
            maybe_reply = reply_rx.recv() => {
                let Some(rep) = maybe_reply else { break; };
                if let InboundDatagramReply::Udp { remote, payload } = rep {
                    let client_udp_opt = *last_client_udp.lock();
                    if let Some(client_udp_addr) = client_udp_opt {
                        // Reverse Fake-IP NAT restore if needed
                        let final_remote = if let Some(fake_ip) =
                            ctx.dns.reverse_nat().lookup(client_udp_addr.ip(), client_port_key)
                        {
                            TargetAddr::Ipv4(fake_ip, remote.port())
                        } else {
                            remote
                        };
                        let mut slab = ctx.slab_pool.alloc();
                        if encode_socks5_udp_into_slab(&final_remote, &payload, &mut slab).is_ok() {
                            let bytes = slab.as_slice();
                            conn_entry.rx_bytes.fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
                            let _ = udp_sock.send_to(bytes, client_udp_addr).await;
                        }
                    }
                }
            }
            res = udp_sock.recv_from(&mut udp_buf) => {
                let (n, from) = match res {
                    Ok(v) => v,
                    Err(_) => break,
                };
                *last_client_udp.lock() = Some(from);
                let (raw_target, payload) = match decode_socks5_udp(&udp_buf[..n]) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                // Record reverse Fake-IP NAT if targeting a Fake-IP
                if let TargetAddr::Ipv4(ip, _) = raw_target {
                    if ctx.dns.fake_ip_pool().is_fake_ip(IpAddr::V4(ip)) {
                        ctx.dns.reverse_nat().record(from.ip(), client_port_key, ip);
                    }
                }
                let Some(target) = ctx.resolve_fake_ip_target(raw_target) else {
                    continue; // Strict drop on Fake-IP cache miss
                };
                let decision = ctx.route_target(&target);
                conn_entry.tx_bytes.fetch_add(payload.len() as u64, std::sync::atomic::Ordering::Relaxed);
                let _ = ctx
                    .outbounds
                    .send_udp(
                        &decision.outbound,
                        from.ip(),
                        client_port_key,
                        target,
                        payload.to_vec(),
                        reply_tx.clone(),
                    )
                    .await;
            }
        }
    }

    ctx.outbounds.unregister_udp_port(client_port_key);
    ctx.connections.unregister(conn_entry.id);
    Ok(())
}

async fn handle_http_connect(
    mut stream: TcpStream,
    peer: SocketAddr,
    ctx: InboundContext,
) -> Result<()> {
    let header_bytes = read_http_headers(&mut stream).await?;
    let text = String::from_utf8_lossy(&header_bytes);
    let first_line = text.lines().next().unwrap_or("");
    let authority = first_line.split_whitespace().nth(1).unwrap_or("");
    let Some((host, port)) = parse_host_port(authority, 443) else {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    };

    let raw_target = parse_target_addr(&host, port);
    let Some(target) = ctx.resolve_fake_ip_target(raw_target) else {
        let _ = stream
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    };

    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    dispatch_tcp_connection(stream, peer, "mixed-http-connect", target, Vec::new(), ctx).await
}

async fn handle_http_proxy_or_transparent(
    mut stream: TcpStream,
    peer: SocketAddr,
    ctx: InboundContext,
) -> Result<()> {
    let raw_req = read_http_headers(&mut stream).await?;
    let text = String::from_utf8_lossy(&raw_req);
    let first_line = text.lines().next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Ok(());
    }
    let method = parts[0];
    let uri = parts[1];
    let version = parts[2];

    let (raw_target, init_data) = if let Some(rest) = uri.strip_prefix("http://") {
        // Explicit HTTP proxy request: rewrite absolute-form URI to origin-form
        let (auth, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let Some((host, port)) = parse_host_port(auth, 80) else {
            return Ok(());
        };
        let mut rebuilt = format!("{method} {path} {version}\r\n");
        let after_first = raw_req
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|i| &raw_req[i + 2..])
            .unwrap_or(&[]);
        // Strip Proxy-Connection header if present
        let rest_str = String::from_utf8_lossy(after_first);
        if let Some((hdrs, body)) = rest_str.split_once("\r\n\r\n") {
            for line in hdrs.split("\r\n") {
                if !line.to_ascii_lowercase().starts_with("proxy-connection:") {
                    rebuilt.push_str(line);
                    rebuilt.push_str("\r\n");
                }
            }
            rebuilt.push_str("\r\n");
            let mut out = rebuilt.into_bytes();
            out.extend_from_slice(body.as_bytes());
            (parse_target_addr(&host, port), out)
        } else {
            (parse_target_addr(&host, port), raw_req)
        }
    } else if let Some((host, port)) = extract_http_host(&raw_req) {
        // Transparent HTTP: extract Host header and forward original bytes verbatim!
        (parse_target_addr(&host, port), raw_req)
    } else {
        return Ok(());
    };

    let Some(target) = ctx.resolve_fake_ip_target(raw_target) else {
        let _ = stream
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    };

    dispatch_tcp_connection(stream, peer, "mixed-http", target, init_data, ctx).await
}

async fn handle_transparent_tls(
    mut stream: TcpStream,
    peer: SocketAddr,
    ctx: InboundContext,
) -> Result<()> {
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await??;
    if n == 0 {
        return Ok(());
    }
    buf.truncate(n);
    let Some(sni) = extract_tls_sni(&buf) else {
        debug!("transparent TLS from {peer} had no SNI");
        return Ok(());
    };
    let target = TargetAddr::Domain(sni, 443);
    // 0-RTT passthrough: pass the entire ClientHello as `init_data`!
    dispatch_tcp_connection(stream, peer, "mixed-https-sni", target, buf, ctx).await
}

async fn read_http_headers(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                anyhow::bail!("EOF reading HTTP headers");
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok::<(), anyhow::Error>(());
            }
            if buf.len() > 16_384 {
                anyhow::bail!("HTTP header too large");
            }
        }
    })
    .await??;
    Ok(buf)
}

pub fn parse_target_addr(host: &str, port: u16) -> TargetAddr {
    if let Ok(ip) = host.parse::<IpAddr>() {
        TargetAddr::from_ip_port(ip, port)
    } else {
        TargetAddr::Domain(host.to_string(), port)
    }
}

pub async fn dispatch_tcp_connection<S>(
    stream: S,
    peer: SocketAddr,
    inbound_name: &str,
    target: TargetAddr,
    init_data: Vec<u8>,
    ctx: InboundContext,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let decision = ctx.route_target(&target);
    let effective = ctx.outbounds.resolve_effective_tag(&decision.outbound);
    let entry = ctx.connections.register(
        "TCP",
        inbound_name,
        peer.to_string(),
        target.to_string(),
        effective,
        decision.matched_rule,
    );

    let res = ctx
        .outbounds
        .dial_tcp_and_relay(
            &decision.outbound,
            target,
            init_data,
            stream,
            &entry.tx_bytes,
            &entry.rx_bytes,
            entry.cancel.clone(),
        )
        .await;

    ctx.connections.unregister(entry.id);
    res
}
