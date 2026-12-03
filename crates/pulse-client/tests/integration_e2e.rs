use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use pulse_client::connections::ConnectionTracker;
use pulse_client::dns::DnsEngine;
use pulse_client::inbound_mixed::{InboundContext, run_mixed_inbound};
use pulse_client::inbound_tun::{
    build_ipv4_udp_packet, parse_ipv4, TunPacketProcessor,
};
use pulse_client::outbound::OutboundManager;
use pulse_client::router::{RouteTarget, Router};
use pulse_client::sniff::{extract_http_host, extract_tls_sni};
use pulse_client::PulseClient;
use pulse_core::config::{ClientConfig, DnsConfig, RoutingConfig, ServerConfig, TunInboundConfig};
use pulse_core::crypto::Psk;
use pulse_core::metrics::PulseMetrics;
use pulse_core::protocol::TargetAddr;
use pulse_core::slab::SlabPool;
use pulse_core::socks5::{decode_socks5_udp, encode_socks5_udp_into_slab};
use pulse_server::PulseServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

async fn free_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

async fn free_tcp_and_udp_port() -> u16 {
    for _ in 0..64 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        if UdpSocket::bind(("127.0.0.1", port)).await.is_ok() {
            return port;
        }
    }
    free_tcp_port().await
}

async fn free_udp_port() -> u16 {
    let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    u.local_addr().unwrap().port()
}

async fn spawn_tcp_echo_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_udp_echo_server() -> SocketAddr {
    let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = u.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = u.recv_from(&mut buf).await {
            let _ = u.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

/// Mock authenticated RFC 1928 SOCKS5 server supporting TCP CONNECT & UDP ASSOCIATE
/// (returning 0.0.0.0 in BND.ADDR to verify automatic server-IP substitution!).
async fn spawn_mock_socks5_server(user: &'static str, pass: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut g = [0u8; 2];
                if s.read_exact(&mut g).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; g[1] as usize];
                if s.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if s.write_all(&[0x05, 0x02]).await.is_err() {
                    return;
                }
                let mut ah = [0u8; 2];
                if s.read_exact(&mut ah).await.is_err() {
                    return;
                }
                let mut ubuf = vec![0u8; ah[1] as usize];
                if s.read_exact(&mut ubuf).await.is_err() {
                    return;
                }
                let mut pl = [0u8; 1];
                if s.read_exact(&mut pl).await.is_err() {
                    return;
                }
                let mut pbuf = vec![0u8; pl[0] as usize];
                if s.read_exact(&mut pbuf).await.is_err() {
                    return;
                }
                if ubuf != user.as_bytes() || pbuf != pass.as_bytes() {
                    let _ = s.write_all(&[0x01, 0x01]).await;
                    return;
                }
                let _ = s.write_all(&[0x01, 0x00]).await;

                let mut req = [0u8; 4];
                if s.read_exact(&mut req).await.is_err() {
                    return;
                }
                let target = match req[3] {
                    1 => {
                        let mut b = [0u8; 6];
                        s.read_exact(&mut b).await.unwrap();
                        TargetAddr::Ipv4(
                            Ipv4Addr::new(b[0], b[1], b[2], b[3]),
                            u16::from_be_bytes([b[4], b[5]]),
                        )
                    }
                    3 => {
                        let mut dl = [0u8; 1];
                        s.read_exact(&mut dl).await.unwrap();
                        let mut b = vec![0u8; dl[0] as usize + 2];
                        s.read_exact(&mut b).await.unwrap();
                        TargetAddr::Domain(
                            String::from_utf8_lossy(&b[..dl[0] as usize]).into_owned(),
                            u16::from_be_bytes([b[dl[0] as usize], b[dl[0] as usize + 1]]),
                        )
                    }
                    _ => return,
                };

                match req[1] {
                    0x01 => {
                        let dst = match target {
                            TargetAddr::Ipv4(ip, p) => SocketAddr::new(IpAddr::V4(ip), p),
                            TargetAddr::Domain(h, p) => {
                                tokio::net::lookup_host((h.as_str(), p))
                                    .await
                                    .unwrap()
                                    .next()
                                    .unwrap()
                            }
                            _ => return,
                        };
                        let mut remote = TcpStream::connect(dst).await.unwrap();
                        let _ = s
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut remote).await;
                    }
                    0x03 => {
                        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        let rport = relay.local_addr().unwrap().port();
                        // Intentionally return 0.0.0.0 so Pulse server must substitute SOCKS5 server IP!
                        let mut rep = vec![0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0];
                        rep.extend_from_slice(&rport.to_be_bytes());
                        let _ = s.write_all(&rep).await;

                        let out = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        let last_cli = Arc::new(parking_lot::Mutex::new(None::<SocketAddr>));
                        let r2 = relay.clone();
                        let o2 = out.clone();
                        let lc2 = last_cli.clone();
                        let t1 = tokio::spawn(async move {
                            let mut buf = [0u8; 2048];
                            while let Ok((n, from)) = r2.recv_from(&mut buf).await {
                                *lc2.lock() = Some(from);
                                if let Ok((dst_t, payload)) = decode_socks5_udp(&buf[..n]) {
                                    if let Some(sa) = dst_t.to_socket_addr() {
                                        let _ = o2.send_to(payload, sa).await;
                                    }
                                }
                            }
                        });
                        let r3 = relay.clone();
                        let o3 = out.clone();
                        let lc3 = last_cli.clone();
                        let pool = SlabPool::new(4, 8);
                        let t2 = tokio::spawn(async move {
                            let mut buf = [0u8; 2048];
                            while let Ok((n, from)) = o3.recv_from(&mut buf).await {
                                let cli_opt = *lc3.lock();
                                if let Some(cli) = cli_opt {
                                    let mut slab = pool.alloc();
                                    if encode_socks5_udp_into_slab(
                                        &TargetAddr::from_socket_addr(from),
                                        &buf[..n],
                                        &mut slab,
                                    )
                                    .is_ok()
                                    {
                                        let _ = r3.send_to(slab.as_slice(), cli).await;
                                    }
                                }
                            }
                        });
                        let mut b = [0u8; 8];
                        while let Ok(n) = s.read(&mut b).await {
                            if n == 0 {
                                break;
                            }
                        }
                        t1.abort();
                        t2.abort();
                    }
                    _ => {}
                }
            });
        }
    });
    addr
}

#[test]
fn test_router_strict_zero_lookup_and_sniffers() {
    let router = Router::from_config(&RoutingConfig {
        default_outbound: "failover".into(),
        rules: vec![
            "GEOSITE,CN,DIRECT".into(),
            "DOMAIN-SUFFIX,example.com,vps-main".into(),
            "IP-CIDR,192.168.0.0/16,DIRECT".into(),
            "GEOIP,CN,DIRECT".into(),
            "MATCH,failover".into(),
        ],
    });

    // Domain targets match domain rules & skip IP rules
    assert_eq!(
        router.match_target(RouteTarget::Domain("www.baidu.com")).outbound,
        "DIRECT"
    );
    assert_eq!(
        router.match_target(RouteTarget::Domain("api.example.com")).outbound,
        "vps-main"
    );
    assert_eq!(
        router.match_target(RouteTarget::Domain("google.com")).outbound,
        "failover"
    );
    // IP targets match IP rules & skip domain rules
    assert_eq!(
        router
            .match_target(RouteTarget::Ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5))))
            .outbound,
        "DIRECT"
    );
    assert_eq!(
        router
            .match_target(RouteTarget::Ip(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))))
            .outbound,
        "DIRECT"
    );
    assert_eq!(
        router
            .match_target(RouteTarget::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))))
            .outbound,
        "failover"
    );

    // HTTP Host extraction
    let http_req = b"GET /test HTTP/1.1\r\nHost: api.pulse.dev:8080\r\n\r\n";
    assert_eq!(
        extract_http_host(http_req),
        Some(("api.pulse.dev".into(), 8080))
    );

    // Minimal synthetic TLS ClientHello with SNI "tls.example.org"
    let sni_host = b"tls.example.org";
    let mut sni_ext = Vec::new();
    let list_len = (1 + 2 + sni_host.len()) as u16;
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
    sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_host);

    let mut ch_body = Vec::new();
    ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    ch_body.extend_from_slice(&[0u8; 32]); // Random
    ch_body.push(0); // SessionID len
    ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // Cipher suites
    ch_body.extend_from_slice(&[0x01, 0x00]); // Compression
    ch_body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&sni_ext);

    let mut handshake = vec![0x01, 0x00];
    handshake.extend_from_slice(&(ch_body.len() as u16).to_be_bytes());
    handshake.extend_from_slice(&ch_body);

    let mut tls_rec = vec![0x16, 0x03, 0x01];
    tls_rec.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    tls_rec.extend_from_slice(&handshake);

    assert_eq!(extract_tls_sni(&tls_rec), Some("tls.example.org".into()));
}

#[tokio::test]
async fn test_builtin_dns_engine_and_tun_bypass() {
    let mut dns_cfg = DnsConfig::default();
    dns_cfg.enable = true;
    dns_cfg
        .fixed_hosts_map
        .insert("nas.home".into(), "192.168.1.100".into());

    let router = Arc::new(ArcSwap::from_pointee(Router::from_config(&RoutingConfig {
        default_outbound: "vps-main".into(),
        rules: vec!["DOMAIN-SUFFIX,cn,DIRECT".into(), "MATCH,vps-main".into()],
    })));
    let dns = Arc::new(
        DnsEngine::new(
            dns_cfg,
            router.clone(),
            false, // ipv6 = false -> AAAA NODATA for non-localhost
            0,
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap(),
    );

    let build_query = |name: &str, rtype: RecordType| {
        let mut msg = Message::new();
        msg.set_id(0x1122);
        msg.set_recursion_desired(true);
        msg.add_query(Query::query(Name::from_ascii(name).unwrap(), rtype));
        msg.to_vec().unwrap()
    };

    // 1. Hardcoded localhost & *.localhost -> 127.0.0.1 / ::1
    let r_local = Message::from_vec(
        &dns.handle_dns_packet(&build_query("sub.localhost.", RecordType::A))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(r_local.answers().len(), 1);
    assert_eq!(
        r_local.answers()[0].data(),
        Some(&RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::LOCALHOST)))
    );

    // 2. fixed_hosts_map -> static IP
    let r_nas = Message::from_vec(
        &dns.handle_dns_packet(&build_query("nas.home.", RecordType::A))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        r_nas.answers()[0].data(),
        Some(&RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(
            192, 168, 1, 100
        ))))
    );

    // 3. ipv6=false -> AAAA returns NODATA for non-localhost
    let r_aaaa = Message::from_vec(
        &dns.handle_dns_packet(&build_query("google.com.", RecordType::AAAA))
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(r_aaaa.answers().is_empty());

    // 4. Fake-IP allocation in 198.18.0.3+ and bi-directional lookup
    let r_fake = Message::from_vec(
        &dns.handle_dns_packet(&build_query("openai.com.", RecordType::A))
            .await
            .unwrap(),
    )
    .unwrap();
    let Some(RData::A(a_rec)) = r_fake.answers()[0].data() else {
        panic!("expected A record");
    };
    let fake_ip = a_rec.0;
    assert!(dns.fake_ip_pool().is_fake_ip(IpAddr::V4(fake_ip)));
    assert_eq!(
        dns.fake_ip_pool().lookup_domain(fake_ip),
        Some("openai.com".into())
    );
    // Unallocated Fake-IP -> Cache Miss returns None
    assert_eq!(
        dns.fake_ip_pool()
            .lookup_domain(Ipv4Addr::new(198, 18, 99, 99)),
        None
    );

    // 5. TUN packet processor: DNS hijack (`any:53`) + Fake-IP Cache Miss TCP RST!
    let psk = Psk::generate().to_base64();
    let cli_cfg = ClientConfig::from_toml_str(&format!(
        r#"
[[outbounds]]
tag = "n1"
type = "pulse-native"
server = "127.0.0.1"
port = 1
psk = "{psk}"
[routing]
default_outbound = "n1"
"#
    ))
    .unwrap();
    let metrics = Arc::new(PulseMetrics::default());
    let slab_pool = SlabPool::new(4, 8);
    let outbounds = OutboundManager::from_config(
        &cli_cfg,
        slab_pool.clone(),
        metrics,
        dns.clone(),
        Arc::new(AtomicBool::new(true)),
    )
    .unwrap();
    let ctx = InboundContext {
        router,
        dns: dns.clone(),
        outbounds,
        connections: Arc::new(ConnectionTracker::new()),
        slab_pool,
    };

    let (tun_tx, mut tun_rx) = mpsc::channel::<Vec<u8>>(16);
    let mut tun_cfg = TunInboundConfig::default();
    tun_cfg.enable = true;
    tun_cfg.icmp_echo = "fake_reply".into();
    let mut proc = TunPacketProcessor::new(tun_cfg, ctx, tun_tx);

    // DNS query from hotspot device (192.168.137.50) to 8.8.8.8:53 must be hijacked!
    let dns_pkt = build_ipv4_udp_packet(
        Ipv4Addr::new(192, 168, 137, 50),
        55555,
        Ipv4Addr::new(8, 8, 8, 8),
        53,
        &build_query("nas.home.", RecordType::A),
    );
    proc.handle_packet(dns_pkt).await;
    let reply_raw = tokio::time::timeout(Duration::from_secs(2), tun_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let parsed = parse_ipv4(&reply_raw).unwrap();
    assert_eq!(parsed.src_ip, Ipv4Addr::new(8, 8, 8, 8));
    assert_eq!(parsed.dst_ip, Ipv4Addr::new(192, 168, 137, 50));
    assert_eq!(parsed.protocol, 17);

    // TCP SYN to unmapped Fake-IP 198.18.99.99 -> immediate TCP RST!
    let mut syn = vec![0u8; 40];
    syn[0] = 0x45;
    syn[2..4].copy_from_slice(&40u16.to_be_bytes());
    syn[8] = 64;
    syn[9] = 6;
    syn[12..16].copy_from_slice(&[198, 18, 0, 1]);
    syn[16..20].copy_from_slice(&[198, 18, 99, 99]);
    syn[20..22].copy_from_slice(&40000u16.to_be_bytes());
    syn[22..24].copy_from_slice(&443u16.to_be_bytes());
    syn[32] = 0x50;
    syn[33] = 0x02; // SYN
    proc.handle_packet(syn).await;
    let rst_raw = tokio::time::timeout(Duration::from_secs(1), tun_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let rst_ip = parse_ipv4(&rst_raw).unwrap();
    assert_eq!(rst_ip.protocol, 6);
    assert_eq!(rst_ip.payload[13] & 0x04, 0x04); // RST flag set!
}

#[tokio::test]
async fn test_tun_utun_naming_icmp_and_multidevice_hotspot_udp() {
    use pulse_client::tun_driver::parse_utun_unit;

    // 1. Verify cross-platform utun# default naming & parser
    let default_tun = TunInboundConfig::default();
    assert_eq!(default_tun.interface_name, "utun100");
    assert_eq!(parse_utun_unit("utun0"), Some(0));
    assert_eq!(parse_utun_unit("utun88"), Some(88));
    assert_eq!(parse_utun_unit("utun100"), Some(100));
    assert_eq!(parse_utun_unit("utun"), None);
    assert_eq!(parse_utun_unit("pulse0"), None);
    assert_eq!(parse_utun_unit("utun12x"), None);

    // 2. Verify gateway/DNS ICMP ping reply + multi-device hotspot UDP port collision isolation
    let udp_echo = spawn_udp_echo_server().await;
    let psk = Psk::generate().to_base64();
    let cli_cfg = ClientConfig::from_toml_str(&format!(
        r#"
[[outbounds]]
tag = "n1"
type = "pulse-native"
server = "127.0.0.1"
port = 1
psk = "{psk}"
[routing]
default_outbound = "DIRECT"
rules = ["MATCH,DIRECT"]
"#
    ))
    .unwrap();
    let router = Arc::new(ArcSwap::from_pointee(Router::from_config(&cli_cfg.routing)));
    let active_udp = Arc::new(AtomicBool::new(true));
    let dns = Arc::new(
        DnsEngine::new(cli_cfg.dns.clone(), router.clone(), false, 0, active_udp.clone()).unwrap(),
    );
    let metrics = Arc::new(PulseMetrics::default());
    let slab_pool = SlabPool::new(4, 8);
    let outbounds = OutboundManager::from_config(
        &cli_cfg,
        slab_pool.clone(),
        metrics,
        dns.clone(),
        active_udp,
    )
    .unwrap();
    let ctx = InboundContext {
        router,
        dns,
        outbounds,
        connections: Arc::new(ConnectionTracker::new()),
        slab_pool,
    };

    let (tun_tx, mut tun_rx) = mpsc::channel::<Vec<u8>>(32);
    let mut tun_cfg = TunInboundConfig::default();
    tun_cfg.enable = true;
    tun_cfg.icmp_echo = "drop".into(); // Even when icmp_echo="drop", local gw/dns MUST reply!
    let mut proc = TunPacketProcessor::new(tun_cfg, ctx, tun_tx);

    // Ping TUN gateway 198.18.0.1 from hotspot phone 192.168.137.10
    let mut ping = vec![0u8; 32];
    ping[0] = 0x45;
    ping[2..4].copy_from_slice(&32u16.to_be_bytes());
    ping[8] = 64;
    ping[9] = 1; // ICMP
    ping[12..16].copy_from_slice(&[192, 168, 137, 10]);
    ping[16..20].copy_from_slice(&[198, 18, 0, 1]);
    ping[20] = 8; // Echo Request
    ping[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
    ping[26..28].copy_from_slice(&0x0001u16.to_be_bytes());
    ping[28..32].copy_from_slice(b"PING");
    proc.handle_packet(ping).await;

    let pong_raw = tokio::time::timeout(Duration::from_secs(1), tun_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let pong = parse_ipv4(&pong_raw).unwrap();
    assert_eq!(pong.protocol, 1);
    assert_eq!(pong.src_ip, Ipv4Addr::new(198, 18, 0, 1));
    assert_eq!(pong.dst_ip, Ipv4Addr::new(192, 168, 137, 10));
    assert_eq!(pong.payload[0], 0); // Echo Reply
    assert_eq!(&pong.payload[8..12], b"PING");

    // Two hotspot phones (192.168.137.10 and 192.168.137.20) using IDENTICAL src_port=50000!
    let IpAddr::V4(echo_ip) = udp_echo.ip() else {
        panic!("expected ipv4 echo");
    };
    let pkt1 = build_ipv4_udp_packet(
        Ipv4Addr::new(192, 168, 137, 10),
        50000,
        echo_ip,
        udp_echo.port(),
        b"phone-A",
    );
    let pkt2 = build_ipv4_udp_packet(
        Ipv4Addr::new(192, 168, 137, 20),
        50000,
        echo_ip,
        udp_echo.port(),
        b"phone-B",
    );
    proc.handle_packet(pkt1).await;
    proc.handle_packet(pkt2).await;

    let mut got_a = false;
    let mut got_b = false;
    for _ in 0..2 {
        let r = tokio::time::timeout(Duration::from_secs(2), tun_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ip = parse_ipv4(&r).unwrap();
        assert_eq!(ip.protocol, 17);
        let payload = &ip.payload[8..];
        if ip.dst_ip == Ipv4Addr::new(192, 168, 137, 10) && payload == b"phone-A" {
            got_a = true;
        }
        if ip.dst_ip == Ipv4Addr::new(192, 168, 137, 20) && payload == b"phone-B" {
            got_b = true;
        }
    }
    assert!(got_a && got_b, "both hotspot phones must receive isolated UDP replies");
}

#[tokio::test]
async fn test_full_e2e_native_ws_uot_socks5_quic_and_api() {
    let psk = Psk::generate().to_base64();
    let tcp_echo = spawn_tcp_echo_server().await;
    let udp_echo = spawn_udp_echo_server().await;
    let mock_s5 = spawn_mock_socks5_server("testuser", "testpass").await;

    let native_port = free_tcp_and_udp_port().await;
    let ws_port = free_tcp_port().await;
    let mixed_port = free_tcp_port().await;
    let api_port = free_tcp_port().await;

    // Start Pulse VPS Server with BOTH Native + WS enabled, backed by our mock upstream SOCKS5 (udp=true)!
    let srv_toml = format!(
        r#"
[server]
log_level = "warn"
psk = "{psk}"
cipher = "aes-128-gcm"
udp_nat_timeout = 30
max_udp_mappings_per_session = 64
icmp_outbound = "drop"

[server.native]
enable = true
listen_tcp = "127.0.0.1:{native_port}"
listen_udp = "127.0.0.1:{native_port}"

[server.ws]
enable = true
listen = "127.0.0.1:{ws_port}"
path = "/ws/secret123"
tls_enable = false

[upstream]
type = "socks5"
udp = true

[upstream.socks5]
server = "127.0.0.1"
port = {}
username = "testuser"
password = "testpass"
"#,
        mock_s5.port()
    );
    let srv = PulseServer::new(ServerConfig::from_toml_str(&srv_toml).unwrap()).unwrap();
    let srv_task = tokio::spawn(async move {
        let _ = srv.run().await;
    });

    // Start Pulse Client with Native + WS-UoT + WS-NoUDP nodes, failover group, Mixed inbound & Control API!
    let cli_toml = format!(
        r#"
[general]
log_level = "warn"
control_listen = "127.0.0.1:{api_port}"
ipv6 = false

[inbounds.mixed]
enable = true
listen = "127.0.0.1:{mixed_port}"
allow_lan = true
sniff_http_sni = true

[[outbounds]]
tag = "vps-native"
type = "pulse-native"
server = "127.0.0.1"
port = {native_port}
psk = "{psk}"
cipher = "aes-128-gcm"
udp = true

[[outbounds]]
tag = "cf-relay"
type = "pulse-ws"
url = "ws://127.0.0.1:{ws_port}/ws/secret123"
psk = "{psk}"
cipher = "aes-128-gcm"
udp = true
uot_drop_quic = true

[[outbounds]]
tag = "cf-noudp"
type = "pulse-ws"
url = "ws://127.0.0.1:{ws_port}/ws/secret123"
psk = "{psk}"
cipher = "aes-128-gcm"
udp = false
udp_disabled_action = "drop"

[[outbound_groups]]
tag = "failover"
type = "failover"
members = ["vps-native", "cf-relay", "cf-noudp"]
health_check_interval = 60

[routing]
default_outbound = "failover"
rules = ["MATCH,failover"]
"#
    );
    let cli = PulseClient::new(ClientConfig::from_toml_str(&cli_toml).unwrap(), None).unwrap();
    let cli_task = tokio::spawn(async move {
        let _ = cli.run().await;
    });

    tokio::time::sleep(Duration::from_millis(250)).await;

    // 1. Verify WS 404 camouflage on wrong path / plain HTTP
    let http_client = reqwest::Client::new();
    let cam = http_client
        .get(format!("http://127.0.0.1:{ws_port}/wrong"))
        .send()
        .await
        .unwrap();
    assert_eq!(cam.status(), 404);
    assert!(cam.text().await.unwrap().contains("404 Not Found"));

    // 2. Test Mode 1 (Native TCP + Single-port UDP via Upstream SOCKS5) through Mixed SOCKS5 & HTTP CONNECT
    test_socks5_tcp_echo(mixed_port, tcp_echo, b"hello-native-tcp").await;
    test_http_connect_echo(mixed_port, tcp_echo, b"hello-http-connect").await;
    test_socks5_udp_echo(mixed_port, udp_echo, b"hello-native-udp", true).await;

    // 3. Switch live via Control API to Mode 2 (`cf-relay` WS + UoT)
    let sw_resp = http_client
        .post(format!("http://127.0.0.1:{api_port}/api/v1/nodes/switch"))
        .json(&serde_json::json!({ "group": "failover", "node": "cf-relay" }))
        .send()
        .await
        .unwrap();
    assert!(sw_resp.status().is_success());

    test_socks5_tcp_echo(mixed_port, tcp_echo, b"hello-ws-tcp").await;
    test_socks5_udp_echo(mixed_port, udp_echo, b"hello-uot-udp", true).await;

    // 4. Send synthetic QUIC v1 Initial via SOCKS5 UDP -> MUST be dropped by UoT QUIC guard!
    let mut quic_init = vec![0u8; 1200];
    quic_init[0] = 0xC0;
    quic_init[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes());
    quic_init[5] = 8;
    quic_init[14] = 8;
    quic_init[23] = 0;
    let rem = (1200 - 26) as u16;
    quic_init[24..26].copy_from_slice(&(0x4000 | rem).to_be_bytes());
    test_socks5_udp_echo(mixed_port, udp_echo, &quic_init, false).await;

    // 5. Switch to `cf-noudp` (`udp=false`) -> TCP succeeds, UDP dropped (`uot_dropped_disabled`)
    http_client
        .post(format!("http://127.0.0.1:{api_port}/api/v1/nodes/switch"))
        .json(&serde_json::json!({ "group": "failover", "node": "cf-noudp" }))
        .send()
        .await
        .unwrap();
    test_socks5_tcp_echo(mixed_port, tcp_echo, b"hello-noudp-tcp").await;
    test_socks5_udp_echo(mixed_port, udp_echo, b"should-be-dropped", false).await;

    // 6. Verify Control API `/api/v1/status` reports metrics accurately!
    let status: pulse_client::api::StatusResponse = http_client
        .get(format!("http://127.0.0.1:{api_port}/api/v1/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status.active_outbound, "cf-noudp");
    assert!(status.metrics.tcp_tx_bytes > 0);
    assert!(status.metrics.udp_tx_bytes > 0);
    assert!(status.metrics.uot_dropped_quic >= 1);
    assert!(status.metrics.uot_dropped_disabled >= 1);

    let _ = (free_udp_port, run_mixed_inbound);
    cli_task.abort();
    srv_task.abort();
}

async fn test_socks5_tcp_echo(mixed_port: u16, target: SocketAddr, msg: &[u8]) {
    let mut s = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00];
    TargetAddr::from_socket_addr(target).encode(&mut req).unwrap();
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);

    s.write_all(msg).await.unwrap();
    let mut out = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out, msg);
}

async fn test_http_connect_echo(mixed_port: u16, target: SocketAddr, msg: &[u8]) {
    let mut s = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
    let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut hdr = [0u8; 64];
    let n = s.read(&mut hdr).await.unwrap();
    assert!(String::from_utf8_lossy(&hdr[..n]).contains("200 Connection Established"));

    s.write_all(msg).await.unwrap();
    let mut out = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out, msg);
}

async fn test_socks5_udp_echo(
    mixed_port: u16,
    target: SocketAddr,
    payload: &[u8],
    expect_reply: bool,
) {
    let mut ctrl = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut g = [0u8; 2];
    ctrl.read_exact(&mut g).await.unwrap();
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);
    let relay_ip = Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]);
    let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
    let relay_addr = SocketAddr::new(IpAddr::V4(relay_ip), relay_port);

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = SlabPool::new(2, 4);
    let mut slab = pool.alloc();
    encode_socks5_udp_into_slab(&TargetAddr::from_socket_addr(target), payload, &mut slab)
        .unwrap();
    udp.send_to(slab.as_slice(), relay_addr).await.unwrap();

    let mut recv = vec![0u8; 2048];
    let res = tokio::time::timeout(
        Duration::from_millis(if expect_reply { 2500 } else { 400 }),
        udp.recv_from(&mut recv),
    )
    .await;

    if expect_reply {
        let (n, _) = res.expect("expected UDP echo reply").unwrap();
        let (_, echoed) = decode_socks5_udp(&recv[..n]).unwrap();
        assert_eq!(echoed, payload);
    } else {
        assert!(res.is_err(), "expected UDP datagram to be dropped");
    }
}
