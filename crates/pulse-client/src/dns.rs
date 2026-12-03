use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use arc_swap::ArcSwap;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use lru::LruCache;
use parking_lot::Mutex;
use pulse_core::config::{parse_fake_ip_range, DnsConfig};
use pulse_core::uot_queue::connect_tcp_with_mark;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tracing::{debug, info, warn};

use crate::router::{wildcard_matches, RouteTarget, Router};

/// Bi-directional LRU Fake-IP pool (`198.18.0.3 ~ 198.18.255.254` per design.md §5.2).
pub struct FakeIpPool {
    start: u32,
    end: u32,
    inner: Mutex<FakeIpPoolInner>,
}

struct FakeIpPoolInner {
    next_cursor: u32,
    domain_to_ip: LruCache<String, Ipv4Addr>,
    ip_to_domain: LruCache<Ipv4Addr, String>,
}

impl FakeIpPool {
    pub fn new(start: Ipv4Addr, end: Ipv4Addr) -> Self {
        let s = u32::from(start);
        let e = u32::from(end);
        let cap = ((e - s + 1) as usize).min(65_532).max(1);
        let nz = NonZeroUsize::new(cap).unwrap();
        Self {
            start: s,
            end: e,
            inner: Mutex::new(FakeIpPoolInner {
                next_cursor: s,
                domain_to_ip: LruCache::new(nz),
                ip_to_domain: LruCache::new(nz),
            }),
        }
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let v = u32::from(v4);
                v >= self.start && v <= self.end
            }
            IpAddr::V6(_) => false,
        }
    }

    pub fn allocate(&self, domain: &str) -> Ipv4Addr {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut g = self.inner.lock();
        if let Some(&ip) = g.domain_to_ip.get(&key) {
            g.ip_to_domain.get(&ip);
            return ip;
        }
        let ip = Ipv4Addr::from(g.next_cursor);
        g.next_cursor = if g.next_cursor >= self.end {
            self.start
        } else {
            g.next_cursor + 1
        };
        if let Some(old_domain) = g.ip_to_domain.pop(&ip) {
            g.domain_to_ip.pop(&old_domain);
        }
        g.domain_to_ip.put(key.clone(), ip);
        g.ip_to_domain.put(ip, key);
        ip
    }

    /// Returns `Some(domain)` if `ip` is in the Fake-IP pool and mapped;
    /// `None` on cache miss (caller MUST strictly reject if `is_fake_ip(ip)` is true!).
    pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<String> {
        let mut g = self.inner.lock();
        if let Some(d) = g.ip_to_domain.get(&ip).cloned() {
            g.domain_to_ip.get(&d);
            Some(d)
        } else {
            None
        }
    }
}

/// Reverse NAT mapping for Fake-IP UDP / ICMP replies (design.md §5.2.5):
/// restores reply source IP from real remote IP back to original Fake-IP.
pub struct FakeIpReverseNat {
    table: Mutex<LruCache<(IpAddr, u16), (Ipv4Addr, Instant)>>,
    ttl: Duration,
}

impl FakeIpReverseNat {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            table: Mutex::new(LruCache::new(NonZeroUsize::new(capacity.max(1)).unwrap())),
            ttl,
        }
    }

    pub fn record(&self, client_ip: IpAddr, port_or_id: u16, fake_ip: Ipv4Addr) {
        self.table
            .lock()
            .put((client_ip, port_or_id), (fake_ip, Instant::now()));
    }

    pub fn lookup(&self, client_ip: IpAddr, port_or_id: u16) -> Option<Ipv4Addr> {
        let mut g = self.table.lock();
        if let Some(&(fake_ip, ts)) = g.get(&(client_ip, port_or_id)) {
            if ts.elapsed() <= self.ttl {
                return Some(fake_ip);
            }
            g.pop(&(client_ip, port_or_id));
        }
        None
    }
}

pub struct DnsEngine {
    cfg: ArcSwap<DnsConfig>,
    router: Arc<ArcSwap<Router>>,
    fake_ip_pool: Arc<FakeIpPool>,
    reverse_nat: Arc<FakeIpReverseNat>,
    ipv6_enabled: bool,
    fwmark: u32,
    http_client: reqwest::Client,
    active_udp_supported: Arc<std::sync::atomic::AtomicBool>,
}

impl DnsEngine {
    pub fn new(
        cfg: DnsConfig,
        router: Arc<ArcSwap<Router>>,
        ipv6_enabled: bool,
        fwmark: u32,
        active_udp_supported: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<Self> {
        let (start, end) = parse_fake_ip_range(&cfg.fake_ip_range)?;
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(Self {
            cfg: ArcSwap::from_pointee(cfg),
            router,
            fake_ip_pool: Arc::new(FakeIpPool::new(start, end)),
            reverse_nat: Arc::new(FakeIpReverseNat::new(4096, Duration::from_secs(120))),
            ipv6_enabled,
            fwmark,
            http_client,
            active_udp_supported,
        })
    }

    pub fn reload_config(&self, new_cfg: DnsConfig) {
        self.cfg.store(Arc::new(new_cfg));
    }

    pub fn fake_ip_pool(&self) -> &Arc<FakeIpPool> {
        &self.fake_ip_pool
    }

    pub fn reverse_nat(&self) -> &Arc<FakeIpReverseNat> {
        &self.reverse_nat
    }

    /// Starts UDP + TCP built-in DNS listeners on `dns.listen` (e.g. `198.18.0.2:53` or `34.8.0.2:53`)
    /// plus any `dns.extra_listen` addresses. On Windows with `tun_enabled && hotspot_share`, also
    /// resiliently binds `192.168.137.1:53` (UDP+TCP) once Mobile Hotspot is up so phones bypass
    /// Windows ICS (`ipnathlp.dll`) DNS proxy bugs while keeping the host PC 100% isolated.
    pub async fn serve(self: Arc<Self>, tun_enabled: bool, hotspot_share: bool) -> Result<()> {
        let mut extra_addrs: Vec<SocketAddr> = Vec::new();
        for s in &self.cfg.load().extra_listen {
            if let Ok(a) = s.parse::<SocketAddr>() {
                if !extra_addrs.contains(&a) {
                    extra_addrs.push(a);
                }
            }
        }
        #[cfg(target_os = "windows")]
        if tun_enabled && hotspot_share {
            let ics_dns: SocketAddr = "192.168.137.1:53".parse().unwrap();
            if !extra_addrs.contains(&ics_dns) {
                extra_addrs.push(ics_dns);
            }
        }
        #[cfg(not(target_os = "windows"))]
        let _ = hotspot_share;

        for addr in extra_addrs {
            let eng = self.clone();
            tokio::spawn(async move {
                eng.serve_resilient_listener(addr).await;
            });
        }

        let listen = self.cfg.load().listen.clone();
        let udp = match UdpSocket::bind(&listen).await {
            Ok(u) => Arc::new(u),
            Err(e) if tun_enabled && e.kind() == std::io::ErrorKind::AddrNotAvailable => {
                info!(
                    "Built-in DNS {listen} is virtual (not a local host IP); serving DNS directly via TUN dns_hijack"
                );
                std::future::pending::<()>().await;
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        let tcp = TcpListener::bind(&listen).await?;
        info!("Pulse Built-in DNS listening on UDP+TCP {listen}");
        self.serve_sockets(udp, tcp, None).await;
        Ok(())
    }

    async fn serve_resilient_listener(self: Arc<Self>, addr: SocketAddr) {
        let mut was_missing = false;
        loop {
            // Check whether `addr.ip()` is currently assigned to a live host interface
            let probe = SocketAddr::new(addr.ip(), 0);
            if UdpSocket::bind(probe).await.is_err() {
                was_missing = true;
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
            if was_missing {
                // Give Windows SharedAccess ~1.5s to finish binding 0.0.0.0:53 & DHCP Option 6 first
                tokio::time::sleep(Duration::from_millis(1500)).await;
                was_missing = false;
            }
            match (UdpSocket::bind(addr).await, TcpListener::bind(addr).await) {
                (Ok(u), Ok(t)) => {
                    info!(
                        "Pulse Hotspot/Extra DNS listening directly on UDP+TCP {addr} (bypasses ICS DNS proxy)"
                    );
                    self.clone().serve_sockets(Arc::new(u), t, Some(addr)).await;
                    info!("Hotspot/Extra DNS listener on {addr} stopped (interface down); will auto-rebind when back");
                    was_missing = true;
                }
                (Err(e), _) | (_, Err(e)) => {
                    debug!("Extra DNS bind {addr} deferred: {e}");
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }
        }
    }

    async fn serve_sockets(
        self: Arc<Self>,
        udp: Arc<UdpSocket>,
        tcp: TcpListener,
        watch_addr: Option<SocketAddr>,
    ) {
        let eng_udp = self.clone();
        let udp_sock = udp.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let (n, peer) = match udp_sock.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(e) => {
                        debug!("DNS UDP recv error: {e}");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                };
                let query = buf[..n].to_vec();
                let eng = eng_udp.clone();
                let sock = udp_sock.clone();
                tokio::spawn(async move {
                    if let Ok(resp) = eng.handle_dns_packet(&query).await {
                        let _ = sock.send_to(&resp, peer).await;
                    }
                });
            }
        });

        let eng_tcp = self.clone();
        let tcp_task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = match tcp.accept().await {
                    Ok(v) => v,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let eng = eng_tcp.clone();
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    while stream.read_exact(&mut len_buf).await.is_ok() {
                        let qlen = u16::from_be_bytes(len_buf) as usize;
                        if qlen == 0 || qlen > 4096 {
                            break;
                        }
                        let mut q = vec![0u8; qlen];
                        if stream.read_exact(&mut q).await.is_err() {
                            break;
                        }
                        if let Ok(resp) = eng.handle_dns_packet(&q).await {
                            let rlen = (resp.len() as u16).to_be_bytes();
                            if stream.write_all(&rlen).await.is_err()
                                || stream.write_all(&resp).await.is_err()
                            {
                                break;
                            }
                        }
                    }
                });
            }
        });

        if let Some(waddr) = watch_addr {
            let probe = SocketAddr::new(waddr.ip(), 0);
            let mut tick = tokio::time::interval(Duration::from_secs(4));
            tick.tick().await;
            loop {
                tick.tick().await;
                if UdpSocket::bind(probe).await.is_err() {
                    break;
                }
            }
            udp_task.abort();
            tcp_task.abort();
        } else {
            let _ = tokio::join!(udp_task, tcp_task);
        }
    }

    /// Strict design.md §5.2 DNS resolution pipeline!
    pub async fn handle_dns_packet(&self, raw_query: &[u8]) -> Result<Vec<u8>> {
        let req = Message::from_vec(raw_query)?;
        let mut resp = Message::new();
        resp.set_id(req.id());
        resp.set_message_type(MessageType::Response);
        resp.set_op_code(OpCode::Query);
        resp.set_recursion_desired(req.recursion_desired());
        resp.set_recursion_available(true);

        let Some(query) = req.queries().first().cloned() else {
            resp.set_response_code(ResponseCode::FormErr);
            return Ok(resp.to_vec()?);
        };
        resp.add_query(query.clone());

        let qname_raw = query.name().to_utf8();
        let domain = qname_raw.trim_end_matches('.').to_ascii_lowercase();
        let qtype = query.query_type();

        // 1a. Hardcoded RFC 6761 localhost / *.localhost protection (NEVER reads OS hosts!)
        if domain == "localhost" || domain.ends_with(".localhost") {
            match qtype {
                RecordType::A => {
                    resp.add_answer(Record::from_rdata(
                        query.name().clone(),
                        60,
                        RData::A(A(Ipv4Addr::LOCALHOST)),
                    ));
                }
                RecordType::AAAA => {
                    resp.add_answer(Record::from_rdata(
                        query.name().clone(),
                        60,
                        RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                    ));
                }
                _ => {}
            }
            return Ok(resp.to_vec()?);
        }

        // 4. IPv6 policy: when general.ipv6 = false, return NODATA for non-localhost AAAA
        if !self.ipv6_enabled && qtype == RecordType::AAAA {
            resp.set_response_code(ResponseCode::NoError);
            return Ok(resp.to_vec()?);
        }

        let cfg = self.cfg.load();

        // 1b. Explicit static mapping: fixed_hosts_map
        if let Some(ip_str) = lookup_fixed_host(&cfg.fixed_hosts_map, &domain) {
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                match (qtype, ip) {
                    (RecordType::A, IpAddr::V4(v4)) => {
                        resp.add_answer(Record::from_rdata(
                            query.name().clone(),
                            60,
                            RData::A(A(v4)),
                        ));
                    }
                    (RecordType::AAAA, IpAddr::V6(v6)) => {
                        resp.add_answer(Record::from_rdata(
                            query.name().clone(),
                            60,
                            RData::AAAA(AAAA(v6)),
                        ));
                    }
                    _ => {}
                }
                return Ok(resp.to_vec()?);
            }
        }

        // 2. fake_ip_filter -> forward directly to upstream_direct
        if cfg
            .options
            .fake_ip_filter
            .iter()
            .any(|pat| wildcard_matches(pat, &domain))
        {
            return self
                .forward_to_upstreams(&cfg.options.upstream_direct, raw_query, true)
                .await;
        }

        // 3. follow_routing_rules: evaluate domain-only routing rules
        let is_direct = if cfg.options.follow_routing_rules {
            let decision = self.router.load().match_target(RouteTarget::Domain(&domain));
            decision.outbound.eq_ignore_ascii_case("DIRECT")
        } else {
            false
        };

        if is_direct {
            return self
                .forward_to_upstreams(&cfg.options.upstream_direct, raw_query, true)
                .await;
        }

        // Proxy outbound: fake-ip vs real-ip
        if cfg.mode == "fake-ip" {
            if qtype == RecordType::A {
                let fake_ip = self.fake_ip_pool.allocate(&domain);
                resp.add_answer(Record::from_rdata(
                    query.name().clone(),
                    1, // Short TTL so OS refreshes quickly after client restart
                    RData::A(A(fake_ip)),
                ));
                return Ok(resp.to_vec()?);
            } else {
                // Non-A records in fake-ip mode return NODATA to avoid leaking real lookups
                resp.set_response_code(ResponseCode::NoError);
                return Ok(resp.to_vec()?);
            }
        }

        // real-ip mode: use upstream_proxy, auto-skipping plain UDP DNS if active outbound has udp=false
        let allow_udp = self
            .active_udp_supported
            .load(std::sync::atomic::Ordering::Relaxed);
        self.forward_to_upstreams(&cfg.options.upstream_proxy, raw_query, allow_udp)
            .await
    }

    async fn forward_to_upstreams(
        &self,
        upstreams: &[String],
        raw_query: &[u8],
        allow_udp: bool,
    ) -> Result<Vec<u8>> {
        let mut last_err = None;
        for up in upstreams {
            if up.starts_with("https://") {
                match self.query_doh(up, raw_query).await {
                    Ok(r) => return Ok(r),
                    Err(e) => last_err = Some(e),
                }
            } else if let Some(addr_str) = up.strip_prefix("tcp://") {
                match self.query_tcp_dns(addr_str, raw_query).await {
                    Ok(r) => return Ok(r),
                    Err(e) => last_err = Some(e),
                }
            } else {
                let addr_str = up.strip_prefix("udp://").unwrap_or(up);
                if !allow_udp {
                    debug!("skipping UDP DNS upstream {up} because active outbound udp=false");
                    continue;
                }
                match self.query_udp_dns(addr_str, raw_query).await {
                    Ok(r) => return Ok(r),
                    Err(e) => last_err = Some(e),
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no reachable DNS upstream")))
    }

    async fn query_doh(&self, url: &str, raw_query: &[u8]) -> Result<Vec<u8>> {
        let resp = self
            .http_client
            .post(url)
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(raw_query.to_vec())
            .send()
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!("DoH HTTP {}", resp.status());
        }
        Ok(resp.bytes().await?.to_vec())
    }

    async fn query_tcp_dns(&self, addr_str: &str, raw_query: &[u8]) -> Result<Vec<u8>> {
        let addr: SocketAddr = addr_str.parse()?;
        let mut stream = tokio::time::timeout(
            Duration::from_secs(4),
            connect_tcp_with_mark(addr, self.fwmark),
        )
        .await??;
        let len = (raw_query.len() as u16).to_be_bytes();
        stream.write_all(&len).await?;
        stream.write_all(raw_query).await?;
        let mut rlen_buf = [0u8; 2];
        stream.read_exact(&mut rlen_buf).await?;
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        let mut resp = vec![0u8; rlen];
        stream.read_exact(&mut resp).await?;
        Ok(resp)
    }

    async fn query_udp_dns(&self, addr_str: &str, raw_query: &[u8]) -> Result<Vec<u8>> {
        let addr: SocketAddr = addr_str.parse()?;
        let domain = if addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let sock = socket2::Socket::new(
            domain,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        sock.set_nonblocking(true)?;
        pulse_core::uot_queue::bind_outbound_socket(
            &sock,
            addr.is_ipv6(),
            addr.ip().is_loopback(),
            self.fwmark,
        )?;
        let bind_addr: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        sock.bind(&bind_addr.into())?;
        let std_sock: std::net::UdpSocket = sock.into();
        let udp = UdpSocket::from_std(std_sock)?;
        udp.send_to(raw_query, addr).await?;
        let mut buf = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), udp.recv_from(&mut buf)).await??;
        buf.truncate(n);
        Ok(buf)
    }

    /// Resolve a domain for `DIRECT` outbound dialing (checking hardcoded localhost & fixed_hosts_map first).
    pub async fn resolve_for_direct(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        if lower == "localhost" || lower.ends_with(".localhost") {
            return Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]);
        }
        let cfg = self.cfg.load();
        if let Some(ip_str) = lookup_fixed_host(&cfg.fixed_hosts_map, &lower) {
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
        }
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
        if addrs.is_empty() {
            warn!("direct DNS lookup returned empty for {host}");
            anyhow::bail!("no addresses for {host}");
        }
        Ok(addrs)
    }
}

fn lookup_fixed_host<'a>(map: &'a HashMap<String, String>, domain: &str) -> Option<&'a str> {
    if let Some(v) = map.get(domain) {
        return Some(v.as_str());
    }
    for (k, v) in map {
        if k.eq_ignore_ascii_case(domain) {
            return Some(v.as_str());
        }
    }
    None
}
