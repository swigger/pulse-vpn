use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use pulse_core::config::TunInboundConfig;
use pulse_core::protocol::TargetAddr;
use smoltcp::iface::{Config as SmolConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};
use tracing::{debug, info};

use crate::inbound_mixed::{dispatch_tcp_connection, InboundContext};
use crate::outbound::InboundDatagramReply;
use crate::sniff::{extract_http_host, extract_tls_sni, looks_like_http_method};
use crate::tun_driver::{open_tun_device, TunDriverConfig};

/// Raw IPv4 packet header helper for zero-overhead UDP & ICMP direct bypass (§5.1.3).
#[derive(Debug, Clone)]
pub struct ParsedIpv4Packet<'a> {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub protocol: u8,
    pub payload: &'a [u8],
}

pub fn parse_ipv4(pkt: &[u8]) -> Option<ParsedIpv4Packet<'_>> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ihl > pkt.len() {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total_len < ihl || total_len > pkt.len() {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    Some(ParsedIpv4Packet {
        src_ip,
        dst_ip,
        protocol: pkt[9],
        payload: &pkt[ihl..total_len],
    })
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build an IPv4 + UDP packet (checksum computed cleanly for TUN injection).
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len as usize];

    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[6] = 0x40; // DF
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let mut pseudo = Vec::with_capacity(12 + udp_len as usize);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    let udp_csum = internet_checksum(&pseudo);
    let final_csum = if udp_csum == 0 { 0xffff } else { udp_csum };
    pkt[26..28].copy_from_slice(&final_csum.to_be_bytes());
    pkt
}

/// Build an IPv4 + ICMP Echo Reply (Type 0, Code 0) packet.
pub fn build_ipv4_icmp_echo_reply(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    icmp_id: u16,
    icmp_seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + 8 + payload.len()) as u16;
    let mut pkt = vec![0u8; total_len as usize];

    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20] = 0; // Echo Reply
    pkt[21] = 0;
    pkt[24..26].copy_from_slice(&icmp_id.to_be_bytes());
    pkt[26..28].copy_from_slice(&icmp_seq.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    let icmp_csum = internet_checksum(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
    pkt
}

/// Build an IPv4 TCP RST packet for Fake-IP Cache Miss strict reject (§5.2.5).
pub fn build_ipv4_tcp_rst(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    ack_num: u32,
) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[28..32].copy_from_slice(&ack_num.to_be_bytes());
    pkt[32] = 0x50; // 20B TCP header
    pkt[33] = 0x14; // RST | ACK

    let mut pseudo = Vec::with_capacity(32);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&20u16.to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..40]);
    let tcp_csum = internet_checksum(&pseudo);
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}

// ============================================================================
// In-memory Virtual IP Device for `smoltcp` TCP stack
// ============================================================================

struct VirtualTunDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualTunDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(256),
            tx_queue: VecDeque::with_capacity(256),
        }
    }
}

struct VecRxToken(Vec<u8>);
impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for VirtualTunDevice {
    type RxToken<'a> = VecRxToken where Self: 'a;
    type TxToken<'a> = VecTxToken<'a> where Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct SmolTcpBridge {
    handle: SocketHandle,
    to_proxy_tx: Option<mpsc::Sender<Vec<u8>>>,
    from_proxy_rx: mpsc::Receiver<Vec<u8>>,
    pending_tx: Vec<u8>,
    last_active: Instant,
}

struct UdpBypassFlow {
    pulse_port: u16,
    reply_tx: mpsc::Sender<InboundDatagramReply>,
    last_active: Instant,
    task: tokio::task::JoinHandle<()>,
}

/// Core TUN Packet Processor combining:
/// - Direct UDP & ICMP bypass (stateful per-flow UDP table supporting multi-device hotspot sharing)
/// - Event-driven `smoltcp` TCP stack (zero polling lag, 128KB buffers, TCP/UDP `:53` DNS hijack, SNI sniffing)
/// - Fake-IP reverse NAT restore & Fake-IP Cache Miss strict reject!
pub struct TunPacketProcessor {
    cfg: TunInboundConfig,
    ctx: InboundContext,
    tun_tx: mpsc::Sender<Vec<u8>>,
    tcp_tx_notify: Arc<Notify>,
    device: VirtualTunDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_flows: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), SmolTcpBridge>,
    udp_flows: HashMap<(Ipv4Addr, u16), UdpBypassFlow>,
    next_udp_port: u16,
    dns_hijack_port_53: bool,
    gw_ip: Ipv4Addr,
    dns_ip: Ipv4Addr,
    start_instant: Instant,
}

impl TunPacketProcessor {
    pub fn new(
        cfg: TunInboundConfig,
        ctx: InboundContext,
        tun_tx: mpsc::Sender<Vec<u8>>,
    ) -> Self {
        Self::with_notify(cfg, ctx, tun_tx, Arc::new(Notify::new()))
    }

    pub fn with_notify(
        cfg: TunInboundConfig,
        ctx: InboundContext,
        tun_tx: mpsc::Sender<Vec<u8>>,
        tcp_tx_notify: Arc<Notify>,
    ) -> Self {
        let mut device = VirtualTunDevice::new(cfg.mtu as usize);
        let mut scfg = SmolConfig::new(HardwareAddress::Ip);
        scfg.random_seed = rand::random();
        let mut iface = Interface::new(scfg, &mut device, SmolInstant::from_millis(0));
        iface.set_any_ip(true);

        let gw_ip: Ipv4Addr = cfg
            .inet4_address
            .split('/')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(Ipv4Addr::new(198, 18, 0, 1));
        let o = gw_ip.octets();
        let dns_ip = Ipv4Addr::new(o[0], o[1], o[2], o[3].saturating_add(1));

        // Configure smoltcp as the transparent remote Internet side (`any_ip = true` + `0.0.0.1/0`
        // + default route). We MUST NOT assign `gw_ip` (198.18.0.1) to smoltcp, otherwise smoltcp
        // rejects packets originating from the OS host (src_ip == 198.18.0.1) as self-spoofed!
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(0, 0, 0, 1)),
                0,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
        let dns_hijack_port_53 = cfg
            .dns_hijack
            .iter()
            .any(|h| h.ends_with(":53") || h == "any:53");

        Self {
            cfg,
            ctx,
            tun_tx,
            tcp_tx_notify,
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            tcp_flows: HashMap::new(),
            udp_flows: HashMap::new(),
            next_udp_port: 20000,
            dns_hijack_port_53,
            gw_ip,
            dns_ip,
            start_instant: Instant::now(),
        }
    }

    fn alloc_udp_port(&mut self) -> u16 {
        for _ in 0..40_000 {
            let p = self.next_udp_port;
            self.next_udp_port = if p >= 60_000 { 20_000 } else { p + 1 };
            if !self.udp_flows.values().any(|f| f.pulse_port == p) {
                return p;
            }
        }
        self.next_udp_port
    }

    /// Periodic garbage collection for idle UDP bypass flows and closed/stale TCP sockets.
    pub fn gc_idle_flows(&mut self) {
        let mut stale_udp = Vec::new();
        for (&k, flow) in &self.udp_flows {
            if flow.last_active.elapsed() > Duration::from_secs(90) {
                stale_udp.push(k);
            }
        }
        for k in stale_udp {
            if let Some(flow) = self.udp_flows.remove(&k) {
                flow.task.abort();
                self.ctx.outbounds.unregister_udp_port(flow.pulse_port);
            }
        }

        let mut stale_tcp = Vec::new();
        for (&k, bridge) in &self.tcp_flows {
            let sock = self.sockets.get::<tcp::Socket>(bridge.handle);
            let st = sock.state();
            if st == TcpState::Closed
                || (matches!(st, TcpState::TimeWait | TcpState::LastAck | TcpState::Closing)
                    && bridge.last_active.elapsed() > Duration::from_secs(15))
                || bridge.last_active.elapsed() > Duration::from_secs(300)
            {
                stale_tcp.push(k);
            }
        }
        for k in stale_tcp {
            if let Some(b) = self.tcp_flows.remove(&k) {
                self.sockets.remove(b.handle);
            }
        }
    }

    /// Process a single raw IP packet read from the TUN interface.
    pub async fn handle_packet(&mut self, pkt: Vec<u8>) {
        let (src_ip, dst_ip, protocol, ihl, total_len) = {
            let Some(ip) = parse_ipv4(&pkt) else {
                return;
            };
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            (ip.src_ip, ip.dst_ip, ip.protocol, ihl, total_len)
        };

        // Ignore multicast (224.0.0.0/4) and broadcast (255.255.255.255)
        if dst_ip.is_multicast() || dst_ip.is_broadcast() {
            return;
        }

        match protocol {
            1 => {
                self.handle_icmp_bypass(src_ip, dst_ip, &pkt[ihl..total_len])
                    .await;
            }
            17 => {
                self.handle_udp_bypass(src_ip, dst_ip, &pkt[ihl..total_len])
                    .await;
            }
            6 => {
                self.handle_tcp_packet(src_ip, dst_ip, ihl, total_len, pkt);
            }
            _ => {}
        }
    }

    async fn handle_icmp_bypass(&self, src_ip: Ipv4Addr, dst_ip: Ipv4Addr, icmp: &[u8]) {
        if icmp.len() < 8 || icmp[0] != 8 || icmp[1] != 0 {
            return;
        }
        let icmp_id = u16::from_be_bytes([icmp[4], icmp[5]]);
        let icmp_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
        let data = icmp[8..].to_vec();

        // Always answer local pings to TUN gateway (.1) and built-in DNS (.2)
        if dst_ip == self.gw_ip || dst_ip == self.dns_ip {
            let reply = build_ipv4_icmp_echo_reply(dst_ip, src_ip, icmp_id, icmp_seq, &data);
            let _ = self.tun_tx.try_send(reply);
            return;
        }

        if self.cfg.icmp_echo == "drop" {
            return;
        }

        let is_fake = self.ctx.dns.fake_ip_pool().is_fake_ip(IpAddr::V4(dst_ip));
        let Some(target) = self
            .ctx
            .resolve_fake_ip_target(TargetAddr::Ipv4(dst_ip, icmp_seq))
        else {
            return;
        };

        if self.cfg.icmp_echo == "fake_reply" {
            let reply = build_ipv4_icmp_echo_reply(dst_ip, src_ip, icmp_id, icmp_seq, &data);
            let _ = self.tun_tx.try_send(reply);
            return;
        }

        if is_fake {
            self.ctx
                .dns
                .reverse_nat()
                .record(IpAddr::V4(src_ip), icmp_id, dst_ip);
        }
        let decision = self.ctx.route_target(&target);
        let (rep_tx, mut rep_rx) = mpsc::channel::<InboundDatagramReply>(8);
        let forwarded = self
            .ctx
            .outbounds
            .send_icmp(&decision.outbound, icmp_id, icmp_seq, target, data.clone(), rep_tx)
            .await;

        if !forwarded {
            let fb = self.ctx.outbounds.icmp_fallback_for(&decision.outbound);
            if fb == "fake_reply" {
                let reply = build_ipv4_icmp_echo_reply(dst_ip, src_ip, icmp_id, icmp_seq, &data);
                let _ = self.tun_tx.try_send(reply);
            }
            return;
        }

        let tun_tx = self.tun_tx.clone();
        let ctx = self.ctx.clone();
        tokio::spawn(async move {
            if let Ok(Some(InboundDatagramReply::Icmp {
                icmp_id: rid,
                icmp_seq: rseq,
                remote,
                payload,
            })) = tokio::time::timeout(Duration::from_secs(4), rep_rx.recv()).await
            {
                let reply_src_ip = ctx
                    .dns
                    .reverse_nat()
                    .lookup(IpAddr::V4(src_ip), rid)
                    .or_else(|| match remote {
                        TargetAddr::Ipv4(ip, _) => Some(ip),
                        _ => None,
                    })
                    .unwrap_or(dst_ip);
                let pkt = build_ipv4_icmp_echo_reply(reply_src_ip, src_ip, rid, rseq, &payload);
                let _ = tun_tx.try_send(pkt);
            }
        });
    }

    async fn handle_udp_bypass(&mut self, src_ip: Ipv4Addr, dst_ip: Ipv4Addr, udp: &[u8]) {
        if udp.len() < 8 {
            return;
        }
        let src_port = u16::from_be_bytes([udp[0], udp[1]]);
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        if udp_len < 8 || udp_len > udp.len() {
            return;
        }
        let payload = udp[8..udp_len].to_vec();

        // DNS Hijack (`dns_hijack = ["any:53"]`, critical for Wi-Fi hotspot sharing §5.1.3)
        if self.dns_hijack_port_53 && dst_port == 53 {
            let dns = self.ctx.dns.clone();
            let tun_tx = self.tun_tx.clone();
            tokio::spawn(async move {
                if let Ok(resp) = dns.handle_dns_packet(&payload).await {
                    let pkt = build_ipv4_udp_packet(dst_ip, 53, src_ip, src_port, &resp);
                    let _ = tun_tx.try_send(pkt);
                }
            });
            return;
        }

        let is_fake = self.ctx.dns.fake_ip_pool().is_fake_ip(IpAddr::V4(dst_ip));
        let Some(target) = self
            .ctx
            .resolve_fake_ip_target(TargetAddr::Ipv4(dst_ip, dst_port))
        else {
            return; // Fake-IP cache miss -> strict drop
        };

        let flow_key = (src_ip, src_port);
        let (pulse_port, reply_tx) = if let Some(existing) = self.udp_flows.get_mut(&flow_key) {
            existing.last_active = Instant::now();
            (existing.pulse_port, existing.reply_tx.clone())
        } else {
            let pport = self.alloc_udp_port();
            let (rep_tx, mut rep_rx) = mpsc::channel::<InboundDatagramReply>(64);
            let tun_tx = self.tun_tx.clone();
            let ctx = self.ctx.clone();
            let task = tokio::spawn(async move {
                while let Some(InboundDatagramReply::Udp { remote, payload }) = rep_rx.recv().await
                {
                    let reply_src_ip = ctx
                        .dns
                        .reverse_nat()
                        .lookup(IpAddr::V4(src_ip), pport)
                        .or_else(|| match remote {
                            TargetAddr::Ipv4(ip, _) => Some(ip),
                            _ => None,
                        })
                        .unwrap_or(dst_ip);
                    let pkt =
                        build_ipv4_udp_packet(reply_src_ip, remote.port(), src_ip, src_port, &payload);
                    let _ = tun_tx.try_send(pkt);
                }
            });
            self.udp_flows.insert(
                flow_key,
                UdpBypassFlow {
                    pulse_port: pport,
                    reply_tx: rep_tx.clone(),
                    last_active: Instant::now(),
                    task,
                },
            );
            (pport, rep_tx)
        };

        if is_fake {
            self.ctx
                .dns
                .reverse_nat()
                .record(IpAddr::V4(src_ip), pulse_port, dst_ip);
        }

        let decision = self.ctx.route_target(&target);
        let _ = self
            .ctx
            .outbounds
            .send_udp(
                &decision.outbound,
                IpAddr::V4(src_ip),
                pulse_port,
                target,
                payload,
                reply_tx,
            )
            .await;
    }

    fn handle_tcp_packet(
        &mut self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        ihl: usize,
        total_len: usize,
        raw_pkt: Vec<u8>,
    ) {
        let tcp_seg = &raw_pkt[ihl..total_len];
        if tcp_seg.len() < 20 {
            return;
        }
        let src_port = u16::from_be_bytes([tcp_seg[0], tcp_seg[1]]);
        let dst_port = u16::from_be_bytes([tcp_seg[2], tcp_seg[3]]);
        let seq_num = u32::from_be_bytes([tcp_seg[4], tcp_seg[5], tcp_seg[6], tcp_seg[7]]);
        let flags = tcp_seg[13];
        let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;

        let key = (src_ip, src_port, dst_ip, dst_port);
        if is_syn {
            // If a duplicate SYN arrives for an active handshake/established socket, let smoltcp handle it
            let mut already_active = false;
            if let Some(existing) = self.tcp_flows.get(&key) {
                let st = self.sockets.get::<tcp::Socket>(existing.handle).state();
                if matches!(st, TcpState::Listen | TcpState::SynReceived | TcpState::Established) {
                    already_active = true;
                }
            }
            if !already_active {
                // Re-use of 4-tuple after previous close: remove stale entry cleanly
                if let Some(old) = self.tcp_flows.remove(&key) {
                    self.sockets.remove(old.handle);
                }

                let is_dns_tcp = self.dns_hijack_port_53 && dst_port == 53;
                let resolved_target = if is_dns_tcp {
                    Some(TargetAddr::Ipv4(dst_ip, dst_port))
                } else {
                    self.ctx
                        .resolve_fake_ip_target(TargetAddr::Ipv4(dst_ip, dst_port))
                };

                let Some(target) = resolved_target else {
                    // Fake-IP Cache Miss -> immediate TCP RST (§5.2.5)
                    let rst =
                        build_ipv4_tcp_rst(dst_ip, dst_port, src_ip, src_port, seq_num.wrapping_add(1));
                    let _ = self.tun_tx.try_send(rst);
                    return;
                };

                let rx_buf = tcp::SocketBuffer::new(vec![0u8; 131_072]);
                let tx_buf = tcp::SocketBuffer::new(vec![0u8; 131_072]);
                let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                sock.set_nagle_enabled(false);
                sock.set_ack_delay(None);

                let o = dst_ip.octets();
                let local_ep = IpEndpoint::new(
                    IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])),
                    dst_port,
                );
                if sock.listen(local_ep).is_err() {
                    return;
                }
                let handle = self.sockets.add(sock);
                let (to_proxy_tx, mut to_proxy_rx) = mpsc::channel::<Vec<u8>>(128);
                let (from_proxy_tx, from_proxy_rx) = mpsc::channel::<Vec<u8>>(128);
                let notify_down = self.tcp_tx_notify.clone();
                let notify_up = self.tcp_tx_notify.clone();

                let (local_end, mut proxy_end) = tokio::io::duplex(131_072);
                tokio::spawn(async move {
                    let (mut lr, mut lw) = tokio::io::split(local_end);
                    let up = async {
                        while let Some(chunk) = to_proxy_rx.recv().await {
                            if lw.write_all(&chunk).await.is_err() {
                                break;
                            }
                            if to_proxy_rx.len() > 32 {
                                notify_up.notify_one();
                            }
                        }
                        let _ = lw.shutdown().await;
                    };
                    let down = async {
                        let mut buf = vec![0u8; 16_384];
                        loop {
                            match lr.read(&mut buf).await {
                                Ok(0) | Err(_) => {
                                    notify_down.notify_one();
                                    break;
                                }
                                Ok(n) => {
                                    if from_proxy_tx.send(buf[..n].to_vec()).await.is_err() {
                                        break;
                                    }
                                    notify_down.notify_one();
                                }
                            }
                        }
                    };
                    tokio::join!(up, down);
                });

                let ctx = self.ctx.clone();
                let peer = SocketAddr::new(IpAddr::V4(src_ip), src_port);
                tokio::spawn(async move {
                    if is_dns_tcp {
                        // Hijack TCP DNS (RFC 1035 2-byte length-prefixed frames)
                        let mut len_b = [0u8; 2];
                        while proxy_end.read_exact(&mut len_b).await.is_ok() {
                            let qlen = u16::from_be_bytes(len_b) as usize;
                            if qlen == 0 || qlen > 4096 {
                                break;
                            }
                            let mut q = vec![0u8; qlen];
                            if proxy_end.read_exact(&mut q).await.is_err() {
                                break;
                            }
                            if let Ok(resp) = ctx.dns.handle_dns_packet(&q).await {
                                let rlen = (resp.len() as u16).to_be_bytes();
                                if proxy_end.write_all(&rlen).await.is_err()
                                    || proxy_end.write_all(&resp).await.is_err()
                                {
                                    break;
                                }
                            }
                        }
                        return;
                    }

                    // Opportunistic TLS SNI / HTTP Host sniffing for non-Fake-IP TCP (e.g. phones using DoH)
                    let mut final_target = target;
                    let mut init_data = Vec::new();
                    if !matches!(final_target, TargetAddr::Domain(_, _))
                        && matches!(dst_port, 80 | 443 | 8080 | 8443)
                    {
                        let mut first = vec![0u8; 2048];
                        if let Ok(Ok(n)) =
                            tokio::time::timeout(Duration::from_millis(60), proxy_end.read(&mut first))
                                .await
                        {
                            if n > 0 {
                                first.truncate(n);
                                if first.len() > 5 && first[0] == 0x16 && first[1] == 0x03 {
                                    if let Some(sni) = extract_tls_sni(&first) {
                                        final_target = TargetAddr::Domain(sni, dst_port);
                                    }
                                } else if looks_like_http_method(&first) {
                                    if let Some((host, _)) = extract_http_host(&first) {
                                        final_target = TargetAddr::Domain(host, dst_port);
                                    }
                                }
                                init_data = first;
                            }
                        }
                    }

                    let _ = dispatch_tcp_connection(
                        proxy_end,
                        peer,
                        "tun-tcp",
                        final_target,
                        init_data,
                        ctx,
                    )
                    .await;
                });

                self.tcp_flows.insert(
                    key,
                    SmolTcpBridge {
                        handle,
                        to_proxy_tx: Some(to_proxy_tx),
                        from_proxy_rx,
                        pending_tx: Vec::new(),
                        last_active: Instant::now(),
                    },
                );
            }
        } else if let Some(b) = self.tcp_flows.get_mut(&key) {
            b.last_active = Instant::now();
        }

        self.device.rx_queue.push_back(raw_pkt);
        self.poll_smoltcp();
    }

    pub fn poll_smoltcp(&mut self) {
        let now_ms = self.start_instant.elapsed().as_millis() as i64;
        let ts = SmolInstant::from_millis(now_ms);
        self.iface.poll(ts, &mut self.device, &mut self.sockets);

        let mut dead = Vec::new();
        for (&key, bridge) in self.tcp_flows.iter_mut() {
            let sock = self.sockets.get_mut::<tcp::Socket>(bridge.handle);

            // Drain smoltcp RX -> proxy channel
            while sock.can_recv() {
                let mut sent = false;
                if let Some(tx) = &bridge.to_proxy_tx {
                    let _ = sock.recv(|data| {
                        if !data.is_empty() && tx.try_send(data.to_vec()).is_ok() {
                            sent = true;
                            (data.len(), ())
                        } else {
                            (0, ())
                        }
                    });
                }
                if sent {
                    bridge.last_active = Instant::now();
                } else {
                    break;
                }
            }

            // Close uplink channel if peer sent FIN (CloseWait / Closing / LastAck / Closed)
            if matches!(
                sock.state(),
                TcpState::CloseWait | TcpState::Closing | TcpState::LastAck | TcpState::Closed
            ) {
                bridge.to_proxy_tx = None;
            }

            // Drain ALL queued proxy chunks -> smoltcp TX buffer
            while sock.can_send() {
                if bridge.pending_tx.is_empty() {
                    match bridge.from_proxy_rx.try_recv() {
                        Ok(chunk) => bridge.pending_tx = chunk,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            if sock.may_send() {
                                sock.close();
                            }
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }
                if !bridge.pending_tx.is_empty() {
                    match sock.send_slice(&bridge.pending_tx) {
                        Ok(n) if n > 0 => {
                            bridge.pending_tx.drain(..n);
                            bridge.last_active = Instant::now();
                        }
                        _ => break,
                    }
                }
            }

            if sock.state() == TcpState::Closed {
                dead.push(key);
            }
        }

        for key in dead {
            if let Some(b) = self.tcp_flows.remove(&key) {
                self.sockets.remove(b.handle);
            }
        }

        self.iface.poll(ts, &mut self.device, &mut self.sockets);
        while let Some(tx_pkt) = self.device.tx_queue.pop_front() {
            let _ = self.tun_tx.try_send(tx_pkt);
        }
    }
}

/// Cross-platform TUN inbound runner (Windows Wintun, macOS `utun#`, Linux `/dev/net/tun`).
pub async fn run_tun_inbound(
    driver_cfg: TunDriverConfig,
    ctx: InboundContext,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let tun_cfg = driver_cfg.tun.clone();
    let mut handle = open_tun_device(driver_cfg)?;
    let actual_name = handle.actual_name.clone();
    let tx_notify = Arc::new(Notify::new());
    let mut proc = TunPacketProcessor::with_notify(tun_cfg, ctx, handle.tx.clone(), tx_notify.clone());

    let mut retransmit_tick = tokio::time::interval(Duration::from_millis(10));
    let mut gc_tick = tokio::time::interval(Duration::from_secs(30));
    gc_tick.tick().await;

    info!("Pulse TUN packet engine running on interface '{actual_name}'");

    loop {
        tokio::select! {
            _ = shutdown.notified() => {
                info!("Stopping Pulse TUN engine on '{actual_name}'...");
                break;
            }
            maybe_pkt = handle.rx.recv() => {
                match maybe_pkt {
                    Some(pkt) => {
                        proc.handle_packet(pkt).await;
                        // Batch-drain any immediately queued packets before yielding
                        for _ in 0..32 {
                            match handle.rx.try_recv() {
                                Ok(p) => proc.handle_packet(p).await,
                                Err(_) => break,
                            }
                        }
                    }
                    None => {
                        debug!("TUN rx channel closed on '{actual_name}'");
                        break;
                    }
                }
            }
            _ = tx_notify.notified() => {
                proc.poll_smoltcp();
            }
            _ = retransmit_tick.tick() => {
                proc.poll_smoltcp();
            }
            _ = gc_tick.tick() => {
                proc.gc_idle_flows();
            }
        }
    }

    // Drop processor first (releases its `tun_tx` clone & aborts UDP tasks), then drop `handle`
    // so RAII OS route & adapter cleanup runs cleanly before returning!
    drop(proc);
    drop(handle);
    Ok(())
}
