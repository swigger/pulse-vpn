use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::Result;
use pulse_core::config::TunInboundConfig;
use pulse_core::protocol::TargetAddr;
use smoltcp::iface::{Config as SmolConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
#[cfg(target_os = "linux")]
use tracing::info;
#[cfg(not(target_os = "linux"))]
use tracing::debug;
use tracing::warn;

use crate::inbound_mixed::{dispatch_tcp_connection, InboundContext};
use crate::outbound::InboundDatagramReply;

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

    // UDP pseudo-header checksum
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
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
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
    to_proxy_tx: mpsc::Sender<Vec<u8>>,
    from_proxy_rx: mpsc::Receiver<Vec<u8>>,
    pending_tx: Vec<u8>,
}

/// Core TUN Packet Processor combining:
/// - Direct UDP & ICMP bypass (zero TCP stack overhead, DNS hijack `any:53`, hotspot share)
/// - `smoltcp` TCP stack for arbitrary TCP connections
/// - Fake-IP reverse NAT restore & Fake-IP Cache Miss strict reject!
pub struct TunPacketProcessor {
    cfg: TunInboundConfig,
    ctx: InboundContext,
    tun_tx: mpsc::Sender<Vec<u8>>,
    device: VirtualTunDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp_flows: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), SmolTcpBridge>,
    dns_hijack_port_53: bool,
}

impl TunPacketProcessor {
    pub fn new(
        cfg: TunInboundConfig,
        ctx: InboundContext,
        tun_tx: mpsc::Sender<Vec<u8>>,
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
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])),
                16,
            ));
        });
        let dns_hijack_port_53 = cfg
            .dns_hijack
            .iter()
            .any(|h| h.ends_with(":53") || h == "any:53");

        Self {
            cfg,
            ctx,
            tun_tx,
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            tcp_flows: HashMap::new(),
            dns_hijack_port_53,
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

        match protocol {
            // Direct ICMP Echo bypass (§5.1.3 & §5.2.5)
            1 => {
                self.handle_icmp_bypass(src_ip, dst_ip, &pkt[ihl..total_len])
                    .await;
            }
            // Direct UDP bypass (§5.1.3 & §5.2.5)
            17 => {
                self.handle_udp_bypass(src_ip, dst_ip, &pkt[ihl..total_len])
                    .await;
            }
            // TCP -> smoltcp userspace TCP stack
            6 => {
                self.handle_tcp_packet(src_ip, dst_ip, ihl, total_len, pkt);
            }
            _ => {}
        }
    }

    async fn handle_icmp_bypass(&self, src_ip: Ipv4Addr, dst_ip: Ipv4Addr, icmp: &[u8]) {
        if icmp.len() < 8 || icmp[0] != 8 || icmp[1] != 0 {
            return; // Only ICMP Echo Request
        }
        let icmp_id = u16::from_be_bytes([icmp[4], icmp[5]]);
        let icmp_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
        let data = icmp[8..].to_vec();

        if self.cfg.icmp_echo == "drop" {
            return;
        }

        let is_fake = self.ctx.dns.fake_ip_pool().is_fake_ip(IpAddr::V4(dst_ip));
        let Some(target) = self
            .ctx
            .resolve_fake_ip_target(TargetAddr::Ipv4(dst_ip, icmp_seq))
        else {
            // Fake-IP Cache Miss strict drop!
            return;
        };

        if self.cfg.icmp_echo == "fake_reply" {
            let reply = build_ipv4_icmp_echo_reply(dst_ip, src_ip, icmp_id, icmp_seq, &data);
            let _ = self.tun_tx.try_send(reply);
            return;
        }

        // icmp_echo == "proxy"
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

    async fn handle_udp_bypass(&self, src_ip: Ipv4Addr, dst_ip: Ipv4Addr, udp: &[u8]) {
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
        if is_fake {
            self.ctx
                .dns
                .reverse_nat()
                .record(IpAddr::V4(src_ip), src_port, dst_ip);
        }
        let Some(target) = self
            .ctx
            .resolve_fake_ip_target(TargetAddr::Ipv4(dst_ip, dst_port))
        else {
            // Fake-IP cache miss -> strict drop!
            return;
        };

        let decision = self.ctx.route_target(&target);
        let (rep_tx, mut rep_rx) = mpsc::channel::<InboundDatagramReply>(32);
        let tun_tx = self.tun_tx.clone();
        let ctx = self.ctx.clone();
        tokio::spawn(async move {
            while let Ok(Some(InboundDatagramReply::Udp { remote, payload })) =
                tokio::time::timeout(Duration::from_secs(30), rep_rx.recv()).await
            {
                let reply_src_ip = ctx
                    .dns
                    .reverse_nat()
                    .lookup(IpAddr::V4(src_ip), src_port)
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

        let _ = self
            .ctx
            .outbounds
            .send_udp(
                &decision.outbound,
                IpAddr::V4(src_ip),
                src_port,
                target,
                payload,
                rep_tx,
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
        if is_syn && !self.tcp_flows.contains_key(&key) {
            let Some(target) = self
                .ctx
                .resolve_fake_ip_target(TargetAddr::Ipv4(dst_ip, dst_port))
            else {
                // Fake-IP Cache Miss -> immediate TCP RST (§5.2.5)
                let rst = build_ipv4_tcp_rst(dst_ip, dst_port, src_ip, src_port, seq_num.wrapping_add(1));
                let _ = self.tun_tx.try_send(rst);
                return;
            };

            let rx_buf = tcp::SocketBuffer::new(vec![0u8; 65_536]);
            let tx_buf = tcp::SocketBuffer::new(vec![0u8; 65_536]);
            let mut sock = tcp::Socket::new(rx_buf, tx_buf);
            let o = dst_ip.octets();
            let local_ep = IpEndpoint::new(
                IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])),
                dst_port,
            );
            if sock.listen(local_ep).is_err() {
                return;
            }
            let handle = self.sockets.add(sock);
            let (to_proxy_tx, mut to_proxy_rx) = mpsc::channel::<Vec<u8>>(64);
            let (from_proxy_tx, from_proxy_rx) = mpsc::channel::<Vec<u8>>(64);

            // Bridge smoltcp socket to Tokio DuplexStream so `dispatch_tcp_connection` works seamlessly!
            let (mut local_end, proxy_end) = tokio::io::duplex(65_536);
            tokio::spawn(async move {
                let (mut lr, mut lw) = tokio::io::split(&mut local_end);
                let up = async {
                    while let Some(chunk) = to_proxy_rx.recv().await {
                        if lw.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = lw.shutdown().await;
                };
                let down = async {
                    let mut buf = vec![0u8; 16_384];
                    loop {
                        match lr.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if from_proxy_tx.send(buf[..n].to_vec()).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                };
                tokio::join!(up, down);
            });

            let ctx = self.ctx.clone();
            let peer = SocketAddr::new(IpAddr::V4(src_ip), src_port);
            tokio::spawn(async move {
                let _ = dispatch_tcp_connection(proxy_end, peer, "tun-tcp", target, Vec::new(), ctx)
                    .await;
            });

            self.tcp_flows.insert(
                key,
                SmolTcpBridge {
                    handle,
                    to_proxy_tx,
                    from_proxy_rx,
                    pending_tx: Vec::new(),
                },
            );
        }

        self.device.rx_queue.push_back(raw_pkt);
        self.poll_smoltcp();
    }

    pub fn poll_smoltcp(&mut self) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let ts = SmolInstant::from_millis(now_ms);
        self.iface.poll(ts, &mut self.device, &mut self.sockets);

        let mut dead = Vec::new();
        for (&key, bridge) in self.tcp_flows.iter_mut() {
            let sock = self.sockets.get_mut::<tcp::Socket>(bridge.handle);
            // smoltcp -> proxy
            if sock.can_recv() {
                let _ = sock.recv(|data| {
                    if !data.is_empty() && bridge.to_proxy_tx.try_send(data.to_vec()).is_ok() {
                        (data.len(), ())
                    } else {
                        (0, ())
                    }
                });
            }
            // proxy -> smoltcp
            if bridge.pending_tx.is_empty() {
                match bridge.from_proxy_rx.try_recv() {
                    Ok(chunk) => bridge.pending_tx = chunk,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        sock.close();
                    }
                    Err(mpsc::error::TryRecvError::Empty) => {}
                }
            }
            if !bridge.pending_tx.is_empty() && sock.can_send() {
                if let Ok(n) = sock.send_slice(&bridge.pending_tx) {
                    bridge.pending_tx.drain(..n);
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

#[cfg(target_os = "linux")]
pub async fn run_tun_inbound(cfg: TunInboundConfig, ctx: InboundContext) -> Result<()> {
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    // Open /dev/net/tun with IFF_TUN | IFF_NO_PI
    let tun_file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }
    let mut ifr = IfReq {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
        _pad: [0; 22],
    };
    let name_bytes = cfg.interface_name.as_bytes();
    let copy_len = name_bytes.len().min(libc::IFNAMSIZ - 1);
    ifr.ifr_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

    const TUNSETIFF: libc::c_ulong = 0x400454ca;
    let rc = unsafe { libc::ioctl(tun_file.as_raw_fd(), TUNSETIFF as _, &mut ifr) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    // Configure IP & MTU via `ip` command if auto_route is enabled
    let _ = std::process::Command::new("ip")
        .args(["link", "set", "dev", &cfg.interface_name, "mtu", &cfg.mtu.to_string(), "up"])
        .status();
    let _ = std::process::Command::new("ip")
        .args(["addr", "add", &cfg.inet4_address, "dev", &cfg.interface_name])
        .status();

    if cfg.hotspot_share {
        if let Ok(v) = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward") {
            if v.trim() != "1" {
                warn!("hotspot_share=true but /proc/sys/net/ipv4/ip_forward != 1");
            }
        }
    }

    info!(
        "Pulse TUN interface '{}' active ({}, mtu={}, hotspot_share={})",
        cfg.interface_name, cfg.inet4_address, cfg.mtu, cfg.hotspot_share
    );

    let (rx_tx, mut rx_rx) = mpsc::channel::<Vec<u8>>(256);
    let (tx_tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(256);

    let mut read_file = tun_file.try_clone()?;
    let mut write_file = tun_file;

    std::thread::spawn(move || {
        let mut buf = vec![0u8; 2048];
        loop {
            match read_file.read(&mut buf) {
                Ok(n) if n > 0 => {
                    if rx_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
    });

    std::thread::spawn(move || {
        while let Some(pkt) = tx_rx.blocking_recv() {
            if write_file.write_all(&pkt).is_err() {
                break;
            }
        }
    });

    let mut proc = TunPacketProcessor::new(cfg, ctx, tx_tx);
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    loop {
        tokio::select! {
            Some(pkt) = rx_rx.recv() => {
                proc.handle_packet(pkt).await;
            }
            _ = tick.tick() => {
                proc.poll_smoltcp();
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn run_tun_inbound(cfg: TunInboundConfig, _ctx: InboundContext) -> Result<()> {
    warn!(
        "inbounds.tun ('{}') OS driver integration requires Linux /dev/net/tun (or Wintun/utun admin adapter on desktop); TUN packet engine available for embedded/Linux runs",
        cfg.interface_name
    );
    let _ = debug!("TUN standby");
    std::future::pending::<Result<()>>().await
}
