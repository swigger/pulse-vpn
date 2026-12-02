use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::Duration;

use anyhow::Result;
use pulse_core::config::ServerConfig;
use pulse_core::protocol::TargetAddr;
use pulse_core::socks5::{socks5_connect, Socks5UpstreamConfig};
use tokio::net::TcpStream;
use tracing::{debug, warn};

#[derive(Clone)]
pub struct UpstreamDispatcher {
    pub kind: UpstreamKind,
    pub udp_enabled: bool,
    pub icmp_outbound: IcmpOutboundPolicy,
}

#[derive(Clone)]
pub enum UpstreamKind {
    Direct,
    Socks5(Socks5UpstreamConfig),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IcmpOutboundPolicy {
    Direct,
    Drop,
}

impl UpstreamDispatcher {
    pub fn from_config(cfg: &ServerConfig) -> Self {
        let kind = if cfg.upstream.kind == "socks5" {
            UpstreamKind::Socks5(Socks5UpstreamConfig {
                server: cfg.upstream.socks5.server.clone(),
                port: cfg.upstream.socks5.port,
                username: cfg.upstream.socks5.username.clone(),
                password: cfg.upstream.socks5.password.clone(),
            })
        } else {
            UpstreamKind::Direct
        };
        let icmp_outbound = if cfg.server.icmp_outbound == "drop" {
            IcmpOutboundPolicy::Drop
        } else {
            IcmpOutboundPolicy::Direct
        };
        Self {
            kind,
            udp_enabled: cfg.upstream.udp,
            icmp_outbound,
        }
    }

    pub async fn connect_tcp(&self, target: &TargetAddr) -> Result<TcpStream> {
        match &self.kind {
            UpstreamKind::Direct => {
                let stream = match target {
                    TargetAddr::Ipv4(ip, port) => {
                        TcpStream::connect(SocketAddr::new(IpAddr::V4(*ip), *port)).await?
                    }
                    TargetAddr::Ipv6(ip, port) => {
                        TcpStream::connect(SocketAddr::new(IpAddr::V6(*ip), *port)).await?
                    }
                    TargetAddr::Domain(host, port) => {
                        TcpStream::connect((host.as_str(), *port)).await?
                    }
                };
                let _ = stream.set_nodelay(true);
                Ok(stream)
            }
            UpstreamKind::Socks5(s5) => match socks5_connect(s5, target).await {
                Ok(s) => Ok(s),
                Err(e) => {
                    warn!("[UPSTREAM] SOCKS5 CONNECT to {target} failed: {e}");
                    Err(e.into())
                }
            },
        }
    }

    pub async fn resolve_target_v4(&self, target: &TargetAddr) -> Result<Ipv4Addr> {
        match target {
            TargetAddr::Ipv4(ip, _) => Ok(*ip),
            TargetAddr::Domain(host, _) => {
                let mut addrs = tokio::net::lookup_host((host.as_str(), 0)).await?;
                for a in &mut addrs {
                    if let IpAddr::V4(v4) = a.ip() {
                        return Ok(v4);
                    }
                }
                anyhow::bail!("no IPv4 address for {host}")
            }
            TargetAddr::Ipv6(_, _) => anyhow::bail!("ICMPv6 not supported in unprivileged v4 echo"),
        }
    }

    /// Execute an ICMP Echo Request via unprivileged DGRAM ICMP socket (Linux/macOS)
    /// bypassing SOCKS5 per design.md §5.5.2. Returns `(reply_src_ip, seq, payload)` on reply.
    pub async fn send_icmp_echo(
        &self,
        target: &TargetAddr,
        icmp_id: u16,
        icmp_seq: u16,
        payload: &[u8],
    ) -> Option<(Ipv4Addr, u16, Vec<u8>)> {
        if self.icmp_outbound == IcmpOutboundPolicy::Drop {
            return None;
        }
        let dst_ip = match self.resolve_target_v4(target).await {
            Ok(ip) => ip,
            Err(e) => {
                debug!("ICMP resolve failed for {target}: {e}");
                return None;
            }
        };
        let payload_owned = payload.to_vec();
        tokio::task::spawn_blocking(move || {
            send_icmp_echo_blocking(dst_ip, icmp_id, icmp_seq, &payload_owned)
        })
        .await
        .ok()
        .flatten()
    }
}

fn icmp_checksum(data: &[u8]) -> u16 {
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn send_icmp_echo_blocking(
    dst_ip: Ipv4Addr,
    icmp_id: u16,
    icmp_seq: u16,
    payload: &[u8],
) -> Option<(Ipv4Addr, u16, Vec<u8>)> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::mem::MaybeUninit;

    // Prefer unprivileged DGRAM ICMP (no root/CAP_NET_RAW needed when ping_group_range allows)
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))
        .or_else(|_| Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)))
        .ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    sock.set_write_timeout(Some(Duration::from_secs(2))).ok()?;

    let mut pkt = Vec::with_capacity(8 + payload.len());
    pkt.push(8); // Echo Request
    pkt.push(0); // Code 0
    pkt.extend_from_slice(&[0, 0]); // Checksum placeholder
    pkt.extend_from_slice(&icmp_id.to_be_bytes());
    pkt.extend_from_slice(&icmp_seq.to_be_bytes());
    pkt.extend_from_slice(payload);
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());

    let dst = SocketAddr::new(IpAddr::V4(dst_ip), 0);
    sock.send_to(&pkt, &dst.into()).ok()?;

    let mut buf = [MaybeUninit::<u8>::uninit(); 1500];
    let (n, from) = sock.recv_from(&mut buf).ok()?;
    let data = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
    let reply_ip = from
        .as_socket_ipv4()
        .map(|s| *s.ip())
        .unwrap_or(dst_ip);

    // DGRAM ICMP starts directly at ICMP header; RAW ICMP includes IPv4 header (0x45..)
    let icmp_slice = if data.len() >= 28 && (data[0] >> 4) == 4 {
        let ihl = ((data[0] & 0x0f) as usize) * 4;
        if data.len() >= ihl + 8 {
            &data[ihl..]
        } else {
            return None;
        }
    } else {
        data
    };

    if icmp_slice.len() >= 8 && icmp_slice[0] == 0 {
        let seq = u16::from_be_bytes([icmp_slice[6], icmp_slice[7]]);
        return Some((reply_ip, seq, icmp_slice[8..].to_vec()));
    }
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn send_icmp_echo_blocking(
    _dst_ip: Ipv4Addr,
    _icmp_id: u16,
    _icmp_seq: u16,
    _payload: &[u8],
) -> Option<(Ipv4Addr, u16, Vec<u8>)> {
    let _ = icmp_checksum(&[]);
    None
}
