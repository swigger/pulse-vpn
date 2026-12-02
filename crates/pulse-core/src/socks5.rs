use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::{PulseError, Result};
use crate::protocol::{TargetAddr, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6};
use crate::slab::SlabBuf;

#[derive(Debug, Clone)]
pub struct Socks5UpstreamConfig {
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl Socks5UpstreamConfig {
    pub fn addr_string(&self) -> String {
        format!("{}:{}", self.server, self.port)
    }
}

async fn socks5_handshake(stream: &mut TcpStream, cfg: &Socks5UpstreamConfig) -> Result<()> {
    let use_auth = !cfg.username.is_empty() || !cfg.password.is_empty();
    if use_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }

    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x05 {
        return Err(PulseError::Socks5(format!(
            "invalid SOCKS version in greeting: {:#x}",
            resp[0]
        )));
    }

    match resp[1] {
        0x00 => Ok(()),
        0x02 => {
            if !use_auth {
                return Err(PulseError::Socks5(
                    "upstream requires auth but no credentials configured".into(),
                ));
            }
            let u = cfg.username.as_bytes();
            let p = cfg.password.as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err(PulseError::Socks5("username/password > 255 bytes".into()));
            }
            let mut auth_req = Vec::with_capacity(3 + u.len() + p.len());
            auth_req.push(0x01);
            auth_req.push(u.len() as u8);
            auth_req.extend_from_slice(u);
            auth_req.push(p.len() as u8);
            auth_req.extend_from_slice(p);
            stream.write_all(&auth_req).await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                return Err(PulseError::Socks5(format!(
                    "username/password authentication rejected: {:#x}",
                    auth_resp[1]
                )));
            }
            Ok(())
        }
        method => Err(PulseError::Socks5(format!(
            "no acceptable auth method: {method:#x}"
        ))),
    }
}

async fn read_socks5_reply(stream: &mut TcpStream) -> Result<TargetAddr> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(PulseError::Socks5(format!(
            "invalid reply version: {:#x}",
            head[0]
        )));
    }
    if head[1] != 0x00 {
        return Err(PulseError::Socks5(format!(
            "SOCKS5 request failed with REP={:#x}",
            head[1]
        )));
    }
    let atyp = head[3];
    match atyp {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(TargetAddr::Ipv4(ip, port))
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(TargetAddr::Ipv6(Ipv6Addr::from(octets), port))
        }
        ATYP_DOMAIN => {
            let mut len_b = [0u8; 1];
            stream.read_exact(&mut len_b).await?;
            let dlen = len_b[0] as usize;
            let mut buf = vec![0u8; dlen + 2];
            stream.read_exact(&mut buf).await?;
            let domain = String::from_utf8(buf[..dlen].to_vec())
                .map_err(|_| PulseError::Socks5("invalid domain in BND.ADDR".into()))?;
            let port = u16::from_be_bytes([buf[dlen], buf[dlen + 1]]);
            Ok(TargetAddr::Domain(domain, port))
        }
        other => Err(PulseError::Socks5(format!("invalid BND ATYP: {other:#x}"))),
    }
}

/// Open an upstream SOCKS5 TCP CONNECT tunnel (RFC 1928 §4, CMD=0x01).
pub async fn socks5_connect(
    cfg: &Socks5UpstreamConfig,
    target: &TargetAddr,
) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(cfg.addr_string()).await?;
    let _ = stream.set_nodelay(true);
    socks5_handshake(&mut stream, cfg).await?;

    let mut req = Vec::with_capacity(4 + target.encoded_len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    target.encode(&mut req)?;
    stream.write_all(&req).await?;

    let _bnd = read_socks5_reply(&mut stream).await?;
    Ok(stream)
}

/// Active SOCKS5 UDP ASSOCIATE control session (RFC 1928 §7, CMD=0x03).
/// The TCP `control_stream` MUST stay open for the lifetime of UDP relaying.
pub struct Socks5UdpAssociation {
    pub control_stream: TcpStream,
    pub relay_addr: SocketAddr,
}

/// Open an upstream SOCKS5 UDP ASSOCIATE tunnel and resolve `BND.ADDR` (auto-replacing
/// unspecified `0.0.0.0` / `::` with the connected SOCKS5 server's IP per design.md §5.5.2).
pub async fn socks5_udp_associate(cfg: &Socks5UpstreamConfig) -> Result<Socks5UdpAssociation> {
    let mut stream = TcpStream::connect(cfg.addr_string()).await?;
    let _ = stream.set_nodelay(true);
    let peer_ip = stream.peer_addr()?.ip();
    socks5_handshake(&mut stream, cfg).await?;

    // CMD = 0x03 (UDP ASSOCIATE), DST = 0.0.0.0:0
    stream
        .write_all(&[0x05, 0x03, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
        .await?;

    let bnd = read_socks5_reply(&mut stream).await?;
    let relay_addr = match bnd {
        TargetAddr::Ipv4(ip, port) => {
            if ip.is_unspecified() {
                SocketAddr::new(peer_ip, port)
            } else {
                SocketAddr::new(IpAddr::V4(ip), port)
            }
        }
        TargetAddr::Ipv6(ip, port) => {
            if ip.is_unspecified() {
                SocketAddr::new(peer_ip, port)
            } else {
                SocketAddr::new(IpAddr::V6(ip), port)
            }
        }
        TargetAddr::Domain(host, port) => {
            let mut addrs = tokio::net::lookup_host((host.as_str(), port)).await?;
            addrs
                .next()
                .ok_or_else(|| PulseError::Socks5("failed to resolve BND.ADDR domain".into()))?
        }
    };

    if relay_addr.port() == 0 {
        return Err(PulseError::Socks5("upstream returned BND.PORT=0".into()));
    }

    Ok(Socks5UdpAssociation {
        control_stream: stream,
        relay_addr,
    })
}

/// Encode SOCKS5 UDP header in-place into SlabBuf headroom (zero-copy when headroom suffices).
/// Header: `[RSV(2B=0x0000) | FRAG(1B=0x00) | ATYP | DST.ADDR | DST.PORT]`
pub fn encode_socks5_udp_into_slab(
    target: &TargetAddr,
    payload: &[u8],
    slab: &mut SlabBuf,
) -> Result<()> {
    let mut hdr = Vec::with_capacity(3 + target.encoded_len());
    hdr.extend_from_slice(&[0x00, 0x00, 0x00]);
    target.encode(&mut hdr)?;

    slab.write_payload(payload)
        .map_err(|e| PulseError::Socks5(e.into()))?;
    if hdr.len() <= slab.headroom() {
        slab.prepend(&hdr)
            .map_err(|e| PulseError::Socks5(e.into()))?;
        Ok(())
    } else {
        // Fallback for very long domains > 61 bytes
        let total = hdr.len() + payload.len();
        if total > crate::slab::SLAB_CAPACITY {
            return Err(PulseError::PayloadTooLarge(total));
        }
        let raw = slab.raw_recv_mut();
        raw[..hdr.len()].copy_from_slice(&hdr);
        raw[hdr.len()..total].copy_from_slice(payload);
        slab.set_len_from_start(total);
        Ok(())
    }
}

/// Parse a SOCKS5 UDP datagram. Rejects fragmented datagrams (`FRAG != 0x00`) per design.md §5.5.2.
pub fn decode_socks5_udp(packet: &[u8]) -> Result<(TargetAddr, &[u8])> {
    if packet.len() < 4 {
        return Err(PulseError::Socks5("SOCKS5 UDP packet too short".into()));
    }
    if packet[2] != 0x00 {
        return Err(PulseError::Socks5(format!(
            "dropping fragmented SOCKS5 UDP packet FRAG={:#x}",
            packet[2]
        )));
    }
    let (addr, consumed) = TargetAddr::decode(&packet[3..])?;
    Ok((addr, &packet[3 + consumed..]))
}
