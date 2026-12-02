use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::crypto::{
    random_salt, CipherKind, Psk, StreamCipher, UdpCipher, AEAD_TAG_LEN, SALT_LEN,
};
use crate::error::{PulseError, Result};
use crate::replay::{unix_timestamp_secs, verify_timestamp};
use crate::slab::SlabBuf;

pub const PROTOCOL_VERSION: u8 = 0x01;

pub const CMD_TCP: u8 = 0x01;
pub const CMD_UOT: u8 = 0x02;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const MAX_HEADER_LEN: usize = 16_384;
pub const MAX_CHUNK_LEN: usize = 16_384;

pub const UOT_TYPE_UDP: u8 = 0x01;
pub const UOT_TYPE_ICMP: u8 = 0x02;
pub const UOT_TYPE_PING: u8 = 0x03;
pub const UOT_TYPE_PONG: u8 = 0x04;

pub const NATIVE_UDP_TYPE_UDP: u8 = 0x01;
pub const NATIVE_UDP_TYPE_ICMP: u8 = 0x02;
pub const NATIVE_UDP_TYPE_KEEPALIVE: u8 = 0x03;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ipv4(Ipv4Addr, u16),
    Ipv6(Ipv6Addr, u16),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ipv4(_, p) | TargetAddr::Ipv6(_, p) | TargetAddr::Domain(_, p) => *p,
        }
    }

    pub fn with_port(&self, port: u16) -> Self {
        match self {
            TargetAddr::Ipv4(ip, _) => TargetAddr::Ipv4(*ip, port),
            TargetAddr::Ipv6(ip, _) => TargetAddr::Ipv6(*ip, port),
            TargetAddr::Domain(d, _) => TargetAddr::Domain(d.clone(), port),
        }
    }

    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => TargetAddr::Ipv4(*v4.ip(), v4.port()),
            SocketAddr::V6(v6) => TargetAddr::Ipv6(*v6.ip(), v6.port()),
        }
    }

    pub fn from_ip_port(ip: IpAddr, port: u16) -> Self {
        match ip {
            IpAddr::V4(v4) => TargetAddr::Ipv4(v4, port),
            IpAddr::V6(v6) => TargetAddr::Ipv6(v6, port),
        }
    }

    pub fn to_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            TargetAddr::Ipv4(ip, p) => Some(SocketAddr::new(IpAddr::V4(*ip), *p)),
            TargetAddr::Ipv6(ip, p) => Some(SocketAddr::new(IpAddr::V6(*ip), *p)),
            TargetAddr::Domain(_, _) => None,
        }
    }

    pub fn host_string(&self) -> String {
        match self {
            TargetAddr::Ipv4(ip, _) => ip.to_string(),
            TargetAddr::Ipv6(ip, _) => ip.to_string(),
            TargetAddr::Domain(d, _) => d.clone(),
        }
    }

    pub fn encoded_len(&self) -> usize {
        match self {
            TargetAddr::Ipv4(_, _) => 1 + 4 + 2,
            TargetAddr::Ipv6(_, _) => 1 + 16 + 2,
            TargetAddr::Domain(d, _) => 1 + 1 + d.len() + 2,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            TargetAddr::Ipv4(ip, port) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            TargetAddr::Ipv6(ip, port) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            TargetAddr::Domain(domain, port) => {
                if domain.is_empty() || domain.len() > 255 {
                    return Err(PulseError::Protocol(format!(
                        "invalid domain length: {}",
                        domain.len()
                    )));
                }
                out.push(ATYP_DOMAIN);
                out.push(domain.len() as u8);
                out.extend_from_slice(domain.as_bytes());
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<(Self, usize)> {
        if buf.is_empty() {
            return Err(PulseError::Protocol("empty address buffer".into()));
        }
        match buf[0] {
            ATYP_IPV4 => {
                if buf.len() < 7 {
                    return Err(PulseError::Protocol("truncated IPv4 address".into()));
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((TargetAddr::Ipv4(ip, port), 7))
            }
            ATYP_IPV6 => {
                if buf.len() < 19 {
                    return Err(PulseError::Protocol("truncated IPv6 address".into()));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((TargetAddr::Ipv6(ip, port), 19))
            }
            ATYP_DOMAIN => {
                if buf.len() < 2 {
                    return Err(PulseError::Protocol("truncated domain length".into()));
                }
                let len = buf[1] as usize;
                if len == 0 || buf.len() < 2 + len + 2 {
                    return Err(PulseError::Protocol("truncated domain address".into()));
                }
                let domain = std::str::from_utf8(&buf[2..2 + len])
                    .map_err(|_| PulseError::Protocol("invalid UTF-8 domain".into()))?
                    .to_string();
                let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
                Ok((TargetAddr::Domain(domain, port), 2 + len + 2))
            }
            other => Err(PulseError::Protocol(format!("invalid ATYP: {other:#x}"))),
        }
    }
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TargetAddr::Ipv4(ip, p) => write!(f, "{ip}:{p}"),
            TargetAddr::Ipv6(ip, p) => write!(f, "[{ip}]:{p}"),
            TargetAddr::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

/// Decoded `ReqHeader` for stream protocol (§4.1).
#[derive(Debug, Clone)]
pub enum StreamRequest {
    Tcp {
        timestamp: u32,
        target: TargetAddr,
        init_data: Vec<u8>,
    },
    Uot {
        timestamp: u32,
        session_id: u64,
    },
}

impl StreamRequest {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(64);
        buf.push(PROTOCOL_VERSION);
        match self {
            StreamRequest::Tcp {
                timestamp,
                target,
                init_data,
            } => {
                buf.push(CMD_TCP);
                buf.extend_from_slice(&timestamp.to_be_bytes());
                target.encode(&mut buf)?;
                buf.extend_from_slice(init_data);
            }
            StreamRequest::Uot {
                timestamp,
                session_id,
            } => {
                buf.push(CMD_UOT);
                buf.extend_from_slice(&timestamp.to_be_bytes());
                buf.extend_from_slice(&session_id.to_be_bytes());
            }
        }
        if buf.len() > MAX_HEADER_LEN {
            return Err(PulseError::HeaderTooLarge(buf.len()));
        }
        Ok(buf)
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 6 {
            return Err(PulseError::Protocol("ReqHeader too short".into()));
        }
        let ver = buf[0];
        if ver != PROTOCOL_VERSION {
            return Err(PulseError::Protocol(format!(
                "unsupported protocol version: {ver:#x}"
            )));
        }
        let cmd = buf[1];
        let timestamp = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
        match cmd {
            CMD_TCP => {
                let (target, consumed) = TargetAddr::decode(&buf[6..])?;
                let init_data = buf[6 + consumed..].to_vec();
                Ok(StreamRequest::Tcp {
                    timestamp,
                    target,
                    init_data,
                })
            }
            CMD_UOT => {
                if buf.len() != 14 {
                    return Err(PulseError::Protocol(format!(
                        "invalid UoT header length: {}",
                        buf.len()
                    )));
                }
                let mut sid = [0u8; 8];
                sid.copy_from_slice(&buf[6..14]);
                Ok(StreamRequest::Uot {
                    timestamp,
                    session_id: u64::from_be_bytes(sid),
                })
            }
            other => Err(PulseError::Protocol(format!("unsupported cmd: {other:#x}"))),
        }
    }

    pub fn timestamp(&self) -> u32 {
        match self {
            StreamRequest::Tcp { timestamp, .. } | StreamRequest::Uot { timestamp, .. } => {
                *timestamp
            }
        }
    }
}

/// Encrypted stream writer for Client (sends ClientSalt + ReqHeader first) or Server (sends ServerSalt lazily on first write).
pub struct PulseStreamWriter<W> {
    inner: W,
    cipher: StreamCipher,
    pending_salt: Option<[u8; SALT_LEN]>,
}

impl<W: AsyncWrite + Unpin> PulseStreamWriter<W> {
    /// Client side: sends 0-RTT `[ClientSalt(16B) | AEAD(HeaderLen:2B)+Tag | AEAD(ReqHeader)+Tag]` in one flush.
    pub async fn client_handshake(
        mut inner: W,
        psk: &Psk,
        cipher_kind: CipherKind,
        req: &StreamRequest,
    ) -> Result<(Self, [u8; SALT_LEN])> {
        let client_salt = random_salt();
        let mut cipher = StreamCipher::new_c2s(psk, cipher_kind, &client_salt)?;
        let header_plain = req.encode()?;
        let header_len = header_plain.len() as u16;

        let enc_len = cipher.seal_to_vec(&header_len.to_be_bytes())?;
        let enc_hdr = cipher.seal_to_vec(&header_plain)?;

        let mut frame = Vec::with_capacity(SALT_LEN + enc_len.len() + enc_hdr.len());
        frame.extend_from_slice(&client_salt);
        frame.extend_from_slice(&enc_len);
        frame.extend_from_slice(&enc_hdr);
        inner.write_all(&frame).await?;
        inner.flush().await?;

        Ok((
            Self {
                inner,
                cipher,
                pending_salt: None,
            },
            client_salt,
        ))
    }

    /// Server side: defers emitting `ServerSalt(16B)` until the first payload chunk is written.
    pub fn server_new(
        inner: W,
        psk: &Psk,
        cipher_kind: CipherKind,
        client_salt: &[u8; SALT_LEN],
    ) -> Result<Self> {
        let server_salt = random_salt();
        let cipher = StreamCipher::new_s2c(psk, cipher_kind, client_salt, &server_salt)?;
        Ok(Self {
            inner,
            cipher,
            pending_salt: Some(server_salt),
        })
    }

    /// Writes a single AEAD length-prefixed chunk (must be `<= MAX_CHUNK_LEN`).
    pub async fn write_frame(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_CHUNK_LEN {
            return Err(PulseError::PayloadTooLarge(payload.len()));
        }
        let len_bytes = (payload.len() as u16).to_be_bytes();
        let enc_len = self.cipher.seal_to_vec(&len_bytes)?;
        let enc_body = self.cipher.seal_to_vec(payload)?;

        let extra = if self.pending_salt.is_some() { SALT_LEN } else { 0 };
        let mut wire = Vec::with_capacity(extra + enc_len.len() + enc_body.len());
        if let Some(salt) = self.pending_salt.take() {
            wire.extend_from_slice(&salt);
        }
        wire.extend_from_slice(&enc_len);
        wire.extend_from_slice(&enc_body);
        self.inner.write_all(&wire).await?;
        self.inner.flush().await?;
        Ok(())
    }

    /// Splits arbitrary TCP byte streams into `<= MAX_CHUNK_LEN` frames and sends them.
    pub async fn write_stream_bytes(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let n = data.len().min(MAX_CHUNK_LEN);
            self.write_frame(&data[..n]).await?;
            data = &data[n..];
        }
        Ok(())
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        let _ = self.inner.shutdown().await;
        Ok(())
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

/// Encrypted stream reader for Client (lazily reads ServerSalt on first frame) or Server (reads ClientSalt + ReqHeader).
pub struct PulseStreamReader<R> {
    inner: R,
    cipher: Option<StreamCipher>,
    // For client side lazy S2C key derivation upon receiving ServerSalt:
    client_s2c_init: Option<(Psk, CipherKind, [u8; SALT_LEN])>,
}

impl<R: AsyncRead + Unpin> PulseStreamReader<R> {
    pub fn client_new(
        inner: R,
        psk: Psk,
        cipher_kind: CipherKind,
        client_salt: [u8; SALT_LEN],
    ) -> Self {
        Self {
            inner,
            cipher: None,
            client_s2c_init: Some((psk, cipher_kind, client_salt)),
        }
    }

    /// Server side: reads `ClientSalt(16B)`, `AEAD(HeaderLen:2B)+Tag`, `AEAD(ReqHeader)+Tag`.
    /// Caller should validate `client_salt` against `SaltReplayGuard` and `req.timestamp()`!
    pub async fn server_handshake(
        mut inner: R,
        psk: &Psk,
        cipher_kind: CipherKind,
    ) -> Result<(Self, [u8; SALT_LEN], StreamRequest)> {
        let mut client_salt = [0u8; SALT_LEN];
        inner.read_exact(&mut client_salt).await?;

        let mut cipher = StreamCipher::new_c2s(psk, cipher_kind, &client_salt)?;

        let mut len_buf = [0u8; 2 + AEAD_TAG_LEN];
        inner.read_exact(&mut len_buf).await?;
        let len_plain = cipher.open_in_place(&mut len_buf)?;
        let header_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
        if header_len == 0 || header_len > MAX_HEADER_LEN {
            return Err(PulseError::HeaderTooLarge(header_len));
        }

        let mut hdr_buf = vec![0u8; header_len + AEAD_TAG_LEN];
        inner.read_exact(&mut hdr_buf).await?;
        let hdr_plain = cipher.open_in_place(&mut hdr_buf)?;
        let req = StreamRequest::decode(hdr_plain)?;

        Ok((
            Self {
                inner,
                cipher: Some(cipher),
                client_s2c_init: None,
            },
            client_salt,
            req,
        ))
    }

    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    pub fn map_inner<R2, F: FnOnce(R) -> R2>(self, f: F) -> PulseStreamReader<R2> {
        PulseStreamReader {
            inner: f(self.inner),
            cipher: self.cipher,
            client_s2c_init: self.client_s2c_init,
        }
    }

    /// Reads the next AEAD frame. Returns `Ok(None)` on clean EOF at frame boundary.
    pub async fn read_frame(&mut self) -> Result<Option<Vec<u8>>> {
        if self.cipher.is_none() {
            if self.client_s2c_init.is_none() {
                return Err(PulseError::Protocol("missing S2C init state".into()));
            }
            let mut server_salt = [0u8; SALT_LEN];
            match read_exact_or_eof(&mut self.inner, &mut server_salt).await? {
                false => return Ok(None),
                true => {}
            }
            let (psk, cipher_kind, client_salt) = self.client_s2c_init.take().unwrap();
            self.cipher = Some(StreamCipher::new_s2c(
                &psk,
                cipher_kind,
                &client_salt,
                &server_salt,
            )?);
        }

        let cipher = self.cipher.as_mut().unwrap();
        let mut len_buf = [0u8; 2 + AEAD_TAG_LEN];
        if !read_exact_or_eof(&mut self.inner, &mut len_buf).await? {
            return Ok(None);
        }
        let len_plain = cipher.open_in_place(&mut len_buf)?;
        let payload_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
        if payload_len > MAX_CHUNK_LEN {
            return Err(PulseError::PayloadTooLarge(payload_len));
        }
        let mut body_buf = vec![0u8; payload_len + AEAD_TAG_LEN];
        self.inner.read_exact(&mut body_buf).await?;
        let body_plain = cipher.open_in_place(&mut body_buf)?;
        Ok(Some(body_plain.to_vec()))
    }
}

async fn read_exact_or_eof<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut [u8]) -> Result<bool> {
    let mut read = 0;
    while read < buf.len() {
        let n = reader.read(&mut buf[read..]).await?;
        if n == 0 {
            if read == 0 {
                return Ok(false);
            }
            return Err(PulseError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF mid-frame",
            )));
        }
        read += n;
    }
    Ok(true)
}

/// UoT bidirectional frame (§4.1 Mode 2).
/// 1 AEAD payload chunk == 1 complete UoT frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UotFrame {
    Udp {
        flag: u8,
        client_port: u16,
        remote: TargetAddr,
        data: Vec<u8>,
    },
    Icmp {
        flag: u8,
        icmp_id: u16,
        icmp_seq: u16,
        remote: TargetAddr, // port field mirrors icmp_seq
        data: Vec<u8>,
    },
    Ping {
        flag: u8,
        timestamp_ms: u64,
    },
    Pong {
        flag: u8,
        timestamp_ms: u64,
    },
}

impl UotFrame {
    pub fn is_priority_control(&self) -> bool {
        match self {
            UotFrame::Ping { .. } | UotFrame::Pong { .. } => true,
            UotFrame::Udp { remote, .. } => remote.port() == 53,
            UotFrame::Icmp { .. } => false,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(64);
        match self {
            UotFrame::Udp {
                flag,
                client_port,
                remote,
                data,
            } => {
                out.push(UOT_TYPE_UDP);
                out.push(*flag);
                out.extend_from_slice(&client_port.to_be_bytes());
                remote.encode(&mut out)?;
                out.extend_from_slice(data);
            }
            UotFrame::Icmp {
                flag,
                icmp_id,
                icmp_seq,
                remote,
                data,
            } => {
                out.push(UOT_TYPE_ICMP);
                out.push(*flag);
                out.extend_from_slice(&icmp_id.to_be_bytes());
                remote.with_port(*icmp_seq).encode(&mut out)?;
                out.extend_from_slice(data);
            }
            UotFrame::Ping { flag, timestamp_ms } => {
                out.push(UOT_TYPE_PING);
                out.push(*flag);
                out.extend_from_slice(&timestamp_ms.to_be_bytes());
            }
            UotFrame::Pong { flag, timestamp_ms } => {
                out.push(UOT_TYPE_PONG);
                out.push(*flag);
                out.extend_from_slice(&timestamp_ms.to_be_bytes());
            }
        }
        if out.len() > MAX_CHUNK_LEN {
            return Err(PulseError::PayloadTooLarge(out.len()));
        }
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 2 {
            return Err(PulseError::Protocol("UoT frame too short".into()));
        }
        let ftype = buf[0];
        let flag = buf[1];
        match ftype {
            UOT_TYPE_UDP => {
                if buf.len() < 4 {
                    return Err(PulseError::Protocol("UoT UDP frame too short".into()));
                }
                let client_port = u16::from_be_bytes([buf[2], buf[3]]);
                let (remote, consumed) = TargetAddr::decode(&buf[4..])?;
                let data = buf[4 + consumed..].to_vec();
                Ok(UotFrame::Udp {
                    flag,
                    client_port,
                    remote,
                    data,
                })
            }
            UOT_TYPE_ICMP => {
                if buf.len() < 4 {
                    return Err(PulseError::Protocol("UoT ICMP frame too short".into()));
                }
                let icmp_id = u16::from_be_bytes([buf[2], buf[3]]);
                let (remote, consumed) = TargetAddr::decode(&buf[4..])?;
                let icmp_seq = remote.port();
                let data = buf[4 + consumed..].to_vec();
                Ok(UotFrame::Icmp {
                    flag,
                    icmp_id,
                    icmp_seq,
                    remote,
                    data,
                })
            }
            UOT_TYPE_PING | UOT_TYPE_PONG => {
                if buf.len() != 10 {
                    return Err(PulseError::Protocol("UoT Ping/Pong invalid len".into()));
                }
                let mut ts = [0u8; 8];
                ts.copy_from_slice(&buf[2..10]);
                let timestamp_ms = u64::from_be_bytes(ts);
                if ftype == UOT_TYPE_PING {
                    Ok(UotFrame::Ping { flag, timestamp_ms })
                } else {
                    Ok(UotFrame::Pong { flag, timestamp_ms })
                }
            }
            other => Err(PulseError::Protocol(format!("invalid UoT type: {other:#x}"))),
        }
    }
}

/// Decoded single-port pure UDP / ICMP Echo inner packet (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeUdpInner {
    pub ptype: u8,
    pub flag: u8,
    pub timestamp: u32,
    pub client_port: u16, // ICMP Identifier when ptype == 0x02
    pub remote: TargetAddr, // port is ICMP Sequence when ptype == 0x02
    pub payload: Vec<u8>,
}

/// Outer wire header size: SessionID(8) + PacketID(8) = 16 bytes.
pub const NATIVE_UDP_OUTER_HDR_LEN: usize = 16;

impl NativeUdpInner {
    pub fn new_udp(client_port: u16, remote: TargetAddr, payload: Vec<u8>) -> Self {
        Self {
            ptype: NATIVE_UDP_TYPE_UDP,
            flag: 0,
            timestamp: unix_timestamp_secs(),
            client_port,
            remote,
            payload,
        }
    }

    pub fn new_icmp(icmp_id: u16, icmp_seq: u16, remote_host: TargetAddr, payload: Vec<u8>) -> Self {
        Self {
            ptype: NATIVE_UDP_TYPE_ICMP,
            flag: 0,
            timestamp: unix_timestamp_secs(),
            client_port: icmp_id,
            remote: remote_host.with_port(icmp_seq),
            payload,
        }
    }

    pub fn new_keepalive() -> Self {
        Self {
            ptype: NATIVE_UDP_TYPE_KEEPALIVE,
            flag: 0,
            timestamp: unix_timestamp_secs(),
            client_port: 0,
            remote: TargetAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
            payload: Vec::new(),
        }
    }

    pub fn encode_header(&self) -> Result<Vec<u8>> {
        let mut hdr = Vec::with_capacity(8 + self.remote.encoded_len());
        hdr.push(self.ptype);
        hdr.push(self.flag);
        hdr.extend_from_slice(&self.timestamp.to_be_bytes());
        hdr.extend_from_slice(&self.client_port.to_be_bytes());
        self.remote.encode(&mut hdr)?;
        Ok(hdr)
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 8 {
            return Err(PulseError::Protocol("native UDP inner header too short".into()));
        }
        let ptype = buf[0];
        let flag = buf[1];
        let timestamp = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let client_port = u16::from_be_bytes([buf[6], buf[7]]);
        let (remote, consumed) = TargetAddr::decode(&buf[8..])?;
        let payload = buf[8 + consumed..].to_vec();
        Ok(Self {
            ptype,
            flag,
            timestamp,
            client_port,
            remote,
            payload,
        })
    }

    /// In-place slab encryption (§8): prepends InnerHeader, seals in-place into SlabBuf,
    /// appends 16B tag, prepends `[SessionID(8B) | PacketID(8B)]`.
    pub fn seal_into_slab(
        &self,
        cipher: &UdpCipher,
        dir: u8,
        packet_id: u64,
        slab: &mut SlabBuf,
    ) -> Result<()> {
        let inner_hdr = self.encode_header()?;
        slab.write_payload(&self.payload)
            .map_err(|e| PulseError::Protocol(e.into()))?;
        if inner_hdr.len() + NATIVE_UDP_OUTER_HDR_LEN > slab.headroom() {
            // Fallback for long domain names (>48 bytes): place inner_hdr + payload directly at offset 16.
            let total_plain = inner_hdr.len() + self.payload.len();
            if NATIVE_UDP_OUTER_HDR_LEN + total_plain + AEAD_TAG_LEN > crate::slab::SLAB_CAPACITY {
                return Err(PulseError::PayloadTooLarge(total_plain));
            }
            let raw = slab.raw_recv_mut();
            raw[..8].copy_from_slice(&cipher.session_id().to_be_bytes());
            raw[8..16].copy_from_slice(&packet_id.to_be_bytes());
            raw[16..16 + inner_hdr.len()].copy_from_slice(&inner_hdr);
            raw[16 + inner_hdr.len()..16 + total_plain].copy_from_slice(&self.payload);
            let tag = cipher.seal_in_place_separate_tag(
                dir,
                packet_id,
                &mut raw[16..16 + total_plain],
            )?;
            raw[16 + total_plain..16 + total_plain + AEAD_TAG_LEN].copy_from_slice(&tag);
            slab.set_len_from_start(16 + total_plain + AEAD_TAG_LEN);
            return Ok(());
        }

        slab.prepend(&inner_hdr)
            .map_err(|e| PulseError::Protocol(e.into()))?;
        let tag = cipher.seal_in_place_separate_tag(dir, packet_id, slab.as_mut_slice())?;
        slab.append(&tag)
            .map_err(|e| PulseError::Protocol(e.into()))?;
        let mut outer = [0u8; NATIVE_UDP_OUTER_HDR_LEN];
        outer[..8].copy_from_slice(&cipher.session_id().to_be_bytes());
        outer[8..16].copy_from_slice(&packet_id.to_be_bytes());
        slab.prepend(&outer)
            .map_err(|e| PulseError::Protocol(e.into()))?;
        Ok(())
    }

    /// Parses outer header `(SessionID, PacketID)` without decrypting.
    pub fn peek_outer(packet: &[u8]) -> Result<(u64, u64)> {
        if packet.len() < NATIVE_UDP_OUTER_HDR_LEN + AEAD_TAG_LEN + 8 {
            return Err(PulseError::Protocol("native UDP packet too short".into()));
        }
        let session_id = u64::from_be_bytes(packet[0..8].try_into().unwrap());
        let packet_id = u64::from_be_bytes(packet[8..16].try_into().unwrap());
        Ok((session_id, packet_id))
    }

    /// Decrypts a native UDP packet in-place and validates ±30s timestamp.
    pub fn open_in_place(
        cipher: &UdpCipher,
        dir: u8,
        packet: &mut [u8],
        check_timestamp: bool,
    ) -> Result<(u64, Self)> {
        let (session_id, packet_id) = Self::peek_outer(packet)?;
        if session_id != cipher.session_id() {
            return Err(PulseError::Protocol("session_id mismatch".into()));
        }
        let plain = cipher.open_in_place(dir, packet_id, &mut packet[NATIVE_UDP_OUTER_HDR_LEN..])?;
        let inner = Self::decode(plain)?;
        if check_timestamp {
            verify_timestamp(inner.timestamp)?;
        }
        Ok((packet_id, inner))
    }
}
