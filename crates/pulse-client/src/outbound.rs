use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use parking_lot::{Mutex, RwLock};
use pulse_core::config::{ClientConfig, OutboundConfig, OutboundGroupConfig};
use pulse_core::crypto::{
    random_session_id, CipherKind, Psk, UdpCipher, DIR_C2S, DIR_S2C,
};
use pulse_core::metrics::PulseMetrics;
use pulse_core::protocol::{
    NativeUdpInner, PulseStreamReader, PulseStreamWriter, StreamRequest, TargetAddr, UotFrame,
    NATIVE_UDP_TYPE_ICMP, NATIVE_UDP_TYPE_UDP,
};
use pulse_core::quic::QuicDetector;
use pulse_core::replay::{unix_timestamp_ms, unix_timestamp_secs};
use pulse_core::slab::SlabPool;
use pulse_core::uot_queue::{
    bind_outbound_socket, connect_tcp_with_mark, query_tcp_outq_bytes, tune_uot_tcp_stream,
    EnqueueResult, UotChannelState, UotCongestionQueue, UotQueueConfig,
};
use pulse_core::ws_stream::WsByteStream;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::dns::DnsEngine;

/// Represents a bidirectional proxied TCP stream (either direct TCP or encrypted Pulse stream).
pub enum ProxyTcpStream {
    Direct(TcpStream),
    Pulse {
        reader: Box<dyn AsyncRead + Unpin + Send>,
        writer: Box<dyn AsyncWrite + Unpin + Send>,
    },
}

/// Callback channel receiving UDP/ICMP replies for a specific `client_port` (or ICMP ID).
#[derive(Debug, Clone)]
pub enum InboundDatagramReply {
    Udp {
        remote: TargetAddr,
        payload: Vec<u8>,
    },
    Icmp {
        icmp_id: u16,
        icmp_seq: u16,
        remote: TargetAddr,
        payload: Vec<u8>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundStatusInfo {
    pub tag: String,
    pub kind: String,
    pub healthy: bool,
    pub udp_enabled: bool,
    pub uot_state: String,
    pub uot_rtt_ms: u64,
    pub uot_queue_packets: usize,
    pub uot_queue_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupStatusInfo {
    pub tag: String,
    pub active_member: String,
    pub manual_override: Option<String>,
    pub members: Vec<String>,
}

// ============================================================================
// TLS + WebSocket Dialer (supports `edge_ip`, custom `sni`, `Host`, and `ws://`)
// ============================================================================

#[derive(Debug, Clone)]
struct ParsedWsUrl {
    is_tls: bool,
    host: String,
    port: u16,
    path_and_query: String,
    host_header: String,
}

fn parse_ws_url(url: &str) -> Result<ParsedWsUrl> {
    let (is_tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (false, r)
    } else {
        anyhow::bail!("invalid ws url: {url}");
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let default_port = if is_tls { 443 } else { 80 };
    let (host, port) = if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            let h = &authority[1..end];
            let p = authority[end + 1..]
                .strip_prefix(':')
                .and_then(|s| s.parse().ok())
                .unwrap_or(default_port);
            (h.to_string(), p)
        } else {
            anyhow::bail!("invalid IPv6 authority in {url}");
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse()?)
    } else {
        (authority.to_string(), default_port)
    };
    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    Ok(ParsedWsUrl {
        is_tls,
        host,
        port,
        path_and_query,
        host_header,
    })
}

#[derive(Debug)]
struct InsecureVerifier;

impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_tls_connector(insecure: bool) -> Result<TlsConnector> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = if insecure {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
            .with_no_client_auth()
    } else {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };
    Ok(TlsConnector::from(Arc::new(cfg)))
}

pub enum ClientTransportStream {
    Plain(TcpStream),
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
}

impl ClientTransportStream {
    pub fn as_tcp_stream(&self) -> &TcpStream {
        match self {
            ClientTransportStream::Plain(t) => t,
            ClientTransportStream::Tls(t) => t.get_ref().0,
        }
    }
}

impl AsyncRead for ClientTransportStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            ClientTransportStream::Plain(t) => std::pin::Pin::new(t).poll_read(cx, buf),
            ClientTransportStream::Tls(t) => std::pin::Pin::new(t).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientTransportStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            ClientTransportStream::Plain(t) => std::pin::Pin::new(t).poll_write(cx, buf),
            ClientTransportStream::Tls(t) => std::pin::Pin::new(t).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            ClientTransportStream::Plain(t) => std::pin::Pin::new(t).poll_flush(cx),
            ClientTransportStream::Tls(t) => std::pin::Pin::new(t).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            ClientTransportStream::Plain(t) => std::pin::Pin::new(t).poll_shutdown(cx),
            ClientTransportStream::Tls(t) => std::pin::Pin::new(t).poll_shutdown(cx),
        }
    }
}

async fn dial_ws_stream(
    cfg: &OutboundConfig,
    parsed: &ParsedWsUrl,
    tls_connector: &TlsConnector,
    fwmark: u32,
    uot_tuning: Option<&UotQueueConfig>,
) -> Result<WsByteStream<tokio_tungstenite::WebSocketStream<ClientTransportStream>>> {
    let connect_host = if !cfg.edge_ip.is_empty() {
        cfg.edge_ip.as_str()
    } else {
        parsed.host.as_str()
    };
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((connect_host, parsed.port))
        .await?
        .collect();
    let target_addr = addrs
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("cannot resolve WS endpoint {connect_host}:{}", parsed.port))?;

    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        connect_tcp_with_mark(target_addr, fwmark),
    )
    .await??;
    if let Some(qcfg) = uot_tuning {
        tune_uot_tcp_stream(&tcp, qcfg);
    }

    let transport = if parsed.is_tls {
        let sni_host = if !cfg.sni.is_empty() {
            cfg.sni.as_str()
        } else {
            parsed.host.as_str()
        };
        let server_name = ServerName::try_from(sni_host.to_string())
            .map_err(|_| anyhow::anyhow!("invalid SNI: {sni_host}"))?;
        let tls = tokio::time::timeout(
            Duration::from_secs(10),
            tls_connector.connect(server_name, tcp),
        )
        .await??;
        ClientTransportStream::Tls(tls)
    } else {
        ClientTransportStream::Plain(tcp)
    };

    let ws_uri = format!(
        "{}://{}{}",
        if parsed.is_tls { "wss" } else { "ws" },
        parsed.host_header,
        parsed.path_and_query
    );
    let mut key_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut key_bytes);
    let ws_key = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key_bytes);

    let request = http::Request::builder()
        .uri(&ws_uri)
        .header("Host", &parsed.host_header)
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Key", ws_key)
        .header("Sec-WebSocket-Version", "13")
        .body(())?;

    let (ws_stream, _resp) = tokio::time::timeout(
        Duration::from_secs(10),
        tokio_tungstenite::client_async(request, transport),
    )
    .await??;

    Ok(WsByteStream::new(ws_stream))
}

// ============================================================================
// Mode 1: Pulse Native Outbound (`pulse-native`, TCP + Single-Port UDP)
// ============================================================================

pub struct PulseNativeOutbound {
    pub cfg: OutboundConfig,
    psk: Psk,
    cipher: CipherKind,
    fwmark: u32,
    _session_id: u64,
    udp_cipher: Arc<UdpCipher>,
    tx_packet_id: AtomicU64,
    quic_detector: QuicDetector,
    slab_pool: SlabPool,
    metrics: Arc<PulseMetrics>,
    udp_sock: Mutex<Option<Arc<UdpSocket>>>,
    udp_subscribers: Arc<RwLock<HashMap<u16, mpsc::Sender<InboundDatagramReply>>>>,
    icmp_subscribers: Arc<RwLock<HashMap<u16, mpsc::Sender<InboundDatagramReply>>>>,
    udp_started: AtomicBool,
    pub healthy: AtomicBool,
}

impl PulseNativeOutbound {
    pub fn new(
        cfg: OutboundConfig,
        fwmark: u32,
        slab_pool: SlabPool,
        metrics: Arc<PulseMetrics>,
    ) -> Result<Arc<Self>> {
        let psk = Psk::from_base64(&cfg.psk)?;
        let session_id = random_session_id();
        let udp_cipher = Arc::new(UdpCipher::new(&psk, cfg.cipher, session_id)?);
        let quic_detector = QuicDetector::new(cfg.drop_quic, false);
        Ok(Arc::new(Self {
            cipher: cfg.cipher,
            cfg,
            psk,
            fwmark,
            _session_id: session_id,
            udp_cipher,
            tx_packet_id: AtomicU64::new(0),
            quic_detector,
            slab_pool,
            metrics,
            udp_sock: Mutex::new(None),
            udp_subscribers: Arc::new(RwLock::new(HashMap::new())),
            icmp_subscribers: Arc::new(RwLock::new(HashMap::new())),
            udp_started: AtomicBool::new(false),
            healthy: AtomicBool::new(true),
        }))
    }

    async fn resolve_server(&self) -> Result<SocketAddr> {
        let mut addrs = tokio::net::lookup_host((self.cfg.server.as_str(), self.cfg.port)).await?;
        addrs
            .next()
            .ok_or_else(|| anyhow::anyhow!("cannot resolve native server {}:{}", self.cfg.server, self.cfg.port))
    }

    pub async fn dial_tcp(
        &self,
        target: TargetAddr,
        init_data: Vec<u8>,
    ) -> Result<(
        PulseStreamReader<tokio::net::tcp::OwnedReadHalf>,
        PulseStreamWriter<tokio::net::tcp::OwnedWriteHalf>,
    )> {
        let addr = self.resolve_server().await?;
        let stream = tokio::time::timeout(
            Duration::from_secs(10),
            connect_tcp_with_mark(addr, self.fwmark),
        )
        .await??;
        let (r, w) = stream.into_split();
        let req = StreamRequest::Tcp {
            timestamp: unix_timestamp_secs(),
            target,
            init_data,
        };
        let (cw, client_salt) =
            PulseStreamWriter::client_handshake(w, &self.psk, self.cipher, &req).await?;
        let cr = PulseStreamReader::client_new(r, self.psk.clone(), self.cipher, client_salt);
        Ok((cr, cw))
    }

    async fn ensure_udp_socket(self: &Arc<Self>) -> Result<(Arc<UdpSocket>, SocketAddr)> {
        let server_addr = self.resolve_server().await?;
        if let Some(sock) = self.udp_sock.lock().clone() {
            return Ok((sock, server_addr));
        }

        let domain = if server_addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let raw = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        raw.set_nonblocking(true)?;
        bind_outbound_socket(&raw, server_addr.is_ipv6(), server_addr.ip().is_loopback(), self.fwmark)?;
        let bind_addr: SocketAddr = if server_addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        raw.bind(&bind_addr.into())?;
        let std_sock: std::net::UdpSocket = raw.into();
        let sock = Arc::new(UdpSocket::from_std(std_sock)?);

        {
            let mut guard = self.udp_sock.lock();
            if let Some(existing) = guard.clone() {
                return Ok((existing, server_addr));
            }
            *guard = Some(sock.clone());
        }

        if !self.udp_started.swap(true, Ordering::AcqRel) {
            let this = self.clone();
            let recv_sock = sock.clone();
            tokio::spawn(async move {
                this.udp_recv_loop(recv_sock).await;
            });
        }

        Ok((sock, server_addr))
    }

    async fn udp_recv_loop(self: Arc<Self>, sock: Arc<UdpSocket>) {
        loop {
            let mut slab = self.slab_pool.alloc();
            let (n, _peer) = match sock.recv_from(slab.raw_recv_mut()).await {
                Ok(v) => v,
                Err(e) => {
                    debug!("native client UDP recv error: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            slab.set_len_from_start(n);
            self.metrics
                .udp_rx_bytes
                .fetch_add(n as u64, Ordering::Relaxed);

            let (_pid, inner) = match NativeUdpInner::open_in_place(
                &self.udp_cipher,
                DIR_S2C,
                slab.as_mut_slice(),
                true,
            ) {
                Ok(v) => v,
                Err(_) => continue,
            };

            match inner.ptype {
                NATIVE_UDP_TYPE_UDP => {
                    let tx = self.udp_subscribers.read().get(&inner.client_port).cloned();
                    if let Some(tx) = tx {
                        let _ = tx.try_send(InboundDatagramReply::Udp {
                            remote: inner.remote,
                            payload: inner.payload,
                        });
                    }
                }
                NATIVE_UDP_TYPE_ICMP => {
                    let tx = self.icmp_subscribers.read().get(&inner.client_port).cloned();
                    if let Some(tx) = tx {
                        let _ = tx.try_send(InboundDatagramReply::Icmp {
                            icmp_id: inner.client_port,
                            icmp_seq: inner.remote.port(),
                            remote: inner.remote,
                            payload: inner.payload,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    pub fn register_udp_port(&self, client_port: u16, tx: mpsc::Sender<InboundDatagramReply>) {
        self.udp_subscribers.write().insert(client_port, tx);
    }

    pub fn unregister_udp_port(&self, client_port: u16) {
        self.udp_subscribers.write().remove(&client_port);
    }

    pub fn register_icmp_id(&self, icmp_id: u16, tx: mpsc::Sender<InboundDatagramReply>) {
        self.icmp_subscribers.write().insert(icmp_id, tx);
    }

    pub async fn send_udp(
        self: &Arc<Self>,
        src_ip: IpAddr,
        client_port: u16,
        target: TargetAddr,
        payload: Vec<u8>,
    ) -> Result<bool> {
        if !self.cfg.udp {
            self.metrics
                .uot_dropped_disabled
                .fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        if let Some(_reason) = self
            .quic_detector
            .should_drop(src_ip, client_port, &target, &payload)
        {
            self.metrics.uot_dropped_quic.fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        let (sock, server_addr) = self.ensure_udp_socket().await?;
        let pid = self.tx_packet_id.fetch_add(1, Ordering::Relaxed) + 1;
        let inner = NativeUdpInner::new_udp(client_port, target, payload);
        let mut slab = self.slab_pool.alloc();
        inner.seal_into_slab(&self.udp_cipher, DIR_C2S, pid, &mut slab)?;
        let bytes = slab.as_slice();
        self.metrics
            .udp_tx_bytes
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        sock.send_to(bytes, server_addr).await?;
        Ok(true)
    }

    pub async fn send_icmp(
        self: &Arc<Self>,
        icmp_id: u16,
        icmp_seq: u16,
        target: TargetAddr,
        payload: Vec<u8>,
    ) -> Result<bool> {
        if !self.cfg.udp {
            return Ok(false);
        }
        let (sock, server_addr) = self.ensure_udp_socket().await?;
        let pid = self.tx_packet_id.fetch_add(1, Ordering::Relaxed) + 1;
        let inner = NativeUdpInner::new_icmp(icmp_id, icmp_seq, target, payload);
        let mut slab = self.slab_pool.alloc();
        inner.seal_into_slab(&self.udp_cipher, DIR_C2S, pid, &mut slab)?;
        sock.send_to(slab.as_slice(), server_addr).await?;
        Ok(true)
    }

    pub async fn probe_health(&self) -> bool {
        let ok = match self.resolve_server().await {
            Ok(addr) => tokio::time::timeout(
                Duration::from_secs(4),
                connect_tcp_with_mark(addr, self.fwmark),
            )
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false),
            Err(_) => false,
        };
        self.healthy.store(ok, Ordering::Relaxed);
        ok
    }
}

// ============================================================================
// Mode 2 & 3: Pulse WebSocket Outbound (`pulse-ws`, CF Relay + UoT / CF Workers)
// ============================================================================

pub struct PulseWsOutbound {
    pub cfg: OutboundConfig,
    parsed_url: ParsedWsUrl,
    tls_connector: TlsConnector,
    psk: Psk,
    cipher: CipherKind,
    fwmark: u32,
    session_id: u64,
    quic_detector: QuicDetector,
    uot_queue: UotCongestionQueue,
    uot_wake: Arc<Notify>,
    uot_runner_started: AtomicBool,
    uot_last_real_udp: Arc<Mutex<Instant>>,
    uot_rtt_ms: Arc<AtomicU64>,
    udp_subscribers: Arc<RwLock<HashMap<u16, mpsc::Sender<InboundDatagramReply>>>>,
    icmp_subscribers: Arc<RwLock<HashMap<u16, mpsc::Sender<InboundDatagramReply>>>>,
    metrics: Arc<PulseMetrics>,
    pub healthy: AtomicBool,
}

impl PulseWsOutbound {
    pub fn new(
        cfg: OutboundConfig,
        fwmark: u32,
        metrics: Arc<PulseMetrics>,
    ) -> Result<Arc<Self>> {
        let psk = Psk::from_base64(&cfg.psk)?;
        let parsed_url = parse_ws_url(&cfg.url)?;
        let tls_connector = build_tls_connector(cfg.tls_insecure)?;
        let session_id = random_session_id();
        let quic_detector = QuicDetector::new(cfg.uot_drop_quic, cfg.uot_drop_udp_443);
        let uot_queue = UotCongestionQueue::new(cfg.uot_queue_config(), UotChannelState::Idle);

        Ok(Arc::new(Self {
            cipher: cfg.cipher,
            cfg,
            parsed_url,
            tls_connector,
            psk,
            fwmark,
            session_id,
            quic_detector,
            uot_queue,
            uot_wake: Arc::new(Notify::new()),
            uot_runner_started: AtomicBool::new(false),
            uot_last_real_udp: Arc::new(Mutex::new(Instant::now())),
            uot_rtt_ms: Arc::new(AtomicU64::new(0)),
            udp_subscribers: Arc::new(RwLock::new(HashMap::new())),
            icmp_subscribers: Arc::new(RwLock::new(HashMap::new())),
            metrics,
            healthy: AtomicBool::new(true),
        }))
    }

    pub async fn dial_tcp(
        &self,
        target: TargetAddr,
        init_data: Vec<u8>,
    ) -> Result<(
        PulseStreamReader<
            tokio::io::ReadHalf<
                WsByteStream<tokio_tungstenite::WebSocketStream<ClientTransportStream>>,
            >,
        >,
        PulseStreamWriter<
            tokio::io::WriteHalf<
                WsByteStream<tokio_tungstenite::WebSocketStream<ClientTransportStream>>,
            >,
        >,
    )> {
        let ws = dial_ws_stream(
            &self.cfg,
            &self.parsed_url,
            &self.tls_connector,
            self.fwmark,
            None,
        )
        .await?;
        let (r, w) = tokio::io::split(ws);
        let req = StreamRequest::Tcp {
            timestamp: unix_timestamp_secs(),
            target,
            init_data,
        };
        let (cw, client_salt) =
            PulseStreamWriter::client_handshake(w, &self.psk, self.cipher, &req).await?;
        let cr = PulseStreamReader::client_new(r, self.psk.clone(), self.cipher, client_salt);
        Ok((cr, cw))
    }

    pub fn register_udp_port(&self, client_port: u16, tx: mpsc::Sender<InboundDatagramReply>) {
        self.udp_subscribers.write().insert(client_port, tx);
    }

    pub fn unregister_udp_port(&self, client_port: u16) {
        self.udp_subscribers.write().remove(&client_port);
    }

    pub fn register_icmp_id(&self, icmp_id: u16, tx: mpsc::Sender<InboundDatagramReply>) {
        self.icmp_subscribers.write().insert(icmp_id, tx);
    }

    fn ensure_uot_runner(self: &Arc<Self>) {
        if !self.uot_runner_started.swap(true, Ordering::AcqRel) {
            let this = self.clone();
            tokio::spawn(async move {
                this.uot_supervisor_loop().await;
            });
        }
        if self.uot_queue.state() == UotChannelState::Idle {
            self.uot_queue.set_state(UotChannelState::Connecting);
        }
        self.uot_wake.notify_one();
    }

    /// Strict 3-stage UoT Ingress Guard (design.md §5.4):
    /// 1) `udp == false` -> drop / direct
    /// 2) QUIC feature & Negative Flow Cache -> silent drop
    /// 3) Non-blocking shallow congestion queue -> drop on full / soft watermark / reconnecting
    pub fn enqueue_udp(
        self: &Arc<Self>,
        src_ip: IpAddr,
        client_port: u16,
        target: TargetAddr,
        payload: Vec<u8>,
    ) -> bool {
        if !self.cfg.udp {
            self.metrics
                .uot_dropped_disabled
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if let Some(_reason) = self
            .quic_detector
            .should_drop(src_ip, client_port, &target, &payload)
        {
            self.metrics.uot_dropped_quic.fetch_add(1, Ordering::Relaxed);
            return false;
        }

        *self.uot_last_real_udp.lock() = Instant::now();
        self.ensure_uot_runner();

        let len = payload.len() as u64;
        let frame = UotFrame::Udp {
            flag: 0,
            client_port,
            remote: target,
            data: payload,
        };
        match self.uot_queue.try_enqueue(frame) {
            EnqueueResult::Enqueued => {
                self.metrics.udp_tx_bytes.fetch_add(len, Ordering::Relaxed);
                let (pkts, bytes) = self.uot_queue.stats();
                self.metrics
                    .uot_queue_packets
                    .store(pkts as u64, Ordering::Relaxed);
                self.metrics
                    .uot_queue_bytes
                    .store(bytes as u64, Ordering::Relaxed);
                true
            }
            _ => {
                self.metrics
                    .uot_dropped_congested
                    .fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    pub fn enqueue_icmp(
        self: &Arc<Self>,
        icmp_id: u16,
        icmp_seq: u16,
        target: TargetAddr,
        payload: Vec<u8>,
    ) -> bool {
        if !self.cfg.udp || !self.cfg.icmp_over_uot {
            return false;
        }
        *self.uot_last_real_udp.lock() = Instant::now();
        self.ensure_uot_runner();
        let frame = UotFrame::Icmp {
            flag: 0,
            icmp_id,
            icmp_seq,
            remote: target.with_port(icmp_seq),
            data: payload,
        };
        self.uot_queue.try_enqueue(frame) == EnqueueResult::Enqueued
    }

    /// Persistent UoT supervisor with lazy dial, exponential backoff (`1s -> 2s -> 5s -> 30s`),
    /// Cloudflare 100s anti-idle keepalive (`30s`/`10s`), idle release (`300s`), and `SessionID` rebind!
    async fn uot_supervisor_loop(self: Arc<Self>) {
        let backoff_schedule = [1u64, 2, 5, 30];
        let mut attempt = 0usize;
        let mut ever_connected = false;

        loop {
            // Wait if idle until real UDP traffic wakes us
            if self.uot_queue.state() == UotChannelState::Idle {
                self.uot_wake.notified().await;
            }

            let state_before = if ever_connected {
                UotChannelState::Reconnecting
            } else {
                UotChannelState::Connecting
            };
            self.uot_queue.set_state(state_before);

            let qcfg = self.cfg.uot_queue_config();
            let ws = match dial_ws_stream(
                &self.cfg,
                &self.parsed_url,
                &self.tls_connector,
                self.fwmark,
                Some(&qcfg),
            )
            .await
            {
                Ok(ws) => ws,
                Err(e) => {
                    let wait = backoff_schedule[attempt.min(backoff_schedule.len() - 1)];
                    attempt = attempt.saturating_add(1);
                    warn!(
                        "UoT dial to '{}' failed: {e}; retrying in {wait}s",
                        self.cfg.tag
                    );
                    self.uot_queue.set_state(UotChannelState::Reconnecting);
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                    // If no traffic arrived for idle_close, sleep in Idle
                    if self.uot_last_real_udp.lock().elapsed()
                        > Duration::from_secs(self.cfg.uot_idle_close.max(30))
                    {
                        self.uot_queue.set_state(UotChannelState::Idle);
                        ever_connected = false;
                        attempt = 0;
                    }
                    continue;
                }
            };

            let (r, w) = tokio::io::split(ws);
            let req = StreamRequest::Uot {
                timestamp: unix_timestamp_secs(),
                session_id: self.session_id,
            };

            let (mut cw, client_salt) =
                match PulseStreamWriter::client_handshake(w, &self.psk, self.cipher, &req).await {
                    Ok(v) => v,
                    Err(e) => {
                        let wait = backoff_schedule[attempt.min(backoff_schedule.len() - 1)];
                        attempt = attempt.saturating_add(1);
                        warn!("UoT handshake failed for '{}': {e}; backoff {wait}s", self.cfg.tag);
                        tokio::time::sleep(Duration::from_secs(wait)).await;
                        continue;
                    }
                };

            let mut cr = PulseStreamReader::client_new(r, self.psk.clone(), self.cipher, client_salt);
            self.uot_queue.set_state(UotChannelState::Connected);
            attempt = 0;
            if ever_connected {
                info!(
                    "[UOT-REBIND] '{}' reconnected UoT tunnel session={:#018x}",
                    self.cfg.tag, self.session_id
                );
            } else {
                info!(
                    "UoT tunnel connected for '{}' session={:#018x}",
                    self.cfg.tag, self.session_id
                );
                ever_connected = true;
            }

            let keepalive_interval = Duration::from_secs(self.cfg.uot_keepalive_interval.max(5));
            let keepalive_timeout = Duration::from_secs(self.cfg.uot_keepalive_timeout.max(3));
            let write_timeout = Duration::from_secs(self.cfg.uot_write_timeout.max(1));
            let idle_close = Duration::from_secs(self.cfg.uot_idle_close.max(30));

            let pending_ping: Arc<Mutex<Option<(u64, Instant)>>> = Arc::new(Mutex::new(None));
            let cancel = Arc::new(Notify::new());

            // Writer task (drains shallow queue with write_timeout stall watchdog)
            let q_w = self.uot_queue.clone();
            let metrics_w = self.metrics.clone();
            let cancel_w = cancel.clone();
            let writer_handle = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel_w.notified() => break,
                        maybe_frame = q_w.pop() => {
                            let Some(frame) = maybe_frame else { break; };
                            let encoded = match frame.encode() {
                                Ok(e) => e,
                                Err(_) => continue,
                            };
                            let (pkts, bytes) = q_w.stats();
                            metrics_w.uot_queue_packets.store(pkts as u64, Ordering::Relaxed);
                            metrics_w.uot_queue_bytes.store(bytes as u64, Ordering::Relaxed);

                            match tokio::time::timeout(write_timeout, cw.write_frame(&encoded)).await {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => {
                                    debug!("UoT uplink write failed: {e}");
                                    break;
                                }
                                Err(_) => {
                                    warn!("[UOT-DROP] client UoT write stalled > {:?}; resetting tunnel", write_timeout);
                                    break;
                                }
                            }
                        }
                    }
                }
                let _ = cw.shutdown().await;
                cancel_w.notify_waiters();
            });

            // Dedicated reader task so `cr.read_frame()` is NEVER cancelled mid-frame by timers!
            let this_r = self.clone();
            let pending_ping_r = pending_ping.clone();
            let cancel_r = cancel.clone();
            let reader_handle = tokio::spawn(async move {
                loop {
                    match cr.read_frame().await {
                        Ok(Some(raw)) => {
                            let frame = match UotFrame::decode(&raw) {
                                Ok(f) => f,
                                Err(e) => {
                                    debug!("UoT decode error: {e}");
                                    break;
                                }
                            };
                            match frame {
                                UotFrame::Udp {
                                    client_port,
                                    remote,
                                    data,
                                    ..
                                } => {
                                    this_r
                                        .metrics
                                        .udp_rx_bytes
                                        .fetch_add(data.len() as u64, Ordering::Relaxed);
                                    let tx = this_r
                                        .udp_subscribers
                                        .read()
                                        .get(&client_port)
                                        .cloned();
                                    if let Some(tx) = tx {
                                        let _ = tx.try_send(InboundDatagramReply::Udp {
                                            remote,
                                            payload: data,
                                        });
                                    }
                                }
                                UotFrame::Icmp {
                                    icmp_id,
                                    icmp_seq,
                                    remote,
                                    data,
                                    ..
                                } => {
                                    let tx = this_r
                                        .icmp_subscribers
                                        .read()
                                        .get(&icmp_id)
                                        .cloned();
                                    if let Some(tx) = tx {
                                        let _ = tx.try_send(InboundDatagramReply::Icmp {
                                            icmp_id,
                                            icmp_seq,
                                            remote,
                                            payload: data,
                                        });
                                    }
                                }
                                UotFrame::Pong { timestamp_ms, .. } => {
                                    let mut pg = pending_ping_r.lock();
                                    if let Some((sent_ts, sent_at)) = *pg {
                                        if sent_ts == timestamp_ms {
                                            let rtt = sent_at.elapsed().as_millis() as u64;
                                            this_r.uot_rtt_ms.store(rtt, Ordering::Relaxed);
                                            this_r.metrics.uot_rtt_ms.store(rtt, Ordering::Relaxed);
                                            *pg = None;
                                        }
                                    }
                                }
                                UotFrame::Ping { flag, timestamp_ms } => {
                                    let _ = this_r
                                        .uot_queue
                                        .try_enqueue(UotFrame::Pong { flag, timestamp_ms });
                                }
                            }
                        }
                        Ok(None) => {
                            debug!("UoT tunnel EOF on '{}'", this_r.cfg.tag);
                            break;
                        }
                        Err(e) => {
                            debug!("UoT read error on '{}': {e}", this_r.cfg.tag);
                            break;
                        }
                    }
                }
                cancel_r.notify_waiters();
            });

            // Keepalive + Idle-close watchdog loop (never cancels reader!)
            let mut ka_tick = tokio::time::interval(keepalive_interval);
            ka_tick.tick().await;
            let mut pong_check = tokio::time::interval(Duration::from_secs(2));
            pong_check.tick().await;
            let mut closed_due_to_idle = false;

            loop {
                tokio::select! {
                    _ = cancel.notified() => break,
                    _ = ka_tick.tick() => {
                        if self.uot_last_real_udp.lock().elapsed() > idle_close {
                            info!("UoT tunnel '{}' idle > {:?}; releasing tunnel", self.cfg.tag, idle_close);
                            closed_due_to_idle = true;
                            break;
                        }
                        let ts = unix_timestamp_ms();
                        *pending_ping.lock() = Some((ts, Instant::now()));
                        let _ = self.uot_queue.try_enqueue(UotFrame::Ping { flag: 0, timestamp_ms: ts });
                    }
                    _ = pong_check.tick() => {
                        let timed_out = pending_ping
                            .lock()
                            .map(|(_, sent)| sent.elapsed() > keepalive_timeout)
                            .unwrap_or(false);
                        if timed_out {
                            warn!("UoT keepalive timeout ({:?}) on '{}'; reconnecting", keepalive_timeout, self.cfg.tag);
                            break;
                        }
                    }
                }
            }

            cancel.notify_waiters();
            writer_handle.abort();
            reader_handle.abort();

            if closed_due_to_idle {
                self.uot_queue.set_state(UotChannelState::Idle);
                ever_connected = false;
            } else {
                self.uot_queue.set_state(UotChannelState::Reconnecting);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }

    pub fn uot_state(&self) -> UotChannelState {
        self.uot_queue.state()
    }

    pub fn uot_rtt_ms(&self) -> u64 {
        self.uot_rtt_ms.load(Ordering::Relaxed)
    }

    pub fn uot_queue_stats(&self) -> (usize, usize) {
        self.uot_queue.stats()
    }

    pub async fn probe_health(&self) -> bool {
        let ok = dial_ws_stream(
            &self.cfg,
            &self.parsed_url,
            &self.tls_connector,
            self.fwmark,
            None,
        )
        .await
        .is_ok();
        self.healthy.store(ok, Ordering::Relaxed);
        ok
    }
}

// ============================================================================
// Outbound Manager & Multi-Level Failover Groups
// ============================================================================

#[derive(Clone)]
pub enum OutboundNode {
    Native(Arc<PulseNativeOutbound>),
    Ws(Arc<PulseWsOutbound>),
}

impl OutboundNode {
    pub fn config(&self) -> &OutboundConfig {
        match self {
            OutboundNode::Native(n) => &n.cfg,
            OutboundNode::Ws(w) => &w.cfg,
        }
    }

    pub fn is_healthy(&self) -> bool {
        match self {
            OutboundNode::Native(n) => n.healthy.load(Ordering::Relaxed),
            OutboundNode::Ws(w) => w.healthy.load(Ordering::Relaxed),
        }
    }

    pub fn supports_udp(&self) -> bool {
        self.config().udp
    }

    pub fn supports_icmp(&self) -> bool {
        match self {
            OutboundNode::Native(n) => n.cfg.udp,
            OutboundNode::Ws(w) => w.cfg.udp && w.cfg.icmp_over_uot,
        }
    }

    pub async fn probe_health(&self) -> bool {
        match self {
            OutboundNode::Native(n) => n.probe_health().await,
            OutboundNode::Ws(w) => w.probe_health().await,
        }
    }

    pub fn status_info(&self) -> OutboundStatusInfo {
        match self {
            OutboundNode::Native(n) => OutboundStatusInfo {
                tag: n.cfg.tag.clone(),
                kind: n.cfg.kind.clone(),
                healthy: n.healthy.load(Ordering::Relaxed),
                udp_enabled: n.cfg.udp,
                uot_state: "N/A".into(),
                uot_rtt_ms: 0,
                uot_queue_packets: 0,
                uot_queue_bytes: 0,
            },
            OutboundNode::Ws(w) => {
                let (pkts, bytes) = w.uot_queue_stats();
                OutboundStatusInfo {
                    tag: w.cfg.tag.clone(),
                    kind: w.cfg.kind.clone(),
                    healthy: w.healthy.load(Ordering::Relaxed),
                    udp_enabled: w.cfg.udp,
                    uot_state: if w.cfg.udp {
                        w.uot_state().as_str().into()
                    } else {
                        "Disabled".into()
                    },
                    uot_rtt_ms: w.uot_rtt_ms(),
                    uot_queue_packets: pkts,
                    uot_queue_bytes: bytes,
                }
            }
        }
    }
}

struct FailoverState {
    cfg: OutboundGroupConfig,
    active: String,
    manual_override: Option<String>,
}

pub struct OutboundManager {
    nodes: RwLock<HashMap<String, OutboundNode>>,
    groups: RwLock<HashMap<String, FailoverState>>,
    fwmark: u32,
    slab_pool: SlabPool,
    metrics: Arc<PulseMetrics>,
    dns: Arc<DnsEngine>,
    active_udp_supported: Arc<AtomicBool>,
    default_outbound: RwLock<String>,
}

impl OutboundManager {
    pub fn from_config(
        cfg: &ClientConfig,
        slab_pool: SlabPool,
        metrics: Arc<PulseMetrics>,
        dns: Arc<DnsEngine>,
        active_udp_supported: Arc<AtomicBool>,
    ) -> Result<Arc<Self>> {
        let mgr = Arc::new(Self {
            nodes: RwLock::new(HashMap::new()),
            groups: RwLock::new(HashMap::new()),
            fwmark: cfg.general.outbound_fwmark,
            slab_pool,
            metrics,
            dns,
            active_udp_supported,
            default_outbound: RwLock::new(cfg.routing.default_outbound.clone()),
        });
        mgr.reload_from_config(cfg)?;
        mgr.spawn_health_checker();
        Ok(mgr)
    }

    pub fn reload_from_config(&self, cfg: &ClientConfig) -> Result<()> {
        let mut new_nodes = HashMap::new();
        for ob in &cfg.outbounds {
            let node = match ob.kind.as_str() {
                "pulse-native" => OutboundNode::Native(PulseNativeOutbound::new(
                    ob.clone(),
                    self.fwmark,
                    self.slab_pool.clone(),
                    self.metrics.clone(),
                )?),
                "pulse-ws" => OutboundNode::Ws(PulseWsOutbound::new(
                    ob.clone(),
                    self.fwmark,
                    self.metrics.clone(),
                )?),
                other => anyhow::bail!("unsupported outbound kind: {other}"),
            };
            new_nodes.insert(ob.tag.clone(), node);
        }

        let mut new_groups = HashMap::new();
        for grp in &cfg.outbound_groups {
            let active = grp.members.first().cloned().unwrap_or_else(|| "DIRECT".into());
            new_groups.insert(
                grp.tag.clone(),
                FailoverState {
                    cfg: grp.clone(),
                    active,
                    manual_override: None,
                },
            );
        }

        *self.nodes.write() = new_nodes;
        *self.groups.write() = new_groups;
        *self.default_outbound.write() = cfg.routing.default_outbound.clone();
        self.refresh_active_udp_flag();
        Ok(())
    }

    fn refresh_active_udp_flag(&self) {
        let def = self.default_outbound.read().clone();
        let resolved = self.resolve_effective_tag(&def);
        let udp_ok = if resolved.eq_ignore_ascii_case("DIRECT") {
            true
        } else {
            self.nodes
                .read()
                .get(&resolved)
                .map(|n| n.supports_udp())
                .unwrap_or(false)
        };
        self.active_udp_supported.store(udp_ok, Ordering::Relaxed);
    }

    pub fn resolve_effective_tag(&self, tag: &str) -> String {
        let mut cur = tag.to_string();
        for _ in 0..8 {
            if let Some(grp) = self.groups.read().get(&cur) {
                cur = grp
                    .manual_override
                    .clone()
                    .unwrap_or_else(|| grp.active.clone());
            } else {
                break;
            }
        }
        cur
    }

    pub fn get_node(&self, tag: &str) -> Option<OutboundNode> {
        let effective = self.resolve_effective_tag(tag);
        self.nodes.read().get(&effective).cloned()
    }

    pub fn icmp_fallback_for(&self, tag: &str) -> String {
        if let Some(grp) = self.groups.read().get(tag) {
            return grp.cfg.icmp_fallback_action.clone();
        }
        "fake_reply".into()
    }

    /// Manually switch a failover group (or default group) to a specific member (`POST /api/v1/nodes/switch`).
    pub fn switch_node(&self, group: Option<&str>, target_node: &str) -> Result<String> {
        let valid = target_node.eq_ignore_ascii_case("DIRECT")
            || target_node.eq_ignore_ascii_case("REJECT")
            || self.nodes.read().contains_key(target_node);
        if !valid {
            anyhow::bail!("unknown outbound node '{target_node}'");
        }

        let mut groups = self.groups.write();
        let grp_name = if let Some(g) = group {
            g.to_string()
        } else {
            let def = self.default_outbound.read().clone();
            if groups.contains_key(&def) {
                def
            } else if let Some(first) = groups.keys().next() {
                first.clone()
            } else {
                // No groups exist — switch default_outbound directly
                *self.default_outbound.write() = target_node.to_string();
                drop(groups);
                self.refresh_active_udp_flag();
                info!("[FAILOVER] manually switched default outbound -> {target_node}");
                return Ok(target_node.to_string());
            }
        };

        let grp = groups
            .get_mut(&grp_name)
            .ok_or_else(|| anyhow::anyhow!("unknown outbound_group '{grp_name}'"))?;
        let prev = grp
            .manual_override
            .clone()
            .unwrap_or_else(|| grp.active.clone());
        grp.manual_override = Some(target_node.to_string());
        grp.active = target_node.to_string();
        drop(groups);
        self.refresh_active_udp_flag();
        info!("[FAILOVER] manual switch group='{grp_name}': {prev} -> {target_node}");
        Ok(format!("{grp_name} -> {target_node}"))
    }

    pub fn list_status(&self) -> (Vec<OutboundStatusInfo>, Vec<GroupStatusInfo>, String) {
        let nodes = self.nodes.read();
        let mut node_list: Vec<OutboundStatusInfo> =
            nodes.values().map(|n| n.status_info()).collect();
        node_list.sort_by(|a, b| a.tag.cmp(&b.tag));

        let groups = self.groups.read();
        let mut grp_list: Vec<GroupStatusInfo> = groups
            .values()
            .map(|g| GroupStatusInfo {
                tag: g.cfg.tag.clone(),
                active_member: g
                    .manual_override
                    .clone()
                    .unwrap_or_else(|| g.active.clone()),
                manual_override: g.manual_override.clone(),
                members: g.cfg.members.clone(),
            })
            .collect();
        grp_list.sort_by(|a, b| a.tag.cmp(&b.tag));

        let def = self.default_outbound.read().clone();
        let active = self.resolve_effective_tag(&def);
        (node_list, grp_list, active)
    }

    fn spawn_health_checker(self: &Arc<Self>) {
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                let interval_secs = {
                    let gs = this.groups.read();
                    gs.values()
                        .map(|g| g.cfg.health_check_interval)
                        .min()
                        .unwrap_or(15)
                        .max(5)
                };
                tokio::time::sleep(Duration::from_secs(interval_secs)).await;

                // Probe all nodes referenced in failover groups
                let snapshot: Vec<(String, OutboundNode)> = {
                    let ns = this.nodes.read();
                    ns.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
                };
                for (_tag, node) in snapshot {
                    let _ = node.probe_health().await;
                }

                // Update failover group active selection when not manually overridden
                let mut changed = false;
                {
                    let ns = this.nodes.read();
                    let mut gs = this.groups.write();
                    for grp in gs.values_mut() {
                        if grp.manual_override.is_some() {
                            continue;
                        }
                        let best = grp
                            .cfg
                            .members
                            .iter()
                            .find(|m| {
                                m.eq_ignore_ascii_case("DIRECT")
                                    || ns.get(m.as_str()).map(|n| n.is_healthy()).unwrap_or(false)
                            })
                            .cloned()
                            .or_else(|| grp.cfg.members.last().cloned())
                            .unwrap_or_else(|| "DIRECT".into());
                        if best != grp.active {
                            warn!(
                                "[FAILOVER] group='{}' switching {} -> {}",
                                grp.cfg.tag, grp.active, best
                            );
                            grp.active = best;
                            changed = true;
                        }
                    }
                }
                if changed {
                    this.refresh_active_udp_flag();
                }
            }
        });
    }

    /// Dial a TCP connection through the selected outbound tag (DIRECT / REJECT / Native / WS / Failover).
    pub async fn dial_tcp_and_relay<S>(
        &self,
        outbound_tag: &str,
        target: TargetAddr,
        init_data: Vec<u8>,
        mut client_stream: S,
        conn_tx: &AtomicU64,
        conn_rx: &AtomicU64,
        cancel: Arc<Notify>,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let effective = self.resolve_effective_tag(outbound_tag);
        if effective.eq_ignore_ascii_case("REJECT") {
            return Ok(());
        }
        if effective.eq_ignore_ascii_case("DIRECT") {
            let addrs = match &target {
                TargetAddr::Ipv4(ip, port) => vec![SocketAddr::new(IpAddr::V4(*ip), *port)],
                TargetAddr::Ipv6(ip, port) => vec![SocketAddr::new(IpAddr::V6(*ip), *port)],
                TargetAddr::Domain(host, port) => self.dns.resolve_for_direct(host, *port).await?,
            };
            let mut remote = None;
            let mut last_err = None;
            for addr in addrs {
                match connect_tcp_with_mark(addr, self.fwmark).await {
                    Ok(s) => {
                        remote = Some(s);
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            let mut remote = remote
                .ok_or_else(|| last_err.unwrap_or_else(|| std::io::Error::other("direct connect failed")))?;
            if !init_data.is_empty() {
                remote.write_all(&init_data).await?;
                conn_tx.fetch_add(init_data.len() as u64, Ordering::Relaxed);
                self.metrics
                    .tcp_tx_bytes
                    .fetch_add(init_data.len() as u64, Ordering::Relaxed);
            }
            return relay_plain_streams(
                client_stream,
                remote,
                conn_tx,
                conn_rx,
                &self.metrics,
                cancel,
            )
            .await;
        }

        let node = self
            .nodes
            .read()
            .get(&effective)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown outbound '{effective}'"))?;

        match node {
            OutboundNode::Native(n) => {
                let init_len = init_data.len() as u64;
                let (mut pr, mut pw) = match n.dial_tcp(target, init_data).await {
                    Ok(v) => v,
                    Err(e) => {
                        n.healthy.store(false, Ordering::Relaxed);
                        return Err(e);
                    }
                };
                conn_tx.fetch_add(init_len, Ordering::Relaxed);
                self.metrics.tcp_tx_bytes.fetch_add(init_len, Ordering::Relaxed);
                relay_pulse_stream(
                    &mut client_stream,
                    &mut pr,
                    &mut pw,
                    conn_tx,
                    conn_rx,
                    &self.metrics,
                    cancel,
                )
                .await
            }
            OutboundNode::Ws(w) => {
                let init_len = init_data.len() as u64;
                let (mut pr, mut pw) = match w.dial_tcp(target, init_data).await {
                    Ok(v) => v,
                    Err(e) => {
                        w.healthy.store(false, Ordering::Relaxed);
                        return Err(e);
                    }
                };
                conn_tx.fetch_add(init_len, Ordering::Relaxed);
                self.metrics.tcp_tx_bytes.fetch_add(init_len, Ordering::Relaxed);
                relay_pulse_stream(
                    &mut client_stream,
                    &mut pr,
                    &mut pw,
                    conn_tx,
                    conn_rx,
                    &self.metrics,
                    cancel,
                )
                .await
            }
        }
    }

    /// Send a single UDP datagram through `outbound_tag`, handling deterministic `udp = false`
    /// (`drop` vs `direct`) and QUIC/congestion protection.
    pub async fn send_udp(
        &self,
        outbound_tag: &str,
        src_ip: IpAddr,
        client_port: u16,
        target: TargetAddr,
        payload: Vec<u8>,
        reply_tx: mpsc::Sender<InboundDatagramReply>,
    ) -> Result<()> {
        let effective = self.resolve_effective_tag(outbound_tag);
        if effective.eq_ignore_ascii_case("REJECT") {
            return Ok(());
        }
        if effective.eq_ignore_ascii_case("DIRECT") {
            return self.send_udp_direct(target, payload, reply_tx).await;
        }
        let Some(node) = self.nodes.read().get(&effective).cloned() else {
            return Ok(());
        };
        if !node.supports_udp() {
            if node.config().udp_disabled_action == "direct" {
                return self.send_udp_direct(target, payload, reply_tx).await;
            }
            self.metrics
                .uot_dropped_disabled
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }

        match node {
            OutboundNode::Native(n) => {
                n.register_udp_port(client_port, reply_tx);
                let _ = n.send_udp(src_ip, client_port, target, payload).await?;
            }
            OutboundNode::Ws(w) => {
                w.register_udp_port(client_port, reply_tx);
                let _ = w.enqueue_udp(src_ip, client_port, target, payload);
            }
        }
        Ok(())
    }

    pub fn unregister_udp_port(&self, client_port: u16) {
        let nodes = self.nodes.read();
        for node in nodes.values() {
            match node {
                OutboundNode::Native(n) => n.unregister_udp_port(client_port),
                OutboundNode::Ws(w) => w.unregister_udp_port(client_port),
            }
        }
    }

    /// Send an ICMP Echo through `outbound_tag`. Returns `true` if forwarded, `false` if active outbound
    /// doesn't support ICMP (so TUN can apply `icmp_fallback_action` = `fake_reply` | `drop`).
    pub async fn send_icmp(
        &self,
        outbound_tag: &str,
        icmp_id: u16,
        icmp_seq: u16,
        target: TargetAddr,
        payload: Vec<u8>,
        reply_tx: mpsc::Sender<InboundDatagramReply>,
    ) -> bool {
        let effective = self.resolve_effective_tag(outbound_tag);
        let Some(node) = self.nodes.read().get(&effective).cloned() else {
            return false;
        };
        if !node.supports_icmp() {
            return false;
        }
        match node {
            OutboundNode::Native(n) => {
                n.register_icmp_id(icmp_id, reply_tx);
                n.send_icmp(icmp_id, icmp_seq, target, payload)
                    .await
                    .unwrap_or(false)
            }
            OutboundNode::Ws(w) => {
                w.register_icmp_id(icmp_id, reply_tx);
                w.enqueue_icmp(icmp_id, icmp_seq, target, payload)
            }
        }
    }

    async fn send_udp_direct(
        &self,
        target: TargetAddr,
        payload: Vec<u8>,
        reply_tx: mpsc::Sender<InboundDatagramReply>,
    ) -> Result<()> {
        let dst = match &target {
            TargetAddr::Ipv4(ip, port) => SocketAddr::new(IpAddr::V4(*ip), *port),
            TargetAddr::Ipv6(ip, port) => SocketAddr::new(IpAddr::V6(*ip), *port),
            TargetAddr::Domain(host, port) => {
                let addrs = self.dns.resolve_for_direct(host, *port).await?;
                addrs[0]
            }
        };
        let domain = if dst.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let raw = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        raw.set_nonblocking(true)?;
        bind_outbound_socket(&raw, dst.is_ipv6(), dst.ip().is_loopback(), self.fwmark)?;
        let bind_addr: SocketAddr = if dst.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        raw.bind(&bind_addr.into())?;
        let std_sock: std::net::UdpSocket = raw.into();
        let udp = UdpSocket::from_std(std_sock)?;
        self.metrics
            .udp_tx_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        udp.send_to(&payload, dst).await?;

        let metrics = self.metrics.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            if let Ok(Ok((n, from))) =
                tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf)).await
            {
                metrics.udp_rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                let _ = reply_tx
                    .send(InboundDatagramReply::Udp {
                        remote: TargetAddr::from_socket_addr(from),
                        payload: buf[..n].to_vec(),
                    })
                    .await;
            }
        });
        Ok(())
    }
}

async fn relay_plain_streams<S: AsyncRead + AsyncWrite + Unpin>(
    client: S,
    remote: TcpStream,
    conn_tx: &AtomicU64,
    conn_rx: &AtomicU64,
    metrics: &PulseMetrics,
    cancel: Arc<Notify>,
) -> Result<()> {
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut rr, mut rw) = remote.into_split();

    let c2r = async {
        let mut buf = vec![0u8; 16_384];
        loop {
            let n = cr.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            rw.write_all(&buf[..n]).await?;
            conn_tx.fetch_add(n as u64, Ordering::Relaxed);
            metrics.tcp_tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
        let _ = rw.shutdown().await;
        Ok::<(), std::io::Error>(())
    };

    let r2c = async {
        let mut buf = vec![0u8; 16_384];
        loop {
            let n = rr.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            cw.write_all(&buf[..n]).await?;
            conn_rx.fetch_add(n as u64, Ordering::Relaxed);
            metrics.tcp_rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
        let _ = cw.shutdown().await;
        Ok::<(), std::io::Error>(())
    };

    tokio::select! {
        _ = cancel.notified() => {}
        _ = async { tokio::join!(c2r, r2c) } => {}
    }
    Ok(())
}

async fn relay_pulse_stream<S, PR, PW>(
    client: &mut S,
    pr: &mut PulseStreamReader<PR>,
    pw: &mut PulseStreamWriter<PW>,
    conn_tx: &AtomicU64,
    conn_rx: &AtomicU64,
    metrics: &PulseMetrics,
    cancel: Arc<Notify>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    PR: AsyncRead + Unpin,
    PW: AsyncWrite + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);

    let c2s = async {
        let mut buf = vec![0u8; 16_384];
        loop {
            let n = cr.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            pw.write_stream_bytes(&buf[..n]).await?;
            conn_tx.fetch_add(n as u64, Ordering::Relaxed);
            metrics.tcp_tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
        let _ = pw.shutdown().await;
        Ok::<(), anyhow::Error>(())
    };

    let s2c = async {
        while let Some(chunk) = pr.read_frame().await? {
            if !chunk.is_empty() {
                cw.write_all(&chunk).await?;
                conn_rx.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                metrics
                    .tcp_rx_bytes
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
        }
        let _ = cw.shutdown().await;
        Ok::<(), anyhow::Error>(())
    };

    tokio::select! {
        _ = cancel.notified() => {}
        _ = async { tokio::join!(c2s, s2c) } => {}
    }
    let _ = query_tcp_outq_bytes;
    let _ = Ipv4Addr::UNSPECIFIED;
    Ok(())
}
