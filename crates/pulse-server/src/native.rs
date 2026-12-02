use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use pulse_core::config::ServerConfig;
use pulse_core::crypto::{CipherKind, Psk, DIR_C2S};
use pulse_core::metrics::PulseMetrics;
use pulse_core::protocol::{
    NativeUdpInner, PulseStreamReader, PulseStreamWriter, StreamRequest,
    NATIVE_UDP_TYPE_ICMP, NATIVE_UDP_TYPE_KEEPALIVE, NATIVE_UDP_TYPE_UDP,
};
use pulse_core::replay::{verify_timestamp, SaltReplayGuard};
use pulse_core::uot_queue::set_socket_reuse_port;
use rand::Rng;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tracing::{debug, info, warn};

use crate::udp_sessions::UdpSessionManager;
use crate::upstream::UpstreamDispatcher;

pub async fn run_native_tcp(
    cfg: ServerConfig,
    psk: Psk,
    salt_guard: Arc<SaltReplayGuard>,
    upstream: UpstreamDispatcher,
    metrics: Arc<PulseMetrics>,
) -> Result<()> {
    let listener = TcpListener::bind(&cfg.server.native.listen_tcp).await?;
    info!(
        "Pulse Native TCP listening on {} (cipher={})",
        cfg.server.native.listen_tcp,
        cfg.server.cipher.as_str()
    );

    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let psk = psk.clone();
        let cipher = cfg.server.cipher;
        let salt_guard = salt_guard.clone();
        let upstream = upstream.clone();
        let metrics = metrics.clone();

        tokio::spawn(async move {
            let (r, w) = stream.into_split();
            if let Err(e) =
                handle_stream_tcp_only(r, w, peer, &psk, cipher, &salt_guard, &upstream, &metrics)
                    .await
            {
                debug!("native TCP {peer} ended: {e}");
            }
        });
    }
}

/// Shared TCP stream proxy handler (Cmd = 0x01) with anti-probing silent drain on auth/replay errors.
pub async fn handle_stream_tcp_only<R, W>(
    reader: R,
    writer: W,
    peer: SocketAddr,
    psk: &Psk,
    cipher: CipherKind,
    salt_guard: &SaltReplayGuard,
    upstream: &UpstreamDispatcher,
    metrics: &PulseMetrics,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let handshake_res = tokio::time::timeout(
        Duration::from_secs(10),
        PulseStreamReader::server_handshake(reader, psk, cipher),
    )
    .await;

    let (sr, client_salt, req) = match handshake_res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            debug!("anti-probing silent close from {peer}: {e}");
            anti_probe_delay().await;
            return Ok(());
        }
        Err(_) => {
            debug!("handshake timeout from {peer}");
            return Ok(());
        }
    };

    if let Err(e) = verify_timestamp(req.timestamp()) {
        warn!("[REPLAY] rejected TCP stream from {peer}: {e}");
        anti_probe_delay().await;
        return Ok(());
    }
    if let Err(e) = salt_guard.check_and_insert(client_salt) {
        warn!("[REPLAY] rejected TCP stream from {peer}: {e}");
        anti_probe_delay().await;
        return Ok(());
    }

    match req {
        StreamRequest::Tcp {
            target, init_data, ..
        } => {
            relay_tcp_stream(sr, writer, psk, cipher, client_salt, target, init_data, upstream, metrics).await
        }
        StreamRequest::Uot { .. } => {
            // Native TCP listener does not expect UoT (UoT uses WS inbound); silent close
            debug!("unexpected Cmd=0x02 on native TCP from {peer}");
            Ok(())
        }
    }
}

pub async fn relay_tcp_stream<R, W>(
    mut sr: PulseStreamReader<R>,
    writer: W,
    psk: &Psk,
    cipher: CipherKind,
    client_salt: [u8; 16],
    target: pulse_core::protocol::TargetAddr,
    init_data: Vec<u8>,
    upstream: &UpstreamDispatcher,
    metrics: &PulseMetrics,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut sw = PulseStreamWriter::server_new(writer, psk, cipher, &client_salt)?;
    let mut remote = upstream.connect_tcp(&target).await?;

    if !init_data.is_empty() {
        metrics
            .tcp_rx_bytes
            .fetch_add(init_data.len() as u64, Ordering::Relaxed);
        remote.write_all(&init_data).await?;
    }

    let (mut rem_r, mut rem_w) = remote.into_split();
    let m_up = metrics;
    let m_down = metrics;

    let c2s = async move {
        while let Some(chunk) = sr.read_frame().await? {
            if !chunk.is_empty() {
                m_up.tcp_rx_bytes
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                rem_w.write_all(&chunk).await?;
            }
        }
        let _ = rem_w.shutdown().await;
        Ok::<(), anyhow::Error>(())
    };

    let s2c = async move {
        let mut buf = vec![0u8; 16_384];
        loop {
            let n = rem_r.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            m_down
                .tcp_tx_bytes
                .fetch_add(n as u64, Ordering::Relaxed);
            sw.write_frame(&buf[..n]).await?;
        }
        let _ = sw.shutdown().await;
        Ok::<(), anyhow::Error>(())
    };

    let _ = tokio::join!(c2s, s2c);
    Ok(())
}

async fn anti_probe_delay() {
    let ms = rand::thread_rng().gen_range(20..120);
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

pub async fn run_native_udp(
    cfg: ServerConfig,
    sessions: UdpSessionManager,
) -> Result<()> {
    let addr: SocketAddr = cfg.server.native.listen_udp.parse()?;
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    let _ = set_socket_reuse_port(&sock);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;

    let std_udp: std::net::UdpSocket = sock.into();
    let udp_sock = Arc::new(UdpSocket::from_std(std_udp)?);
    info!(
        "Pulse Native Single-Port UDP listening on {}",
        cfg.server.native.listen_udp
    );

    let slab_pool = sessions.slab_pool().clone();
    let metrics = sessions.metrics().clone();

    loop {
        let mut slab = slab_pool.alloc();
        let (n, peer) = match udp_sock.recv_from(slab.raw_recv_mut()).await {
            Ok(v) => v,
            Err(e) => {
                debug!("native UDP recv error: {e}");
                continue;
            }
        };
        slab.set_len_from_start(n);
        metrics.udp_rx_bytes.fetch_add(n as u64, Ordering::Relaxed);

        let (session_id, _packet_id) = match NativeUdpInner::peek_outer(slab.as_slice()) {
            Ok(v) => v,
            Err(_) => continue, // Silent drop (anti-probing)
        };

        let session = match sessions.get_or_create_session(session_id) {
            Ok(s) => s,
            Err(_) => continue,
        };

        let (packet_id, inner) =
            match NativeUdpInner::open_in_place(&session.udp_cipher, DIR_C2S, slab.as_mut_slice(), true) {
                Ok(v) => v,
                Err(e) => {
                    if matches!(e, pulse_core::PulseError::TimestampSkew(_)) {
                        warn!("[REPLAY] native UDP from {peer} session={session_id:#x}: {e}");
                    }
                    continue;
                }
            };

        // 128-bit sliding window anti-replay check
        if !session.sliding_window.lock().check_and_accept(packet_id) {
            warn!(
                "[REPLAY] native UDP duplicate/stale packet_id={packet_id} session={session_id:#x} from {peer}"
            );
            continue;
        }

        // Verified! Update NAT roaming endpoint immediately (design.md §4.2)
        session.update_native_endpoint(udp_sock.clone(), peer);

        match inner.ptype {
            NATIVE_UDP_TYPE_UDP => {
                let sess_mgr = sessions.clone();
                let sess_arc = session.clone();
                tokio::spawn(async move {
                    sess_mgr
                        .dispatch_udp(sess_arc, inner.client_port, inner.remote, &inner.payload)
                        .await;
                });
            }
            NATIVE_UDP_TYPE_ICMP => {
                let sess_mgr = sessions.clone();
                let sess_arc = session.clone();
                tokio::spawn(async move {
                    sess_mgr
                        .dispatch_icmp(
                            sess_arc,
                            inner.client_port,
                            inner.remote.port(),
                            inner.remote,
                            inner.payload,
                        )
                        .await;
                });
            }
            NATIVE_UDP_TYPE_KEEPALIVE => {
                // NAT mapping already refreshed above; echo keepalive back so client verifies liveness
                debug!("native UDP keepalive from {peer} session={session_id:#x}");
            }
            _ => {}
        }
    }
}
