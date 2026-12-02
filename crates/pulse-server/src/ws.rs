use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Result;
use pulse_core::config::ServerConfig;
use pulse_core::crypto::{CipherKind, Psk};
use pulse_core::metrics::PulseMetrics;
use pulse_core::protocol::{PulseStreamReader, PulseStreamWriter, StreamRequest, UotFrame};
use pulse_core::replay::{verify_timestamp, SaltReplayGuard};
use pulse_core::uot_queue::{
    tune_uot_tcp_stream, UotChannelState, UotCongestionQueue, UotQueueConfig,
};
use pulse_core::ws_stream::WsByteStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::native::relay_tcp_stream;
use crate::udp_sessions::UdpSessionManager;
use crate::upstream::UpstreamDispatcher;

const CAMOUFLAGE_404_HTML: &str = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";

fn build_tls_acceptor(cert_path: &str, key_path: &str) -> Result<TlsAcceptor> {
    let cert_file = File::open(cert_path)?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<_> =
        rustls_pemfile::certs(&mut cert_reader).collect::<std::result::Result<Vec<_>, _>>()?;
    let key_file = File::open(key_path)?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow::anyhow!("no private key found in {key_path}"))?;

    let tls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(tls_cfg)))
}

/// Replay buffer wrapper so we can inspect HTTP upgrade headers cleanly for 404 camouflage
/// before handing the exact bytes to `tokio_tungstenite`.
struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

trait MaybeTcpStream {
    fn as_tcp_stream(&self) -> Option<&TcpStream> {
        None
    }
}

impl MaybeTcpStream for TcpStream {
    fn as_tcp_stream(&self) -> Option<&TcpStream> {
        Some(self)
    }
}

impl MaybeTcpStream for tokio_rustls::server::TlsStream<TcpStream> {
    fn as_tcp_stream(&self) -> Option<&TcpStream> {
        Some(self.get_ref().0)
    }
}

impl<S: MaybeTcpStream> MaybeTcpStream for PrefixedStream<S> {
    fn as_tcp_stream(&self) -> Option<&TcpStream> {
        self.get_ref().as_tcp_stream()
    }
}

pub async fn run_ws_inbound(
    cfg: ServerConfig,
    psk: Psk,
    salt_guard: Arc<SaltReplayGuard>,
    upstream: UpstreamDispatcher,
    sessions: UdpSessionManager,
    metrics: Arc<PulseMetrics>,
) -> Result<()> {
    let tls_acceptor = if cfg.server.ws.tls_enable {
        Some(build_tls_acceptor(
            &cfg.server.ws.tls_cert,
            &cfg.server.ws.tls_key,
        )?)
    } else {
        None
    };

    let listener = TcpListener::bind(&cfg.server.ws.listen).await?;
    info!(
        "Pulse WebSocket inbound listening on {} path={} tls={}",
        cfg.server.ws.listen, cfg.server.ws.path, cfg.server.ws.tls_enable
    );

    loop {
        let (tcp, peer) = listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        let cfg = cfg.clone();
        let psk = psk.clone();
        let salt_guard = salt_guard.clone();
        let upstream = upstream.clone();
        let sessions = sessions.clone();
        let metrics = metrics.clone();
        let tls_acceptor = tls_acceptor.clone();

        tokio::spawn(async move {
            let res = if let Some(acceptor) = tls_acceptor {
                match acceptor.accept(tcp).await {
                    Ok(tls_stream) => {
                        handle_ws_connection(
                            tls_stream,
                            peer,
                            &cfg,
                            &psk,
                            &salt_guard,
                            &upstream,
                            &sessions,
                            &metrics,
                        )
                        .await
                    }
                    Err(e) => {
                        debug!("WS TLS accept failed from {peer}: {e}");
                        Ok(())
                    }
                }
            } else {
                handle_ws_connection(
                    tcp,
                    peer,
                    &cfg,
                    &psk,
                    &salt_guard,
                    &upstream,
                    &sessions,
                    &metrics,
                )
                .await
            };
            if let Err(e) = res {
                debug!("WS connection {peer} ended: {e}");
            }
        });
    }
}

async fn write_camouflage_404<S: AsyncWrite + Unpin>(stream: &mut S) {
    let resp = format!(
        "HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        CAMOUFLAGE_404_HTML.len(),
        CAMOUFLAGE_404_HTML
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

/// Reads HTTP request headers up to `\r\n\r\n`. Returns `Some(PrefixedStream)` if it's a valid
/// WebSocket upgrade targeting `expected_path`; otherwise writes disguised `404 Not Found` and returns `None`.
async fn inspect_http_or_camouflage<S>(
    mut stream: S,
    expected_path: &str,
) -> Result<Option<PrefixedStream<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];

    let read_res = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok::<bool, std::io::Error>(false);
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(true);
            }
            if buf.len() > 8192 {
                return Ok(false);
            }
        }
    })
    .await;

    match read_res {
        Ok(Ok(true)) => {}
        _ => return Ok(None),
    }

    let hdr_str = String::from_utf8_lossy(&buf);
    let mut lines = hdr_str.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    let method = parts.first().copied().unwrap_or("");
    let raw_target = parts.get(1).copied().unwrap_or("");
    let path = raw_target.split('?').next().unwrap_or("");

    let mut has_ws_upgrade = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("upgrade")
                && v.trim().eq_ignore_ascii_case("websocket")
            {
                has_ws_upgrade = true;
            }
        }
    }

    if method != "GET" || path != expected_path || !has_ws_upgrade {
        write_camouflage_404(&mut stream).await;
        return Ok(None);
    }

    Ok(Some(PrefixedStream::new(buf, stream)))
}

#[allow(clippy::too_many_arguments)]
async fn handle_ws_connection<S>(
    stream: S,
    peer: SocketAddr,
    cfg: &ServerConfig,
    psk: &Psk,
    salt_guard: &SaltReplayGuard,
    upstream: &UpstreamDispatcher,
    sessions: &UdpSessionManager,
    metrics: &Arc<PulseMetrics>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + MaybeTcpStream + 'static,
{
    let prefixed = match inspect_http_or_camouflage(stream, &cfg.server.ws.path).await? {
        Some(p) => p,
        None => return Ok(()),
    };

    let ws = match tokio_tungstenite::accept_async(prefixed).await {
        Ok(ws) => ws,
        Err(e) => {
            debug!("WS accept failed from {peer}: {e}");
            return Ok(());
        }
    };

    let ws_byte = WsByteStream::new(ws);
    let handshake = tokio::time::timeout(
        Duration::from_secs(10),
        PulseStreamReader::server_handshake(ws_byte, psk, cfg.server.cipher),
    )
    .await;

    let (sr, client_salt, req) = match handshake {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            debug!("WS auth/framing failure from {peer}: {e}");
            return Ok(());
        }
        Err(_) => {
            debug!("WS handshake timeout from {peer}");
            return Ok(());
        }
    };

    if let Err(e) = verify_timestamp(req.timestamp()) {
        warn!("[REPLAY] rejected WS stream from {peer}: {e}");
        return Ok(());
    }
    if let Err(e) = salt_guard.check_and_insert(client_salt) {
        warn!("[REPLAY] rejected WS stream from {peer}: {e}");
        return Ok(());
    }

    let uot_qcfg = cfg.server.uot.queue_config();

    match req {
        StreamRequest::Tcp {
            target, init_data, ..
        } => {
            let mut ws_w_opt = None;
            let sr_split = sr.map_inner(|ws_b| {
                let (r, w) = tokio::io::split(ws_b);
                ws_w_opt = Some(w);
                r
            });
            let ws_w = ws_w_opt.unwrap();
            relay_tcp_stream(
                sr_split,
                ws_w,
                psk,
                cfg.server.cipher,
                client_salt,
                target,
                init_data,
                upstream,
                metrics,
            )
            .await
        }
        StreamRequest::Uot { session_id, .. } => {
            if !cfg.upstream.udp {
                warn!(
                    "rejecting UoT tunnel from {peer} session={session_id:#x}: server upstream.udp=false"
                );
                return Ok(());
            }

            // Tune underlying TCP socket for low-latency tight-buffer UoT downlink (§5.4.4)
            if let Some(tcp) = sr.get_ref().get_ref().get_ref().as_tcp_stream() {
                tune_uot_tcp_stream(tcp, &uot_qcfg);
            }

            let mut ws_w_opt = None;
            let sr_split = sr.map_inner(|ws_b| {
                let (r, w) = tokio::io::split(ws_b);
                ws_w_opt = Some(w);
                r
            });
            let ws_w = ws_w_opt.unwrap();

            handle_uot_tunnel(
                sr_split,
                ws_w,
                peer,
                session_id,
                psk,
                cfg.server.cipher,
                client_salt,
                uot_qcfg,
                Duration::from_secs(cfg.server.uot.keepalive_timeout.max(15)),
                sessions,
                metrics,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_uot_tunnel<R, W>(
    mut sr: PulseStreamReader<R>,
    writer: W,
    peer: SocketAddr,
    session_id: u64,
    psk: &Psk,
    cipher: CipherKind,
    client_salt: [u8; 16],
    qcfg: UotQueueConfig,
    keepalive_timeout: Duration,
    sessions: &UdpSessionManager,
    metrics: &Arc<PulseMetrics>,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut sw = PulseStreamWriter::server_new(writer, psk, cipher, &client_salt)?;
    let session = sessions.get_or_create_session(session_id)?;
    let tunnel_id = sessions.next_tunnel_id();
    let downlink_queue = UotCongestionQueue::new(qcfg, UotChannelState::Connected);

    let rebound = session.bind_uot_queue(downlink_queue.clone(), tunnel_id);
    if !rebound {
        info!(
            "UoT tunnel established from {peer} session={session_id:#018x} tunnel_id={tunnel_id}"
        );
    }

    let write_timeout = Duration::from_secs(qcfg.write_timeout_secs.max(1));
    let dq_writer = downlink_queue.clone();
    let metrics_w = metrics.clone();

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = dq_writer.pop().await {
            let encoded = match frame.encode() {
                Ok(e) => e,
                Err(_) => continue,
            };
            let (pkts, bytes) = dq_writer.stats();
            metrics_w
                .uot_queue_packets
                .store(pkts as u64, Ordering::Relaxed);
            metrics_w
                .uot_queue_bytes
                .store(bytes as u64, Ordering::Relaxed);

            match tokio::time::timeout(write_timeout, sw.write_frame(&encoded)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    debug!("UoT downlink write error: {e}");
                    break;
                }
                Err(_) => {
                    warn!(
                        "[UOT-DROP] server downlink write stalled > {:?}; closing zombie UoT tunnel",
                        write_timeout
                    );
                    break;
                }
            }
        }
        let _ = sw.shutdown().await;
    });

    // Reader loop: enforces keepalive_timeout (default 75s < CF 100s idle limit)
    loop {
        match tokio::time::timeout(keepalive_timeout, sr.read_frame()).await {
            Ok(Ok(Some(raw))) => {
                let frame = match UotFrame::decode(&raw) {
                    Ok(f) => f,
                    Err(e) => {
                        debug!("invalid UoT frame from {peer}: {e}");
                        break;
                    }
                };
                session.touch();
                match frame {
                    UotFrame::Udp {
                        client_port,
                        remote,
                        data,
                        ..
                    } => {
                        metrics
                            .udp_rx_bytes
                            .fetch_add(data.len() as u64, Ordering::Relaxed);
                        let mgr = sessions.clone();
                        let s = session.clone();
                        tokio::spawn(async move {
                            mgr.dispatch_udp(s, client_port, remote, &data).await;
                        });
                    }
                    UotFrame::Icmp {
                        icmp_id,
                        icmp_seq,
                        remote,
                        data,
                        ..
                    } => {
                        let mgr = sessions.clone();
                        let s = session.clone();
                        tokio::spawn(async move {
                            mgr.dispatch_icmp(s, icmp_id, icmp_seq, remote, data).await;
                        });
                    }
                    UotFrame::Ping { flag, timestamp_ms } => {
                        let pong = UotFrame::Pong { flag, timestamp_ms };
                        let _ = downlink_queue.try_enqueue(pong);
                    }
                    UotFrame::Pong { .. } => {}
                }
            }
            Ok(Ok(None)) => {
                debug!("UoT tunnel EOF session={session_id:#x} tunnel_id={tunnel_id}");
                break;
            }
            Ok(Err(e)) => {
                debug!("UoT tunnel read error session={session_id:#x}: {e}");
                break;
            }
            Err(_) => {
                info!(
                    "UoT tunnel idle/keepalive timeout ({:?}) session={session_id:#x}; closing",
                    keepalive_timeout
                );
                break;
            }
        }
    }

    downlink_queue.close();
    session.detach_uot_if_matches(tunnel_id);
    writer_task.abort();
    Ok(())
}
