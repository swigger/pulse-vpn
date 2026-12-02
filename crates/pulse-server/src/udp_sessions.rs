use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use pulse_core::crypto::{CipherKind, Psk, UdpCipher, DIR_S2C};
use pulse_core::metrics::PulseMetrics;
use pulse_core::protocol::{NativeUdpInner, TargetAddr, UotFrame};
use pulse_core::replay::UdpSlidingWindow;
use pulse_core::slab::SlabPool;
use pulse_core::socks5::{decode_socks5_udp, encode_socks5_udp_into_slab, socks5_udp_associate};
use pulse_core::uot_queue::{EnqueueResult, UotCongestionQueue};
use tokio::io::AsyncReadExt;
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use crate::upstream::{UpstreamDispatcher, UpstreamKind};

/// Active downlink delivery target for a `SessionID`.
/// Seamlessly supports Native UDP NAT roaming (`[ROAM]`) and UoT WebSocket reconnect rebind (`[UOT-REBIND]`).
#[derive(Clone)]
pub enum ReplySink {
    NativeUdp {
        socket: Arc<UdpSocket>,
        client_addr: SocketAddr,
        cipher: Arc<UdpCipher>,
        tx_packet_id: Arc<AtomicU64>,
    },
    Uot {
        queue: UotCongestionQueue,
        tunnel_id: u64,
    },
    Detached,
}

impl ReplySink {
    pub async fn send_udp(
        &self,
        client_port: u16,
        remote: TargetAddr,
        payload: Vec<u8>,
        slab_pool: &SlabPool,
        metrics: &PulseMetrics,
    ) {
        match self {
            ReplySink::NativeUdp {
                socket,
                client_addr,
                cipher,
                tx_packet_id,
            } => {
                let pid = tx_packet_id.fetch_add(1, Ordering::Relaxed) + 1;
                let inner = NativeUdpInner::new_udp(client_port, remote, payload);
                let mut slab = slab_pool.alloc();
                if inner
                    .seal_into_slab(cipher, DIR_S2C, pid, &mut slab)
                    .is_ok()
                {
                    let bytes = slab.as_slice();
                    metrics
                        .udp_tx_bytes
                        .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    let _ = socket.send_to(bytes, *client_addr).await;
                }
            }
            ReplySink::Uot { queue, .. } => {
                let len = payload.len() as u64;
                let frame = UotFrame::Udp {
                    flag: 0,
                    client_port,
                    remote,
                    data: payload,
                };
                match queue.try_enqueue(frame) {
                    EnqueueResult::Enqueued => {
                        metrics.udp_tx_bytes.fetch_add(len, Ordering::Relaxed);
                        let (pkts, bytes) = queue.stats();
                        metrics
                            .uot_queue_packets
                            .store(pkts as u64, Ordering::Relaxed);
                        metrics
                            .uot_queue_bytes
                            .store(bytes as u64, Ordering::Relaxed);
                    }
                    _ => {
                        metrics
                            .uot_dropped_congested
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            ReplySink::Detached => {}
        }
    }

    pub async fn send_icmp(
        &self,
        icmp_id: u16,
        icmp_seq: u16,
        src_ip: Ipv4Addr,
        payload: Vec<u8>,
        slab_pool: &SlabPool,
    ) {
        match self {
            ReplySink::NativeUdp {
                socket,
                client_addr,
                cipher,
                tx_packet_id,
            } => {
                let pid = tx_packet_id.fetch_add(1, Ordering::Relaxed) + 1;
                let inner =
                    NativeUdpInner::new_icmp(icmp_id, icmp_seq, TargetAddr::Ipv4(src_ip, 0), payload);
                let mut slab = slab_pool.alloc();
                if inner
                    .seal_into_slab(cipher, DIR_S2C, pid, &mut slab)
                    .is_ok()
                {
                    let _ = socket.send_to(slab.as_slice(), *client_addr).await;
                }
            }
            ReplySink::Uot { queue, .. } => {
                let frame = UotFrame::Icmp {
                    flag: 0,
                    icmp_id,
                    icmp_seq,
                    remote: TargetAddr::Ipv4(src_ip, icmp_seq),
                    data: payload,
                };
                let _ = queue.try_enqueue(frame);
            }
            ReplySink::Detached => {}
        }
    }
}

struct UdpMapping {
    outbound_sock: Arc<UdpSocket>,
    /// Present when upstream is SOCKS5 UDP ASSOCIATE
    socks5_relay: Option<SocketAddr>,
    last_active: Mutex<Instant>,
    cancel: Arc<Notify>,
}

impl UdpMapping {
    fn touch(&self) {
        *self.last_active.lock() = Instant::now();
    }

    fn shutdown(&self) {
        self.cancel.notify_waiters();
    }
}

impl Drop for UdpMapping {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub struct SessionState {
    pub session_id: u64,
    pub udp_cipher: Arc<UdpCipher>,
    pub sliding_window: Mutex<UdpSlidingWindow>,
    pub sink: RwLock<ReplySink>,
    tx_packet_id: Arc<AtomicU64>,
    mappings: Mutex<LruCache<u16, Arc<UdpMapping>>>,
    last_active: Mutex<Instant>,
}

impl SessionState {
    pub fn new(session_id: u64, udp_cipher: Arc<UdpCipher>, max_mappings: usize) -> Self {
        let cap = NonZeroUsize::new(max_mappings.max(1)).unwrap();
        Self {
            session_id,
            udp_cipher,
            sliding_window: Mutex::new(UdpSlidingWindow::new()),
            sink: RwLock::new(ReplySink::Detached),
            tx_packet_id: Arc::new(AtomicU64::new(0)),
            mappings: Mutex::new(LruCache::new(cap)),
            last_active: Mutex::new(Instant::now()),
        }
    }

    pub fn touch(&self) {
        *self.last_active.lock() = Instant::now();
    }

    pub fn idle_for(&self) -> Duration {
        self.last_active.lock().elapsed()
    }

    /// Update native UDP endpoint ONLY after cryptographic & replay verification.
    pub fn update_native_endpoint(&self, socket: Arc<UdpSocket>, peer: SocketAddr) {
        let mut sink = self.sink.write();
        match &mut *sink {
            ReplySink::NativeUdp { client_addr, .. } => {
                if *client_addr != peer {
                    info!(
                        "[ROAM] session={:#018x} endpoint migrated {} -> {}",
                        self.session_id, *client_addr, peer
                    );
                    *client_addr = peer;
                }
            }
            _ => {
                *sink = ReplySink::NativeUdp {
                    socket,
                    client_addr: peer,
                    cipher: self.udp_cipher.clone(),
                    tx_packet_id: self.tx_packet_id.clone(),
                };
            }
        }
    }

    /// Bind or rebind a UoT WebSocket downlink queue onto this SessionID,
    /// preserving all active `(SessionID, ClientPort)` UDP NAT & SOCKS5 mappings!
    pub fn bind_uot_queue(&self, queue: UotCongestionQueue, tunnel_id: u64) -> bool {
        let mut sink = self.sink.write();
        let existing_mappings = self.mappings.lock().len();
        let is_rebind = matches!(&*sink, ReplySink::Uot { .. }) || existing_mappings > 0;
        if let ReplySink::Uot {
            queue: old_q,
            tunnel_id: old_tid,
        } = &*sink
        {
            if *old_tid != tunnel_id {
                old_q.close();
            }
        }
        *sink = ReplySink::Uot { queue, tunnel_id };
        if is_rebind {
            info!(
                "[UOT-REBIND] session={:#018x} rebound to tunnel_id={} (preserved {} active UDP mappings)",
                self.session_id, tunnel_id, existing_mappings
            );
        }
        is_rebind
    }

    pub fn detach_uot_if_matches(&self, tunnel_id: u64) {
        let mut sink = self.sink.write();
        if let ReplySink::Uot {
            tunnel_id: cur_tid, ..
        } = &*sink
        {
            if *cur_tid == tunnel_id {
                *sink = ReplySink::Detached;
            }
        }
    }
}

#[derive(Clone)]
pub struct UdpSessionManager {
    psk: Psk,
    cipher: CipherKind,
    upstream: UpstreamDispatcher,
    nat_timeout: Duration,
    max_mappings_per_session: usize,
    sessions: Arc<RwLock<HashMap<u64, Arc<SessionState>>>>,
    slab_pool: SlabPool,
    metrics: Arc<PulseMetrics>,
    next_tunnel_id: Arc<AtomicU64>,
}

impl UdpSessionManager {
    pub fn new(
        psk: Psk,
        cipher: CipherKind,
        upstream: UpstreamDispatcher,
        nat_timeout_secs: u64,
        max_mappings_per_session: usize,
        slab_pool: SlabPool,
        metrics: Arc<PulseMetrics>,
    ) -> Self {
        let mgr = Self {
            psk,
            cipher,
            upstream,
            nat_timeout: Duration::from_secs(nat_timeout_secs.max(10)),
            max_mappings_per_session: max_mappings_per_session.max(1),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            slab_pool,
            metrics,
            next_tunnel_id: Arc::new(AtomicU64::new(1)),
        };
        mgr.spawn_gc_task();
        mgr
    }

    pub fn next_tunnel_id(&self) -> u64 {
        self.next_tunnel_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn upstream(&self) -> &UpstreamDispatcher {
        &self.upstream
    }

    pub fn metrics(&self) -> &Arc<PulseMetrics> {
        &self.metrics
    }

    pub fn slab_pool(&self) -> &SlabPool {
        &self.slab_pool
    }

    pub fn get_or_create_session(&self, session_id: u64) -> anyhow::Result<Arc<SessionState>> {
        if let Some(s) = self.sessions.read().get(&session_id).cloned() {
            s.touch();
            return Ok(s);
        }
        let mut map = self.sessions.write();
        if let Some(s) = map.get(&session_id).cloned() {
            s.touch();
            return Ok(s);
        }
        let cipher = Arc::new(UdpCipher::new(&self.psk, self.cipher, session_id)?);
        let state = Arc::new(SessionState::new(
            session_id,
            cipher,
            self.max_mappings_per_session,
        ));
        map.insert(session_id, state.clone());
        Ok(state)
    }

    fn spawn_gc_task(&self) {
        let sessions = self.sessions.clone();
        let timeout = self.nat_timeout;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(30));
            loop {
                ticker.tick().await;
                let mut to_remove = Vec::new();
                {
                    let map = sessions.read();
                    for (&sid, st) in map.iter() {
                        if st.idle_for() > timeout.saturating_mul(2) && st.mappings.lock().is_empty()
                        {
                            to_remove.push(sid);
                        }
                    }
                }
                if !to_remove.is_empty() {
                    let mut map = sessions.write();
                    for sid in to_remove {
                        map.remove(&sid);
                    }
                }
            }
        });
    }

    /// Forward an inbound UDP datagram from either Native UDP or UoT via Full-Cone NAT or Upstream SOCKS5.
    pub async fn dispatch_udp(
        &self,
        session: Arc<SessionState>,
        client_port: u16,
        target: TargetAddr,
        payload: &[u8],
    ) {
        if !self.upstream.udp_enabled {
            self.metrics
                .uot_dropped_disabled
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        session.touch();

        let mapping = match self.get_or_create_mapping(&session, client_port).await {
            Ok(m) => m,
            Err(e) => {
                warn!(
                    "[UPSTREAM] failed to create UDP mapping session={:#x} port={}: {}",
                    session.session_id, client_port, e
                );
                return;
            }
        };
        mapping.touch();

        if let Some(relay_addr) = mapping.socks5_relay {
            // Upstream SOCKS5 UDP ASSOCIATE: zero-copy Slab headroom framing
            let mut slab = self.slab_pool.alloc();
            if let Err(e) = encode_socks5_udp_into_slab(&target, payload, &mut slab) {
                debug!("socks5 udp encode failed: {e}");
                return;
            }
            if let Err(e) = mapping.outbound_sock.send_to(slab.as_slice(), relay_addr).await {
                warn!("[UPSTREAM] SOCKS5 UDP send_to {relay_addr} failed: {e}");
            }
        } else {
            // Direct Full-Cone NAT
            let dst_addr = match resolve_udp_target(&target).await {
                Ok(a) => a,
                Err(e) => {
                    debug!("UDP resolve {target} failed: {e}");
                    return;
                }
            };
            if let Err(e) = mapping.outbound_sock.send_to(payload, dst_addr).await {
                debug!("direct UDP send_to {dst_addr} failed: {e}");
            }
        }
    }

    /// Forward an inbound ICMP Echo Request (bypassing SOCKS5 if configured `direct`).
    pub async fn dispatch_icmp(
        &self,
        session: Arc<SessionState>,
        icmp_id: u16,
        icmp_seq: u16,
        target: TargetAddr,
        payload: Vec<u8>,
    ) {
        session.touch();
        let upstream = self.upstream.clone();
        let slab_pool = self.slab_pool.clone();
        tokio::spawn(async move {
            if let Some((reply_ip, reply_seq, reply_payload)) = upstream
                .send_icmp_echo(&target, icmp_id, icmp_seq, &payload)
                .await
            {
                let sink = session.sink.read().clone();
                sink.send_icmp(icmp_id, reply_seq, reply_ip, reply_payload, &slab_pool)
                    .await;
            }
        });
    }

    async fn get_or_create_mapping(
        &self,
        session: &Arc<SessionState>,
        client_port: u16,
    ) -> anyhow::Result<Arc<UdpMapping>> {
        if let Some(existing) = session.mappings.lock().get(&client_port).cloned() {
            return Ok(existing);
        }

        let cancel = Arc::new(Notify::new());
        let (outbound_sock, socks5_relay, ctrl_stream) = match &self.upstream.kind {
            UpstreamKind::Direct => {
                let sock = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
                (sock, None, None)
            }
            UpstreamKind::Socks5(s5) => {
                let assoc = socks5_udp_associate(s5).await?;
                let bind_addr = if assoc.relay_addr.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
                (sock, Some(assoc.relay_addr), Some(assoc.control_stream))
            }
        };

        let mapping = Arc::new(UdpMapping {
            outbound_sock: outbound_sock.clone(),
            socks5_relay,
            last_active: Mutex::new(Instant::now()),
            cancel: cancel.clone(),
        });

        let evicted = {
            let mut cache = session.mappings.lock();
            if let Some(already) = cache.get(&client_port).cloned() {
                return Ok(already);
            }
            let evicted = if cache.len() >= cache.cap().get() {
                cache.pop_lru().map(|(_, v)| v)
            } else {
                None
            };
            cache.put(client_port, mapping.clone());
            evicted
        };
        if let Some(old) = evicted {
            old.shutdown();
        }

        // Spawn reader loop for Full-Cone NAT or SOCKS5 UDP relay responses
        let sess_weak = Arc::downgrade(session);
        let map_weak = Arc::downgrade(&mapping);
        let nat_timeout = self.nat_timeout;
        let slab_pool = self.slab_pool.clone();
        let metrics = self.metrics.clone();
        let is_socks5 = socks5_relay.is_some();

        tokio::spawn(async move {
            let mut ctrl_opt = ctrl_stream;
            let mut ctrl_buf = [0u8; 16];
            let mut recv_buf = vec![0u8; 2048];
            let mut idle_tick = tokio::time::interval(Duration::from_secs(10));

            loop {
                let ctrl_eof_fut = async {
                    if let Some(ref mut cs) = ctrl_opt {
                        loop {
                            match cs.read(&mut ctrl_buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(_) => continue,
                            }
                        }
                    } else {
                        std::future::pending::<()>().await
                    }
                };

                tokio::select! {
                    _ = cancel.notified() => break,
                    _ = ctrl_eof_fut => {
                        warn!("[UPSTREAM] SOCKS5 UDP ASSOCIATE control TCP closed; tearing down port={client_port}");
                        break;
                    }
                    _ = idle_tick.tick() => {
                        if let Some(m) = map_weak.upgrade() {
                            if m.last_active.lock().elapsed() > nat_timeout {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    res = outbound_sock.recv_from(&mut recv_buf) => {
                        match res {
                            Ok((n, from_addr)) => {
                                let Some(m) = map_weak.upgrade() else { break; };
                                let Some(sess) = sess_weak.upgrade() else { break; };
                                m.touch();
                                sess.touch();

                                let (remote, payload) = if is_socks5 {
                                    match decode_socks5_udp(&recv_buf[..n]) {
                                        Ok((r, p)) => (r, p.to_vec()),
                                        Err(e) => {
                                            debug!("dropping invalid/fragmented socks5 udp reply: {e}");
                                            continue;
                                        }
                                    }
                                } else {
                                    (TargetAddr::from_socket_addr(from_addr), recv_buf[..n].to_vec())
                                };

                                let sink = sess.sink.read().clone();
                                sink.send_udp(client_port, remote, payload, &slab_pool, &metrics).await;
                            }
                            Err(e) => {
                                debug!("outbound UDP recv error: {e}");
                                break;
                            }
                        }
                    }
                }
            }

            // Cleanup mapping from session table if still ours
            if let Some(sess) = sess_weak.upgrade() {
                let mut cache = sess.mappings.lock();
                let remove = cache
                    .peek(&client_port)
                    .map(|cur| map_weak.upgrade().map(|m| Arc::ptr_eq(cur, &m)).unwrap_or(false))
                    .unwrap_or(false);
                if remove {
                    cache.pop(&client_port);
                }
            }
        });

        Ok(mapping)
    }
}

async fn resolve_udp_target(target: &TargetAddr) -> anyhow::Result<SocketAddr> {
    match target {
        TargetAddr::Ipv4(ip, port) => Ok(SocketAddr::new(IpAddr::V4(*ip), *port)),
        TargetAddr::Ipv6(ip, port) => Ok(SocketAddr::new(IpAddr::V6(*ip), *port)),
        TargetAddr::Domain(host, port) => {
            let mut addrs = tokio::net::lookup_host((host.as_str(), *port)).await?;
            // Prefer IPv4 since outbound socket binds 0.0.0.0:0
            let mut first = None;
            for a in &mut addrs {
                if a.is_ipv4() {
                    return Ok(a);
                }
                if first.is_none() {
                    first = Some(a);
                }
            }
            first.ok_or_else(|| anyhow::anyhow!("DNS returned no address for {host}"))
        }
    }
}
