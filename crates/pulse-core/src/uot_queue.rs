use std::collections::VecDeque;
use std::net::TcpStream as StdTcpStream;
use std::sync::atomic::{AtomicU32, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use socket2::Socket;
use tokio::sync::Notify;

use crate::protocol::UotFrame;

/// UoT tunnel operational state for ingress congestion & cold-start protection (design.md §5.4.4).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UotChannelState {
    Idle = 0,
    Connecting = 1,   // Cold start: allow up to 4 packets (max 500ms)
    Connected = 2,    // Normal active
    Reconnecting = 3, // Broken link recovering: drop all stale UDP immediately
}

impl UotChannelState {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Connecting,
            2 => Self::Connected,
            3 => Self::Reconnecting,
            _ => Self::Idle,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Connecting => "Connecting",
            Self::Connected => "Connected",
            Self::Reconnecting => "Reconnecting",
        }
    }
}

pub const COLD_START_MAX_PACKETS: usize = 4;
pub const COLD_START_MAX_AGE: Duration = Duration::from_millis(2500);

#[derive(Debug, Clone, Copy)]
pub struct UotQueueConfig {
    pub queue_packets: usize,
    pub max_backlog_bytes: usize,
    pub sndbuf_bytes: usize,
    pub notsent_lowat: usize,
    pub write_timeout_secs: u64,
}

impl Default for UotQueueConfig {
    fn default() -> Self {
        Self {
            queue_packets: 32,
            max_backlog_bytes: 32_768,
            sndbuf_bytes: 49_152,
            notsent_lowat: 16_384,
            write_timeout_secs: 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueResult {
    Enqueued,
    DroppedReconnecting,
    DroppedColdStartFull,
    DroppedSoftWatermark,
    DroppedHardFull,
    DroppedKernelBacklog,
}

struct QueuedFrame {
    frame: UotFrame,
    approx_bytes: usize,
    enqueued_at: Instant,
    is_cold_start: bool,
}

struct QueueInner {
    deque: VecDeque<QueuedFrame>,
    queued_bytes: usize,
    closed: bool,
}

/// Symmetric shallow non-blocking UoT congestion guard queue (used on both Client uplink and VPS Server downlink).
#[derive(Clone)]
pub struct UotCongestionQueue {
    cfg: UotQueueConfig,
    inner: Arc<Mutex<QueueInner>>,
    notify: Arc<Notify>,
    state: Arc<AtomicU8>,
    kernel_backlog_bytes: Arc<AtomicUsize>,
}

impl UotCongestionQueue {
    pub fn new(cfg: UotQueueConfig, initial_state: UotChannelState) -> Self {
        Self {
            cfg,
            inner: Arc::new(Mutex::new(QueueInner {
                deque: VecDeque::with_capacity(cfg.queue_packets.max(4)),
                queued_bytes: 0,
                closed: false,
            })),
            notify: Arc::new(Notify::new()),
            state: Arc::new(AtomicU8::new(initial_state as u8)),
            kernel_backlog_bytes: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn config(&self) -> UotQueueConfig {
        self.cfg
    }

    pub fn set_state(&self, st: UotChannelState) {
        self.state.store(st as u8, Ordering::Release);
        if st == UotChannelState::Reconnecting {
            self.clear();
        }
    }

    pub fn state(&self) -> UotChannelState {
        UotChannelState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Updated by the socket writer loop (e.g. from Linux `TIOCOUTQ`).
    pub fn set_kernel_backlog_bytes(&self, bytes: usize) {
        self.kernel_backlog_bytes.store(bytes, Ordering::Release);
    }

    pub fn stats(&self) -> (usize, usize) {
        let g = self.inner.lock();
        (g.deque.len(), g.queued_bytes)
    }

    pub fn clear(&self) {
        let mut g = self.inner.lock();
        g.deque.clear();
        g.queued_bytes = 0;
    }

    pub fn close(&self) {
        let mut g = self.inner.lock();
        g.closed = true;
        g.deque.clear();
        g.queued_bytes = 0;
        self.notify.notify_waiters();
    }

    /// Non-blocking ingress enqueue with full congestion guard:
    /// 1) Reconnecting -> immediate drop
    /// 2) Cold start (Connecting) -> max 4 packets (drop beyond)
    /// 3) Kernel TIOCOUTQ + user backlog > max_backlog_bytes -> immediate drop
    /// 4) Soft watermark (75%) -> drop non-DNS(53)/non-Keepalive packets early
    /// 5) Hard watermark (100%) -> drop all packets
    pub fn try_enqueue(&self, frame: UotFrame) -> EnqueueResult {
        let st = self.state();
        if st == UotChannelState::Reconnecting {
            return EnqueueResult::DroppedReconnecting;
        }

        let approx_bytes = match &frame {
            UotFrame::Udp { data, .. } | UotFrame::Icmp { data, .. } => data.len() + 32,
            UotFrame::Ping { .. } | UotFrame::Pong { .. } => 16,
        };
        let is_priority = frame.is_priority_control();
        let kernel_outq = self.kernel_backlog_bytes.load(Ordering::Acquire);

        let mut g = self.inner.lock();
        if g.closed {
            return EnqueueResult::DroppedReconnecting;
        }

        // Prune expired cold-start packets (> 500ms)
        while let Some(front) = g.deque.front() {
            if front.is_cold_start && front.enqueued_at.elapsed() > COLD_START_MAX_AGE {
                let popped = g.deque.pop_front().unwrap();
                g.queued_bytes = g.queued_bytes.saturating_sub(popped.approx_bytes);
            } else {
                break;
            }
        }

        if st == UotChannelState::Connecting || st == UotChannelState::Idle {
            if g.deque.len() >= COLD_START_MAX_PACKETS {
                return EnqueueResult::DroppedColdStartFull;
            }
        }

        // Kernel backlog check (TIOCOUTQ)
        if kernel_outq > self.cfg.max_backlog_bytes {
            return EnqueueResult::DroppedKernelBacklog;
        }

        let max_pkts = self.cfg.queue_packets.max(1);
        let max_bytes = self.cfg.max_backlog_bytes.max(1024);

        // Hard limit (100%)
        if g.deque.len() >= max_pkts || g.queued_bytes + approx_bytes > max_bytes {
            return EnqueueResult::DroppedHardFull;
        }

        // Soft watermark (75%): reserve top 25% strictly for DNS(53) & Keepalive(0x03/0x04)
        let soft_pkts = (max_pkts * 3) / 4;
        let soft_bytes = (max_bytes * 3) / 4;
        if !is_priority
            && (g.deque.len() >= soft_pkts
                || g.queued_bytes + approx_bytes > soft_bytes
                || kernel_outq + g.queued_bytes >= soft_bytes)
        {
            return EnqueueResult::DroppedSoftWatermark;
        }

        g.queued_bytes += approx_bytes;
        g.deque.push_back(QueuedFrame {
            frame,
            approx_bytes,
            enqueued_at: Instant::now(),
            is_cold_start: st == UotChannelState::Connecting || st == UotChannelState::Idle,
        });
        drop(g);
        self.notify.notify_one();
        EnqueueResult::Enqueued
    }

    /// Asynchronously pops the next frame (skipping expired cold-start frames).
    /// Returns `None` if queue is closed.
    pub async fn pop(&self) -> Option<UotFrame> {
        loop {
            let notified = self.notify.notified();
            {
                let mut g = self.inner.lock();
                while let Some(item) = g.deque.pop_front() {
                    g.queued_bytes = g.queued_bytes.saturating_sub(item.approx_bytes);
                    if item.is_cold_start && item.enqueued_at.elapsed() > COLD_START_MAX_AGE {
                        continue;
                    }
                    return Some(item.frame);
                }
                if g.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}

/// Apply UoT low-latency & tight send-buffer socket options (`TCP_NODELAY`, `SO_SNDBUF`, `TCP_NOTSENT_LOWAT`).
pub fn tune_uot_tcp_stream(stream: &tokio::net::TcpStream, cfg: &UotQueueConfig) {
    let _ = stream.set_nodelay(true);
    let sock_ref = socket2::SockRef::from(stream);
    let _ = sock_ref.set_send_buffer_size(cfg.sndbuf_bytes);
    apply_tcp_notsent_lowat(stream, cfg.notsent_lowat);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn apply_tcp_notsent_lowat(stream: &tokio::net::TcpStream, lowat: usize) {
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "linux")]
    const OPT_TCP_NOTSENT_LOWAT: libc::c_int = libc::TCP_NOTSENT_LOWAT;
    #[cfg(target_os = "macos")]
    const OPT_TCP_NOTSENT_LOWAT: libc::c_int = 0x201; // XNU <netinet/tcp.h> TCP_NOTSENT_LOWAT
    let fd = stream.as_raw_fd();
    let val = lowat as libc::c_int;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            OPT_TCP_NOTSENT_LOWAT,
            &val as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn apply_tcp_notsent_lowat(_stream: &tokio::net::TcpStream, _lowat: usize) {}

/// Query Linux kernel unsent/unacked TCP send queue bytes via `ioctl(TIOCOUTQ)`.
#[cfg(target_os = "linux")]
pub fn query_tcp_outq_bytes(stream: &tokio::net::TcpStream) -> usize {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut bytes: libc::c_int = 0;
    let rc = unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &mut bytes as *mut libc::c_int) };
    if rc == 0 && bytes > 0 {
        bytes as usize
    } else {
        0
    }
}

#[cfg(not(target_os = "linux"))]
pub fn query_tcp_outq_bytes(_stream: &tokio::net::TcpStream) -> usize {
    0
}

/// Apply Linux `SO_MARK` for routing loop prevention (design.md §5.1.4).
/// Gracefully degrades when running without `CAP_NET_ADMIN` (e.g. unprivileged Mixed proxy mode).
#[cfg(target_os = "linux")]
pub fn set_socket_fwmark(sock: &Socket, fwmark: u32) -> std::io::Result<()> {
    if fwmark == 0 {
        return Ok(());
    }
    match sock.set_mark(fwmark) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            static WARNED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "SO_MARK ({fwmark:#x}) skipped due to EPERM (no CAP_NET_ADMIN); continuing without fwmark"
                );
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(not(target_os = "linux"))]
pub fn set_socket_fwmark(_sock: &Socket, _fwmark: u32) -> std::io::Result<()> {
    Ok(())
}

/// Physical outbound interface index used for Windows `IP_UNICAST_IF` and macOS `IP_BOUND_IF`
/// routing loop prevention (design.md §5.1.4). `0` means disabled / default routing.
static OUTBOUND_IFINDEX: AtomicU32 = AtomicU32::new(0);

pub fn set_outbound_bind_ifindex(ifindex: u32) {
    OUTBOUND_IFINDEX.store(ifindex, Ordering::Release);
}

pub fn get_outbound_bind_ifindex() -> u32 {
    OUTBOUND_IFINDEX.load(Ordering::Acquire)
}

/// Apply cross-platform routing loop prevention on an outbound socket:
/// - Linux: `SO_MARK` (`fwmark`)
/// - Windows: `IP_UNICAST_IF` (big-endian ifindex) / `IPV6_UNICAST_IF`
/// - macOS: `IP_BOUND_IF` / `IPV6_BOUND_IF`
/// Skipped automatically for loopback destinations so localhost services remain reachable.
pub fn bind_outbound_socket(
    sock: &Socket,
    is_ipv6: bool,
    is_loopback: bool,
    fwmark: u32,
) -> std::io::Result<()> {
    if is_loopback {
        return Ok(());
    }
    set_socket_fwmark(sock, fwmark)?;
    apply_platform_if_bind(sock, is_ipv6)
}

#[cfg(target_os = "windows")]
fn apply_platform_if_bind(sock: &Socket, is_ipv6: bool) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET,
    };

    let ifindex = get_outbound_bind_ifindex();
    if ifindex == 0 {
        return Ok(());
    }
    let raw = sock.as_raw_socket() as SOCKET;
    let rc = unsafe {
        if is_ipv6 {
            let val: u32 = ifindex;
            setsockopt(
                raw,
                IPPROTO_IPV6 as i32,
                IPV6_UNICAST_IF as i32,
                &val as *const u32 as *const u8,
                std::mem::size_of::<u32>() as i32,
            )
        } else {
            // WinSock IP_UNICAST_IF requires network byte order (big-endian)!
            let val: u32 = ifindex.to_be();
            setsockopt(
                raw,
                IPPROTO_IP as i32,
                IP_UNICAST_IF as i32,
                &val as *const u32 as *const u8,
                std::mem::size_of::<u32>() as i32,
            )
        }
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn apply_platform_if_bind(sock: &Socket, is_ipv6: bool) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    let ifindex = get_outbound_bind_ifindex();
    if ifindex == 0 {
        return Ok(());
    }
    const IP_BOUND_IF: libc::c_int = 25;
    const IPV6_BOUND_IF: libc::c_int = 125;
    let fd = sock.as_raw_fd();
    let val: u32 = ifindex;
    let rc = unsafe {
        if is_ipv6 {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                IPV6_BOUND_IF,
                &val as *const u32 as *const libc::c_void,
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        } else {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                IP_BOUND_IF,
                &val as *const u32 as *const libc::c_void,
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        }
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn apply_platform_if_bind(_sock: &Socket, _is_ipv6: bool) -> std::io::Result<()> {
    Ok(())
}

/// Apply `SO_REUSEPORT` where supported (Linux/BSD/macOS) for multi-core UDP scaling.
#[cfg(unix)]
pub fn set_socket_reuse_port(sock: &Socket) -> std::io::Result<()> {
    sock.set_reuse_port(true)
}

#[cfg(not(unix))]
pub fn set_socket_reuse_port(_sock: &Socket) -> std::io::Result<()> {
    Ok(())
}

/// Helper to create a connected outbound `tokio::net::TcpStream` with cross-platform loop prevention.
pub async fn connect_tcp_with_mark(
    addr: std::net::SocketAddr,
    fwmark: u32,
) -> std::io::Result<tokio::net::TcpStream> {
    let is_ipv6 = addr.is_ipv6();
    let domain = if is_ipv6 {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    bind_outbound_socket(&sock, is_ipv6, addr.ip().is_loopback(), fwmark)?;
    let _ = sock.set_nodelay(true);

    match sock.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        #[cfg(windows)]
        Err(e) if e.raw_os_error() == Some(10035) || e.raw_os_error() == Some(10036) => {}
        Err(e) => return Err(e),
    }

    let std_stream: StdTcpStream = sock.into();
    let tokio_stream = tokio::net::TcpStream::from_std(std_stream)?;
    tokio_stream.writable().await?;
    if let Some(err) = tokio_stream.take_error()? {
        return Err(err);
    }
    Ok(tokio_stream)
}
