use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tracing::info;

#[derive(Debug, Default)]
pub struct PulseMetrics {
    pub tcp_tx_bytes: AtomicU64,
    pub tcp_rx_bytes: AtomicU64,
    pub udp_tx_bytes: AtomicU64,
    pub udp_rx_bytes: AtomicU64,
    pub uot_dropped_quic: AtomicU64,
    pub uot_dropped_congested: AtomicU64,
    pub uot_dropped_disabled: AtomicU64,
    pub uot_rtt_ms: AtomicU64,
    pub uot_queue_packets: AtomicU64,
    pub uot_queue_bytes: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub tcp_tx_bytes: u64,
    pub tcp_rx_bytes: u64,
    pub udp_tx_bytes: u64,
    pub udp_rx_bytes: u64,
    pub uot_dropped_quic: u64,
    pub uot_dropped_congested: u64,
    pub uot_dropped_disabled: u64,
    pub uot_rtt_ms: u64,
    pub uot_queue_packets: u64,
    pub uot_queue_bytes: u64,
    pub rss_bytes: u64,
}

impl PulseMetrics {
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            tcp_tx_bytes: self.tcp_tx_bytes.load(Ordering::Relaxed),
            tcp_rx_bytes: self.tcp_rx_bytes.load(Ordering::Relaxed),
            udp_tx_bytes: self.udp_tx_bytes.load(Ordering::Relaxed),
            udp_rx_bytes: self.udp_rx_bytes.load(Ordering::Relaxed),
            uot_dropped_quic: self.uot_dropped_quic.load(Ordering::Relaxed),
            uot_dropped_congested: self.uot_dropped_congested.load(Ordering::Relaxed),
            uot_dropped_disabled: self.uot_dropped_disabled.load(Ordering::Relaxed),
            uot_rtt_ms: self.uot_rtt_ms.load(Ordering::Relaxed),
            uot_queue_packets: self.uot_queue_packets.load(Ordering::Relaxed),
            uot_queue_bytes: self.uot_queue_bytes.load(Ordering::Relaxed),
            rss_bytes: current_process_rss_bytes(),
        }
    }

    /// Background task emitting periodic aggregated `[QUIC-BLOCK]` and `[UOT-DROP]` logs (design.md §7.3).
    pub fn spawn_periodic_logger(self: &Arc<Self>, interval_secs: u64) {
        let m = self.clone();
        tokio::spawn(async move {
            let mut last_quic = 0u64;
            let mut last_cong = 0u64;
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs.max(1)));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let cur_quic = m.uot_dropped_quic.load(Ordering::Relaxed);
                let cur_cong = m.uot_dropped_congested.load(Ordering::Relaxed);
                if cur_quic > last_quic {
                    info!(
                        "[QUIC-BLOCK] dropped {} QUIC datagrams in last {}s (total={})",
                        cur_quic - last_quic,
                        interval_secs,
                        cur_quic
                    );
                    last_quic = cur_quic;
                }
                if cur_cong > last_cong {
                    info!(
                        "[UOT-DROP] dropped {} congested UDP datagrams in last {}s (total={}, queue_pkts={}, queue_bytes={})",
                        cur_cong - last_cong,
                        interval_secs,
                        cur_cong,
                        m.uot_queue_packets.load(Ordering::Relaxed),
                        m.uot_queue_bytes.load(Ordering::Relaxed),
                    );
                    last_cong = cur_cong;
                }
            }
        });
    }
}

/// Best-effort current process resident set size (RSS) in bytes.
pub fn current_process_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(rss_pages_str) = statm.split_whitespace().nth(1) {
                if let Ok(pages) = rss_pages_str.parse::<u64>() {
                    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
                    return pages.saturating_mul(page_size.max(4096));
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}
