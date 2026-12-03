#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

use std::net::Ipv4Addr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use anyhow::Result;
use ipnet::Ipv4Net;
use pulse_core::config::TunInboundConfig;
use tokio::sync::mpsc;

/// Configuration bundle passed to platform TUN drivers.
#[derive(Debug, Clone)]
pub struct TunDriverConfig {
    pub tun: TunInboundConfig,
    pub dns_ip: Option<Ipv4Addr>,
    pub outbound_fwmark: u32,
    pub outbound_interface: String,
}

impl TunDriverConfig {
    pub fn ipv4_net(&self) -> Result<Ipv4Net> {
        self.tun
            .inet4_address
            .parse::<Ipv4Net>()
            .map_err(|e| anyhow::anyhow!("invalid tun.inet4_address '{}': {e}", self.tun.inet4_address))
    }
}

/// Active OS TUN interface handle. Dropping it tears down routes & closes the adapter cleanly.
pub struct TunDeviceHandle {
    pub actual_name: String,
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub tx: mpsc::Sender<Vec<u8>>,
    shutdown: Arc<AtomicBool>,
    _cleanup: Box<dyn Send + Sync>,
}

impl TunDeviceHandle {
    pub fn signal_shutdown(&self) {
        self.shutdown.store(true, std::sync::atomic::Ordering::Release);
    }
}

impl Drop for TunDeviceHandle {
    fn drop(&mut self) {
        self.signal_shutdown();
    }
}

/// Parses `"utun100"` -> `Some(100)`. Used for cross-platform `utun#` naming compatibility.
pub fn parse_utun_unit(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("utun")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u32>().ok()
}

pub fn open_tun_device(cfg: TunDriverConfig) -> Result<TunDeviceHandle> {
    #[cfg(target_os = "windows")]
    {
        windows::open_windows_tun(cfg)
    }
    #[cfg(target_os = "macos")]
    {
        macos::open_macos_tun(cfg)
    }
    #[cfg(target_os = "linux")]
    {
        linux::open_linux_tun(cfg)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = cfg;
        anyhow::bail!("TUN driver is not supported on this OS")
    }
}
