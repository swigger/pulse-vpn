use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::Result;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::tun_driver::{TunDeviceHandle, TunDriverConfig};

const POLICY_ROUTE_TABLE: &str = "100";

struct LinuxCleanup {
    iface: String,
    shutdown: Arc<AtomicBool>,
    tx_wake: mpsc::Sender<Vec<u8>>,
    rx_thread: Option<std::thread::JoinHandle<()>>,
    tx_thread: Option<std::thread::JoinHandle<()>>,
    ip_rule_deletes: Vec<Vec<String>>,
    auto_route: bool,
}

impl Drop for LinuxCleanup {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.tx_wake.try_send(Vec::new());
        if self.auto_route {
            for args in &self.ip_rule_deletes {
                let _ = Command::new("ip").args(args).status();
            }
            let _ = Command::new("ip")
                .args(["route", "flush", "table", POLICY_ROUTE_TABLE])
                .status();
        }
        if let Some(h) = self.rx_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.tx_thread.take() {
            let _ = h.join();
        }
        info!("Linux TUN '{}' routes & policy rules cleaned up", self.iface);
    }
}

fn ip_cmd_ok(args: &[&str]) -> bool {
    Command::new("ip")
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn open_linux_tun(cfg: TunDriverConfig) -> Result<TunDeviceHandle> {
    let tun_file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    let mut ifr = IfReq {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
        _pad: [0; 22],
    };
    let name_bytes = cfg.tun.interface_name.as_bytes();
    let copy_len = name_bytes.len().min(libc::IFNAMSIZ - 1);
    ifr.ifr_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    let rc = unsafe { libc::ioctl(tun_file.as_raw_fd(), TUNSETIFF as _, &mut ifr) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    let end = ifr
        .ifr_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(libc::IFNAMSIZ);
    let actual_name = String::from_utf8_lossy(&ifr.ifr_name[..end]).into_owned();

    // Bring link up, set MTU and IPv4 address (compatible with OpenWrt BusyBox `ip` & iproute2)
    let _ = ip_cmd_ok(&[
        "link",
        "set",
        "dev",
        &actual_name,
        "mtu",
        &cfg.tun.mtu.to_string(),
        "up",
    ]);
    let _ = ip_cmd_ok(&["addr", "replace", &cfg.tun.inet4_address, "dev", &actual_name]);

    // Relax rp_filter on the TUN device (and globally when acting as a hotspot/OpenWrt router)
    // so asymmetric policy-routed LAN/Wi-Fi traffic is never silently dropped by the kernel.
    let _ = std::fs::write(
        format!("/proc/sys/net/ipv4/conf/{actual_name}/rp_filter"),
        b"0\n",
    );
    if cfg.tun.hotspot_share {
        let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/rp_filter", b"2\n");
        if std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n").is_err() {
            if let Ok(v) = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward") {
                if v.trim() != "1" {
                    warn!("hotspot_share=true but /proc/sys/net/ipv4/ip_forward != 1");
                }
            }
        }
    }

    let mut ip_rule_deletes: Vec<Vec<String>> = Vec::new();
    if cfg.tun.auto_route {
        // OpenWrt BusyBox + iproute2 compatible policy routing (no `not fwmark` needed!):
        //   pref 990 : fwmark <outbound_fwmark> lookup main    -> Pulse outbounds bypass TUN
        //   pref 1000: table main suppress_prefixlength 0      -> local connected LAN/hotspot routes stay local
        //              (BusyBox fallback: explicit `to <subnet> lookup main`)
        //   pref 1005: to <bypass_subnet> lookup main          -> explicit bypass CIDRs go via main
        //   pref 1010: lookup 100                              -> everything else enters utun#
        let _ = ip_cmd_ok(&[
            "route",
            "replace",
            "default",
            "dev",
            &actual_name,
            "table",
            POLICY_ROUTE_TABLE,
        ]);

        // Clear any stale rules left by a hard kill
        for pref in ["990", "1000", "1005", "1010"] {
            while ip_cmd_ok(&["rule", "del", "pref", pref]) {}
        }

        if cfg.outbound_fwmark != 0 {
            let mark_hex = format!("{:#x}", cfg.outbound_fwmark);
            if ip_cmd_ok(&["rule", "add", "pref", "990", "fwmark", &mark_hex, "lookup", "main"]) {
                ip_rule_deletes.push(vec![
                    "rule".into(),
                    "del".into(),
                    "pref".into(),
                    "990".into(),
                    "fwmark".into(),
                    mark_hex,
                    "lookup".into(),
                    "main".into(),
                ]);
            }
        }

        let suppress_ok = ip_cmd_ok(&[
            "rule",
            "add",
            "pref",
            "1000",
            "lookup",
            "main",
            "suppress_prefixlength",
            "0",
        ]);
        if suppress_ok {
            ip_rule_deletes.push(vec![
                "rule".into(),
                "del".into(),
                "pref".into(),
                "1000".into(),
                "lookup".into(),
                "main".into(),
                "suppress_prefixlength".into(),
                "0".into(),
            ]);
        } else {
            // BusyBox `ip` on minimal OpenWrt builds may lack `suppress_prefixlength`:
            // install explicit main-table bypass rules for RFC1918/loopback/link-local.
            warn!("ip rule suppress_prefixlength unsupported (BusyBox ip); using explicit subnet bypass rules");
            for local_cidr in [
                "127.0.0.0/8",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
            ] {
                if ip_cmd_ok(&["rule", "add", "pref", "1000", "to", local_cidr, "lookup", "main"]) {
                    ip_rule_deletes.push(vec![
                        "rule".into(),
                        "del".into(),
                        "pref".into(),
                        "1000".into(),
                        "to".into(),
                        local_cidr.into(),
                        "lookup".into(),
                        "main".into(),
                    ]);
                }
            }
        }

        for sub in &cfg.tun.bypass_subnets {
            if ip_cmd_ok(&["rule", "add", "pref", "1005", "to", sub, "lookup", "main"]) {
                ip_rule_deletes.push(vec![
                    "rule".into(),
                    "del".into(),
                    "pref".into(),
                    "1005".into(),
                    "to".into(),
                    sub.clone(),
                    "lookup".into(),
                    "main".into(),
                ]);
            }
        }

        if ip_cmd_ok(&["rule", "add", "pref", "1010", "lookup", POLICY_ROUTE_TABLE]) {
            ip_rule_deletes.push(vec![
                "rule".into(),
                "del".into(),
                "pref".into(),
                "1010".into(),
                "lookup".into(),
                POLICY_ROUTE_TABLE.into(),
            ]);
        }
    }

    info!(
        "Pulse Linux TUN '{}' active (ip={}, mtu={}, auto_route={}, fwmark={:#x}, hotspot_share={})",
        actual_name,
        cfg.tun.inet4_address,
        cfg.tun.mtu,
        cfg.tun.auto_route,
        cfg.outbound_fwmark,
        cfg.tun.hotspot_share
    );

    let (rx_tx, rx_rx) = mpsc::channel::<Vec<u8>>(2048);
    let (tx_tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(2048);
    let shutdown = Arc::new(AtomicBool::new(false));

    let mut read_file = tun_file.try_clone()?;
    let mut write_file = tun_file;

    let sd_r = shutdown.clone();
    let rx_thread = std::thread::Builder::new()
        .name("pulse-tun-rx".into())
        .spawn(move || {
            let mut buf = vec![0u8; 4096];
            let raw_fd = read_file.as_raw_fd();
            while !sd_r.load(Ordering::Acquire) {
                let mut pfd = libc::pollfd {
                    fd: raw_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let prc = unsafe { libc::poll(&mut pfd, 1, 100) };
                if prc == 0 {
                    continue;
                }
                if prc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                match read_file.read(&mut buf) {
                    Ok(n) if n > 0 => {
                        if rx_tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Ok(_) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })?;

    let sd_w = shutdown.clone();
    let tx_thread = std::thread::Builder::new()
        .name("pulse-tun-tx".into())
        .spawn(move || {
            while let Some(pkt) = tx_rx.blocking_recv() {
                if sd_w.load(Ordering::Acquire) {
                    break;
                }
                if write_file.write_all(&pkt).is_err() {
                    break;
                }
            }
        })?;

    let tx_wake = tx_tx.clone();
    Ok(TunDeviceHandle {
        actual_name: actual_name.clone(),
        rx: rx_rx,
        tx: tx_tx,
        shutdown: shutdown.clone(),
        _cleanup: Box::new(LinuxCleanup {
            iface: actual_name,
            shutdown,
            tx_wake,
            rx_thread: Some(rx_thread),
            tx_thread: Some(tx_thread),
            ip_rule_deletes,
            auto_route: cfg.tun.auto_route,
        }),
    })
}
