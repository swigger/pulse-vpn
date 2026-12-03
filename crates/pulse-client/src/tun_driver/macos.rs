use std::ffi::CString;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::RawFd;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use ipnet::Ipv4Net;
use pulse_core::uot_queue::set_outbound_bind_ifindex;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::tun_driver::{parse_utun_unit, TunDeviceHandle, TunDriverConfig};

const PF_SYSTEM: libc::c_int = 32;
const AF_SYSTEM: u8 = 32;
const SYSPROTO_CONTROL: libc::c_int = 2;
const AF_SYS_CONTROL: u16 = 2;
const UTUN_OPT_IFNAME: libc::c_int = 2;
const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [libc::c_char; 96],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

struct MacosCleanup {
    fd: RawFd,
    shutdown: Arc<AtomicBool>,
    tx_wake: mpsc::Sender<Vec<u8>>,
    rx_thread: Option<std::thread::JoinHandle<()>>,
    tx_thread: Option<std::thread::JoinHandle<()>>,
    routes_to_delete: Vec<Vec<String>>,
}

impl Drop for MacosCleanup {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.tx_wake.try_send(Vec::new());
        for args in &self.routes_to_delete {
            let _ = Command::new("route").args(args).status();
        }
        set_outbound_bind_ifindex(0);
        if let Some(h) = self.rx_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.tx_thread.take() {
            let _ = h.join();
        }
        unsafe {
            libc::close(self.fd);
        }
        info!("macOS utun interface & routes cleaned up");
    }
}

fn detect_default_route() -> Option<(String, u32, Option<Ipv4Addr>)> {
    let out = Command::new("route").args(["-n", "get", "default"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut iface = None;
    let mut gw = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("interface:") {
            iface = Some(v.trim().to_string());
        } else if let Some(v) = trimmed.strip_prefix("gateway:") {
            gw = v.trim().parse::<Ipv4Addr>().ok();
        }
    }
    let iface = iface?;
    let c_if = CString::new(iface.as_str()).ok()?;
    let idx = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
    if idx == 0 {
        return None;
    }
    Some((iface, idx, gw))
}

fn resolve_ifindex(name: &str) -> Option<u32> {
    let c_if = CString::new(name).ok()?;
    let idx = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
    if idx == 0 { None } else { Some(idx) }
}

fn open_utun_fd(requested_name: &str) -> Result<(RawFd, String)> {
    let fd = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(anyhow!(
            "socket(PF_SYSTEM) failed: {} (run Pulse with sudo on macOS)",
            io::Error::last_os_error()
        ));
    }

    let mut ctl_info = CtlInfo {
        ctl_id: 0,
        ctl_name: [0; 96],
    };
    for (i, &b) in UTUN_CONTROL_NAME.iter().enumerate() {
        ctl_info.ctl_name[i] = b as libc::c_char;
    }
    if unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut ctl_info) } < 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(anyhow!("ioctl(CTLIOCGINFO) failed: {e}"));
    }

    // macOS sc_unit = N + 1 creates utunN; sc_unit = 0 auto-assigns next free utun#
    let sc_unit = match parse_utun_unit(requested_name) {
        Some(n) => n.saturating_add(1),
        None => {
            if !requested_name.is_empty() && requested_name != "utun" {
                warn!(
                    "macOS requires 'utun#' interface names; ignoring '{}' and auto-allocating next free utun#",
                    requested_name
                );
            }
            0
        }
    };

    let mut addr = SockaddrCtl {
        sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
        sc_family: AF_SYSTEM,
        ss_sysaddr: AF_SYS_CONTROL,
        sc_id: ctl_info.ctl_id,
        sc_unit,
        sc_reserved: [0; 5],
    };

    let mut rc = unsafe {
        libc::connect(
            fd,
            &addr as *const SockaddrCtl as *const libc::sockaddr,
            std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
        )
    };
    // If requested utunN is already busy, gracefully fall back to auto-allocation (sc_unit = 0)
    if rc < 0 && sc_unit != 0 {
        warn!(
            "Requested '{}' is busy on macOS; auto-allocating next available utun#",
            requested_name
        );
        addr.sc_unit = 0;
        rc = unsafe {
            libc::connect(
                fd,
                &addr as *const SockaddrCtl as *const libc::sockaddr,
                std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
            )
        };
    }
    if rc < 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(anyhow!("connect(utun_control) failed: {e}"));
    }

    let mut name_buf = [0u8; 64];
    let mut name_len = name_buf.len() as libc::socklen_t;
    let rc_name = unsafe {
        libc::getsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            name_buf.as_mut_ptr() as *mut libc::c_void,
            &mut name_len,
        )
    };
    let actual_name = if rc_name == 0 {
        let end = name_buf.iter().position(|&b| b == 0).unwrap_or(name_len as usize);
        String::from_utf8_lossy(&name_buf[..end]).into_owned()
    } else {
        requested_name.to_string()
    };

    Ok((fd, actual_name))
}

pub fn open_macos_tun(cfg: TunDriverConfig) -> Result<TunDeviceHandle> {
    let net: Ipv4Net = cfg.ipv4_net()?;
    let tun_ip = net.addr().to_string();
    let tun_mask = net.netmask().to_string();
    let tun_cidr = format!("{}/{}", net.network(), net.prefix_len());
    let mtu_s = cfg.tun.mtu.to_string();

    // 1. Detect physical default egress interface BEFORE modifying macOS routes
    let phys_default = detect_default_route();
    let bind_idx = if !cfg.outbound_interface.is_empty() {
        resolve_ifindex(&cfg.outbound_interface)
            .or_else(|| phys_default.as_ref().map(|(_, i, _)| *i))
    } else {
        phys_default.as_ref().map(|(_, i, _)| *i)
    };
    if let Some(idx) = bind_idx {
        set_outbound_bind_ifindex(idx);
        info!(
            "macOS loop prevention active: binding Pulse outbounds via IP_BOUND_IF to ifindex={idx}"
        );
    } else {
        warn!("Could not auto-detect macOS default interface; IP_BOUND_IF not set");
    }

    // 2. Open utun# kernel socket
    let (fd, actual_name) = open_utun_fd(&cfg.tun.interface_name)?;

    // 3. Configure IPv4, MTU, and up
    let st = Command::new("ifconfig")
        .args([
            &actual_name,
            "inet",
            &tun_ip,
            &tun_ip,
            "netmask",
            &tun_mask,
            "mtu",
            &mtu_s,
            "up",
        ])
        .status()?;
    if !st.success() {
        unsafe { libc::close(fd) };
        return Err(anyhow!("ifconfig {actual_name} failed"));
    }

    let mut routes_to_delete: Vec<Vec<String>> = Vec::new();
    let _ = Command::new("route")
        .args(["-n", "add", "-net", &tun_cidr, "-interface", &actual_name])
        .status();
    routes_to_delete.push(vec!["-n".into(), "delete".into(), "-net".into(), tun_cidr]);

    if cfg.tun.auto_route {
        // Preserve bypass_subnets via physical gateway
        if let Some((_, _, Some(phys_gw))) = &phys_default {
            let gw_s = phys_gw.to_string();
            for sub in &cfg.tun.bypass_subnets {
                let _ = Command::new("route")
                    .args(["-n", "add", "-net", sub, &gw_s])
                    .status();
                routes_to_delete.push(vec!["-n".into(), "delete".into(), "-net".into(), sub.clone()]);
            }
        }
        // Split default routes 0.0.0.0/1 + 128.0.0.0/1 into utun#
        for net_half in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = Command::new("route")
                .args(["-n", "add", "-net", net_half, "-interface", &actual_name])
                .status();
            routes_to_delete.push(vec![
                "-n".into(),
                "delete".into(),
                "-net".into(),
                net_half.into(),
            ]);
        }
    }

    if cfg.tun.hotspot_share {
        let _ = Command::new("sysctl")
            .args(["-w", "net.inet.ip.forwarding=1"])
            .status();
    }

    info!(
        "Pulse macOS TUN '{}' active (ip={}, mtu={}, auto_route={}, hotspot_share={})",
        actual_name, cfg.tun.inet4_address, cfg.tun.mtu, cfg.tun.auto_route, cfg.tun.hotspot_share
    );

    // 4. Spawn reader & writer threads handling macOS 4-byte AF_INET/AF_INET6 PI header
    let (rx_tx, rx_rx) = mpsc::channel::<Vec<u8>>(2048);
    let (tx_tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(2048);
    let shutdown = Arc::new(AtomicBool::new(false));

    let sd_r = shutdown.clone();
    let rx_thread = std::thread::Builder::new()
        .name("pulse-utun-rx".into())
        .spawn(move || {
            let mut buf = vec![0u8; 4096];
            while !sd_r.load(Ordering::Acquire) {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let prc = unsafe { libc::poll(&mut pfd, 1, 100) };
                if prc == 0 {
                    continue;
                }
                if prc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                let n = unsafe {
                    libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                if n > 4 {
                    // Strip 4-byte BSD/macOS PI header
                    if rx_tx.blocking_send(buf[4..n as usize].to_vec()).is_err() {
                        break;
                    }
                } else if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
            }
        })?;

    let sd_w = shutdown.clone();
    let tx_thread = std::thread::Builder::new()
        .name("pulse-utun-tx".into())
        .spawn(move || {
            let mut framed = Vec::with_capacity(2048);
            while let Some(pkt) = tx_rx.blocking_recv() {
                if sd_w.load(Ordering::Acquire) || pkt.is_empty() {
                    break;
                }
                let af: u8 = match pkt[0] >> 4 {
                    4 => libc::AF_INET as u8,
                    6 => libc::AF_INET6 as u8,
                    _ => continue,
                };
                framed.clear();
                framed.extend_from_slice(&[0, 0, 0, af]);
                framed.extend_from_slice(&pkt);
                let rc = unsafe {
                    libc::write(fd, framed.as_ptr() as *const libc::c_void, framed.len())
                };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::WouldBlock
                        && err.kind() != io::ErrorKind::Interrupted
                    {
                        break;
                    }
                }
            }
        })?;

    let tx_wake = tx_tx.clone();
    Ok(TunDeviceHandle {
        actual_name,
        rx: rx_rx,
        tx: tx_tx,
        shutdown: shutdown.clone(),
        _cleanup: Box::new(MacosCleanup {
            fd,
            shutdown,
            tx_wake,
            rx_thread: Some(rx_thread),
            tx_thread: Some(tx_thread),
            routes_to_delete,
        }),
    })
}
