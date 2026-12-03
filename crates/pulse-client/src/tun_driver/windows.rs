use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use ipnet::Ipv4Net;
use pulse_core::uot_queue::set_outbound_bind_ifindex;
use tokio::sync::mpsc;
use tracing::{info, warn};
use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, HANDLE, HMODULE, WAIT_OBJECT_0};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, GetBestRoute, MIB_IPFORWARDROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use crate::tun_driver::{TunDeviceHandle, TunDriverConfig};

const WINTUN_RING_CAPACITY: u32 = 0x80_0000; // 8 MiB ring buffer
const ERROR_NO_MORE_ITEMS: u32 = 259;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

type WintunAdapterHandle = *mut c_void;
type WintunSessionHandle = *mut c_void;

type FnCreateAdapter =
    unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> WintunAdapterHandle;
type FnOpenAdapter = unsafe extern "system" fn(*const u16) -> WintunAdapterHandle;
type FnCloseAdapter = unsafe extern "system" fn(WintunAdapterHandle);
type FnGetAdapterLuid = unsafe extern "system" fn(WintunAdapterHandle, *mut u64);
type FnStartSession = unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle;
type FnEndSession = unsafe extern "system" fn(WintunSessionHandle);
type FnGetReadWaitEvent = unsafe extern "system" fn(WintunSessionHandle) -> HANDLE;
type FnReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *mut u8;
type FnReleaseReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);
type FnAllocateSendPacket = unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8;
type FnSendPacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);

struct WintunApi {
    module: HMODULE,
    create_adapter: FnCreateAdapter,
    open_adapter: FnOpenAdapter,
    close_adapter: FnCloseAdapter,
    get_adapter_luid: FnGetAdapterLuid,
    start_session: FnStartSession,
    end_session: FnEndSession,
    get_read_wait_event: FnGetReadWaitEvent,
    receive_packet: FnReceivePacket,
    release_receive_packet: FnReleaseReceivePacket,
    allocate_send_packet: FnAllocateSendPacket,
    send_packet: FnSendPacket,
}

unsafe impl Send for WintunApi {}
unsafe impl Sync for WintunApi {}

impl WintunApi {
    fn load() -> Result<Arc<Self>> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("wintun.dll"));
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("wintun.dll"));
        }
        candidates.push(PathBuf::from("wintun.dll"));

        let mut loaded: HMODULE = std::ptr::null_mut();
        let mut loaded_from = String::new();
        for path in &candidates {
            let wide = to_wide(&path.to_string_lossy());
            let h = unsafe { LoadLibraryW(wide.as_ptr()) };
            if !h.is_null() {
                loaded = h;
                loaded_from = path.display().to_string();
                break;
            }
        }
        if loaded.is_null() {
            return Err(anyhow!(
                "failed to load wintun.dll (searched executable dir, cwd, and System32). \
                 Download wintun.dll (amd64/arm64) from https://www.wintun.net/ and place it next to pulse.exe"
            ));
        }

        info!("Loaded Wintun driver DLL from {loaded_from}");
        unsafe {
            macro_rules! sym {
                ($name:literal, $ty:ty) => {{
                    let ptr = GetProcAddress(loaded, concat!($name, "\0").as_ptr());
                    if ptr.is_none() {
                        FreeLibrary(loaded);
                        return Err(anyhow!("wintun.dll missing symbol {}", $name));
                    }
                    std::mem::transmute::<_, $ty>(ptr.unwrap())
                }};
            }

            Ok(Arc::new(Self {
                module: loaded,
                create_adapter: sym!("WintunCreateAdapter", FnCreateAdapter),
                open_adapter: sym!("WintunOpenAdapter", FnOpenAdapter),
                close_adapter: sym!("WintunCloseAdapter", FnCloseAdapter),
                get_adapter_luid: sym!("WintunGetAdapterLUID", FnGetAdapterLuid),
                start_session: sym!("WintunStartSession", FnStartSession),
                end_session: sym!("WintunEndSession", FnEndSession),
                get_read_wait_event: sym!("WintunGetReadWaitEvent", FnGetReadWaitEvent),
                receive_packet: sym!("WintunReceivePacket", FnReceivePacket),
                release_receive_packet: sym!("WintunReleaseReceivePacket", FnReleaseReceivePacket),
                allocate_send_packet: sym!("WintunAllocateSendPacket", FnAllocateSendPacket),
                send_packet: sym!("WintunSendPacket", FnSendPacket),
            }))
        }
    }
}

impl Drop for WintunApi {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe {
                FreeLibrary(self.module);
            }
        }
    }
}

struct SessionPtr(WintunSessionHandle);
unsafe impl Send for SessionPtr {}
unsafe impl Sync for SessionPtr {}

struct AdapterCleanup {
    api: Arc<WintunApi>,
    session: WintunSessionHandle,
    adapter: WintunAdapterHandle,
    shutdown: Arc<AtomicBool>,
    tx_wake: mpsc::Sender<Vec<u8>>,
    rx_thread: Option<std::thread::JoinHandle<()>>,
    tx_thread: Option<std::thread::JoinHandle<()>>,
    netsh_deletes: Vec<Vec<String>>,
}

unsafe impl Send for AdapterCleanup {}
unsafe impl Sync for AdapterCleanup {}

impl Drop for AdapterCleanup {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.tx_wake.try_send(Vec::new());
        for args in &self.netsh_deletes {
            let _ = Command::new("netsh").args(args).status();
        }
        set_outbound_bind_ifindex(0);
        // Wait for worker threads to leave WintunReceivePacket/WintunSendPacket BEFORE ending session!
        if let Some(h) = self.rx_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.tx_thread.take() {
            let _ = h.join();
        }
        unsafe {
            if !self.session.is_null() {
                (self.api.end_session)(self.session);
            }
            if !self.adapter.is_null() {
                (self.api.close_adapter)(self.adapter);
            }
        }
        info!("Windows Wintun adapter & routes cleaned up");
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Deterministic GUID per adapter name so Windows Mobile Hotspot / ICS preserves sharing binding.
fn deterministic_guid(name: &str) -> Guid {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for &b in b"pulse-wintun:".iter().chain(name.as_bytes()) {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 = h2.wrapping_mul(0x0000_0100_0000_01b3) ^ (b as u64);
    }
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&h1.to_le_bytes());
    bytes[8..].copy_from_slice(&h2.to_le_bytes());
    // RFC 4122 v4 variant bits
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Guid {
        data1: u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
        data2: u16::from_le_bytes(bytes[4..6].try_into().unwrap()),
        data3: u16::from_le_bytes(bytes[6..8].try_into().unwrap()),
        data4: bytes[8..16].try_into().unwrap(),
    }
}

/// Detect physical default egress interface index and IPv4 gateway BEFORE adding TUN routes.
fn detect_physical_default_route(explicit_alias: &str) -> Option<(u32, Ipv4Addr)> {
    // 1. Query best route to 1.1.1.1 (0x01010101)
    let mut row: MIB_IPFORWARDROW = unsafe { std::mem::zeroed() };
    let dst = u32::from(Ipv4Addr::new(1, 1, 1, 1)).to_be();
    let rc = unsafe { GetBestRoute(dst, 0, &mut row) };
    let mut best_if = if rc == 0 { row.dwForwardIfIndex } else { 0 };
    let gw = if rc == 0 {
        Ipv4Addr::from(u32::from_be(row.dwForwardNextHop))
    } else {
        Ipv4Addr::UNSPECIFIED
    };

    // 2. Override interface index if user explicitly configured `general.outbound_interface`
    if !explicit_alias.is_empty() {
        let wide = to_wide(explicit_alias);
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        let rc_luid = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
        if rc_luid == 0 {
            let mut idx: u32 = 0;
            if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut idx) } == 0 && idx != 0 {
                best_if = idx;
            }
        } else {
            warn!("Could not resolve outbound_interface '{explicit_alias}', falling back to auto-detected index {best_if}");
        }
    }

    if best_if != 0 {
        Some((best_if, gw))
    } else {
        None
    }
}

fn run_cmd(prog: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(prog)
        .args(args)
        .output()
        .with_context(|| format!("failed to execute {prog}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(anyhow!(
            "{prog} {:?} failed ({}): {} {}",
            args,
            out.status,
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(())
}

pub fn open_windows_tun(cfg: TunDriverConfig) -> Result<TunDeviceHandle> {
    let net: Ipv4Net = cfg.ipv4_net()?;
    let tun_ip = net.addr();
    let tun_mask = net.netmask();
    let tun_network = net.network();
    let iface_name = cfg.tun.interface_name.clone();

    // 1. Detect physical egress interface BEFORE altering routing table!
    let phys_default = detect_physical_default_route(&cfg.outbound_interface);
    if let Some((phys_if, phys_gw)) = phys_default {
        set_outbound_bind_ifindex(phys_if);
        info!(
            "Windows loop prevention active: binding Pulse outbounds via IP_UNICAST_IF to interface index {} (gw={})",
            phys_if, phys_gw
        );
    } else {
        warn!("Could not auto-detect physical default interface; ensure outbound routes do not loop");
    }

    // 2. Load wintun.dll & create (or re-open) named Wintun adapter
    let api = WintunApi::load()?;
    let w_name = to_wide(&iface_name);
    let w_type = to_wide("Pulse");
    let guid = deterministic_guid(&iface_name);

    let adapter = unsafe {
        let mut h = (api.create_adapter)(w_name.as_ptr(), w_type.as_ptr(), &guid);
        if h.is_null() {
            let err = GetLastError();
            // Try opening existing adapter if left behind
            h = (api.open_adapter)(w_name.as_ptr());
            if h.is_null() {
                return Err(anyhow!(
                    "WintunCreateAdapter('{iface_name}') failed (Win32 error {err}); ensure Pulse is running as Administrator"
                ));
            }
        }
        h
    };

    let mut luid_u64: u64 = 0;
    unsafe { (api.get_adapter_luid)(adapter, &mut luid_u64) };
    let luid = NET_LUID_LH { Value: luid_u64 };
    let mut tun_ifindex: u32 = 0;
    let rc_idx = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut tun_ifindex) };
    if rc_idx != 0 || tun_ifindex == 0 {
        unsafe { (api.close_adapter)(adapter) };
        return Err(anyhow!("ConvertInterfaceLuidToIndex failed (rc={rc_idx})"));
    }

    // 3. Start Wintun ring session (8 MiB)
    let session = unsafe { (api.start_session)(adapter, WINTUN_RING_CAPACITY) };
    if session.is_null() {
        let err = unsafe { GetLastError() };
        unsafe { (api.close_adapter)(adapter) };
        return Err(anyhow!("WintunStartSession failed (Win32 error {err})"));
    }

    // 4. Configure IPv4 address, MTU, metric, IP forwarding (hotspot), and DNS
    let ip_s = tun_ip.to_string();
    let mask_s = tun_mask.to_string();
    let mtu_s = cfg.tun.mtu.to_string();
    let if_s = tun_ifindex.to_string();

    if let Err(e) = run_cmd(
        "netsh",
        &[
            "interface",
            "ipv4",
            "set",
            "address",
            &format!("name={tun_ifindex}"),
            "source=static",
            &format!("address={ip_s}"),
            &format!("mask={mask_s}"),
            "store=active",
        ],
    ) {
        warn!("netsh set address warning: {e}");
    }

    let _ = run_cmd(
        "netsh",
        &[
            "interface",
            "ipv4",
            "set",
            "subinterface",
            &if_s,
            &format!("mtu={mtu_s}"),
            "store=active",
        ],
    );

    let fwd_arg = if cfg.tun.hotspot_share {
        "forwarding=enabled"
    } else {
        "forwarding=disabled"
    };
    // In Hotspot-Only mode (`auto_route = false`), use high InterfaceMetric=5000 AND omit Windows
    // system DNS on utun# so the Windows host PC (including SMHNR) NEVER sends a single DNS query
    // or packet into utun#. Hotspot phones use Pulse's direct 192.168.137.1:53 DNS listener instead!
    let if_metric = if cfg.tun.auto_route { "5" } else { "5000" };
    let _ = run_cmd(
        "netsh",
        &[
            "interface",
            "ipv4",
            "set",
            "interface",
            &if_s,
            &format!("metric={if_metric}"),
            fwd_arg,
            "store=active",
        ],
    );

    if cfg.tun.auto_route {
        if let Some(dns_ip) = cfg.dns_ip {
            let _ = run_cmd(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    &format!("name={tun_ifindex}"),
                    "source=static",
                    &format!("address={dns_ip}"),
                    "register=none",
                    "validate=no",
                ],
            );
        }
    } else {
        // Explicitly clear any stale DNS on utun# so Host PC SMHNR stays 100% isolated!
        let _ = run_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "delete",
                "dnsservers",
                &format!("name={tun_ifindex}"),
                "all",
            ],
        );
    }

    // 5. Configure Windows firewall (hotspot DNS) & routes via `netsh ... store=active`
    let mut netsh_deletes: Vec<Vec<String>> = Vec::new();

    // Allow hotspot clients (192.168.137.0/24) to reach Pulse's direct 192.168.137.1:53 DNS listener
    if cfg.tun.hotspot_share {
        for (proto, rule_name) in [
            ("UDP", "Pulse Hotspot DNS (UDP)"),
            ("TCP", "Pulse Hotspot DNS (TCP)"),
        ] {
            let _ = run_cmd(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "delete",
                    "rule",
                    &format!("name={rule_name}"),
                ],
            );
            if run_cmd(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    &format!("name={rule_name}"),
                    "dir=in",
                    "action=allow",
                    &format!("protocol={proto}"),
                    "localport=53",
                    "localip=192.168.137.1",
                    "remoteip=192.168.137.0/24",
                ],
            )
            .is_ok()
            {
                netsh_deletes.push(vec![
                    "advfirewall".into(),
                    "firewall".into(),
                    "delete".into(),
                    "rule".into(),
                    format!("name={rule_name}"),
                ]);
            }
        }
    }

    let mut add_active_route = |prefix: &str, iface: &str, nexthop: &str, metric: &str| {
        let add_args = [
            "interface",
            "ipv4",
            "add",
            "route",
            prefix,
            &format!("interface={iface}"),
            &format!("nexthop={nexthop}"),
            &format!("metric={metric}"),
            "store=active",
        ];
        if run_cmd("netsh", &add_args).is_ok() {
            netsh_deletes.push(vec![
                "interface".into(),
                "ipv4".into(),
                "delete".into(),
                "route".into(),
                prefix.into(),
                format!("interface={iface}"),
                format!("nexthop={nexthop}"),
                "store=active".into(),
            ]);
        }
    };

    let tun_cidr = format!("{}/{}", tun_network, net.prefix_len());
    let _ = run_cmd(
        "netsh",
        &[
            "interface",
            "ipv4",
            "add",
            "route",
            &tun_cidr,
            &format!("interface={if_s}"),
            "nexthop=0.0.0.0",
            &format!("metric={if_metric}"),
            "store=active",
        ],
    );

    if cfg.tun.auto_route {
        // Install bypass_subnets via original physical gateway ONLY if Windows doesn't already have
        // an equal-or-more-specific route (preserves Mobile Hotspot 192.168.137.0/24 & local NICs!).
        if let Some((phys_if, phys_gw)) = phys_default {
            if !phys_gw.is_unspecified() {
                let phys_gw_s = phys_gw.to_string();
                let phys_if_s = phys_if.to_string();
                for sub in &cfg.tun.bypass_subnets {
                    if let Ok(bnet) = sub.parse::<Ipv4Net>() {
                        let dst_be = u32::from(bnet.network()).to_be();
                        let mut existing: MIB_IPFORWARDROW = unsafe { std::mem::zeroed() };
                        let has_specific = unsafe { GetBestRoute(dst_be, 0, &mut existing) } == 0
                            && u32::from_be(existing.dwForwardMask) >= u32::from(bnet.netmask());
                        if has_specific {
                            continue;
                        }
                        add_active_route(sub, &phys_if_s, &phys_gw_s, "5");
                    }
                }
            }
        }

        // Split default route 0.0.0.0/1 + 128.0.0.0/1 captures all non-bypass IPv4 cleanly
        add_active_route("0.0.0.0/1", &if_s, "0.0.0.0", "5");
        add_active_route("128.0.0.0/1", &if_s, "0.0.0.0", "5");

        // Also register 0.0.0.0/0 so Windows Mobile Hotspot ICS recognizes utun# as an Internet adapter
        if cfg.tun.hotspot_share {
            add_active_route("0.0.0.0/0", &if_s, "0.0.0.0", "5");
        }
    } else if cfg.tun.hotspot_share {
        // Dedicated Hotspot-Only mode (matches mihomo utun88 metric=5000):
        // Windows host stays on physical Ethernet, while Windows Mobile Hotspot ICS can share utun#!
        add_active_route("0.0.0.0/0", &if_s, "0.0.0.0", "5000");
        info!(
            "Windows TUN '{}' configured in Hotspot-Only ICS mode (0.0.0.0/0 metric=5000, Forwarding=Enabled)",
            iface_name
        );
    }

    info!(
        "Pulse Windows Wintun '{}' active (ifindex={}, ip={}, mtu={}, auto_route={}, hotspot_share={})",
        iface_name, tun_ifindex, cfg.tun.inet4_address, cfg.tun.mtu, cfg.tun.auto_route, cfg.tun.hotspot_share
    );

    // 6. Spawn dedicated non-busy-wait reader & writer threads over Wintun ring session
    let (rx_tx, rx_rx) = mpsc::channel::<Vec<u8>>(2048);
    let (tx_tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(2048);
    let shutdown = Arc::new(AtomicBool::new(false));

    let sess_shared = Arc::new(SessionPtr(session));
    let api_r = api.clone();
    let sess_r = sess_shared.clone();
    let sd_r = shutdown.clone();
    let rx_thread = std::thread::Builder::new()
        .name("pulse-wintun-rx".into())
        .spawn(move || {
            let wait_evt = unsafe { (api_r.get_read_wait_event)(sess_r.0) };
            while !sd_r.load(Ordering::Acquire) {
                let mut pkt_size: u32 = 0;
                let ptr = unsafe { (api_r.receive_packet)(sess_r.0, &mut pkt_size) };
                if !ptr.is_null() {
                    let slice = unsafe { std::slice::from_raw_parts(ptr, pkt_size as usize) };
                    let pkt = slice.to_vec();
                    unsafe { (api_r.release_receive_packet)(sess_r.0, ptr) };
                    if rx_tx.blocking_send(pkt).is_err() {
                        break;
                    }
                    continue;
                }
                let err = unsafe { GetLastError() };
                if err == ERROR_NO_MORE_ITEMS {
                    let w = unsafe { WaitForSingleObject(wait_evt, 100) };
                    if w != WAIT_OBJECT_0 && sd_r.load(Ordering::Acquire) {
                        break;
                    }
                } else {
                    break;
                }
            }
        })?;

    let api_w = api.clone();
    let sess_w = sess_shared;
    let sd_w = shutdown.clone();
    let tx_thread = std::thread::Builder::new()
        .name("pulse-wintun-tx".into())
        .spawn(move || {
            while let Some(pkt) = tx_rx.blocking_recv() {
                if sd_w.load(Ordering::Acquire) {
                    break;
                }
                if pkt.is_empty() || pkt.len() > 65535 {
                    continue;
                }
                let dst = unsafe { (api_w.allocate_send_packet)(sess_w.0, pkt.len() as u32) };
                if !dst.is_null() {
                    unsafe {
                        std::ptr::copy_nonoverlapping(pkt.as_ptr(), dst, pkt.len());
                        (api_w.send_packet)(sess_w.0, dst);
                    }
                }
            }
        })?;

    let tx_wake = tx_tx.clone();
    let cleanup = AdapterCleanup {
        api,
        session,
        adapter,
        shutdown: shutdown.clone(),
        tx_wake,
        rx_thread: Some(rx_thread),
        tx_thread: Some(tx_thread),
        netsh_deletes,
    };

    Ok(TunDeviceHandle {
        actual_name: iface_name,
        rx: rx_rx,
        tx: tx_tx,
        shutdown,
        _cleanup: Box::new(cleanup),
    })
}
