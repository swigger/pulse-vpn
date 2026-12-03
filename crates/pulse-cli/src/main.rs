use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::{Parser, Subcommand};
use pulse_client::api::StatusResponse;
use pulse_client::PulseClient;
use pulse_core::config::{ClientConfig, ServerConfig};
use pulse_core::crypto::Psk;
use pulse_server::PulseServer;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "pulse",
    version,
    about = "Pulse Userspace L7 Proxy & VPN (Router + Desktop + VPS)"
)]
struct Cli {
    /// Emit structured JSON logs instead of human-readable text
    #[arg(long, global = true)]
    json_log: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start Pulse client
    Run {
        #[arg(short = 'c', long = "config", default_value = "pulse.toml")]
        config: PathBuf,
    },
    /// Start Pulse VPS server
    Server {
        #[arg(short = 'c', long = "config", default_value = "server.toml")]
        config: PathBuf,
    },
    /// Validate client or server TOML configuration
    Check {
        #[arg(short = 'c', long = "config", default_value = "pulse.toml")]
        config: PathBuf,
    },
    /// Diagnose host environment (TUN, ip_forward, SO_MARK, ping_group_range, outbound connectivity)
    Doctor {
        #[arg(short = 'c', long = "config")]
        config: Option<PathBuf>,
    },
    /// Display live status from running Pulse client control API
    Status {
        #[arg(long, default_value = "http://127.0.0.1:9090")]
        api: String,
    },
    /// Generate a random 32-byte Base64 PSK
    Keygen,
}

fn init_logging(level: &str, json: bool) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("pulse={level},pulse_core={level},pulse_client={level},pulse_server={level},info")));
    if json {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .init();
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Run { config } => {
            let cfg = ClientConfig::from_file(&config)?;
            init_logging(&cfg.general.log_level, cli.json_log);
            let client = PulseClient::new(cfg, Some(config))?;
            client.run().await?;
        }
        Commands::Server { config } => {
            let cfg = ServerConfig::from_file(&config)?;
            init_logging(&cfg.server.log_level, cli.json_log);
            let server = PulseServer::new(cfg)?;
            server.run().await?;
        }
        Commands::Check { config } => {
            let raw = std::fs::read_to_string(&config)?;
            // Auto-detect server.toml vs pulse.toml
            if raw.contains("[server]") {
                let srv = ServerConfig::from_toml_str(&raw)?;
                println!(
                    "OK: valid server config ({}) — cipher={}, native={}, ws={}, upstream={} (udp={})",
                    config.display(),
                    srv.server.cipher.as_str(),
                    srv.server.native.enable,
                    srv.server.ws.enable,
                    srv.upstream.kind,
                    srv.upstream.udp,
                );
            } else {
                let cli_cfg = ClientConfig::from_toml_str(&raw)?;
                println!(
                    "OK: valid client config ({}) — outbounds={}, groups={}, rules={}, default={}",
                    config.display(),
                    cli_cfg.outbounds.len(),
                    cli_cfg.outbound_groups.len(),
                    cli_cfg.routing.rules.len(),
                    cli_cfg.routing.default_outbound,
                );
            }
        }
        Commands::Doctor { config } => {
            run_doctor(config).await?;
        }
        Commands::Status { api } => {
            run_status(&api).await?;
        }
        Commands::Keygen => {
            let psk = Psk::generate();
            println!("{}", psk.to_base64());
        }
    }

    Ok(())
}

async fn run_doctor(config: Option<PathBuf>) -> Result<()> {
    println!("=== Pulse Environment Doctor ===");
    println!("OS / Arch        : {} / {}", std::env::consts::OS, std::env::consts::ARCH);

    #[cfg(target_os = "linux")]
    {
        let tun_ok = std::path::Path::new("/dev/net/tun").exists();
        println!("TUN device       : {}", if tun_ok { "OK (/dev/net/tun present)" } else { "MISSING (/dev/net/tun)" });

        let ip_fwd = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".into());
        println!("ip_forward       : {ip_fwd} {}", if ip_fwd == "1" { "(OK for hotspot/TPROXY)" } else { "(set net.ipv4.ip_forward=1 for hotspot)" });

        let ping_grp = std::fs::read_to_string("/proc/sys/net/ipv4/ping_group_range")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".into());
        println!("ping_group_range : {ping_grp} (unprivileged ICMP requires e.g. '0 2147483647')");

        let mark_test = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .and_then(|s| s.set_mark(256));
        println!(
            "SO_MARK (0x100)  : {}",
            if mark_test.is_ok() { "OK (CAP_NET_ADMIN granted)" } else { "NO (requires root or CAP_NET_ADMIN for loop prevention)" }
        );
    }

    #[cfg(target_os = "windows")]
    {
        let mut found_wintun = None;
        if let Ok(exe) = std::env::current_exe() {
            if let Some(p) = exe.parent().map(|d| d.join("wintun.dll")) {
                if p.exists() {
                    found_wintun = Some(p.display().to_string());
                }
            }
        }
        if found_wintun.is_none() && std::path::Path::new("wintun.dll").exists() {
            found_wintun = Some("wintun.dll (cwd)".into());
        }
        println!(
            "Wintun DLL       : {}",
            found_wintun.unwrap_or_else(|| "NOT FOUND next to pulse.exe (place wintun.dll next to pulse.exe for TUN mode)".into())
        );
    }

    #[cfg(target_os = "macos")]
    {
        println!("macOS utun       : Supported (native com.apple.net.utun_control; requires sudo for utun# & IP_BOUND_IF)");
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        println!("TUN / TPROXY     : Mixed proxy ready");
    }

    if let Some(path) = config {
        let cfg = ClientConfig::from_file(&path)?;
        println!("\n--- Outbound Connectivity Probes ({}) ---", path.display());
        for ob in &cfg.outbounds {
            let start = Instant::now();
            match ob.kind.as_str() {
                "pulse-native" => {
                    let target = format!("{}:{}", ob.server, ob.port);
                    let ok = tokio::time::timeout(
                        Duration::from_secs(5),
                        tokio::net::TcpStream::connect(&target),
                    )
                    .await
                    .map(|r| r.is_ok())
                    .unwrap_or(false);
                    println!(
                        "  [{}] pulse-native {} -> {} ({}ms, udp={})",
                        ob.tag,
                        target,
                        if ok { "REACHABLE" } else { "UNREACHABLE" },
                        start.elapsed().as_millis(),
                        ob.udp
                    );
                }
                "pulse-ws" => {
                    let host_port = extract_ws_host_port(&ob.url, &ob.edge_ip);
                    let ok = match &host_port {
                        Some(hp) => tokio::time::timeout(
                            Duration::from_secs(5),
                            tokio::net::TcpStream::connect(hp),
                        )
                        .await
                        .map(|r| r.is_ok())
                        .unwrap_or(false),
                        None => false,
                    };
                    println!(
                        "  [{}] pulse-ws {} (connect={}) -> {} ({}ms, udp={})",
                        ob.tag,
                        ob.url,
                        host_port.unwrap_or_else(|| "invalid".into()),
                        if ok { "TCP-REACHABLE" } else { "UNREACHABLE" },
                        start.elapsed().as_millis(),
                        ob.udp
                    );
                }
                _ => {}
            }
        }
    }

    Ok(())
}

fn extract_ws_host_port(url: &str, edge_ip: &str) -> Option<String> {
    let (is_tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (false, r)
    } else {
        return None;
    };
    let auth = rest.split('/').next()?;
    let def_port = if is_tls { 443 } else { 80 };
    let (host, port) = if let Some((h, p)) = auth.rsplit_once(':') {
        (h, p.parse::<u16>().unwrap_or(def_port))
    } else {
        (auth, def_port)
    };
    let h = if !edge_ip.is_empty() { edge_ip } else { host };
    Some(format!("{h}:{port}"))
}

async fn run_status(api_base: &str) -> Result<()> {
    let url = format!("{}/api/v1/status", api_base.trim_end_matches('/'));
    let resp: StatusResponse = reqwest::get(&url).await?.error_for_status()?.json().await?;
    println!("=== Pulse Live Status ===");
    println!("Modes            : {}", resp.modes.join(", "));
    println!("Active Outbound  : {}", resp.active_outbound);
    println!("Connections      : {}", resp.active_connections);
    println!(
        "Traffic          : TCP TX={}B RX={}B | UDP TX={}B RX={}B",
        resp.metrics.tcp_tx_bytes,
        resp.metrics.tcp_rx_bytes,
        resp.metrics.udp_tx_bytes,
        resp.metrics.udp_rx_bytes
    );
    println!(
        "UoT Drops        : quic={} congested={} disabled={}",
        resp.metrics.uot_dropped_quic,
        resp.metrics.uot_dropped_congested,
        resp.metrics.uot_dropped_disabled
    );
    if resp.metrics.rss_bytes > 0 {
        println!(
            "Memory RSS       : {:.2} MB",
            resp.metrics.rss_bytes as f64 / (1024.0 * 1024.0)
        );
    }
    println!("\nOutbounds:");
    for ob in &resp.outbounds {
        println!(
            "  - {:<16} type={:<12} healthy={:<5} udp={:<5} uot={} rtt={}ms q={}/{}B",
            ob.tag,
            ob.kind,
            ob.healthy,
            ob.udp_enabled,
            ob.uot_state,
            ob.uot_rtt_ms,
            ob.uot_queue_packets,
            ob.uot_queue_bytes
        );
    }
    if !resp.groups.is_empty() {
        println!("\nFailover Groups:");
        for g in &resp.groups {
            println!(
                "  - {:<16} active={} members=[{}]",
                g.tag,
                g.active_member,
                g.members.join(" -> ")
            );
        }
    }
    Ok(())
}
