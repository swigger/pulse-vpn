use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

use crate::crypto::{CipherKind, Psk};
use crate::error::{PulseError, Result};
use crate::uot_queue::UotQueueConfig;

// ============================================================================
// Client Configuration (`pulse.toml`, design.md §6.1)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    #[serde(default)]
    pub general: GeneralConfig,
    #[serde(default)]
    pub inbounds: InboundsConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub outbound_groups: Vec<OutboundGroupConfig>,
    #[serde(default)]
    pub routing: RoutingConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_control_listen")]
    pub control_listen: String,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default = "default_fwmark")]
    pub outbound_fwmark: u32,
    /// Optional explicit physical outbound interface name (e.g. "Ethernet", "en0", "eth0")
    /// for loop prevention; auto-detected when empty.
    #[serde(default)]
    pub outbound_interface: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            log_level: default_log_level(),
            control_listen: default_control_listen(),
            ipv6: false,
            outbound_fwmark: default_fwmark(),
            outbound_interface: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InboundsConfig {
    #[serde(default)]
    pub mixed: MixedInboundConfig,
    #[serde(default)]
    pub tproxy: TproxyInboundConfig,
    #[serde(default)]
    pub tun: TunInboundConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MixedInboundConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default = "default_mixed_listen")]
    pub listen: String,
    #[serde(default = "default_true")]
    pub allow_lan: bool,
    #[serde(default = "default_true")]
    pub sniff_http_sni: bool,
}

impl Default for MixedInboundConfig {
    fn default() -> Self {
        Self {
            enable: true,
            listen: default_mixed_listen(),
            allow_lan: true,
            sniff_http_sni: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TproxyInboundConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default = "default_tproxy_listen")]
    pub listen_tcp: String,
    #[serde(default = "default_tproxy_listen")]
    pub listen_udp: String,
    #[serde(default = "default_true")]
    pub sniff_http_sni: bool,
}

impl Default for TproxyInboundConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen_tcp: default_tproxy_listen(),
            listen_udp: default_tproxy_listen(),
            sniff_http_sni: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunInboundConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default = "default_tun_name")]
    pub interface_name: String,
    #[serde(default = "default_tun_mtu")]
    pub mtu: u16,
    #[serde(default = "default_tun_inet4")]
    pub inet4_address: String,
    #[serde(default = "default_tun_inet6")]
    pub inet6_address: String,
    #[serde(default = "default_true")]
    pub auto_route: bool,
    #[serde(default = "default_true")]
    pub strict_route: bool,
    #[serde(default = "default_true")]
    pub hotspot_share: bool,
    #[serde(default = "default_bypass_subnets")]
    pub bypass_subnets: Vec<String>,
    #[serde(default = "default_icmp_echo")]
    pub icmp_echo: String, // proxy | fake_reply | drop
    #[serde(default = "default_dns_hijack")]
    pub dns_hijack: Vec<String>,
}

impl Default for TunInboundConfig {
    fn default() -> Self {
        Self {
            enable: false,
            interface_name: default_tun_name(),
            mtu: default_tun_mtu(),
            inet4_address: default_tun_inet4(),
            inet6_address: default_tun_inet6(),
            auto_route: true,
            strict_route: true,
            hotspot_share: true,
            bypass_subnets: default_bypass_subnets(),
            icmp_echo: default_icmp_echo(),
            dns_hijack: default_dns_hijack(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default = "default_dns_listen")]
    pub listen: String,
    /// Optional additional UDP+TCP DNS listen addresses (e.g. `["192.168.137.1:53"]` for Windows Mobile Hotspot).
    /// Binds resiliently once the interface IP comes up and auto-rebinds if the hotspot toggles.
    #[serde(default)]
    pub extra_listen: Vec<String>,
    #[serde(default = "default_dns_mode")]
    pub mode: String, // fake-ip | real-ip
    #[serde(default = "default_fake_ip_range")]
    pub fake_ip_range: String,
    #[serde(default)]
    pub fixed_hosts_map: HashMap<String, String>,
    #[serde(default)]
    pub options: DnsOptionsConfig,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: default_dns_listen(),
            extra_listen: Vec::new(),
            mode: default_dns_mode(),
            fake_ip_range: default_fake_ip_range(),
            fixed_hosts_map: HashMap::new(),
            options: DnsOptionsConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsOptionsConfig {
    #[serde(default)]
    pub fake_ip_filter: Vec<String>,
    #[serde(default = "default_true")]
    pub follow_routing_rules: bool,
    #[serde(default = "default_upstream_direct")]
    pub upstream_direct: Vec<String>,
    #[serde(default = "default_upstream_proxy")]
    pub upstream_proxy: Vec<String>,
}

impl Default for DnsOptionsConfig {
    fn default() -> Self {
        Self {
            fake_ip_filter: vec![
                "*.lan".into(),
                "*.local".into(),
                "time.*.com".into(),
                "ntp.*.com".into(),
            ],
            follow_routing_rules: true,
            upstream_direct: default_upstream_direct(),
            upstream_proxy: default_upstream_proxy(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundConfig {
    pub tag: String,
    #[serde(rename = "type")]
    pub kind: String, // "pulse-native" | "pulse-ws"
    // Native fields
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub port: u16,
    // WS fields
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub edge_ip: String,
    #[serde(default)]
    pub sni: String,
    // Shared crypto
    pub psk: String,
    #[serde(default)]
    pub cipher: CipherKind,
    // Deterministic UDP
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default = "default_udp_disabled_action")]
    pub udp_disabled_action: String, // drop | direct
    // Native UDP extras
    #[serde(default)]
    pub drop_quic: bool,
    #[serde(default = "default_udp_nat_timeout")]
    pub udp_nat_timeout: u64,
    // UoT extras (pulse-ws)
    #[serde(default = "default_true")]
    pub icmp_over_uot: bool,
    #[serde(default = "default_true")]
    pub uot_drop_quic: bool,
    #[serde(default)]
    pub uot_drop_udp_443: bool,
    #[serde(default = "default_uot_queue_packets")]
    pub uot_queue_packets: usize,
    #[serde(default = "default_uot_max_backlog")]
    pub uot_max_backlog_bytes: usize,
    #[serde(default = "default_uot_sndbuf")]
    pub uot_sndbuf_bytes: usize,
    #[serde(default = "default_uot_notsent_lowat")]
    pub uot_notsent_lowat: usize,
    #[serde(default = "default_uot_keepalive_interval")]
    pub uot_keepalive_interval: u64,
    #[serde(default = "default_uot_keepalive_timeout")]
    pub uot_keepalive_timeout: u64,
    #[serde(default = "default_uot_write_timeout")]
    pub uot_write_timeout: u64,
    #[serde(default = "default_uot_idle_close")]
    pub uot_idle_close: u64,
    /// Optional insecure TLS skip verify (only for local self-signed testing, defaults false).
    #[serde(default)]
    pub tls_insecure: bool,
}

impl OutboundConfig {
    pub fn uot_queue_config(&self) -> UotQueueConfig {
        UotQueueConfig {
            queue_packets: self.uot_queue_packets,
            max_backlog_bytes: self.uot_max_backlog_bytes,
            sndbuf_bytes: self.uot_sndbuf_bytes,
            notsent_lowat: self.uot_notsent_lowat,
            write_timeout_secs: self.uot_write_timeout,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundGroupConfig {
    pub tag: String,
    #[serde(rename = "type")]
    pub kind: String, // "failover"
    pub members: Vec<String>,
    #[serde(default = "default_health_check_interval")]
    pub health_check_interval: u64,
    #[serde(default = "default_icmp_fallback_action")]
    pub icmp_fallback_action: String, // fake_reply | drop
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default = "default_outbound_direct")]
    pub default_outbound: String,
    #[serde(default)]
    pub rules: Vec<String>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            default_outbound: default_outbound_direct(),
            rules: Vec::new(),
        }
    }
}

// ============================================================================
// Server Configuration (`server.toml`, design.md §6.2)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub server: ServerCoreConfig,
    #[serde(default)]
    pub upstream: UpstreamConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerCoreConfig {
    #[serde(default = "default_log_level")]
    pub log_level: String,
    pub psk: String,
    #[serde(default)]
    pub cipher: CipherKind,
    #[serde(default = "default_udp_nat_timeout")]
    pub udp_nat_timeout: u64,
    #[serde(default = "default_max_udp_mappings")]
    pub max_udp_mappings_per_session: usize,
    #[serde(default = "default_icmp_outbound")]
    pub icmp_outbound: String, // direct | drop
    #[serde(default)]
    pub native: ServerNativeConfig,
    #[serde(default)]
    pub ws: ServerWsConfig,
    #[serde(default)]
    pub uot: ServerUotConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerNativeConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default = "default_server_native_listen")]
    pub listen_tcp: String,
    #[serde(default = "default_server_native_listen")]
    pub listen_udp: String,
}

impl Default for ServerNativeConfig {
    fn default() -> Self {
        Self {
            enable: true,
            listen_tcp: default_server_native_listen(),
            listen_udp: default_server_native_listen(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerWsConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default = "default_server_ws_listen")]
    pub listen: String,
    #[serde(default = "default_server_ws_path")]
    pub path: String,
    #[serde(default)]
    pub tls_enable: bool,
    #[serde(default)]
    pub tls_cert: String,
    #[serde(default)]
    pub tls_key: String,
}

impl Default for ServerWsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: default_server_ws_listen(),
            path: default_server_ws_path(),
            tls_enable: false,
            tls_cert: String::new(),
            tls_key: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerUotConfig {
    #[serde(default = "default_uot_queue_packets")]
    pub queue_packets: usize,
    #[serde(default = "default_uot_max_backlog")]
    pub max_backlog_bytes: usize,
    #[serde(default = "default_uot_sndbuf")]
    pub sndbuf_bytes: usize,
    #[serde(default = "default_uot_notsent_lowat")]
    pub notsent_lowat: usize,
    #[serde(default = "default_uot_write_timeout")]
    pub write_timeout: u64,
    #[serde(default = "default_server_uot_keepalive_timeout")]
    pub keepalive_timeout: u64,
}

impl Default for ServerUotConfig {
    fn default() -> Self {
        Self {
            queue_packets: default_uot_queue_packets(),
            max_backlog_bytes: default_uot_max_backlog(),
            sndbuf_bytes: default_uot_sndbuf(),
            notsent_lowat: default_uot_notsent_lowat(),
            write_timeout: default_uot_write_timeout(),
            keepalive_timeout: default_server_uot_keepalive_timeout(),
        }
    }
}

impl ServerUotConfig {
    pub fn queue_config(&self) -> UotQueueConfig {
        UotQueueConfig {
            queue_packets: self.queue_packets,
            max_backlog_bytes: self.max_backlog_bytes,
            sndbuf_bytes: self.sndbuf_bytes,
            notsent_lowat: self.notsent_lowat,
            write_timeout_secs: self.write_timeout,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    #[serde(rename = "type", default = "default_outbound_direct_lower")]
    pub kind: String, // direct | socks5
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default)]
    pub socks5: UpstreamSocks5Config,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            kind: default_outbound_direct_lower(),
            udp: true,
            socks5: UpstreamSocks5Config::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamSocks5Config {
    #[serde(default = "default_loopback")]
    pub server: String,
    #[serde(default = "default_socks5_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

impl Default for UpstreamSocks5Config {
    fn default() -> Self {
        Self {
            server: default_loopback(),
            port: default_socks5_port(),
            username: String::new(),
            password: String::new(),
        }
    }
}

// ============================================================================
// Loading & Validation (`pulse check`)
// ============================================================================

pub fn parse_fake_ip_range(s: &str) -> Result<(Ipv4Addr, Ipv4Addr)> {
    let parts: Vec<&str> = s.split('-').map(|p| p.trim()).collect();
    if parts.len() != 2 {
        return Err(PulseError::Config(format!(
            "invalid fake_ip_range '{s}', expected 'start-end'"
        )));
    }
    let start: Ipv4Addr = parts[0]
        .parse()
        .map_err(|_| PulseError::Config(format!("invalid fake_ip_range start: {}", parts[0])))?;
    let end: Ipv4Addr = parts[1]
        .parse()
        .map_err(|_| PulseError::Config(format!("invalid fake_ip_range end: {}", parts[1])))?;
    if u32::from(start) > u32::from(end) {
        return Err(PulseError::Config(
            "fake_ip_range start must be <= end".into(),
        ));
    }
    Ok((start, end))
}

impl ClientConfig {
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::from_toml_str(&content)
    }

    pub fn from_toml_str(s: &str) -> Result<Self> {
        let cfg: Self =
            toml::from_str(s).map_err(|e| PulseError::Config(format!("TOML parse error: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        // 1. Validate outbounds & PSKs
        let mut outbound_tags = HashSet::new();
        for ob in &self.outbounds {
            if ob.tag.is_empty()
                || ob.tag.eq_ignore_ascii_case("DIRECT")
                || ob.tag.eq_ignore_ascii_case("REJECT")
            {
                return Err(PulseError::Config(format!(
                    "reserved or empty outbound tag: '{}'",
                    ob.tag
                )));
            }
            if !outbound_tags.insert(ob.tag.clone()) {
                return Err(PulseError::Config(format!(
                    "duplicate outbound tag: '{}'",
                    ob.tag
                )));
            }
            Psk::from_base64(&ob.psk)
                .map_err(|e| PulseError::Config(format!("outbound '{}' {e}", ob.tag)))?;

            match ob.kind.as_str() {
                "pulse-native" => {
                    if ob.server.is_empty() || ob.port == 0 {
                        return Err(PulseError::Config(format!(
                            "outbound '{}' (pulse-native) requires server and port",
                            ob.tag
                        )));
                    }
                }
                "pulse-ws" => {
                    if !ob.url.starts_with("ws://") && !ob.url.starts_with("wss://") {
                        return Err(PulseError::Config(format!(
                            "outbound '{}' (pulse-ws) url must start with ws:// or wss://",
                            ob.tag
                        )));
                    }
                }
                other => {
                    return Err(PulseError::Config(format!(
                        "outbound '{}' unsupported type '{other}'",
                        ob.tag
                    )));
                }
            }

            if !matches!(ob.udp_disabled_action.as_str(), "drop" | "direct") {
                return Err(PulseError::Config(format!(
                    "outbound '{}' invalid udp_disabled_action '{}'",
                    ob.tag, ob.udp_disabled_action
                )));
            }
        }

        // 2. Validate outbound groups & cycle detection
        let mut group_tags = HashSet::new();
        let mut group_map: HashMap<&str, &[String]> = HashMap::new();
        for grp in &self.outbound_groups {
            if grp.tag.is_empty() || outbound_tags.contains(&grp.tag) || !group_tags.insert(grp.tag.clone()) {
                return Err(PulseError::Config(format!(
                    "duplicate or conflicting outbound_group tag '{}'",
                    grp.tag
                )));
            }
            if grp.kind != "failover" {
                return Err(PulseError::Config(format!(
                    "outbound_group '{}' unsupported type '{}'",
                    grp.tag, grp.kind
                )));
            }
            if grp.members.is_empty() {
                return Err(PulseError::Config(format!(
                    "outbound_group '{}' must have at least one member",
                    grp.tag
                )));
            }
            if !matches!(grp.icmp_fallback_action.as_str(), "fake_reply" | "drop") {
                return Err(PulseError::Config(format!(
                    "outbound_group '{}' invalid icmp_fallback_action '{}'",
                    grp.tag, grp.icmp_fallback_action
                )));
            }
            group_map.insert(grp.tag.as_str(), &grp.members);
        }

        let all_valid_targets: HashSet<&str> = outbound_tags
            .iter()
            .chain(group_tags.iter())
            .map(|s| s.as_str())
            .chain(["DIRECT", "REJECT"])
            .collect();

        for grp in &self.outbound_groups {
            for m in &grp.members {
                if !all_valid_targets.contains(m.as_str()) {
                    return Err(PulseError::Config(format!(
                        "outbound_group '{}' references unknown member '{}'",
                        grp.tag, m
                    )));
                }
            }
            // DFS cycle check
            let mut visiting = HashSet::new();
            check_group_cycle(&grp.tag, &group_map, &mut visiting)?;
        }

        // 3. Validate 198.18.0.0/16 reserved address plan (TUN .1, DNS .2, Fake-IP .3+)
        let tun_ip = if self.inbounds.tun.enable {
            let net: Ipv4Net = self
                .inbounds
                .tun
                .inet4_address
                .parse()
                .map_err(|_| PulseError::Config("invalid tun.inet4_address".into()))?;
            if self.inbounds.tun.mtu < 576 {
                return Err(PulseError::Config("tun.mtu must be >= 576".into()));
            }
            if !matches!(
                self.inbounds.tun.icmp_echo.as_str(),
                "proxy" | "fake_reply" | "drop"
            ) {
                return Err(PulseError::Config("invalid tun.icmp_echo".into()));
            }
            Some(net.addr())
        } else {
            None
        };

        if self.dns.enable {
            if !matches!(self.dns.mode.as_str(), "fake-ip" | "real-ip") {
                return Err(PulseError::Config(format!(
                    "invalid dns.mode '{}'",
                    self.dns.mode
                )));
            }
            let dns_sock: SocketAddr = self
                .dns
                .listen
                .parse()
                .map_err(|_| PulseError::Config(format!("invalid dns.listen '{}'", self.dns.listen)))?;
            let (fake_start, fake_end) = parse_fake_ip_range(&self.dns.fake_ip_range)?;
            let fs = u32::from(fake_start);
            let fe = u32::from(fake_end);

            if let IpAddr::V4(dns_v4) = dns_sock.ip() {
                let dv = u32::from(dns_v4);
                if dv >= fs && dv <= fe {
                    return Err(PulseError::Config(format!(
                        "dns.listen IP {dns_v4} conflicts with fake_ip_range {}",
                        self.dns.fake_ip_range
                    )));
                }
                if let Some(t_ip) = tun_ip {
                    if t_ip == dns_v4 {
                        return Err(PulseError::Config(format!(
                            "dns.listen IP {dns_v4} conflicts with tun.inet4_address {t_ip}"
                        )));
                    }
                }
            }
            if let Some(t_ip) = tun_ip {
                let tv = u32::from(t_ip);
                if tv >= fs && tv <= fe {
                    return Err(PulseError::Config(format!(
                        "tun.inet4_address {t_ip} conflicts with fake_ip_range {}",
                        self.dns.fake_ip_range
                    )));
                }
            }

            // Check fixed_hosts_map IPs
            for (host, ip_str) in &self.dns.fixed_hosts_map {
                let ip: IpAddr = ip_str.parse().map_err(|_| {
                    PulseError::Config(format!(
                        "dns.fixed_hosts_map '{host}' has invalid IP '{ip_str}'"
                    ))
                })?;
                if let IpAddr::V4(v4) = ip {
                    let v = u32::from(v4);
                    if v >= fs && v <= fe {
                        return Err(PulseError::Config(format!(
                            "dns.fixed_hosts_map '{host}' -> {v4} overlaps fake_ip_range"
                        )));
                    }
                }
            }
        }

        // 4. Validate routing rules & default outbound
        if !all_valid_targets.contains(self.routing.default_outbound.as_str()) {
            return Err(PulseError::Config(format!(
                "routing.default_outbound '{}' not found",
                self.routing.default_outbound
            )));
        }

        for rule in &self.routing.rules {
            validate_rule_line(rule, &all_valid_targets)?;
        }

        Ok(())
    }
}

fn check_group_cycle<'a>(
    node: &'a str,
    groups: &HashMap<&'a str, &'a [String]>,
    visiting: &mut HashSet<&'a str>,
) -> Result<()> {
    if !visiting.insert(node) {
        return Err(PulseError::Config(format!(
            "cycle detected in outbound_groups involving '{node}'"
        )));
    }
    if let Some(members) = groups.get(node) {
        for m in *members {
            if groups.contains_key(m.as_str()) {
                check_group_cycle(m.as_str(), groups, visiting)?;
            }
        }
    }
    visiting.remove(node);
    Ok(())
}

pub fn validate_rule_line(line: &str, valid_targets: &HashSet<&str>) -> Result<()> {
    let parts: Vec<&str> = line.split(',').map(|p| p.trim()).collect();
    if parts.is_empty() {
        return Err(PulseError::Config("empty routing rule".into()));
    }
    match parts[0].to_ascii_uppercase().as_str() {
        "MATCH" => {
            if parts.len() != 2 {
                return Err(PulseError::Config(format!("invalid MATCH rule: '{line}'")));
            }
            if !valid_targets.contains(parts[1]) {
                return Err(PulseError::Config(format!(
                    "routing rule '{line}' references unknown outbound '{}'",
                    parts[1]
                )));
            }
        }
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "GEOSITE" | "GEOIP" => {
            if parts.len() != 3 || parts[1].is_empty() {
                return Err(PulseError::Config(format!("invalid rule syntax: '{line}'")));
            }
            if !valid_targets.contains(parts[2]) {
                return Err(PulseError::Config(format!(
                    "routing rule '{line}' references unknown outbound '{}'",
                    parts[2]
                )));
            }
        }
        "IP-CIDR" | "IP-CIDR6" => {
            if parts.len() != 3 {
                return Err(PulseError::Config(format!(
                    "invalid IP-CIDR rule syntax: '{line}'"
                )));
            }
            parts[1]
                .parse::<ipnet::IpNet>()
                .map_err(|_| PulseError::Config(format!("invalid CIDR in rule: '{line}'")))?;
            if !valid_targets.contains(parts[2]) {
                return Err(PulseError::Config(format!(
                    "routing rule '{line}' references unknown outbound '{}'",
                    parts[2]
                )));
            }
        }
        other => {
            return Err(PulseError::Config(format!(
                "unknown rule type '{other}' in '{line}'"
            )));
        }
    }
    Ok(())
}

impl ServerConfig {
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::from_toml_str(&content)
    }

    pub fn from_toml_str(s: &str) -> Result<Self> {
        let cfg: Self =
            toml::from_str(s).map_err(|e| PulseError::Config(format!("TOML parse error: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        Psk::from_base64(&self.server.psk)?;
        if !matches!(self.server.icmp_outbound.as_str(), "direct" | "drop") {
            return Err(PulseError::Config(format!(
                "invalid server.icmp_outbound '{}'",
                self.server.icmp_outbound
            )));
        }
        if !self.server.native.enable && !self.server.ws.enable {
            return Err(PulseError::Config(
                "at least one of server.native or server.ws must be enabled".into(),
            ));
        }
        if self.server.ws.enable && !self.server.ws.path.starts_with('/') {
            return Err(PulseError::Config(
                "server.ws.path must start with '/'".into(),
            ));
        }
        if self.server.ws.enable && self.server.ws.tls_enable {
            if self.server.ws.tls_cert.is_empty() || self.server.ws.tls_key.is_empty() {
                return Err(PulseError::Config(
                    "server.ws.tls_enable requires tls_cert and tls_key".into(),
                ));
            }
        }
        if !matches!(self.upstream.kind.as_str(), "direct" | "socks5") {
            return Err(PulseError::Config(format!(
                "invalid upstream.type '{}'",
                self.upstream.kind
            )));
        }
        if self.upstream.kind == "socks5"
            && (self.upstream.socks5.server.is_empty() || self.upstream.socks5.port == 0)
        {
            return Err(PulseError::Config(
                "upstream.socks5 requires server and port".into(),
            ));
        }
        Ok(())
    }
}

// Defaults
fn default_true() -> bool {
    true
}
fn default_log_level() -> String {
    "info".into()
}
fn default_control_listen() -> String {
    "127.0.0.1:9090".into()
}
fn default_fwmark() -> u32 {
    256
}
fn default_mixed_listen() -> String {
    "0.0.0.0:7890".into()
}
fn default_tproxy_listen() -> String {
    "0.0.0.0:7891".into()
}
fn default_tun_name() -> String {
    "utun100".into()
}
fn default_tun_mtu() -> u16 {
    1360
}
fn default_tun_inet4() -> String {
    "198.18.0.1/16".into()
}
fn default_tun_inet6() -> String {
    "fdfe:dcba:9876::1/64".into()
}
fn default_bypass_subnets() -> Vec<String> {
    vec![
        "192.168.0.0/16".into(),
        "10.0.0.0/8".into(),
        "172.16.0.0/12".into(),
    ]
}
fn default_icmp_echo() -> String {
    "proxy".into()
}
fn default_dns_hijack() -> Vec<String> {
    vec!["any:53".into()]
}
fn default_dns_listen() -> String {
    "198.18.0.2:53".into()
}
fn default_dns_mode() -> String {
    "fake-ip".into()
}
fn default_fake_ip_range() -> String {
    "198.18.0.3-198.18.255.254".into()
}
fn default_upstream_direct() -> Vec<String> {
    vec!["223.5.5.5:53".into(), "119.29.29.29:53".into()]
}
fn default_upstream_proxy() -> Vec<String> {
    vec!["https://1.1.1.1/dns-query".into(), "8.8.8.8:53".into()]
}
fn default_udp_disabled_action() -> String {
    "drop".into()
}
fn default_udp_nat_timeout() -> u64 {
    90
}
fn default_uot_queue_packets() -> usize {
    32
}
fn default_uot_max_backlog() -> usize {
    32_768
}
fn default_uot_sndbuf() -> usize {
    49_152
}
fn default_uot_notsent_lowat() -> usize {
    16_384
}
fn default_uot_keepalive_interval() -> u64 {
    30
}
fn default_uot_keepalive_timeout() -> u64 {
    10
}
fn default_uot_write_timeout() -> u64 {
    5
}
fn default_uot_idle_close() -> u64 {
    300
}
fn default_health_check_interval() -> u64 {
    15
}
fn default_icmp_fallback_action() -> String {
    "fake_reply".into()
}
fn default_outbound_direct() -> String {
    "DIRECT".into()
}
fn default_outbound_direct_lower() -> String {
    "direct".into()
}
fn default_max_udp_mappings() -> usize {
    512
}
fn default_icmp_outbound() -> String {
    "direct".into()
}
fn default_server_native_listen() -> String {
    "0.0.0.0:4433".into()
}
fn default_server_ws_listen() -> String {
    "127.0.0.1:8443".into()
}
fn default_server_ws_path() -> String {
    "/ws/pulse".into()
}
fn default_server_uot_keepalive_timeout() -> u64 {
    75
}
fn default_loopback() -> String {
    "127.0.0.1".into()
}
fn default_socks5_port() -> u16 {
    1080
}
