use std::net::IpAddr;

use ipnet::IpNet;
use pulse_core::config::RoutingConfig;

/// Target metadata for zero-lookup strict-type L7 routing (design.md §5.3).
#[derive(Debug, Clone)]
pub enum RouteTarget<'a> {
    Domain(&'a str),
    Ip(IpAddr),
}

#[derive(Debug, Clone)]
pub struct RouteDecision {
    pub outbound: String,
    pub matched_rule: String,
}

#[derive(Debug, Clone)]
enum Rule {
    Domain(String, String),
    DomainSuffix(String, String),
    DomainKeyword(String, String),
    Geosite(String, String),
    IpCidr(IpNet, String),
    Geoip(String, String),
    Match(String),
}

/// Zero-lookup L7 router: NEVER invokes DNS or PTR lookups during matching.
/// - `RouteTarget::Domain` skips all IP-CIDR / GEOIP rules.
/// - `RouteTarget::Ip` skips all DOMAIN / GEOSITE rules.
#[derive(Debug, Clone)]
pub struct Router {
    rules: Vec<(Rule, String)>,
    default_outbound: String,
}

impl Router {
    pub fn from_config(cfg: &RoutingConfig) -> Self {
        let mut rules = Vec::with_capacity(cfg.rules.len());
        for raw in &cfg.rules {
            if let Some(parsed) = parse_rule(raw) {
                rules.push((parsed, raw.clone()));
            }
        }
        Self {
            rules,
            default_outbound: cfg.default_outbound.clone(),
        }
    }

    pub fn default_outbound(&self) -> &str {
        &self.default_outbound
    }

    pub fn match_target(&self, target: RouteTarget<'_>) -> RouteDecision {
        for (rule, raw) in &self.rules {
            match (&target, rule) {
                (RouteTarget::Domain(domain), Rule::Domain(pat, out)) => {
                    if domain.eq_ignore_ascii_case(pat) {
                        return RouteDecision {
                            outbound: out.clone(),
                            matched_rule: raw.clone(),
                        };
                    }
                }
                (RouteTarget::Domain(domain), Rule::DomainSuffix(suffix, out)) => {
                    if domain_matches_suffix(domain, suffix) {
                        return RouteDecision {
                            outbound: out.clone(),
                            matched_rule: raw.clone(),
                        };
                    }
                }
                (RouteTarget::Domain(domain), Rule::DomainKeyword(kw, out)) => {
                    if domain.to_ascii_lowercase().contains(kw) {
                        return RouteDecision {
                            outbound: out.clone(),
                            matched_rule: raw.clone(),
                        };
                    }
                }
                (RouteTarget::Domain(domain), Rule::Geosite(tag, out)) => {
                    if matches_geosite(domain, tag) {
                        return RouteDecision {
                            outbound: out.clone(),
                            matched_rule: raw.clone(),
                        };
                    }
                }
                // Strict type matching: Domain skips IP rules!
                (RouteTarget::Domain(_), Rule::IpCidr(_, _))
                | (RouteTarget::Domain(_), Rule::Geoip(_, _)) => continue,

                (RouteTarget::Ip(ip), Rule::IpCidr(net, out)) => {
                    if net.contains(ip) {
                        return RouteDecision {
                            outbound: out.clone(),
                            matched_rule: raw.clone(),
                        };
                    }
                }
                (RouteTarget::Ip(ip), Rule::Geoip(tag, out)) => {
                    if matches_geoip(*ip, tag) {
                        return RouteDecision {
                            outbound: out.clone(),
                            matched_rule: raw.clone(),
                        };
                    }
                }
                // Strict type matching: Pure IP skips Domain rules!
                (RouteTarget::Ip(_), Rule::Domain(_, _))
                | (RouteTarget::Ip(_), Rule::DomainSuffix(_, _))
                | (RouteTarget::Ip(_), Rule::DomainKeyword(_, _))
                | (RouteTarget::Ip(_), Rule::Geosite(_, _)) => continue,

                (_, Rule::Match(out)) => {
                    return RouteDecision {
                        outbound: out.clone(),
                        matched_rule: raw.clone(),
                    };
                }
            }
        }

        RouteDecision {
            outbound: self.default_outbound.clone(),
            matched_rule: "DEFAULT".into(),
        }
    }
}

fn parse_rule(line: &str) -> Option<Rule> {
    let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
    if parts.is_empty() {
        return None;
    }
    match parts[0].to_ascii_uppercase().as_str() {
        "DOMAIN" if parts.len() == 3 => {
            Some(Rule::Domain(parts[1].to_ascii_lowercase(), parts[2].into()))
        }
        "DOMAIN-SUFFIX" if parts.len() == 3 => Some(Rule::DomainSuffix(
            parts[1].trim_start_matches('.').to_ascii_lowercase(),
            parts[2].into(),
        )),
        "DOMAIN-KEYWORD" if parts.len() == 3 => Some(Rule::DomainKeyword(
            parts[1].to_ascii_lowercase(),
            parts[2].into(),
        )),
        "GEOSITE" if parts.len() == 3 => Some(Rule::Geosite(
            parts[1].to_ascii_uppercase(),
            parts[2].into(),
        )),
        "IP-CIDR" | "IP-CIDR6" if parts.len() == 3 => parts[1]
            .parse::<IpNet>()
            .ok()
            .map(|net| Rule::IpCidr(net, parts[2].into())),
        "GEOIP" if parts.len() == 3 => {
            Some(Rule::Geoip(parts[1].to_ascii_uppercase(), parts[2].into()))
        }
        "MATCH" if parts.len() == 2 => Some(Rule::Match(parts[1].into())),
        _ => None,
    }
}

pub fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    let s = suffix.trim_start_matches('.').to_ascii_lowercase();
    d == s || (d.len() > s.len() && d.ends_with(&s) && d.as_bytes()[d.len() - s.len() - 1] == b'.')
}

pub fn wildcard_matches(pattern: &str, domain: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    wildcard_match_bytes(p.as_bytes(), d.as_bytes())
}

fn wildcard_match_bytes(p: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si) = (0, 0);
    let (mut star_p, mut star_s) = (None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_s = si;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_s += 1;
            si = star_s;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Built-in compact GEOSITE matcher for common CN / PRIVATE sets (router-friendly zero-MB footprint).
fn matches_geosite(domain: &str, tag: &str) -> bool {
    match tag {
        "CN" => {
            const CN_SUFFIXES: &[&str] = &[
                "cn",
                "baidu.com",
                "qq.com",
                "weixin.com",
                "taobao.com",
                "tmall.com",
                "aliyun.com",
                "alicdn.com",
                "alipay.com",
                "jd.com",
                "163.com",
                "126.com",
                "sina.com.cn",
                "weibo.com",
                "bilibili.com",
                "zhihu.com",
                "douyin.com",
                "bytedance.com",
                "xiaomi.com",
                "huawei.com",
                "meituan.com",
                "pinduoduo.com",
            ];
            CN_SUFFIXES.iter().any(|s| domain_matches_suffix(domain, s))
        }
        "PRIVATE" => {
            const PRIV: &[&str] = &["localhost", "local", "lan", "internal", "home.arpa"];
            PRIV.iter().any(|s| domain_matches_suffix(domain, s))
        }
        _ => false,
    }
}

/// Built-in compact GEOIP matcher for PRIVATE and major CN IPv4 blocks.
fn matches_geoip(ip: IpAddr, tag: &str) -> bool {
    match tag {
        "PRIVATE" => match ip {
            IpAddr::V4(v4) => {
                v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
            }
            IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00 == 0xfc00),
        },
        "CN" => match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                // Major Chinese DNS/ISP ranges (Alibaba DNS 223.5.5.5, DNSPod 119.29.29.29, 114.114.114.114, etc.)
                matches!(
                    (o[0], o[1]),
                    (223, 5)
                        | (223, 6)
                        | (119, 28)
                        | (119, 29)
                        | (114, 114)
                        | (180, 76)
                        | (110, 242)
                        | (39, 156)
                )
            }
            IpAddr::V6(_) => false,
        },
        _ => false,
    }
}
