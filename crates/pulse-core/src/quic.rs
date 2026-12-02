use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use lru::LruCache;
use parking_lot::Mutex;

use crate::protocol::TargetAddr;

pub const DEFAULT_QUIC_CACHE_CAPACITY: usize = 1024;
pub const DEFAULT_QUIC_CACHE_TTL: Duration = Duration::from_secs(30);

const QUIC_VER_V1: u32 = 0x0000_0001;
const QUIC_VER_V2: u32 = 0x6b33_43cf;
const QUIC_VER_Q050: u32 = 0x5130_3530; // "Q050"
const QUIC_VER_Q046: u32 = 0x5130_3436; // "Q046"
const QUIC_VER_Q043: u32 = 0x5130_3433; // "Q043"

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct QuicFlowKey {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst: TargetAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicMatchReason {
    IetfInitial,
    IetfHandshakeOrZeroRtt,
    LegacyGquic,
    NegativeFlowCache,
    UdpPort443,
}

/// Read an RFC 9000 variable-length integer starting at `offset`.
/// Returns `(value, next_offset)`.
fn read_quic_varint(b: &[u8], offset: usize) -> Option<(u64, usize)> {
    if offset >= b.len() {
        return None;
    }
    let first = b[offset];
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if offset + len > b.len() {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for i in 1..len {
        val = (val << 8) | (b[offset + i] as u64);
    }
    Some((val, offset + len))
}

/// Pure, O(1), zero-allocation QUIC datagram classifier (design.md §5.4.3).
pub fn inspect_quic_payload(payload: &[u8]) -> Option<QuicMatchReason> {
    if payload.len() < 13 {
        return None;
    }

    let b0 = payload[0];

    // Rule A & Rule B (Q046): Long Header (Header Form = 1; intentionally does NOT require
    // Fixed Bit 0x40 to remain compatible with RFC 9287 grease_quic_bit).
    if (b0 & 0x80) == 0x80 {
        let ver = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);

        // Rule B: Legacy gQUIC Q046
        if ver == QUIC_VER_Q046 {
            if payload.len() >= 1200 {
                return Some(QuicMatchReason::LegacyGquic);
            }
            return None;
        }

        // Rule A: IETF QUIC v1 / v2 / Drafts (0xff000000..=0xff0000ff) / Google Q050
        let is_v2 = ver == QUIC_VER_V2;
        let is_v1_like =
            ver == QUIC_VER_V1 || ver == QUIC_VER_Q050 || (ver & 0xffff_ff00) == 0xff00_0000;

        if is_v1_like || is_v2 {
            let pkt_type = b0 & 0x30;
            let is_initial = if is_v2 {
                pkt_type == 0x10
            } else {
                pkt_type == 0x00
            };
            let is_zero_rtt_or_hs = if is_v2 {
                pkt_type == 0x20 || pkt_type == 0x30
            } else {
                pkt_type == 0x10 || pkt_type == 0x20
            };

            if !is_initial && !is_zero_rtt_or_hs {
                return None;
            }

            // RFC 9000 §14.1: Initial packets must be padded to at least 1200 bytes.
            if is_initial && payload.len() < 1200 {
                return None;
            }

            // Validate DCID Len (<= 20) & SCID Len (<= 20)
            let dcid_len = payload[5] as usize;
            if dcid_len > 20 {
                return None;
            }
            let scid_len_pos = 6 + dcid_len;
            if scid_len_pos >= payload.len() {
                return None;
            }
            let scid_len = payload[scid_len_pos] as usize;
            if scid_len > 20 {
                return None;
            }
            let mut pos = scid_len_pos + 1 + scid_len;
            if pos >= payload.len() {
                return None;
            }

            if is_initial {
                // TokenLen + Token + PayloadLen (VarInt)
                let (token_len, next) = read_quic_varint(payload, pos)?;
                let token_len_usize = usize::try_from(token_len).ok()?;
                pos = next.checked_add(token_len_usize)?;
                if pos >= payload.len() {
                    return None;
                }
                let (quic_payload_len, header_end) = read_quic_varint(payload, pos)?;
                let quic_payload_usize = usize::try_from(quic_payload_len).ok()?;
                if quic_payload_usize == 0 || header_end.checked_add(quic_payload_usize)? > payload.len() {
                    return None;
                }
                return Some(QuicMatchReason::IetfInitial);
            } else {
                // 0-RTT / Handshake: PayloadLen (VarInt) immediately follows SCID
                let (quic_payload_len, header_end) = read_quic_varint(payload, pos)?;
                let quic_payload_usize = usize::try_from(quic_payload_len).ok()?;
                if quic_payload_usize == 0 || header_end.checked_add(quic_payload_usize)? > payload.len() {
                    return None;
                }
                return Some(QuicMatchReason::IetfHandshakeOrZeroRtt);
            }
        }
    }

    // Rule B: Legacy gQUIC Q043: len >= 1200, (b[0] & 0x09) == 0x09 (Version Flag + 8B CID) && b[9..13] == "Q043"
    if payload.len() >= 1200 && (b0 & 0x09) == 0x09 {
        let ver = u32::from_be_bytes([payload[9], payload[10], payload[11], payload[12]]);
        if ver == QUIC_VER_Q043 {
            return Some(QuicMatchReason::LegacyGquic);
        }
    }

    None
}

/// Stateful QUIC detector combining Rule A, Rule B, Rule C (LRU negative flow cache),
/// and optional aggressive `drop_udp_443`.
pub struct QuicDetector {
    drop_quic: bool,
    drop_udp_443: bool,
    ttl: Duration,
    cache: Mutex<LruCache<QuicFlowKey, Instant>>,
}

impl QuicDetector {
    pub fn new(drop_quic: bool, drop_udp_443: bool) -> Self {
        Self::with_params(
            drop_quic,
            drop_udp_443,
            DEFAULT_QUIC_CACHE_CAPACITY,
            DEFAULT_QUIC_CACHE_TTL,
        )
    }

    pub fn with_params(
        drop_quic: bool,
        drop_udp_443: bool,
        capacity: usize,
        ttl: Duration,
    ) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).unwrap();
        Self {
            drop_quic,
            drop_udp_443,
            ttl,
            cache: Mutex::new(LruCache::new(cap)),
        }
    }

    /// Returns `Some(reason)` if this UDP datagram should be silently dropped as QUIC.
    pub fn should_drop(
        &self,
        src_ip: IpAddr,
        src_port: u16,
        dst: &TargetAddr,
        payload: &[u8],
    ) -> Option<QuicMatchReason> {
        if self.drop_udp_443 && dst.port() == 443 {
            return Some(QuicMatchReason::UdpPort443);
        }
        if !self.drop_quic {
            return None;
        }

        let key = QuicFlowKey {
            src_ip,
            src_port,
            dst: dst.clone(),
        };

        // Rule C: Negative Flow Cache hit?
        {
            let mut cache = self.cache.lock();
            if let Some(&ts) = cache.get(&key) {
                if ts.elapsed() <= self.ttl {
                    return Some(QuicMatchReason::NegativeFlowCache);
                } else {
                    cache.pop(&key);
                }
            }
        }

        // Rule A / B inspection
        if let Some(reason) = inspect_quic_payload(payload) {
            self.cache.lock().put(key, Instant::now());
            return Some(reason);
        }

        None
    }
}
