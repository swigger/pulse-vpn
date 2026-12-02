use std::collections::HashSet;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;

use crate::crypto::SALT_LEN;
use crate::error::{PulseError, Result};

/// Allowed clock skew in seconds (±30s per design.md §3).
pub const MAX_TIMESTAMP_SKEW_SECS: i64 = 30;

/// Rotation period for dual-buffer ClientSalt anti-replay set (60s per design.md §3).
pub const SALT_ROTATE_SECS: u64 = 60;

pub fn unix_timestamp_secs() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

pub fn unix_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn verify_timestamp(ts: u32) -> Result<()> {
    let now = unix_timestamp_secs() as i64;
    let diff = (now - ts as i64).abs();
    if diff > MAX_TIMESTAMP_SKEW_SECS {
        return Err(PulseError::TimestampSkew(now - ts as i64));
    }
    Ok(())
}

/// Dual-buffer rotating set recording seen 16-byte `ClientSalt`s over the last 60-120 seconds.
/// Shared across Native TCP and WebSocket inbounds on VPS server.
pub struct SaltReplayGuard {
    inner: Mutex<SaltGuardInner>,
}

struct SaltGuardInner {
    current: HashSet<[u8; SALT_LEN]>,
    previous: HashSet<[u8; SALT_LEN]>,
    last_rotate: Instant,
    max_entries_per_bucket: usize,
}

impl SaltReplayGuard {
    pub fn new() -> Self {
        Self::with_capacity(65_536)
    }

    pub fn with_capacity(max_entries_per_bucket: usize) -> Self {
        Self {
            inner: Mutex::new(SaltGuardInner {
                current: HashSet::with_capacity(1024),
                previous: HashSet::with_capacity(1024),
                last_rotate: Instant::now(),
                max_entries_per_bucket,
            }),
        }
    }

    /// Checks whether `salt` was already seen; if fresh, inserts it and returns `Ok(())`.
    pub fn check_and_insert(&self, salt: [u8; SALT_LEN]) -> Result<()> {
        let mut g = self.inner.lock();
        let now = Instant::now();
        if now.duration_since(g.last_rotate).as_secs() >= SALT_ROTATE_SECS {
            let elapsed_buckets = now.duration_since(g.last_rotate).as_secs() / SALT_ROTATE_SECS;
            if elapsed_buckets >= 2 {
                g.current.clear();
                g.previous.clear();
            } else {
                let old_cur = std::mem::take(&mut g.current);
                g.previous = old_cur;
            }
            g.last_rotate = now;
        }
        if g.current.contains(&salt) || g.previous.contains(&salt) {
            return Err(PulseError::Replay("duplicate ClientSalt".into()));
        }
        if g.current.len() >= g.max_entries_per_bucket {
            // Protect router/VPS memory under flood while rotating previous bucket.
            let old_cur = std::mem::take(&mut g.current);
            g.previous = old_cur;
            g.last_rotate = now;
        }
        g.current.insert(salt);
        Ok(())
    }
}

impl Default for SaltReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

/// 128-bit sliding window anti-replay filter for per-SessionID single-port UDP PacketIDs.
#[derive(Debug, Clone)]
pub struct UdpSlidingWindow {
    initialized: bool,
    max_id: u64,
    bitmap: u128,
}

impl UdpSlidingWindow {
    pub fn new() -> Self {
        Self {
            initialized: false,
            max_id: 0,
            bitmap: 0,
        }
    }

    /// Returns `true` if `packet_id` is accepted (fresh and within window), `false` if duplicate/expired.
    pub fn check_and_accept(&mut self, packet_id: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_id = packet_id;
            self.bitmap = 1u128;
            return true;
        }

        if packet_id > self.max_id {
            let shift = packet_id - self.max_id;
            if shift >= 128 {
                self.bitmap = 1u128;
            } else {
                self.bitmap = (self.bitmap << shift) | 1u128;
            }
            self.max_id = packet_id;
            true
        } else {
            let diff = self.max_id - packet_id;
            if diff >= 128 {
                return false;
            }
            let mask = 1u128 << diff;
            if (self.bitmap & mask) != 0 {
                return false;
            }
            self.bitmap |= mask;
            true
        }
    }
}

impl Default for UdpSlidingWindow {
    fn default() -> Self {
        Self::new()
    }
}
