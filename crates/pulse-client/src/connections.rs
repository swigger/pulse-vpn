use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub id: u64,
    pub proto: String,
    pub inbound: String,
    pub src: String,
    pub dst: String,
    pub outbound: String,
    pub rule: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub created_at: u64,
}

pub struct ConnectionEntry {
    pub id: u64,
    pub proto: String,
    pub inbound: String,
    pub src: String,
    pub dst: String,
    pub outbound: String,
    pub rule: String,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub created_at: u64,
    pub cancel: Arc<Notify>,
}

impl ConnectionEntry {
    pub fn snapshot(&self) -> ConnectionInfo {
        ConnectionInfo {
            id: self.id,
            proto: self.proto.clone(),
            inbound: self.inbound.clone(),
            src: self.src.clone(),
            dst: self.dst.clone(),
            outbound: self.outbound.clone(),
            rule: self.rule.clone(),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            created_at: self.created_at,
        }
    }
}

#[derive(Default)]
pub struct ConnectionTracker {
    next_id: AtomicU64,
    conns: RwLock<HashMap<u64, Arc<ConnectionEntry>>>,
}

impl ConnectionTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &self,
        proto: &str,
        inbound: &str,
        src: String,
        dst: String,
        outbound: String,
        rule: String,
    ) -> Arc<ConnectionEntry> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = Arc::new(ConnectionEntry {
            id,
            proto: proto.to_string(),
            inbound: inbound.to_string(),
            src,
            dst,
            outbound,
            rule,
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            created_at: now,
            cancel: Arc::new(Notify::new()),
        });
        self.conns.write().insert(id, entry.clone());
        entry
    }

    pub fn unregister(&self, id: u64) {
        self.conns.write().remove(&id);
    }

    pub fn list(&self) -> Vec<ConnectionInfo> {
        let map = self.conns.read();
        let mut items: Vec<ConnectionInfo> = map.values().map(|e| e.snapshot()).collect();
        items.sort_by_key(|c| c.id);
        items
    }

    pub fn close_by_id(&self, id: u64) -> bool {
        if let Some(entry) = self.conns.write().remove(&id) {
            entry.cancel.notify_waiters();
            true
        } else {
            false
        }
    }
}
