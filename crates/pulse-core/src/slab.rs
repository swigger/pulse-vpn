use std::sync::Arc;

use parking_lot::Mutex;

/// Fixed slab buffer geometry per design.md §8:
/// - Total capacity: 2048B
/// - Headroom: 64B (fits Pulse native UDP header, UoT frame header, or SOCKS5 UDP header in-place)
/// - Tailroom: 16B (fits AEAD 16-byte tag in-place)
pub const SLAB_CAPACITY: usize = 2048;
pub const SLAB_HEADROOM: usize = 64;
pub const SLAB_TAILROOM: usize = 16;
pub const SLAB_MAX_PAYLOAD: usize = SLAB_CAPACITY - SLAB_HEADROOM - SLAB_TAILROOM;

/// Lightweight pre-allocated slab pool returning fixed 2048-byte packet buffers.
#[derive(Clone)]
pub struct SlabPool {
    free: Arc<Mutex<Vec<Box<[u8; SLAB_CAPACITY]>>>>,
    max_pooled: usize,
}

impl SlabPool {
    pub fn new(initial: usize, max_pooled: usize) -> Self {
        let mut free = Vec::with_capacity(initial.min(max_pooled));
        for _ in 0..initial.min(max_pooled) {
            free.push(Box::new([0u8; SLAB_CAPACITY]));
        }
        Self {
            free: Arc::new(Mutex::new(free)),
            max_pooled,
        }
    }

    pub fn alloc(&self) -> SlabBuf {
        let buf = self
            .free
            .lock()
            .pop()
            .unwrap_or_else(|| Box::new([0u8; SLAB_CAPACITY]));
        SlabBuf {
            data: Some(buf),
            start: SLAB_HEADROOM,
            end: SLAB_HEADROOM,
            pool: Some(self.clone()),
        }
    }

    pub fn pooled_count(&self) -> usize {
        self.free.lock().len()
    }

    fn recycle(&self, buf: Box<[u8; SLAB_CAPACITY]>) {
        let mut g = self.free.lock();
        if g.len() < self.max_pooled {
            g.push(buf);
        }
    }
}

impl Default for SlabPool {
    fn default() -> Self {
        Self::new(128, 1024)
    }
}

/// Fixed 2048B packet buffer with adjustable head/tail cursors for zero-copy in-place framing & AEAD.
pub struct SlabBuf {
    data: Option<Box<[u8; SLAB_CAPACITY]>>,
    start: usize,
    end: usize,
    pool: Option<SlabPool>,
}

impl SlabBuf {
    pub fn new_standalone() -> Self {
        Self {
            data: Some(Box::new([0u8; SLAB_CAPACITY])),
            start: SLAB_HEADROOM,
            end: SLAB_HEADROOM,
            pool: None,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    #[inline]
    pub fn headroom(&self) -> usize {
        self.start
    }

    #[inline]
    pub fn tailroom(&self) -> usize {
        SLAB_CAPACITY - self.end
    }

    /// Writable payload region starting at `start` up to `SLAB_CAPACITY - SLAB_TAILROOM`.
    #[inline]
    pub fn payload_recv_mut(&mut self) -> &mut [u8] {
        self.start = SLAB_HEADROOM;
        self.end = SLAB_HEADROOM;
        let max_end = SLAB_CAPACITY - SLAB_TAILROOM;
        &mut self.data.as_mut().unwrap()[SLAB_HEADROOM..max_end]
    }

    /// Writable full raw buffer starting at offset 0 (for receiving framed wire packets).
    #[inline]
    pub fn raw_recv_mut(&mut self) -> &mut [u8] {
        self.start = 0;
        self.end = 0;
        &mut self.data.as_mut().unwrap()[..]
    }

    #[inline]
    pub fn set_len_from_start(&mut self, len: usize) {
        assert!(self.start + len <= SLAB_CAPACITY);
        self.end = self.start + len;
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.data.as_ref().unwrap()[self.start..self.end]
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data.as_mut().unwrap()[self.start..self.end]
    }

    /// Prepend `bytes` into headroom with zero allocation or payload memmove.
    pub fn prepend(&mut self, bytes: &[u8]) -> Result<(), &'static str> {
        if bytes.len() > self.start {
            return Err("insufficient slab headroom");
        }
        self.start -= bytes.len();
        self.data.as_mut().unwrap()[self.start..self.start + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    /// Append `bytes` into tailroom (e.g. 16-byte AEAD tag).
    pub fn append(&mut self, bytes: &[u8]) -> Result<(), &'static str> {
        if bytes.len() > self.tailroom() {
            return Err("insufficient slab tailroom");
        }
        let dst = &mut self.data.as_mut().unwrap()[self.end..self.end + bytes.len()];
        dst.copy_from_slice(bytes);
        self.end += bytes.len();
        Ok(())
    }

    /// Advance start cursor to strip a header in-place.
    pub fn strip_prefix(&mut self, n: usize) -> Result<(), &'static str> {
        if n > self.len() {
            return Err("strip exceeds buffer length");
        }
        self.start += n;
        Ok(())
    }

    /// Shrink end cursor to strip a trailer (e.g., AEAD tag after in-place open).
    pub fn truncate_tail(&mut self, n: usize) -> Result<(), &'static str> {
        if n > self.len() {
            return Err("truncate exceeds buffer length");
        }
        self.end -= n;
        Ok(())
    }

    /// Write payload into default headroom offset.
    pub fn write_payload(&mut self, payload: &[u8]) -> Result<(), &'static str> {
        if payload.len() > SLAB_MAX_PAYLOAD {
            return Err("payload exceeds slab max");
        }
        self.start = SLAB_HEADROOM;
        self.end = SLAB_HEADROOM + payload.len();
        self.data.as_mut().unwrap()[self.start..self.end].copy_from_slice(payload);
        Ok(())
    }
}

impl Drop for SlabBuf {
    fn drop(&mut self) {
        if let (Some(pool), Some(buf)) = (self.pool.take(), self.data.take()) {
            pool.recycle(buf);
        }
    }
}
