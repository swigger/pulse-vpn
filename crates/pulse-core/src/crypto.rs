use base64::Engine;
use rand::RngCore;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{self, KeyType};
use serde::{Deserialize, Serialize};

use crate::error::{PulseError, Result};

pub const AEAD_TAG_LEN: usize = 16;
pub const SALT_LEN: usize = 16;
pub const PSK_LEN: usize = 32;

pub const INFO_TCP_C2S: &[u8] = b"pulse-tcp-c2s";
pub const INFO_TCP_S2C: &[u8] = b"pulse-tcp-s2c";
pub const INFO_UDP: &[u8] = b"pulse-udp";

pub const DIR_C2S: u8 = 0x00;
pub const DIR_S2C: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CipherKind {
    #[default]
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[serde(rename = "chacha20-poly1305")]
    ChaCha20Poly1305,
}

impl CipherKind {
    pub fn key_len(self) -> usize {
        match self {
            CipherKind::Aes128Gcm => 16,
            CipherKind::ChaCha20Poly1305 => 32,
        }
    }

    pub fn algorithm(self) -> &'static aead::Algorithm {
        match self {
            CipherKind::Aes128Gcm => &aead::AES_128_GCM,
            CipherKind::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        }
    }

    pub fn from_str_name(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => Err(PulseError::UnsupportedCipher(other.to_string())),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            CipherKind::Aes128Gcm => "aes-128-gcm",
            CipherKind::ChaCha20Poly1305 => "chacha20-poly1305",
        }
    }
}

#[derive(Clone)]
pub struct Psk([u8; PSK_LEN]);

impl Psk {
    pub fn from_bytes(bytes: [u8; PSK_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_base64(s: &str) -> Result<Self> {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(s.trim())
            .map_err(|e| PulseError::InvalidPsk(format!("base64 decode failed: {e}")))?;
        if decoded.len() != PSK_LEN {
            return Err(PulseError::InvalidPsk(format!(
                "expected {PSK_LEN} bytes, got {}",
                decoded.len()
            )));
        }
        let mut arr = [0u8; PSK_LEN];
        arr.copy_from_slice(&decoded);
        Ok(Self(arr))
    }

    pub fn to_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.0)
    }

    pub fn generate() -> Self {
        let mut arr = [0u8; PSK_LEN];
        rand::thread_rng().fill_bytes(&mut arr);
        Self(arr)
    }

    pub fn as_bytes(&self) -> &[u8; PSK_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for Psk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Psk([REDACTED])")
    }
}

struct ExactLen(usize);

impl KeyType for ExactLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Derive raw key material using HKDF-SHA256(ikm=PSK, salt=salt, info=info).
pub fn hkdf_sha256(psk: &Psk, salt: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>> {
    let salt_obj = hkdf::Salt::new(hkdf::HKDF_SHA256, salt);
    let prk = salt_obj.extract(psk.as_bytes());
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, ExactLen(out_len))
        .map_err(|_| PulseError::Crypto("hkdf expand failed".into()))?;
    let mut key = vec![0u8; out_len];
    okm.fill(&mut key)
        .map_err(|_| PulseError::Crypto("hkdf fill failed".into()))?;
    Ok(key)
}

pub fn derive_aead_key(psk: &Psk, cipher: CipherKind, salt: &[u8], info: &[u8]) -> Result<LessSafeKey> {
    let raw = hkdf_sha256(psk, salt, info, cipher.key_len())?;
    let unbound = UnboundKey::new(cipher.algorithm(), &raw)
        .map_err(|_| PulseError::Crypto("invalid unbound key".into()))?;
    Ok(LessSafeKey::new(unbound))
}

pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    salt
}

pub fn random_session_id() -> u64 {
    rand::thread_rng().next_u64()
}

/// Stream AEAD cipher with monotonically increasing 64-bit big-endian counter.
/// Nonce layout: [0x00000000 (4B) | Counter (8B, BE)].
pub struct StreamCipher {
    key: LessSafeKey,
    counter: u64,
    exhausted: bool,
}

impl StreamCipher {
    pub fn new_c2s(psk: &Psk, cipher: CipherKind, client_salt: &[u8; SALT_LEN]) -> Result<Self> {
        let key = derive_aead_key(psk, cipher, client_salt, INFO_TCP_C2S)?;
        Ok(Self {
            key,
            counter: 0,
            exhausted: false,
        })
    }

    pub fn new_s2c(
        psk: &Psk,
        cipher: CipherKind,
        client_salt: &[u8; SALT_LEN],
        server_salt: &[u8; SALT_LEN],
    ) -> Result<Self> {
        let mut combined = [0u8; SALT_LEN * 2];
        combined[..SALT_LEN].copy_from_slice(client_salt);
        combined[SALT_LEN..].copy_from_slice(server_salt);
        let key = derive_aead_key(psk, cipher, &combined, INFO_TCP_S2C)?;
        Ok(Self {
            key,
            counter: 0,
            exhausted: false,
        })
    }

    fn next_nonce(&mut self) -> Result<Nonce> {
        if self.exhausted {
            return Err(PulseError::NonceExhausted);
        }
        let c = self.counter;
        if c == u64::MAX {
            self.exhausted = true;
        } else {
            self.counter += 1;
        }
        let mut n = [0u8; 12];
        n[4..12].copy_from_slice(&c.to_be_bytes());
        Ok(Nonce::assume_unique_for_key(n))
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Seal plaintext in place; `buf` holds plaintext and must have capacity for +16B tag,
    /// or pass exact slice + separate tag buffer.
    pub fn seal_in_place_separate_tag(&mut self, in_out: &mut [u8]) -> Result<[u8; AEAD_TAG_LEN]> {
        let nonce = self.next_nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::empty(), in_out)
            .map_err(|_| PulseError::Crypto("aead seal failed".into()))?;
        let mut out = [0u8; AEAD_TAG_LEN];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    pub fn seal_to_vec(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
        buf.extend_from_slice(plaintext);
        let tag = self.seal_in_place_separate_tag(&mut buf)?;
        buf.extend_from_slice(&tag);
        Ok(buf)
    }

    /// Open ciphertext+tag in place; returns the plaintext slice inside `in_out`.
    pub fn open_in_place<'a>(&mut self, in_out: &'a mut [u8]) -> Result<&'a mut [u8]> {
        if in_out.len() < AEAD_TAG_LEN {
            return Err(PulseError::Crypto("ciphertext shorter than tag".into()));
        }
        let nonce = self.next_nonce()?;
        self.key
            .open_in_place(nonce, Aad::empty(), in_out)
            .map_err(|_| PulseError::Crypto("aead open failed".into()))
    }
}

/// Single-port UDP AEAD cipher keyed by SessionID.
/// SessionKey = HKDF-SHA256(PSK, SessionID_BE_8B, "pulse-udp").
/// Nonce = [Dir(1B) | 0x000000(3B) | PacketID(8B, BE)].
/// AAD = [SessionID(8B, BE) | PacketID(8B, BE)].
pub struct UdpCipher {
    key: LessSafeKey,
    session_id: u64,
}

impl UdpCipher {
    pub fn new(psk: &Psk, cipher: CipherKind, session_id: u64) -> Result<Self> {
        let salt = session_id.to_be_bytes();
        let key = derive_aead_key(psk, cipher, &salt, INFO_UDP)?;
        Ok(Self { key, session_id })
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    fn build_nonce(dir: u8, packet_id: u64) -> Nonce {
        let mut n = [0u8; 12];
        n[0] = dir;
        n[4..12].copy_from_slice(&packet_id.to_be_bytes());
        Nonce::assume_unique_for_key(n)
    }

    fn build_aad(&self, packet_id: u64) -> [u8; 16] {
        let mut aad = [0u8; 16];
        aad[0..8].copy_from_slice(&self.session_id.to_be_bytes());
        aad[8..16].copy_from_slice(&packet_id.to_be_bytes());
        aad
    }

    pub fn seal_in_place_separate_tag(
        &self,
        dir: u8,
        packet_id: u64,
        in_out: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN]> {
        let nonce = Self::build_nonce(dir, packet_id);
        let aad = self.build_aad(packet_id);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&aad), in_out)
            .map_err(|_| PulseError::Crypto("udp aead seal failed".into()))?;
        let mut out = [0u8; AEAD_TAG_LEN];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    pub fn open_in_place<'a>(
        &self,
        dir: u8,
        packet_id: u64,
        in_out: &'a mut [u8],
    ) -> Result<&'a mut [u8]> {
        if in_out.len() < AEAD_TAG_LEN {
            return Err(PulseError::Crypto("udp ciphertext shorter than tag".into()));
        }
        let nonce = Self::build_nonce(dir, packet_id);
        let aad = self.build_aad(packet_id);
        self.key
            .open_in_place(nonce, Aad::from(&aad), in_out)
            .map_err(|_| PulseError::Crypto("udp aead open failed".into()))
    }
}
