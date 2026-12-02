use thiserror::Error;

#[derive(Debug, Error)]
pub enum PulseError {
    #[error("invalid PSK: {0}")]
    InvalidPsk(String),
    #[error("unsupported cipher: {0}")]
    UnsupportedCipher(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("nonce exhausted")]
    NonceExhausted,
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("replay detected: {0}")]
    Replay(String),
    #[error("timestamp out of range (skew {0}s)")]
    TimestampSkew(i64),
    #[error("header too large: {0}")]
    HeaderTooLarge(usize),
    #[error("payload too large: {0}")]
    PayloadTooLarge(usize),
    #[error("invalid config: {0}")]
    Config(String),
    #[error("socks5 error: {0}")]
    Socks5(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, PulseError>;
