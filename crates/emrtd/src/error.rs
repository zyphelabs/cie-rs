use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EmrtdError {
    #[error("transport failure: {0}")]
    Transport(String),
    #[error("chip returned status word {0:04X}")]
    StatusWord(u16),
    #[error("malformed response: {0}")]
    Malformed(&'static str),
    #[error("secure messaging checksum mismatch")]
    SmChecksum,
    #[error("chip failed mutual authentication")]
    MutualAuthentication,
    #[error("unsupported protocol or domain parameters: {0}")]
    Unsupported(&'static str),
    #[error("invalid elliptic curve point or scalar")]
    InvalidPoint,
    #[error("MRZ does not carry a usable access key")]
    InvalidAccessKey,
    #[error("entropy source failure")]
    Entropy,
}
