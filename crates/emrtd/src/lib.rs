//! ICAO Doc 9303 eMRTD chip access: BAC, PACE (DH and ECDH generic mapping), secure messaging, Chip and
//! Active Authentication, and reading and parsing the elementary files. Next to it, the IAS
//! application of the Italian CIE: reading the NIS.
//!
//! Platform-free by construction: the NFC radio is reached through [`ApduTransport`], which the
//! host (Kotlin `IsoDep`, Swift `NFCISO7816Tag`, or a recorded-APDU fixture in tests) implements.
//! Randomness is injected through [`Entropy`] so the ICAO worked examples replay byte for byte.

pub mod access_key;
pub mod active_auth;
pub mod agreement;
pub mod bac;
pub mod chip_auth;
pub mod cie;
pub mod crypto;
pub mod dh;
pub mod document;
pub mod ec;
pub mod error;
pub mod ias;
pub mod lds;
pub mod nis;
pub mod pace;
pub mod reader;
pub mod security_info;
pub mod sm;
pub mod tlv;
pub mod transport;
#[cfg(feature = "verify")]
pub mod verify;
mod weierstrass;

pub use agreement::KeyAgreement;
pub use dh::DhGroup;
pub use ec::Curve;
pub use error::EmrtdError;
pub use transport::{ApduTransport, Entropy, OsEntropy};
