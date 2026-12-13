//! PACE with generic mapping (ICAO 9303 part 11 §4.4), over ECDH on any standardized curve or
//! DH on any standardized group, with 3DES or AES.
//!
//! Chip Authentication Mapping runs the same exchange with its own protocol identifier (the chip
//! adds its encrypted proof to the last response, which this terminal does not use); Integrated
//! Mapping is not implemented.

use zeroize::Zeroizing;

use crate::access_key::AccessKey;
use crate::agreement::KeyAgreement;
use crate::crypto::{self, Cipher, KDF_ENC, KDF_MAC};
use crate::dh::DhGroup;
use crate::ec::Curve;
use crate::error::EmrtdError;
use crate::sm::SecureMessaging;
use crate::tlv;
use crate::transport::{ApduTransport, Entropy, exchange, expect_ok};

/// `id-PACE-ECDH-GM` (0.4.0.127.0.7.2.2.4.2); the final arc selects the symmetric suite.
pub(crate) const OID_PACE_ECDH_GM: [u8; 9] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02];
/// `id-PACE-DH-GM` (0.4.0.127.0.7.2.2.4.1).
pub(crate) const OID_PACE_DH_GM: [u8; 9] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x01];

/// The symmetric suite named by the last arc of a PACE object identifier.
pub fn cipher_for_oid_arc(arc: u8) -> Result<Cipher, EmrtdError> {
    match arc {
        1 => Ok(Cipher::TripleDes),
        2 => Ok(Cipher::Aes128),
        3 => Ok(Cipher::Aes192),
        4 => Ok(Cipher::Aes256),
        _ => Err(EmrtdError::Unsupported("PACE symmetric suite")),
    }
}

fn cipher_arc(cipher: Cipher) -> u8 {
    match cipher {
        Cipher::TripleDes => 1,
        Cipher::Aes128 => 2,
        Cipher::Aes192 => 3,
        Cipher::Aes256 => 4,
    }
}

/// One PACE configuration, as EF.CardAccess advertises it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaceProtocol {
    /// The protocol identifier, sent in `MSE:Set AT` and bound into the authentication tokens.
    pub oid: Vec<u8>,
    pub agreement: KeyAgreement,
    pub cipher: Cipher,
    /// Named in `MSE:Set AT` (tag `84`) when the chip offers more than one set of domain
    /// parameters; `None` leaves the choice implicit.
    pub parameter_id: Option<u8>,
}

impl PaceProtocol {
    pub fn ecdh_generic(curve: Curve, cipher: Cipher) -> Self {
        let mut oid = OID_PACE_ECDH_GM.to_vec();
        oid.push(cipher_arc(cipher));
        Self {
            oid,
            agreement: KeyAgreement::Ecdh(curve),
            cipher,
            parameter_id: None,
        }
    }

    pub fn dh_generic(group: DhGroup, cipher: Cipher) -> Self {
        let mut oid = OID_PACE_DH_GM.to_vec();
        oid.push(cipher_arc(cipher));
        Self {
            oid,
            agreement: KeyAgreement::Dh(group),
            cipher,
            parameter_id: None,
        }
    }

    /// Whether the mapping and key agreement steps exceed a short APDU: DH on a 2048-bit group
    /// sends and receives 256-byte values.
    pub fn needs_extended_length(&self) -> bool {
        // 7C L 8x L value: two tags and up to three length bytes each.
        self.agreement.public_len() + 8 > 0xFF
    }
}

/// PACE with ECDH generic mapping, for a chip known to use it.
pub fn authenticate<T, E>(
    transport: &mut T,
    entropy: &mut E,
    key: &AccessKey,
    curve: Curve,
    cipher: Cipher,
) -> Result<SecureMessaging, EmrtdError>
where
    T: ApduTransport + ?Sized,
    E: Entropy + ?Sized,
{
    run(
        transport,
        entropy,
        key,
        &PaceProtocol::ecdh_generic(curve, cipher),
        false,
    )
}

/// Runs PACE and returns the secure messaging session it establishes. `extended_length` says
/// whether the reader can send and receive extended-length APDUs, which DH on a 2048-bit group
/// needs.
pub fn run<T, E>(
    transport: &mut T,
    entropy: &mut E,
    key: &AccessKey,
    protocol: &PaceProtocol,
    extended_length: bool,
) -> Result<SecureMessaging, EmrtdError>
where
    T: ApduTransport + ?Sized,
    E: Entropy + ?Sized,
{
    let PaceProtocol {
        oid,
        agreement,
        cipher,
        parameter_id,
    } = protocol;
    let cipher = *cipher;
    let extended = protocol.needs_extended_length();
    if extended && !extended_length {
        return Err(EmrtdError::Unsupported(
            "the chip's PACE domain parameters need extended-length APDUs, which this reader cannot send",
        ));
    }

    // MSE:Set AT
    let mut template = tlv::encode(0x80, oid);
    template.extend(tlv::encode(0x83, &[key.pace_reference()]));
    if let Some(id) = parameter_id {
        template.extend(tlv::encode(0x84, &[*id]));
    }
    let mut command = vec![0x00, 0x22, 0xC1, 0xA4, template.len() as u8];
    command.extend(template);
    expect_ok(exchange(transport, &command)?.1)?;

    // 1. Encrypted nonce
    let z = general_authenticate(transport, 0x10, &[], 0x80, false)?;
    let s = Zeroizing::new(crypto::decrypt(
        cipher,
        &key.pace_key(cipher),
        &vec![0u8; cipher.block_size()],
        &z,
    )?);

    // 2. Map the nonce: Ĝ = s·G + H, or ĝ = g^s · h
    let map_key = agreement.random_private(entropy)?;
    let chip_map_public = general_authenticate(
        transport,
        0x10,
        &tlv::encode(0x81, &agreement.encode_public(&agreement.public(&map_key)?)),
        0x82,
        extended,
    )?;
    let mapped = agreement.map_generic(&s, &chip_map_public, &map_key)?;

    // 3. Key agreement on the mapped generator
    let agreement_key = agreement.random_private(entropy)?;
    let terminal_public = agreement.public_on(&mapped, &agreement_key)?;
    let chip_public = general_authenticate(
        transport,
        0x10,
        &tlv::encode(0x83, &agreement.encode_public(&terminal_public)),
        0x84,
        extended,
    )?;
    // Compared, and authenticated below, in the encoding that goes over the air: a DH value
    // in its fewest octets, whatever width the chip sent it in.
    let chip_public = agreement.encode_public(&chip_public);
    let terminal_public = agreement.encode_public(&terminal_public);
    if chip_public == terminal_public {
        return Err(EmrtdError::MutualAuthentication);
    }
    let secret = agreement.shared_secret(&chip_public, &agreement_key)?;

    let ks_enc = crypto::kdf(cipher, &secret, KDF_ENC);
    let ks_mac = crypto::kdf(cipher, &secret, KDF_MAC);

    // 4. Mutual authentication
    let tag = agreement.public_key_tag();
    let chip_token = general_authenticate(
        transport,
        0x00,
        &tlv::encode(
            0x85,
            &public_key_token(cipher, &ks_mac, oid, tag, &chip_public)?,
        ),
        0x86,
        false,
    )?;
    if chip_token != public_key_token(cipher, &ks_mac, oid, tag, &terminal_public)? {
        return Err(EmrtdError::MutualAuthentication);
    }

    Ok(SecureMessaging::new(
        cipher,
        ks_enc,
        ks_mac,
        vec![0u8; cipher.block_size()],
    ))
}

/// `T = MAC(KSmac, 7F49{06 oid, 86 public point})` (§4.4.3.4), for ECDH.
pub fn authentication_token(
    cipher: Cipher,
    ks_mac: &[u8],
    oid: &[u8],
    public: &[u8],
) -> Result<[u8; 8], EmrtdError> {
    public_key_token(cipher, ks_mac, oid, 0x86, public)
}

/// `T = MAC(KSmac, 7F49{06 oid, tag public key})`: the public key under `86` for a point, `84`
/// for a DH value.
pub fn public_key_token(
    cipher: Cipher,
    ks_mac: &[u8],
    oid: &[u8],
    tag: u8,
    public: &[u8],
) -> Result<[u8; 8], EmrtdError> {
    let mut body = tlv::encode(0x06, oid);
    body.extend(tlv::encode(tag, public));
    let mut input = vec![0x7F, 0x49];
    input.extend(tlv::encode_len(body.len()));
    input.extend(body);
    if cipher == Cipher::TripleDes {
        // The retail MAC pads; CMAC does not.
        input = crypto::pad(&input, cipher.block_size());
    }
    crypto::mac(cipher, ks_mac, &input)
}

/// One `GENERAL AUTHENTICATE` step: wraps `data` in `7C`, returns the value of `expect`.
/// `extended` sends it as an extended-length APDU, which also lets the answer exceed 256 bytes.
fn general_authenticate<T: ApduTransport + ?Sized>(
    transport: &mut T,
    cla: u8,
    data: &[u8],
    expect: u8,
    extended: bool,
) -> Result<Vec<u8>, EmrtdError> {
    let body = tlv::encode(0x7C, data);
    let mut command = vec![cla, 0x86, 0x00, 0x00];
    if extended {
        command.push(0x00);
        command.extend((body.len() as u16).to_be_bytes());
        command.extend(body);
        command.extend([0x00, 0x00]);
    } else {
        command.push(body.len() as u8);
        command.extend(body);
        command.push(0x00);
    }
    let (response, sw) = exchange(transport, &command)?;
    expect_ok(sw)?;
    let outer = tlv::parse(&response)?;
    let dynamic = tlv::find(&outer, 0x7C)
        .ok_or(EmrtdError::Malformed("missing dynamic authentication data"))?;
    let inner = tlv::parse(dynamic)?;
    tlv::find(&inner, expect)
        .map(<[u8]>::to_vec)
        .ok_or(EmrtdError::Malformed("missing PACE data object"))
}
