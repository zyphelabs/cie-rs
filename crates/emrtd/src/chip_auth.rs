//! Chip Authentication version 1 over ECDH or DH (ICAO 9303 part 11 §6.2): proves the chip holds the
//! private key behind the DG14 public key, and restarts secure messaging on fresh keys.
//!
//! The proof is implicit — only a genuine chip can derive the new session keys — so it holds for
//! the terminal that ran it. A server cannot replay it from a transcript.

use crate::agreement::KeyAgreement;
use crate::crypto::{self, Cipher, KDF_ENC, KDF_MAC};
use crate::error::EmrtdError;
use crate::security_info::{ChipAuthenticationAgreement, SecurityInfos};
use crate::sm::{Command, SecureMessaging};
use crate::tlv;
use crate::transport::{ApduTransport, Entropy, expect_ok};

/// `id-CA-ECDH-3DES-CBC-CBC`, assumed when DG14 carries an EC key but no
/// `ChipAuthenticationInfo`.
const OID_CA_ECDH_3DES: [u8; 10] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x02, 0x01];
/// `id-CA-DH-3DES-CBC-CBC`, the same for a DH key.
const OID_CA_DH_3DES: [u8; 10] = [0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x03, 0x01, 0x01];

/// What was run, for the record the server receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChipAuthenticationOutcome {
    pub oid: Vec<u8>,
    pub key_id: Option<Vec<u8>>,
    pub chip_public_key: Vec<u8>,
    pub terminal_public_key: Vec<u8>,
}

/// Runs Chip Authentication with the first DG14 key this build supports and replaces `sm` with
/// the new session. Returns `None` when DG14 offers nothing usable.
///
/// The exchange itself cannot tell a clone from the original: the caller must follow up with a
/// protected command, which only succeeds when the chip derived the same keys.
pub fn authenticate<T, E>(
    transport: &mut T,
    entropy: &mut E,
    sm: &mut SecureMessaging,
    infos: &SecurityInfos,
) -> Result<Option<ChipAuthenticationOutcome>, EmrtdError>
where
    T: ApduTransport + ?Sized,
    E: Entropy + ?Sized,
{
    let Some(key) = infos.chip_authentication_keys.first() else {
        return Ok(None);
    };
    let kind = match key.agreement {
        KeyAgreement::Ecdh(_) => ChipAuthenticationAgreement::Ecdh,
        KeyAgreement::Dh(_) => ChipAuthenticationAgreement::Dh,
    };
    let candidates = || {
        infos
            .chip_authentication
            .iter()
            .filter(move |info| info.agreement == kind)
    };
    let info = candidates()
        .find(|info| info.key_id == key.key_id)
        .or(candidates().next());
    let (oid, cipher) = match info {
        Some(info) if info.version != 1 => {
            return Err(EmrtdError::Unsupported("Chip Authentication version"));
        }
        Some(info) => (info.oid.clone(), info.cipher),
        None => match kind {
            ChipAuthenticationAgreement::Ecdh => (OID_CA_ECDH_3DES.to_vec(), Cipher::TripleDes),
            ChipAuthenticationAgreement::Dh => (OID_CA_DH_3DES.to_vec(), Cipher::TripleDes),
        },
    };

    let private = key.agreement.random_private(entropy)?;
    let public = key.agreement.public(&private)?;
    // What goes to the chip: a DH value in its fewest octets.
    let encoded = key.agreement.encode_public(&public);
    let key_reference = key
        .key_id
        .as_deref()
        .map(|id| tlv::encode(0x84, id))
        .unwrap_or_default();

    if cipher == Cipher::TripleDes {
        // MSE:Set KAT carries the ephemeral key directly.
        let mut data = tlv::encode(0x91, &encoded);
        data.extend(&key_reference);
        expect_ok(
            sm.send(transport, &command(0x22, 0x41, 0xA6, data, None))?
                .1,
        )?;
    } else {
        let mut data = tlv::encode(0x80, &oid);
        data.extend(&key_reference);
        expect_ok(
            sm.send(transport, &command(0x22, 0x41, 0xA4, data, None))?
                .1,
        )?;
        let data = tlv::encode(0x7C, &tlv::encode(0x80, &encoded));
        expect_ok(
            sm.send(transport, &command(0x86, 0x00, 0x00, data, Some(0x100)))?
                .1,
        )?;
    }

    let secret = key.agreement.shared_secret(&key.public, &private)?;
    let mut session = SecureMessaging::new(
        cipher,
        crypto::kdf(cipher, &secret, KDF_ENC),
        crypto::kdf(cipher, &secret, KDF_MAC),
        vec![0u8; cipher.block_size()],
    );
    session.set_extended_length(sm.extended_length());
    *sm = session;

    Ok(Some(ChipAuthenticationOutcome {
        oid,
        key_id: key.key_id.clone(),
        chip_public_key: key.public.clone(),
        terminal_public_key: public,
    }))
}

fn command(ins: u8, p1: u8, p2: u8, data: Vec<u8>, le: Option<u16>) -> Command {
    Command {
        cla: 0x00,
        ins,
        p1,
        p2,
        data,
        le,
    }
}
