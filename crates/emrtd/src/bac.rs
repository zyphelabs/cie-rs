//! Basic Access Control (ICAO 9303 part 11 §4.3).

use zeroize::Zeroizing;

use crate::access_key::AccessKey;
use crate::crypto::{self, Cipher, KDF_ENC, KDF_MAC};
use crate::error::EmrtdError;
use crate::sm::SecureMessaging;
use crate::transport::{ApduTransport, Entropy, exchange, expect_ok};

const CIPHER: Cipher = Cipher::TripleDes;
const ZERO_IV: [u8; 8] = [0u8; 8];

pub fn authenticate<T, E>(
    transport: &mut T,
    entropy: &mut E,
    key: &AccessKey,
) -> Result<SecureMessaging, EmrtdError>
where
    T: ApduTransport + ?Sized,
    E: Entropy + ?Sized,
{
    let seed = key.bac_key_seed()?;
    let k_enc = crypto::kdf(CIPHER, seed.as_slice(), KDF_ENC);
    let k_mac = crypto::kdf(CIPHER, seed.as_slice(), KDF_MAC);

    let (rnd_ic, sw) = exchange(transport, &[0x00, 0x84, 0x00, 0x00, 0x08])?;
    expect_ok(sw)?;
    if rnd_ic.len() != 8 {
        return Err(EmrtdError::Malformed(
            "GET CHALLENGE did not return 8 bytes",
        ));
    }

    let mut rnd_ifd = [0u8; 8];
    let mut k_ifd = Zeroizing::new([0u8; 16]);
    entropy.fill(&mut rnd_ifd)?;
    entropy.fill(k_ifd.as_mut_slice())?;

    let s = Zeroizing::new([rnd_ifd.as_slice(), &rnd_ic, k_ifd.as_slice()].concat());
    let e_ifd = crypto::encrypt(CIPHER, &k_enc, &ZERO_IV, &s)?;
    let m_ifd = crypto::mac(CIPHER, &k_mac, &crypto::pad(&e_ifd, 8))?;

    let mut command = vec![0x00, 0x82, 0x00, 0x00, 0x28];
    command.extend_from_slice(&e_ifd);
    command.extend_from_slice(&m_ifd);
    command.push(0x28);
    let (response, sw) = exchange(transport, &command)?;
    expect_ok(sw)?;
    if response.len() != 40 {
        return Err(EmrtdError::Malformed(
            "EXTERNAL AUTHENTICATE did not return 40 bytes",
        ));
    }

    let (e_ic, m_ic) = response.split_at(32);
    if crypto::mac(CIPHER, &k_mac, &crypto::pad(e_ic, 8))?.as_slice() != m_ic {
        return Err(EmrtdError::MutualAuthentication);
    }
    let r = Zeroizing::new(crypto::decrypt(CIPHER, &k_enc, &ZERO_IV, e_ic)?);
    if r[..8] != rnd_ic[..] || r[8..16] != rnd_ifd {
        return Err(EmrtdError::MutualAuthentication);
    }

    let session_seed: Zeroizing<Vec<u8>> =
        Zeroizing::new(k_ifd.iter().zip(&r[16..32]).map(|(a, b)| a ^ b).collect());
    let ssc = [&rnd_ic[4..], &rnd_ifd[4..]].concat();
    Ok(SecureMessaging::new(
        CIPHER,
        crypto::kdf(CIPHER, &session_seed, KDF_ENC),
        crypto::kdf(CIPHER, &session_seed, KDF_MAC),
        ssc,
    ))
}
