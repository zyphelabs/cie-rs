//! Symmetric primitives of ICAO 9303 part 11 §9.7–9.8.

use aes::{Aes128, Aes192, Aes256};
use cmac::{Cmac, Mac};
use des::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use des::{Des, TdesEde2};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::error::EmrtdError;

/// Symmetric suite negotiated for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    TripleDes,
    Aes128,
    Aes192,
    Aes256,
}

impl Cipher {
    pub fn block_size(self) -> usize {
        if self == Cipher::TripleDes { 8 } else { 16 }
    }
}

/// KDF counter values.
pub const KDF_ENC: u32 = 1;
pub const KDF_MAC: u32 = 2;
pub const KDF_PACE: u32 = 3;

/// `KDF(K, c)` for the given suite (§9.7.1).
pub fn kdf(cipher: Cipher, secret: &[u8], counter: u32) -> Zeroizing<Vec<u8>> {
    match cipher {
        Cipher::TripleDes | Cipher::Aes128 => {
            let mut digest = Sha1::new()
                .chain_update(secret)
                .chain_update(counter.to_be_bytes())
                .finalize();
            let mut key = Zeroizing::new(digest[..16].to_vec());
            digest.zeroize();
            if cipher == Cipher::TripleDes {
                adjust_parity(&mut key);
            }
            key
        }
        Cipher::Aes192 | Cipher::Aes256 => {
            let mut digest = Sha256::new()
                .chain_update(secret)
                .chain_update(counter.to_be_bytes())
                .finalize();
            let key =
                Zeroizing::new(digest[..if cipher == Cipher::Aes192 { 24 } else { 32 }].to_vec());
            digest.zeroize();
            key
        }
    }
}

fn adjust_parity(key: &mut [u8]) {
    for byte in key {
        if (*byte >> 1).count_ones() % 2 == 0 {
            *byte |= 1;
        } else {
            *byte &= 0xFE;
        }
    }
}

/// ISO/IEC 7816-4 padding: `80` then zeros to the block boundary.
pub fn pad(data: &[u8], block: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    out.push(0x80);
    while !out.len().is_multiple_of(block) {
        out.push(0);
    }
    out
}

pub fn unpad(data: &[u8]) -> Result<&[u8], EmrtdError> {
    let end = data
        .iter()
        .rposition(|b| *b != 0)
        .ok_or(EmrtdError::Malformed("padding marker missing"))?;
    if data[end] != 0x80 {
        return Err(EmrtdError::Malformed("padding marker missing"));
    }
    Ok(&data[..end])
}

fn cbc_encrypt<C: BlockCipherEncrypt>(cipher: &C, iv: &[u8], data: &[u8]) -> Vec<u8> {
    let size = C::block_size();
    let mut previous = iv.to_vec();
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(size) {
        let mut block = Block::<C>::default();
        for i in 0..size {
            block[i] = chunk[i] ^ previous[i];
        }
        cipher.encrypt_block(&mut block);
        previous = block.to_vec();
        out.extend_from_slice(&block);
    }
    out
}

fn cbc_decrypt<C: BlockCipherDecrypt>(cipher: &C, iv: &[u8], data: &[u8]) -> Vec<u8> {
    let size = C::block_size();
    let mut previous = iv.to_vec();
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(size) {
        let mut block = Block::<C>::default();
        block.copy_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        out.extend(block.iter().zip(&previous).map(|(a, b)| a ^ b));
        previous = chunk.to_vec();
    }
    out
}

macro_rules! with_cipher {
    ($cipher:expr, $key:expr, |$c:ident| $body:expr) => {{
        let key_error = |_| EmrtdError::Malformed("key length does not match cipher");
        match $cipher {
            Cipher::TripleDes => {
                let $c = TdesEde2::new_from_slice($key).map_err(key_error)?;
                $body
            }
            Cipher::Aes128 => {
                let $c = Aes128::new_from_slice($key).map_err(key_error)?;
                $body
            }
            Cipher::Aes192 => {
                let $c = Aes192::new_from_slice($key).map_err(key_error)?;
                $body
            }
            Cipher::Aes256 => {
                let $c = Aes256::new_from_slice($key).map_err(key_error)?;
                $body
            }
        }
    }};
}

fn check_blocks(cipher: Cipher, data: &[u8], iv: &[u8]) -> Result<(), EmrtdError> {
    if !data.len().is_multiple_of(cipher.block_size()) || iv.len() != cipher.block_size() {
        return Err(EmrtdError::Malformed("data is not block aligned"));
    }
    Ok(())
}

/// CBC encryption of block-aligned `data`; no padding is added.
pub fn encrypt(cipher: Cipher, key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, EmrtdError> {
    check_blocks(cipher, data, iv)?;
    Ok(with_cipher!(cipher, key, |c| cbc_encrypt(&c, iv, data)))
}

pub fn decrypt(cipher: Cipher, key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, EmrtdError> {
    check_blocks(cipher, data, iv)?;
    Ok(with_cipher!(cipher, key, |c| cbc_decrypt(&c, iv, data)))
}

/// The 8-byte checksum over `data` exactly as given — the caller pads when the protocol says so.
/// 3DES: ISO/IEC 9797-1 MAC algorithm 3 ("retail MAC"). AES: CMAC truncated to 8 bytes.
pub fn mac(cipher: Cipher, key: &[u8], data: &[u8]) -> Result<[u8; 8], EmrtdError> {
    let key_error = |_| EmrtdError::Malformed("key length does not match cipher");
    let mut out = [0u8; 8];
    match cipher {
        Cipher::TripleDes => {
            if key.len() != 16 || !data.len().is_multiple_of(8) {
                return Err(EmrtdError::Malformed(
                    "retail MAC input is not block aligned",
                ));
            }
            let ka = Des::new_from_slice(&key[..8]).map_err(key_error)?;
            let kb = Des::new_from_slice(&key[8..]).map_err(key_error)?;
            let chained = cbc_encrypt(&ka, &[0u8; 8], data);
            let mut last = Block::<Des>::default();
            last.copy_from_slice(&chained[chained.len() - 8..]);
            kb.decrypt_block(&mut last);
            ka.encrypt_block(&mut last);
            out.copy_from_slice(&last);
        }
        Cipher::Aes128 => out.copy_from_slice(&cmac_aes128(key, data)?[..8]),
        Cipher::Aes192 => out.copy_from_slice(&cmac_aes192(key, data)?[..8]),
        Cipher::Aes256 => out.copy_from_slice(&cmac_aes256(key, data)?[..8]),
    }
    Ok(out)
}

macro_rules! cmac_fn {
    ($name:ident, $cipher:ty) => {
        fn $name(key: &[u8], data: &[u8]) -> Result<Vec<u8>, EmrtdError> {
            let mut mac = <Cmac<$cipher> as KeyInit>::new_from_slice(key)
                .map_err(|_| EmrtdError::Malformed("key length does not match cipher"))?;
            mac.update(data);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    };
}
cmac_fn!(cmac_aes128, Aes128);
cmac_fn!(cmac_aes192, Aes192);
cmac_fn!(cmac_aes256, Aes256);
