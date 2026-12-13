//! Diffie-Hellman over a prime-order subgroup of `Z*p`, for PACE and Chip Authentication with DH
//! (ICAO 9303 part 11 §9.5.1, §9.6): the Italian CIE runs PACE with DH generic mapping on the
//! 2048-bit group of RFC 5114.
//!
//! Every value crossing this boundary — public keys, generators, shared secrets — is a big-endian
//! string as long as `p`, which is how the chip expects them and how the KDF takes the secret.

use num_bigint::BigUint;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::EmrtdError;
use crate::transport::Entropy;
use crate::weierstrass::pad;

/// A group `(p, g, q)`: `g` generates the subgroup of prime order `q`. A PKCS #3 group (a Chip
/// Authentication key in DG14) has no `q`.
#[derive(Clone, PartialEq, Eq)]
pub struct DhGroup {
    p: BigUint,
    g: BigUint,
    q: Option<BigUint>,
    /// Without `q`: the part of `p − 1` made of primes below `SMALL_FACTOR_BOUND`. A value whose
    /// order divides it lies in a subgroup small enough to search, and is refused.
    small_orders: Option<BigUint>,
    /// Bit length of a private exponent when there is no `q`.
    exponent_bits: usize,
    /// The exponent must be exactly `exponent_bits` long (PKCS #3 `privateValueLength`).
    exponent_exact: bool,
    /// One of the RFC 5114 groups, exactly.
    standardized: bool,
    /// Byte length of `p`, and of every public value and shared secret.
    len: usize,
}

/// Explicit groups larger than this are refused before any exponentiation: no chip uses one, and
/// the work grows with the operands.
const MAX_MODULUS_BITS: u64 = 4096;
const MIN_MODULUS_BITS: u64 = 1024;
const MIN_ORDER_BITS: u64 = 160;
/// PKCS #3 groups: primes below this are divided out of `p − 1` to find the small subgroups.
const SMALL_FACTOR_BOUND: u32 = 1 << 16;
/// Miller–Rabin rounds on explicit parameters.
const PRIMALITY_ROUNDS: u32 = 40;

impl std::fmt::Debug for DhGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.q {
            Some(q) => write!(f, "DhGroup({}-bit, {}-bit order)", self.p.bits(), q.bits()),
            None => write!(f, "DhGroup({}-bit, PKCS #3)", self.p.bits()),
        }
    }
}

/// The standardized groups of RFC 5114 §2.1–2.3, `(p, g, q)`.
const RFC5114: [[&str; 3]; 3] = [
    [
        "B10B8F96A080E01DDE92DE5EAE5D54EC52C99FBCFB06A3C69A6A9DCA52D23B616073E28675A23D189838EF1E2EE652C013ECB4AEA906112324975C3CD49B83BFACCBDD7D90C4BD7098488E9C219A73724EFFD6FAE5644738FAA31A4FF55BCCC0A151AF5F0DC8B4BD45BF37DF365C1A65E68CFDA76D4DA708DF1FB2BC2E4A4371",
        "A4D1CBD5C3FD34126765A442EFB99905F8104DD258AC507FD6406CFF14266D31266FEA1E5C41564B777E690F5504F213160217B4B01B886A5E91547F9E2749F4D7FBD7D3B9A92EE1909D0D2263F80A76A6A24C087A091F531DBF0A0169B6A28AD662A4D18E73AFA32D779D5918D08BC8858F4DCEF97C2A24855E6EEB22B3B2E5",
        "F518AA8781A8DF278ABA4E7D64B7CB9D49462353",
    ],
    [
        "AD107E1E9123A9D0D660FAA79559C51FA20D64E5683B9FD1B54B1597B61D0A75E6FA141DF95A56DBAF9A3C407BA1DF15EB3D688A309C180E1DE6B85A1274A0A66D3F8152AD6AC2129037C9EDEFDA4DF8D91E8FEF55B7394B7AD5B7D0B6C12207C9F98D11ED34DBF6C6BA0B2C8BBC27BE6A00E0A0B9C49708B3BF8A317091883681286130BC8985DB1602E714415D9330278273C7DE31EFDC7310F7121FD5A07415987D9ADC0A486DCDF93ACC44328387315D75E198C641A480CD86A1B9E587E8BE60E69CC928B2B9C52172E413042E9B23F10B0E16E79763C9B53DCF4BA80A29E3FB73C16B8E75B97EF363E2FFA31F71CF9DE5384E71B81C0AC4DFFE0C10E64F",
        "AC4032EF4F2D9AE39DF30B5C8FFDAC506CDEBE7B89998CAF74866A08CFE4FFE3A6824A4E10B9A6F0DD921F01A70C4AFAAB739D7700C29F52C57DB17C620A8652BE5E9001A8D66AD7C17669101999024AF4D027275AC1348BB8A762D0521BC98AE247150422EA1ED409939D54DA7460CDB5F6C6B250717CBEF180EB34118E98D119529A45D6F834566E3025E316A330EFBB77A86F0C1AB15B051AE3D428C8F8ACB70A8137150B8EEB10E183EDD19963DDD9E263E4770589EF6AA21E7F5F2FF381B539CCE3409D13CD566AFBB48D6C019181E1BCFE94B30269EDFE72FE9B6AA4BD7B5A0F1C71CFFF4C19C418E1F6EC017981BC087F2A7065B384B890D3191F2BFA",
        "801C0D34C58D93FE997177101F80535A4738CEBCBF389A99B36371EB",
    ],
    [
        "87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4435E3B00E00DF8F1D61957D4FAF7DF4561B2AA3016C3D91134096FAA3BF4296D830E9A7C209E0C6497517ABD5A8A9D306BCF67ED91F9E6725B4758C022E0B1EF4275BF7B6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C4FDB70C581B23F76B63ACAE1CAA6B7902D52526735488A0EF13C6D9A51BFA4AB3AD8347796524D8EF6A167B5A41825D967E144E5140564251CCACB83E6B486F6B3CA3F7971506026C0B857F689962856DED4010ABD0BE621C3A3960A54E710C375F26375D7014103A4B54330C198AF126116D2276E11715F693877FAD7EF09CADB094AE91E1A1597",
        "3FB32C9B73134D0B2E77506660EDBD484CA7B18F21EF205407F4793A1A0BA12510DBC15077BE463FFF4FED4AAC0BB555BE3A6C1B0C6B47B1BC3773BF7E8C6F62901228F8C28CBB18A55AE31341000A650196F931C77A57F2DDF463E5E9EC144B777DE62AAAB8A8628AC376D282D6ED3864E67982428EBC831D14348F6F2F9193B5045AF2767164E1DFC967C1FB3F2E55A4BD1BFFE83B9C80D052B985D182EA0ADB2A3B7313D3FE14C8484B1E052588B9B7D2BBD2DF016199ECD06E1557CD0915B3353BBB64E0EC377FD028370DF92B52C7891428CDC67EB6184B523D1DB246C32F63078490F00EF8D647D148D47954515E2327CFEF98C582664B4C0F6CC41659",
        "8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3",
    ],
];

impl DhGroup {
    /// The `parameterId` of a `PACEInfo`: 0 (1024-bit, 160-bit order), 1 (2048-bit, 224-bit
    /// order), 2 (2048-bit, 256-bit order).
    pub fn from_parameter_id(id: u8) -> Result<Self, EmrtdError> {
        let [p, g, q] = RFC5114
            .get(id as usize)
            .ok_or(EmrtdError::Unsupported("domain parameter id"))?;
        let int = |hex: &str| BigUint::parse_bytes(hex.as_bytes(), 16).unwrap_or_default();
        let mut group = Self::trusted(int(p), int(g), Some(int(q)));
        group.standardized = true;
        Ok(group)
    }

    fn trusted(p: BigUint, g: BigUint, q: Option<BigUint>) -> Self {
        let len = (p.bits() as usize).div_ceil(8);
        let exponent_bits = (p.bits() as usize).saturating_sub(1);
        Self {
            p,
            g,
            q,
            small_orders: None,
            exponent_bits,
            exponent_exact: false,
            standardized: false,
            len,
        }
    }

    /// Whether these are exactly one of the RFC 5114 groups. Any other tuple a chip spells out
    /// for PACE is only used when the caller trusts explicit parameters: checks prove a
    /// prime-order subgroup, not the absence of a trapdoor.
    pub fn is_standardized(&self) -> bool {
        self.standardized
    }

    /// The standardized group with exactly these parameters, if any.
    fn standardized(p: &BigUint, g: &BigUint, q: &BigUint) -> Option<Self> {
        (0..RFC5114.len() as u8)
            .filter_map(|id| Self::from_parameter_id(id).ok())
            .find(|group| group.p == *p && group.g == *g && group.q.as_ref() == Some(q))
    }

    /// Explicit domain parameters, as `DomainParameters` (X9.42) spells them out: a chip with
    /// proprietary parameters, or a DH Chip Authentication key in DG14. The RFC 5114 groups are
    /// taken as they are; anything else must be a prime `p` of 1024 to 4096 bits, a prime `q` of
    /// at least 160 bits dividing `p − 1`, and a `g` of order `q` — what makes the subgroup
    /// checks on peer values mean something (ICAO 9303 part 11 §4.4.1: explicit parameters must
    /// be known to be secure).
    pub fn new(p: &[u8], g: &[u8], q: &[u8]) -> Result<Self, EmrtdError> {
        let (p, g, q) = (
            BigUint::from_bytes_be(p),
            BigUint::from_bytes_be(g),
            BigUint::from_bytes_be(q),
        );
        if let Some(group) = Self::standardized(&p, &g, &q) {
            return Ok(group);
        }
        let one = BigUint::from(1u8);
        let unsupported = Err(EmrtdError::Unsupported("DH domain parameters"));
        // Sizes first: everything after exponentiates.
        if !(MIN_MODULUS_BITS..=MAX_MODULUS_BITS).contains(&p.bits())
            || q.bits() < MIN_ORDER_BITS
            || q.bits() >= p.bits()
            || g <= one
            || g >= p
        {
            return unsupported;
        }
        if ((&p - &one) % &q).bits() != 0
            || !is_probable_prime(&q)
            || !is_probable_prime(&p)
            || g.modpow(&q, &p) != one
        {
            return unsupported;
        }
        Ok(Self::trusted(p, g, Some(q)))
    }

    /// PKCS #3 parameters `(p, g)`, with no subgroup order: a Chip Authentication key in DG14
    /// (BSI TR-03110 part 3, A.4.1.2). `p` must be a prime of 1024 to 4096 bits; it need not be
    /// safe. The Italian CIE's key sits on a prime whose `p − 1` has a 224-bit factor the key does
    /// not name, with `privateValueLength` 224.
    ///
    /// Without `q` a peer value cannot be shown to lie in a large subgroup. What is refused is
    /// every value whose order is made only of primes below `SMALL_FACTOR_BOUND` (on a safe
    /// prime exactly 1 and `p − 1`): the small subgroups a forged key would use to confine the
    /// shared secret to a few values. A key whose order has a larger prime factor passes, so
    /// its authenticity is not this check's to give: the verifier takes it from DG14's Passive
    /// Authentication. Private exponents are exactly `privateValueLength` bits (PKCS #3 §7.1),
    /// or as long as `p` without it. PACE never runs on such a group.
    pub fn without_order(
        p: &[u8],
        g: &[u8],
        private_value_length: Option<usize>,
    ) -> Result<Self, EmrtdError> {
        let (p, g) = (BigUint::from_bytes_be(p), BigUint::from_bytes_be(g));
        let one = BigUint::from(1u8);
        if !(MIN_MODULUS_BITS..=MAX_MODULUS_BITS).contains(&p.bits())
            || g <= one
            || g >= &p - &one
            || !is_probable_prime(&p)
        {
            return Err(EmrtdError::Unsupported("DH domain parameters"));
        }
        let small_orders = small_factors(&(&p - &one));
        let mut group = Self::trusted(p, g, None);
        group.small_orders = Some(small_orders);
        // The generator too: the terminal's own public value is a power of it.
        group
            .element(&group.generator())
            .map_err(|_| EmrtdError::Unsupported("DH domain parameters"))?;
        if let Some(bits) = private_value_length
            .filter(|bits| *bits >= MIN_ORDER_BITS as usize && *bits < group.exponent_bits)
        {
            group.exponent_bits = bits;
            group.exponent_exact = true;
        }
        Ok(group)
    }

    /// Whether the group names its subgroup order, as PACE requires.
    pub fn has_order(&self) -> bool {
        self.q.is_some()
    }

    /// Byte length of `p`: of a public value, a generator and the shared secret.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn generator(&self) -> Vec<u8> {
        pad(&self.g, self.len)
    }

    /// A uniformly random exponent in `[1, q − 1]`, as long as `q`. Without `q`: one in
    /// `[2^(L−1), 2^L)` for a `privateValueLength` L (PKCS #3 §7.1), otherwise a non-zero one
    /// shorter than `p`.
    pub fn random_exponent<E: Entropy + ?Sized>(
        &self,
        entropy: &mut E,
    ) -> Result<Zeroizing<Vec<u8>>, EmrtdError> {
        let bits = self
            .q
            .as_ref()
            .map_or(self.exponent_bits, |q| q.bits() as usize);
        let len = bits.div_ceil(8);
        let excess_bits = (len * 8).saturating_sub(bits);
        let mask = 0xFFu8.checked_shr(excess_bits as u32).unwrap_or(0);
        let mut bytes = Zeroizing::new(vec![0u8; len]);
        for _ in 0..64 {
            entropy.fill(&mut bytes)?;
            bytes[0] &= mask;
            if self.q.is_none() && self.exponent_exact {
                // The top bit of the length: `mask` is its bits, so its highest one.
                bytes[0] |= (mask >> 1) + 1;
            }
            let candidate = BigUint::from_bytes_be(&bytes);
            if candidate.bits() != 0 && self.q.as_ref().is_none_or(|q| candidate < *q) {
                return Ok(bytes);
            }
        }
        Err(EmrtdError::Entropy)
    }

    /// `generator ^ exponent mod p`. The generator is checked like a public value.
    pub fn power(&self, generator: &[u8], exponent: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        let base = self.element(generator)?;
        let exponent = BigUint::from_bytes_be(exponent);
        Ok(pad(&base.modpow(&exponent, &self.p), self.len))
    }

    /// The shared secret `peer ^ exponent mod p`, after checking `peer` belongs to the subgroup.
    pub fn agree(&self, peer: &[u8], exponent: &[u8]) -> Result<Zeroizing<Vec<u8>>, EmrtdError> {
        Ok(Zeroizing::new(self.power(peer, exponent)?))
    }

    /// The PACE generic mapping `ĝ = g ^ nonce · h mod p` (ICAO 9303 part 11 §4.4.3.3.1).
    pub fn map_generic(&self, nonce: &[u8], shared: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        let h = self.element(shared)?;
        let s = BigUint::from_bytes_be(nonce);
        let mapped = (self.g.modpow(&s, &self.p) * h) % &self.p;
        if mapped <= BigUint::from(1u8) {
            return Err(EmrtdError::InvalidPoint);
        }
        Ok(pad(&mapped, self.len))
    }

    /// An element of the order-`q` subgroup other than 1: anything else lets a peer confine the
    /// secret to a small subgroup. Without `q` (PKCS #3): in range, and not of a small order (see
    /// [`DhGroup::without_order`]).
    fn element(&self, bytes: &[u8]) -> Result<BigUint, EmrtdError> {
        let value = BigUint::from_bytes_be(bytes);
        let one = BigUint::from(1u8);
        if bytes.len() > self.len
            || value <= one
            || value >= &self.p - &one
            || self
                .q
                .as_ref()
                .is_some_and(|q| value.modpow(q, &self.p) != one)
            || self
                .small_orders
                .as_ref()
                .is_some_and(|small| value.modpow(small, &self.p) == one)
        {
            return Err(EmrtdError::InvalidPoint);
        }
        Ok(value)
    }
}

/// The largest divisor of `n` whose prime factors are all below `SMALL_FACTOR_BOUND`.
fn small_factors(n: &BigUint) -> BigUint {
    let bound = SMALL_FACTOR_BOUND as usize;
    let mut composite = vec![false; bound];
    let mut rest = n.clone();
    let mut smooth = BigUint::from(1u8);
    for candidate in 2..bound {
        if composite[candidate] {
            continue;
        }
        for multiple in (candidate * candidate..bound).step_by(candidate) {
            composite[multiple] = true;
        }
        let prime = BigUint::from(candidate);
        while rest.bits() != 0 && (&rest % &prime).bits() == 0 {
            rest /= &prime;
            smooth *= &prime;
        }
    }
    smooth
}

/// A deterministic probable-prime test: trial division by small primes, then Miller–Rabin with
/// `PRIMALITY_ROUNDS` bases derived from `n` by hashing. The bases are fixed once `n` is, so
/// the error bound proven for randomly chosen bases does not formally apply; deriving them from
/// `n` only means a composite cannot be built against a list of bases known in advance.
fn is_probable_prime(n: &BigUint) -> bool {
    let one = BigUint::from(1u8);
    let two = BigUint::from(2u8);
    if *n < two {
        return false;
    }
    for small in [2u8, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let small = BigUint::from(small);
        if *n == small {
            return true;
        }
        if (n % &small).bits() == 0 {
            return false;
        }
    }
    let n_minus_one = n - &one;
    let shift = n_minus_one.trailing_zeros().unwrap_or(0);
    let d = &n_minus_one >> shift;
    let n_bytes = n.to_bytes_be();
    for round in 0..PRIMALITY_ROUNDS {
        // A base in [2, n − 2].
        let mut stream = Vec::new();
        for block in 0u32..(n_bytes.len().div_ceil(32) as u32 + 1) {
            let digest = Sha256::new()
                .chain_update(&n_bytes)
                .chain_update(round.to_be_bytes())
                .chain_update(block.to_be_bytes())
                .finalize();
            stream.extend_from_slice(&digest);
        }
        let base = BigUint::from_bytes_be(&stream) % (n - 3u8) + &two;
        let mut x = base.modpow(&d, n);
        if x == one || x == n_minus_one {
            continue;
        }
        let mut witness = true;
        for _ in 1..shift {
            x = x.modpow(&two, n);
            if x == n_minus_one {
                witness = false;
                break;
            }
        }
        if witness {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standardized_groups_have_the_sizes_their_ids_promise() {
        let sizes: Vec<_> = (0..3)
            .map(|id| {
                let group = DhGroup::from_parameter_id(id).unwrap();
                (group.p.bits(), group.q.as_ref().map_or(0, BigUint::bits))
            })
            .collect();
        assert_eq!(sizes, [(1024, 160), (2048, 224), (2048, 256)]);
        assert!(DhGroup::from_parameter_id(3).is_err());
    }

    #[test]
    fn explicit_parameters_must_form_a_prime_order_subgroup() {
        let standard = DhGroup::from_parameter_id(2).unwrap();
        let (p, g, q) = (
            standard.p.to_bytes_be(),
            standard.g.to_bytes_be(),
            standard.q.clone().unwrap().to_bytes_be(),
        );
        assert_eq!(DhGroup::new(&p, &g, &q), Ok(standard.clone()));

        // A composite multiple of the true order passes g^q = 1 but not primality.
        let composite = (standard.q.clone().unwrap() * 3u8).to_bytes_be();
        assert!(DhGroup::new(&p, &g, &composite).is_err());

        // p = 2^1024 − 1, g = 2, q = 2^160: g^q = 1, every size check passes, nothing is prime.
        let weak_p = ((BigUint::from(1u8) << 1024usize) - 1u8).to_bytes_be();
        let weak_q = (BigUint::from(1u8) << 160usize).to_bytes_be();
        assert!(DhGroup::new(&weak_p, &[2], &weak_q).is_err());

        // Oversized operands are refused before any exponentiation.
        let huge = vec![0xFF; 1024];
        assert!(DhGroup::new(&huge, &[2], &q).is_err());
    }

    #[test]
    fn primality_matches_known_values() {
        assert!(is_probable_prime(&BigUint::from(65_537u32)));
        assert!(!is_probable_prime(&BigUint::from(561u32))); // Carmichael
        assert!(!is_probable_prime(&BigUint::from(3_215_031_751u64))); // strong pseudoprime to 2, 3, 5, 7
        let standard = DhGroup::from_parameter_id(1).unwrap();
        assert!(is_probable_prime(&standard.p));
        assert!(is_probable_prime(standard.q.as_ref().unwrap()));
    }

    /// RFC 7919 ffdhe2048: a safe prime.
    fn ffdhe2048() -> Vec<u8> {
        hex::decode(concat!(
            "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9",
            "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935",
            "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB",
            "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61",
            "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA",
            "886B423861285C97FFFFFFFFFFFFFFFF",
        ))
        .unwrap()
    }

    #[test]
    fn a_pkcs3_group_refuses_small_orders() {
        let group = DhGroup::without_order(&ffdhe2048(), &[2], Some(256)).unwrap();
        assert!(!group.has_order());
        assert_eq!(group.exponent_bits, 256);
        assert!(group.power(&[2], &[5]).is_ok());
        // 1 and p − 1 are the only small-order values a safe prime leaves; both are refused.
        assert_eq!(group.power(&[1], &[5]), Err(EmrtdError::InvalidPoint));
        let p_minus_one = pad(&(&group.p - 1u8), group.len);
        assert_eq!(
            group.power(&p_minus_one, &[5]),
            Err(EmrtdError::InvalidPoint)
        );
        // A prime that is not safe, as the CIE's: RFC 5114's, without its q. Its generator, of
        // order q, passes; a value of small order does not.
        let standard = DhGroup::from_parameter_id(2).unwrap();
        let group = DhGroup::without_order(
            &standard.p.to_bytes_be(),
            &standard.g.to_bytes_be(),
            Some(256),
        )
        .unwrap();
        assert!(group.power(&group.generator(), &[5]).is_ok());
        let small = group.small_orders.clone().unwrap();
        assert!(small.bits() > 1);
        let cofactor = (&standard.p - 1u8) / &small;
        let small_order = BigUint::from(2u8).modpow(&cofactor, &standard.p);
        assert!(small_order > BigUint::from(1u8));
        assert_eq!(
            group.power(&pad(&small_order, group.len), &[5]),
            Err(EmrtdError::InvalidPoint)
        );
        // A generator of small order is refused with the parameters, and so is a composite.
        assert!(
            DhGroup::without_order(&standard.p.to_bytes_be(), &small_order.to_bytes_be(), None)
                .is_err()
        );
        let composite = (BigUint::from_bytes_be(&ffdhe2048()) * 3u8).to_bytes_be();
        assert!(DhGroup::without_order(&composite, &[2], None).is_err());
    }

    #[test]
    fn small_factors_are_the_smooth_part() {
        let n = BigUint::from(2u8).pow(5) * BigUint::from(65_521u32) * BigUint::from(65_537u32);
        assert_eq!(small_factors(&n), BigUint::from(32u32 * 65_521));
    }

    #[test]
    fn a_private_value_length_gives_exponents_of_exactly_that_length() {
        struct Zeros;
        impl Entropy for Zeros {
            fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EmrtdError> {
                bytes.fill(0);
                Ok(())
            }
        }
        let exact = DhGroup::without_order(&ffdhe2048(), &[2], Some(256)).unwrap();
        let exponent = exact.random_exponent(&mut Zeros).unwrap();
        assert_eq!(BigUint::from_bytes_be(&exponent).bits(), 256);
        let unbounded = DhGroup::without_order(&ffdhe2048(), &[2], None).unwrap();
        // Without a length all zeros is redrawn, not forced up: the sampler gives up.
        assert_eq!(
            unbounded.random_exponent(&mut Zeros),
            Err(EmrtdError::Entropy)
        );
    }

    #[test]
    fn values_outside_the_subgroup_are_rejected() {
        let group = DhGroup::from_parameter_id(2).unwrap();
        assert_eq!(group.power(&[1], &[5]), Err(EmrtdError::InvalidPoint));
        let p_minus_one = pad(&(&group.p - 1u8), group.len);
        assert_eq!(
            group.power(&p_minus_one, &[5]),
            Err(EmrtdError::InvalidPoint)
        );
        // 2 generates far more than the order-q subgroup of this group.
        assert_eq!(group.power(&[2], &[5]), Err(EmrtdError::InvalidPoint));
        assert!(group.power(&group.generator(), &[5]).is_ok());
    }
}
