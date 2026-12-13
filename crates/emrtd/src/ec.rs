//! The elliptic curves PACE and Chip Authentication run on, behind a byte-level interface.
//!
//! Both protocols need raw point arithmetic (`Ĝ = s·G + H`), so this sits on
//! `elliptic-curve`/`primeorder` rather than on an ECDH-only API. Points cross this boundary as
//! uncompressed SEC1 (`04 ‖ x ‖ y`) and scalars as big-endian field-sized strings, which keeps the
//! protocol modules free of curve generics.

use crypto_bigint::BitOps;
use elliptic_curve::sec1::{FromSec1Point, ModulusSize, ToSec1Point};
use elliptic_curve::{
    AffinePoint, CurveArithmetic, FieldBytes, FieldBytesSize, Group, NonZeroScalar, PrimeField,
    ProjectivePoint, Scalar,
};
use std::sync::OnceLock;

use zeroize::{Zeroize, Zeroizing};

use crate::error::EmrtdError;
use crate::transport::Entropy;
use crate::weierstrass::Params;

/// Standardized domain parameters (ICAO 9303 part 11 §9.5.1) this build can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    P192,
    BrainpoolP192r1,
    P224,
    BrainpoolP224r1,
    P256,
    BrainpoolP256r1,
    BrainpoolP320r1,
    P384,
    BrainpoolP384r1,
    BrainpoolP512r1,
    P521,
}

macro_rules! dispatch {
    ($curve:expr, $function:ident($($argument:expr),*)) => {
        match $curve {
            Curve::P256 => $function::<p256::NistP256>($($argument),*),
            Curve::BrainpoolP256r1 => $function::<bp256::BrainpoolP256r1>($($argument),*),
            Curve::P384 => $function::<p384::NistP384>($($argument),*),
            Curve::BrainpoolP384r1 => $function::<bp384::BrainpoolP384r1>($($argument),*),
            Curve::P521 => $function::<p521::NistP521>($($argument),*),
            generic => generic.params().expect("a curve without a typed implementation").$function($($argument),*),
        }
    };
}

impl Curve {
    pub const ALL: [Curve; 11] = [
        Curve::P192,
        Curve::BrainpoolP192r1,
        Curve::P224,
        Curve::BrainpoolP224r1,
        Curve::P256,
        Curve::BrainpoolP256r1,
        Curve::BrainpoolP320r1,
        Curve::P384,
        Curve::BrainpoolP384r1,
        Curve::BrainpoolP512r1,
        Curve::P521,
    ];

    /// The `parameterId` of a `PACEInfo`: every standardized elliptic curve (ids 8–18). Ids 0–2
    /// are the DH groups ([`crate::dh::DhGroup`]).
    pub fn from_parameter_id(id: u8) -> Result<Self, EmrtdError> {
        match id {
            8 => Ok(Self::P192),
            9 => Ok(Self::BrainpoolP192r1),
            10 => Ok(Self::P224),
            11 => Ok(Self::BrainpoolP224r1),
            12 => Ok(Self::P256),
            13 => Ok(Self::BrainpoolP256r1),
            14 => Ok(Self::BrainpoolP320r1),
            15 => Ok(Self::P384),
            16 => Ok(Self::BrainpoolP384r1),
            17 => Ok(Self::BrainpoolP512r1),
            18 => Ok(Self::P521),
            _ => Err(EmrtdError::Unsupported("domain parameter id")),
        }
    }

    /// `(p, a, b, Gx, Gy, n)`, big-endian hex as OpenSSL prints them (`openssl ecparam
    /// -param_enc explicit`), from SEC 2 and RFC 5639. Every curve here has cofactor 1.
    fn domain(self) -> [&'static str; 6] {
        match self {
            Self::P192 => [
                "fffffffffffffffffffffffffffffffeffffffffffffffff",
                "fffffffffffffffffffffffffffffffefffffffffffffffc",
                "64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1",
                "188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012",
                "07192b95ffc8da78631011ed6b24cdd573f977a11e794811",
                "ffffffffffffffffffffffff99def836146bc9b1b4d22831",
            ],
            Self::BrainpoolP192r1 => [
                "c302f41d932a36cda7a3463093d18db78fce476de1a86297",
                "6a91174076b1e0e19c39c031fe8685c1cae040e5c69a28ef",
                "469a28ef7c28cca3dc721d044f4496bcca7ef4146fbf25c9",
                "c0a0647eaab6a48753b033c56cb0f0900a2f5c4853375fd6",
                "14b690866abd5bb88b5f4828c1490002e6773fa2fa299b8f",
                "c302f41d932a36cda7a3462f9e9e916b5be8f1029ac4acc1",
            ],
            Self::P224 => [
                "ffffffffffffffffffffffffffffffff000000000000000000000001",
                "fffffffffffffffffffffffffffffffefffffffffffffffffffffffe",
                "b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4",
                "b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21",
                "bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34",
                "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
            ],
            Self::BrainpoolP224r1 => [
                "d7c134aa264366862a18302575d1d787b09f075797da89f57ec8c0ff",
                "68a5e62ca9ce6c1c299803a6c1530b514e182ad8b0042a59cad29f43",
                "2580f63ccfe44138870713b1a92369e33e2135d266dbb372386c400b",
                "0d9029ad2c7e5cf4340823b2a87dc68c9e4ce3174c1e6efdee12c07d",
                "58aa56f772c0726f24c6b89e4ecdac24354b9e99caa3f6d3761402cd",
                "d7c134aa264366862a18302575d0fb98d116bc4b6ddebca3a5a7939f",
            ],
            Self::P256 => [
                "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
                "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
                "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
                "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
                "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            ],
            Self::BrainpoolP256r1 => [
                "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377",
                "7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
                "26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6",
                "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262",
                "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
                "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7",
            ],
            Self::BrainpoolP320r1 => [
                "d35e472036bc4fb7e13c785ed201e065f98fcfa6f6f40def4f92b9ec7893ec28fcd412b1f1b32e27",
                "3ee30b568fbab0f883ccebd46d3f3bb8a2a73513f5eb79da66190eb085ffa9f492f375a97d860eb4",
                "520883949dfdbc42d3ad198640688a6fe13f41349554b49acc31dccd884539816f5eb4ac8fb1f1a6",
                "43bd7e9afb53d8b85289bcc48ee5bfe6f20137d10a087eb6e7871e2a10a599c710af8d0d39e20611",
                "14fdd05545ec1cc8ab4093247f77275e0743ffed117182eaa9c77877aaac6ac7d35245d1692e8ee1",
                "d35e472036bc4fb7e13c785ed201e065f98fcfa5b68f12a32d482ec7ee8658e98691555b44c59311",
            ],
            Self::P384 => [
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
                "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
                "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
                "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
                "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            ],
            Self::BrainpoolP384r1 => [
                "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
                "7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826",
                "04a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11",
                "1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e",
                "8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
                "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
            ],
            Self::BrainpoolP512r1 => [
                "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3",
                "7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca",
                "3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723",
                "81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822",
                "7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892",
                "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069",
            ],
            Self::P521 => [
                "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc",
                "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
                "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
                "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
                "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
            ],
        }
    }

    /// The arithmetic of a curve RustCrypto does not implement; `None` for those it does.
    fn params(self) -> Option<&'static Params> {
        static P192: OnceLock<Params> = OnceLock::new();
        static BP192: OnceLock<Params> = OnceLock::new();
        static P224: OnceLock<Params> = OnceLock::new();
        static BP224: OnceLock<Params> = OnceLock::new();
        static BP320: OnceLock<Params> = OnceLock::new();
        static BP512: OnceLock<Params> = OnceLock::new();
        let cell = match self {
            Self::P192 => &P192,
            Self::BrainpoolP192r1 => &BP192,
            Self::P224 => &P224,
            Self::BrainpoolP224r1 => &BP224,
            Self::BrainpoolP320r1 => &BP320,
            Self::BrainpoolP512r1 => &BP512,
            _ => return None,
        };
        Some(cell.get_or_init(|| {
            let [p, a, b, gx, gy, n] = self.domain();
            Params::from_hex(p, a, b, gx, gy, n)
        }))
    }

    /// The curve named by the DER content bytes of a `namedCurve` object identifier.
    pub fn from_named_curve(oid: &[u8]) -> Result<Self, EmrtdError> {
        match oid {
            [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07] => Ok(Self::P256),
            [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07] => Ok(Self::BrainpoolP256r1),
            [0x2B, 0x81, 0x04, 0x00, 0x22] => Ok(Self::P384),
            [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B] => Ok(Self::BrainpoolP384r1),
            [0x2B, 0x81, 0x04, 0x00, 0x23] => Ok(Self::P521),
            [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x01] => Ok(Self::P192),
            [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x03] => Ok(Self::BrainpoolP192r1),
            [0x2B, 0x81, 0x04, 0x00, 0x21] => Ok(Self::P224),
            [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x05] => Ok(Self::BrainpoolP224r1),
            [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x09] => Ok(Self::BrainpoolP320r1),
            [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D] => Ok(Self::BrainpoolP512r1),
            _ => Err(EmrtdError::Unsupported("named curve")),
        }
    }

    /// The curve whose field prime is `prime` (a DER `INTEGER` value, leading zeros allowed).
    /// eMRTDs spell their domain parameters out instead of naming the curve, so this is how a
    /// DG14 or DG15 key is matched to an implementation.
    pub fn from_prime(prime: &[u8]) -> Result<Self, EmrtdError> {
        let skip = prime.iter().take_while(|byte| **byte == 0).count();
        let prime = &prime[skip..];
        Self::ALL
            .into_iter()
            .find(|curve| {
                let modulus = curve.prime();
                let skip = modulus.iter().take_while(|byte| **byte == 0).count();
                modulus[skip..] == *prime
            })
            .ok_or(EmrtdError::Unsupported("explicit curve parameters"))
    }

    /// The curve that explicit `ECParameters` spell out, matched on the whole tuple: field prime,
    /// coefficients, base point (uncompressed or compressed), order and cofactor. Any other tuple
    /// is unsupported, not a curve that merely shares the prime. Integers are DER `INTEGER` or
    /// `OCTET STRING` contents; leading zeros do not matter.
    pub fn from_explicit(
        prime: &[u8],
        a: &[u8],
        b: &[u8],
        base: &[u8],
        order: &[u8],
        cofactor: Option<&[u8]>,
    ) -> Result<Self, EmrtdError> {
        let unsupported = || EmrtdError::Unsupported("explicit curve parameters");
        let curve = Self::from_prime(prime).map_err(|_| unsupported())?;
        let [_, a_hex, b_hex, gx_hex, gy_hex, n_hex] = curve.domain();
        let same = |value: &[u8], hex: &str| {
            let expected = curve.field_element(hex);
            strip_zeros(value) == strip_zeros(&expected)
        };
        let gx = curve.field_element(gx_hex);
        let gy = curve.field_element(gy_hex);
        let len = curve.field_len();
        let base_matches = match base {
            [0x04, coordinates @ ..] if coordinates.len() == 2 * len => {
                coordinates[..len] == gx[..] && coordinates[len..] == gy[..]
            }
            [prefix @ (0x02 | 0x03), x @ ..] if x.len() == len => {
                let odd = gy.last().is_some_and(|byte| byte & 1 == 1);
                x == gx.as_slice() && (*prefix == 0x03) == odd
            }
            _ => false,
        };
        let cofactor_one = cofactor.is_none_or(|value| strip_zeros(value) == [1]);
        if same(a, a_hex) && same(b, b_hex) && same(order, n_hex) && base_matches && cofactor_one {
            Ok(curve)
        } else {
            Err(unsupported())
        }
    }

    /// Byte length of a field element, and so of a scalar and of each point coordinate.
    pub fn field_len(self) -> usize {
        dispatch!(self, field_len())
    }

    /// The field prime, which `elliptic-curve` does not expose generically.
    fn prime(self) -> Vec<u8> {
        self.field_element(self.domain()[0])
    }

    /// A value of the domain table as a field-length big-endian string.
    fn field_element(self, hex: &str) -> Vec<u8> {
        let bytes = hex::decode(hex).unwrap_or_default();
        let len = self.field_len();
        let mut out = vec![0u8; len.saturating_sub(bytes.len())];
        out.extend_from_slice(&bytes[bytes.len().saturating_sub(len)..]);
        out
    }

    /// A uniformly random non-zero scalar, wiped on drop.
    pub fn random_scalar<E: Entropy + ?Sized>(
        self,
        entropy: &mut E,
    ) -> Result<Zeroizing<Vec<u8>>, EmrtdError> {
        dispatch!(self, random_scalar(entropy))
    }

    /// `scalar · G`.
    pub fn base_mul(self, scalar: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        dispatch!(self, base_mul(scalar))
    }

    /// `scalar · point`. Rejects points off the curve and a result at infinity.
    pub fn mul(self, point: &[u8], scalar: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        dispatch!(self, mul(point, scalar))
    }

    /// The PACE generic mapping `Ĝ = nonce · G + shared`, the nonce taken modulo the order.
    pub fn map_generic(self, nonce: &[u8], shared: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        dispatch!(self, map_generic(nonce, shared))
    }

    /// ECDSA verification of `(r, s)` over an already-computed `digest`, for any hash: documents
    /// pair curves and hashes freely (SHA-1 on a 256-bit curve, SHA-512 on a 384-bit one).
    #[cfg(feature = "verify")]
    pub fn ecdsa_verify(self, public: &[u8], digest: &[u8], r: &[u8], s: &[u8]) -> bool {
        if let Some(params) = self.params() {
            return params.ecdsa_verify(public, digest, r, s);
        }
        let verified = match self {
            Curve::P256 => ecdsa_verify::<p256::NistP256>(public, digest, r, s),
            Curve::BrainpoolP256r1 => ecdsa_verify::<bp256::BrainpoolP256r1>(public, digest, r, s),
            Curve::P384 => ecdsa_verify::<p384::NistP384>(public, digest, r, s),
            Curve::BrainpoolP384r1 => ecdsa_verify::<bp384::BrainpoolP384r1>(public, digest, r, s),
            _ => ecdsa_verify::<p521::NistP521>(public, digest, r, s),
        };
        verified.unwrap_or(false)
    }

    /// The x coordinate of an uncompressed point, which is the ECDH shared secret.
    pub fn x_coordinate(self, point: &[u8]) -> Result<&[u8], EmrtdError> {
        let len = self.field_len();
        match point {
            [0x04, coordinates @ ..] if coordinates.len() == 2 * len => Ok(&coordinates[..len]),
            _ => Err(EmrtdError::InvalidPoint),
        }
    }
}

fn strip_zeros(bytes: &[u8]) -> &[u8] {
    &bytes[bytes.iter().take_while(|byte| **byte == 0).count()..]
}

fn field_len<C: CurveArithmetic>() -> usize {
    FieldBytes::<C>::default().len()
}

fn random_scalar<C: CurveArithmetic>(
    entropy: &mut (impl Entropy + ?Sized),
) -> Result<Zeroizing<Vec<u8>>, EmrtdError> {
    // Rejection sampling over the bit length of the order, so P-521 (a 521-bit order in a 66-byte
    // string) does not reject 127 draws out of 128.
    let excess_bits = (field_len::<C>() * 8).saturating_sub(C::ORDER.bit_width() as usize);
    let mask = 0xFFu8.checked_shr(excess_bits as u32).unwrap_or(0);
    let mut bytes = Zeroizing::new(FieldBytes::<C>::default());
    for _ in 0..64 {
        entropy.fill(&mut bytes)?;
        bytes[0] &= mask;
        if let Some(mut candidate) =
            Option::<NonZeroScalar<C>>::from(NonZeroScalar::<C>::from_repr(*bytes))
        {
            candidate.zeroize();
            return Ok(Zeroizing::new(bytes.to_vec()));
        }
    }
    Err(EmrtdError::Entropy)
}

/// Left-pads `bytes` to the field length and reduces nothing: values at or above the order fail.
/// Wiped on drop, since most scalars here are private keys or the PACE nonce.
fn scalar<C: CurveArithmetic>(bytes: &[u8]) -> Result<Zeroizing<Scalar<C>>, EmrtdError> {
    let mut repr = Zeroizing::new(FieldBytes::<C>::default());
    let offset = repr
        .len()
        .checked_sub(bytes.len())
        .ok_or(EmrtdError::InvalidPoint)?;
    repr[offset..].copy_from_slice(bytes);
    Option::from(Scalar::<C>::from_repr(*repr))
        .map(Zeroizing::new)
        .ok_or(EmrtdError::InvalidPoint)
}

fn decode<C>(bytes: &[u8]) -> Result<ProjectivePoint<C>, EmrtdError>
where
    C: CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    // Rejects the identity and anything off the curve.
    AffinePoint::<C>::from_sec1_bytes(bytes)
        .map(ProjectivePoint::<C>::from)
        .map_err(|_| EmrtdError::InvalidPoint)
}

fn encode<C>(point: ProjectivePoint<C>) -> Result<Vec<u8>, EmrtdError>
where
    C: CurveArithmetic,
    AffinePoint<C>: ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    if bool::from(point.is_identity()) {
        return Err(EmrtdError::InvalidPoint);
    }
    let affine: AffinePoint<C> = point.into();
    Ok(affine.to_sec1_point(false).as_bytes().to_vec())
}

fn base_mul<C>(k: &[u8]) -> Result<Vec<u8>, EmrtdError>
where
    C: CurveArithmetic,
    AffinePoint<C>: ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    encode::<C>(ProjectivePoint::<C>::generator() * *scalar::<C>(k)?)
}

fn mul<C>(point: &[u8], k: &[u8]) -> Result<Vec<u8>, EmrtdError>
where
    C: CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    encode::<C>(decode::<C>(point)? * *scalar::<C>(k)?)
}

fn map_generic<C>(nonce: &[u8], shared: &[u8]) -> Result<Vec<u8>, EmrtdError>
where
    C: CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    // The nonce is a multiplier, not a private key: reduced modulo the order, any length. A
    // multiple of the order maps to the shared point itself.
    let nonce = Zeroizing::new(reduce::<C>(nonce));
    encode::<C>(ProjectivePoint::<C>::generator() * *nonce + decode::<C>(shared)?)
}

/// Interprets big-endian bytes as an integer modulo the group order, folding them in a byte at
/// a time inside the scalar field, which reduces as it goes.
fn reduce<C: CurveArithmetic>(bytes: &[u8]) -> Scalar<C> {
    use elliptic_curve::Field;
    let radix = Scalar::<C>::from(256u64);
    bytes.iter().fold(Scalar::<C>::ZERO, |acc, byte| {
        acc * radix + Scalar::<C>::from(*byte as u64)
    })
}

#[cfg(feature = "verify")]
fn ecdsa_verify<C>(public: &[u8], digest: &[u8], r: &[u8], s: &[u8]) -> Result<bool, EmrtdError>
where
    C: CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    use elliptic_curve::Field;
    let strip = |bytes: &[u8]| {
        let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
        bytes[zeros..].to_vec()
    };
    // r and s must lie in [1, n − 1]: `scalar` rejects anything at or above the order.
    let (r, s) = (*scalar::<C>(&strip(r))?, *scalar::<C>(&strip(s))?);
    if bool::from(r.is_zero()) || bool::from(s.is_zero()) {
        return Ok(false);
    }
    // bits2int: the leftmost bits of the digest, as many as the order has. Every supported order
    // is byte aligned except P-521's, which no digest reaches.
    let order_len = (C::ORDER.bit_width() as usize).div_ceil(8);
    let e = reduce::<C>(&digest[..digest.len().min(order_len)]);

    let w = Option::<Scalar<C>>::from(s.invert()).ok_or(EmrtdError::InvalidPoint)?;
    let point = ProjectivePoint::<C>::generator() * (e * w) + decode::<C>(public)? * (r * w);
    let encoded = encode::<C>(point)?;
    let x = &encoded[1..1 + field_len::<C>()];
    Ok(reduce::<C>(x) == r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_prime_fills_its_field_and_finds_its_curve() {
        for curve in Curve::ALL {
            let prime = curve.prime();
            assert_eq!(prime.len(), curve.field_len(), "{curve:?}");
            assert_eq!(Curve::from_prime(&prime), Ok(curve));
            // DER prefixes a zero when the top bit is set.
            let der = [vec![0x00], prime].concat();
            assert_eq!(Curve::from_prime(&der), Ok(curve));
        }
    }

    #[test]
    fn the_mapping_nonce_is_taken_modulo_the_order() {
        use num_bigint::BigUint;
        for curve in Curve::ALL {
            let n = BigUint::parse_bytes(curve.domain()[5].as_bytes(), 16).unwrap();
            let shared = curve.base_mul(&[7]).unwrap();
            let one = curve.map_generic(&[1], &shared).unwrap();
            let n_plus_one = (&n + 1u8).to_bytes_be();
            assert_eq!(
                curve.map_generic(&n_plus_one, &shared),
                Ok(one),
                "{curve:?}"
            );
            // A multiple of the order maps to the shared point itself.
            assert_eq!(
                curve.map_generic(&n.to_bytes_be(), &shared),
                Ok(shared.clone()),
                "{curve:?}"
            );
            // An AES-256 nonce is 32 bytes, longer than a P-192 or P-224 scalar.
            assert!(curve.map_generic(&[0xA5; 32], &shared).is_ok(), "{curve:?}");
        }
    }

    #[test]
    fn explicit_parameters_take_a_compressed_base_point() {
        for curve in Curve::ALL {
            let [p, a, b, gx, gy, n] = curve.domain().map(|hex| curve.field_element(hex));
            let odd = gy.last().unwrap() & 1 == 1;
            let compressed = [vec![if odd { 0x03 } else { 0x02 }], gx.clone()].concat();
            assert_eq!(
                Curve::from_explicit(&p, &a, &b, &compressed, &n, Some(&[1])),
                Ok(curve)
            );
            let wrong_parity = [vec![if odd { 0x02 } else { 0x03 }], gx].concat();
            assert!(Curve::from_explicit(&p, &a, &b, &wrong_parity, &n, None).is_err());
            let uncompressed = curve.base_mul(&[1]).unwrap();
            assert!(Curve::from_explicit(&p, &a, &b, &uncompressed, &n, Some(&[2])).is_err());
        }
    }

    #[test]
    fn scalars_at_or_above_the_order_are_rejected() {
        for curve in Curve::ALL {
            assert_eq!(
                curve.base_mul(&vec![0xFF; curve.field_len()]),
                Err(EmrtdError::InvalidPoint)
            );
            assert_eq!(curve.base_mul(&[0]), Err(EmrtdError::InvalidPoint));
        }
    }
}
