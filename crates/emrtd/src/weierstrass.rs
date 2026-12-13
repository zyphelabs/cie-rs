//! Short Weierstrass arithmetic over big integers, for the standardized PACE curves that have no
//! RustCrypto implementation: secp192r1, brainpoolP192r1, secp224r1, brainpoolP224r1,
//! brainpoolP320r1 and brainpoolP512r1 (ICAO 9303 part 11 §9.5.1, ids 8–11, 14 and 17).
//!
//! Affine coordinates and a modular inverse per step: slower than the typed curves and not
//! constant time, which is acceptable for what it serves — ephemeral keys used once, on the
//! terminal side, for one session with one card.

use num_bigint::BigUint;
use zeroize::Zeroizing;

use crate::error::EmrtdError;
use crate::transport::Entropy;

/// Domain parameters `(p, a, b, G, n)`, cofactor 1.
pub struct Params {
    p: BigUint,
    a: BigUint,
    b: BigUint,
    g: Point,
    n: BigUint,
    /// Byte length of a field element.
    len: usize,
}

#[derive(Clone, PartialEq, Eq)]
enum Point {
    Infinity,
    Affine(BigUint, BigUint),
}

impl Params {
    /// From big-endian hex strings, as the standards print them.
    pub fn from_hex(p: &str, a: &str, b: &str, gx: &str, gy: &str, n: &str) -> Self {
        let int = |hex: &str| BigUint::parse_bytes(hex.as_bytes(), 16).unwrap_or_default();
        let p = int(p);
        let len = (p.bits() as usize).div_ceil(8);
        Self {
            a: int(a),
            b: int(b),
            g: Point::Affine(int(gx), int(gy)),
            n: int(n),
            p,
            len,
        }
    }

    pub fn field_len(&self) -> usize {
        self.len
    }

    /// A uniformly random scalar in `[1, n − 1]`, field-length big-endian.
    pub fn random_scalar<E: Entropy + ?Sized>(
        &self,
        entropy: &mut E,
    ) -> Result<Zeroizing<Vec<u8>>, EmrtdError> {
        let excess_bits = (self.len * 8).saturating_sub(self.n.bits() as usize);
        let mask = 0xFFu8.checked_shr(excess_bits as u32).unwrap_or(0);
        let mut bytes = Zeroizing::new(vec![0u8; self.len]);
        for _ in 0..64 {
            entropy.fill(&mut bytes)?;
            bytes[0] &= mask;
            let candidate = BigUint::from_bytes_be(&bytes);
            if candidate.bits() != 0 && candidate < self.n {
                return Ok(bytes);
            }
        }
        Err(EmrtdError::Entropy)
    }

    pub fn base_mul(&self, scalar: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        let k = self.scalar(scalar)?;
        self.encode(&self.mul_point(&self.g, &k))
    }

    pub fn mul(&self, point: &[u8], scalar: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        let k = self.scalar(scalar)?;
        self.encode(&self.mul_point(&self.decode(point)?, &k))
    }

    /// `nonce · G + shared`. The nonce is a multiplier, not a private key: it is taken modulo
    /// the order, whatever its length, and a multiple of the order maps to `shared` itself.
    pub fn map_generic(&self, nonce: &[u8], shared: &[u8]) -> Result<Vec<u8>, EmrtdError> {
        let s = BigUint::from_bytes_be(nonce) % &self.n;
        let mapped = self.add(&self.mul_point(&self.g, &s), &self.decode(shared)?);
        self.encode(&mapped)
    }

    /// ECDSA verification over an already computed digest; see [`crate::ec::Curve::ecdsa_verify`].
    #[cfg(feature = "verify")]
    pub fn ecdsa_verify(&self, public: &[u8], digest: &[u8], r: &[u8], s: &[u8]) -> bool {
        let (r, s) = (BigUint::from_bytes_be(r), BigUint::from_bytes_be(s));
        if r.bits() == 0 || s.bits() == 0 || r >= self.n || s >= self.n {
            return false;
        }
        let Ok(q) = self.decode(public) else {
            return false;
        };
        // bits2int: the leftmost bits of the digest, as many as the order has.
        let order_bits = self.n.bits() as usize;
        let mut e = BigUint::from_bytes_be(digest);
        let digest_bits = digest.len() * 8;
        if digest_bits > order_bits {
            e >>= digest_bits - order_bits;
        }
        let Some(w) = s.modinv(&self.n) else {
            return false;
        };
        let u1 = (&e * &w) % &self.n;
        let u2 = (&r * &w) % &self.n;
        match self.add(&self.mul_point(&self.g, &u1), &self.mul_point(&q, &u2)) {
            Point::Infinity => false,
            Point::Affine(x, _) => x % &self.n == r,
        }
    }

    /// Left-pads to the field length; rejects values at or above the order.
    fn scalar(&self, bytes: &[u8]) -> Result<BigUint, EmrtdError> {
        if bytes.len() > self.len {
            return Err(EmrtdError::InvalidPoint);
        }
        let k = BigUint::from_bytes_be(bytes);
        if k >= self.n {
            return Err(EmrtdError::InvalidPoint);
        }
        Ok(k)
    }

    /// Uncompressed SEC1; rejects coordinates outside the field and points off the curve.
    fn decode(&self, bytes: &[u8]) -> Result<Point, EmrtdError> {
        let [0x04, coordinates @ ..] = bytes else {
            return Err(EmrtdError::InvalidPoint);
        };
        if coordinates.len() != 2 * self.len {
            return Err(EmrtdError::InvalidPoint);
        }
        let x = BigUint::from_bytes_be(&coordinates[..self.len]);
        let y = BigUint::from_bytes_be(&coordinates[self.len..]);
        if x >= self.p || y >= self.p {
            return Err(EmrtdError::InvalidPoint);
        }
        let left = (&y * &y) % &self.p;
        let right = (&x * &x * &x + &self.a * &x + &self.b) % &self.p;
        if left != right {
            return Err(EmrtdError::InvalidPoint);
        }
        Ok(Point::Affine(x, y))
    }

    fn encode(&self, point: &Point) -> Result<Vec<u8>, EmrtdError> {
        match point {
            Point::Infinity => Err(EmrtdError::InvalidPoint),
            Point::Affine(x, y) => Ok([vec![0x04], pad(x, self.len), pad(y, self.len)].concat()),
        }
    }

    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        ((a + &self.p) - (b % &self.p)) % &self.p
    }

    fn div(&self, numerator: &BigUint, denominator: &BigUint) -> Option<BigUint> {
        Some((numerator * denominator.modinv(&self.p)?) % &self.p)
    }

    fn add(&self, left: &Point, right: &Point) -> Point {
        let (Point::Affine(x1, y1), Point::Affine(x2, y2)) = (left, right) else {
            return if *left == Point::Infinity {
                right.clone()
            } else {
                left.clone()
            };
        };
        if x1 == x2 {
            return if ((y1 + y2) % &self.p).bits() == 0 {
                Point::Infinity
            } else {
                self.double(left)
            };
        }
        let Some(lambda) = self.div(&self.sub(y2, y1), &self.sub(x2, x1)) else {
            return Point::Infinity;
        };
        let x3 = self.sub(&self.sub(&(&lambda * &lambda), x1), x2);
        let y3 = self.sub(&(&lambda * self.sub(x1, &x3)), y1);
        Point::Affine(x3, y3)
    }

    fn double(&self, point: &Point) -> Point {
        let Point::Affine(x, y) = point else {
            return Point::Infinity;
        };
        if y.bits() == 0 {
            return Point::Infinity;
        }
        let numerator = (BigUint::from(3u8) * x * x + &self.a) % &self.p;
        let Some(lambda) = self.div(&numerator, &((BigUint::from(2u8) * y) % &self.p)) else {
            return Point::Infinity;
        };
        let x3 = self.sub(&(&lambda * &lambda), &((BigUint::from(2u8) * x) % &self.p));
        let y3 = self.sub(&(&lambda * self.sub(x, &x3)), y);
        Point::Affine(x3, y3)
    }

    fn mul_point(&self, point: &Point, k: &BigUint) -> Point {
        let mut result = Point::Infinity;
        for bit in (0..k.bits()).rev() {
            result = self.double(&result);
            if k.bit(bit) {
                result = self.add(&result, point);
            }
        }
        result
    }
}

/// `value` as a big-endian string of exactly `len` bytes.
pub(crate) fn pad(value: &BigUint, len: usize) -> Vec<u8> {
    let bytes = if value.bits() == 0 {
        Vec::new()
    } else {
        value.to_bytes_be()
    };
    let mut out = vec![0u8; len.saturating_sub(bytes.len())];
    out.extend_from_slice(&bytes[bytes.len().saturating_sub(len)..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_keeps_leading_zeros() {
        assert_eq!(pad(&BigUint::from(1u8), 3), vec![0, 0, 1]);
        assert_eq!(pad(&BigUint::default(), 2), vec![0, 0]);
    }
}
