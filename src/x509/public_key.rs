//! Parsing of `SubjectPublicKeyInfo`s into [`SimplePublicKey`]s.

use color_eyre::eyre::{bail, eyre, Result};
use p256::elliptic_curve;
use serde::{Serialize, Serializer};
use x509_parser::{
    der_parser::asn1_rs::{Any, FromDer, Tag},
    prelude::SubjectPublicKeyInfo,
    public_key::{PublicKey, RSAPublicKey},
};

use super::{bignum, SimplePublicKey, SimplePublicKeyKind};
use crate::pem::encode_pem;

/// The OIDs of the types of key in a `SubjectPublicKeyInfo`.
pub(crate) mod key_type {
    pub const RSA: &str = "1.2.840.113549.1.1.1";
    pub const DSA: &str = "1.2.840.10040.4.1";
    pub const EC: &str = "1.2.840.10045.2.1";
    pub const ED25519: &str = "1.3.101.112";
}

/// The type of a public key.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyType {
    #[default]
    Rsa,
    Dsa,
    Ec,
    Ed25519,
}

impl KeyType {
    pub fn name(self) -> &'static str {
        match self {
            KeyType::Rsa => "RSA",
            KeyType::Dsa => "DSA",
            KeyType::Ec => "EC",
            KeyType::Ed25519 => "Ed25519",
        }
    }
}

impl Serialize for KeyType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl SimplePublicKey {
    /// Parses a DER encoded `SubjectPublicKeyInfo`.
    ///
    /// Supports the key types BoringSSL does: RSA, DSA, Ed25519 and EC keys
    /// on P-224, P-256, P-384 and P-521.
    pub fn from_spki_der(der: &[u8]) -> Result<Self> {
        let (_, spki) = SubjectPublicKeyInfo::from_der(der)
            .map_err(|e| eyre!("parsing SubjectPublicKeyInfo: {e}"))?;
        let algorithm = spki.algorithm.algorithm.to_id_string();

        let (bits, key_type, kind) = match algorithm.as_str() {
            key_type::RSA => {
                let PublicKey::RSA(rsa) = spki.parsed()? else {
                    bail!("invalid RSA public key");
                };
                (bignum::num_bits(rsa.modulus), KeyType::Rsa, rsa_kind(&rsa))
            }
            key_type::DSA => {
                let params = spki
                    .algorithm
                    .parameters
                    .as_ref()
                    .ok_or_else(|| eyre!("DSA public key without parameters"))?;
                let [p, q, g] = dsa_parameters(params)?;
                let y = integer(&spki.subject_public_key.data)?;
                let kind = SimplePublicKeyKind::DSA {
                    size: dsa_size(q) * 8,
                    p: bignum::hex(p),
                    q: bignum::hex(q),
                    g: bignum::hex(g),
                    key: bignum::hex(y),
                };
                (bignum::num_bits(p), KeyType::Dsa, kind)
            }
            key_type::EC => {
                // Like BoringSSL, only named curves are supported here, unlike
                // for private keys.
                let curve = spki
                    .algorithm
                    .parameters
                    .as_ref()
                    .and_then(|params| params.as_oid().ok())
                    .ok_or_else(|| eyre!("EC public key without a named curve"))?;
                let curve = Curve::from_oid(&curve.to_id_string())?;
                let kind = SimplePublicKeyKind::EC {
                    group: curve,
                    key: hex::encode(curve.compress_point(&spki.subject_public_key.data)?),
                };
                (curve.bits(), KeyType::Ec, kind)
            }
            key_type::ED25519 => {
                let key: &[u8] = &spki.subject_public_key.data;
                if key.len() != 32 {
                    bail!("Ed25519 public key is {} bytes, not 32", key.len());
                }
                let kind = SimplePublicKeyKind::Ed25519 {
                    pub_key: hex::encode(key),
                };
                (253, KeyType::Ed25519, kind)
            }
            _ => bail!("unsupported public key algorithm: {algorithm}"),
        };

        Ok(SimplePublicKey {
            bits,
            key_type,
            kind,
            pem: encode_pem("PUBLIC KEY", der),
        })
    }
}

impl SimplePublicKey {
    /// Parses a DER encoded PKCS#1 `RSAPublicKey`.
    pub fn from_rsa_public_key_der(der: &[u8]) -> Result<Self> {
        let (_, rsa) =
            RSAPublicKey::from_der(der).map_err(|e| eyre!("parsing RSA public key: {e}"))?;

        Ok(SimplePublicKey {
            bits: bignum::num_bits(rsa.modulus),
            key_type: KeyType::Rsa,
            kind: rsa_kind(&rsa),
            pem: encode_pem("RSA PUBLIC KEY", der),
        })
    }
}

fn rsa_kind(rsa: &RSAPublicKey) -> SimplePublicKeyKind {
    SimplePublicKeyKind::RSA {
        size: bignum::num_bytes(rsa.modulus) * 8,
        modulus: hex::encode(bignum::minimal(rsa.modulus)),
        exponent: bignum::decimal(rsa.exponent),
    }
}

/// The elliptic curves BoringSSL supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Curve {
    P224,
    P256,
    P384,
    P521,
}

impl Curve {
    /// The curve with an OID in dotted form, e.g. `1.2.840.10045.3.1.7`.
    pub(crate) fn from_oid(oid: &str) -> Result<Self> {
        Ok(match oid {
            "1.3.132.0.33" => Curve::P224,
            "1.2.840.10045.3.1.7" => Curve::P256,
            "1.3.132.0.34" => Curve::P384,
            "1.3.132.0.35" => Curve::P521,
            other => bail!("unsupported curve: {other}"),
        })
    }

    pub(crate) fn oid(self) -> &'static str {
        match self {
            Curve::P224 => "1.3.132.0.33",
            Curve::P256 => "1.2.840.10045.3.1.7",
            Curve::P384 => "1.3.132.0.34",
            Curve::P521 => "1.3.132.0.35",
        }
    }

    /// The curve's NIST name, which is also what `pls connect` shows for a
    /// key exchange on it.
    pub fn name(self) -> &'static str {
        match self {
            Curve::P224 => "P-224",
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
            Curve::P521 => "P-521",
        }
    }

    /// The size of the group order in bits.
    pub(crate) fn bits(self) -> usize {
        match self {
            Curve::P224 => 224,
            Curve::P256 => 256,
            Curve::P384 => 384,
            Curve::P521 => 521,
        }
    }

    /// Validates a SEC1 encoded point and returns it in compressed form.
    pub(crate) fn compress_point(self, point: &[u8]) -> Result<Vec<u8>> {
        fn compress<C>(point: &[u8]) -> Result<Vec<u8>>
        where
            C: elliptic_curve::CurveArithmetic,
            C::AffinePoint:
                elliptic_curve::sec1::FromEncodedPoint<C> + elliptic_curve::sec1::ToEncodedPoint<C>,
            elliptic_curve::FieldBytesSize<C>: elliptic_curve::sec1::ModulusSize,
        {
            // BoringSSL only supports the compressed and uncompressed forms.
            if !matches!(point.first(), Some(0x02..=0x04)) {
                bail!("invalid EC point");
            }
            let key = elliptic_curve::PublicKey::<C>::from_sec1_bytes(point)
                .map_err(|_| eyre!("invalid EC point"))?;
            Ok(
                elliptic_curve::sec1::ToEncodedPoint::to_encoded_point(&key, true)
                    .as_bytes()
                    .to_vec(),
            )
        }

        match self {
            Curve::P224 => compress::<p224::NistP224>(point),
            Curve::P256 => compress::<p256::NistP256>(point),
            Curve::P384 => compress::<p384::NistP384>(point),
            Curve::P521 => compress::<p521::NistP521>(point),
        }
    }
}

impl Serialize for Curve {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

/// The `p`, `q` and `g` of `Dss-Parms`.
fn dsa_parameters<'a>(params: &'a Any<'a>) -> Result<[&'a [u8]; 3]> {
    if params.tag() != Tag::Sequence {
        bail!("DSA parameters aren't a SEQUENCE");
    }
    let mut data = params.data;
    let mut next = || -> Result<&'a [u8]> {
        let (rest, value) = Any::from_der(data).map_err(|e| eyre!("DSA parameters: {e}"))?;
        data = rest;
        integer_contents(&value)
    };
    Ok([next()?, next()?, next()?])
}

/// The contents of a DER INTEGER.
fn integer(der: &[u8]) -> Result<&[u8]> {
    let (_, value) = Any::from_der(der).map_err(|e| eyre!("parsing INTEGER: {e}"))?;
    integer_contents(&value)
}

fn integer_contents<'a>(value: &Any<'a>) -> Result<&'a [u8]> {
    if value.tag() != Tag::Integer {
        bail!("expected an INTEGER, found {}", value.tag());
    }
    if value.data.first().is_some_and(|b| b & 0x80 != 0) {
        bail!("negative INTEGER");
    }
    Ok(value.data)
}

/// `DSA_size`: the maximum size of a DER encoded DSA signature in bytes.
pub(crate) fn dsa_size(q: &[u8]) -> usize {
    fn der_len_len(len: usize) -> usize {
        if len < 0x80 {
            1
        } else {
            1 + (usize::BITS as usize - len.leading_zeros() as usize).div_ceil(8)
        }
    }

    let order_len = bignum::num_bytes(q);
    let integer_len = 1 + der_len_len(order_len + 1) + 1 + order_len;
    let value_len = 2 * integer_len;
    1 + der_len_len(value_len) + value_len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_compressed_and_uncompressed_points() {
        // The P-256 generator.
        let x = hex::decode("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
            .unwrap();
        let y = hex::decode("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
            .unwrap();

        let compressed = [&[0x03], x.as_slice()].concat();
        let uncompressed = [&[0x04], x.as_slice(), y.as_slice()].concat();
        let compact = [&[0x05], x.as_slice()].concat();

        let curve = Curve::P256;
        assert_eq!(curve.compress_point(&compressed).unwrap(), compressed);
        assert_eq!(curve.compress_point(&uncompressed).unwrap(), compressed);
        assert!(curve.compress_point(&compact).is_err());
    }
}
