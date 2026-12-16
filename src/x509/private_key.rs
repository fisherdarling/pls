//! Parsing of PKCS#8, PKCS#1 and SEC1 private keys into
//! [`SimplePrivateKey`]s, like BoringSSL does.

use color_eyre::eyre::{bail, ensure, eyre, Result};
use der::{
    asn1::{AnyRef, BitStringRef, ObjectIdentifier, OctetStringRef, UintRef},
    Decode, Encode, Reader, SliceReader, Tag, TagNumber, Tagged,
};
use num_bigint::BigUint;
use p256::elliptic_curve::{
    ff::{Field, PrimeField},
    generic_array::typenum::Unsigned,
    sec1::{FromEncodedPoint, ModulusSize, ToEncodedPoint},
    CurveArithmetic, FieldBytes, FieldBytesSize, PublicKey, SecretKey,
};
use pkcs1::RsaPrivateKey;
use pkcs8::{AlgorithmIdentifierRef, PrivateKeyInfo};
use primeorder::PrimeCurveParams;

use super::{
    bignum,
    public_key::{dsa_size, key_type, Curve},
    SimplePrivateKey, SimplePrivateKeyKind,
};
use crate::pem::encode_pem;

const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";

impl SimplePrivateKey {
    /// Parses a DER encoded private key like BoringSSL's `d2i_AutoPrivateKey`:
    /// as a PKCS#8 `PrivateKeyInfo` or, failing that, as a legacy SEC1 EC,
    /// DSA or PKCS#1 RSA key, guessed by the number of fields.
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let der = first_element(der)?;
        Self::from_pkcs8_der(der).or_else(|err| {
            let legacy = match num_elements(der) {
                4 => Self::from_sec1_der(der),
                6 => Self::from_dsa_der(der),
                _ => Self::from_pkcs1_der(der),
            };
            legacy.map_err(|_| err)
        })
    }

    /// Parses a DER encoded PKCS#1 `RSAPrivateKey`, like `d2i_RSAPrivateKey`.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self> {
        let key = RsaPrivateKey::from_der(first_element(der)?)
            .map_err(|e| eyre!("parsing RSAPrivateKey: {e}"))?;
        rsa(key)
    }

    /// Parses a DER encoded SEC1 `ECPrivateKey` with the curve's parameters,
    /// like `d2i_ECPrivateKey`.
    pub fn from_sec1_der(der: &[u8]) -> Result<Self> {
        ec(None, EcPrivateKey::from_der(first_element(der)?)?)
    }

    /// Parses a PKCS#8 `PrivateKeyInfo`, like `EVP_parse_private_key`.
    ///
    /// Supports the key types BoringSSL does, except X25519: RSA, DSA, Ed25519
    /// and EC keys on P-224, P-256, P-384 and P-521.
    fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let info =
            PrivateKeyInfo::from_der(der).map_err(|e| eyre!("parsing PrivateKeyInfo: {e}"))?;
        // BoringSSL only supports version 1, without the public key.
        ensure!(info.public_key.is_none(), "unsupported PKCS#8 version");
        let params = info.algorithm.parameters;
        let algorithm = info.algorithm.oid.to_string();

        match algorithm.as_str() {
            RSA_ENCRYPTION => {
                ensure!(params == Some(AnyRef::NULL), "invalid RSA parameters");
                let key = RsaPrivateKey::from_der(info.private_key)
                    .map_err(|e| eyre!("parsing RSAPrivateKey: {e}"))?;
                rsa(key)
            }
            key_type::DSA => {
                let params = params.ok_or_else(|| eyre!("DSA private key without parameters"))?;
                let [p, q, g] = params
                    .sequence(|reader| Ok([reader.decode()?, reader.decode()?, reader.decode()?]))
                    .map_err(|e| eyre!("parsing DSA parameters: {e}"))?;
                let x = UintRef::from_der(info.private_key)
                    .map_err(|e| eyre!("parsing DSA private key: {e}"))?;
                dsa(p, q, g, None, x)
            }
            key_type::EC => {
                let params = params.ok_or_else(|| eyre!("EC private key without parameters"))?;
                let curve = curve_from_parameters(params)?;
                ec(Some(curve), EcPrivateKey::from_der(info.private_key)?)
            }
            key_type::ED25519 => {
                ensure!(params.is_none(), "invalid Ed25519 parameters");
                let seed = OctetStringRef::from_der(info.private_key)
                    .map_err(|e| eyre!("parsing Ed25519 private key: {e}"))?;
                let seed = seed
                    .as_bytes()
                    .try_into()
                    .map_err(|_| eyre!("Ed25519 private key is {} bytes, not 32", seed.len()))?;
                ed25519(seed)
            }
            _ => bail!("unsupported private key algorithm: {algorithm}"),
        }
    }

    /// Parses a legacy `DSAPrivateKey`, like `DSA_parse_private_key`.
    fn from_dsa_der(der: &[u8]) -> Result<Self> {
        let [p, q, g, y, x] = AnyRef::from_der(der)
            .and_then(|key| {
                key.sequence(|reader| {
                    if u8::decode(reader)? != 0 {
                        return Err(Tag::Integer.value_error());
                    }
                    Ok([
                        reader.decode()?,
                        reader.decode()?,
                        reader.decode()?,
                        reader.decode()?,
                        reader.decode()?,
                    ])
                })
            })
            .map_err(|e| eyre!("parsing DSAPrivateKey: {e}"))?;
        dsa(p, q, g, Some(y), x)
    }
}

/// Builds an RSA key after checking it like BoringSSL's `RSA_check_key`.
fn rsa(key: RsaPrivateKey) -> Result<SimplePrivateKey> {
    ensure!(
        key.other_prime_infos.is_none(),
        "multi-prime RSA keys are unsupported"
    );

    let int = |value: UintRef| BigUint::from_bytes_be(value.as_bytes());
    let [n, e, d, p, q, dmp1, dmq1, iqmp] = [
        key.modulus,
        key.public_exponent,
        key.private_exponent,
        key.prime1,
        key.prime2,
        key.exponent1,
        key.exponent2,
        key.coefficient,
    ]
    .map(int);

    // `rsa_check_public_key`
    ensure!(n.bits() <= 16 * 1024, "RSA modulus too large");
    ensure!(n.bit(0), "RSA modulus is even");
    ensure!(
        e.bits() >= 2 && e.bit(0) && e.bits() <= 33,
        "bad RSA public exponent"
    );
    ensure!(n.bits() > 33, "RSA key too small");

    ensure!(d < n, "RSA private exponent out of range");
    ensure!(p < n && q < n && &p * &q == n, "RSA modulus isn't p * q");
    // n is odd, so p and q are odd and, being less than n, greater than 1.
    // Neither p - 1 nor q - 1 is zero.
    let one = BigUint::from(1u8);
    let (pm1, qm1) = (&p - 1u8, &q - 1u8);
    let de = &d * &e;
    ensure!(
        &de % &pm1 == one && &de % &qm1 == one,
        "RSA d * e isn't 1 mod p - 1 and q - 1"
    );
    let is_inverse =
        |a: &BigUint, inverse: &BigUint, m: &BigUint| inverse < m && a * inverse % m == one;
    ensure!(
        is_inverse(&e, &dmp1, &pm1) && is_inverse(&e, &dmq1, &qm1) && is_inverse(&q, &iqmp, &p),
        "RSA CRT values are incorrect"
    );

    let kind = SimplePrivateKeyKind::RSA {
        size: bignum::num_bytes(key.modulus.as_bytes()) * 8,
        modulus: hex::encode(bignum::minimal(key.modulus.as_bytes())),
        exponent: bignum::decimal(key.public_exponent.as_bytes()),
        key: bignum::hex(key.private_exponent.as_bytes()),
        p: bignum::hex(key.prime1.as_bytes()),
        q: bignum::hex(key.prime2.as_bytes()),
    };
    // Like `rsa_priv_encode`.
    let algorithm = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap(RSA_ENCRYPTION),
        parameters: Some(AnyRef::NULL),
    };
    let pem = pkcs8_pem(algorithm, &key.to_der()?)?;

    Ok(SimplePrivateKey {
        bits: bignum::num_bits(key.modulus.as_bytes()),
        kind,
        pem,
    })
}

/// Builds a DSA key after checking it like BoringSSL's `dsa_check_key`. The
/// public key, if not given, is computed from the private key `x`.
fn dsa(
    p: UintRef,
    q: UintRef,
    g: UintRef,
    y: Option<UintRef>,
    x: UintRef,
) -> Result<SimplePrivateKey> {
    let int = |value: UintRef| BigUint::from_bytes_be(value.as_bytes());
    let zero = BigUint::ZERO;
    let (p_int, q_int, g_int, x_int) = (int(p), int(q), int(g), int(x));

    ensure!(
        p_int.bit(0) && q_int.bit(0) && q_int < p_int && g_int != zero && g_int < p_int,
        "invalid DSA parameters"
    );
    ensure!(
        matches!(q_int.bits(), 160 | 224 | 256),
        "invalid DSA q size"
    );
    ensure!(p_int.bits() <= 10000, "DSA modulus too large");
    if let Some(y) = y {
        let y = int(y);
        ensure!(y != zero && y < p_int, "invalid DSA public key");
    }
    ensure!(x_int != zero && x_int < q_int, "invalid DSA private key");

    let pub_key = match y {
        Some(y) => bignum::hex(y.as_bytes()),
        // Like `dsa_priv_decode`.
        None => bignum::hex(&g_int.modpow(&x_int, &p_int).to_bytes_be()),
    };
    let kind = SimplePrivateKeyKind::DSA {
        size: dsa_size(q.as_bytes()) * 8,
        p: bignum::hex(p.as_bytes()),
        q: bignum::hex(q.as_bytes()),
        g: bignum::hex(g.as_bytes()),
        pub_key,
        key: bignum::hex(x.as_bytes()),
    };
    // Like `dsa_priv_encode`.
    let params = [p.to_der()?, q.to_der()?, g.to_der()?].concat();
    let algorithm = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap(key_type::DSA),
        parameters: Some(AnyRef::new(Tag::Sequence, &params)?),
    };
    let pem = pkcs8_pem(algorithm, &x.to_der()?)?;

    Ok(SimplePrivateKey {
        bits: bignum::num_bits(p.as_bytes()),
        kind,
        pem,
    })
}

/// An `ECPrivateKey` from SEC1 (RFC 5915).
///
/// Parsed by hand rather than with the sec1 crate, which skips unknown
/// fields, so it's as strict as BoringSSL's `EC_KEY_parse_private_key`.
struct EcPrivateKey<'a> {
    private_key: &'a [u8],
    parameters: Option<AnyRef<'a>>,
    public_key: Option<&'a [u8]>,
}

impl<'a> EcPrivateKey<'a> {
    fn from_der(der: &'a [u8]) -> Result<Self> {
        let parse = |key: AnyRef<'a>| {
            key.sequence(|reader| {
                if u8::decode(reader)? != 1 {
                    return Err(Tag::Integer.value_error());
                }
                let private_key = OctetStringRef::decode(reader)?.as_bytes();
                let parameters = explicit(reader, 0)?.map(AnyRef::from_der).transpose()?;
                let public_key = explicit(reader, 1)?
                    .map(|bits| {
                        BitStringRef::from_der(bits)?
                            .as_bytes()
                            .ok_or_else(|| Tag::BitString.value_error())
                    })
                    .transpose()?;
                Ok(EcPrivateKey {
                    private_key,
                    parameters,
                    public_key,
                })
            })
        };
        AnyRef::from_der(der)
            .and_then(parse)
            .map_err(|e| eyre!("parsing ECPrivateKey: {e}"))
    }
}

/// The contents of the `[number]` EXPLICIT field next in `reader`, if any.
fn explicit<'a>(reader: &mut impl Reader<'a>, number: u8) -> der::Result<Option<&'a [u8]>> {
    let tag = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber::new(number),
    };
    if reader.is_finished() || reader.peek_tag()? != tag {
        return Ok(None);
    }
    Ok(Some(AnyRef::decode(reader)?.value()))
}

/// The curve of `ECParameters`, like `EC_KEY_parse_parameters`.
fn curve_from_parameters(params: AnyRef) -> Result<Curve> {
    if params.tag() == Tag::Sequence {
        return curve_from_explicit_parameters(params);
    }
    let oid = params
        .decode_as::<ObjectIdentifier>()
        .map_err(|e| eyre!("parsing EC parameters: {e}"))?;
    Curve::from_oid(&oid.to_string())
}

/// The curve of explicit `SpecifiedECDomain` parameters (RFC 3279), as
/// OpenSSL can write them. Like BoringSSL, only those of a named curve are
/// supported.
fn curve_from_explicit_parameters(params: AnyRef) -> Result<Curve> {
    const PRIME_FIELD: &str = "1.2.840.10045.1.1";
    // Leading zeros don't matter: some OpenSSL versions leave them out of a
    // and b.
    let int = BigUint::from_bytes_be;

    let parse = |reader: &mut SliceReader| {
        if u8::decode(reader)? != 1 {
            return Err(Tag::Integer.value_error());
        }
        let prime = reader.sequence(|field| {
            if ObjectIdentifier::decode(field)?.to_string() != PRIME_FIELD {
                return Err(Tag::ObjectIdentifier.value_error());
            }
            Ok(int(UintRef::decode(field)?.as_bytes()))
        })?;
        let [a, b] = reader.sequence(|curve| {
            let a = int(OctetStringRef::decode(curve)?.as_bytes());
            let b = int(OctetStringRef::decode(curve)?.as_bytes());
            // An optional seed, which is ignored.
            if !curve.is_finished() {
                AnyRef::decode(curve)?.tag().assert_eq(Tag::BitString)?;
            }
            Ok([a, b])
        })?;
        // The generator, which must be uncompressed.
        let [x, y] = match OctetStringRef::decode(reader)?.as_bytes() {
            [0x04, point @ ..] if point.len() % 2 == 0 => {
                let (x, y) = point.split_at(point.len() / 2);
                [int(x), int(y)]
            }
            _ => return Err(Tag::OctetString.value_error()),
        };
        let order = int(UintRef::decode(reader)?.as_bytes());
        // The cofactor is optional, but must be 1 if given.
        if !reader.is_finished() {
            let cofactor = AnyRef::decode(reader)?;
            cofactor.tag().assert_eq(Tag::Integer)?;
            if cofactor.value() != [1] {
                return Err(Tag::Integer.value_error());
            }
        }
        Ok([prime, a, b, x, y, order])
    };
    let params = params
        .sequence(parse)
        .map_err(|e| eyre!("parsing EC parameters: {e}"))?;

    [Curve::P224, Curve::P256, Curve::P384, Curve::P521]
        .into_iter()
        .find(|curve| curve.explicit_parameters() == params)
        .ok_or_else(|| eyre!("unsupported explicit EC parameters"))
}

/// Builds an EC key after checking it like BoringSSL's
/// `EC_KEY_parse_private_key`. `curve` is that of the PKCS#8
/// `AlgorithmIdentifier`, if any.
fn ec(curve: Option<Curve>, key: EcPrivateKey) -> Result<SimplePrivateKey> {
    let inner_curve = key.parameters.map(curve_from_parameters).transpose()?;
    let curve = match (curve, inner_curve) {
        (Some(curve), Some(inner)) if curve != inner => bail!("EC private key curve mismatch"),
        (Some(curve), _) | (None, Some(curve)) => curve,
        (None, None) => bail!("EC private key without parameters"),
    };

    let pub_key = curve.public_key(key.private_key, key.public_key)?;
    let kind = SimplePrivateKeyKind::EC {
        group: Some(curve.name()),
        pub_key: hex::encode(pub_key),
        // pls prints the hex of BoringSSL's hex of the private key.
        key: hex::encode(bignum::hex(key.private_key)),
    };

    // Like `eckey_priv_encode`: the inner key omits the curve and has the
    // private key padded to the size of the group order. Its public key is
    // kept as given, if it was.
    let mut private_key = vec![0; curve.bits().div_ceil(8)];
    let scalar = bignum::minimal(key.private_key);
    let padding = private_key.len() - scalar.len();
    private_key[padding..].copy_from_slice(scalar);
    let inner = sec1::EcPrivateKey {
        private_key: &private_key,
        parameters: None,
        public_key: key.public_key,
    };
    let curve_oid = ObjectIdentifier::new_unwrap(curve.oid());
    let algorithm = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap(key_type::EC),
        parameters: Some(AnyRef::from(&curve_oid)),
    };
    let pem = pkcs8_pem(algorithm, &inner.to_der()?)?;

    Ok(SimplePrivateKey {
        bits: curve.bits(),
        kind,
        pem,
    })
}

impl Curve {
    /// The curve's p, a, b, generator x and y, and order.
    fn explicit_parameters(self) -> [BigUint; 6] {
        fn parameters<C: PrimeCurveParams>() -> [BigUint; 6] {
            let int = |bytes: FieldBytes<C>| BigUint::from_bytes_be(&bytes);
            let (x, y) = C::GENERATOR;
            [
                int((-C::FieldElement::ONE).to_repr()) + 1u8,
                int(C::EQUATION_A.to_repr()),
                int(C::EQUATION_B.to_repr()),
                int(x.to_repr()),
                int(y.to_repr()),
                int((-C::Scalar::ONE).to_repr()) + 1u8,
            ]
        }

        match self {
            Curve::P224 => parameters::<p224::NistP224>(),
            Curve::P256 => parameters::<p256::NistP256>(),
            Curve::P384 => parameters::<p384::NistP384>(),
            Curve::P521 => parameters::<p521::NistP521>(),
        }
    }

    /// Checks that `scalar` is a valid private key and `public_key`, if given,
    /// its SEC1 encoded public key. Returns the compressed public key.
    fn public_key(self, scalar: &[u8], public_key: Option<&[u8]>) -> Result<Vec<u8>> {
        fn check<C>(scalar: &[u8], public_key: Option<&[u8]>) -> Result<Vec<u8>>
        where
            C: CurveArithmetic,
            C::AffinePoint: FromEncodedPoint<C> + ToEncodedPoint<C>,
            FieldBytesSize<C>: ModulusSize,
        {
            // Like `BN_bin2bn`, any number of leading zeros is fine.
            let scalar = bignum::minimal(scalar);
            let size = FieldBytesSize::<C>::USIZE;
            ensure!(scalar.len() <= size, "EC private key out of range");
            let mut bytes = FieldBytes::<C>::default();
            bytes[size - scalar.len()..].copy_from_slice(scalar);
            let computed = SecretKey::<C>::from_bytes(&bytes)
                .map_err(|_| eyre!("EC private key out of range"))?
                .public_key();

            if let Some(public_key) = public_key {
                // BoringSSL only supports the compressed and uncompressed forms.
                ensure!(
                    matches!(public_key.first(), Some(0x02..=0x04)),
                    "invalid EC point"
                );
                let public_key = PublicKey::<C>::from_sec1_bytes(public_key)
                    .map_err(|_| eyre!("invalid EC point"))?;
                ensure!(
                    public_key == computed,
                    "EC public key doesn't match the private key"
                );
            }

            Ok(computed.to_encoded_point(true).as_bytes().to_vec())
        }

        match self {
            Curve::P224 => check::<p224::NistP224>(scalar, public_key),
            Curve::P256 => check::<p256::NistP256>(scalar, public_key),
            Curve::P384 => check::<p384::NistP384>(scalar, public_key),
            Curve::P521 => check::<p521::NistP521>(scalar, public_key),
        }
    }
}

/// Builds an Ed25519 key from its 32 byte seed.
fn ed25519(seed: &[u8; 32]) -> Result<SimplePrivateKey> {
    let pub_key = ed25519_dalek::SigningKey::from_bytes(seed).verifying_key();
    let kind = SimplePrivateKeyKind::Ed25519 {
        pub_key: hex::encode(pub_key.as_bytes()),
        key: hex::encode(seed),
    };
    // Like `ed25519_priv_encode`.
    let algorithm = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap(key_type::ED25519),
        parameters: None,
    };
    let pem = pkcs8_pem(algorithm, &OctetStringRef::new(seed)?.to_der()?)?;

    Ok(SimplePrivateKey {
        bits: 253,
        kind,
        pem,
    })
}

/// A PKCS#8 `PrivateKeyInfo` PEM, like `private_key_to_pem_pkcs8`.
fn pkcs8_pem(algorithm: AlgorithmIdentifierRef, private_key: &[u8]) -> Result<String> {
    let der = PrivateKeyInfo::new(algorithm, private_key).to_der()?;
    Ok(encode_pem("PRIVATE KEY", &der))
}

/// The first DER element of `der`. BoringSSL's `d2i_*` functions ignore
/// anything after it.
fn first_element(der: &[u8]) -> Result<&[u8]> {
    let element = SliceReader::new(der).and_then(|mut reader| reader.tlv_bytes());
    element.map_err(|e| eyre!("parsing DER: {e}"))
}

/// The number of elements in the `SEQUENCE` in `der`, or 0 if it isn't one.
fn num_elements(der: &[u8]) -> usize {
    let count = |reader: &mut SliceReader| {
        reader.sequence(|reader| {
            let mut count = 0;
            while !reader.is_finished() {
                AnyRef::decode(reader)?;
                count += 1;
            }
            Ok(count)
        })
    };
    SliceReader::new(der)
        .and_then(|mut reader| count(&mut reader))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pem::{parse_pems, test_data_ders, Label};

    #[test]
    fn legacy_formats_as_private_key() {
        // Like `d2i_AutoPrivateKey`, `from_der` falls back to PKCS#1 and SEC1.
        let rsa = test_data_ders(Label::RsaPrivateKey);
        let ec = test_data_ders(Label::ECPrivateKey);
        assert!(!rsa.is_empty() && !ec.is_empty());
        for der in rsa {
            let key = SimplePrivateKey::from_pkcs1_der(&der).unwrap();
            assert_eq!(SimplePrivateKey::from_der(&der).unwrap(), key);
        }
        for der in ec {
            let key = SimplePrivateKey::from_sec1_der(&der).unwrap();
            assert_eq!(SimplePrivateKey::from_der(&der).unwrap(), key);
        }
    }

    #[test]
    fn ec_public_key_must_match() {
        let mut der = test_data_ders(Label::ECPrivateKey).pop().unwrap();
        SimplePrivateKey::from_sec1_der(&der).unwrap();
        // The last byte of the public key's y coordinate.
        *der.last_mut().unwrap() ^= 1;
        assert!(SimplePrivateKey::from_sec1_der(&der).is_err());
    }

    #[test]
    fn ed25519() {
        // RFC 8032, section 7.1, test 1.
        let seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let der = hex::decode(format!("302e020100300506032b657004220420{seed}")).unwrap();

        let key = SimplePrivateKey::from_der(&der).unwrap();
        assert_eq!(key.bits, 253);
        assert_eq!(
            key.kind,
            SimplePrivateKeyKind::Ed25519 {
                pub_key: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
                    .to_string(),
                key: seed.to_string(),
            }
        );
        assert_eq!(key.pem, encode_pem("PRIVATE KEY", &der));
    }

    #[test]
    fn explicit_ec_parameters() {
        // The same P-256 key, written by OpenSSL with explicit parameters
        // (`-param_enc explicit`) and with the curve's name.
        let explicit = "-----BEGIN PRIVATE KEY-----
MIIBeQIBADCCAQMGByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAAB
AAAAAAAAAAAAAAAA////////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA
///////////////8BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMV
AMSdNgiG5wSTamZ44ROdJreBn36QBEEEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg
9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP////8A
AAAA//////////+85vqtpxeehPO5ysL8YyVRAgEBBG0wawIBAQQgMJ8G3KrHWy+i
XsOHvqlQ0g4um2+iUX7qGj/kHcXN4xihRANCAATQWXT+jQYt1XN5qdACSAi81CeJ
L041J2g6SpPENnHIB1NXy13zs0xo31Vo2+AozcBBcLfG9BeCoRsk2XRd1LVS
-----END PRIVATE KEY-----";
        let named = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgMJ8G3KrHWy+iXsOH
vqlQ0g4um2+iUX7qGj/kHcXN4xihRANCAATQWXT+jQYt1XN5qdACSAi81CeJL041
J2g6SpPENnHIB1NXy13zs0xo31Vo2+AozcBBcLfG9BeCoRsk2XRd1LVS
-----END PRIVATE KEY-----
";
        let parse = |pem: &str| {
            let pem = parse_pems(pem.as_bytes()).next().unwrap().unwrap();
            pem.into_parsed_pem().into_private_key().unwrap()
        };

        let key = parse(explicit);
        assert_eq!(key, parse(named));
        // Re-encoded with the curve's name.
        assert_eq!(key.pem, named);
    }
}
