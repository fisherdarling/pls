mod bignum;
mod name;
mod public_key;

use std::{
    fmt::{self, Display, Formatter},
    net::IpAddr,
};

use boring::{
    bn::BigNumContext,
    ec::{EcGroup, EcKey, PointConversionForm},
    nid::Nid,
    pkey::{Id, PKey, Private},
    rsa::Rsa,
    stack::Stack,
    x509::{X509Req, X509},
};
use color_eyre::eyre::{eyre, Result};
use jiff::{Timestamp, Unit};
use md5::Md5;
use num_bigint::BigInt;
use serde::Serialize;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_parser::{
    certificate::X509Certificate,
    extensions::{GeneralName, ParsedExtension},
    oid_registry::{OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER, OID_X509_EXT_SUBJECT_KEY_IDENTIFIER},
    prelude::FromDer,
    time::ASN1Time,
};

use crate::{objects::ObjectName, pem::encode_pem};

#[derive(Default, Debug, Clone, Serialize)]
pub struct SimpleCert {
    pub subject: Subject,
    pub serial: String,
    pub issuer: Issuer,
    #[serde(flatten)]
    pub validity: Validity,
    pub ski: Option<String>,
    pub aki: Option<String>,
    pub public_key: SimplePublicKey,
    pub key_usage: SimpleKeyUsage,
    pub signature: Signature,
    pub extensions: Extensions,
    #[serde(flatten)]
    pub fingerprints: Fingerprints,
    pub pem: String,
}

impl SimpleCert {
    /// Records the result of verifying this cert during a TLS handshake, with
    /// the error message on failure.
    pub fn apply_verify_result(&mut self, verify_result: Result<(), String>) {
        if let Err(err) = verify_result {
            self.validity.valid = Some(false);
            self.validity.verify_result = Some(err);
        } else {
            self.validity.valid = Some(true);
        }
    }
}

impl SimpleCert {
    /// Parses a DER encoded certificate.
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let (_, cert) =
            X509Certificate::from_der(der).map_err(|e| eyre!("parsing certificate: {e}"))?;

        Ok(SimpleCert {
            subject: Subject::from(&cert),
            ski: subject_key_id(&cert),
            aki: authority_key_id(&cert),
            issuer: Issuer::from(&cert),
            public_key: SimplePublicKey::from_spki_der(cert.public_key().raw)?,
            serial: serial_hex(cert.raw_serial()),
            validity: Validity::from(&cert),
            signature: Signature {
                algorithm: ObjectName::lookup_or_undef(
                    &cert.signature_algorithm.algorithm.to_id_string(),
                )
                .short_name()
                .to_string(),
                value: hex::encode(&cert.signature_value.data),
            },
            key_usage: SimpleKeyUsage::from(&cert),
            extensions: Extensions::default(),
            fingerprints: Fingerprints::of(der),
            pem: encode_pem("CERTIFICATE", der),
        })
    }
}

impl From<X509> for SimpleCert {
    fn from(cert: X509) -> Self {
        Self::from_der(&cert.to_der().unwrap()).unwrap()
    }
}

/// `BN_bn2hex` of a DER INTEGER's two's complement contents.
fn serial_hex(raw: &[u8]) -> String {
    if raw.first().is_some_and(|b| b & 0x80 != 0) {
        let magnitude = BigInt::from_signed_bytes_be(raw).magnitude().to_bytes_be();
        format!("-{}", bignum::hex(&magnitude))
    } else {
        bignum::hex(raw)
    }
}

/// The key identifier of a unique subject key identifier extension.
fn subject_key_id(cert: &X509Certificate) -> Option<String> {
    let extension = cert.get_extension_unique(&OID_X509_EXT_SUBJECT_KEY_IDENTIFIER);
    match extension.ok()??.parsed_extension() {
        ParsedExtension::SubjectKeyIdentifier(id) => Some(hex::encode(id.0)),
        _ => None,
    }
}

/// The key identifier of a unique authority key identifier extension.
fn authority_key_id(cert: &X509Certificate) -> Option<String> {
    let extension = cert.get_extension_unique(&OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER);
    match extension.ok()??.parsed_extension() {
        ParsedExtension::AuthorityKeyIdentifier(aki) => {
            aki.key_identifier.as_ref().map(|id| hex::encode(id.0))
        }
        _ => None,
    }
}

impl Display for SimpleCert {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        let pretty = serde_json::to_string_pretty(self).unwrap();
        write!(f, "{pretty}")
    }
}

#[derive(Default, Debug, Clone, Serialize)]
pub struct Subject {
    pub name: String,
    pub ski: Option<String>,
    pub sans: Sans,
}

impl From<&X509Certificate<'_>> for Subject {
    fn from(cert: &X509Certificate) -> Self {
        let sans = match cert.subject_alternative_name() {
            Ok(Some(sans)) => Sans::from(sans.value.general_names.as_slice()),
            _ => Sans::default(),
        };

        Subject {
            name: name::format_name(cert.subject()),
            ski: subject_key_id(cert),
            sans,
        }
    }
}

impl From<&X509Req> for Subject {
    fn from(csr: &X509Req) -> Self {
        let sans = csr
            .subject_alt_names()
            .map(|opt_sans| opt_sans.map(Sans::from))
            .unwrap_or_default()
            .unwrap_or_default();

        Subject {
            name: csr.subject_name().print_ex(0).unwrap(),
            ski: None,
            sans,
        }
    }
}

#[derive(Default, Debug, Clone, Serialize)]
pub struct Issuer {
    pub name: String,
    pub aki: Option<String>,
}

impl From<&X509Certificate<'_>> for Issuer {
    fn from(cert: &X509Certificate) -> Self {
        Issuer {
            name: name::format_name(cert.issuer()),
            aki: authority_key_id(cert),
        }
    }
}

#[derive(Default, Debug, Clone, Serialize)]
pub struct Fingerprints {
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
}

impl Fingerprints {
    fn of(der: &[u8]) -> Self {
        Fingerprints {
            sha256: hex::encode(Sha256::digest(der)),
            sha1: hex::encode(Sha1::digest(der)),
            md5: hex::encode(Md5::digest(der)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Hash, PartialEq, Eq)]
pub struct SimplePublicKey {
    pub bits: usize,
    #[serde(flatten)]
    pub curve: SimpleCurve,
    #[serde(flatten)]
    pub kind: SimplePublicKeyKind,
    pub pem: String,
}

impl Default for SimplePublicKey {
    fn default() -> Self {
        SimplePublicKey {
            bits: 0,
            curve: SimpleCurve::new(ObjectName::lookup_or_undef(public_key::key_type::RSA)),
            kind: SimplePublicKeyKind::RSA {
                size: 0,
                modulus: "".to_string(),
                exponent: "".to_string(),
            },
            pem: Default::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Hash, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
#[serde(rename_all = "lowercase", tag = "type")]
pub enum SimplePublicKeyKind {
    RSA {
        size: usize,
        modulus: String,
        exponent: String,
    },
    DSA {
        size: usize,
        p: String,
        q: String,
        g: String,
        key: String,
    },
    EC {
        #[serde(serialize_with = "serialize_opt_object_name")]
        group: Option<ObjectName>,
        key: String,
    },
    Ed25519 {
        pub_key: String,
    },
}

#[derive(Default, Debug, Clone, Serialize)]
pub struct Signature {
    pub algorithm: String,
    pub value: String,
}

#[derive(Default, Debug, Clone, Serialize)]
pub struct Validity {
    pub not_before: Timestamp,
    pub not_after: Timestamp,
    pub expires_in: i64,
    pub valid_in: i64,
    pub valid: Option<bool>,
    pub verify_result: Option<String>,
}

impl From<&X509Certificate<'_>> for Validity {
    fn from(cert: &X509Certificate) -> Self {
        let timestamp = |time: ASN1Time| Timestamp::from_second(time.timestamp()).unwrap();
        let not_before = timestamp(cert.validity().not_before);
        let not_after = timestamp(cert.validity().not_after);
        let now = Timestamp::now();

        Validity {
            not_before,
            not_after,
            expires_in: (not_after - now).total(Unit::Second).unwrap() as i64,
            valid_in: (not_before - now).total(Unit::Second).unwrap() as i64,
            valid: None,
            verify_result: None,
        }
    }
}

#[derive(Default, Debug, Clone, Serialize)]
pub struct Sans {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ip: Vec<IpAddr>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub email: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub uri: Vec<String>,
}

impl From<Vec<San>> for Sans {
    fn from(sans: Vec<San>) -> Self {
        let mut dns = Vec::new();
        let mut ip = Vec::new();
        let mut email = Vec::new();
        let mut uri = Vec::new();

        for san in sans {
            match san {
                San::Dns(value) => dns.push(value),
                San::Ip(value) => ip.push(value),
                San::Email(value) => email.push(value),
                San::Uri(value) => uri.push(value),
            }
        }

        Sans {
            dns,
            ip,
            email,
            uri,
        }
    }
}

impl From<&[GeneralName<'_>]> for Sans {
    fn from(names: &[GeneralName]) -> Self {
        let sans: Vec<_> = names.iter().filter_map(San::from_general_name).collect();
        Sans::from(sans)
    }
}

impl From<Stack<boring::x509::GeneralName>> for Sans {
    fn from(stack: Stack<boring::x509::GeneralName>) -> Self {
        let sans: Vec<_> = stack.into_iter().map(San::from).collect();
        Sans::from(sans)
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum San {
    Dns(String),
    Ip(IpAddr),
    Email(String),
    Uri(String),
}

impl San {
    /// The SAN types pls shows; others are skipped.
    fn from_general_name(name: &GeneralName) -> Option<Self> {
        Some(match name {
            GeneralName::DNSName(dns) => San::Dns(dns.to_string()),
            GeneralName::IPAddress(ip) => San::Ip(match ip.len() {
                4 => IpAddr::from(<[u8; 4]>::try_from(*ip).unwrap()),
                16 => IpAddr::from(<[u8; 16]>::try_from(*ip).unwrap()),
                _ => return None,
            }),
            GeneralName::RFC822Name(email) => San::Email(email.to_string()),
            GeneralName::URI(uri) => San::Uri(uri.to_string()),
            _ => return None,
        })
    }
}

impl From<boring::x509::GeneralName> for San {
    fn from(value: boring::x509::GeneralName) -> Self {
        if let Some(dns) = value.dnsname() {
            San::Dns(dns.to_string())
        } else if let Some(ip) = value.ipaddress() {
            San::Ip(if ip.len() == 4 {
                IpAddr::from(<[u8; 4]>::try_from(ip).unwrap())
            } else {
                IpAddr::from(<[u8; 16]>::try_from(ip).unwrap())
            })
        } else if let Some(email) = value.email() {
            San::Email(email.to_string())
        } else if let Some(uri) = value.uri() {
            San::Uri(uri.to_string())
        } else {
            unreachable!()
        }
    }
}

#[derive(Default, Debug, Clone, Serialize)]
pub struct Extensions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basic_constraints: Option<BasicConstraints>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BasicConstraints {
    pub ca: bool,
    pub path_len: Option<usize>,
}

#[derive(Default, Debug, Clone, Serialize)]
pub struct SimpleKeyUsage {
    pub critical: bool,
    pub digital_signature: bool,
    pub content_commitment: bool,
    pub key_encipherment: bool,
    pub data_encipherment: bool,
    pub key_agreement: bool,
    pub key_cert_sign: bool,
    pub crl_sign: bool,
    pub encipher_only: bool,
    pub decipher_only: bool,
    pub extended: SimpleExtendedKeyUsage,
}

#[derive(Default, Debug, Clone, Serialize)]
pub struct SimpleExtendedKeyUsage {
    critical: bool,
    server_auth: bool,
    client_auth: bool,
    code_signing: bool,
    email_protection: bool,
    time_stamping: bool,
    ocsp_signing: bool,
    custom: Vec<String>,
}

impl From<&X509Certificate<'_>> for SimpleKeyUsage {
    fn from(cert: &X509Certificate) -> Self {
        let mut usage = SimpleKeyUsage::default();

        if let Ok(Some(key_usage)) = cert.key_usage() {
            let value = key_usage.value;
            usage.critical = key_usage.critical;
            usage.digital_signature = value.digital_signature();
            usage.content_commitment = value.non_repudiation();
            usage.key_encipherment = value.key_encipherment();
            usage.data_encipherment = value.data_encipherment();
            usage.key_agreement = value.key_agreement();
            usage.key_cert_sign = value.key_cert_sign();
            usage.crl_sign = value.crl_sign();
            usage.encipher_only = value.encipher_only();
            usage.decipher_only = value.decipher_only();
        }

        if let Ok(Some(ext_key_usage)) = cert.extended_key_usage() {
            let value = ext_key_usage.value;
            usage.extended = SimpleExtendedKeyUsage {
                critical: ext_key_usage.critical,
                server_auth: value.server_auth,
                client_auth: value.client_auth,
                code_signing: value.code_signing,
                email_protection: value.email_protection,
                time_stamping: value.time_stamping,
                ocsp_signing: value.ocsp_signing,
                // boring's `ExtendedKeyUsage::from_stack` drops other OIDs.
                custom: Vec::new(),
            };
        }

        usage
    }
}

#[derive(Clone, Serialize, Hash, PartialEq, Eq)]
pub struct SimpleCurve {
    #[serde(serialize_with = "serialize_object_name")]
    curve: ObjectName,
}

impl Default for SimpleCurve {
    fn default() -> Self {
        SimpleCurve {
            curve: ObjectName::UNDEF,
        }
    }
}

impl std::fmt::Debug for SimpleCurve {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "{}", self.curve.long_name())
    }
}

impl SimpleCurve {
    pub fn new(curve: ObjectName) -> Self {
        Self { curve }
    }

    pub fn name(&self) -> ObjectName {
        self.curve
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SimplePrivateKey {
    pub bits: usize,
    pub kind: SimplePrivateKeyKind,
    pub pem: String,
    #[serde(skip)]
    pub _pkey: PKey<Private>,
}

impl Eq for SimplePrivateKey {}

impl PartialEq for SimplePrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.bits == other.bits && self.kind == other.kind && self.pem == other.pem
    }
}

impl std::hash::Hash for SimplePrivateKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.bits.hash(state);
        self.kind.hash(state);
        self.pem.hash(state);
    }
}

impl Default for SimplePrivateKey {
    fn default() -> Self {
        let key =
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap();
        Self::from(PKey::from_ec_key(key).unwrap())
    }
}

#[derive(Debug, Clone, Serialize, Hash, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
#[serde(rename_all = "lowercase", tag = "type")]
pub enum SimplePrivateKeyKind {
    RSA {
        size: usize,
        modulus: String,
        exponent: String,
        p: String,
        q: String,
        key: String,
    },
    DSA {
        size: usize,
        p: String,
        q: String,
        g: String,
        pub_key: String,
        key: String,
    },
    EC {
        #[serde(serialize_with = "serialize_ec_group")]
        group: Option<Nid>,
        pub_key: String,
        key: String,
    },
    Ed25519 {
        pub_key: String,
        key: String,
    },
    Ed448 {
        pub_key: String,
        key: String,
    },
}

impl From<PKey<Private>> for SimplePrivateKey {
    fn from(pkey: PKey<Private>) -> Self {
        let bits = pkey.bits() as usize;

        let kind = match pkey.id() {
            Id::RSA => {
                let rsa = pkey.rsa().unwrap();
                SimplePrivateKeyKind::RSA {
                    size: (rsa.size() as usize * 8),
                    modulus: hex::encode(rsa.n().to_vec()),
                    exponent: rsa.e().to_dec_str().unwrap().to_string().parse().unwrap(),
                    key: rsa.d().to_hex_str().unwrap().to_string(),
                    p: rsa.p().unwrap().to_hex_str().unwrap().to_string(),
                    q: rsa.q().unwrap().to_hex_str().unwrap().to_string(),
                }
            }
            Id::DSA => {
                let dsa = pkey.dsa().unwrap();
                SimplePrivateKeyKind::DSA {
                    size: (dsa.size() as usize * 8),
                    p: dsa.p().to_hex_str().unwrap().to_string(),
                    q: dsa.q().to_hex_str().unwrap().to_string(),
                    g: dsa.g().to_hex_str().unwrap().to_string(),
                    pub_key: dsa.pub_key().to_hex_str().unwrap().to_string(),
                    key: dsa.priv_key().to_hex_str().unwrap().to_string(),
                }
            }
            Id::EC => {
                let ec = pkey.ec_key().unwrap();
                let mut bignum = BigNumContext::new().unwrap();
                SimplePrivateKeyKind::EC {
                    group: ec.group().curve_name(),
                    pub_key: hex::encode(
                        ec.public_key()
                            .to_bytes(ec.group(), PointConversionForm::COMPRESSED, &mut bignum)
                            .unwrap(),
                    ),
                    key: hex::encode(ec.private_key().to_hex_str().unwrap()),
                }
            }
            Id::ED25519 => {
                let ec = pkey.ec_key().unwrap();
                let group = ec.group();
                let mut bignum = BigNumContext::new().unwrap();
                SimplePrivateKeyKind::Ed25519 {
                    pub_key: hex::encode(
                        ec.public_key()
                            .to_bytes(group, PointConversionForm::COMPRESSED, &mut bignum)
                            .unwrap(),
                    ),
                    key: ec.private_key().to_hex_str().unwrap().to_string(),
                }
            }
            Id::ED448 => {
                let ec = pkey.ec_key().unwrap();
                let group = ec.group();
                let mut bignum = BigNumContext::new().unwrap();
                SimplePrivateKeyKind::Ed448 {
                    pub_key: hex::encode(
                        ec.public_key()
                            .to_bytes(group, PointConversionForm::COMPRESSED, &mut bignum)
                            .unwrap(),
                    ),
                    key: ec.private_key().to_hex_str().unwrap().to_string(),
                }
            }
            _ => unimplemented!(),
        };

        SimplePrivateKey {
            bits,
            kind,
            pem: String::from_utf8(pkey.private_key_to_pem_pkcs8().unwrap()).unwrap(),
            _pkey: pkey,
        }
    }
}

impl From<Rsa<Private>> for SimplePrivateKey {
    fn from(rsa: Rsa<Private>) -> Self {
        SimplePrivateKey::from(PKey::from_rsa(rsa).unwrap())
    }
}

#[derive(Clone, Serialize)]
pub struct SimpleCsr {
    pub subject: Subject,
    pub public_key: SimplePublicKey,
    pub signature: Signature,
    pub pem: String,
    #[serde(skip)]
    pub _csr: X509Req,
}

impl fmt::Debug for SimpleCsr {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimpleCsr")
            .field("subject", &self.subject)
            .field("public_key", &self.public_key)
            .field("signature", &self.signature)
            .field("pem", &self.pem)
            .finish()
    }
}

impl Default for SimpleCsr {
    fn default() -> Self {
        Self {
            subject: Default::default(),
            public_key: Default::default(),
            signature: Default::default(),
            pem: Default::default(),
            _csr: X509Req::builder().unwrap().build(),
        }
    }
}

impl From<X509Req> for SimpleCsr {
    fn from(csr: X509Req) -> Self {
        let subject = Subject::from(&csr);
        let public_key = csr.public_key().unwrap().public_key_to_der().unwrap();
        let public_key = SimplePublicKey::from_spki_der(&public_key).unwrap();
        let (sig_alg, sig) = csr.signature().unwrap();

        let csr = SimpleCsr {
            subject,
            public_key,
            signature: Signature {
                algorithm: sig_alg.object().nid().short_name().unwrap().to_string(),
                value: hex::encode(sig.as_slice()),
            },
            pem: encode_pem("CERTIFICATE REQUEST", &csr.to_der().unwrap()),
            _csr: csr,
        };

        csr
    }
}

fn serialize_nid<S>(nid: &Nid, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(nid.long_name().unwrap())
}

fn serialize_object_name<S>(name: &ObjectName, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(name.long_name())
}

fn serialize_opt_object_name<S>(name: &Option<ObjectName>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match name {
        Some(name) => serialize_object_name(name, serializer),
        None => serializer.serialize_none(),
    }
}

fn serialize_ec_group<S>(group: &Option<Nid>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match group {
        Some(group) => serialize_nid(group, serializer),
        None => serializer.serialize_none(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_hex_matches_bn_bn2hex() {
        assert_eq!(serial_hex(&[0x00]), "0");
        assert_eq!(serial_hex(&[0x01]), "01");
        assert_eq!(serial_hex(&[0x00, 0x80, 0x0a]), "800a");
        assert_eq!(serial_hex(&[0xff]), "-01");
        assert_eq!(serial_hex(&[0x80, 0x00]), "-8000");
        assert_eq!(serial_hex(&[0xff, 0x7f]), "-81");
    }
}
