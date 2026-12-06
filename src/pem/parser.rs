#![allow(dead_code)]
use std::{borrow::Cow, convert::Infallible, ops::Range, str::FromStr, sync::LazyLock};

use base64::{
    alphabet,
    engine::{GeneralPurpose, GeneralPurposeConfig},
    Engine as _,
};
use regex::bytes::{Regex, RegexBuilder};

use crate::x509::{SimpleCert, SimpleCsr, SimplePrivateKey, SimplePublicKey};

/// Standard, padded base64 which, like BoringSSL, accepts non-zero trailing
/// bits in the final quantum. Many PEM encoders produce these.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

static PEM_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(
        r"(?P<pem>-----BEGIN (?P<header_label>.*?)-----(?:\n|\\n)?(?P<cert_data>.*?)(?:\n|\\n)?-----END .*?-----)",
    )
    .dot_matches_new_line(true)
    .build()
    .expect("Failed to compile PEM regex")
});

static REMOVE_WHITESPACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\s|\\n)+").expect("Failed to compile whitespace regex"));

fn extract_raw_pems(data: &[u8]) -> impl Iterator<Item = anyhow::Result<RawPem<'_>>> {
    PEM_REGEX.captures_iter(data).map(|capture| {
        let pem = capture.name("pem").unwrap();
        let header_label = capture.name("header_label").unwrap();
        let cert_data = capture.name("cert_data").unwrap();

        let label = header_label.as_bytes();
        let cleaned_data = REMOVE_WHITESPACE.replace_all(cert_data.as_bytes(), b"");
        let data = BASE64.decode(&cleaned_data)?;

        Ok(RawPem {
            span: pem.range(),
            label: String::from_utf8_lossy(label),
            data,
        })
    })
}

pub(crate) fn parse_pems(data: &[u8]) -> impl Iterator<Item = anyhow::Result<Pem>> + use<'_> {
    extract_raw_pems(data).flatten().map(Pem::try_from)
}

/// The DER of every PEM with the given label in `test-data/`, for tests.
#[cfg(test)]
pub(crate) fn test_data_ders(label: Label) -> Vec<Vec<u8>> {
    let mut ders = Vec::new();
    let pattern = concat!(env!("CARGO_MANIFEST_DIR"), "/test-data/**/*");
    for path in glob::glob(pattern)
        .unwrap()
        .flatten()
        .filter(|p| p.is_file())
    {
        let data = std::fs::read(path).unwrap();
        ders.extend(
            extract_raw_pems(&data)
                .flatten()
                .filter(|pem| pem.label.parse() == Ok(label.clone()))
                .map(|pem| pem.data),
        );
    }
    ders
}

#[derive(Debug)]
pub struct RawPem<'a> {
    span: Range<usize>,
    label: Cow<'a, str>,
    data: Vec<u8>,
}

#[derive(Debug)]
pub struct Pem {
    span: Range<usize>,
    label: Label,
    parsed: ParsedPem,
}

impl Pem {
    pub fn span(&self) -> Range<usize> {
        self.span.clone()
    }

    pub fn label(&self) -> &Label {
        &self.label
    }

    pub fn into_cert(self) -> Option<SimpleCert> {
        self.parsed.into_cert()
    }

    pub fn into_parsed_pem(self) -> ParsedPem {
        self.parsed
    }
}

impl TryFrom<RawPem<'_>> for Pem {
    type Error = anyhow::Error;

    fn try_from(value: RawPem) -> Result<Self, Self::Error> {
        let parsed = match value.label.parse()? {
            Label::Certificate => {
                ParsedPem::Cert(SimpleCert::from_der(&value.data).map_err(anyhow::Error::msg)?)
            }
            Label::CertificateRequest => {
                ParsedPem::CertReq(SimpleCsr::from_der(&value.data).map_err(anyhow::Error::msg)?)
            }
            Label::PublicKey => ParsedPem::PublicKey(
                SimplePublicKey::from_spki_der(&value.data).map_err(anyhow::Error::msg)?,
            ),
            Label::RsaPublicKey => ParsedPem::RsaPublicKey(
                SimplePublicKey::from_rsa_public_key_der(&value.data)
                    .map_err(anyhow::Error::msg)?,
            ),
            Label::RsaPrivateKey => ParsedPem::RsaPrivateKey(
                SimplePrivateKey::from_pkcs1_der(&value.data).map_err(|e| anyhow::anyhow!(e))?,
            ),
            Label::PrivateKey => ParsedPem::PrivateKey(
                SimplePrivateKey::from_der(&value.data).map_err(|e| anyhow::anyhow!(e))?,
            ),
            Label::ECPrivateKey => ParsedPem::ECPrivateKey(
                SimplePrivateKey::from_sec1_der(&value.data).map_err(|e| anyhow::anyhow!(e))?,
            ),
            Label::Unknown(s) => return Err(anyhow::anyhow!("Unknown PEM label: {}", s)),
        };

        Ok(Self {
            span: value.span,
            label: value.label.parse()?,
            parsed,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Label {
    Certificate,
    CertificateRequest,
    PublicKey,
    RsaPublicKey,
    RsaPrivateKey,
    PrivateKey,
    ECPrivateKey,
    Unknown(String),
}

impl FromStr for Label {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Infallible> {
        Ok(match s {
            "CERTIFICATE" => Self::Certificate,
            "CERTIFICATE REQUEST" => Self::CertificateRequest,
            "PUBLIC KEY" => Self::PublicKey,
            "RSA PUBLIC KEY" => Self::RsaPublicKey,
            "RSA PRIVATE KEY" => Self::RsaPrivateKey,
            "PRIVATE KEY" => Self::PrivateKey,
            "EC PRIVATE KEY" => Self::ECPrivateKey,
            _ => Self::Unknown(s.to_string()),
        })
    }
}

// Parsed PEMs are short lived, so boxing the larger variants isn't worth it.
#[allow(clippy::large_enum_variant)]
pub enum ParsedPem {
    /// -----BEGIN CERTIFICATE-----
    Cert(SimpleCert),
    /// -----BEGIN CERTIFICATE REQUEST-----
    CertReq(SimpleCsr),
    /// -----BEGIN PUBLIC KEY-----
    PublicKey(SimplePublicKey),
    /// -----BEGIN RSA PUBLIC KEY-----
    RsaPublicKey(SimplePublicKey),
    /// -----BEGIN RSA PRIVATE KEY-----
    RsaPrivateKey(SimplePrivateKey),
    /// -----BEGIN PRIVATE KEY-----
    PrivateKey(SimplePrivateKey),
    /// -----BEGIN EC PRIVATE KEY-----
    ECPrivateKey(SimplePrivateKey),
}

impl ParsedPem {
    pub fn into_cert(self) -> Option<SimpleCert> {
        match self {
            Self::Cert(cert) => Some(cert),
            _ => None,
        }
    }

    pub fn into_cert_req(self) -> Option<SimpleCsr> {
        match self {
            Self::CertReq(cert_req) => Some(cert_req),
            _ => None,
        }
    }

    pub fn into_public_key(self) -> Option<SimplePublicKey> {
        match self {
            Self::PublicKey(pkey) => Some(pkey),
            _ => None,
        }
    }

    pub fn into_rsa_public_key(self) -> Option<SimplePublicKey> {
        match self {
            Self::RsaPublicKey(rsa) => Some(rsa),
            _ => None,
        }
    }

    pub fn into_rsa_private_key(self) -> Option<SimplePrivateKey> {
        match self {
            Self::RsaPrivateKey(rsa) => Some(rsa),
            _ => None,
        }
    }

    pub fn into_private_key(self) -> Option<SimplePrivateKey> {
        match self {
            Self::PrivateKey(pkey) => Some(pkey),
            _ => None,
        }
    }

    pub fn into_ec_private_key(self) -> Option<SimplePrivateKey> {
        match self {
            Self::ECPrivateKey(ec) => Some(ec),
            _ => None,
        }
    }
}

impl std::fmt::Debug for ParsedPem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cert(_) => write!(f, "X509Certificate"),
            Self::CertReq(_) => write!(f, "X509CertificateRequest"),
            Self::PublicKey(_) => write!(f, "PublicKey"),
            Self::RsaPublicKey(_) => write!(f, "RsaPublicKey"),
            Self::RsaPrivateKey(_) => write!(f, "RsaPrivateKey"),
            Self::PrivateKey(_) => write!(f, "PrivateKey"),
            Self::ECPrivateKey(_) => write!(f, "ECPrivateKey"),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::x509::{SimpleCert, SimplePrivateKeyKind};

    use super::*;

    #[test]
    fn single_pem() {
        let data = include_bytes!("../../test-data/certs/lan-fish.pem");

        let mut pems: Vec<_> = extract_raw_pems(data)
            .flatten()
            .map(Pem::try_from)
            .collect::<Result<_, _>>()
            .unwrap();

        assert_eq!(pems.len(), 1);
        let simple_cert = pems.pop().unwrap().parsed.into_cert().unwrap();
        assert_eq!(
            simple_cert.fingerprints.sha256,
            "876172fb012989edbc93d2c4c34399f1dff9b5e90f0f30b9c6d2ed82ec184620"
        );
    }

    #[test]
    fn indented_pem() {
        let data = include_bytes!("../../test-data/certs/indented.pem");

        let mut pems: Vec<_> = extract_raw_pems(data)
            .flatten()
            .map(Pem::try_from)
            .collect::<Result<_, _>>()
            .unwrap();

        assert_eq!(pems.len(), 1);
        let simple_cert = pems.pop().unwrap().parsed.into_cert().unwrap();
        assert_eq!(
            simple_cert.fingerprints.sha256,
            "876172fb012989edbc93d2c4c34399f1dff9b5e90f0f30b9c6d2ed82ec184620"
        );
    }

    #[test]
    fn chain() {
        let data = include_bytes!("../../test-data/certs/chain.pem");

        let certs: Vec<SimpleCert> = extract_raw_pems(data)
            .flatten()
            .flat_map(Pem::try_from)
            .flat_map(|pem| pem.parsed.into_cert())
            .collect();

        assert_eq!(certs.len(), 3);

        assert_eq!(
            certs[0].fingerprints.sha256,
            "876172fb012989edbc93d2c4c34399f1dff9b5e90f0f30b9c6d2ed82ec184620"
        );
        assert_eq!(
            certs[1].fingerprints.sha256,
            "065ab7d2a050f947587121765d8d070c0e1330d5798faa42c2072749ed293762"
        );
        assert_eq!(
            certs[2].fingerprints.sha256,
            "69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470"
        );
    }

    #[test]
    fn json_chain() {
        let data = include_bytes!("../../test-data/certs/pems.json");

        let certs: Vec<SimpleCert> = extract_raw_pems(data)
            .flatten()
            .flat_map(Pem::try_from)
            .flat_map(|pem| pem.parsed.into_cert())
            .collect();

        assert_eq!(certs.len(), 2);

        assert_eq!(
            certs[0].fingerprints.sha256,
            "73b8ed5becf1ba6493d2e2215a42dfdc7877e91e311ff5e59fb43d094871e699"
        );
        assert_eq!(
            certs[1].fingerprints.sha256,
            "1f8eb9e9a8e066cc5b3833e06b3129764b622639d5b163f600e1c79120bf3eed"
        );
    }

    #[test]
    fn private_key_rsa() {
        let data = include_bytes!("../../test-data/private-keys/begin-rsa-private-key.pem");

        let mut pems: Vec<_> = extract_raw_pems(data)
            .flatten()
            .map(Pem::try_from)
            .collect::<Result<_, _>>()
            .unwrap();

        assert_eq!(pems.len(), 1);
        let parsed = pems.pop().unwrap().parsed;

        let key = parsed.into_rsa_private_key().unwrap();
        assert!(matches!(
            key.kind,
            SimplePrivateKeyKind::RSA { size: 2048, .. }
        ));
    }

    #[test]
    fn wikipedia_private_key() {
        let data = include_bytes!("../../test-data/private-keys/wikipedia-begin-private-key.pem");

        let mut pems: Vec<_> = extract_raw_pems(data)
            .flatten()
            .map(Pem::try_from)
            .collect::<Result<_, _>>()
            .unwrap();

        assert_eq!(pems.len(), 1);
        let parsed = pems.pop().unwrap().parsed;

        let key = parsed.into_private_key().unwrap();
        assert!(matches!(
            key.kind,
            SimplePrivateKeyKind::RSA { size: 512, .. }
        ));
    }

    #[test]
    // https://en.wikipedia.org/wiki/Certificate_signing_request
    fn wikipedia_csr() {
        let data = include_bytes!("../../test-data/csr/wikipedia-csr.pem");

        let mut pems: Vec<_> = extract_raw_pems(data)
            .flatten()
            .map(Pem::try_from)
            .collect::<Result<_, _>>()
            .unwrap();

        assert_eq!(pems.len(), 1);
        let parsed = pems.pop().unwrap().parsed;

        let simple_csr = parsed.into_cert_req().unwrap();
        assert_eq!(simple_csr.subject.name, "C=EN, ST=none, L=none, O=Wikipedia, OU=none, CN=*.wikipedia.org/emailAddress=none@none.com");
    }
}
