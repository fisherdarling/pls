//! Readable names for signature algorithms.

use crate::objects::ObjectName;

/// The name of a signature algorithm, by OID in dotted form.
///
/// Common algorithms get a readable name, e.g. `ECDSA with SHA-256`. Others
/// fall back to BoringSSL's short name, and unknown ones to their OID.
pub(crate) fn name(oid: &str) -> String {
    let name = match oid {
        // RSASSA-PKCS1-v1_5, RFC 8017.
        "1.2.840.113549.1.1.4" => "RSA with MD5",
        "1.2.840.113549.1.1.5" => "RSA with SHA-1",
        "1.2.840.113549.1.1.14" => "RSA with SHA-224",
        "1.2.840.113549.1.1.11" => "RSA with SHA-256",
        "1.2.840.113549.1.1.12" => "RSA with SHA-384",
        "1.2.840.113549.1.1.13" => "RSA with SHA-512",
        // RSASSA-PSS, whose hash is in its parameters.
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        // ECDSA, RFC 5758.
        "1.2.840.10045.4.1" => "ECDSA with SHA-1",
        "1.2.840.10045.4.3.1" => "ECDSA with SHA-224",
        "1.2.840.10045.4.3.2" => "ECDSA with SHA-256",
        "1.2.840.10045.4.3.3" => "ECDSA with SHA-384",
        "1.2.840.10045.4.3.4" => "ECDSA with SHA-512",
        // DSA, RFC 3279 and RFC 5758.
        "1.2.840.10040.4.3" => "DSA with SHA-1",
        "2.16.840.1.101.3.4.3.1" => "DSA with SHA-224",
        "2.16.840.1.101.3.4.3.2" => "DSA with SHA-256",
        // EdDSA, RFC 8410.
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        // ML-DSA, FIPS 204.
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        // id-alg-mtcProof, draft-ietf-plants-merkle-tree-certs.
        "1.3.6.1.5.5.7.6.67" => "Merkle tree proof",
        _ => match ObjectName::lookup(oid) {
            Some(object) => object.short_name(),
            None => return oid.to_string(),
        },
    };
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(name("1.2.840.10045.4.3.2"), "ECDSA with SHA-256");
        assert_eq!(name("1.2.840.113549.1.1.11"), "RSA with SHA-256");
        assert_eq!(name("1.3.6.1.5.5.7.6.67"), "Merkle tree proof");
        // Known to BoringSSL only: its short name.
        assert_eq!(name("1.2.840.113549.1.1.3"), "RSA-MD4");
        // Unknown: the OID.
        assert_eq!(name("1.3.6.1.4.1.99999.1"), "1.3.6.1.4.1.99999.1");
    }
}
