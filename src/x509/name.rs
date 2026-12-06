//! Formatting of distinguished names.

use x509_parser::{
    der_parser::asn1_rs::{Any, Tag},
    x509::X509Name,
};

use crate::objects::ObjectName;

/// BoringSSL refuses to format names longer than this.
const NAME_ONELINE_MAX: usize = 1024 * 1024;

/// Formats a name like BoringSSL's `X509_NAME_print_ex(.., XN_FLAG_COMPAT)`,
/// e.g. `C=US, O=Let's Encrypt, CN=R11`.
///
/// This first builds the `/C=US/O=Let's Encrypt/CN=R11` form of
/// `X509_NAME_oneline`, then turns the `/` separators into `, `. It keeps
/// BoringSSL's quirks: bytes outside of printable ASCII are escaped as `\xHH`
/// (so UTF-8 is printed byte by byte), and a `/` inside a value followed by
/// what looks like an attribute (e.g. `a/CN=b`) is treated as a separator.
pub(crate) fn format_name(name: &X509Name) -> String {
    match oneline(name) {
        Some(oneline) => compat_print(&oneline),
        None => String::new(),
    }
}

/// `X509_NAME_oneline`: `/SN=value` for every attribute, in order.
fn oneline(name: &X509Name) -> Option<String> {
    let mut out = String::new();

    for attribute in name.iter_attributes() {
        let oid = attribute.attr_type().to_id_string();
        let attribute_name = match ObjectName::lookup(&oid) {
            Some(object) => object.short_name().to_owned(),
            None => oid,
        };

        out.push('/');
        out.push_str(&attribute_name);
        out.push('=');
        for &byte in printed_bytes(attribute.attr_value()).iter() {
            if (b' '..=b'~').contains(&byte) {
                out.push(byte as char);
            } else {
                out.push_str(&format!("\\x{byte:02X}"));
            }
        }

        if out.len() > NAME_ONELINE_MAX {
            return None;
        }
    }

    Some(out)
}

/// The bytes of an attribute value that `X509_NAME_oneline` prints.
fn printed_bytes(value: &Any) -> Vec<u8> {
    match value.tag() {
        // BoringSSL keeps the whole encoding of constructed values.
        Tag::Sequence | Tag::Set => {
            let tag = if value.tag() == Tag::Sequence {
                0x30
            } else {
                0x31
            };
            let mut encoded = vec![tag];
            encoded.extend(der_length(value.data.len()));
            encoded.extend_from_slice(value.data);
            encoded
        }
        _ => value.data.to_vec(),
    }
}

fn der_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let bytes: Vec<u8> = len
        .to_be_bytes()
        .into_iter()
        .skip_while(|&byte| byte == 0)
        .collect();
    std::iter::once(0x80 | bytes.len() as u8)
        .chain(bytes)
        .collect()
}

/// `X509_NAME_print`: turns `/C=US/CN=foo` into `C=US, CN=foo`.
///
/// A `/` is a separator only when followed by one or two capital letters and
/// `=`. Other slashes, including ones before lowercase attribute names like
/// `/emailAddress=`, are printed as is.
fn compat_print(oneline: &str) -> String {
    let Some(oneline) = oneline.strip_prefix('/') else {
        return String::new();
    };

    let bytes = oneline.as_bytes();
    let is_upper = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_uppercase);
    let is_eq = |i: usize| bytes.get(i) == Some(&b'=');

    let mut out = String::with_capacity(oneline.len());
    for (i, c) in oneline.char_indices() {
        let separator =
            c == '/' && is_upper(i + 1) && (is_eq(i + 2) || (is_upper(i + 2) && is_eq(i + 3)));
        if separator {
            out.push_str(", ");
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // The tests comparing against boring only build when it's a dependency.
    #[cfg(feature = "connect")]
    use {crate::pem::Label, x509_parser::prelude::FromDer};

    #[cfg(feature = "connect")]
    /// Compares against boring for every name in the test certs.
    #[test]
    fn matches_boring() {
        let mut checked = 0;
        for der in crate::pem::test_data_ders(Label::Certificate) {
            let boring = boring::x509::X509::from_der(&der).unwrap();
            let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&der).unwrap();

            assert_eq!(
                format_name(cert.subject()),
                boring.subject_name().print_ex(0).unwrap()
            );
            assert_eq!(
                format_name(cert.issuer()),
                boring.issuer_name().print_ex(0).unwrap()
            );
            checked += 1;
        }
        assert!(checked > 10);
    }

    #[cfg(feature = "connect")]
    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend(der_length(value.len()));
        out.extend_from_slice(value);
        out
    }

    #[cfg(feature = "connect")]
    /// An attribute's `(oid, value tag, value)`.
    type Attribute<'a> = (&'a [u8], u8, &'a [u8]);

    #[cfg(feature = "connect")]
    /// A Name with a single RDN per attribute.
    fn name_der(attributes: &[Attribute]) -> Vec<u8> {
        let rdns: Vec<u8> = attributes
            .iter()
            .flat_map(|(oid, tag, value)| {
                let attribute = [tlv(0x06, oid), tlv(*tag, value)].concat();
                tlv(0x31, &tlv(0x30, &attribute))
            })
            .collect();
        tlv(0x30, &rdns)
    }

    #[cfg(feature = "connect")]
    /// Compares against boring for names with unusual value types.
    #[test]
    fn matches_boring_for_unusual_values() {
        const CN: &[u8] = &[0x55, 0x04, 0x03];
        const OU: &[u8] = &[0x55, 0x04, 0x0b];
        const UNKNOWN: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f, 0x01];

        // Not compared: boring's `print_ex` reads a null buffer for empty names.
        let empty_der = name_der(&[]);
        let (_, empty) = X509Name::from_der(&empty_der).unwrap();
        assert_eq!(format_name(&empty), "");

        let names: &[&[Attribute]] = &[
            &[(CN, 0x0c, b"plain")],
            &[
                (CN, 0x0c, "Zürich".as_bytes()),
                (OU, 0x13, b"a/B=c/DE=f/gh=i"),
            ],
            &[(CN, 0x1e, &[0, b'h', 0, b'i'])],      // BMPString
            &[(UNKNOWN, 0x30, &[0x02, 0x01, 0x05])], // SEQUENCE
            &[(UNKNOWN, 0x0c, b"\x00\t\x7f~")],
            &[(CN, 0x16, &[0x00, 0x09, 0x7f, 0x7e, 0x80, 0xff])], // IA5String
        ];

        for attributes in names {
            let der = name_der(attributes);
            let boring = boring::x509::X509Name::from_der(&der).unwrap();
            let (_, name) = X509Name::from_der(&der).unwrap();
            assert_eq!(
                format_name(&name),
                boring.print_ex(0).unwrap(),
                "{attributes:?}"
            );
        }
    }

    #[test]
    fn compat_print_separators() {
        assert_eq!(compat_print(""), "");
        assert_eq!(compat_print("/CN=a"), "CN=a");
        assert_eq!(compat_print("/C=US/ST=CA/CN=a"), "C=US, ST=CA, CN=a");
        assert_eq!(
            compat_print("/CN=a/emailAddress=b/1.2.3=c"),
            "CN=a/emailAddress=b/1.2.3=c"
        );
        assert_eq!(compat_print("/OU=a/CN=b/c"), "OU=a, CN=b/c");
    }
}
