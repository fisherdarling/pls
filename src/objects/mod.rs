//! Names of ASN.1 object identifiers, as BoringSSL prints them.
//!
//! pls shows BoringSSL's short names for the attributes of distinguished
//! names, e.g. `emailAddress`, and for signature algorithms it has no readable
//! name for. The table in [`table`] is generated from BoringSSL by
//! `scripts/gen_object_names.py` so those names stay the same without linking
//! BoringSSL.

mod table;

/// The names of an object identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjectName {
    oid: &'static str,
    short_name: &'static str,
    long_name: &'static str,
}

impl ObjectName {
    const fn new(oid: &'static str, short_name: &'static str, long_name: &'static str) -> Self {
        Self {
            oid,
            short_name,
            long_name,
        }
    }

    /// Looks up the names of an OID in dotted form, e.g. `1.2.840.10045.2.1`.
    pub fn lookup(oid: &str) -> Option<ObjectName> {
        table::OBJECTS
            .binary_search_by(|object| object.oid.cmp(oid))
            .ok()
            .map(|index| table::OBJECTS[index])
    }

    pub fn short_name(&self) -> &'static str {
        self.short_name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_for_binary_search() {
        assert!(table::OBJECTS.windows(2).all(|w| w[0].oid < w[1].oid));
    }

    #[test]
    fn lookup() {
        let rsa_sha256 = ObjectName::lookup("1.2.840.113549.1.1.11").unwrap();
        assert_eq!(rsa_sha256.short_name(), "RSA-SHA256");

        let p256 = ObjectName::lookup("1.2.840.10045.3.1.7").unwrap();
        assert_eq!(p256.short_name(), "prime256v1");

        assert_eq!(ObjectName::lookup("1.3.6.1.4.1.99999.1"), None);
    }
}
