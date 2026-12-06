//! Formatting of big-endian, unsigned integers like BoringSSL's `BIGNUM`.

use num_bigint::BigUint;

/// Strips leading zero bytes, like `BN_bin2bn` followed by `BN_bn2bin`.
pub(crate) fn minimal(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

/// `BN_bn2hex`: lowercase hex without leading zero bytes, `0` for zero.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let bytes = minimal(bytes);
    if bytes.is_empty() {
        "0".to_string()
    } else {
        ::hex::encode(bytes)
    }
}

/// `BN_bn2dec`.
pub(crate) fn decimal(bytes: &[u8]) -> String {
    BigUint::from_bytes_be(bytes).to_string()
}

/// `BN_num_bits`.
pub(crate) fn num_bits(bytes: &[u8]) -> usize {
    match minimal(bytes) {
        [] => 0,
        [first, rest @ ..] => rest.len() * 8 + (8 - first.leading_zeros() as usize),
    }
}

/// `BN_num_bytes`.
pub(crate) fn num_bytes(bytes: &[u8]) -> usize {
    minimal(bytes).len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting() {
        assert_eq!(hex(&[]), "0");
        assert_eq!(hex(&[0, 0]), "0");
        assert_eq!(hex(&[0, 0x01, 0xab]), "01ab");
        assert_eq!(decimal(&[0x01, 0x00, 0x01]), "65537");
        assert_eq!(num_bits(&[0, 0x01, 0x00]), 9);
        assert_eq!(num_bits(&[0x80]), 8);
        assert_eq!(num_bits(&[0]), 0);
        assert_eq!(num_bytes(&[0, 0x01, 0x00]), 2);
    }
}
