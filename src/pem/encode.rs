use base64::{engine::general_purpose::STANDARD, Engine as _};

/// Encodes DER as PEM with 64 character lines, like BoringSSL's `PEM_write`.
pub(crate) fn encode_pem(label: &str, der: &[u8]) -> String {
    let base64 = STANDARD.encode(der);

    let mut pem = format!("-----BEGIN {label}-----\n");
    // base64 is ASCII, so every chunk is valid UTF-8.
    for line in base64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_wrapping() {
        assert_eq!(encode_pem("X", &[]), "-----BEGIN X-----\n-----END X-----\n");
        let pem = encode_pem("X", &[0; 96]);
        let lines: Vec<_> = pem.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[1].len(), 64);
        assert_eq!(lines[2].len(), 64);
    }
}
