//! Certificate fingerprints (`docs/PROTOCOL.md` 5.4).
//!
//! `fp` is the lowercase hex SHA-256 of the certificate's DER encoding: neither the SPKI hash
//! nor the SHA-1 thumbprint. The same function serves agent, host and relay certificates and
//! every pin set.

use crate::canonical::sha256_hex;

/// Fingerprint of a certificate given its DER bytes (5.4): lowercase hex SHA-256 of the DER.
pub fn fp_of_der(der: &[u8]) -> String {
    sha256_hex(der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_der_is_sha256_of_nothing() {
        assert_eq!(
            fp_of_der(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn is_lowercase_hex_of_64_chars() {
        let fp = fp_of_der(b"\x30\x82\x01\x00");
        assert_eq!(fp.len(), 64);
        assert!(fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }
}
