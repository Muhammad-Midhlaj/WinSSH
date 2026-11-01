//! Signature encodings: CNG's `NCryptSignHash` returns an ECDSA signature as the fixed-width
//! concatenation `r || s`, while TLS and X.509 carry `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER,
//! s INTEGER }` in DER. Also the DER `RSAPublicKey` built from CNG's `BCRYPT_RSAKEY_BLOB`.

/// DER of one non-negative INTEGER from big-endian magnitude bytes.
fn der_uint(mag: &[u8], out: &mut Vec<u8>) {
    let first = mag.iter().position(|b| *b != 0).unwrap_or(mag.len());
    let mag = &mag[first..];
    let pad = mag.first().is_none_or(|b| *b & 0x80 != 0);
    let len = mag.len() + usize::from(pad);
    out.push(0x02);
    der_len(len, out);
    if pad {
        out.push(0);
    }
    out.extend_from_slice(mag);
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(bytes.len() - 1);
        out.push(0x80 | (bytes.len() - first) as u8);
        out.extend_from_slice(&bytes[first..]);
    }
}

fn der_seq(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(0x30);
    der_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

/// Converts a raw `r || s` ECDSA signature (both halves the same width) to DER. `None` when the
/// input has odd length or is empty.
pub fn ecdsa_raw_to_der(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return None;
    }
    let (r, s) = raw.split_at(raw.len() / 2);
    let mut content = Vec::with_capacity(raw.len() + 8);
    der_uint(r, &mut content);
    der_uint(s, &mut content);
    Some(der_seq(&content))
}

/// DER `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }` (PKCS#1).
pub fn rsa_public_key_der(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(modulus.len() + exponent.len() + 8);
    der_uint(modulus, &mut content);
    der_uint(exponent, &mut content);
    der_seq(&content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r_s_to_der_pads_and_strips() {
        // r with the high bit set gets a 0x00 pad; s with leading zeros is shortened.
        let mut raw = vec![0x80u8; 32];
        let mut s = vec![0u8; 32];
        s[30] = 0x01;
        s[31] = 0x02;
        raw.extend_from_slice(&s);
        let der = ecdsa_raw_to_der(&raw).expect("der");
        let mut want = vec![0x30, 0x27, 0x02, 0x21, 0x00];
        want.extend_from_slice(&[0x80; 32]);
        want.extend_from_slice(&[0x02, 0x02, 0x01, 0x02]);
        assert_eq!(der, want);
        assert!(ecdsa_raw_to_der(&[1, 2, 3]).is_none());
        assert!(ecdsa_raw_to_der(&[]).is_none());
        // An all-zero half encodes as INTEGER 0.
        let der = ecdsa_raw_to_der(&[0, 0, 0, 1]).expect("der");
        assert_eq!(der, vec![0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]);
    }

    #[test]
    fn r_s_to_der_verifies_with_a_real_key() {
        // Sign with rcgen/ring (DER), convert DER -> raw -> DER and check the round trip.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
        let params = rcgen::CertificateParams::new(vec!["x.test".to_owned()]).expect("params");
        let cert = params.self_signed(&key).expect("cert");
        // Take the certificate's own signature (DER) and its TBS.
        let der = cert.der().as_ref().to_vec();
        let (_, c) = x509_parser::parse_x509_certificate(&der).expect("parse");
        let sig_der = c.signature_value.data.to_vec();
        let tbs = c.tbs_certificate.as_ref().to_vec();
        let raw = der_to_raw(&sig_der, 32);
        let back = ecdsa_raw_to_der(&raw).expect("der");
        let alg = webpki::aws_lc_rs::ECDSA_P256_SHA256;
        alg.verify_signature(key.public_key_raw(), &tbs, &back)
            .expect("converted signature verifies");
    }

    /// Test helper: DER ECDSA-Sig-Value -> fixed-width r || s.
    fn der_to_raw(der: &[u8], width: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut p = 2usize; // SEQUENCE, short length
        for _ in 0..2 {
            assert_eq!(der[p], 0x02);
            let len = usize::from(der[p + 1]);
            let mut v = der[p + 2..p + 2 + len].to_vec();
            while v.len() > width && v[0] == 0 {
                v.remove(0);
            }
            let mut padded = vec![0u8; width - v.len()];
            padded.extend_from_slice(&v);
            out.extend_from_slice(&padded);
            p += 2 + len;
        }
        out
    }

    #[test]
    fn rsa_public_key_shape() {
        let der = rsa_public_key_der(&[0xc0, 0x01], &[0x01, 0x00, 0x01]);
        assert_eq!(
            der,
            vec![0x30, 0x0a, 0x02, 0x03, 0x00, 0xc0, 0x01, 0x02, 0x03, 0x01, 0x00, 0x01]
        );
    }
}
