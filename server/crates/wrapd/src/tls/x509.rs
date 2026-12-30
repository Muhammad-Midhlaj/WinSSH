//! Certificate facts the WRAP checks need beyond what rustls/webpki expose: the `wrap://` URI
//! SANs (5.2), the RFC 4514 subject string (9.1 `principal.subject`), the validity window in
//! Unix ms (5.5, 5.8), and the raw serial and issuer for CRL lookups (5.7). Parsing uses
//! `x509-parser`; the minimal DER reader at the bottom serves the CRL signature check.

use wrap_proto::fingerprint::fp_of_der;
use wrap_proto::uri::{Class, WrapUri};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::x509::X509Name;

/// What the host needs to know about a leaf certificate.
#[derive(Debug, Clone)]
pub(crate) struct LeafFacts {
    /// Lowercase hex SHA-256 of the DER (5.4).
    pub fp: String,
    /// RFC 4514 subject.
    pub subject: String,
    /// Every URI SAN that starts with `wrap://`, as written.
    pub wrap_uris: Vec<String>,
    /// `notBefore` in Unix ms.
    pub not_before_ms: i64,
    /// `notAfter` in Unix ms.
    pub not_after_ms: i64,
    /// Serial number content octets with leading zero octets removed.
    pub serial: Vec<u8>,
    /// DER of the issuer name.
    pub issuer_raw: Vec<u8>,
    /// DER of the `SubjectPublicKeyInfo`.
    pub spki: Vec<u8>,
    /// Issuer and subject are the same name: the envelope of a bare key (5.12), never a leaf of
    /// Agents-CA.
    pub self_issued: bool,
}

/// Parses `der` into [`LeafFacts`].
pub(crate) fn leaf_facts(der: &[u8]) -> Result<LeafFacts, String> {
    let (_, cert) =
        X509Certificate::from_der(der).map_err(|e| format!("cannot parse certificate: {e}"))?;
    let mut wrap_uris = Vec::new();
    match cert.subject_alternative_name() {
        Ok(Some(san)) => {
            for name in &san.value.general_names {
                if let GeneralName::URI(uri) = name {
                    if uri.starts_with("wrap://") {
                        wrap_uris.push((*uri).to_owned());
                    }
                }
            }
        }
        Ok(None) => {}
        Err(e) => return Err(format!("invalid subjectAltName: {e}")),
    }
    let validity = cert.validity();
    Ok(LeafFacts {
        fp: fp_of_der(der),
        subject: rfc4514(cert.subject()),
        wrap_uris,
        not_before_ms: validity.not_before.timestamp().saturating_mul(1000),
        not_after_ms: validity.not_after.timestamp().saturating_mul(1000),
        serial: normalise_serial(cert.raw_serial()),
        issuer_raw: cert.issuer().as_raw().to_vec(),
        spki: cert.public_key().raw.to_vec(),
        self_issued: cert.issuer().as_raw() == cert.subject().as_raw(),
    })
}

/// 5.2: exactly one `wrap://` URI SAN, of `class`. Anything else is the `no_san` failure.
pub(crate) fn single_wrap_uri(facts: &LeafFacts, class: Class) -> Result<WrapUri, String> {
    match facts.wrap_uris.as_slice() {
        [one] => {
            let uri: WrapUri = one
                .parse()
                .map_err(|e| format!("SAN URI {one:?} is not a WRAP URI: {e}"))?;
            if uri.class != class {
                return Err(format!(
                    "SAN URI {one} is not a wrap://{}/ URI",
                    class.as_str()
                ));
            }
            Ok(uri)
        }
        [] => Err("the certificate carries no wrap:// URI SAN".to_owned()),
        _ => Err("the certificate carries more than one wrap:// URI SAN".to_owned()),
    }
}

/// Serial octets without leading zero octets (a DER INTEGER may carry one for the sign bit).
pub(crate) fn normalise_serial(raw: &[u8]) -> Vec<u8> {
    let first = raw.iter().position(|b| *b != 0).unwrap_or(raw.len());
    raw[first..].to_vec()
}

/// The RFC 4514 string of a name: RDNs in reverse order of the DER sequence separated by `,`,
/// multi-valued RDNs joined by `+`, well-known attribute types by their short names, other types
/// as dotted OIDs, string values escaped, non-string values as `#<hex>` of their content octets.
pub(crate) fn rfc4514(name: &X509Name<'_>) -> String {
    let rdns: Vec<String> = name
        .iter_rdn()
        .map(|rdn| {
            rdn.iter()
                .map(|atv| {
                    let oid = atv.attr_type().to_id_string();
                    let key = short_name(&oid).map_or(oid, str::to_owned);
                    let value = match atv.as_str() {
                        Ok(s) => escape_value(s),
                        Err(_) => format!("#{}", hex::encode(atv.attr_value().as_bytes())),
                    };
                    format!("{key}={value}")
                })
                .collect::<Vec<_>>()
                .join("+")
        })
        .collect();
    rdns.into_iter().rev().collect::<Vec<_>>().join(",")
}

fn short_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.6" => "C",
        "2.5.4.9" => "STREET",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        _ => return None,
    })
}

/// RFC 4514 section 2.4 escaping.
fn escape_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let last = s.chars().count().saturating_sub(1);
    for (i, c) in s.chars().enumerate() {
        match c {
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '#' if i == 0 => out.push_str("\\#"),
            ' ' if i == 0 || i == last => out.push_str("\\ "),
            '\0' => out.push_str("\\00"),
            _ => out.push(c),
        }
    }
    out
}

/// One DER TLV: tag, content octets, the whole encoding, and what follows it.
pub(crate) struct Tlv<'a> {
    pub tag: u8,
    pub contents: &'a [u8],
    pub whole: &'a [u8],
    pub rest: &'a [u8],
}

/// Reads one DER TLV (definite lengths up to four length octets).
pub(crate) fn read_tlv(input: &[u8]) -> Option<Tlv<'_>> {
    let (&tag, after_tag) = input.split_first()?;
    let (&len0, mut after_len) = after_tag.split_first()?;
    let len = if len0 < 0x80 {
        usize::from(len0)
    } else {
        let n = usize::from(len0 & 0x7f);
        if n == 0 || n > 4 || after_len.len() < n {
            return None;
        }
        let mut len = 0usize;
        for &b in &after_len[..n] {
            len = (len << 8) | usize::from(b);
        }
        after_len = &after_len[n..];
        len
    };
    if after_len.len() < len {
        return None;
    }
    let header = input.len() - after_len.len();
    Some(Tlv {
        tag,
        contents: &after_len[..len],
        whole: &input[..header + len],
        rest: &after_len[len..],
    })
}

/// The content of a BIT STRING with zero unused bits (keys and signatures).
pub(crate) fn bit_string_bytes<'a>(tlv: &Tlv<'a>) -> Option<&'a [u8]> {
    const BIT_STRING: u8 = 0x03;
    if tlv.tag != BIT_STRING {
        return None;
    }
    match tlv.contents.split_first() {
        Some((0, bits)) => Some(bits),
        _ => None,
    }
}
