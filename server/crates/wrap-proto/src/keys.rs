//! Access keys (`docs/PROTOCOL.md` 5.12): the public-key identity of an agent that authenticates
//! with a bare key pair instead of a certificate issued by Agents-CA, and of a host that such an
//! agent pins.
//!
//! - [`PublicKey`]: a validated `SubjectPublicKeyInfo` read from what people have at hand, an
//!   OpenSSH `*.pub` line or a PEM `PUBLIC KEY` / `CERTIFICATE`-free block;
//! - [`openssh_private_to_pkcs8`]: an unencrypted OpenSSH private key file as PKCS#8, so the key
//!   in `~/.ssh` can be used as it is;
//! - [`AccessFile`]: the file `wrapd key new` / `wrapd key add` hands out.
//!
//! The fingerprint of a key is the lowercase hex SHA-256 of its `SubjectPublicKeyInfo` DER. It is
//! never the fingerprint of a certificate (5.4): the certificate that carries the key in the TLS
//! handshake is only an envelope and may differ from one connection to the next.

use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::canonical::sha256_hex;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// `AlgorithmIdentifier` of an EC key on P-256.
const ALG_P256: &[u8] = &[
    0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x03, 0x01, 0x07,
];
/// `AlgorithmIdentifier` of an EC key on P-384.
const ALG_P384: &[u8] = &[
    0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
    0x00, 0x22,
];
/// `AlgorithmIdentifier` of an Ed25519 key.
const ALG_ED25519: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
/// `AlgorithmIdentifier` of an RSA key.
const ALG_RSA: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];

/// Smallest accepted RSA modulus.
pub const RSA_MIN_BITS: usize = 2048;
/// Largest accepted RSA modulus (what the TLS stack verifies).
pub const RSA_MAX_BITS: usize = 8192;
/// Largest key or access file read, a bound on hostile input.
pub const MAX_KEY_TEXT: usize = 64 * 1024;

/// The key algorithms an access key may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    /// ECDSA on P-256 (what the host generates: every client stack can use it).
    EcdsaP256,
    /// ECDSA on P-384.
    EcdsaP384,
    /// Ed25519 (`wrap-client` only: Windows' own TLS stack cannot use it).
    Ed25519,
    /// RSA with this many modulus bits.
    Rsa(usize),
}

impl std::fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyAlgorithm::EcdsaP256 => f.write_str("ECDSA P-256"),
            KeyAlgorithm::EcdsaP384 => f.write_str("ECDSA P-384"),
            KeyAlgorithm::Ed25519 => f.write_str("Ed25519"),
            KeyAlgorithm::Rsa(bits) => write!(f, "RSA {bits}"),
        }
    }
}

/// A validated public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// `SubjectPublicKeyInfo` DER.
    pub spki: Vec<u8>,
    /// Its algorithm.
    pub algorithm: KeyAlgorithm,
    /// The comment of an OpenSSH line (`user@machine`), empty otherwise.
    pub comment: String,
}

impl PublicKey {
    /// Validates a `SubjectPublicKeyInfo`.
    pub fn from_spki(spki: &[u8]) -> Result<PublicKey, String> {
        Ok(PublicKey {
            algorithm: check_spki(spki)?,
            spki: spki.to_vec(),
            comment: String::new(),
        })
    }

    /// Reads an OpenSSH public key line or a PEM `PUBLIC KEY` block. Private keys are refused by
    /// name: whoever pastes one here should learn that it must stay where it was.
    pub fn parse(text: &str) -> Result<PublicKey, String> {
        let text = text.trim_start_matches('\u{feff}').trim();
        if text.len() > MAX_KEY_TEXT {
            return Err("the key text is too long".to_owned());
        }
        if text.contains("PRIVATE KEY") {
            return Err(
                "this is a PRIVATE key; give the public half (the .pub file) and keep the private \
                 key on the agent's machine"
                    .to_owned(),
            );
        }
        if text.contains("-----BEGIN PUBLIC KEY-----") {
            return PublicKey::from_spki(&pem_body(text, "PUBLIC KEY")?);
        }
        if text.starts_with("-----BEGIN") || text.starts_with("---- BEGIN") {
            return Err(
                "unsupported key file; give an OpenSSH public key line (ssh-ed25519 AAAA...) or a \
                 PEM \"BEGIN PUBLIC KEY\" block"
                    .to_owned(),
            );
        }
        let mut lines = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        let line = lines.next().ok_or("no public key given")?;
        if lines.next().is_some() {
            return Err("more than one public key given; add them one at a time".to_owned());
        }
        parse_openssh_line(line)
    }

    /// Lowercase hex SHA-256 of the `SubjectPublicKeyInfo`.
    pub fn fp(&self) -> String {
        key_fp(&self.spki)
    }

    /// Base64 of the `SubjectPublicKeyInfo`, as `access.toml` stores it.
    pub fn to_base64(&self) -> String {
        B64.encode(&self.spki)
    }

    /// The reverse of [`PublicKey::to_base64`].
    pub fn from_base64(s: &str) -> Result<PublicKey, String> {
        let der = B64
            .decode(s.trim())
            .map_err(|e| format!("the public key is not base64: {e}"))?;
        PublicKey::from_spki(&der)
    }

    /// The key as a PEM `PUBLIC KEY` block.
    pub fn to_pem(&self) -> String {
        pem_encode("PUBLIC KEY", &self.spki)
    }
}

/// The fingerprint of a key given its `SubjectPublicKeyInfo` DER.
pub fn key_fp(spki: &[u8]) -> String {
    sha256_hex(spki)
}

/// Whether `s` is a key fingerprint: 64 lowercase hex digits.
pub fn is_key_fp(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.extend(chunk.iter().map(|b| char::from(*b)));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn pem_body(text: &str, label: &str) -> Result<Vec<u8>, String> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin).ok_or_else(|| format!("no {begin}"))? + begin.len();
    let len = text[start..]
        .find(&end)
        .ok_or_else(|| format!("{begin} without {end}"))?;
    let after = start + len + end.len();
    if text[after..].contains("-----BEGIN") {
        return Err("the file holds more than one PEM block; exactly one is expected".to_owned());
    }
    let b64: String = text[start..start + len].split_whitespace().collect();
    B64.decode(b64)
        .map_err(|e| format!("the PEM block is not base64: {e}"))
}

// ---------------------------------------------------------------------------------------------
// DER
// ---------------------------------------------------------------------------------------------

/// One strict DER TLV: `(tag, contents, rest)`.
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let first = *input.get(1)?;
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 3 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*input.get(2 + i)?);
        }
        // DER: the shortest form only, or one key would have two fingerprints.
        if len < 0x80 || (n > 1 && len >> (8 * (n - 1)) == 0) {
            return None;
        }
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    (end <= input.len()).then(|| (tag, &input[header..end], &input[end..]))
}

fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = contents.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(contents);
    out
}

fn spki(alg: &[u8], key: &[u8]) -> Vec<u8> {
    let mut bits = vec![0u8];
    bits.extend_from_slice(key);
    let mut body = alg.to_vec();
    body.extend(der(0x03, &bits));
    der(0x30, &body)
}

/// A positive DER INTEGER without superfluous leading zeros: its magnitude bytes.
fn positive_int(contents: &[u8]) -> Option<&[u8]> {
    match contents {
        [] => None,
        [b, ..] if b & 0x80 != 0 => None,
        [0] => None,
        [0, b, ..] if b & 0x80 == 0 => None,
        [0, rest @ ..] => Some(rest),
        all => Some(all),
    }
}

fn check_spki(input: &[u8]) -> Result<KeyAlgorithm, String> {
    let bad = || "not a valid public key (SubjectPublicKeyInfo)".to_owned();
    let (0x30, body, []) = tlv(input).ok_or_else(bad)? else {
        return Err(bad());
    };
    let (0x30, _, rest) = tlv(body).ok_or_else(bad)? else {
        return Err(bad());
    };
    let alg = &body[..body.len() - rest.len()];
    let (0x03, bits, []) = tlv(rest).ok_or_else(bad)? else {
        return Err(bad());
    };
    let Some((0, key)) = bits.split_first() else {
        return Err(bad());
    };
    if alg == ALG_P256 {
        if key.len() == 65 && key[0] == 4 {
            return Ok(KeyAlgorithm::EcdsaP256);
        }
        return Err("the P-256 key is not an uncompressed point".to_owned());
    }
    if alg == ALG_P384 {
        if key.len() == 97 && key[0] == 4 {
            return Ok(KeyAlgorithm::EcdsaP384);
        }
        return Err("the P-384 key is not an uncompressed point".to_owned());
    }
    if alg == ALG_ED25519 {
        return if key.len() == 32 {
            Ok(KeyAlgorithm::Ed25519)
        } else {
            Err("the Ed25519 key is not 32 bytes".to_owned())
        };
    }
    if alg == ALG_RSA {
        let (0x30, seq, []) = tlv(key).ok_or_else(bad)? else {
            return Err(bad());
        };
        let (0x02, n, rest) = tlv(seq).ok_or_else(bad)? else {
            return Err(bad());
        };
        let (0x02, e, []) = tlv(rest).ok_or_else(bad)? else {
            return Err(bad());
        };
        let n = positive_int(n).ok_or_else(bad)?;
        let e = positive_int(e).ok_or_else(bad)?;
        let bits = n.len() * 8 - n[0].leading_zeros() as usize;
        if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
            return Err(format!(
                "the RSA key has {bits} bits; {RSA_MIN_BITS} to {RSA_MAX_BITS} are accepted"
            ));
        }
        if e.last().is_none_or(|b| b & 1 == 0) || e == [1] {
            return Err("the RSA key has an invalid public exponent".to_owned());
        }
        return Ok(KeyAlgorithm::Rsa(bits));
    }
    Err(
        "unsupported key type; use Ed25519, ECDSA P-256, ECDSA P-384 or RSA (2048 bits or more)"
            .to_owned(),
    )
}

// ---------------------------------------------------------------------------------------------
// OpenSSH
// ---------------------------------------------------------------------------------------------

/// A reader over the SSH wire encoding (RFC 4251 `string` = u32 length + bytes).
struct Ssh<'a>(&'a [u8]);

impl<'a> Ssh<'a> {
    fn u32(&mut self) -> Result<u32, String> {
        let (head, rest) = self
            .0
            .split_first_chunk::<4>()
            .ok_or("the OpenSSH key data is truncated")?;
        self.0 = rest;
        Ok(u32::from_be_bytes(*head))
    }

    fn string(&mut self) -> Result<&'a [u8], String> {
        let n = self.u32()? as usize;
        if n > self.0.len() {
            return Err("the OpenSSH key data is truncated".to_owned());
        }
        let (s, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(s)
    }
}

fn parse_openssh_line(line: &str) -> Result<PublicKey, String> {
    let mut parts = line.splitn(3, char::is_whitespace);
    let kind = parts.next().unwrap_or_default();
    let data = parts.next().unwrap_or_default().trim();
    let comment: String = parts
        .next()
        .unwrap_or_default()
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    if kind.starts_with("sk-") {
        return Err(
            "security-key (FIDO) SSH keys cannot sign a TLS handshake; use an ordinary key"
                .to_owned(),
        );
    }
    if !(kind.starts_with("ssh-") || kind.starts_with("ecdsa-")) {
        return Err(
            "not a public key; expected a line such as \"ssh-ed25519 AAAA... name\" or a PEM \
             \"BEGIN PUBLIC KEY\" block"
                .to_owned(),
        );
    }
    let blob = B64
        .decode(data)
        .map_err(|e| format!("the key data of the {kind} line is not base64: {e}"))?;
    let mut key = public_from_blob(&blob)?;
    let mut r = Ssh(&blob);
    if r.string()? != kind.as_bytes() {
        return Err(format!("the key data does not match its type {kind}"));
    }
    key.comment = comment;
    Ok(key)
}

/// The public key of an SSH public key blob.
fn public_from_blob(blob: &[u8]) -> Result<PublicKey, String> {
    let mut r = Ssh(blob);
    let kind = r.string()?;
    let der = match kind {
        b"ssh-ed25519" => spki(ALG_ED25519, r.string()?),
        b"ecdsa-sha2-nistp256" => {
            expect_curve(r.string()?, b"nistp256")?;
            spki(ALG_P256, r.string()?)
        }
        b"ecdsa-sha2-nistp384" => {
            expect_curve(r.string()?, b"nistp384")?;
            spki(ALG_P384, r.string()?)
        }
        b"ssh-rsa" => {
            let e = r.string()?;
            let n = r.string()?;
            let mut seq = der_int(n);
            seq.extend(der_int(e));
            spki(ALG_RSA, &der_tag_seq(&seq))
        }
        other => {
            return Err(format!(
                "unsupported SSH key type {}; use ssh-ed25519, ecdsa-sha2-nistp256, \
                 ecdsa-sha2-nistp384 or ssh-rsa",
                String::from_utf8_lossy(&other[..other.len().min(40)])
            ))
        }
    };
    if !r.0.is_empty() {
        return Err("the SSH key data has trailing bytes".to_owned());
    }
    PublicKey::from_spki(&der)
}

fn expect_curve(got: &[u8], want: &[u8]) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err("the SSH key names two different curves".to_owned())
    }
}

/// An SSH `mpint` is already a minimal two's-complement integer, which is what DER wants.
fn der_int(mpint: &[u8]) -> Vec<u8> {
    der(0x02, mpint)
}

fn der_tag_seq(contents: &[u8]) -> Vec<u8> {
    der(0x30, contents)
}

/// Whether `text` is an OpenSSH private key file.
pub fn is_openssh_private(text: &str) -> bool {
    text.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
}

/// An unencrypted OpenSSH private key (Ed25519 or ECDSA) as a PKCS#8 PEM. RSA keys and
/// passphrase-protected keys are refused with the `ssh-keygen` command that converts a copy.
pub fn openssh_private_to_pkcs8(text: &str) -> Result<String, String> {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    const CONVERT: &str =
        "make a converted copy: copy the key file, then run \"ssh-keygen -p -m PKCS8 -f <copy>\" \
         with an empty new passphrase";
    if text.len() > MAX_KEY_TEXT {
        return Err("the key file is too long".to_owned());
    }
    let data = pem_body(text, "OPENSSH PRIVATE KEY")?;
    let rest = data
        .strip_prefix(MAGIC)
        .ok_or("not an OpenSSH private key file")?;
    let mut r = Ssh(rest);
    let cipher = r.string()?;
    let _kdf = r.string()?;
    let _kdf_options = r.string()?;
    if cipher != b"none" {
        return Err(format!(
            "the key is protected by a passphrase, which an unattended agent cannot type; {CONVERT}"
        ));
    }
    if r.u32()? != 1 {
        return Err("the file holds more than one key".to_owned());
    }
    let public = public_from_blob(r.string()?);
    let mut p = Ssh(r.string()?);
    if p.u32()? != p.u32()? {
        return Err("the OpenSSH private key is damaged (check values differ)".to_owned());
    }
    let kind = p.string()?;
    let pkcs8 = match kind {
        b"ssh-ed25519" => {
            let public = p.string()?;
            let private = p.string()?;
            // 32-byte seed followed by the public key.
            if private.len() != 64 || &private[32..] != public {
                return Err("the Ed25519 private key is damaged".to_owned());
            }
            let mut body = vec![0x02, 0x01, 0x00];
            body.extend_from_slice(ALG_ED25519);
            body.extend(der(0x04, &der(0x04, &private[..32])));
            der(0x30, &body)
        }
        b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" => {
            let (alg, size) = if kind.ends_with(b"256") {
                (ALG_P256, 32)
            } else {
                (ALG_P384, 48)
            };
            let _curve = p.string()?;
            let point = p.string()?;
            let scalar = p.string()?;
            let scalar = scalar.strip_prefix(&[0]).unwrap_or(scalar);
            if scalar.len() > size {
                return Err("the ECDSA private key is damaged".to_owned());
            }
            let mut fixed = vec![0u8; size - scalar.len()];
            fixed.extend_from_slice(scalar);
            // ECPrivateKey { version 1, privateKey, [1] publicKey }
            let mut bits = vec![0u8];
            bits.extend_from_slice(point);
            let mut ec = vec![0x02, 0x01, 0x01];
            ec.extend(der(0x04, &fixed));
            ec.extend(der(0xa1, &der(0x03, &bits)));
            let mut body = vec![0x02, 0x01, 0x00];
            body.extend_from_slice(alg);
            body.extend(der(0x04, &der(0x30, &ec)));
            der(0x30, &body)
        }
        b"ssh-rsa" => {
            return Err(format!(
                "RSA keys in the OpenSSH format are not read directly; {CONVERT}"
            ))
        }
        _ => {
            return Err(match public {
                Err(e) => e,
                Ok(_) => "unsupported private key type".to_owned(),
            })
        }
    };
    Ok(pem_encode("PRIVATE KEY", &pkcs8))
}

// ---------------------------------------------------------------------------------------------
// The access file
// ---------------------------------------------------------------------------------------------

/// `wrap_access` of the only format version.
pub const ACCESS_FILE_VERSION: u32 = 1;
/// Extension of an access file that holds a private key.
pub const ACCESS_KEY_EXT: &str = "wrapkey";
/// Extension of an access file without one (for an agent that has its own key).
pub const ACCESS_HOST_EXT: &str = "wraphost";

/// The host half of an [`AccessFile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessHost {
    /// `wrap://host/<name>`.
    pub uri: String,
    /// The host's key fingerprint: what authenticates the host to the agent.
    pub key: String,
    /// `address:port`, in the order to try them.
    pub addresses: Vec<String>,
}

/// Everything an agent needs to reach a host, in one JSON file.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessFile {
    /// Format version, [`ACCESS_FILE_VERSION`].
    pub wrap_access: u32,
    /// The access key's name: the agent is `wrap://agent/<name>`.
    pub name: String,
    /// The host.
    pub host: AccessHost,
    /// The self-signed certificate that carries the key in the TLS handshake (PEM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    /// PKCS#8 PEM private key. Absent when the agent brought its own key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
}

impl std::fmt::Debug for AccessFile {
    /// Never prints the private key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessFile")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("has_private_key", &self.private_key.is_some())
            .finish_non_exhaustive()
    }
}

impl AccessFile {
    /// Parses and validates the text of an access file.
    pub fn parse(text: &str) -> Result<AccessFile, String> {
        if text.len() > MAX_KEY_TEXT {
            return Err("the access file is too long".to_owned());
        }
        let f: AccessFile = serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .map_err(|e| format!("not a WRAP access file: {e}"))?;
        if f.wrap_access != ACCESS_FILE_VERSION {
            return Err(format!(
                "access file version {} is not supported by this client",
                f.wrap_access
            ));
        }
        if !crate::uri::is_valid_name(&f.name) {
            return Err(format!("invalid access key name {:?}", f.name));
        }
        let host_ok = f
            .host
            .uri
            .strip_prefix("wrap://host/")
            .is_some_and(crate::uri::is_valid_name);
        if !host_ok {
            return Err(format!("invalid host URI {:?}", f.host.uri));
        }
        if !is_key_fp(&f.host.key) {
            return Err("the host key is not a 64-digit fingerprint".to_owned());
        }
        if f.host.addresses.is_empty() {
            return Err("the access file names no host address".to_owned());
        }
        if f.private_key.is_some() != f.certificate.is_some() {
            return Err("an access file holds both a certificate and a key, or neither".to_owned());
        }
        Ok(f)
    }

    /// The file's text.
    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).unwrap_or_default();
        s.push('\n');
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Generated with ssh-keygen for these tests only.
    include!("../tests/data/ssh_keys.rs");

    #[test]
    fn openssh_public_lines_match_what_ssh_keygen_exports() {
        for (line, pem, alg) in [
            (ED25519_PUB, ED25519_SPKI, KeyAlgorithm::Ed25519),
            (P256_PUB, P256_SPKI, KeyAlgorithm::EcdsaP256),
            (P384_PUB, P384_SPKI, KeyAlgorithm::EcdsaP384),
            (RSA_PUB, RSA_SPKI, KeyAlgorithm::Rsa(2048)),
        ] {
            let a = PublicKey::parse(line).expect("ssh line");
            let b = PublicKey::parse(pem).expect("pem");
            assert_eq!(a.spki, b.spki, "{alg}");
            assert_eq!(a.algorithm, alg);
            assert_eq!(a.comment, "test@wrap");
            assert_eq!(a.fp(), b.fp());
            assert!(is_key_fp(&a.fp()));
            assert_eq!(
                PublicKey::parse(&a.to_pem()).expect("round trip").spki,
                a.spki
            );
            assert_eq!(
                PublicKey::from_base64(&a.to_base64()).expect("b64").spki,
                a.spki
            );
        }
    }

    #[test]
    fn openssh_private_keys_convert_or_say_why_not() {
        for key in [ED25519_KEY, P256_KEY, P384_KEY] {
            assert!(is_openssh_private(key));
            let pem = openssh_private_to_pkcs8(key).expect("pkcs8");
            assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        }
        let e = openssh_private_to_pkcs8(RSA_KEY).expect_err("rsa");
        assert!(e.contains("ssh-keygen -p -m PKCS8"), "{e}");
        let e = openssh_private_to_pkcs8(ED25519_ENCRYPTED_KEY).expect_err("encrypted");
        assert!(e.contains("passphrase"), "{e}");
    }

    #[test]
    fn what_is_not_a_public_key_is_refused() {
        let e = PublicKey::parse(ED25519_KEY).expect_err("private");
        assert!(e.contains("PRIVATE key"), "{e}");
        for bad in [
            "",
            "hello",
            "ssh-ed25519",
            "ssh-ed25519 !!!!",
            "ssh-ed25519 AAAA",
            "ssh-dss AAAAB3NzaC1kc3M=",
            "sk-ssh-ed25519@openssh.com AAAA",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
            "-----BEGIN PUBLIC KEY-----\nAAAA",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        ] {
            assert!(PublicKey::parse(bad).is_err(), "{bad:?}");
        }
        // Two keys at once, a type that does not match its data, an old small RSA key.
        assert!(PublicKey::parse(&format!("{ED25519_PUB}\n{P256_PUB}")).is_err());
        let data = ED25519_PUB.split(' ').nth(1).expect("data");
        assert!(PublicKey::parse(&format!("ssh-rsa {data}")).is_err());
        let e = PublicKey::parse(RSA1024_PUB).expect_err("1024");
        assert!(e.contains("1024 bits"), "{e}");
        // Trailing bytes and a non-minimal length would give one key two fingerprints.
        let mut spki = PublicKey::parse(P256_PUB).expect("p256").spki;
        spki.push(0);
        assert!(PublicKey::from_spki(&spki).is_err());
        spki.pop();
        let mut long = vec![0x30, 0x81, spki[1]];
        long.extend_from_slice(&spki[2..]);
        assert!(PublicKey::from_spki(&long).is_err());
    }

    #[test]
    fn access_files_round_trip_and_are_checked() {
        let f = AccessFile {
            wrap_access: 1,
            name: "laptop".into(),
            host: AccessHost {
                uri: "wrap://host/build-07".into(),
                key: "ab".repeat(32),
                addresses: vec!["100.64.0.1:9727".into()],
            },
            certificate: Some("C".into()),
            private_key: Some("SECRET".into()),
        };
        assert_eq!(AccessFile::parse(&f.to_json()).expect("parse"), f);
        assert!(!format!("{f:?}").contains("SECRET"));
        let host_only = AccessFile {
            certificate: None,
            private_key: None,
            ..f.clone()
        };
        assert!(!host_only.to_json().contains("private_key"));
        AccessFile::parse(&host_only.to_json()).expect("host only");
        let bad = |edit: &dyn Fn(&mut AccessFile)| {
            let mut x = f.clone();
            edit(&mut x);
            AccessFile::parse(&x.to_json()).expect_err("refused")
        };
        bad(&|x| x.wrap_access = 2);
        bad(&|x| x.name = "a b".into());
        bad(&|x| x.host.uri = "wrap://agent/x".into());
        bad(&|x| x.host.key = "AB".repeat(32));
        bad(&|x| x.host.addresses.clear());
        bad(&|x| x.certificate = None);
        assert!(AccessFile::parse("{}").is_err());
    }
}
