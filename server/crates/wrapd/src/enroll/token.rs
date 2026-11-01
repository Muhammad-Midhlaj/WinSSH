//! Pairing tokens (PROTOCOL.md 5.10): 32 random bytes, RFC 4648 base32 without padding (52
//! characters), shown to people in groups of four. Both sides normalise a token before use
//! (dashes and whitespace stripped, upper-cased); the host keeps and compares only
//! `SHA-256(normalised token)` as lowercase hex, in constant time, and never writes the token
//! itself anywhere.

use rand::RngCore;
use subtle::ConstantTimeEq;
use wrap_proto::canonical::sha256_hex;
use wrap_proto::limits::ENROLL_TOKEN_BYTES;

/// The RFC 4648 base32 alphabet.
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Longest token the host accepts after normalisation (a real one is 52 characters).
pub const MAX_TOKEN_LEN: usize = 256;

/// Length of a display token's groups.
const GROUP: usize = 4;

/// RFC 4648 base32 without padding.
pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let index = ((buffer >> bits) & 0x1f) as usize;
            out.push(char::from(ALPHABET[index]));
        }
    }
    if bits > 0 {
        let index = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(char::from(ALPHABET[index]));
    }
    out
}

/// A fresh token from the process CSPRNG: 52 base32 characters, no dashes.
pub fn generate_token() -> String {
    let mut bytes = [0u8; ENROLL_TOKEN_BYTES];
    rand::thread_rng().fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

/// The display form of a token: groups of four separated by dashes.
pub fn display_token(token: &str) -> String {
    let normalised = normalise_token(token);
    let chars: Vec<char> = normalised.chars().collect();
    chars
        .chunks(GROUP)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// Strips dashes and whitespace and upper-cases (the normalisation both sides apply).
pub fn normalise_token(token: &str) -> String {
    token
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .flat_map(char::to_uppercase)
        .collect()
}

/// Lowercase hex SHA-256 of the normalised token: the only form the host stores or compares.
pub fn token_hash(token: &str) -> String {
    sha256_hex(normalise_token(token).as_bytes())
}

/// Constant-time equality of two token hashes (both lowercase hex SHA-256; unequal lengths
/// compare unequal without leaking where they differ).
pub fn hashes_equal(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Picks the item whose hash equals `target` without an early exit: every candidate is
/// compared, and the chosen index is selected in constant time (`subtle`).
pub fn select_by_hash<'a, T>(
    items: &'a [T],
    hash_of: impl Fn(&T) -> &str,
    target: &str,
) -> Option<&'a T> {
    use subtle::ConditionallySelectable;
    let mut chosen = u32::MAX;
    for (i, item) in items.iter().enumerate() {
        let h = hash_of(item);
        let equal =
            h.as_bytes().ct_eq(target.as_bytes()) & u8::from(h.len() == target.len()).ct_eq(&1);
        let index = u32::try_from(i).unwrap_or(u32::MAX - 1);
        chosen = u32::conditional_select(&chosen, &index, equal);
    }
    usize::try_from(chosen).ok().and_then(|i| items.get(i))
}

/// Whether `s` is a request id: 32 lowercase hex characters (7.3 format).
pub fn is_request_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc_4648_vectors() {
        // RFC 4648 section 10, padding stripped.
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(b"fo"), "MZXQ");
        assert_eq!(base32_encode(b"foo"), "MZXW6");
        assert_eq!(base32_encode(b"foob"), "MZXW6YQ");
        assert_eq!(base32_encode(b"fooba"), "MZXW6YTB");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn tokens_are_52_base32_characters_and_display_in_groups_of_four() {
        let t = generate_token();
        assert_eq!(t.len(), 52);
        assert!(t.bytes().all(|b| ALPHABET.contains(&b)));
        assert_ne!(t, generate_token());
        let shown = display_token(&t);
        assert_eq!(shown.len(), 52 + 12);
        assert_eq!(shown.split('-').count(), 13);
        assert!(shown.split('-').all(|g| g.len() == 4));
        assert_eq!(normalise_token(&shown), t);
    }

    #[test]
    fn normalisation_and_hashing_are_shared_by_every_spelling() {
        let token = "ABCD-EFGH-IJKL";
        let same = [
            "abcd efgh ijkl",
            " abcdefghijkl\n",
            "ABCDEFGHIJKL",
            "ab-cd-ef-gh-ij-kl",
        ];
        for s in same {
            assert_eq!(normalise_token(s), "ABCDEFGHIJKL", "{s:?}");
            assert_eq!(token_hash(s), token_hash(token), "{s:?}");
        }
        assert_eq!(token_hash(token), sha256_hex(b"ABCDEFGHIJKL"));
        assert_ne!(token_hash(token), token_hash("ABCD-EFGH-IJKM"));
        assert!(hashes_equal(
            &token_hash(token),
            &token_hash("abcdefghijkl")
        ));
        assert!(!hashes_equal(&token_hash(token), &token_hash("x")));
        assert!(!hashes_equal("ab", "abc"));
    }

    #[test]
    fn select_by_hash_finds_exactly_the_matching_item() {
        let hashes: Vec<String> = (0..5).map(|i| token_hash(&format!("T{i}"))).collect();
        for (i, h) in hashes.iter().enumerate() {
            let found = select_by_hash(&hashes, |s| s.as_str(), h).unwrap();
            assert_eq!(found, &hashes[i]);
        }
        assert!(select_by_hash(&hashes, |s| s.as_str(), &token_hash("T9")).is_none());
        assert!(select_by_hash(&hashes, |s| s.as_str(), "short").is_none());
        let empty: Vec<String> = Vec::new();
        assert!(select_by_hash(&empty, |s| s.as_str(), &hashes[0]).is_none());
    }

    #[test]
    fn request_ids_are_32_lowercase_hex() {
        assert!(is_request_id(&wrap_proto::random_hex(16)));
        assert!(!is_request_id(&"A".repeat(32)));
        assert!(!is_request_id(&"a".repeat(31)));
        assert!(!is_request_id("..\\x"));
    }
}
