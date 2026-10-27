//! Binary Windows security identifiers (INTERFACES.md, `win::sid`; PROTOCOL.md 16.1, 15.1, 16.6).
//!
//! [`Sid`] owns the binary form of a SID (`Vec<u8>`). The string parsing and formatting
//! (`Display`/`FromStr`) and the well-known constructors are pure Rust — they build and read the
//! documented on-disk SID layout directly and need no Win32 call, so they are unit-tested in this
//! module. The account-lookup helpers ([`Sid::service_sid`], [`lookup_account`], [`Sid::well_known`],
//! [`Sid::from_psid`]) call Win32 and are therefore only meaningful on Windows.
//!
//! Binary layout: `revision (u8)`, `sub_authority_count (u8)`, `identifier_authority (6 bytes,
//! big-endian)`, then `sub_authority_count` × `u32` little-endian.

use std::ffi::c_void;
use std::fmt;
use std::io;
use std::str::FromStr;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{
    CreateWellKnownSid, GetLengthSid, IsValidSid, LookupAccountNameW, LookupAccountSidW, PSID,
    SID_NAME_USE, WELL_KNOWN_SID_TYPE,
};

/// Maximum number of sub-authorities a SID may carry (`SID_MAX_SUB_AUTHORITIES`).
const SID_MAX_SUB_AUTHORITIES: usize = 15;

/// An owned binary Windows security identifier (PROTOCOL.md 16.1).
///
/// The wrapped bytes are the canonical binary SID; [`Sid::as_psid`] hands the Win32 APIs a `PSID`
/// that borrows them, so the `Sid` must outlive every call it is passed to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Sid(Vec<u8>);

/// Failure to parse a `S-1-...` string into a [`Sid`] (PROTOCOL.md 16.1).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SidParseError {
    /// The string did not start with the `S` tag or had too few components.
    #[error("malformed SID string")]
    Malformed,
    /// A numeric component (revision, authority or sub-authority) did not parse.
    #[error("invalid numeric component in SID string")]
    BadNumber,
    /// More than `SID_MAX_SUB_AUTHORITIES` sub-authorities were present.
    #[error("too many sub-authorities in SID string")]
    TooManySubAuthorities,
}

impl Sid {
    /// Builds a SID from its revision, 48-bit identifier authority and sub-authorities.
    ///
    /// Infallible and pure: it only assembles the documented binary layout (PROTOCOL.md 16.1).
    /// Used by the well-known constructors below.
    #[must_use]
    pub fn from_components(revision: u8, authority: u64, sub_authorities: &[u32]) -> Sid {
        let mut bytes = Vec::with_capacity(8 + 4 * sub_authorities.len());
        bytes.push(revision);
        bytes.push(sub_authorities.len() as u8);
        // Identifier authority is the low 6 bytes of a 48-bit big-endian value.
        bytes.extend_from_slice(&authority.to_be_bytes()[2..8]);
        for sub in sub_authorities {
            bytes.extend_from_slice(&sub.to_le_bytes());
        }
        Sid(bytes)
    }

    /// Borrows the binary SID bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Hands a `PSID` that borrows this SID's bytes to a Win32 call.
    ///
    /// The returned pointer is valid only while `self` lives; the APIs WRAP calls with it treat the
    /// SID as input and never retain the pointer.
    #[must_use]
    pub fn as_psid(&self) -> PSID {
        PSID(self.0.as_ptr() as *mut c_void)
    }

    /// The local `SYSTEM` account, `S-1-5-18` (PROTOCOL.md 15.1, 16.3).
    #[must_use]
    pub fn system() -> Sid {
        Sid::from_components(1, 5, &[18])
    }

    /// The `BUILTIN\Administrators` group, `S-1-5-32-544` (PROTOCOL.md 16.3).
    #[must_use]
    pub fn administrators() -> Sid {
        Sid::from_components(1, 5, &[32, 544])
    }

    /// The `BUILTIN\Users` group, `S-1-5-32-545` (PROTOCOL.md 16.3 restricting SIDs).
    #[must_use]
    pub fn users() -> Sid {
        Sid::from_components(1, 5, &[32, 545])
    }

    /// The `Everyone` world SID, `S-1-1-0` (PROTOCOL.md 16.3 restricting SIDs).
    #[must_use]
    pub fn everyone() -> Sid {
        Sid::from_components(1, 1, &[0])
    }

    /// `NT AUTHORITY\RESTRICTED`, `S-1-5-12` (PROTOCOL.md 16.3).
    #[must_use]
    pub fn restricted() -> Sid {
        Sid::from_components(1, 5, &[12])
    }

    /// `OWNER RIGHTS`, `S-1-3-4`: replaces the implicit owner `READ_CONTROL | WRITE_DAC`
    /// (PROTOCOL.md 15.1, 16.3 default DACL).
    #[must_use]
    pub fn owner_rights() -> Sid {
        Sid::from_components(1, 3, &[4])
    }

    /// The Medium integrity level SID, `S-1-16-8192` (PROTOCOL.md 16.3).
    #[must_use]
    pub fn medium_integrity() -> Sid {
        Sid::from_components(1, 16, &[0x2000])
    }

    /// Copies the SID at a `PSID` returned by a Win32 API into an owned [`Sid`].
    ///
    /// # Errors
    /// Returns an error if the pointer is not a valid SID.
    pub(crate) fn from_psid(psid: PSID) -> io::Result<Sid> {
        // SAFETY: callers pass a PSID a Win32 API just produced and still owns; we only read it.
        unsafe {
            if !IsValidSid(psid).as_bool() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SID"));
            }
            let len = GetLengthSid(psid) as usize;
            let slice = std::slice::from_raw_parts(psid.0 as *const u8, len);
            Ok(Sid(slice.to_vec()))
        }
    }

    /// Resolves the service SID of `NT SERVICE\<name>` (PROTOCOL.md 16.1).
    ///
    /// Tries `LookupAccountNameW("NT SERVICE\\<name>")` first; if that fails (for example the
    /// service is not yet registered) it falls back to the documented derivation
    /// `S-1-5-80-<SHA-1 of the upper-cased name in UTF-16LE>`, which is always available and gives
    /// the same SID. Infallible for that reason.
    #[must_use]
    pub fn service_sid(name: &str) -> Sid {
        let qualified = format!("NT SERVICE\\{name}");
        lookup_account(&qualified).unwrap_or_else(|_| service_sid_from_name(name))
    }

    /// Builds a well-known SID with `CreateWellKnownSid` (PROTOCOL.md 16.1).
    ///
    /// The named constructors above build the same SIDs purely; this is the Win32 route, kept for
    /// callers that already hold a [`WELL_KNOWN_SID_TYPE`].
    ///
    /// # Errors
    /// Returns an error if `CreateWellKnownSid` fails.
    pub fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Sid> {
        let mut buf = vec![0u8; 68]; // SECURITY_MAX_SID_SIZE
        let mut len = buf.len() as u32;
        // SAFETY: `buf`/`len` are a valid out-buffer and its length for the call.
        unsafe {
            CreateWellKnownSid(
                kind,
                None,
                Some(PSID(buf.as_mut_ptr() as *mut c_void)),
                &mut len,
            )?;
        }
        buf.truncate(len as usize);
        Ok(Sid(buf))
    }
}

/// The `WELL_KNOWN_SID_TYPE` constants that correspond to the named constructors, re-exported so
/// callers that prefer [`Sid::well_known`] have the values to hand (PROTOCOL.md 16.1).
pub mod well_known_types {
    pub use windows::Win32::Security::{
        WinBuiltinAdministratorsSid, WinBuiltinUsersSid, WinCreatorOwnerRightsSid,
        WinLocalSystemSid, WinRestrictedCodeSid, WinWorldSid,
    };
}

impl fmt::Display for Sid {
    /// Formats the SID as its canonical `S-1-...` string (PROTOCOL.md 16.1). Pure.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.len() < 8 {
            return Err(fmt::Error);
        }
        let revision = self.0[0];
        let sub_count = self.0[1] as usize;
        if self.0.len() < 8 + 4 * sub_count {
            return Err(fmt::Error);
        }
        // Identifier authority: 6 bytes big-endian, widened to a u64.
        let mut authority: u64 = 0;
        for &b in &self.0[2..8] {
            authority = (authority << 8) | u64::from(b);
        }
        write!(f, "S-{revision}-")?;
        if authority < (1u64 << 32) {
            write!(f, "{authority}")?;
        } else {
            write!(f, "0x{authority:012x}")?;
        }
        for i in 0..sub_count {
            let off = 8 + 4 * i;
            let sub = u32::from_le_bytes([
                self.0[off],
                self.0[off + 1],
                self.0[off + 2],
                self.0[off + 3],
            ]);
            write!(f, "-{sub}")?;
        }
        Ok(())
    }
}

impl FromStr for Sid {
    type Err = SidParseError;

    /// Parses a canonical `S-1-...` string into its binary form (PROTOCOL.md 16.1). Pure.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split('-');
        match parts.next() {
            Some("S") | Some("s") => {}
            _ => return Err(SidParseError::Malformed),
        }
        let revision: u8 = parts
            .next()
            .ok_or(SidParseError::Malformed)?
            .parse()
            .map_err(|_| SidParseError::BadNumber)?;
        let authority_str = parts.next().ok_or(SidParseError::Malformed)?;
        let authority: u64 = if let Some(hex) = authority_str
            .strip_prefix("0x")
            .or_else(|| authority_str.strip_prefix("0X"))
        {
            u64::from_str_radix(hex, 16).map_err(|_| SidParseError::BadNumber)?
        } else {
            authority_str
                .parse()
                .map_err(|_| SidParseError::BadNumber)?
        };
        let mut subs = Vec::new();
        for token in parts {
            let sub: u32 = token.parse().map_err(|_| SidParseError::BadNumber)?;
            subs.push(sub);
            if subs.len() > SID_MAX_SUB_AUTHORITIES {
                return Err(SidParseError::TooManySubAuthorities);
            }
        }
        Ok(Sid::from_components(revision, authority, &subs))
    }
}

/// The service SID of `NT SERVICE\<name>` (INTERFACES.md free-function form of
/// [`Sid::service_sid`]; PROTOCOL.md 16.1).
#[must_use]
pub fn service_sid(name: &str) -> Sid {
    Sid::service_sid(name)
}

/// Looks up the SID of an account name via `LookupAccountNameW` (PROTOCOL.md 16.1).
///
/// The INTERFACES.md sketch gave this an infallible `-> Sid`, which is impossible for an arbitrary
/// account that may not exist; it returns `io::Result<Sid>` instead (reported in the hand-off).
///
/// # Errors
/// Returns an error if the account cannot be resolved.
pub fn lookup_account(name: &str) -> io::Result<Sid> {
    let wide = to_wide(name);
    let mut sid_len: u32 = 0;
    let mut dom_len: u32 = 0;
    let mut use_ty = SID_NAME_USE(0);
    // First call: learn the required SID and domain buffer sizes (expected to fail with
    // ERROR_INSUFFICIENT_BUFFER, which is why the error is ignored here).
    // SAFETY: all out-pointers are valid; `sid`/`referenceddomainname` are None on the sizing call.
    let _ = unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(wide.as_ptr()),
            None,
            &mut sid_len,
            None,
            &mut dom_len,
            &mut use_ty,
        )
    };
    if sid_len == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut sid_buf = vec![0u8; sid_len as usize];
    let mut dom_buf = vec![0u16; dom_len.max(1) as usize];
    // SAFETY: the buffers are sized from the probe above and outlive the call.
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(wide.as_ptr()),
            Some(PSID(sid_buf.as_mut_ptr() as *mut c_void)),
            &mut sid_len,
            Some(PWSTR(dom_buf.as_mut_ptr())),
            &mut dom_len,
            &mut use_ty,
        )?;
    }
    sid_buf.truncate(sid_len as usize);
    Ok(Sid(sid_buf))
}

/// Resolves a SID to its `DOMAIN\name` form via `LookupAccountSidW`.
///
/// # Errors
/// Returns an error if the SID cannot be resolved to a name.
pub fn lookup_name(sid: &Sid) -> io::Result<String> {
    let mut name_len: u32 = 0;
    let mut dom_len: u32 = 0;
    let mut use_ty = SID_NAME_USE(0);
    // SAFETY: sizing probe; name/domain buffers are None.
    let _ = unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid.as_psid(),
            None,
            &mut name_len,
            None,
            &mut dom_len,
            &mut use_ty,
        )
    };
    if name_len == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut name_buf = vec![0u16; name_len as usize];
    let mut dom_buf = vec![0u16; dom_len.max(1) as usize];
    // SAFETY: buffers sized from the probe; they outlive the call.
    unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid.as_psid(),
            Some(PWSTR(name_buf.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(dom_buf.as_mut_ptr())),
            &mut dom_len,
            &mut use_ty,
        )?;
    }
    let domain = String::from_utf16_lossy(&dom_buf[..dom_len as usize]);
    let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
    if domain.is_empty() {
        Ok(name)
    } else {
        Ok(format!("{domain}\\{name}"))
    }
}

/// Parses a `S-1-...` string into a [`Sid`] via Win32 (`ConvertStringSidToSidW`).
///
/// A cross-check against the pure [`FromStr`]; callers normally use `parse()`.
///
/// # Errors
/// Returns an error if the string is not a valid SID.
pub fn from_string_sid_win(s: &str) -> io::Result<Sid> {
    let wide = to_wide(s);
    let mut psid = PSID::default();
    // SAFETY: `wide` is NUL-terminated and `psid` is a valid out-pointer; the returned SID is
    // freed with LocalFree before returning.
    unsafe {
        ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut psid)?;
        let sid = Sid::from_psid(psid);
        let _ = LocalFree(Some(HLOCAL(psid.0)));
        sid
    }
}

/// Computes the service SID of `name` from its SHA-1, the documented derivation of PROTOCOL.md 16.1
/// (`S-1-5-80-<five little-endian u32 of SHA-1(upper-case name as UTF-16LE)>`). Pure.
fn service_sid_from_name(name: &str) -> Sid {
    let upper = name.to_uppercase();
    let mut utf16le = Vec::with_capacity(upper.len() * 2);
    for unit in upper.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    let hash = sha1(&utf16le);
    let mut subs = Vec::with_capacity(6);
    subs.push(80u32);
    for chunk in hash.as_chunks::<4>().0 {
        subs.push(u32::from_le_bytes(*chunk));
    }
    Sid::from_components(1, 5, &subs)
}

/// NUL-terminated UTF-16 for a Win32 wide-string argument.
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Minimal pure SHA-1 (FIPS 180-4), used only for the service-SID derivation of PROTOCOL.md 16.1
/// so that `win::sid` needs no extra crate. Not constant-time; it hashes only a public service
/// name, never a secret.
pub(crate) fn sha1(message: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let ml = (message.len() as u64) * 8;

    let mut padded = message.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&ml.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Pure round-trip and derivation tests. The `win` module is `#[cfg(windows)]`, so these run
    // under `cargo test` on Windows (ARCHITECTURE.md section 5), not the Linux `-p wrapd` run.

    #[test]
    fn sha1_known_vectors() {
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    }

    #[test]
    fn well_known_sids_format() {
        assert_eq!(Sid::system().to_string(), "S-1-5-18");
        assert_eq!(Sid::administrators().to_string(), "S-1-5-32-544");
        assert_eq!(Sid::users().to_string(), "S-1-5-32-545");
        assert_eq!(Sid::everyone().to_string(), "S-1-1-0");
        assert_eq!(Sid::restricted().to_string(), "S-1-5-12");
        assert_eq!(Sid::owner_rights().to_string(), "S-1-3-4");
        assert_eq!(Sid::medium_integrity().to_string(), "S-1-16-8192");
    }

    #[test]
    fn string_round_trips() {
        for s in [
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-1-0",
            "S-1-16-8192",
            "S-1-5-21-1004336348-1177238915-682003330-512",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        ] {
            let sid: Sid = s.parse().expect("parse");
            assert_eq!(sid.to_string(), s, "round trip for {s}");
        }
    }

    #[test]
    fn high_authority_formats_as_hex() {
        // Identifier authority above 2^32 is printed in the 0x form.
        let sid = Sid::from_components(1, 0x0000_1111_2222_3333, &[1]);
        assert_eq!(sid.to_string(), "S-1-0x111122223333-1");
        let round: Sid = sid.to_string().parse().expect("parse hex authority");
        assert_eq!(round, sid);
    }

    #[test]
    fn parse_rejects_garbage() {
        assert_eq!("".parse::<Sid>(), Err(SidParseError::Malformed));
        assert_eq!("X-1-5".parse::<Sid>(), Err(SidParseError::Malformed));
        assert_eq!("S-1".parse::<Sid>(), Err(SidParseError::Malformed));
        assert_eq!(
            "S-1-5-notanumber".parse::<Sid>(),
            Err(SidParseError::BadNumber)
        );
    }

    #[test]
    fn trusted_installer_service_sid() {
        // The published TrustedInstaller service SID is the SHA-1 derivation of 16.1.
        let sid = service_sid_from_name("TrustedInstaller");
        assert_eq!(
            sid.to_string(),
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
