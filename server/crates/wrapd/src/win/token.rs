//! Access tokens: S4U batch logon, restricted tokens, the `user:<name>` elevation pipeline, and
//! token queries (INTERFACES.md, `win::token`; PROTOCOL.md 16.2, 16.3).
//!
//! [`Token`] owns a token `HANDLE`. [`Token::s4u_batch_logon`] mints a primary token for a local
//! user without a password through `LsaLogonUser` + `MSV1_0_S4U_LOGON` (needs `SeTcbPrivilege`);
//! [`derive_user_tokens`] runs the deterministic limited/full derivation of PROTOCOL.md 16.3 so an
//! S4U-logged administrator can be run de-elevated by default and elevated only on request.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::ptr;
use std::sync::Arc;

use windows::core::{PCWSTR, PSTR, PWSTR};
use windows::Win32::Foundation::{HANDLE, LUID, NTSTATUS};
use windows::Win32::Security::Authentication::Identity::{
    LsaDeregisterLogonProcess, LsaFreeReturnBuffer, LsaLogonUser, LsaLookupAuthenticationPackage,
    LsaNtStatusToWinError, LsaRegisterLogonProcess, MsV1_0S4ULogon, LSA_STRING, LSA_UNICODE_STRING,
    MSV1_0_S4U_LOGON, SECURITY_LOGON_TYPE,
};
use windows::Win32::Security::ACL;
use windows::Win32::Security::{
    AllocateLocallyUniqueId, CheckTokenMembership, CreateRestrictedToken, DuplicateTokenEx,
    GetTokenInformation, LogonUserW, SecurityImpersonation, SetTokenInformation, TokenDefaultDacl,
    TokenElevation, TokenElevationType, TokenElevationTypeFull, TokenElevationTypeLimited,
    TokenGroups, TokenImpersonation, TokenIntegrityLevel, TokenLinkedToken, TokenPrimary,
    TokenUser, DISABLE_MAX_PRIVILEGE, LOGON32_LOGON_BATCH, LOGON32_PROVIDER_DEFAULT, LUA_TOKEN,
    QUOTA_LIMITS, SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ALL_ACCESS, TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_ELEVATION,
    TOKEN_ELEVATION_TYPE, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_LINKED_TOKEN,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_SOURCE, TOKEN_USER,
};
use windows::Win32::System::SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::acl;
use super::handle::{from_win32, HandleExt, OwnedHandle};
use super::sid::{self, Sid};

/// `SE_GROUP_LOGON_ID`: the token group attribute that marks the logon SID. Not exported by the
/// `windows` crate, so defined here (PROTOCOL.md 16.3).
const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;
/// `SE_GROUP_INTEGRITY`: the attribute on the mandatory-label SID.
const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;

/// An owned access-token handle (INTERFACES.md, `win::token`).
#[derive(Debug)]
pub struct Token(OwnedHandle);

/// A logon session: its primary token and its per-session logon SID (PROTOCOL.md 16.3).
#[derive(Debug)]
pub struct Logon {
    /// The primary token for the logon.
    pub token: Arc<Token>,
    /// The logon SID (`S-1-5-5-X-Y`), the per-session identity used by the scratch ACL (12.5) and
    /// the window-station/desktop DACLs (16.6).
    pub logon_sid: Sid,
}

/// The token elevation type reported by `TokenElevationType` (PROTOCOL.md 16.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElevationType {
    /// `TokenElevationTypeDefault`: UAC off, or not an administrator.
    Default,
    /// `TokenElevationTypeFull`: an unfiltered (elevated) token.
    Full,
    /// `TokenElevationTypeLimited`: a filtered token with a linked full token.
    Limited,
}

/// A Windows integrity level and its mandatory-label SID (PROTOCOL.md 16.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegrityLevel {
    /// Untrusted, `S-1-16-0`.
    Untrusted,
    /// Low, `S-1-16-4096`.
    Low,
    /// Medium, `S-1-16-8192` — the de-elevation target of 16.3.
    Medium,
    /// High, `S-1-16-12288`.
    High,
    /// System, `S-1-16-16384`.
    System,
}

impl IntegrityLevel {
    /// The mandatory-label SID for this level.
    #[must_use]
    fn sid(self) -> Sid {
        let rid: u32 = match self {
            IntegrityLevel::Untrusted => 0x0000,
            IntegrityLevel::Low => 0x1000,
            IntegrityLevel::Medium => 0x2000,
            IntegrityLevel::High => 0x3000,
            IntegrityLevel::System => 0x4000,
        };
        Sid::from_components(1, 16, &[rid])
    }
}

/// Options for [`Token::restricted`] (INTERFACES.md, `win::token`; PROTOCOL.md 16.3).
#[derive(Clone, Debug, Default)]
pub struct RestrictOpts {
    /// Pass `LUA_TOKEN` (produce a UAC-"limited user account" token).
    pub lua: bool,
    /// Pass `DISABLE_MAX_PRIVILEGE` (strip all privileges except `SeChangeNotifyPrivilege`).
    pub disable_max_privilege: bool,
    /// SIDs to mark use-for-deny-only (`SidsToDisable`), e.g. `BUILTIN\Administrators`.
    pub disable: Vec<Sid>,
    /// Restricting SIDs (`SidsToRestrict`): the virtual-profile layout adds Everyone, Users and the
    /// logon SID so every access check must also pass against this list (PROTOCOL.md 16.3).
    pub restrict: Vec<Sid>,
    /// Integrity level to set after restriction (Medium for the de-elevation layouts).
    pub integrity: Option<IntegrityLevel>,
}

impl RestrictOpts {
    /// The de-elevation layout of PROTOCOL.md 16.3: `DISABLE_MAX_PRIVILEGE | LUA_TOKEN`,
    /// `SidsToDisable = [BUILTIN\Administrators]`, Medium integrity, no restricting SIDs. Used for
    /// `restricted` under `system` (from the runner token) and for the limited token of an
    /// administrator's `user:<name>` logon (step 3).
    #[must_use]
    pub fn de_elevate() -> RestrictOpts {
        RestrictOpts {
            lua: true,
            disable_max_privilege: true,
            disable: vec![Sid::administrators()],
            restrict: vec![],
            integrity: Some(IntegrityLevel::Medium),
        }
    }

    /// The `virtual`-profile `restricted` layout of PROTOCOL.md 16.3: [`RestrictOpts::de_elevate`]
    /// plus the restricting SIDs `Everyone`, `BUILTIN\Users` and the service's logon SID, so every
    /// access check must also pass against that list.
    #[must_use]
    pub fn virtual_restricted(service_logon_sid: &Sid) -> RestrictOpts {
        RestrictOpts {
            restrict: vec![Sid::everyone(), Sid::users(), service_logon_sid.clone()],
            ..RestrictOpts::de_elevate()
        }
    }
}

/// The two tokens derived for a `user:<name>` logon (PROTOCOL.md 16.3).
#[derive(Debug)]
pub struct UserTokens {
    /// The de-elevated token the child receives by default.
    pub limited: Arc<Token>,
    /// The full (elevated) token, present only when the user is an administrator.
    pub full: Option<Arc<Token>>,
}

impl Token {
    /// The raw token handle, for the Win32 APIs that consume it (`CreateProcessAsUserW`,
    /// `ImpersonateLoggedOnUser`).
    #[must_use]
    pub fn raw(&self) -> HANDLE {
        self.0.as_win32()
    }

    /// Opens the current process token (PROTOCOL.md 16.2.1 trimming, default-DACL, queries).
    ///
    /// # Errors
    /// Returns an error if `OpenProcessToken` fails.
    pub fn current_process() -> io::Result<Token> {
        let mut handle = HANDLE::default();
        // TOKEN_ASSIGN_PRIMARY: `CreateProcessAsUserW` requires QUERY, DUPLICATE and ASSIGN_PRIMARY
        // on its token, and the service's own token is passed to it for `run_as:"service"` and as
        // the source of the `virtual` profile's restricted token (16.2, 16.3).
        let access = TOKEN_QUERY
            | TOKEN_DUPLICATE
            | TOKEN_ASSIGN_PRIMARY
            | TOKEN_ADJUST_PRIVILEGES
            | TOKEN_ADJUST_DEFAULT;
        // SAFETY: `GetCurrentProcess` is a pseudo-handle; `handle` is a valid out-pointer.
        unsafe {
            OpenProcessToken(GetCurrentProcess(), access, &mut handle)?;
            Ok(Token(from_win32(handle)))
        }
    }

    /// Mints a primary token for a local user via MSV1_0 S4U, logon type Batch (PROTOCOL.md 16.3).
    ///
    /// Requires `SeTcbPrivilege` on the caller (`LsaRegisterLogonProcess` fails otherwise). No
    /// password is used; this is how `runner` and `user:<name>` tokens are obtained.
    ///
    /// # Errors
    /// Returns an error if any LSA step fails.
    pub fn s4u_batch_logon(user: &str, domain: &str) -> io::Result<Logon> {
        let origin = LsaStr::new(b"WRAP");
        let mut lsa = HANDLE::default();
        let mut security_mode = 0u32;
        // SAFETY: `origin` outlives the call; `lsa`/`security_mode` are valid out-pointers.
        unsafe {
            lsa_ok(LsaRegisterLogonProcess(
                &origin.lsa,
                &mut lsa,
                &mut security_mode,
            ))?;
        }
        let _dereg = LsaHandle(lsa);

        let package = LsaStr::new(b"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0");
        let mut auth_package = 0u32;
        // SAFETY: `lsa` is the registered handle; `package` outlives the call.
        unsafe {
            lsa_ok(LsaLookupAuthenticationPackage(
                lsa,
                &package.lsa,
                &mut auth_package,
            ))?;
        }

        let auth = S4uBuffer::new(user, domain);
        let source = token_source();
        let mut profile: *mut c_void = ptr::null_mut();
        let mut profile_len = 0u32;
        let mut logon_id = LUID::default();
        let mut token = HANDLE::default();
        let mut quotas = QUOTA_LIMITS::default();
        let mut substatus = 0i32;
        // SAFETY: `auth`, `origin`, `source` outlive the call; every out-pointer is valid. The
        // returned profile buffer is released with `LsaFreeReturnBuffer`.
        let status = unsafe {
            LsaLogonUser(
                lsa,
                &origin.lsa,
                SECURITY_LOGON_TYPE::Batch,
                auth_package,
                auth.as_ptr(),
                auth.len(),
                None,
                &source,
                &mut profile,
                &mut profile_len,
                &mut logon_id,
                &mut token,
                &mut quotas,
                &mut substatus,
            )
        };
        if !profile.is_null() {
            // SAFETY: `profile` was allocated by LSA.
            unsafe {
                let _ = LsaFreeReturnBuffer(profile);
            }
        }
        lsa_ok(status)?;
        // SAFETY: `token` is a primary token handle LSA just produced and handed to us to own.
        let token = Arc::new(Token(unsafe { from_win32(token) }));
        let logon_sid = token.logon_sid()?;
        Ok(Logon { token, logon_sid })
    }

    /// Logs a user on with logon type Batch and a password (`WrapRunner` DPAPI fallback only,
    /// PROTOCOL.md 16.3). The password is never logged.
    ///
    /// # Errors
    /// Returns an error if `LogonUserW` fails.
    pub fn password_batch_logon(user: &str, domain: &str, password: &str) -> io::Result<Logon> {
        let user_w = to_wide(user);
        let domain_w = to_wide(domain);
        let pass_w = to_wide(password);
        let mut token = HANDLE::default();
        // SAFETY: all wide strings are NUL-terminated and outlive the call; `token` is a valid
        // out-pointer.
        unsafe {
            LogonUserW(
                PCWSTR(user_w.as_ptr()),
                PCWSTR(domain_w.as_ptr()),
                PCWSTR(pass_w.as_ptr()),
                LOGON32_LOGON_BATCH,
                LOGON32_PROVIDER_DEFAULT,
                &mut token,
            )?;
        }
        // SAFETY: `token` is a primary token handle we now own.
        let token = Arc::new(Token(unsafe { from_win32(token) }));
        let logon_sid = token.logon_sid()?;
        Ok(Logon { token, logon_sid })
    }

    /// Creates a restricted copy of this token (`CreateRestrictedToken`), then sets its integrity
    /// level if requested (PROTOCOL.md 16.3).
    ///
    /// # Errors
    /// Returns an error if `CreateRestrictedToken` or the integrity set fails.
    pub fn restricted(&self, opts: &RestrictOpts) -> io::Result<Token> {
        let mut flags = windows::Win32::Security::CREATE_RESTRICTED_TOKEN_FLAGS(0);
        if opts.disable_max_privilege {
            flags |= DISABLE_MAX_PRIVILEGE;
        }
        if opts.lua {
            flags |= LUA_TOKEN;
        }
        let disable = sid_attrs(&opts.disable);
        let restrict = sid_attrs(&opts.restrict);
        let mut handle = HANDLE::default();
        // SAFETY: the SID_AND_ATTRIBUTES slices borrow SIDs that outlive the call; `handle` is a
        // valid out-pointer.
        unsafe {
            CreateRestrictedToken(
                self.raw(),
                flags,
                slice_opt(&disable),
                None,
                slice_opt(&restrict),
                &mut handle,
            )?;
        }
        // SAFETY: `handle` is a token we now own.
        let token = Token(unsafe { from_win32(handle) });
        if let Some(level) = opts.integrity {
            token.set_integrity(level)?;
        }
        Ok(token)
    }

    /// Sets the token's integrity level (`SetTokenInformation(TokenIntegrityLevel)`).
    fn set_integrity(&self, level: IntegrityLevel) -> io::Result<()> {
        let sid = level.sid();
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: sid.as_psid(),
                Attributes: SE_GROUP_INTEGRITY,
            },
        };
        // SAFETY: `label` borrows `sid`, both alive for the call; the length matches the struct.
        unsafe {
            SetTokenInformation(
                self.raw(),
                TokenIntegrityLevel,
                ptr::addr_of!(label) as *const c_void,
                size_of::<TOKEN_MANDATORY_LABEL>() as u32,
            )?;
        }
        Ok(())
    }

    /// Reads the token's elevation type (PROTOCOL.md 16.3 step 1).
    ///
    /// # Errors
    /// Returns an error if the query fails.
    pub fn elevation_type(&self) -> io::Result<ElevationType> {
        let buf = query_info(self.raw(), TokenElevationType)?;
        // SAFETY: the aligned buffer holds a TOKEN_ELEVATION_TYPE (i32).
        let raw = unsafe { *(buf.as_ptr() as *const i32) };
        let ty = TOKEN_ELEVATION_TYPE(raw);
        Ok(if ty == TokenElevationTypeFull {
            ElevationType::Full
        } else if ty == TokenElevationTypeLimited {
            ElevationType::Limited
        } else {
            ElevationType::Default
        })
    }

    /// Whether the token is elevated (`TokenElevation`).
    ///
    /// # Errors
    /// Returns an error if the query fails.
    pub fn is_elevated(&self) -> io::Result<bool> {
        let buf = query_info(self.raw(), TokenElevation)?;
        // SAFETY: the aligned buffer holds a TOKEN_ELEVATION.
        let elevation = unsafe { *(buf.as_ptr() as *const TOKEN_ELEVATION) };
        Ok(elevation.TokenIsElevated != 0)
    }

    /// Fetches the linked (full) token as a primary token (PROTOCOL.md 16.3 step 2).
    ///
    /// The linked token is primary when the caller holds `SeTcbPrivilege`; it is duplicated to a
    /// primary token here so it is usable regardless.
    ///
    /// # Errors
    /// Returns an error if the query or duplication fails.
    pub fn linked_token(&self) -> io::Result<Token> {
        let buf = query_info(self.raw(), TokenLinkedToken)?;
        // SAFETY: the aligned buffer holds a TOKEN_LINKED_TOKEN.
        let linked = unsafe { *(buf.as_ptr() as *const TOKEN_LINKED_TOKEN) };
        // SAFETY: `LinkedToken` is a token handle LSA/Win32 handed us to own.
        let token = Token(unsafe { from_win32(linked.LinkedToken) });
        token.duplicate_primary()
    }

    /// Duplicates this token to a new primary token (`DuplicateTokenEx`).
    ///
    /// # Errors
    /// Returns an error if duplication fails.
    pub fn duplicate_primary(&self) -> io::Result<Token> {
        let mut handle = HANDLE::default();
        // SAFETY: `handle` is a valid out-pointer; the source token is ours.
        unsafe {
            DuplicateTokenEx(
                self.raw(),
                TOKEN_ALL_ACCESS,
                None,
                SecurityImpersonation,
                TokenPrimary,
                &mut handle,
            )?;
            Ok(Token(from_win32(handle)))
        }
    }

    /// Duplicates this token to an impersonation token (used by [`Token::is_member`]).
    fn duplicate_impersonation(&self) -> io::Result<Token> {
        let mut handle = HANDLE::default();
        // SAFETY: `handle` is a valid out-pointer; the source token is ours.
        unsafe {
            DuplicateTokenEx(
                self.raw(),
                TOKEN_QUERY,
                None,
                SecurityImpersonation,
                TokenImpersonation,
                &mut handle,
            )?;
            Ok(Token(from_win32(handle)))
        }
    }

    /// The token's user SID (`TokenUser`).
    ///
    /// # Errors
    /// Returns an error if the query fails.
    pub fn user_sid(&self) -> io::Result<Sid> {
        let buf = query_info(self.raw(), TokenUser)?;
        let user = buf.as_ptr() as *const TOKEN_USER;
        // SAFETY: the aligned buffer holds a TOKEN_USER; `Sid` points within it and is copied.
        let psid = unsafe { (*user).User.Sid };
        Sid::from_psid(psid)
    }

    /// The token's logon SID — the group carrying `SE_GROUP_LOGON_ID` (PROTOCOL.md 16.3).
    ///
    /// # Errors
    /// Returns an error if the query fails or no logon SID is present.
    pub fn logon_sid(&self) -> io::Result<Sid> {
        let buf = query_info(self.raw(), TokenGroups)?;
        let groups = buf.as_ptr() as *const TOKEN_GROUPS;
        // SAFETY: the aligned buffer holds a TOKEN_GROUPS; `GroupCount` elements follow `Groups`.
        unsafe {
            let count = (*groups).GroupCount as usize;
            let base = ptr::addr_of!((*groups).Groups) as *const SID_AND_ATTRIBUTES;
            for i in 0..count {
                let entry = &*base.add(i);
                if entry.Attributes & SE_GROUP_LOGON_ID != 0 {
                    return Sid::from_psid(entry.Sid);
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "token has no logon SID",
        ))
    }

    /// Whether `sid` is an enabled member of this token (`CheckTokenMembership`).
    ///
    /// `CheckTokenMembership` requires an impersonation token, so this duplicates the token to one.
    ///
    /// # Errors
    /// Returns an error if the check fails.
    pub fn is_member(&self, sid: &Sid) -> io::Result<bool> {
        let imp = self.duplicate_impersonation()?;
        let mut is_member = windows::core::BOOL(0);
        // SAFETY: `imp` is an impersonation token we own; `sid` outlives the call.
        unsafe {
            CheckTokenMembership(Some(imp.raw()), sid.as_psid(), &mut is_member)?;
        }
        Ok(is_member.as_bool())
    }

    /// Sets the token's default DACL (`SetTokenInformation(TokenDefaultDacl)`), so objects created
    /// from it (process, thread) are not openable from another session (PROTOCOL.md 16.3).
    ///
    /// # Errors
    /// Returns an error if the DACL cannot be built or set.
    pub fn set_default_dacl(&self, aces: &[acl::Ace]) -> io::Result<()> {
        let dacl = acl::build_acl(aces)?;
        let info = TOKEN_DEFAULT_DACL {
            DefaultDacl: dacl.as_ptr() as *mut ACL,
        };
        // SAFETY: `dacl` outlives the call; the length matches the struct.
        unsafe {
            SetTokenInformation(
                self.raw(),
                TokenDefaultDacl,
                ptr::addr_of!(info) as *const c_void,
                size_of::<TOKEN_DEFAULT_DACL>() as u32,
            )?;
        }
        Ok(())
    }

    /// The pre-spawn invariant of PROTOCOL.md 16.3 for every non-`service`, non-`elevated` token:
    /// `TokenUser` is not `S-1-5-18` and `TokenElevation` is 0. The caller maps an error to
    /// `internal`.
    ///
    /// # Errors
    /// Returns `PermissionDenied` when the invariant does not hold, or the query error.
    pub fn check_unprivileged(&self) -> io::Result<()> {
        if self.user_sid()? == Sid::system() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "run-as token user is SYSTEM",
            ));
        }
        if self.is_elevated()? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "run-as token is elevated",
            ));
        }
        Ok(())
    }

    /// The token user's `DOMAIN\name`.
    ///
    /// # Errors
    /// Returns an error if the user SID cannot be resolved.
    pub fn user_name(&self) -> io::Result<String> {
        let sid = self.user_sid()?;
        sid::lookup_name(&sid)
    }
}

/// Derives the limited and full tokens for a `user:<name>` logon (PROTOCOL.md 16.3 steps 1-5).
///
/// # Errors
/// Returns an error if any token query or derivation fails.
pub fn derive_user_tokens(logon: &Logon) -> io::Result<UserTokens> {
    let base = Arc::clone(&logon.token);
    match base.elevation_type()? {
        ElevationType::Limited => {
            // Step 2: a split token was produced; the linked token is the full one.
            let full = base.linked_token()?;
            Ok(UserTokens {
                limited: base,
                full: Some(Arc::new(full)),
            })
        }
        ElevationType::Full => {
            // Step 3: an unfiltered token; derive the limited one by restriction + Medium.
            let limited = base.restricted(&medium_restrict())?;
            Ok(UserTokens {
                limited: Arc::new(limited),
                full: Some(base),
            })
        }
        ElevationType::Default => {
            // Step 4: UAC off (administrator) → treat as Full; otherwise a standard user.
            if base.is_member(&Sid::administrators())? {
                let limited = base.restricted(&medium_restrict())?;
                Ok(UserTokens {
                    limited: Arc::new(limited),
                    full: Some(base),
                })
            } else {
                Ok(UserTokens {
                    limited: base,
                    full: None,
                })
            }
        }
    }
}

/// The restriction options that de-elevate an administrator's full token (PROTOCOL.md 16.3 step 3).
fn medium_restrict() -> RestrictOpts {
    RestrictOpts::de_elevate()
}

/// The default DACL every run-as token gets before its first spawn (PROTOCOL.md 16.3):
/// `{logon SID: GENERIC_ALL, service SID: GENERIC_ALL, SYSTEM: GENERIC_ALL, OWNER RIGHTS: 0}`.
/// The empty-mask `OWNER RIGHTS` ACE removes the owner's implicit `READ_CONTROL | WRITE_DAC`.
#[must_use]
pub fn default_dacl_aces(logon_sid: &Sid, service_sid: &Sid) -> Vec<acl::Ace> {
    vec![
        acl::Ace::allow(logon_sid.clone(), acl::GENERIC_ALL, 0),
        acl::Ace::allow(service_sid.clone(), acl::GENERIC_ALL, 0),
        acl::Ace::allow(Sid::system(), acl::GENERIC_ALL, 0),
        acl::Ace::allow(Sid::owner_rights(), 0, 0),
    ]
}

/// The NetBIOS computer name: the `DomainName` of a local-account S4U logon (PROTOCOL.md 16.3).
///
/// # Errors
/// Returns an error if `GetComputerNameExW` fails.
pub fn computer_name() -> io::Result<String> {
    let mut len = 0u32;
    // SAFETY: sizing probe with a null buffer; `len` receives the required size.
    let _ = unsafe { GetComputerNameExW(ComputerNameNetBIOS, None, &mut len) };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u16; len as usize];
    // SAFETY: `buf` holds `len` UTF-16 units; `len` is updated to the length written.
    unsafe { GetComputerNameExW(ComputerNameNetBIOS, Some(PWSTR(buf.as_mut_ptr())), &mut len) }
        .map_err(io::Error::other)?;
    Ok(String::from_utf16_lossy(&buf[..len as usize]))
}

/// An 8-byte-aligned scratch buffer for `GetTokenInformation` results, so the structs read out of
/// it (which contain pointers) are correctly aligned.
struct AlignedBuf {
    words: Vec<u64>,
}

impl AlignedBuf {
    fn with_len(len: usize) -> Self {
        AlignedBuf {
            words: vec![0u64; len.div_ceil(8).max(1)],
        }
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.words.as_mut_ptr() as *mut c_void
    }

    fn as_ptr(&self) -> *const c_void {
        self.words.as_ptr() as *const c_void
    }
}

/// Queries a variable-length token information class into an aligned buffer.
fn query_info(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<AlignedBuf> {
    let mut len = 0u32;
    // SAFETY: sizing probe; the data pointer is None and length 0, so it returns the required size.
    let _ = unsafe { GetTokenInformation(token, class, None, 0, &mut len) };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = AlignedBuf::with_len(len as usize);
    // SAFETY: `buf` is at least `len` bytes and 8-aligned; `len` is a valid in/out pointer.
    unsafe {
        GetTokenInformation(token, class, Some(buf.as_mut_ptr()), len, &mut len)?;
    }
    Ok(buf)
}

/// Builds `SID_AND_ATTRIBUTES` entries (attributes 0) borrowing the given SIDs.
fn sid_attrs(sids: &[Sid]) -> Vec<SID_AND_ATTRIBUTES> {
    sids.iter()
        .map(|s| SID_AND_ATTRIBUTES {
            Sid: s.as_psid(),
            Attributes: 0,
        })
        .collect()
}

/// `None` for an empty slice (the APIs want a null pointer, not a zero-length slice).
fn slice_opt(v: &[SID_AND_ATTRIBUTES]) -> Option<&[SID_AND_ATTRIBUTES]> {
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

/// A `TOKEN_SOURCE` tagged `WRAP`, with a locally-unique identifier.
fn token_source() -> TOKEN_SOURCE {
    let mut luid = LUID::default();
    // SAFETY: `luid` is a valid out-pointer; failure leaves it zero, which is acceptable.
    unsafe {
        let _ = AllocateLocallyUniqueId(&mut luid);
    }
    TOKEN_SOURCE {
        SourceName: [b'W' as i8, b'R' as i8, b'A' as i8, b'P' as i8, 0, 0, 0, 0],
        SourceIdentifier: luid,
    }
}

/// An owning `LSA_STRING` (ANSI, counted) for the LSA APIs.
struct LsaStr {
    lsa: LSA_STRING,
    // Kept alive because `lsa.Buffer` points into it.
    _bytes: Vec<u8>,
}

impl LsaStr {
    fn new(bytes: &[u8]) -> LsaStr {
        let mut owned = bytes.to_vec();
        let len = owned.len() as u16;
        let lsa = LSA_STRING {
            Length: len,
            MaximumLength: len,
            Buffer: PSTR(owned.as_mut_ptr()),
        };
        LsaStr { lsa, _bytes: owned }
    }
}

/// Deregisters an LSA logon-process handle on drop.
struct LsaHandle(HANDLE);

impl Drop for LsaHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is the handle returned by LsaRegisterLogonProcess.
        unsafe {
            let _ = LsaDeregisterLogonProcess(self.0);
        }
    }
}

/// The single contiguous, 8-byte-aligned `MSV1_0_S4U_LOGON` authentication buffer: the struct at
/// the front, the UPN and domain UTF-16 appended after it, with the `UNICODE_STRING` buffers
/// pointing into the appended region (PROTOCOL.md 16.3).
struct S4uBuffer {
    // Backed by `u64` so the `MSV1_0_S4U_LOGON` at the front is correctly aligned.
    backing: Vec<u64>,
    len: usize,
}

impl S4uBuffer {
    fn new(user: &str, domain: &str) -> S4uBuffer {
        let user16: Vec<u16> = user.encode_utf16().collect();
        let domain16: Vec<u16> = domain.encode_utf16().collect();
        let struct_size = size_of::<MSV1_0_S4U_LOGON>();
        let user_bytes = user16.len() * 2;
        let domain_bytes = domain16.len() * 2;
        let total = struct_size + user_bytes + domain_bytes;
        let mut backing = vec![0u64; total.div_ceil(8).max(1)];
        let base = backing.as_mut_ptr() as *mut u8;
        let user_off = struct_size;
        let domain_off = struct_size + user_bytes;
        // SAFETY: `base` has `total` bytes and is 8-aligned (Vec<u64>). The string writes land in
        // the appended region; the struct write at `base` overwrites only the leading struct_size
        // bytes. The UNICODE_STRING buffers point at the appended, absolute addresses within the
        // same allocation, which is the documented MSV1_0_S4U_LOGON layout.
        unsafe {
            for (i, unit) in user16.iter().enumerate() {
                (base.add(user_off + i * 2) as *mut u16).write_unaligned(*unit);
            }
            for (i, unit) in domain16.iter().enumerate() {
                (base.add(domain_off + i * 2) as *mut u16).write_unaligned(*unit);
            }
            let s4u = MSV1_0_S4U_LOGON {
                MessageType: MsV1_0S4ULogon,
                Flags: 0,
                UserPrincipalName: LSA_UNICODE_STRING {
                    Length: user_bytes as u16,
                    MaximumLength: user_bytes as u16,
                    Buffer: PWSTR(base.add(user_off) as *mut u16),
                },
                DomainName: LSA_UNICODE_STRING {
                    Length: domain_bytes as u16,
                    MaximumLength: domain_bytes as u16,
                    Buffer: PWSTR(base.add(domain_off) as *mut u16),
                },
            };
            (base as *mut MSV1_0_S4U_LOGON).write(s4u);
        }
        S4uBuffer {
            backing,
            len: total,
        }
    }

    fn as_ptr(&self) -> *const c_void {
        self.backing.as_ptr() as *const c_void
    }

    fn len(&self) -> u32 {
        self.len as u32
    }
}

/// Maps an `NTSTATUS` to an `io::Result`, translating via `LsaNtStatusToWinError`.
fn lsa_ok(status: NTSTATUS) -> io::Result<()> {
    if status.is_ok() {
        Ok(())
    } else {
        // SAFETY: plain translation call.
        let win = unsafe { LsaNtStatusToWinError(status) };
        Err(io::Error::from_raw_os_error(win as i32))
    }
}

/// NUL-terminated UTF-16 for a `*W` Win32 argument.
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
