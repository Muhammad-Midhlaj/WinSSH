//! Enrollment (pairing, PROTOCOL.md 5.10) as `Request-WrapEnrollment` does it.
//!
//! The key is created first (CNG: persisted and non-exportable in the user's software KSP; or in
//! memory for the file store), a PKCS#10 request is built for it and a 32-byte token drawn
//! (RFC 4648 base32 without padding, 52 characters, shown in groups of four). `enroll` goes over
//! a certificate-less TLS connection with the host validation of 5.6; the host answers `pending`
//! and the token is shown with the instruction `wrapd pair approve <token>`. `enroll_poll` then
//! runs every `poll` on a new connection each time until `issued`, `denied`, `not_found` or the
//! timeout. The issued leaf is checked (principal, SAN, public key) and installed in
//! `Cert:\CurrentUser\My` bound to the key, or written as `<name>.crt` + `<name>.key` with an
//! ACL for the current user only. The key is deleted on every failure, including an interrupted
//! future (Ctrl+C). The token is never written to disk or to a log.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rand::RngCore;
use serde_json::{json, Value};
use wrap_proto::envelope::{Envelope, Kind};
use wrap_proto::ids::RequestId;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::conn::{Connection, Inbound};
use crate::error::{ErrorKind, Result, WrapError};
use crate::transport::{self, Endpoint, Mode};
use crate::trust::{single_wrap_uri, TrustMaterial};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding.
pub fn base32(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buf >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buf << (5 - bits)) & 31) as usize]));
    }
    out
}

/// A fresh token (normalised form): 32 CSPRNG bytes, base32, 52 characters.
pub fn new_token() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    base32(&b)
}

/// Groups of four separated by dashes.
pub fn display_token(token: &str) -> String {
    token
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// The default agent name: the computer name, lower case, every run of characters outside the
/// 5.3 grammar replaced by one dash, at most 64 characters (`ConvertTo-WrapAgentName`).
pub fn default_agent_name(computer: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for c in computer.trim().to_lowercase().chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            out.push(c);
            dash = false;
        } else if !dash {
            out.push('-');
            dash = true;
        }
    }
    let mut out = out.trim_matches('-').to_owned();
    out.truncate(64);
    if out.is_empty() {
        "agent".to_owned()
    } else {
        out
    }
}

/// Key algorithm of the enrollment key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// ECDSA P-256 (the agent profile of 5.2).
    Ecdsa,
    /// RSA-2048 (CNG store only).
    Rsa,
}

/// Where the key and certificate end up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStore {
    /// Persisted non-exportable CNG key; certificate in `Cert:\CurrentUser\My`.
    Cng,
    /// `<dir>\<name>.key` (PKCS#8, current user only) and `<dir>\<name>.crt`.
    File(PathBuf),
}

/// Enrollment options.
#[derive(Debug, Clone)]
pub struct EnrollOptions {
    /// The host's listen address.
    pub host_addr: String,
    /// `wrap://host/<name>`.
    pub host_uri: String,
    /// Trust material.
    pub trust: Arc<TrustMaterial>,
    /// Optional host pins.
    pub host_pins: Vec<String>,
    /// Agent name (5.3).
    pub name: String,
    /// How long to wait for the approval.
    pub timeout: Duration,
    /// Between polls.
    pub poll: Duration,
    /// Key algorithm.
    pub key_alg: KeyAlgorithm,
    /// Key store.
    pub key_store: KeyStore,
    /// `enroll.client`.
    pub client_id: String,
    /// CNG key container name; default `WRAP agent <name> <32 hex>` like the module.
    pub key_name: Option<String>,
}

/// What the token display gets.
#[derive(Debug, Clone)]
pub struct TokenInfo {
    /// Display token (groups of four).
    pub display: String,
    /// The pending request id.
    pub request_id: String,
    /// `wrap://agent/<name>`.
    pub principal: String,
    /// The host URI.
    pub host: String,
    /// When the host drops the request (Unix ms).
    pub expires_ms: i64,
    /// When this command stops waiting (Unix ms).
    pub wait_until_ms: i64,
    /// The CNG key container, if any.
    pub key_name: Option<String>,
}

/// A finished enrollment.
#[derive(Debug, Clone)]
pub struct Enrolled {
    /// `wrap://agent/<name>`.
    pub principal: String,
    /// The pending request id that was approved.
    pub request_id: String,
    /// `not_after_ms` of the issued leaf.
    pub not_after_ms: Option<i64>,
    /// SHA-1 thumbprint in `Cert:\CurrentUser\My` (CNG store).
    pub thumbprint: Option<String>,
    /// The key container (CNG store).
    pub key_name: Option<String>,
    /// Certificate file (file store).
    pub cert_file: Option<PathBuf>,
    /// Key file (file store).
    pub key_file: Option<PathBuf>,
    /// `fp` of the issued leaf.
    pub fp: String,
}

/// Deletes the CNG key unless disarmed (failure, error or a dropped future).
struct KeyGuard {
    name: Option<String>,
}

impl Drop for KeyGuard {
    fn drop(&mut self) {
        if let Some(n) = self.name.take() {
            delete_key(&n);
        }
    }
}

#[cfg(windows)]
fn delete_key(name: &str) {
    let _ = crate::cng::delete_persisted_key(name);
}

#[cfg(not(windows))]
fn delete_key(_name: &str) {}

enum Key {
    #[cfg(windows)]
    Cng(Arc<crate::cng::PersistedKey>),
    File(Box<rcgen::KeyPair>),
}

impl Key {
    fn public_raw(&self) -> Vec<u8> {
        match self {
            #[cfg(windows)]
            Key::Cng(k) => k.public_raw.clone(),
            Key::File(k) => k.public_key_raw().to_vec(),
        }
    }
}

fn csr_pem(name: &str, key: &Key) -> Result<String> {
    let mut p = rcgen::CertificateParams::default();
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, name);
    dn.push(rcgen::DnType::OrganizationalUnitName, "Agents");
    p.distinguished_name = dn;
    p.subject_alt_names = vec![rcgen::SanType::URI(
        rcgen::Ia5String::try_from(format!("wrap://agent/{name}"))
            .map_err(|e| WrapError::usage(format!("wrap: bad name: {e}")))?,
    )];
    p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    p.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let bad = |e: rcgen::Error| {
        WrapError::usage(format!("wrap: cannot build the certificate request: {e}"))
    };
    let csr = match key {
        #[cfg(windows)]
        Key::Cng(k) => {
            let kp = rcgen::KeyPair::from_remote(Box::new(crate::cng::CsrKey(Arc::clone(k))))
                .map_err(bad)?;
            p.serialize_request(&kp).map_err(bad)?
        }
        Key::File(kp) => p.serialize_request(kp.as_ref()).map_err(bad)?,
    };
    csr.pem().map_err(bad)
}

/// The outcome of one request on an enrollment connection.
enum OneShot {
    Res(Envelope),
    /// The host dropped the connection (or refused the handshake) before answering.
    Dropped(WrapError),
}

/// One request on a fresh certificate-less connection: exactly one frame each way, then
/// `close_notify` (5.10).
async fn one_shot(opts: &EnrollOptions, op: &str, body: Value) -> Result<OneShot> {
    let ep = Endpoint {
        mode: Mode::Listen {
            addr: opts.host_addr.clone(),
        },
        host_uri: opts.host_uri.clone(),
        host_pins: opts.host_pins.clone(),
        trust: Arc::clone(&opts.trust).into(),
        credential: None,
    };
    let io = match transport::open(&ep).await {
        Ok(io) => io,
        Err(e) if e.code == "tls" => return Ok(OneShot::Dropped(e)),
        Err(e) => return Err(e),
    };
    let mut conn = Connection::start(io);
    let id = RequestId::new_now();
    if let Err(e) = conn.send(Envelope::req(op, id, None, body), &[]).await {
        return Ok(OneShot::Dropped(e));
    }
    let window = Duration::from_secs(30);
    loop {
        match conn.recv(window).await {
            Inbound::Frame(f) => {
                if f.envelope.kind == Kind::Res && f.envelope.id == Some(id) {
                    conn.close().await;
                    return Ok(OneShot::Res(f.envelope));
                }
            }
            Inbound::Closed => {
                return Ok(OneShot::Dropped(WrapError::connection(
                    "connection_lost",
                    "wrap: the host closed the connection without answering",
                )))
            }
            Inbound::Dead(m) => {
                return Ok(OneShot::Dropped(WrapError::connection(
                    "connection_lost",
                    format!("wrap: the connection failed: {m}"),
                )))
            }
        }
    }
}

fn res_body(env: Envelope) -> Result<Value> {
    if env.ok == Some(true) {
        return Ok(env.body);
    }
    Err(env
        .err
        .as_ref()
        .map(WrapError::from_wire)
        .unwrap_or_else(|| WrapError::protocol("internal", "wrap: error without err")))
}

/// Runs the enrollment. `on_token` is called once, as soon as the host answers `pending`.
pub async fn enroll(
    opts: &EnrollOptions,
    on_token: &mut dyn FnMut(&TokenInfo),
) -> Result<Enrolled> {
    let name = opts.name.clone();
    if !wrap_proto::uri::is_valid_name(&name) {
        return Err(WrapError::usage(format!(
            "wrap: --name '{name}' is not a valid agent name (letters, digits, '.', '_' and '-', 1 to 64 characters)"
        )));
    }
    let principal = format!("wrap://agent/{name}");
    let host_name = transport::uri_name(&opts.host_uri)?.to_owned();
    if let KeyStore::File(dir) = &opts.key_store {
        if opts.key_alg == KeyAlgorithm::Rsa {
            return Err(WrapError::usage(
                "wrap: --key-store file supports ECDSA P-256 only; use --key-store cng for RSA",
            ));
        }
        for f in [
            dir.join(format!("{name}.key")),
            dir.join(format!("{name}.crt")),
        ] {
            if f.exists() {
                return Err(WrapError::usage(format!(
                    "wrap: {} already exists; refusing to overwrite a credential",
                    f.display()
                )));
            }
        }
    }

    // The key first, deleted again on any failure.
    let mut guard = KeyGuard { name: None };
    let key = match &opts.key_store {
        KeyStore::File(_) => Key::File(Box::new(
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
                .map_err(|e| WrapError::usage(format!("wrap: cannot create a key: {e}")))?,
        )),
        KeyStore::Cng => cng_key(opts, &name, &mut guard)?,
    };
    let csr = csr_pem(&name, &key)?;
    let token = new_token();
    let body = json!({ "name": name, "csr": csr, "token": token, "client": opts.client_id });
    let pending = match one_shot(opts, "enroll", body).await? {
        OneShot::Res(env) => res_body(env)?,
        OneShot::Dropped(e) => {
            return Err(WrapError::new(
                ErrorKind::Auth,
                "auth_failed",
                format!(
                    "wrap: {host_name} closed the connection without a certificate before answering ({}): it does not have enrollment enabled ([enroll] enabled = true in wrapd.toml), or it is not a listen-mode host",
                    e.message
                ),
            ))
        }
    };
    if pending.get("status").and_then(Value::as_str) != Some("pending") {
        return Err(WrapError::protocol(
            "bad_request",
            format!("wrap: unexpected enroll status {}", pending["status"]),
        ));
    }
    let request_id = pending
        .get("request_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let start = tokio::time::Instant::now();
    let deadline = start + opts.timeout;
    let now_ms = wrap_proto::time::now_ms();
    let wait_ms = i64::try_from(opts.timeout.as_millis()).unwrap_or(i64::MAX);
    let info = TokenInfo {
        display: display_token(&token),
        request_id: request_id.clone(),
        principal: principal.clone(),
        host: pending
            .get("host")
            .and_then(Value::as_str)
            .unwrap_or(&opts.host_uri)
            .to_owned(),
        expires_ms: pending
            .get("expires_ms")
            .and_then(Value::as_i64)
            .unwrap_or(now_ms.saturating_add(wait_ms)),
        wait_until_ms: now_ms.saturating_add(wait_ms),
        key_name: guard.name.clone(),
    };
    on_token(&info);

    let mut transport_errors = 0;
    let issued = loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::time::sleep(opts.poll.min(left)).await;
        if tokio::time::Instant::now() >= deadline {
            return Err(WrapError::new(
                ErrorKind::Timeout,
                "timeout",
                format!(
                    "wrap: nobody approved the enrollment of {principal} within {} seconds (request {request_id})",
                    opts.timeout.as_secs()
                ),
            ));
        }
        let poll = match one_shot(opts, "enroll_poll", json!({ "token": token })).await {
            Ok(OneShot::Res(env)) => {
                transport_errors = 0;
                env
            }
            Ok(OneShot::Dropped(e)) | Err(e) if e.kind == ErrorKind::Connection => {
                transport_errors += 1;
                if transport_errors >= 5 {
                    return Err(e);
                }
                crate::diag(&format!("enroll_poll failed ({e}); retrying"));
                continue;
            }
            Ok(OneShot::Dropped(e)) | Err(e) => return Err(e),
        };
        let b = match res_body(poll) {
            Ok(b) => b,
            Err(e) if e.code == "not_found" => {
                return Err(WrapError::protocol(
                    "not_found",
                    format!(
                        "wrap: the host no longer has the enrollment request {request_id} for {principal} (it expired or was removed); run enroll again"
                    ),
                ))
            }
            Err(e) => return Err(e),
        };
        match b.get("status").and_then(Value::as_str) {
            Some("pending") => continue,
            Some("denied") => {
                return Err(WrapError::new(
                    ErrorKind::Policy,
                    "policy_denied",
                    format!(
                        "wrap: the administrator of {} denied the enrollment of {principal} (request {request_id})",
                        info.host
                    ),
                ))
            }
            Some("issued") => break b,
            other => {
                return Err(WrapError::protocol(
                    "bad_request",
                    format!("wrap: unexpected enroll_poll status {other:?}"),
                ))
            }
        }
    };

    // Check what came back: the principal, the SAN and our public key.
    let pem = issued.get("cert").and_then(Value::as_str).unwrap_or("");
    let der = rustls_pemfile::certs(&mut pem.as_bytes())
        .next()
        .and_then(std::result::Result::ok)
        .ok_or_else(|| {
            WrapError::protocol("bad_request", "wrap: the host returned no PEM certificate")
        })?
        .to_vec();
    if let Some(p) = issued.get("principal").and_then(Value::as_str) {
        if p != principal {
            return Err(WrapError::protocol(
                "bad_request",
                format!("wrap: the host issued a certificate for {p}, not {principal}"),
            ));
        }
    }
    let san = single_wrap_uri(&der);
    if san.as_deref() != Some(principal.as_str()) {
        return Err(WrapError::protocol(
            "bad_request",
            format!(
                "wrap: the issued certificate names {}, expected {principal}",
                san.as_deref().unwrap_or("no wrap:// URI")
            ),
        ));
    }
    let (_, cert) = X509Certificate::from_der(&der)
        .map_err(|e| WrapError::protocol("bad_request", format!("wrap: bad certificate: {e}")))?;
    if cert.public_key().subject_public_key.data.as_ref() != key.public_raw().as_slice() {
        return Err(WrapError::protocol(
            "bad_request",
            "wrap: the issued certificate is not for the key this enrollment created",
        ));
    }
    let fp = wrap_proto::fingerprint::fp_of_der(&der);
    let not_after_ms = issued.get("not_after_ms").and_then(Value::as_i64);
    let mut out = Enrolled {
        principal: principal.clone(),
        request_id,
        not_after_ms,
        thumbprint: None,
        key_name: None,
        cert_file: None,
        key_file: None,
        fp,
    };
    match (&opts.key_store, key) {
        (KeyStore::File(dir), Key::File(kp)) => {
            // A directory this enrollment creates is owner-only before anything is put in it.
            create_private_dir(dir)?;
            let key_file = dir.join(format!("{name}.key"));
            let cert_file = dir.join(format!("{name}.crt"));
            write_private_file(&key_file, kp.serialize_pem().as_bytes())?;
            std::fs::write(&cert_file, pem).map_err(|e| {
                let _ = std::fs::remove_file(&key_file);
                WrapError::usage(format!("wrap: cannot write {}: {e}", cert_file.display()))
            })?;
            out.cert_file = Some(cert_file);
            out.key_file = Some(key_file);
        }
        #[cfg(windows)]
        (KeyStore::Cng, Key::Cng(k)) => {
            let thumb =
                crate::cng::install_certificate(&der, &k.name, &format!("WRAP agent {principal}"))?;
            out.thumbprint = Some(thumb);
            out.key_name = Some(k.name.clone());
            guard.name = None; // keep the key: the certificate now uses it
        }
        _ => return Err(WrapError::usage("wrap: key store mismatch")),
    }
    Ok(out)
}

#[cfg(windows)]
fn cng_key(opts: &EnrollOptions, name: &str, guard: &mut KeyGuard) -> Result<Key> {
    let key_name = opts
        .key_name
        .clone()
        .unwrap_or_else(|| format!("WRAP agent {name} {}", wrap_proto::ids::random_hex(16)));
    let alg = match opts.key_alg {
        KeyAlgorithm::Ecdsa => crate::cng::KeyAlg::EcdsaP256,
        KeyAlgorithm::Rsa => crate::cng::KeyAlg::Rsa,
    };
    let k = crate::cng::create_persisted_key(&key_name, alg)?;
    guard.name = Some(key_name);
    Ok(Key::Cng(Arc::new(k)))
}

#[cfg(not(windows))]
fn cng_key(_opts: &EnrollOptions, _name: &str, _guard: &mut KeyGuard) -> Result<Key> {
    Err(WrapError::usage(
        "wrap: --key-store cng needs Windows; use --key-store file --out <dir>",
    ))
}

/// Creates `path` (it must not exist) readable and writable by the current user only, then
/// writes `bytes` into it. The file never exists with wider access: on Windows it is created
/// with the owner-only DACL in its security attributes and no sharing (another account cannot
/// open a handle in between and keep it across a later DACL change); elsewhere with mode 0600.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let err =
        |e: std::io::Error| WrapError::usage(format!("wrap: cannot write {}: {e}", path.display()));
    let mut f = create_private_file(path).map_err(err)?;
    // Belt and braces: the same protected DACL again, now by path.
    if let Err(e) = restrict_to_current_user(path) {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(err(e));
    }
    Ok(())
}

/// Creates the directory `dir` (its parents as needed) for private files: when this call
/// creates `dir` itself, it gets an owner-only DACL inherited by what is created in it.
pub fn create_private_dir(dir: &Path) -> Result<()> {
    let err =
        |e: std::io::Error| WrapError::usage(format!("wrap: cannot create {}: {e}", dir.display()));
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(err)?;
    }
    match create_private_dir_one(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        Err(e) => Err(err(e)),
    }
}

/// `CreateFileW(CREATE_NEW, no sharing)` with the owner-only DACL in its security attributes.
#[cfg(windows)]
fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    use windows::core::HSTRING;
    use windows::Win32::Foundation::GENERIC_WRITE;
    use windows::Win32::Security::SECURITY_ATTRIBUTES;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE,
    };
    let sd = OwnerOnlySd::new(false).map_err(|e| std::io::Error::other(e.message))?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.0 .0,
        bInheritHandle: false.into(),
    };
    let wide = HSTRING::from(path.as_os_str());
    // SAFETY: `wide` is NUL-terminated; `sa` and the descriptor it points to outlive the call.
    let h = unsafe {
        CreateFileW(
            &wide,
            GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            Some(&sa),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|e| std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
    // SAFETY: a fresh file handle owned by nothing else; the File closes it.
    Ok(unsafe { std::fs::File::from_raw_handle(h.0) })
}

/// `create_new` with mode 0600, so the file never exists with the umask's wider mode.
#[cfg(not(windows))]
fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(windows)]
fn create_private_dir_one(dir: &Path) -> std::io::Result<()> {
    use windows::core::HSTRING;
    use windows::Win32::Security::SECURITY_ATTRIBUTES;
    use windows::Win32::Storage::FileSystem::CreateDirectoryW;
    let sd = OwnerOnlySd::new(true).map_err(|e| std::io::Error::other(e.message))?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.0 .0,
        bInheritHandle: false.into(),
    };
    let wide = HSTRING::from(dir.as_os_str());
    // SAFETY: `wide` is NUL-terminated; `sa` and its descriptor outlive the call.
    unsafe { CreateDirectoryW(&wide, Some(&sa)) }
        .map_err(|e| std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
}

#[cfg(not(windows))]
fn create_private_dir_one(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(dir)
}

/// The string SID of the user this process runs as.
#[cfg(windows)]
pub fn current_user_sid() -> Result<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let fail = |what: &str, e: windows::core::Error| {
        WrapError::usage(format!(
            "wrap: cannot read the current user's SID ({what}): {e}"
        ))
    };
    let mut token = HANDLE::default();
    // SAFETY: the pseudo handle of this process and a valid out-pointer.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(|e| fail("OpenProcessToken", e))?;
    let mut len = 0u32;
    // SAFETY: a size query; the expected error is ERROR_INSUFFICIENT_BUFFER.
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut len) };
    let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
    // SAFETY: `buf` holds at least `len` bytes, 8-byte aligned.
    let r = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            len,
            &mut len,
        )
    };
    // SAFETY: a handle opened above, closed once.
    let _ = unsafe { CloseHandle(token) };
    r.map_err(|e| fail("GetTokenInformation", e))?;
    // SAFETY: the kernel wrote a TOKEN_USER at the start of `buf`.
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    let mut sid_str = PWSTR::null();
    // SAFETY: a valid SID inside `buf`; the string is freed below with LocalFree.
    unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_str) }
        .map_err(|e| fail("ConvertSidToStringSidW", e))?;
    // SAFETY: a NUL-terminated string returned by the call above.
    let sid = unsafe { sid_str.to_string() }.unwrap_or_default();
    // SAFETY: allocated by ConvertSidToStringSidW, freed once.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sid_str.0.cast())));
    }
    Ok(sid)
}

/// A protected owner-only security descriptor (`D:P(A;;FA;;;<user>)`, with `OICI` inheritance
/// for a directory), freed on drop.
#[cfg(windows)]
struct OwnerOnlySd(windows::Win32::Security::PSECURITY_DESCRIPTOR);

#[cfg(windows)]
impl OwnerOnlySd {
    fn new(inherit: bool) -> Result<OwnerOnlySd> {
        use windows::core::HSTRING;
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows::Win32::Security::PSECURITY_DESCRIPTOR;
        let sid = current_user_sid()?;
        let flags = if inherit { "OICI" } else { "" };
        let sddl = HSTRING::from(format!("D:P(A;{flags};FA;;;{sid})"));
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: a NUL-terminated SDDL string and a valid out-pointer; freed in Drop.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &sddl,
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(|e| {
            WrapError::usage(format!(
                "wrap: cannot build the owner-only security descriptor: {e}"
            ))
        })?;
        Ok(OwnerOnlySd(sd))
    }
}

#[cfg(windows)]
impl Drop for OwnerOnlySd {
    fn drop(&mut self) {
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW, freed once.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0 .0)));
        }
    }
}

/// A protected DACL granting only the current user full control.
#[cfg(windows)]
pub fn restrict_to_current_user(path: &Path) -> Result<()> {
    use windows::core::HSTRING;
    use windows::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION,
    };

    let fail = |what: &str, e: windows::core::Error| {
        WrapError::usage(format!(
            "wrap: cannot restrict {} ({what}): {e}",
            path.display()
        ))
    };
    let sd = OwnerOnlySd::new(path.is_dir())?;
    let mut present = windows::core::BOOL(0);
    let mut defaulted = windows::core::BOOL(0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: `sd` is a valid descriptor; the out-pointers are valid.
    let r = unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) }
        .map_err(|e| fail("GetSecurityDescriptorDacl", e))
        .and_then(|()| {
            let wide = HSTRING::from(path.as_os_str());
            // SAFETY: `wide` is NUL-terminated; `dacl` points into `sd`, alive until LocalFree.
            unsafe {
                SetNamedSecurityInfoW(
                    &wide,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    Some(dacl),
                    None,
                )
            }
            .ok()
            .map_err(|e| fail("SetNamedSecurityInfoW", e))
        });
    drop(sd); // `dacl` pointed into it
    r
}

/// Owner-only permissions elsewhere.
#[cfg(not(windows))]
pub fn restrict_to_current_user(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if path.is_dir() { 0o700 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| WrapError::usage(format!("wrap: cannot restrict {}: {e}", path.display())))
}

/// The DACL of `path` as SDDL (tests and diagnostics).
#[cfg(windows)]
pub fn dacl_sddl(path: &Path) -> Result<String> {
    use windows::core::{HSTRING, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    let fail = |what: &str, e: windows::core::Error| {
        WrapError::usage(format!(
            "wrap: cannot read the DACL of {} ({what}): {e}",
            path.display()
        ))
    };
    let wide = HSTRING::from(path.as_os_str());
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `wide` is NUL-terminated; `sd` receives a LocalAlloc'd descriptor freed below.
    unsafe {
        GetNamedSecurityInfoW(
            &wide,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut sd,
        )
    }
    .ok()
    .map_err(|e| fail("GetNamedSecurityInfoW", e))?;
    let mut s = PWSTR::null();
    // SAFETY: `sd` is valid; `s` receives a LocalAlloc'd string freed below.
    let r = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut s,
            None,
        )
    }
    .map_err(|e| fail("ConvertSecurityDescriptorToStringSecurityDescriptorW", e))
    // SAFETY: a NUL-terminated string returned by the call above.
    .map(|()| unsafe { s.to_string() }.unwrap_or_default());
    // SAFETY: both were allocated by the calls above and are freed once.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(s.0.cast())));
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_format() {
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        let t = new_token();
        assert_eq!(t.len(), 52);
        assert!(t.bytes().all(|b| ALPHABET.contains(&b)));
        let d = display_token(&t);
        assert_eq!(d.len(), 52 + 12);
        assert_eq!(d.replace('-', ""), t);
        assert!(d.split('-').all(|g| g.len() == 4));
    }

    #[test]
    fn agent_names() {
        assert_eq!(default_agent_name("WS-01"), "ws-01");
        assert_eq!(default_agent_name("My PC (x)"), "my-pc-x");
        assert_eq!(default_agent_name("  "), "agent");
        assert_eq!(default_agent_name(&"A".repeat(80)).len(), 64);
    }

    #[test]
    fn private_file_is_owner_only() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let p = tmp.path().join("k.key");
        write_private_file(&p, b"secret").expect("write");
        assert_eq!(std::fs::read(&p).expect("read"), b"secret");
        assert!(
            write_private_file(&p, b"again").is_err(),
            "never overwrites"
        );
    }

    /// The key file is created with exactly one ACE, for the current user, and a protected
    /// DACL (nothing inherited from the directory) from its first moment; a directory created
    /// for keys gets the same (inherited by what is created in it).
    #[cfg(windows)]
    #[test]
    fn private_file_is_created_with_an_owner_only_dacl() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let sid = current_user_sid().expect("sid");
        // (DACL flags, ACEs): "D:PAI(A;;FA;;;S-1-...)" -> ("PAI", "(A;;FA;;;S-1-...)").
        let split = |s: String| -> (String, String) {
            let s = s.strip_prefix("D:").expect("a DACL").to_owned();
            let i = s.find('(').unwrap_or(s.len());
            (s[..i].to_owned(), s[i..].to_owned())
        };
        let owner_only = |path: &Path, ace_flags: &str| {
            let (flags, aces) = split(dacl_sddl(path).expect("dacl"));
            assert!(flags.contains('P'), "a protected DACL: {flags}");
            assert_eq!(
                aces,
                format!("(A;{ace_flags};FA;;;{sid})"),
                "exactly one ACE"
            );
        };
        // The bare creation, before any write or later DACL change.
        let p = tmp.path().join("bare.key");
        let f = create_private_file(&p).expect("create");
        owner_only(&p, "");
        // No sharing while the handle is open: another open fails.
        assert!(std::fs::File::open(&p).is_err(), "no shared open");
        drop(f);

        let dir = tmp.path().join("keys").join("sub");
        create_private_dir(&dir).expect("dir");
        owner_only(&dir, "OICI");
        create_private_dir(&dir).expect("an existing directory is fine");
        let k = dir.join("a.key");
        write_private_file(&k, b"secret").expect("write");
        owner_only(&k, "");
        let c = dir.join("a.crt");
        std::fs::write(&c, b"cert").expect("cert");
        let (_, aces) = split(dacl_sddl(&c).expect("dacl"));
        assert_eq!(
            aces,
            format!("(A;ID;FA;;;{sid})"),
            "a file in the directory inherits the owner-only ACE"
        );
    }
}
