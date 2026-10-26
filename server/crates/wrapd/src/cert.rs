//! `wrapd cert`: the enrollment tooling of `docs/PROTOCOL.md` 5.10 over rcgen 0.13, and the
//! test PKI generator other crates' test suites call (ARCHITECTURE.md section 5).
//!
//! Everything here is platform-independent. The certificate profiles are those of 5.2:
//!
//! | Class | Key | Lifetime | SAN | EKU |
//! |---|---|---|---|---|
//! | Root | P-384 | 10 y | none | none |
//! | Hosts-CA / Agents-CA / Relays-CA | P-384 | 5 y, `pathLen 0` | none | none |
//! | Host leaf | P-256 | 90 d | one `wrap://host/<name>` URI | serverAuth + clientAuth |
//! | Agent leaf | P-256 | 7 d (max 30 d) | one `wrap://agent/<name>` URI | clientAuth |
//! | Relay leaf | P-256 | 90 d | one `wrap://relay/<name>` URI | serverAuth |
//!
//! File layout written by the subcommands (5.9, 16.13): CA material in the `--ca-dir`
//! (`root.key`, `root.crt`, `hosts-ca.key`, `hosts-ca.crt`, …, `agents.crl`, …), leaves in the
//! `--out` directory as `<name>.key` (PKCS#8 PEM) and `<name>.crt` (leaf followed by the class
//! intermediate for hosts and relays; leaf only for agents, which present only the leaf, 5.9).
//!
//! PKCS#12 export (`issue-agent --pfx`): rcgen has no PKCS#12 writer and no block cipher is
//! available to this crate, so the PFX is produced by invoking `openssl pkcs12 -export` (or
//! `certutil -MergePFX` on Windows) on the PEM files; when neither tool is available the exact
//! conversion command is printed instead (see [`PfxOutcome`]).

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, Ia5String, IsCa, KeyPair,
    KeyUsagePurpose, RevocationReason, RevokedCertParams, SanType, SerialNumber,
};
use rustls_pki_types::CertificateDer;
use time::{Duration, OffsetDateTime};
use wrap_proto::limits;
use wrap_proto::uri::{Class, WrapUri};

/// Days in the "year" of table 18 ("intermediate / root lifetime: 5 y / 10 y").
pub const DAYS_PER_YEAR: i64 = 365;
/// Default validity of a CRL written by `wrapd cert crl` (`--valid-days`). Not a table-18 value:
/// 5.7 only bounds staleness past `nextUpdate` (24 h); the default matches the agent certificate
/// lifetime so a CRL is reissued at least as often as agent certificates are.
pub const CRL_DEFAULT_VALID_DAYS: u32 = limits::AGENT_CERT_DAYS;
/// Lower bound of an agent certificate lifetime, table 18 "agent cert lifetime 1 h / 30 d".
pub const AGENT_CERT_MIN_HOURS: u32 = 1;
/// Lower bound of a host or relay certificate lifetime, table 18 "host / relay cert lifetime 1 h / —".
pub const HOST_CERT_MIN_HOURS: u32 = 1;
/// File stem of the root CA material (`root.key`, `root.crt`).
pub const ROOT_STEM: &str = "root";
/// Organisation of the recommended leaf subjects (5.2) when `--org` is not given.
pub const DEFAULT_ORG: &str = "WRAP";
/// Environment variable `issue-agent --pfx` reads the password from when `--password` is absent;
/// it is also how the password reaches `openssl` (`-passout env:`), never the command line.
pub const PFX_PASSWORD_ENV: &str = "WRAP_PFX_PASSWORD";

/// Which class intermediate a command addresses (5.1, 5.10 `--class`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, clap::ValueEnum)]
pub enum CaClass {
    /// Hosts-CA: issues `wrap://host/<name>` leaves.
    Hosts,
    /// Agents-CA: issues `wrap://agent/<name>` leaves.
    Agents,
    /// Relays-CA: issues `wrap://relay/<name>` leaves.
    Relays,
}

impl CaClass {
    /// The URI class of the leaves this intermediate issues (5.3).
    pub fn uri_class(self) -> Class {
        match self {
            CaClass::Hosts => Class::Host,
            CaClass::Agents => Class::Agent,
            CaClass::Relays => Class::Relay,
        }
    }

    /// The intermediate for a URI class.
    pub fn for_class(class: Class) -> Self {
        match class {
            Class::Host => CaClass::Hosts,
            Class::Agent => CaClass::Agents,
            Class::Relay => CaClass::Relays,
        }
    }

    /// Recommended subject CN of the intermediate (5.2: `CN=WRAP Hosts CA` etc.).
    pub fn common_name(self) -> &'static str {
        match self {
            CaClass::Hosts => "WRAP Hosts CA",
            CaClass::Agents => "WRAP Agents CA",
            CaClass::Relays => "WRAP Relays CA",
        }
    }

    /// File stem of the intermediate's material (`hosts-ca.key`, `hosts-ca.crt`; 5.9, 16.14).
    pub fn file_stem(self) -> &'static str {
        match self {
            CaClass::Hosts => "hosts-ca",
            CaClass::Agents => "agents-ca",
            CaClass::Relays => "relays-ca",
        }
    }

    /// File name of the class CRL (`agents.crl`, 5.7, 16.14).
    pub fn crl_file_name(self) -> &'static str {
        match self {
            CaClass::Hosts => "hosts.crl",
            CaClass::Agents => "agents.crl",
            CaClass::Relays => "relays.crl",
        }
    }

    /// The `OU=` of the recommended leaf subject (5.2).
    pub fn leaf_ou(self) -> &'static str {
        match self {
            CaClass::Hosts => "Hosts",
            CaClass::Agents => "Agents",
            CaClass::Relays => "Relays",
        }
    }
}

impl fmt::Display for CaClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CaClass::Hosts => "hosts",
            CaClass::Agents => "agents",
            CaClass::Relays => "relays",
        })
    }
}

/// Everything that can go wrong in `wrapd cert` (ARCHITECTURE.md section 3 conventions).
#[derive(Debug, thiserror::Error)]
pub enum CertError {
    /// A file could not be read, written or created.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// rcgen refused to generate, sign or serialise.
    #[error("certificate generation failed: {0}")]
    Rcgen(#[from] rcgen::Error),
    /// A PEM or DER input did not parse.
    #[error("{path}: {reason}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// What was wrong.
        reason: String,
    },
    /// An argument is outside what 5.2 / table 18 allow.
    #[error("invalid argument: {0}")]
    Invalid(String),
    /// A key file already exists and `--force` was not given.
    #[error("{0} exists; refusing to overwrite CA key material without --force")]
    Exists(PathBuf),
    /// The private key in `<stem>.key` does not belong to `<stem>.crt`.
    #[error("{0}: private key does not match the certificate")]
    KeyMismatch(PathBuf),
    /// The PKCS#12 conversion tool failed.
    #[error("PKCS#12 export failed: {0}")]
    Pfx(String),
}

fn io_err(path: &Path, source: io::Error) -> CertError {
    CertError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// What an issuing command produced (paths, PEM, identity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// Where the certificate (chain) PEM was written.
    pub cert_path: PathBuf,
    /// Where the PKCS#8 key PEM was written.
    pub key_path: PathBuf,
    /// PEM of the certificate alone (the leaf for leaves).
    pub cert_pem: String,
    /// PEM written to `cert_path`: the leaf followed by its issuer for hosts and relays (5.9),
    /// the certificate alone otherwise.
    pub chain_pem: String,
    /// PKCS#8 PEM of the private key.
    pub key_pem: String,
    /// DER of the certificate alone.
    pub cert_der: Vec<u8>,
    /// Fingerprint of the certificate: lowercase hex SHA-256 of `cert_der` (5.4).
    pub fp: String,
    /// The serial number, lowercase hex, as `crl --revoke` expects it.
    pub serial_hex: String,
    /// The SAN URI of a leaf; `None` for CA certificates.
    pub uri: Option<WrapUri>,
    /// `notBefore`, Unix seconds.
    pub not_before: i64,
    /// `notAfter`, Unix seconds.
    pub not_after: i64,
}

/// How `issue-agent --pfx` ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PfxOutcome {
    /// The PFX was written with the named tool.
    Written {
        /// The PFX file.
        path: PathBuf,
        /// `openssl` or `certutil`.
        tool: &'static str,
    },
    /// No conversion tool was available: the command the operator should run.
    Instructions(String),
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

fn now_utc() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// A fresh 128-bit positive serial number (RFC 5280 4.1.2.2: at most 20 octets, positive).
fn random_serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    let hex = wrap_proto::random_hex(16);
    // random_hex is 32 lowercase hex characters; decoding cannot fail.
    if let Ok(decoded) = hex::decode(hex) {
        bytes.copy_from_slice(&decoded);
    }
    bytes[0] &= 0x7f;
    if bytes[0] == 0 {
        bytes[0] = 1;
    }
    SerialNumber::from(bytes.to_vec())
}

fn serial_to_hex(serial: &SerialNumber) -> String {
    hex::encode(serial.as_ref())
}

/// `notBefore` is backdated by the `notBefore` tolerance of 5.8 so a freshly issued certificate
/// is accepted by a verifier whose clock is slightly behind; the lifetime is measured from it.
fn validity(lifetime: Duration) -> (OffsetDateTime, OffsetDateTime) {
    let tolerance_ms = i64::try_from(limits::NOTBEFORE_TOLERANCE_MS).unwrap_or(i64::MAX);
    let not_before = now_utc() - Duration::milliseconds(tolerance_ms);
    // Certificate times have second resolution; truncate so notAfter − notBefore is exact.
    let not_before = not_before.replace_nanosecond(0).unwrap_or(not_before);
    (not_before, not_before + lifetime)
}

fn write_file(path: &Path, contents: &str) -> Result<(), CertError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    }
    fs::write(path, contents).map_err(|e| io_err(path, e))
}

/// Writes a private key readable by the owner only on Unix (5.9 custody); on Windows the
/// installer sets the directory ACL (16.13).
fn write_private(path: &Path, pem: &str) -> Result<(), CertError> {
    write_file(path, pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| io_err(path, e))?;
    }
    Ok(())
}

fn read_to_string(path: &Path) -> Result<String, CertError> {
    fs::read_to_string(path).map_err(|e| io_err(path, e))
}

/// Every certificate of a PEM file, in order.
pub fn pem_to_ders(path: &Path, pem: &str) -> Result<Vec<CertificateDer<'static>>, CertError> {
    let mut reader = io::BufReader::new(pem.as_bytes());
    rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CertError::Parse {
            path: path.to_path_buf(),
            reason: format!("not a PEM certificate file: {e}"),
        })
}

fn first_der(path: &Path, pem: &str) -> Result<CertificateDer<'static>, CertError> {
    pem_to_ders(path, pem)?
        .into_iter()
        .next()
        .ok_or_else(|| CertError::Parse {
            path: path.to_path_buf(),
            reason: "no CERTIFICATE block".to_owned(),
        })
}

/// A CA (root or intermediate) loaded from `<dir>/<stem>.key` and `<dir>/<stem>.crt`, ready to
/// sign. The issuer [`Certificate`] is rebuilt from the on-disk certificate with
/// `CertificateParams::from_ca_cert_pem`, which keeps its subject and subject key identifier so
/// the issued certificates' issuer name and authority key identifier match the file.
pub struct LoadedCa {
    /// The rcgen issuer object.
    pub cert: Certificate,
    /// The CA key pair.
    pub key: KeyPair,
    /// PEM of the CA certificate as on disk.
    pub cert_pem: String,
    /// DER of the CA certificate as on disk (the bytes verifiers trust).
    pub cert_der: CertificateDer<'static>,
    /// Path of the certificate file.
    pub cert_path: PathBuf,
}

/// Loads a CA by file stem (`root`, `hosts-ca`, …) from `ca_dir` (5.10).
pub fn load_ca(ca_dir: &Path, stem: &str) -> Result<LoadedCa, CertError> {
    let key_path = ca_dir.join(format!("{stem}.key"));
    let cert_path = ca_dir.join(format!("{stem}.crt"));
    let key_pem = read_to_string(&key_path)?;
    let cert_pem = read_to_string(&cert_path)?;
    let key = KeyPair::from_pem(&key_pem).map_err(|e| CertError::Parse {
        path: key_path.clone(),
        reason: format!("not a PKCS#8 key: {e}"),
    })?;
    let cert_der = first_der(&cert_path, &cert_pem)?;
    let (_, parsed) = x509_parser::parse_x509_certificate(&cert_der).map_err(|e| CertError::Parse {
        path: cert_path.clone(),
        reason: format!("not an X.509 certificate: {e}"),
    })?;
    if parsed.public_key().raw != key.public_key_der().as_slice() {
        return Err(CertError::KeyMismatch(key_path));
    }
    let params = CertificateParams::from_ca_cert_pem(&cert_pem)?;
    let cert = params.self_signed(&key)?;
    Ok(LoadedCa {
        cert,
        key,
        cert_pem,
        cert_der,
        cert_path,
    })
}

fn ca_params(cn: &str, lifetime: Duration, is_ca: IsCa) -> CertificateParams {
    let mut params = CertificateParams::default();
    let (not_before, not_after) = validity(lifetime);
    params.not_before = not_before;
    params.not_after = not_after;
    params.serial_number = Some(random_serial());
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    params.is_ca = is_ca;
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.use_authority_key_identifier_extension = true;
    params
}

fn issued_from(
    cert: &Certificate,
    key: &KeyPair,
    chain_pem: String,
    cert_path: PathBuf,
    key_path: PathBuf,
    uri: Option<WrapUri>,
) -> Issued {
    let params = cert.params();
    let serial_hex = params
        .serial_number
        .as_ref()
        .map(serial_to_hex)
        .unwrap_or_default();
    Issued {
        cert_path,
        key_path,
        cert_pem: cert.pem(),
        chain_pem,
        key_pem: key.serialize_pem(),
        cert_der: cert.der().to_vec(),
        fp: wrap_proto::fp_of_der(cert.der()),
        serial_hex,
        uri,
        not_before: params.not_before.unix_timestamp(),
        not_after: params.not_after.unix_timestamp(),
    }
}

// ---------------------------------------------------------------------------------------------
// CA commands (5.10)
// ---------------------------------------------------------------------------------------------

/// `wrapd cert init-root --name <deployment>` (5.10): a self-signed P-384 root,
/// `CN=<deployment> WRAP Root CA`, keyCertSign + cRLSign, `years` (default 10) long, written to
/// `<ca_dir>/root.key` and `<ca_dir>/root.crt`. Refuses to overwrite an existing key unless
/// `force`.
pub fn init_root(ca_dir: &Path, deployment: &str, years: u32, force: bool) -> Result<Issued, CertError> {
    if years == 0 {
        return Err(CertError::Invalid("--years must be at least 1".to_owned()));
    }
    let key_path = ca_dir.join(format!("{ROOT_STEM}.key"));
    let cert_path = ca_dir.join(format!("{ROOT_STEM}.crt"));
    if key_path.exists() && !force {
        return Err(CertError::Exists(key_path));
    }
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let params = ca_params(
        &format!("{deployment} WRAP Root CA"),
        Duration::days(i64::from(years) * DAYS_PER_YEAR),
        IsCa::Ca(BasicConstraints::Unconstrained),
    );
    let cert = params.self_signed(&key)?;
    write_private(&key_path, &key.serialize_pem())?;
    write_file(&cert_path, &cert.pem())?;
    Ok(issued_from(&cert, &key, cert.pem(), cert_path, key_path, None))
}

/// `wrapd cert issue-ca --class hosts|agents|relays` (5.10): a P-384 intermediate signed by
/// `<ca_dir>/root.*`, `CN=WRAP <Class> CA`, basicConstraints CA with `pathLen 0`, keyCertSign +
/// cRLSign, `years` (default 5) long, written to `<ca_dir>/<class>-ca.key` and `.crt`.
pub fn issue_ca(ca_dir: &Path, class: CaClass, years: u32, force: bool) -> Result<Issued, CertError> {
    if years == 0 {
        return Err(CertError::Invalid("--years must be at least 1".to_owned()));
    }
    let root = load_ca(ca_dir, ROOT_STEM)?;
    let key_path = ca_dir.join(format!("{}.key", class.file_stem()));
    let cert_path = ca_dir.join(format!("{}.crt", class.file_stem()));
    if key_path.exists() && !force {
        return Err(CertError::Exists(key_path));
    }
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let params = ca_params(
        class.common_name(),
        Duration::days(i64::from(years) * DAYS_PER_YEAR),
        IsCa::Ca(BasicConstraints::Constrained(0)),
    );
    let cert = params.signed_by(&key, &root.cert, &root.key)?;
    write_private(&key_path, &key.serialize_pem())?;
    write_file(&cert_path, &cert.pem())?;
    Ok(issued_from(&cert, &key, cert.pem(), cert_path, key_path, None))
}

// ---------------------------------------------------------------------------------------------
// Leaf commands (5.10)
// ---------------------------------------------------------------------------------------------

/// What `issue-host`, `issue-agent` and `issue-relay` need beyond the class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafRequest {
    /// The `<name>` of the URI (5.3 grammar).
    pub name: String,
    /// `O=` of the subject (5.2); [`DEFAULT_ORG`] when the CLI gets no `--org`.
    pub org: String,
    /// Lifetime in hours (`--days × 24`); bounds per class are checked here, not by the caller.
    pub lifetime_hours: u32,
}

impl LeafRequest {
    /// A request with the class default lifetime of table 18 and the default organisation.
    pub fn new(class: CaClass, name: impl Into<String>) -> Self {
        let days = match class {
            CaClass::Agents => limits::AGENT_CERT_DAYS,
            CaClass::Hosts | CaClass::Relays => limits::HOST_CERT_DAYS,
        };
        LeafRequest {
            name: name.into(),
            org: DEFAULT_ORG.to_owned(),
            lifetime_hours: days * 24,
        }
    }

    /// Overrides the lifetime in days.
    pub fn days(mut self, days: u32) -> Self {
        self.lifetime_hours = days.saturating_mul(24);
        self
    }
}

/// Checks the lifetime bounds of table 18 for a class.
pub fn check_lifetime(class: CaClass, hours: u32) -> Result<(), CertError> {
    match class {
        CaClass::Agents => {
            let max = limits::AGENT_CERT_MAX_DAYS * 24;
            if hours < AGENT_CERT_MIN_HOURS || hours > max {
                return Err(CertError::Invalid(format!(
                    "agent certificate lifetime must be 1 h .. {} d (5.2, table 18); got {hours} h",
                    limits::AGENT_CERT_MAX_DAYS
                )));
            }
        }
        CaClass::Hosts | CaClass::Relays => {
            if hours < HOST_CERT_MIN_HOURS {
                return Err(CertError::Invalid(
                    "host/relay certificate lifetime must be at least 1 h (table 18)".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// Issues a leaf of `class` from the intermediate in `ca_dir` (5.2 profile), writing
/// `<out_dir>/<name>.key` and `<out_dir>/<name>.crt`. Hosts and relays get the intermediate
/// appended to the `.crt` (5.9); agents get the leaf alone. The SAN is exactly one
/// `wrap://<class>/<name>` URI; the name is validated against the 5.3 grammar (an issuing tool
/// MUST refuse zero or several `wrap://` SANs, 5.2).
pub fn issue_leaf(ca_dir: &Path, out_dir: &Path, class: CaClass, req: &LeafRequest) -> Result<Issued, CertError> {
    let uri = WrapUri::new(class.uri_class(), req.name.as_str())
        .map_err(|e| CertError::Invalid(format!("name {:?}: {e}", req.name)))?;
    check_lifetime(class, req.lifetime_hours)?;
    let ca = load_ca(ca_dir, class.file_stem())?;

    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::default();
    let (not_before, not_after) = validity(Duration::hours(i64::from(req.lifetime_hours)));
    params.not_before = not_before;
    params.not_after = not_after;
    params.serial_number = Some(random_serial());
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, req.name.as_str());
    dn.push(DnType::OrganizationalUnitName, class.leaf_ou());
    dn.push(DnType::OrganizationName, req.org.as_str());
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = match class {
        CaClass::Hosts => vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth],
        CaClass::Agents => vec![ExtendedKeyUsagePurpose::ClientAuth],
        CaClass::Relays => vec![ExtendedKeyUsagePurpose::ServerAuth],
    };
    let san = Ia5String::try_from(uri.to_string())
        .map_err(|e| CertError::Invalid(format!("SAN URI: {e}")))?;
    params.subject_alt_names = vec![SanType::URI(san)];
    params.use_authority_key_identifier_extension = true;

    let cert = params.signed_by(&key, &ca.cert, &ca.key)?;
    let chain_pem = match class {
        CaClass::Hosts | CaClass::Relays => format!("{}{}", cert.pem(), ca.cert_pem),
        CaClass::Agents => cert.pem(),
    };
    let key_path = out_dir.join(format!("{}.key", req.name));
    let cert_path = out_dir.join(format!("{}.crt", req.name));
    write_private(&key_path, &key.serialize_pem())?;
    write_file(&cert_path, &chain_pem)?;
    Ok(issued_from(&cert, &key, chain_pem, cert_path, key_path, Some(uri)))
}

/// `wrapd cert issue-host --name <n>` (5.10): host leaf, SAN `wrap://host/<n>`, both EKUs.
pub fn issue_host(ca_dir: &Path, out_dir: &Path, req: &LeafRequest) -> Result<Issued, CertError> {
    issue_leaf(ca_dir, out_dir, CaClass::Hosts, req)
}

/// `wrapd cert issue-relay --name <n>` (5.10): relay leaf, SAN `wrap://relay/<n>`, serverAuth,
/// P-256 (the countersigning key, 14.7).
pub fn issue_relay(ca_dir: &Path, out_dir: &Path, req: &LeafRequest) -> Result<Issued, CertError> {
    issue_leaf(ca_dir, out_dir, CaClass::Relays, req)
}

/// `wrapd cert issue-agent --name <n> --days 7 [--pfx <file>]` (5.10): agent leaf, SAN
/// `wrap://agent/<n>`, clientAuth, at most 30 days. With `pfx`, the PEM pair is additionally
/// converted to PKCS#12 with [`export_pfx`].
pub fn issue_agent(
    ca_dir: &Path,
    out_dir: &Path,
    req: &LeafRequest,
    pfx: Option<&Path>,
    password: Option<&str>,
) -> Result<(Issued, Option<PfxOutcome>), CertError> {
    let issued = issue_leaf(ca_dir, out_dir, CaClass::Agents, req)?;
    let outcome = match pfx {
        Some(pfx) => Some(export_pfx(&issued.key_path, &issued.cert_path, pfx, &req.name, password)?),
        None => None,
    };
    Ok((issued, outcome))
}

/// Converts a PEM key + certificate to PKCS#12 by running `openssl pkcs12 -export` (every
/// platform) or `certutil -MergePFX` (Windows, when `openssl` is not on `PATH`). The password
/// reaches `openssl` through the environment (`-passout env:`), never the command line. When no
/// tool is available the returned [`PfxOutcome::Instructions`] holds the command to run.
pub fn export_pfx(
    key_path: &Path,
    cert_path: &Path,
    pfx_path: &Path,
    friendly_name: &str,
    password: Option<&str>,
) -> Result<PfxOutcome, CertError> {
    const PASS_ENV: &str = PFX_PASSWORD_ENV;
    let password = password.unwrap_or("");

    let openssl = Command::new("openssl")
        .args(["pkcs12", "-export", "-inkey"])
        .arg(key_path)
        .arg("-in")
        .arg(cert_path)
        .arg("-out")
        .arg(pfx_path)
        .args(["-name", friendly_name, "-passout", &format!("env:{PASS_ENV}")])
        .env(PASS_ENV, password)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output();
    match openssl {
        Ok(out) if out.status.success() => {
            return Ok(PfxOutcome::Written {
                path: pfx_path.to_path_buf(),
                tool: "openssl",
            })
        }
        Ok(out) => {
            return Err(CertError::Pfx(format!(
                "openssl pkcs12 exited with {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(CertError::Pfx(format!("could not run openssl: {e}"))),
    }

    if cfg!(windows) {
        // certutil -MergePFX wants the key next to the certificate as <stem>.key, which is how
        // issue_leaf lays the files out.
        let certutil = Command::new("certutil")
            .args(["-p", password, "-MergePFX"])
            .arg(cert_path)
            .arg(pfx_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output();
        match certutil {
            Ok(out) if out.status.success() => {
                return Ok(PfxOutcome::Written {
                    path: pfx_path.to_path_buf(),
                    tool: "certutil",
                })
            }
            Ok(out) => {
                return Err(CertError::Pfx(format!(
                    "certutil -MergePFX exited with {}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                )))
            }
            Err(_) => {}
        }
    }

    Ok(PfxOutcome::Instructions(format!(
        "no PKCS#12 tool found; convert with one of:\n  openssl pkcs12 -export -inkey \"{}\" -in \"{}\" -out \"{}\" -name \"{}\"\n  certutil -p <password> -MergePFX \"{}\" \"{}\"   (Windows; the key must be \"{}\")",
        key_path.display(),
        cert_path.display(),
        pfx_path.display(),
        friendly_name,
        cert_path.display(),
        pfx_path.display(),
        key_path.display(),
    )))
}

// ---------------------------------------------------------------------------------------------
// CRL (5.7, 5.10)
// ---------------------------------------------------------------------------------------------

/// One entry of a CRL as [`issue_crl`] carries it over from the previous file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    /// Serial number bytes (big-endian, as in the certificate).
    pub serial: Vec<u8>,
    /// Revocation time, Unix seconds.
    pub revoked_at: i64,
}

/// Parses a PEM or DER CRL file into its revoked serials.
pub fn read_crl_entries(path: &Path) -> Result<Vec<Revoked>, CertError> {
    let bytes = fs::read(path).map_err(|e| io_err(path, e))?;
    let der: Vec<u8> = if bytes.starts_with(b"-----") {
        let mut reader = io::BufReader::new(bytes.as_slice());
        let crls = rustls_pemfile::crls(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| CertError::Parse {
                path: path.to_path_buf(),
                reason: format!("not a PEM CRL: {e}"),
            })?;
        crls.into_iter()
            .next()
            .ok_or_else(|| CertError::Parse {
                path: path.to_path_buf(),
                reason: "no X509 CRL block".to_owned(),
            })?
            .to_vec()
    } else {
        bytes
    };
    let (_, crl) = x509_parser::parse_x509_crl(&der).map_err(|e| CertError::Parse {
        path: path.to_path_buf(),
        reason: format!("not an X.509 CRL: {e}"),
    })?;
    Ok(crl
        .iter_revoked_certificates()
        .map(|r| Revoked {
            serial: r.raw_serial().to_vec(),
            revoked_at: r.revocation_date.timestamp(),
        })
        .collect())
}

fn parse_serial_hex(s: &str) -> Result<Vec<u8>, CertError> {
    let cleaned: String = s.chars().filter(|c| !matches!(c, ':' | ' ')).collect();
    let padded = if cleaned.len() % 2 == 1 {
        format!("0{cleaned}")
    } else {
        cleaned
    };
    let bytes = hex::decode(&padded).map_err(|_| CertError::Invalid(format!("serial {s:?} is not hex")))?;
    if bytes.is_empty() || bytes.len() > 20 {
        return Err(CertError::Invalid(format!("serial {s:?} must be 1..20 bytes")));
    }
    Ok(bytes)
}

/// Normalises a serial for comparison: strips leading zero bytes.
fn serial_key(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

/// `wrapd cert crl --class <c> --revoke <serial>...` (5.10): writes `<ca_dir>/<class>.crl`, an
/// X.509 v2 CRL signed by the class intermediate (5.7), listing every serial given plus every
/// serial the existing file already listed (revocation is permanent for the certificate's
/// lifetime). `thisUpdate` is now, `nextUpdate` is `valid_days` later (the verifier tolerates
/// 24 h past it, 5.7); `cRLNumber` is the Unix time of issue, which is monotonic enough for a
/// tool that is run by hand.
pub fn issue_crl(ca_dir: &Path, class: CaClass, revoke: &[String], valid_days: u32) -> Result<PathBuf, CertError> {
    if valid_days == 0 {
        return Err(CertError::Invalid("--valid-days must be at least 1".to_owned()));
    }
    let ca = load_ca(ca_dir, class.file_stem())?;
    let path = ca_dir.join(class.crl_file_name());
    let now = now_utc().replace_nanosecond(0).unwrap_or_else(|_| now_utc());

    let mut entries: Vec<Revoked> = if path.exists() {
        read_crl_entries(&path)?
    } else {
        Vec::new()
    };
    for s in revoke {
        let serial = parse_serial_hex(s)?;
        if !entries.iter().any(|e| serial_key(&e.serial) == serial_key(&serial)) {
            entries.push(Revoked {
                serial,
                revoked_at: now.unix_timestamp(),
            });
        }
    }

    let revoked_certs = entries
        .iter()
        .map(|e| {
            let revocation_time = OffsetDateTime::from_unix_timestamp(e.revoked_at).unwrap_or(now);
            RevokedCertParams {
                serial_number: SerialNumber::from(e.serial.clone()),
                revocation_time,
                reason_code: Some(RevocationReason::Unspecified),
                invalidity_date: None,
            }
        })
        .collect();
    let crl_number = u64::try_from(now.unix_timestamp()).unwrap_or(0);
    let params = CertificateRevocationListParams {
        this_update: now,
        next_update: now + Duration::days(i64::from(valid_days)),
        crl_number: SerialNumber::from(crl_number),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: ca.cert.params().key_identifier_method.clone(),
    };
    let crl = params.signed_by(&ca.cert, &ca.key)?;
    write_file(&path, &crl.pem()?)?;
    Ok(path)
}

// ---------------------------------------------------------------------------------------------
// Test PKI (ARCHITECTURE.md section 5)
// ---------------------------------------------------------------------------------------------

/// Names and lifetimes of a generated test PKI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestPkiSpec {
    /// `<deployment>` of the root CN.
    pub deployment: String,
    /// `O=` of every leaf.
    pub org: String,
    /// Host leaf name (`wrap://host/<host>`).
    pub host: String,
    /// Agent leaf name.
    pub agent: String,
    /// Relay leaf name.
    pub relay: String,
    /// Lifetime of the host and relay leaves, hours.
    pub host_hours: u32,
    /// Lifetime of the agent leaf, hours (at most 30 d unless `allow_long_agent`).
    pub agent_hours: u32,
}

impl Default for TestPkiSpec {
    /// The names of the spec's examples: `build-07`, `ci-07`, `edge-01`, default lifetimes.
    fn default() -> Self {
        TestPkiSpec {
            deployment: "test".to_owned(),
            org: DEFAULT_ORG.to_owned(),
            host: "build-07".to_owned(),
            agent: "ci-07".to_owned(),
            relay: "edge-01".to_owned(),
            host_hours: limits::HOST_CERT_DAYS * 24,
            agent_hours: limits::AGENT_CERT_DAYS * 24,
        }
    }
}

/// A complete generated PKI (5.1) for tests: root, the three intermediates and one leaf per
/// class, all written under one directory with the file names of 5.9 / 16.14.
#[derive(Debug, Clone)]
pub struct TestPki {
    /// The directory everything was written to.
    pub dir: PathBuf,
    /// `root.crt` / `root.key`.
    pub root: Issued,
    /// `hosts-ca.crt` / `hosts-ca.key`.
    pub hosts_ca: Issued,
    /// `agents-ca.crt` / `agents-ca.key`.
    pub agents_ca: Issued,
    /// `relays-ca.crt` / `relays-ca.key`.
    pub relays_ca: Issued,
    /// `<host>.crt` (leaf + Hosts-CA) / `<host>.key`.
    pub host: Issued,
    /// `<agent>.crt` (leaf) / `<agent>.key`.
    pub agent: Issued,
    /// `<relay>.crt` (leaf + Relays-CA) / `<relay>.key`.
    pub relay: Issued,
}

impl TestPki {
    /// Issues another agent leaf from this PKI's Agents-CA (`lifetime_hours` ≤ 720).
    pub fn issue_agent(&self, name: &str, lifetime_hours: u32) -> Result<Issued, CertError> {
        let mut req = LeafRequest::new(CaClass::Agents, name);
        req.lifetime_hours = lifetime_hours;
        issue_leaf(&self.dir, &self.dir, CaClass::Agents, &req)
    }

    /// Issues another host leaf from this PKI's Hosts-CA.
    pub fn issue_host(&self, name: &str, lifetime_hours: u32) -> Result<Issued, CertError> {
        let mut req = LeafRequest::new(CaClass::Hosts, name);
        req.lifetime_hours = lifetime_hours;
        issue_leaf(&self.dir, &self.dir, CaClass::Hosts, &req)
    }

    /// Issues another relay leaf from this PKI's Relays-CA.
    pub fn issue_relay(&self, name: &str, lifetime_hours: u32) -> Result<Issued, CertError> {
        let mut req = LeafRequest::new(CaClass::Relays, name);
        req.lifetime_hours = lifetime_hours;
        issue_leaf(&self.dir, &self.dir, CaClass::Relays, &req)
    }

    /// Writes `<class>.crl` revoking the given serials (hex), signed by the class CA.
    pub fn revoke(&self, class: CaClass, serials: &[String]) -> Result<PathBuf, CertError> {
        issue_crl(&self.dir, class, serials, CRL_DEFAULT_VALID_DAYS)
    }

    /// The intermediate of a class.
    pub fn ca(&self, class: CaClass) -> &Issued {
        match class {
            CaClass::Hosts => &self.hosts_ca,
            CaClass::Agents => &self.agents_ca,
            CaClass::Relays => &self.relays_ca,
        }
    }
}

/// Generates a complete test PKI under `dir` with the default [`TestPkiSpec`] (host `build-07`,
/// agent `ci-07`, relay `edge-01`). Test suites of other crates call this to get real
/// certificates with the SANs, EKUs and lifetimes of 5.2.
pub fn generate_test_pki(dir: &Path) -> Result<TestPki, CertError> {
    generate_test_pki_with(dir, &TestPkiSpec::default())
}

/// [`generate_test_pki`] with explicit names and lifetimes.
pub fn generate_test_pki_with(dir: &Path, spec: &TestPkiSpec) -> Result<TestPki, CertError> {
    fs::create_dir_all(dir).map_err(|e| io_err(dir, e))?;
    let root = init_root(dir, &spec.deployment, limits::ROOT_CA_YEARS, true)?;
    let hosts_ca = issue_ca(dir, CaClass::Hosts, limits::INTERMEDIATE_CA_YEARS, true)?;
    let agents_ca = issue_ca(dir, CaClass::Agents, limits::INTERMEDIATE_CA_YEARS, true)?;
    let relays_ca = issue_ca(dir, CaClass::Relays, limits::INTERMEDIATE_CA_YEARS, true)?;
    let host = issue_leaf(
        dir,
        dir,
        CaClass::Hosts,
        &LeafRequest {
            name: spec.host.clone(),
            org: spec.org.clone(),
            lifetime_hours: spec.host_hours,
        },
    )?;
    let agent = issue_leaf(
        dir,
        dir,
        CaClass::Agents,
        &LeafRequest {
            name: spec.agent.clone(),
            org: spec.org.clone(),
            lifetime_hours: spec.agent_hours,
        },
    )?;
    let relay = issue_leaf(
        dir,
        dir,
        CaClass::Relays,
        &LeafRequest {
            name: spec.relay.clone(),
            org: spec.org.clone(),
            lifetime_hours: spec.host_hours,
        },
    )?;
    Ok(TestPki {
        dir: dir.to_path_buf(),
        root,
        hosts_ca,
        agents_ca,
        relays_ca,
        host,
        agent,
        relay,
    })
}

// ---------------------------------------------------------------------------------------------
// CLI (5.10) — wired by `main.rs` as `wrapd cert <subcommand>`
// ---------------------------------------------------------------------------------------------

/// `wrapd cert …` subcommands (5.10). `main.rs` embeds this as the `Cert` arm and calls
/// [`run`].
#[derive(Debug, Clone, clap::Subcommand)]
pub enum CertCmd {
    /// Create the offline root (P-384, 10 years): <ca-dir>/root.key and root.crt.
    InitRoot {
        /// Deployment name: the root subject is `CN=<name> WRAP Root CA`.
        #[arg(long)]
        name: String,
        /// Directory for CA material.
        #[arg(long, default_value = ".")]
        ca_dir: PathBuf,
        /// Lifetime in years.
        #[arg(long, default_value_t = limits::ROOT_CA_YEARS)]
        years: u32,
        /// Overwrite an existing root key.
        #[arg(long)]
        force: bool,
    },
    /// Issue a class intermediate (P-384, 5 years, pathLen 0) signed by the root.
    IssueCa {
        /// Which intermediate.
        #[arg(long, value_enum)]
        class: CaClass,
        #[arg(long, default_value = ".")]
        ca_dir: PathBuf,
        /// Lifetime in years.
        #[arg(long, default_value_t = limits::INTERMEDIATE_CA_YEARS)]
        years: u32,
        /// Overwrite an existing intermediate key.
        #[arg(long)]
        force: bool,
    },
    /// Issue a host leaf: SAN wrap://host/<name>, serverAuth + clientAuth, P-256, 90 days.
    IssueHost {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = ".")]
        ca_dir: PathBuf,
        /// Output directory for <name>.key and <name>.crt (leaf + Hosts-CA).
        #[arg(long, default_value = ".")]
        out: PathBuf,
        #[arg(long, default_value = DEFAULT_ORG)]
        org: String,
        /// Lifetime in days.
        #[arg(long, default_value_t = limits::HOST_CERT_DAYS)]
        days: u32,
    },
    /// Issue an agent leaf: SAN wrap://agent/<name>, clientAuth, P-256, 7 days (max 30).
    IssueAgent {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = ".")]
        ca_dir: PathBuf,
        /// Output directory for <name>.key and <name>.crt.
        #[arg(long, default_value = ".")]
        out: PathBuf,
        #[arg(long, default_value = DEFAULT_ORG)]
        org: String,
        /// Lifetime in days, 1..=30.
        #[arg(long, default_value_t = limits::AGENT_CERT_DAYS)]
        days: u32,
        /// Also write a PKCS#12 file (via openssl or certutil; see the module documentation).
        #[arg(long)]
        pfx: Option<PathBuf>,
        /// PFX password; read from the WRAP_PFX_PASSWORD environment variable when omitted.
        #[arg(long)]
        password: Option<String>,
    },
    /// Issue a relay leaf: SAN wrap://relay/<name>, serverAuth, P-256, 90 days.
    IssueRelay {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = ".")]
        ca_dir: PathBuf,
        /// Output directory for <name>.key and <name>.crt (leaf + Relays-CA).
        #[arg(long, default_value = ".")]
        out: PathBuf,
        #[arg(long, default_value = DEFAULT_ORG)]
        org: String,
        /// Lifetime in days.
        #[arg(long, default_value_t = limits::HOST_CERT_DAYS)]
        days: u32,
    },
    /// Write <ca-dir>/<class>.crl listing the given serials (plus those already listed).
    Crl {
        #[arg(long, value_enum)]
        class: CaClass,
        #[arg(long, default_value = ".")]
        ca_dir: PathBuf,
        /// Serial numbers (hex) to revoke.
        #[arg(long, num_args = 1.., required = true)]
        revoke: Vec<String>,
        /// Days until nextUpdate.
        #[arg(long, default_value_t = CRL_DEFAULT_VALID_DAYS)]
        valid_days: u32,
    },
}

fn report(what: &str, issued: &Issued) {
    println!("{what}: {}", issued.cert_path.display());
    println!("  key:    {}", issued.key_path.display());
    println!("  serial: {}", issued.serial_hex);
    println!("  fp:     {}", issued.fp);
    if let Some(uri) = &issued.uri {
        println!("  uri:    {uri}");
    }
}

/// Runs one `wrapd cert` subcommand and prints what it wrote (paths, serial, fingerprint, URI).
pub fn run(cmd: CertCmd) -> anyhow::Result<()> {
    match cmd {
        CertCmd::InitRoot {
            name,
            ca_dir,
            years,
            force,
        } => report("root", &init_root(&ca_dir, &name, years, force)?),
        CertCmd::IssueCa {
            class,
            ca_dir,
            years,
            force,
        } => report(&format!("{class} CA"), &issue_ca(&ca_dir, class, years, force)?),
        CertCmd::IssueHost {
            name,
            ca_dir,
            out,
            org,
            days,
        } => {
            let req = LeafRequest {
                name,
                org,
                lifetime_hours: days.saturating_mul(24),
            };
            report("host", &issue_host(&ca_dir, &out, &req)?);
        }
        CertCmd::IssueRelay {
            name,
            ca_dir,
            out,
            org,
            days,
        } => {
            let req = LeafRequest {
                name,
                org,
                lifetime_hours: days.saturating_mul(24),
            };
            report("relay", &issue_relay(&ca_dir, &out, &req)?);
        }
        CertCmd::IssueAgent {
            name,
            ca_dir,
            out,
            org,
            days,
            pfx,
            password,
        } => {
            let req = LeafRequest {
                name,
                org,
                lifetime_hours: days.saturating_mul(24),
            };
            let password = password.or_else(|| std::env::var(PFX_PASSWORD_ENV).ok());
            let (issued, outcome) = issue_agent(&ca_dir, &out, &req, pfx.as_deref(), password.as_deref())?;
            report("agent", &issued);
            match outcome {
                Some(PfxOutcome::Written { path, tool }) => println!("  pfx:    {} (via {tool})", path.display()),
                Some(PfxOutcome::Instructions(text)) => println!("  pfx:    {text}"),
                None => {}
            }
        }
        CertCmd::Crl {
            class,
            ca_dir,
            revoke,
            valid_days,
        } => {
            let path = issue_crl(&ca_dir, class, &revoke, valid_days)?;
            println!("crl: {}", path.display());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::UnixTime;
    use x509_parser::certificate::X509Certificate;
    use x509_parser::prelude::{FromDer, GeneralName};

    fn parse(der: &[u8]) -> X509Certificate<'_> {
        X509Certificate::from_der(der).unwrap().1
    }

    fn ec_point_len(cert: &X509Certificate<'_>) -> usize {
        match cert.public_key().parsed().unwrap() {
            x509_parser::public_key::PublicKey::EC(p) => p.data().len(),
            other => panic!("not an EC key: {other:?}"),
        }
    }

    fn lifetime_secs(cert: &X509Certificate<'_>) -> i64 {
        cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp()
    }

    fn wrap_sans(cert: &X509Certificate<'_>) -> Vec<String> {
        cert.subject_alternative_name()
            .unwrap()
            .map(|ext| {
                ext.value
                    .general_names
                    .iter()
                    .filter_map(|g| match g {
                        GeneralName::URI(u) if u.starts_with("wrap://") => Some((*u).to_owned()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn anchor(der: &[u8]) -> rustls_pki_types::TrustAnchor<'static> {
        let der = CertificateDer::from(der);
        // anchor_from_trusted_cert borrows the DER, so leak-free use needs the owned form.
        webpki::anchor_from_trusted_cert(&der).unwrap().to_owned()
    }

    fn verify_chain(leaf: &[u8], ca: &[u8], usage: webpki::KeyUsage) -> Result<(), webpki::Error> {
        let leaf = CertificateDer::from(leaf);
        let ee = webpki::EndEntityCert::try_from(&leaf).unwrap();
        let anchors = [anchor(ca)];
        ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &[],
            UnixTime::now(),
            usage,
            None,
            None,
        )
        .map(|_| ())
    }

    #[test]
    fn root_and_intermediates_match_5_2() {
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_test_pki(dir.path()).unwrap();

        let root = parse(&pki.root.cert_der);
        assert_eq!(ec_point_len(&root), 97, "P-384");
        assert_eq!(lifetime_secs(&root), 10 * DAYS_PER_YEAR * 86_400);
        let bc = root.basic_constraints().unwrap().unwrap();
        assert!(bc.value.ca);
        assert_eq!(bc.value.path_len_constraint, None);
        let ku = root.key_usage().unwrap().unwrap();
        assert!(ku.value.key_cert_sign() && ku.value.crl_sign());
        assert!(root.extended_key_usage().unwrap().is_none(), "no EKU on CAs");
        assert!(wrap_sans(&root).is_empty());
        assert!(root.subject().to_string().contains("test WRAP Root CA"));
        assert_eq!(root.issuer(), root.subject(), "self-signed");

        for (issued, class) in [
            (&pki.hosts_ca, CaClass::Hosts),
            (&pki.agents_ca, CaClass::Agents),
            (&pki.relays_ca, CaClass::Relays),
        ] {
            let ca = parse(&issued.cert_der);
            assert_eq!(ec_point_len(&ca), 97, "P-384");
            assert_eq!(lifetime_secs(&ca), 5 * DAYS_PER_YEAR * 86_400);
            let bc = ca.basic_constraints().unwrap().unwrap();
            assert!(bc.value.ca);
            assert_eq!(bc.value.path_len_constraint, Some(0), "pathLen 0");
            let ku = ca.key_usage().unwrap().unwrap();
            assert!(ku.value.key_cert_sign() && ku.value.crl_sign());
            assert_eq!(ca.issuer(), root.subject());
            assert!(ca.subject().to_string().contains(class.common_name()));
            assert_eq!(issued.cert_path, dir.path().join(format!("{}.crt", class.file_stem())));
            assert_eq!(issued.fp, wrap_proto::fp_of_der(&issued.cert_der));
            assert_eq!(issued.fp.len(), 64);
        }
        // Distinct serials everywhere.
        let serials = [
            &pki.root, &pki.hosts_ca, &pki.agents_ca, &pki.relays_ca, &pki.host, &pki.agent, &pki.relay,
        ]
        .map(|i| i.serial_hex.clone());
        let mut dedup = serials.to_vec();
        dedup.sort();
        dedup.dedup();
        assert_eq!(dedup.len(), serials.len());
    }

    #[test]
    fn leaves_carry_exactly_the_sans_ekus_and_lifetimes_of_5_2() {
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_test_pki(dir.path()).unwrap();

        let host = parse(&pki.host.cert_der);
        assert_eq!(ec_point_len(&host), 65, "P-256");
        assert_eq!(lifetime_secs(&host), i64::from(limits::HOST_CERT_DAYS) * 86_400);
        assert_eq!(wrap_sans(&host), vec!["wrap://host/build-07".to_owned()]);
        let eku = host.extended_key_usage().unwrap().unwrap();
        assert!(eku.value.server_auth && eku.value.client_auth, "both EKUs (5.2)");
        assert!(host.key_usage().unwrap().unwrap().value.digital_signature());
        assert!(host.basic_constraints().unwrap().is_none_or(|b| !b.value.ca));
        assert_eq!(host.issuer(), parse(&pki.hosts_ca.cert_der).subject());
        assert_eq!(host.subject().to_string(), "CN=build-07, OU=Hosts, O=WRAP");
        assert_eq!(pki.host.uri.as_ref().unwrap().to_string(), "wrap://host/build-07");
        let chain = pem_to_ders(&pki.host.cert_path, &pki.host.chain_pem).unwrap();
        assert_eq!(chain.len(), 2, "leaf followed by Hosts-CA (5.9)");
        assert_eq!(chain[0].as_ref(), pki.host.cert_der.as_slice());
        assert_eq!(chain[1].as_ref(), pki.hosts_ca.cert_der.as_slice());
        assert_eq!(fs::read_to_string(&pki.host.cert_path).unwrap(), pki.host.chain_pem);

        let agent = parse(&pki.agent.cert_der);
        assert_eq!(ec_point_len(&agent), 65);
        assert_eq!(lifetime_secs(&agent), i64::from(limits::AGENT_CERT_DAYS) * 86_400);
        assert_eq!(wrap_sans(&agent), vec!["wrap://agent/ci-07".to_owned()]);
        let eku = agent.extended_key_usage().unwrap().unwrap();
        assert!(eku.value.client_auth && !eku.value.server_auth, "clientAuth only");
        assert_eq!(agent.subject().to_string(), "CN=ci-07, OU=Agents, O=WRAP");
        assert_eq!(pem_to_ders(&pki.agent.cert_path, &pki.agent.chain_pem).unwrap().len(), 1, "leaf only");

        let relay = parse(&pki.relay.cert_der);
        assert_eq!(ec_point_len(&relay), 65, "P-256: the countersigning key (14.7)");
        assert_eq!(lifetime_secs(&relay), i64::from(limits::HOST_CERT_DAYS) * 86_400);
        assert_eq!(wrap_sans(&relay), vec!["wrap://relay/edge-01".to_owned()]);
        let eku = relay.extended_key_usage().unwrap().unwrap();
        assert!(eku.value.server_auth && !eku.value.client_auth, "serverAuth only");
        assert_eq!(pem_to_ders(&pki.relay.cert_path, &pki.relay.chain_pem).unwrap().len(), 2);

        // Key files reload and the PEM key belongs to the certificate.
        let key = KeyPair::from_pem(&pki.host.key_pem).unwrap();
        assert_eq!(key.public_key_der().as_slice(), host.public_key().raw);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&pki.host.key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn chains_verify_against_their_class_ca_only() {
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_test_pki(dir.path()).unwrap();
        assert!(verify_chain(&pki.host.cert_der, &pki.hosts_ca.cert_der, webpki::KeyUsage::client_auth()).is_ok());
        assert!(verify_chain(&pki.host.cert_der, &pki.hosts_ca.cert_der, webpki::KeyUsage::server_auth()).is_ok());
        assert!(verify_chain(&pki.agent.cert_der, &pki.agents_ca.cert_der, webpki::KeyUsage::client_auth()).is_ok());
        assert!(verify_chain(&pki.relay.cert_der, &pki.relays_ca.cert_der, webpki::KeyUsage::server_auth()).is_ok());
        assert!(
            verify_chain(&pki.agent.cert_der, &pki.hosts_ca.cert_der, webpki::KeyUsage::client_auth()).is_err(),
            "an agent leaf never chains to Hosts-CA (5.1)"
        );
        assert!(
            verify_chain(&pki.host.cert_der, &pki.agents_ca.cert_der, webpki::KeyUsage::client_auth()).is_err()
        );
        assert!(
            verify_chain(&pki.agent.cert_der, &pki.agents_ca.cert_der, webpki::KeyUsage::server_auth()).is_err(),
            "agent leaves carry clientAuth only"
        );
        // Issuing from the on-disk CA (load_ca path) produces a leaf that chains the same way.
        let extra = pki.issue_agent("ci-08", 24).unwrap();
        assert!(verify_chain(&extra.cert_der, &pki.agents_ca.cert_der, webpki::KeyUsage::client_auth()).is_ok());
        assert_eq!(parse(&extra.cert_der).issuer(), parse(&pki.agents_ca.cert_der).subject());
    }

    #[test]
    fn agent_lifetime_is_capped_at_30_days_and_names_are_validated() {
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_test_pki(dir.path()).unwrap();
        assert!(matches!(pki.issue_agent("ci-09", 31 * 24), Err(CertError::Invalid(_))));
        assert!(matches!(pki.issue_agent("ci-09", 0), Err(CertError::Invalid(_))));
        let ok = pki.issue_agent("ci-09", 30 * 24).unwrap();
        assert_eq!(lifetime_secs(&parse(&ok.cert_der)), 30 * 86_400);
        assert!(matches!(pki.issue_host("bad name", 24), Err(CertError::Invalid(_))));
        assert!(matches!(pki.issue_host("", 24), Err(CertError::Invalid(_))));
        assert!(matches!(pki.issue_host("x", 0), Err(CertError::Invalid(_))));
        assert!(matches!(
            init_root(dir.path(), "again", 10, false),
            Err(CertError::Exists(_))
        ));
        assert!(matches!(
            issue_ca(dir.path(), CaClass::Hosts, 5, false),
            Err(CertError::Exists(_))
        ));
    }

    #[test]
    fn crl_lists_the_revoked_serial_and_webpki_rejects_it() {
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_test_pki(dir.path()).unwrap();
        let other = pki.issue_agent("ci-10", 24).unwrap();

        let path = pki.revoke(CaClass::Agents, &[pki.agent.serial_hex.clone()]).unwrap();
        assert_eq!(path, dir.path().join("agents.crl"));
        let entries = read_crl_entries(&path).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(hex::encode(&entries[0].serial), pki.agent.serial_hex);

        let pem = fs::read_to_string(&path).unwrap();
        let mut reader = io::BufReader::new(pem.as_bytes());
        let crl_der = rustls_pemfile::crls(&mut reader).next().unwrap().unwrap();
        let (_, parsed) = x509_parser::parse_x509_crl(&crl_der).unwrap();
        assert_eq!(parsed.issuer(), parse(&pki.agents_ca.cert_der).subject());
        assert!(parsed.next_update().is_some());
        assert!(parsed.crl_number().is_some());

        // webpki verifies the CRL signature against Agents-CA and refuses the listed leaf.
        let owned = webpki::OwnedCertRevocationList::from_der(&crl_der).unwrap();
        let crl: webpki::CertRevocationList<'_> = owned.into();
        let crls = [&crl];
        let anchors = [anchor(&pki.agents_ca.cert_der)];
        let check = |leaf: &[u8]| {
            let leaf = CertificateDer::from(leaf);
            let ee = webpki::EndEntityCert::try_from(&leaf).unwrap();
            let revocation = webpki::RevocationOptionsBuilder::new(&crls).unwrap().build();
            ee.verify_for_usage(
                webpki::ALL_VERIFICATION_ALGS,
                &anchors,
                &[],
                UnixTime::now(),
                webpki::KeyUsage::client_auth(),
                Some(revocation),
                None,
            )
            .map(|_| ())
        };
        assert!(matches!(check(&pki.agent.cert_der), Err(webpki::Error::CertRevoked)));
        assert!(check(&other.cert_der).is_ok(), "an unlisted leaf is still accepted");

        // A second run keeps the first entry (merge) and accepts colon-separated hex.
        let colon: String = other
            .serial_hex
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        pki.revoke(CaClass::Agents, &[colon]).unwrap();
        let entries = read_crl_entries(&path).unwrap();
        let mut serials: Vec<String> = entries.iter().map(|e| hex::encode(&e.serial)).collect();
        serials.sort();
        let mut expected = vec![pki.agent.serial_hex.clone(), other.serial_hex.clone()];
        expected.sort();
        assert_eq!(serials, expected);
        assert!(matches!(
            pki.revoke(CaClass::Agents, &["zz".to_owned()]),
            Err(CertError::Invalid(_))
        ));
    }

    #[test]
    fn pfx_export_uses_openssl_when_available_or_prints_instructions() {
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_test_pki(dir.path()).unwrap();
        let pfx = dir.path().join("ci-07.pfx");
        let outcome = export_pfx(&pki.agent.key_path, &pki.agent.cert_path, &pfx, "ci-07", Some("secret"));
        match outcome {
            Ok(PfxOutcome::Written { path, tool }) => {
                assert_eq!(path, pfx);
                let bytes = fs::read(&pfx).unwrap();
                assert_eq!(bytes.first(), Some(&0x30), "PFX is a DER SEQUENCE");
                assert!(bytes.len() > 500);
                println!("pfx written via {tool}");
            }
            Ok(PfxOutcome::Instructions(text)) => {
                assert!(text.contains("openssl pkcs12 -export"));
                assert!(text.contains("certutil"));
            }
            Err(e) => panic!("{e}"),
        }
    }

    #[test]
    fn cli_parses_the_5_10_commands() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(subcommand)]
            cmd: CertCmd,
        }
        let cli = Cli::try_parse_from(["wrapd-cert", "issue-agent", "--name", "ci-07", "--days", "7", "--pfx", "a.pfx"]).unwrap();
        match cli.cmd {
            CertCmd::IssueAgent { name, days, pfx, .. } => {
                assert_eq!(name, "ci-07");
                assert_eq!(days, 7);
                assert_eq!(pfx, Some(PathBuf::from("a.pfx")));
            }
            _ => panic!("wrong command"),
        }
        let cli = Cli::try_parse_from(["wrapd-cert", "crl", "--class", "agents", "--revoke", "0a", "0b"]).unwrap();
        match cli.cmd {
            CertCmd::Crl { class, revoke, valid_days, .. } => {
                assert_eq!(class, CaClass::Agents);
                assert_eq!(revoke, vec!["0a".to_owned(), "0b".to_owned()]);
                assert_eq!(valid_days, CRL_DEFAULT_VALID_DAYS);
            }
            _ => panic!("wrong command"),
        }
        assert!(Cli::try_parse_from(["wrapd-cert", "issue-ca", "--class", "users"]).is_err());
        let cli = Cli::try_parse_from(["wrapd-cert", "init-root", "--name", "corp"]).unwrap();
        match cli.cmd {
            CertCmd::InitRoot { name, years, .. } => {
                assert_eq!(name, "corp");
                assert_eq!(years, limits::ROOT_CA_YEARS);
            }
            _ => panic!("wrong command"),
        }
    }

    /// Runs the whole CLI path end to end in a temporary directory.
    #[test]
    fn cli_run_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let ca_dir = dir.path().to_path_buf();
        run(CertCmd::InitRoot {
            name: "corp".to_owned(),
            ca_dir: ca_dir.clone(),
            years: 10,
            force: false,
        })
        .unwrap();
        for class in [CaClass::Hosts, CaClass::Agents, CaClass::Relays] {
            run(CertCmd::IssueCa {
                class,
                ca_dir: ca_dir.clone(),
                years: 5,
                force: false,
            })
            .unwrap();
        }
        run(CertCmd::IssueHost {
            name: "build-07".to_owned(),
            ca_dir: ca_dir.clone(),
            out: ca_dir.clone(),
            org: "Corp".to_owned(),
            days: 90,
        })
        .unwrap();
        run(CertCmd::IssueRelay {
            name: "edge-01".to_owned(),
            ca_dir: ca_dir.clone(),
            out: ca_dir.clone(),
            org: "Corp".to_owned(),
            days: 90,
        })
        .unwrap();
        run(CertCmd::IssueAgent {
            name: "ci-07".to_owned(),
            ca_dir: ca_dir.clone(),
            out: ca_dir.clone(),
            org: "Corp".to_owned(),
            days: 7,
            pfx: None,
            password: None,
        })
        .unwrap();
        assert!(run(CertCmd::IssueAgent {
            name: "ci-07".to_owned(),
            ca_dir: ca_dir.clone(),
            out: ca_dir.clone(),
            org: "Corp".to_owned(),
            days: 31,
            pfx: None,
            password: None,
        })
        .is_err());
        let host = fs::read_to_string(ca_dir.join("build-07.crt")).unwrap();
        let ders = pem_to_ders(Path::new("build-07.crt"), &host).unwrap();
        assert_eq!(ders.len(), 2);
        let leaf = parse(&ders[0]);
        assert_eq!(leaf.subject().to_string(), "CN=build-07, OU=Hosts, O=Corp");
        let serial = hex::encode(leaf.raw_serial());
        run(CertCmd::Crl {
            class: CaClass::Hosts,
            ca_dir: ca_dir.clone(),
            revoke: vec![serial.clone()],
            valid_days: 7,
        })
        .unwrap();
        let entries = read_crl_entries(&ca_dir.join("hosts.crl")).unwrap();
        assert_eq!(hex::encode(&entries[0].serial), serial);
    }

    /// Regenerates the long-lived fixture PKI the `wrap-relay` integration tests load from
    /// `crates/wrap-relay/tests/fixtures/pki` (that crate has no rcgen dependency). Run with
    /// `cargo test -p wrapd -- --ignored regenerate_relay_fixture_pki`.
    #[test]
    #[ignore]
    fn regenerate_relay_fixture_pki() {
        let out = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("wrap-relay")
            .join("tests")
            .join("fixtures")
            .join("pki");
        let spec = TestPkiSpec {
            host_hours: 24 * DAYS_PER_YEAR as u32 * 4,
            agent_hours: 24 * DAYS_PER_YEAR as u32 * 4,
            ..TestPkiSpec::default()
        };
        // Agent leaves are capped at 30 d by issue_leaf; the fixture bypasses the cap on purpose
        // (test material that must not expire between runs) by issuing through the raw params.
        let pki = generate_fixture_pki(&out, &spec).unwrap();
        pki.issue_host_long("build-08", spec.host_hours).unwrap();
        pki.issue_agent_long("ci-08", spec.agent_hours).unwrap();
        println!("fixture PKI written to {}", out.display());
    }
}

// ---------------------------------------------------------------------------------------------
// Long-lived fixture material (test suites only; bypasses the 30-day agent cap on purpose)
// ---------------------------------------------------------------------------------------------

impl TestPki {
    /// Issues a host leaf without the table-18 lifetime bounds (fixture material).
    pub fn issue_host_long(&self, name: &str, hours: u32) -> Result<Issued, CertError> {
        issue_leaf_unchecked(&self.dir, &self.dir, CaClass::Hosts, name, DEFAULT_ORG, hours)
    }

    /// Issues an agent leaf without the 30-day cap (fixture material; a real verifier with the
    /// 5.5 cap rejects it, which is what the relay tests rely on the relay *not* doing).
    pub fn issue_agent_long(&self, name: &str, hours: u32) -> Result<Issued, CertError> {
        issue_leaf_unchecked(&self.dir, &self.dir, CaClass::Agents, name, DEFAULT_ORG, hours)
    }
}

/// [`generate_test_pki_with`] without the lifetime bounds: for committed fixtures that must not
/// expire between test runs. Never used by the CLI.
pub fn generate_fixture_pki(dir: &Path, spec: &TestPkiSpec) -> Result<TestPki, CertError> {
    fs::create_dir_all(dir).map_err(|e| io_err(dir, e))?;
    let root = init_root(dir, &spec.deployment, limits::ROOT_CA_YEARS, true)?;
    let hosts_ca = issue_ca(dir, CaClass::Hosts, limits::INTERMEDIATE_CA_YEARS, true)?;
    let agents_ca = issue_ca(dir, CaClass::Agents, limits::INTERMEDIATE_CA_YEARS, true)?;
    let relays_ca = issue_ca(dir, CaClass::Relays, limits::INTERMEDIATE_CA_YEARS, true)?;
    let host = issue_leaf_unchecked(dir, dir, CaClass::Hosts, &spec.host, &spec.org, spec.host_hours)?;
    let agent = issue_leaf_unchecked(dir, dir, CaClass::Agents, &spec.agent, &spec.org, spec.agent_hours)?;
    let relay = issue_leaf_unchecked(dir, dir, CaClass::Relays, &spec.relay, &spec.org, spec.host_hours)?;
    Ok(TestPki {
        dir: dir.to_path_buf(),
        root,
        hosts_ca,
        agents_ca,
        relays_ca,
        host,
        agent,
        relay,
    })
}

fn issue_leaf_unchecked(
    ca_dir: &Path,
    out_dir: &Path,
    class: CaClass,
    name: &str,
    org: &str,
    hours: u32,
) -> Result<Issued, CertError> {
    // Same profile as issue_leaf; only the lifetime bound is skipped.
    let uri = WrapUri::new(class.uri_class(), name).map_err(|e| CertError::Invalid(format!("name {name:?}: {e}")))?;
    if hours == 0 {
        return Err(CertError::Invalid("lifetime must be at least 1 h".to_owned()));
    }
    let ca = load_ca(ca_dir, class.file_stem())?;
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::default();
    let (not_before, not_after) = validity(Duration::hours(i64::from(hours)));
    params.not_before = not_before;
    params.not_after = not_after;
    params.serial_number = Some(random_serial());
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    dn.push(DnType::OrganizationalUnitName, class.leaf_ou());
    dn.push(DnType::OrganizationName, org);
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = match class {
        CaClass::Hosts => vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth],
        CaClass::Agents => vec![ExtendedKeyUsagePurpose::ClientAuth],
        CaClass::Relays => vec![ExtendedKeyUsagePurpose::ServerAuth],
    };
    let san = Ia5String::try_from(uri.to_string()).map_err(|e| CertError::Invalid(format!("SAN URI: {e}")))?;
    params.subject_alt_names = vec![SanType::URI(san)];
    params.use_authority_key_identifier_extension = true;
    let cert = params.signed_by(&key, &ca.cert, &ca.key)?;
    let chain_pem = match class {
        CaClass::Hosts | CaClass::Relays => format!("{}{}", cert.pem(), ca.cert_pem),
        CaClass::Agents => cert.pem(),
    };
    let key_path = out_dir.join(format!("{name}.key"));
    let cert_path = out_dir.join(format!("{name}.crt"));
    write_private(&key_path, &key.serialize_pem())?;
    write_file(&cert_path, &chain_pem)?;
    Ok(issued_from(&cert, &key, chain_pem, cert_path, key_path, Some(uri)))
}
