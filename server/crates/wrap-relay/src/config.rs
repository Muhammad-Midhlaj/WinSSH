//! `wrap-relay.toml` (`docs/PROTOCOL.md` 16.14): the model, its defaults (every number from
//! `wrap_proto::limits`, table 18) and the start-time validation. The file is read once at
//! start; an unknown key, a missing required key or a value outside the Min / Max column of
//! table 18 is a startup error (16.14). Relative paths resolve against `relay.data_dir`.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use wrap_proto::limits;

/// Default relay data directory on Linux (16.14).
pub const DEFAULT_DATA_DIR_UNIX: &str = "/var/lib/wrap-relay";
/// Default relay data directory on Windows (16.14).
pub const DEFAULT_DATA_DIR_WINDOWS: &str = r"C:\ProgramData\WRAP-Relay";
/// Name of the configuration file inside the data directory (16.14).
pub const CONFIG_FILE_NAME: &str = "wrap-relay.toml";
/// Subdirectory of `data_dir` holding the audit files (14.7).
pub const AUDIT_SUBDIR: &str = "audit";

/// The platform default of `relay.data_dir` (16.14).
pub fn default_data_dir() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(DEFAULT_DATA_DIR_WINDOWS)
    } else {
        PathBuf::from(DEFAULT_DATA_DIR_UNIX)
    }
}

/// Why a configuration file was refused at start (16.14).
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// The TOML did not parse or carries an unknown key / wrong type.
    #[error("{path}: {message}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// The TOML error, which names the key and line.
        message: String,
    },
    /// A value is outside the Min / Max column of table 18, or two keys contradict.
    #[error("{key}: {reason}")]
    Range {
        /// The offending key, `table.key`.
        key: &'static str,
        /// What is wrong.
        reason: String,
    },
}

/// `tls.min_version` (5.11, 16.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TlsVersion {
    /// TLS 1.2 and 1.3 (the default).
    #[serde(rename = "1.2")]
    #[default]
    V1_2,
    /// TLS 1.3 only.
    #[serde(rename = "1.3")]
    V1_3,
}

/// The `[relay]` table (16.14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelaySection {
    /// Listening socket; port 1..65535 (table 18 "wrap-relay port").
    #[serde(default = "default_bind")]
    pub bind: SocketAddr,
    /// `audit/` and `pki/` live under it (14.7).
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// The pairing ACL file (14.6); absent = every authenticated agent may reach every host.
    #[serde(default)]
    pub pairing_acl: Option<PathBuf>,
    /// How long a `PENDING` pairing waits for both data connections (14.5); 5 000..120 000.
    #[serde(default = "default_pairing_ttl_ms")]
    pub pairing_ttl_ms: u64,
    /// Registration dropped this long after the last control frame (14.5); ≥ 20 000.
    #[serde(default = "default_register_drop_ms")]
    pub register_drop_ms: u64,
    /// Splice torn down after this long without bytes (14.5); ≥ 60 000.
    #[serde(default = "default_relay_idle_ms")]
    pub relay_idle_ms: u64,
}

fn default_bind() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], limits::RELAY_PORT))
}
fn default_pairing_ttl_ms() -> u64 {
    limits::RELAY_PAIRING_TTL_MS
}
fn default_register_drop_ms() -> u64 {
    limits::RELAY_REGISTER_DROP_MS
}
fn default_relay_idle_ms() -> u64 {
    limits::RELAY_IDLE_MS
}

impl Default for RelaySection {
    fn default() -> Self {
        RelaySection {
            bind: default_bind(),
            data_dir: default_data_dir(),
            pairing_acl: None,
            pairing_ttl_ms: default_pairing_ttl_ms(),
            register_drop_ms: default_register_drop_ms(),
            relay_idle_ms: default_relay_idle_ms(),
        }
    }
}

/// The `[tls]` table (16.14, 14.1). `cert`, `key`, `hosts_ca` and `agents_ca` are required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSection {
    /// Leaf followed by Relays-CA; its SAN URI is the relay identity (5.2).
    pub cert: PathBuf,
    /// PKCS#8 PEM, ECDSA P-256: the countersigning key (14.7).
    pub key: PathBuf,
    /// Client-verifier trust anchor for hosts (14.1).
    pub hosts_ca: PathBuf,
    /// Client-verifier trust anchor for agents (14.1).
    pub agents_ca: PathBuf,
    /// CRL issued by Hosts-CA (5.7); fail-closed once set.
    #[serde(default)]
    pub hosts_crl: Option<PathBuf>,
    /// CRL issued by Agents-CA (5.7); fail-closed once set.
    #[serde(default)]
    pub agents_crl: Option<PathBuf>,
    /// TLS floor (5.11).
    #[serde(default)]
    pub min_version: TlsVersion,
    /// Outer handshake timeout (14.6); 1 000..60 000.
    #[serde(default = "default_handshake_timeout_ms")]
    pub handshake_timeout_ms: u64,
}

fn default_handshake_timeout_ms() -> u64 {
    limits::TLS_HANDSHAKE_TIMEOUT_MS
}

/// The `[limits]` table (14.6, 16.14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSection {
    /// `relay_connect` per agent principal per `rate_window_ms`.
    #[serde(default = "default_connect_per_agent")]
    pub connect_per_agent: u32,
    /// `relay_register` per `host_id` per `rate_window_ms`.
    #[serde(default = "default_register_per_host")]
    pub register_per_host: u32,
    /// The rate window.
    #[serde(default = "default_rate_window_ms")]
    pub rate_window_ms: u64,
    /// Pending pairings per host.
    #[serde(default = "default_pending_per_host")]
    pub pending_per_host: u32,
    /// Pending pairings per agent principal.
    #[serde(default = "default_pending_per_agent")]
    pub pending_per_agent: u32,
    /// Spliced sessions per host.
    #[serde(default = "default_spliced_per_host")]
    pub spliced_per_host: u32,
    /// Connections per relay process.
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    /// First-frame deadline after the handshake; 1 000..30 000.
    #[serde(default = "default_first_frame_ms")]
    pub first_frame_ms: u64,
}

fn default_connect_per_agent() -> u32 {
    limits::RELAY_CONNECT_PER_AGENT
}
fn default_register_per_host() -> u32 {
    limits::RELAY_REGISTER_PER_HOST
}
fn default_rate_window_ms() -> u64 {
    limits::RELAY_RATE_WINDOW_MS
}
fn default_pending_per_host() -> u32 {
    limits::RELAY_PENDING_PER_HOST
}
fn default_pending_per_agent() -> u32 {
    limits::RELAY_PENDING_PER_AGENT
}
fn default_spliced_per_host() -> u32 {
    limits::RELAY_SPLICED_PER_HOST
}
fn default_max_connections() -> u32 {
    limits::RELAY_MAX_CONNECTIONS
}
fn default_first_frame_ms() -> u64 {
    limits::RELAY_FIRST_FRAME_MS
}

impl Default for LimitsSection {
    fn default() -> Self {
        LimitsSection {
            connect_per_agent: default_connect_per_agent(),
            register_per_host: default_register_per_host(),
            rate_window_ms: default_rate_window_ms(),
            pending_per_host: default_pending_per_host(),
            pending_per_agent: default_pending_per_agent(),
            spliced_per_host: default_spliced_per_host(),
            max_connections: default_max_connections(),
            first_frame_ms: default_first_frame_ms(),
        }
    }
}

/// The `[audit]` table (16.14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSection {
    /// Rotation size; ≥ 16 MiB (table 18 "audit rotation size").
    #[serde(default = "default_rotate_bytes")]
    pub rotate_bytes: u64,
    /// Retention days, read by the deployment's retention job; ≥ 1.
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
}

fn default_rotate_bytes() -> u64 {
    limits::AUDIT_ROTATE_BYTES
}
fn default_retention_days() -> u32 {
    limits::AUDIT_RETENTION_DAYS
}

impl Default for AuditSection {
    fn default() -> Self {
        AuditSection {
            rotate_bytes: default_rotate_bytes(),
            retention_days: default_retention_days(),
        }
    }
}

/// The whole `wrap-relay.toml` (16.14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// `[relay]`.
    #[serde(default)]
    pub relay: RelaySection,
    /// `[tls]` (required).
    pub tls: TlsSection,
    /// `[limits]`.
    #[serde(default)]
    pub limits: LimitsSection,
    /// `[audit]`.
    #[serde(default)]
    pub audit: AuditSection,
}

/// Smallest `pairing_ttl_ms` (table 18 "relay `pairing_ttl_ms`").
pub const PAIRING_TTL_MIN_MS: u64 = 5_000;
/// Largest `pairing_ttl_ms` (table 18).
pub const PAIRING_TTL_MAX_MS: u64 = 120_000;
/// Smallest `register_drop_ms` (table 18 "relay register drop after last frame").
pub const REGISTER_DROP_MIN_MS: u64 = 20_000;
/// Smallest `relay_idle_ms` (table 18 "relay `relay_idle_ms`").
pub const RELAY_IDLE_MIN_MS: u64 = 60_000;
/// Smallest `handshake_timeout_ms` (table 18 "TLS handshake timeout").
pub const HANDSHAKE_TIMEOUT_MIN_MS: u64 = 1_000;
/// Largest `handshake_timeout_ms` (table 18).
pub const HANDSHAKE_TIMEOUT_MAX_MS: u64 = 60_000;
/// Smallest `first_frame_ms` (table 18 "relay first-frame deadline after handshake").
pub const FIRST_FRAME_MIN_MS: u64 = 1_000;
/// Largest `first_frame_ms` (table 18).
pub const FIRST_FRAME_MAX_MS: u64 = 30_000;
/// Smallest `audit.rotate_bytes` (table 18 "audit rotation size": 16 MiB).
pub const ROTATE_BYTES_MIN: u64 = 16 * 1024 * 1024;

impl Config {
    /// Reads and validates a configuration file (16.14): `deny_unknown_fields`, required keys,
    /// table-18 ranges, relative paths resolved against `relay.data_dir` (a relative `data_dir`
    /// itself resolves against the file's directory).
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = fs::read_to_string(path).map_err(|e| ConfigError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        let base = path.parent().map(Path::to_path_buf).unwrap_or_default();
        Config::parse(&text, path, &base)
    }

    /// Parses `text` as [`Config::load`] does; `path` names the file in errors and `base` is
    /// the directory a relative `relay.data_dir` resolves against.
    pub fn parse(text: &str, path: &Path, base: &Path) -> Result<Config, ConfigError> {
        let mut cfg: Config = toml::from_str(text).map_err(|e| ConfigError::Parse {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        if cfg.relay.data_dir.is_relative() {
            cfg.relay.data_dir = base.join(&cfg.relay.data_dir);
        }
        cfg.resolve_paths();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Makes every path absolute against `relay.data_dir` (16.14).
    pub fn resolve_paths(&mut self) {
        let base = self.relay.data_dir.clone();
        let resolve = |p: &mut PathBuf| {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        };
        resolve(&mut self.tls.cert);
        resolve(&mut self.tls.key);
        resolve(&mut self.tls.hosts_ca);
        resolve(&mut self.tls.agents_ca);
        if let Some(p) = self.tls.hosts_crl.as_mut() {
            resolve(p);
        }
        if let Some(p) = self.tls.agents_crl.as_mut() {
            resolve(p);
        }
        if let Some(p) = self.relay.pairing_acl.as_mut() {
            resolve(p);
        }
    }

    /// The table-18 range checks (a startup error when violated, 16.14).
    pub fn validate(&self) -> Result<(), ConfigError> {
        fn range(
            key: &'static str,
            value: u64,
            min: u64,
            max: Option<u64>,
        ) -> Result<(), ConfigError> {
            let ok_max = max.is_none_or(|m| value <= m);
            if value < min || !ok_max {
                let bound = match max {
                    Some(m) => format!("{min}..={m}"),
                    None => format!(">= {min}"),
                };
                return Err(ConfigError::Range {
                    key,
                    reason: format!("{value} is outside {bound} (table 18)"),
                });
            }
            Ok(())
        }
        if self.relay.bind.port() == 0 {
            return Err(ConfigError::Range {
                key: "relay.bind",
                reason: "port must be 1..65535 (table 18)".to_owned(),
            });
        }
        range(
            "relay.pairing_ttl_ms",
            self.relay.pairing_ttl_ms,
            PAIRING_TTL_MIN_MS,
            Some(PAIRING_TTL_MAX_MS),
        )?;
        range(
            "relay.register_drop_ms",
            self.relay.register_drop_ms,
            REGISTER_DROP_MIN_MS,
            None,
        )?;
        range(
            "relay.relay_idle_ms",
            self.relay.relay_idle_ms,
            RELAY_IDLE_MIN_MS,
            None,
        )?;
        range(
            "tls.handshake_timeout_ms",
            self.tls.handshake_timeout_ms,
            HANDSHAKE_TIMEOUT_MIN_MS,
            Some(HANDSHAKE_TIMEOUT_MAX_MS),
        )?;
        range(
            "limits.connect_per_agent",
            u64::from(self.limits.connect_per_agent),
            1,
            None,
        )?;
        range(
            "limits.register_per_host",
            u64::from(self.limits.register_per_host),
            1,
            None,
        )?;
        range(
            "limits.rate_window_ms",
            self.limits.rate_window_ms,
            1_000,
            None,
        )?;
        range(
            "limits.pending_per_host",
            u64::from(self.limits.pending_per_host),
            1,
            None,
        )?;
        range(
            "limits.pending_per_agent",
            u64::from(self.limits.pending_per_agent),
            1,
            None,
        )?;
        range(
            "limits.spliced_per_host",
            u64::from(self.limits.spliced_per_host),
            1,
            None,
        )?;
        range(
            "limits.max_connections",
            u64::from(self.limits.max_connections),
            1,
            None,
        )?;
        range(
            "limits.first_frame_ms",
            self.limits.first_frame_ms,
            FIRST_FRAME_MIN_MS,
            Some(FIRST_FRAME_MAX_MS),
        )?;
        range(
            "audit.rotate_bytes",
            self.audit.rotate_bytes,
            ROTATE_BYTES_MIN,
            None,
        )?;
        range(
            "audit.retention_days",
            u64::from(self.audit.retention_days),
            1,
            None,
        )?;
        Ok(())
    }

    /// The audit directory: `<data_dir>/audit` (14.7).
    pub fn audit_dir(&self) -> PathBuf {
        self.relay.data_dir.join(AUDIT_SUBDIR)
    }

    /// The 16.14 template, every key at its default (used by the test harness and `--example`).
    pub fn example() -> String {
        format!(
            r#"[relay]
bind             = "0.0.0.0:{port}"
data_dir         = "{data_dir}"    # audit/ and pki/ live under it (14.7)
# pairing_acl    = "pairing-acl.toml"       # 14.6; absent = every authenticated agent may reach every host
pairing_ttl_ms   = {pairing_ttl}                    # 14.5
register_drop_ms = {register_drop}                    # 14.5: registration dropped this long after the last control frame
relay_idle_ms    = {relay_idle}                  # 14.5: splice torn down after this long without bytes

[tls]
cert                 = "pki/relay.crt"      # leaf followed by Relays-CA; its SAN URI is the relay identity
key                  = "pki/relay.key"      # PKCS#8 PEM, ECDSA P-256 (the countersigning key, 14.7)
hosts_ca             = "pki/hosts-ca.crt"   # client-verifier trust anchors (14.1)
agents_ca            = "pki/agents-ca.crt"
# hosts_crl          = "pki/hosts.crl"      # 5.7; each fail-closed once set
# agents_crl         = "pki/agents.crl"
min_version          = "1.2"
handshake_timeout_ms = {handshake}

[limits]                                    # 14.6
connect_per_agent = {connect_per_agent}                      # relay_connect per agent principal per rate_window_ms
register_per_host = {register_per_host}                       # relay_register per host_id per rate_window_ms
rate_window_ms    = {rate_window}
pending_per_host  = {pending_per_host}
pending_per_agent = {pending_per_agent}
spliced_per_host  = {spliced_per_host}
max_connections   = {max_connections}
first_frame_ms    = {first_frame}

[audit]
rotate_bytes   = {rotate_bytes}
retention_days = {retention_days}
"#,
            port = limits::RELAY_PORT,
            data_dir = DEFAULT_DATA_DIR_UNIX,
            pairing_ttl = limits::RELAY_PAIRING_TTL_MS,
            register_drop = limits::RELAY_REGISTER_DROP_MS,
            relay_idle = limits::RELAY_IDLE_MS,
            handshake = limits::TLS_HANDSHAKE_TIMEOUT_MS,
            connect_per_agent = limits::RELAY_CONNECT_PER_AGENT,
            register_per_host = limits::RELAY_REGISTER_PER_HOST,
            rate_window = limits::RELAY_RATE_WINDOW_MS,
            pending_per_host = limits::RELAY_PENDING_PER_HOST,
            pending_per_agent = limits::RELAY_PENDING_PER_AGENT,
            spliced_per_host = limits::RELAY_SPLICED_PER_HOST,
            max_connections = limits::RELAY_MAX_CONNECTIONS,
            first_frame = limits::RELAY_FIRST_FRAME_MS,
            rotate_bytes = limits::AUDIT_ROTATE_BYTES,
            retention_days = limits::AUDIT_RETENTION_DAYS,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
[tls]
cert = "pki/relay.crt"
key = "pki/relay.key"
hosts_ca = "pki/hosts-ca.crt"
agents_ca = "pki/agents-ca.crt"
"#;

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::parse(text, Path::new("/etc/wrap-relay.toml"), Path::new("/etc"))
    }

    #[test]
    fn example_parses_at_defaults() {
        let cfg = parse(&Config::example()).unwrap();
        assert_eq!(cfg.relay.bind.port(), limits::RELAY_PORT);
        assert_eq!(cfg.relay.pairing_ttl_ms, limits::RELAY_PAIRING_TTL_MS);
        assert_eq!(cfg.relay.register_drop_ms, limits::RELAY_REGISTER_DROP_MS);
        assert_eq!(cfg.relay.relay_idle_ms, limits::RELAY_IDLE_MS);
        assert_eq!(cfg.tls.min_version, TlsVersion::V1_2);
        assert_eq!(
            cfg.tls.handshake_timeout_ms,
            limits::TLS_HANDSHAKE_TIMEOUT_MS
        );
        assert_eq!(cfg.limits, LimitsSection::default());
        assert_eq!(cfg.audit, AuditSection::default());
        assert_eq!(cfg.relay.data_dir, PathBuf::from(DEFAULT_DATA_DIR_UNIX));
        assert_eq!(
            cfg.tls.cert,
            PathBuf::from(DEFAULT_DATA_DIR_UNIX).join("pki/relay.crt")
        );
        assert!(cfg.relay.pairing_acl.is_none());
        assert!(cfg.tls.hosts_crl.is_none() && cfg.tls.agents_crl.is_none());
        assert_eq!(
            cfg.audit_dir(),
            PathBuf::from(DEFAULT_DATA_DIR_UNIX).join("audit")
        );
    }

    #[test]
    fn minimal_file_gets_every_default_and_resolves_relative_paths() {
        let cfg = parse(MINIMAL).unwrap();
        assert_eq!(cfg.relay, RelaySection::default());
        assert_eq!(
            cfg.tls.hosts_ca,
            default_data_dir().join("pki/hosts-ca.crt")
        );
        // A relative data_dir resolves against the file's directory.
        let cfg = parse(&format!("[relay]\ndata_dir = \"state\"\n{MINIMAL}")).unwrap();
        assert_eq!(cfg.relay.data_dir, PathBuf::from("/etc/state"));
        assert_eq!(cfg.tls.key, PathBuf::from("/etc/state/pki/relay.key"));
    }

    #[test]
    fn unknown_keys_and_missing_required_keys_are_startup_errors() {
        let err = parse(&format!("{MINIMAL}\n[relay]\nbogus = 1\n")).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }), "{err}");
        assert!(err.to_string().contains("bogus"));
        let err = parse("[relay]\nbind = \"0.0.0.0:9728\"\n").unwrap_err();
        assert!(err.to_string().contains("tls"));
        let err = parse("[tls]\ncert = \"a\"\nkey = \"b\"\nhosts_ca = \"c\"\n").unwrap_err();
        assert!(err.to_string().contains("agents_ca"));
        let err = parse(&format!("{MINIMAL}\n[tls]\nmin_version = \"1.1\"\n")).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
        // A duplicate table is a parse error too.
        assert!(parse(&format!("{MINIMAL}\n[tls]\ncert = \"x\"\n")).is_err());
    }

    #[test]
    fn table_18_ranges_are_enforced() {
        let cases: [(&str, &str); 9] = [
            ("[relay]\npairing_ttl_ms = 4999\n", "relay.pairing_ttl_ms"),
            ("[relay]\npairing_ttl_ms = 120001\n", "relay.pairing_ttl_ms"),
            (
                "[relay]\nregister_drop_ms = 19999\n",
                "relay.register_drop_ms",
            ),
            ("[relay]\nrelay_idle_ms = 59999\n", "relay.relay_idle_ms"),
            ("[relay]\nbind = \"0.0.0.0:0\"\n", "relay.bind"),
            ("[limits]\nfirst_frame_ms = 999\n", "limits.first_frame_ms"),
            (
                "[limits]\nfirst_frame_ms = 30001\n",
                "limits.first_frame_ms",
            ),
            ("[audit]\nrotate_bytes = 16777215\n", "audit.rotate_bytes"),
            ("[limits]\nmax_connections = 0\n", "limits.max_connections"),
        ];
        for (extra, key) in cases {
            let err = parse(&format!("{extra}{MINIMAL}")).unwrap_err();
            match err {
                ConfigError::Range { key: k, .. } => assert_eq!(k, key),
                other => panic!("{extra}: expected a range error, got {other}"),
            }
        }
        let handshake = parse(&format!("{MINIMAL}\nhandshake_timeout_ms = 999\n")).unwrap_err();
        assert!(matches!(
            handshake,
            ConfigError::Range {
                key: "tls.handshake_timeout_ms",
                ..
            }
        ));
        let ok = parse(&format!("[relay]\npairing_ttl_ms = 5000\nregister_drop_ms = 20000\nrelay_idle_ms = 60000\n{MINIMAL}\nhandshake_timeout_ms = 60000\n")).unwrap();
        assert_eq!(ok.relay.pairing_ttl_ms, 5000);
    }

    #[test]
    fn tls_1_3_floor_and_crls_round_trip() {
        // An absolute path on the platform the test runs on (a Unix-style path is relative on Windows).
        let abs = if cfg!(windows) {
            r"C:\abs\agents.crl"
        } else {
            "/abs/agents.crl"
        };
        let cfg = parse(&format!(
            "{MINIMAL}\nhosts_crl = \"pki/hosts.crl\"\nagents_crl = '{abs}'\nmin_version = \"1.3\"\n[relay]\npairing_acl = \"acl.toml\"\n"
        ))
        .unwrap();
        assert_eq!(cfg.tls.min_version, TlsVersion::V1_3);
        assert_eq!(
            cfg.tls.hosts_crl,
            Some(default_data_dir().join("pki/hosts.crl"))
        );
        assert_eq!(cfg.tls.agents_crl, Some(PathBuf::from(abs)));
        assert_eq!(
            cfg.relay.pairing_acl,
            Some(default_data_dir().join("acl.toml"))
        );
        // Serialising and re-parsing yields the same config.
        let text = toml::to_string(&cfg).unwrap();
        let again: Config = toml::from_str(&text).unwrap();
        assert_eq!(again, cfg);
    }

    #[test]
    fn load_reads_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONFIG_FILE_NAME);
        fs::write(&path, format!("[relay]\ndata_dir = \".\"\n{MINIMAL}")).unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.relay.data_dir, dir.path().join("."));
        assert!(matches!(
            Config::load(&dir.path().join("missing.toml")),
            Err(ConfigError::Io { .. })
        ));
    }
}
