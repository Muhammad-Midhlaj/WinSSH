//! The pairing ACL (`docs/PROTOCOL.md` 14.6): a TOML file mapping agent URI globs to host URI
//! globs, evaluated in file order, first match wins, `default = "allow"` unless set to `"deny"`.
//! Globs use the syntax of 13.3: `*` matches any run of characters other than `/`, `?` exactly
//! one character other than `/`; everything else is literal. The file is hot-reloaded like the
//! host policy (parse error → last-known-good, 14.6); [`AclState`] holds the live copy.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use arc_swap::ArcSwap;
use serde::Deserialize;
use wrap_proto::uri::WrapUri;

/// Why an ACL file was refused.
#[derive(Debug, thiserror::Error)]
pub enum AclError {
    /// The file could not be read.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// The TOML did not parse or carries an unknown key.
    #[error("{path}: {message}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// The TOML error.
        message: String,
    },
}

/// `default = "allow" | "deny"` (14.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AclDefault {
    /// A `relay_connect` matching no rule is allowed (the default when omitted).
    #[default]
    Allow,
    /// A `relay_connect` matching no rule is denied.
    Deny,
}

/// One `[[pair]]` rule (14.6).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairRule {
    /// Glob on the agent URI.
    pub agent: String,
    /// Glob on the host URI.
    pub host: String,
    /// `true` (default) allows, `false` is an explicit deny that stops evaluation.
    #[serde(default = "default_true")]
    pub allow: bool,
}

fn default_true() -> bool {
    true
}

/// The parsed ACL file (14.6).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Acl {
    /// What a `relay_connect` that matches no rule gets.
    #[serde(default)]
    pub default: AclDefault,
    /// The rules, in file order.
    #[serde(default, rename = "pair")]
    pub pairs: Vec<PairRule>,
}

impl Acl {
    /// The ACL in force when `relay.pairing_acl` is absent: every authenticated agent may reach
    /// every registered host (14.6).
    pub fn allow_all() -> Self {
        Acl::default()
    }

    /// Parses the TOML text of an ACL file.
    pub fn parse(text: &str, path: &Path) -> Result<Acl, AclError> {
        toml::from_str(text).map_err(|e| AclError::Parse {
            path: path.to_path_buf(),
            message: e.to_string(),
        })
    }

    /// Reads and parses an ACL file.
    pub fn load(path: &Path) -> Result<Acl, AclError> {
        let text = fs::read_to_string(path).map_err(|e| AclError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        Acl::parse(&text, path)
    }

    /// Whether `agent` may pair with `host` (14.6): first matching rule wins; no match →
    /// `default`.
    pub fn allows(&self, agent: &WrapUri, host: &WrapUri) -> bool {
        let agent = agent.to_string();
        let host = host.to_string();
        for rule in &self.pairs {
            if glob_match(&rule.agent, &agent) && glob_match(&rule.host, &host) {
                return rule.allow;
            }
        }
        self.default == AclDefault::Allow
    }
}

/// The glob matcher of 13.3: `*` any run of non-`/` characters (possibly empty), `?` one
/// non-`/` character, everything else literal. Case-sensitive, like URI comparison (5.3).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    // Classic two-pointer wildcard matching with backtracking to the last `*`, restricted so
    // that `*` and `?` never consume `/`.
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None; // (pattern index after *, text index at *)
    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] && p[pi] != '*' || p[pi] == '?' && t[ti] != '/') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi + 1, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            if t[st] == '/' {
                // `*` cannot swallow a `/`.
                return false;
            }
            pi = sp;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// The live ACL: an [`ArcSwap`] swapped on reload, keeping the last-known-good on a parse error
/// (14.6, 13.8).
#[derive(Debug)]
pub struct AclState {
    path: Option<PathBuf>,
    current: ArcSwap<Acl>,
    last_modified: parking_lot::Mutex<Option<SystemTime>>,
}

impl AclState {
    /// Loads the ACL named in the configuration, or the allow-all ACL when there is none. A
    /// file that fails to load at start is a startup error (the host's never-valid rule applies
    /// to a hot reload, not to the first load).
    pub fn open(path: Option<&Path>) -> Result<Arc<AclState>, AclError> {
        let (acl, modified) = match path {
            Some(p) => {
                let acl = Acl::load(p)?;
                let modified = fs::metadata(p).and_then(|m| m.modified()).ok();
                (acl, modified)
            }
            None => (Acl::allow_all(), None),
        };
        Ok(Arc::new(AclState {
            path: path.map(Path::to_path_buf),
            current: ArcSwap::from_pointee(acl),
            last_modified: parking_lot::Mutex::new(modified),
        }))
    }

    /// An in-memory ACL (tests).
    pub fn fixed(acl: Acl) -> Arc<AclState> {
        Arc::new(AclState {
            path: None,
            current: ArcSwap::from_pointee(acl),
            last_modified: parking_lot::Mutex::new(None),
        })
    }

    /// The ACL in force.
    pub fn current(&self) -> Arc<Acl> {
        self.current.load_full()
    }

    /// Whether `agent` may pair with `host` under the ACL in force (14.6).
    pub fn allows(&self, agent: &WrapUri, host: &WrapUri) -> bool {
        self.current.load().allows(agent, host)
    }

    /// Re-reads the file when its modification time changed. A parse error keeps the previous
    /// ACL in force and is returned so the caller can alert (14.6); `Ok(true)` means a new ACL
    /// was swapped in.
    pub fn reload_if_changed(&self) -> Result<bool, AclError> {
        let Some(path) = self.path.as_deref() else {
            return Ok(false);
        };
        let modified = fs::metadata(path).and_then(|m| m.modified()).ok();
        {
            let last = self.last_modified.lock();
            if modified.is_some() && *last == modified {
                return Ok(false);
            }
        }
        let acl = Acl::load(path)?;
        self.current.store(Arc::new(acl));
        *self.last_modified.lock() = modified;
        Ok(true)
    }

    /// The file this state watches, if any.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(s: &str) -> WrapUri {
        s.parse().unwrap()
    }

    #[test]
    fn glob_semantics_of_13_3() {
        assert!(glob_match("wrap://agent/ci-*", "wrap://agent/ci-07"));
        assert!(glob_match("wrap://agent/ci-*", "wrap://agent/ci-"));
        assert!(!glob_match("wrap://agent/ci-*", "wrap://agent/cj-07"));
        assert!(glob_match("wrap://agent/ci-??", "wrap://agent/ci-07"));
        assert!(!glob_match("wrap://agent/ci-??", "wrap://agent/ci-7"));
        assert!(
            !glob_match("wrap://*", "wrap://agent/ci-07"),
            "* never crosses /"
        );
        assert!(glob_match("wrap://*/ci-07", "wrap://agent/ci-07"));
        assert!(glob_match("*", "abc"));
        assert!(!glob_match("*", "a/b"));
        assert!(glob_match("a*b*c", "aXXbYYc"));
        assert!(!glob_match("a*b*c", "aXXbYY"));
        assert!(glob_match("wrap://host/build-07", "wrap://host/build-07"));
        assert!(
            !glob_match("wrap://host/build-07", "wrap://host/Build-07"),
            "case-sensitive"
        );
        assert!(glob_match("", ""));
        assert!(!glob_match("", "a"));
        assert!(glob_match("**", "abc"));
    }

    #[test]
    fn acl_of_14_6_first_match_wins_and_default_applies() {
        let acl = Acl::parse(
            r#"
default = "deny"

[[pair]]
agent = "wrap://agent/ci-*"
host  = "wrap://host/build-*"

[[pair]]
agent = "wrap://agent/deploy-01"
host  = "wrap://host/prod-*"
allow = false

[[pair]]
agent = "wrap://agent/deploy-*"
host  = "wrap://host/prod-*"
"#,
            Path::new("acl.toml"),
        )
        .unwrap();
        assert_eq!(acl.default, AclDefault::Deny);
        assert!(acl.allows(&uri("wrap://agent/ci-07"), &uri("wrap://host/build-07")));
        assert!(
            !acl.allows(&uri("wrap://agent/ci-07"), &uri("wrap://host/prod-01")),
            "no rule, default deny"
        );
        assert!(
            !acl.allows(&uri("wrap://agent/deploy-01"), &uri("wrap://host/prod-01")),
            "explicit deny stops evaluation"
        );
        assert!(acl.allows(&uri("wrap://agent/deploy-02"), &uri("wrap://host/prod-01")));

        let allow_all = Acl::allow_all();
        assert!(allow_all.allows(&uri("wrap://agent/x"), &uri("wrap://host/y")));
        let default_allow = Acl::parse(
            "[[pair]]\nagent = \"wrap://agent/a\"\nhost = \"wrap://host/b\"\nallow = false\n",
            Path::new("x"),
        )
        .unwrap();
        assert!(!default_allow.allows(&uri("wrap://agent/a"), &uri("wrap://host/b")));
        assert!(default_allow.allows(&uri("wrap://agent/a"), &uri("wrap://host/c")));
        assert!(Acl::parse("default = \"maybe\"", Path::new("x")).is_err());
        assert!(Acl::parse(
            "[[pair]]\nagent = \"a\"\nhost = \"b\"\nextra = 1\n",
            Path::new("x")
        )
        .is_err());
    }

    #[test]
    fn state_reloads_on_change_and_keeps_last_known_good() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("acl.toml");
        fs::write(&path, "default = \"deny\"\n").unwrap();
        let state = AclState::open(Some(&path)).unwrap();
        assert!(!state.allows(&uri("wrap://agent/a"), &uri("wrap://host/b")));
        assert!(!state.reload_if_changed().unwrap(), "unchanged");

        // Make sure the mtime differs even on coarse file systems.
        let later = SystemTime::now() + std::time::Duration::from_secs(5);
        fs::write(&path, "default = \"allow\"\n").unwrap();
        let f = fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(later).unwrap();
        assert!(state.reload_if_changed().unwrap());
        assert!(state.allows(&uri("wrap://agent/a"), &uri("wrap://host/b")));

        fs::write(&path, "default = \"garbage\"\n").unwrap();
        let f = fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.set_modified(later + std::time::Duration::from_secs(5))
            .unwrap();
        assert!(state.reload_if_changed().is_err());
        assert!(
            state.allows(&uri("wrap://agent/a"), &uri("wrap://host/b")),
            "last-known-good stays"
        );

        assert!(
            AclState::open(Some(&dir.path().join("missing.toml"))).is_err(),
            "startup error"
        );
        let none = AclState::open(None).unwrap();
        assert!(none.allows(&uri("wrap://agent/a"), &uri("wrap://host/b")));
        assert!(!none.reload_if_changed().unwrap());
    }
}
