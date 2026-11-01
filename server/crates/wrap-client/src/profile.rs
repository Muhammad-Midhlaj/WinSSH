//! The connection profile shared with the setup wizard: `%LOCALAPPDATA%\WRAP\connection.json`
//! as `client/setup/src/ConnectionProfile.cs` writes it (UTF-8 with a BOM, camelCase keys:
//! `version`, `mode` `direct`|`relay`, `address`, `port`, `hostName`, `relayAddress`,
//! `relayPort`, `relayName`, `certificateThumbprint`, `agentUri`, `trustDir`). wrap-client adds
//! `certificateFile` and `keyFile` for a PEM credential; the wizard ignores keys it does not
//! know. No secret is ever stored in it.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::error::{Result, WrapError};

/// A connection profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// `true` for `mode: "relay"`, `false` for `direct` (listen mode).
    pub relay: bool,
    /// The host address (direct).
    pub address: String,
    /// The host port (direct), default 9727.
    pub port: u16,
    /// The host's `<name>` (`wrap://host/<name>`).
    pub host_name: String,
    /// The relay address.
    pub relay_address: String,
    /// The relay port, default 9728.
    pub relay_port: u16,
    /// The relay's `<name>`.
    pub relay_name: String,
    /// SHA-1 thumbprint of the agent certificate in `Cert:\CurrentUser\My`.
    pub certificate_thumbprint: String,
    /// `wrap://agent/<name>`.
    pub agent_uri: String,
    /// The trust directory (17.6).
    pub trust_dir: String,
    /// wrap-client extension: a PEM certificate file.
    pub certificate_file: String,
    /// wrap-client extension: a PKCS#8 key PEM file.
    pub key_file: String,
}

impl Default for Profile {
    fn default() -> Self {
        Profile {
            relay: false,
            address: String::new(),
            port: 9727,
            host_name: String::new(),
            relay_address: String::new(),
            relay_port: 9728,
            relay_name: String::new(),
            certificate_thumbprint: String::new(),
            agent_uri: String::new(),
            trust_dir: String::new(),
            certificate_file: String::new(),
            key_file: String::new(),
        }
    }
}

/// `%LOCALAPPDATA%\WRAP\connection.json`.
pub fn default_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("WRAP").join("connection.json"))
}

fn s(m: &Map<String, Value>, k: &str) -> String {
    m.get(k)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn port(m: &Map<String, Value>, k: &str, default: u16) -> u16 {
    m.get(k)
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p > 0)
        .unwrap_or(default)
}

impl Profile {
    /// Parses the JSON text of a profile (a BOM is tolerated).
    pub fn parse(text: &str) -> Result<Profile> {
        let v: Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .map_err(|e| WrapError::usage(format!("wrap: the connection file is not JSON: {e}")))?;
        let m = v
            .as_object()
            .ok_or_else(|| WrapError::usage("wrap: the connection file is not a JSON object"))?;
        Ok(Profile {
            relay: s(m, "mode") == "relay",
            address: s(m, "address"),
            port: port(m, "port", 9727),
            host_name: s(m, "hostName"),
            relay_address: s(m, "relayAddress"),
            relay_port: port(m, "relayPort", 9728),
            relay_name: s(m, "relayName"),
            certificate_thumbprint: s(m, "certificateThumbprint"),
            agent_uri: s(m, "agentUri"),
            trust_dir: s(m, "trustDir"),
            certificate_file: s(m, "certificateFile"),
            key_file: s(m, "keyFile"),
        })
    }

    /// Reads a profile file.
    pub fn load(path: &Path) -> Result<Profile> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            WrapError::usage(format!(
                "wrap: cannot read the connection file {}: {e}",
                path.display()
            ))
        })?;
        Profile::parse(&text)
    }

    /// The JSON the wizard writes (same keys, indented), plus the wrap-client extensions when set.
    pub fn to_json(&self) -> String {
        let mut m = Map::new();
        m.insert("version".into(), Value::from(1));
        m.insert(
            "mode".into(),
            Value::from(if self.relay { "relay" } else { "direct" }),
        );
        m.insert("address".into(), Value::from(self.address.clone()));
        m.insert("port".into(), Value::from(self.port));
        m.insert("hostName".into(), Value::from(self.host_name.clone()));
        m.insert(
            "relayAddress".into(),
            Value::from(self.relay_address.clone()),
        );
        m.insert("relayPort".into(), Value::from(self.relay_port));
        m.insert("relayName".into(), Value::from(self.relay_name.clone()));
        m.insert(
            "certificateThumbprint".into(),
            Value::from(self.certificate_thumbprint.clone()),
        );
        m.insert("agentUri".into(), Value::from(self.agent_uri.clone()));
        m.insert("trustDir".into(), Value::from(self.trust_dir.clone()));
        if !self.certificate_file.is_empty() {
            m.insert(
                "certificateFile".into(),
                Value::from(self.certificate_file.clone()),
            );
            m.insert("keyFile".into(), Value::from(self.key_file.clone()));
        }
        serde_json::to_string_pretty(&Value::Object(m)).expect("profile serialises")
    }

    /// Writes the profile as the wizard does: UTF-8 with a BOM, through a temporary file and a
    /// rename.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| {
                WrapError::usage(format!("wrap: cannot create {}: {e}", dir.display()))
            })?;
        }
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(self.to_json().as_bytes());
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, &bytes)
            .and_then(|()| std::fs::rename(&tmp, path))
            .map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                WrapError::usage(format!(
                    "wrap: cannot write the connection file {}: {e}",
                    path.display()
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_wizard_format() {
        let text = "\u{feff}{\n  \"version\": 1,\n  \"mode\": \"relay\",\n  \"address\": \"\",\n  \"port\": 9727,\n  \"hostName\": \"build-07\",\n  \"relayAddress\": \"relay.example\",\n  \"relayPort\": 9728,\n  \"relayName\": \"edge-01\",\n  \"certificateThumbprint\": \"ABCDEF\",\n  \"agentUri\": \"wrap://agent/ci-07\",\n  \"trustDir\": \"C:\\\\trust\"\n}";
        let p = Profile::parse(text).expect("profile");
        assert!(p.relay);
        assert_eq!(p.host_name, "build-07");
        assert_eq!(p.relay_address, "relay.example");
        assert_eq!(p.relay_port, 9728);
        assert_eq!(p.trust_dir, "C:\\trust");
        assert_eq!(p.certificate_thumbprint, "ABCDEF");
        // Round trip through the writer.
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("WRAP").join("connection.json");
        p.save(&path).expect("save");
        let raw = std::fs::read(&path).expect("read");
        assert_eq!(&raw[..3], &[0xEF, 0xBB, 0xBF], "BOM like the wizard");
        assert_eq!(Profile::load(&path).expect("load"), p);
        let v: Value = serde_json::from_slice(&raw[3..]).expect("json");
        assert_eq!(v["mode"], "relay");
        assert!(v.get("certificateFile").is_none());
    }
}
