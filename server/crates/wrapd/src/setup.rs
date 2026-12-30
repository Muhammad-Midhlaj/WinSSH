//! `wrapd setup`: one command from nothing to a host that agents can reach with an access key
//! (PROTOCOL.md 4.5, 5.12, 16.15). It works out the network (Tailscale when this machine is on
//! a tailnet, otherwise the agent addresses given), makes the host key, writes `wrapd.toml` and
//! `access.toml`, and runs the ordinary install plan (16.13). Running it again keeps the host
//! key, the access keys, the policy and every other setting.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::access::{adapters, AccessDoc, Cidr, Network, ACCESS_FILE};
use crate::cert::{self, CaClass};
use crate::config::{Config, Mode, DEFAULT_HOST_CERT, DEFAULT_HOST_KEY};
use crate::install::{self, InstallOptions, Profile, SetupFiles, CONFIG_FILE};

/// How the network gate is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum NetworkMode {
    /// Tailscale when this machine is connected to a tailnet, otherwise the `--allow` list.
    #[default]
    Auto,
    /// Every machine of the tailnet (plus the `--allow` list).
    Tailscale,
    /// Only the `--allow` list.
    Direct,
}

/// Works out the `[network]` table. `connected` says whether this machine has a Tailscale
/// address now.
pub fn choose_network(mode: NetworkMode, allow: &[Cidr], connected: bool) -> Result<Network> {
    let tailscale = match mode {
        NetworkMode::Tailscale => true,
        NetworkMode::Direct => false,
        NetworkMode::Auto => connected,
    };
    if !tailscale && allow.is_empty() {
        bail!(
            "{}; name the machines that may connect with --allow <ip or range> (repeatable)",
            if mode == NetworkMode::Auto {
                "Tailscale is not connected on this machine"
            } else {
                "direct mode admits only the addresses you list"
            }
        );
    }
    let mut list: Vec<Cidr> = Vec::new();
    for c in allow {
        if !list.contains(c) {
            list.push(*c);
        }
    }
    Ok(Network {
        tailscale,
        allow: list,
    })
}

/// Options of `wrapd setup`.
#[derive(Debug, Clone)]
pub struct SetupOptions {
    /// The host's `<name>`; default: the computer name.
    pub name: Option<String>,
    /// `None`: keep the installed network table when there is one, otherwise `auto`.
    pub mode: Option<NetworkMode>,
    /// `--allow`.
    pub allow: Vec<Cidr>,
    /// The listen port; default: the installed one, or 9727.
    pub port: Option<u16>,
    /// `host.data_dir`.
    pub data_dir: PathBuf,
    /// Where `wrapd.exe` is installed.
    pub bin: PathBuf,
    /// Service identity profile.
    pub profile: Profile,
    /// Start the service.
    pub start: bool,
}

/// `%ProgramFiles%\WRAP\wrapd.exe`.
pub fn default_bin() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from)
        .join("WRAP")
        .join("wrapd.exe")
}

/// A valid `<name>` from the computer name.
fn host_name() -> Result<String> {
    let raw = crate::win::token::computer_name().context("the computer name")?;
    let name: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let name = name.trim_matches('-').to_owned();
    if !wrap_proto::uri::is_valid_name(&name) {
        bail!("cannot make a host name from the computer name {raw:?}; pass --name");
    }
    Ok(name)
}

/// `wrapd.toml` with `[access] enabled = true` and, when given, the port; everything else in
/// `text` (comments included) is kept.
pub fn enable_access(text: &str, port: Option<u16>) -> Result<String> {
    let cfg = Config::parse(text).map_err(|e| anyhow::anyhow!("{e}"))?;
    if cfg.mode() != Mode::Listen {
        bail!(
            "this host runs in {} mode; access keys need the listen mode",
            cfg.mode()
        );
    }
    let mut doc: toml_edit::DocumentMut = text.parse().context("wrapd.toml")?;
    let set = |table: &mut toml_edit::Item, key: &str, v: toml_edit::Value| {
        let item = &mut table[key];
        let decor = item.as_value().map(|old| old.decor().clone());
        *item = toml_edit::value(v);
        if let (Some(d), Some(new)) = (decor, item.as_value_mut()) {
            *new.decor_mut() = d;
        }
    };
    if doc.get("access").is_none() {
        doc["access"] = toml_edit::table();
    }
    set(&mut doc["access"], "enabled", true.into());
    if let Some(p) = port {
        let mut bind = cfg.listen.unwrap_or_default().bind;
        bind.set_port(p);
        set(&mut doc["listen"], "bind", bind.to_string().into());
    }
    let out = doc.to_string();
    let check = Config::parse(&out).map_err(|e| anyhow::anyhow!("wrapd.toml: {e}"))?;
    if !check.access.enabled {
        bail!("could not enable access keys in wrapd.toml");
    }
    Ok(out)
}

/// Runs the setup. With `dry_run` only the plan is printed.
pub fn setup(o: &SetupOptions, dry_run: bool, out: &mut dyn Write) -> Result<()> {
    if !dry_run {
        let me = crate::win::token::Token::current_process().context("process token")?;
        if !me.is_elevated().unwrap_or(false) {
            bail!("wrapd setup must run elevated (as an administrator)");
        }
    }
    let config_path = o.data_dir.join(CONFIG_FILE);
    let base = if config_path.exists() {
        std::fs::read_to_string(&config_path)
            .with_context(|| format!("reading {}", config_path.display()))?
    } else {
        install::default_config(Mode::Listen, &o.data_dir)?
    };
    let config = enable_access(&base, o.port)?;

    let access_path = o.data_dir.join(ACCESS_FILE);
    let installed = access_path.exists();
    let mut doc = if installed {
        AccessDoc::load(&access_path).map_err(anyhow::Error::msg)?
    } else {
        AccessDoc::default()
    };
    if !installed || o.mode.is_some() || !o.allow.is_empty() {
        let connected = !adapters::tailscale_addresses().is_empty();
        doc.network = choose_network(o.mode.unwrap_or_default(), &o.allow, connected)?;
        if doc.network.tailscale && !connected {
            writeln!(
                out,
                "note: Tailscale is not connected here yet; tailnet agents can connect once it is"
            )?;
        }
    }

    // The host key: kept when there is one, since every access file pins it.
    let staging = tempfile_dir()?;
    let has_host_key =
        o.data_dir.join(DEFAULT_HOST_CERT).exists() && o.data_dir.join(DEFAULT_HOST_KEY).exists();
    let parsed = Config::parse(&config).map_err(|e| anyhow::anyhow!("{e}"))?;
    let own_paths = parsed.tls.host_cert.exists() && parsed.tls.host_key.exists();
    let pki = if has_host_key || own_paths {
        None
    } else {
        let name = match &o.name {
            Some(n) => n.clone(),
            None => host_name()?,
        };
        if !wrap_proto::uri::is_valid_name(&name) {
            bail!("{name:?} is not a valid host name (letters, digits, '.', '_' and '-')");
        }
        writeln!(out, "new host key for wrap://host/{name}")?;
        if !dry_run {
            write_host_key(&staging.0, &name)?;
        }
        Some(staging.0.clone())
    };
    writeln!(out, "network: {}", doc.network.describe())?;

    let opts = InstallOptions {
        profile: o.profile,
        mode: None,
        data_dir: o.data_dir.clone(),
        bin: o.bin.clone(),
        config: None,
        policy: None,
        pki,
        manifest: None,
        firewall_remote: String::new(),
        no_firewall: false,
        start: o.start,
        setup: Some(SetupFiles {
            config,
            access: doc.to_text().map_err(anyhow::Error::msg)?,
            exe: std::env::current_exe().context("locating wrapd.exe")?,
        }),
    };
    install::install(&opts, dry_run, out)
}

/// `host.crt` (self-signed, the envelope of the host key) and `host.key` in `dir`.
pub fn write_host_key(dir: &Path, name: &str) -> Result<()> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = cert::key_envelope(CaClass::Hosts, name, &key)?;
    crate::access::write_new_private(&dir.join("host.key"), &key.serialize_pem())
        .context("writing the host key")?;
    std::fs::write(dir.join("host.crt"), cert.pem()).context("writing the host certificate")?;
    Ok(())
}

/// A private staging directory, removed with its contents when dropped.
struct Staging(PathBuf);

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tempfile_dir() -> Result<Staging> {
    let dir = std::env::temp_dir().join(format!("wrap-setup-{}", wrap_proto::random_hex(8)));
    std::fs::create_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
    Ok(Staging(dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_network_choice_never_ends_up_open_or_empty() {
        let ip: Cidr = "192.168.1.20".parse().expect("cidr");
        let n = choose_network(NetworkMode::Auto, &[], true).expect("tailnet");
        assert!(n.tailscale && n.allow.is_empty());
        let n = choose_network(NetworkMode::Auto, &[ip, ip], false).expect("direct");
        assert!(!n.tailscale);
        assert_eq!(n.allow, vec![ip]);
        assert!(choose_network(NetworkMode::Auto, &[], false)
            .expect_err("nothing to admit")
            .to_string()
            .contains("--allow"));
        assert!(choose_network(NetworkMode::Direct, &[], true).is_err());
        assert!(choose_network(NetworkMode::Direct, &[ip], true).is_ok_and(|n| !n.tailscale));
        assert!(choose_network(NetworkMode::Tailscale, &[ip], false)
            .is_ok_and(|n| n.tailscale && n.allow == vec![ip]));
    }

    #[test]
    fn enabling_access_keeps_the_rest_of_the_file() {
        let base = Config::example(Mode::Listen);
        let on = enable_access(&base, Some(9800)).expect("enable");
        let cfg = Config::parse(&on).expect("parse");
        assert!(cfg.access.enabled);
        assert_eq!(cfg.listen.expect("listen").bind.port(), 9800);
        assert_eq!(on.lines().count(), base.lines().count(), "comments kept");
        // A file from before [access] existed.
        let old = "[host]\nmode = \"listen\"\ndata_dir = 'C:\\x'\n\n[listen]\n\n[audit]\nretention_days = 5\n";
        let on = enable_access(old, None).expect("enable");
        let cfg = Config::parse(&on).expect("parse");
        assert!(cfg.access.enabled);
        assert_eq!(cfg.audit.retention_days, 5);
        assert!(enable_access(&Config::example(Mode::Relay), None).is_err());
    }

    #[test]
    fn a_fresh_setup_plans_the_key_only_host() {
        let tmp = tempfile::tempdir().expect("dir");
        let o = SetupOptions {
            name: Some("desk-1".into()),
            mode: Some(NetworkMode::Direct),
            allow: vec!["10.1.2.3".parse().expect("cidr")],
            port: None,
            data_dir: tmp.path().join("data"),
            bin: tmp.path().join("bin").join("wrapd.exe"),
            profile: Profile::System,
            start: true,
        };
        let mut out = Vec::new();
        setup(&o, true, &mut out).expect("plan");
        let text = String::from_utf8(out).expect("utf-8");
        assert!(text.contains("wrap://host/desk-1"), "{text}");
        assert!(text.contains("network: only 10.1.2.3"), "{text}");
        assert!(text.contains("remoteip 10.1.2.3, profiles any"), "{text}");
        assert!(text.contains("access.toml"), "{text}");
        assert!(!text.contains("agents-ca.crt"), "{text}");
        assert!(!o.data_dir.exists(), "a dry run changes nothing");
    }
}
