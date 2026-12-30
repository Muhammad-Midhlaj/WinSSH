//! `wrapd key …`, `wrapd network …` and `wrapd status` (PROTOCOL.md 4.5, 5.12): the operator's
//! side of access keys. Everything here edits files under `host.data_dir`, which only
//! administrators may write; the running service picks the change up by itself.
//!
//! - [`create_key`]: the host makes a key pair, keeps the public half and writes the private one
//!   to a single access file, once. Whoever holds that file can connect;
//! - [`add_key`]: the owner brings a public key; the access file written then only says where the
//!   host is and how to recognise it.

use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use clap::Subcommand;
use serde_json::json;
use wrap_proto::keys::{
    AccessFile, AccessHost, PublicKey, ACCESS_FILE_VERSION, ACCESS_HOST_EXT, ACCESS_KEY_EXT,
};
use wrap_proto::uri::{Class, WrapUri};

use super::{
    adapters, replace_file, write_new_private, AccessDoc, AccessKey, Cidr, KeySource, Network,
    ACCESS_FILE,
};
use crate::cert::{self, CaClass};
use crate::config::Config;
use crate::enroll::cli::{
    allow_service_run_as, check_policy_file, check_run_as_user, ApproveOptions,
};
use crate::enroll::{
    default_rule_body, existing_block, full_rule_body, insert_rule_block, read_policy,
    remove_rule_block, replace_policy, HostLayout,
};
use crate::install;
use crate::policy::principals_matching;
use crate::setup::{choose_network, NetworkMode};

const DAY_MS: i64 = 86_400_000;

/// What a key's agent may do: the rule template written to `policy.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum Role {
    /// Any command through cmd and PowerShell as the low-privilege runner account; no file
    /// transfer outside the session's scratch directory.
    #[default]
    Standard,
    /// The widest rule the policy allows (13.3), for an agent that administers the host.
    Full,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Role::Standard => "standard",
            Role::Full => "full",
        }
    }
}

/// The options shared by `key new` and `key add`.
#[derive(Debug, Clone, clap::Args)]
pub struct KeyOptions {
    /// What the agent may do. Edit its rule in policy.toml to fine-tune it.
    #[arg(long, value_enum, default_value_t = Role::Standard)]
    pub role: Role,
    /// Write no rule: the agent gets the rule policy.toml already has for this name, for example
    /// when an agent moves from a certificate to a key.
    #[arg(long, conflicts_with_all = ["role", "run_as_users"])]
    pub existing_rule: bool,
    /// With --role full: also allow running as this Windows account (repeatable).
    #[arg(long = "run-as-user")]
    pub run_as_users: Vec<String>,
    /// Stop accepting the key after this many days (default: until it is removed).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=3650))]
    pub days: Option<u32>,
    /// The access file to write (default: `<name>.wrapkey` or `<name>.wraphost` here).
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// An address agents should dial, tried first (repeatable; default: worked out from the
    /// network settings).
    #[arg(long = "address")]
    pub addresses: Vec<String>,
    /// `host.data_dir`.
    #[arg(long, default_value = wrap_proto::limits::DEFAULT_DATA_DIR)]
    pub data_dir: PathBuf,
    /// Print one JSON object.
    #[arg(long)]
    pub json: bool,
}

/// `wrapd key …`.
#[derive(Debug, Subcommand)]
pub enum KeyCmd {
    /// Make a key pair for an agent and write its access file (private key inside, written once).
    New {
        /// The agent's name (`wrap://agent/<name>`).
        name: String,
        #[command(flatten)]
        opts: KeyOptions,
    },
    /// Accept a public key an agent already has (OpenSSH `.pub` line or PEM `PUBLIC KEY`).
    Add {
        /// The agent's name (`wrap://agent/<name>`).
        name: String,
        /// The public key, or the file that holds it.
        #[arg(long)]
        public_key: String,
        #[command(flatten)]
        opts: KeyOptions,
    },
    /// List the accepted keys.
    List {
        #[arg(long, default_value = wrap_proto::limits::DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Stop accepting a key at once; its open sessions end.
    Remove {
        /// The agent's name.
        name: String,
        #[arg(long, default_value = wrap_proto::limits::DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
}

/// `wrapd network …`.
#[derive(Debug, Subcommand)]
pub enum NetworkCmd {
    /// Show who may connect.
    Show {
        #[arg(long, default_value = wrap_proto::limits::DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Set who may connect, in the service and in Windows Firewall.
    Set {
        /// auto: the tailnet when Tailscale is connected here, otherwise the --allow list.
        #[arg(long, value_enum, default_value_t = NetworkMode::Auto)]
        mode: NetworkMode,
        /// An agent's address or range (repeatable); replaces the current list.
        #[arg(long)]
        allow: Vec<Cidr>,
        #[arg(long, default_value = wrap_proto::limits::DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Admit one more address or range.
    Allow {
        /// The agent's address or range.
        address: Cidr,
        #[arg(long, default_value = wrap_proto::limits::DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
    /// Stop admitting an address or range; its open sessions end.
    Deny {
        /// The address or range as `network show` prints it.
        address: Cidr,
        #[arg(long, default_value = wrap_proto::limits::DEFAULT_DATA_DIR)]
        data_dir: PathBuf,
    },
}

/// What the commands need to know about the host they run on.
struct HostView {
    config: Config,
    access_path: PathBuf,
    access_text: String,
    doc: AccessDoc,
    uri: WrapUri,
    key: String,
}

fn denied_hint(e: std::io::Error, path: &Path) -> anyhow::Error {
    let hint = if e.kind() == std::io::ErrorKind::PermissionDenied {
        " (run this from an elevated prompt)"
    } else {
        ""
    };
    anyhow::anyhow!("{}: {e}{hint}", path.display())
}

impl HostView {
    fn open(data_dir: &Path) -> anyhow::Result<HostView> {
        let config_path = data_dir.join(install::CONFIG_FILE);
        let text = std::fs::read_to_string(&config_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                anyhow::anyhow!(
                    "no WRAP host is set up in {}; run `wrapd setup` first",
                    data_dir.display()
                )
            } else {
                denied_hint(e, &config_path)
            }
        })?;
        let config = Config::parse(&text).with_context(|| format!("{}", config_path.display()))?;
        if !config.access.enabled {
            bail!("access keys are not enabled on this host; run `wrapd setup` (it keeps the existing configuration)");
        }
        let access_path = data_dir.join(ACCESS_FILE);
        let access_text =
            std::fs::read_to_string(&access_path).map_err(|e| denied_hint(e, &access_path))?;
        let doc = AccessDoc::parse(&access_text)
            .map_err(|e| anyhow::anyhow!("{}: {e}", access_path.display()))?;
        let (uri, key) = host_identity(&config.tls.host_cert)?;
        Ok(HostView {
            config,
            access_path,
            access_text,
            doc,
            uri,
            key,
        })
    }

    /// Writes `doc` unless the file changed since it was read.
    fn save(&self, doc: &AccessDoc) -> anyhow::Result<()> {
        let now = std::fs::read_to_string(&self.access_path)
            .map_err(|e| denied_hint(e, &self.access_path))?;
        if now != self.access_text {
            bail!(
                "{} changed meanwhile; nothing was written, run the command again",
                self.access_path.display()
            );
        }
        let text = doc.to_text().map_err(anyhow::Error::msg)?;
        AccessDoc::parse(&text).map_err(anyhow::Error::msg)?;
        replace_file(&self.access_path, &text).map_err(|e| denied_hint(e, &self.access_path))
    }

    fn bind(&self) -> std::net::SocketAddr {
        self.config.listen.clone().unwrap_or_default().bind
    }

    /// Where agents can reach this host, in the order to try.
    fn addresses(&self, extra: &[String]) -> anyhow::Result<Vec<String>> {
        let bind = self.bind();
        let port = bind.port();
        let mut out: Vec<String> = Vec::new();
        let mut push = |s: String| {
            if !out.contains(&s) {
                out.push(s);
            }
        };
        for a in extra {
            push(with_port(a, port)?);
        }
        let show = |ip: IpAddr| std::net::SocketAddr::new(ip, port).to_string();
        if !bind.ip().is_unspecified() {
            push(show(bind.ip()));
        } else {
            let usable = |ip: &IpAddr| ip.is_ipv4() || bind.is_ipv6();
            if self.doc.network.tailscale {
                adapters::tailscale_addresses()
                    .into_iter()
                    .filter(usable)
                    .for_each(|ip| push(show(ip)));
            }
            for c in &self.doc.network.allow {
                adapters::local_address_for(c.first())
                    .filter(usable)
                    .into_iter()
                    .for_each(|ip| push(show(ip)));
            }
        }
        if out.is_empty() {
            bail!(
                "cannot tell which address agents should dial ({}); pass --address <ip>",
                self.doc.network.describe()
            );
        }
        Ok(out)
    }
}

/// `address` with `port` unless it names one; an IPv6 address gets brackets.
fn with_port(address: &str, port: u16) -> anyhow::Result<String> {
    let a = address.trim();
    if let Ok(ip) = a.parse::<IpAddr>() {
        return Ok(std::net::SocketAddr::new(ip, port).to_string());
    }
    if a.parse::<std::net::SocketAddr>().is_ok() {
        return Ok(a.to_owned());
    }
    let (host, given) = match a.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (a, None),
    };
    let port_ok = given.is_none_or(|p| p.parse::<u16>().is_ok_and(|p| p != 0));
    if host.is_empty()
        || !port_ok
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        bail!("--address {address:?} is not host or host:port");
    }
    Ok(match given {
        Some(_) => a.to_owned(),
        None => format!("{a}:{port}"),
    })
}

/// The URI and key fingerprint of the host certificate.
fn host_identity(cert_path: &Path) -> anyhow::Result<(WrapUri, String)> {
    let pem = std::fs::read_to_string(cert_path).map_err(|e| denied_hint(e, cert_path))?;
    let der = cert::pem_to_ders(cert_path, &pem)?
        .into_iter()
        .next()
        .with_context(|| format!("{} holds no certificate", cert_path.display()))?;
    crate::tls::certificate_identity(der.as_ref(), Class::Host)
        .map_err(|e| anyhow::anyhow!("{}: {e}", cert_path.display()))
}

/// What [`create_key`] and [`add_key`] did.
#[derive(Debug, Clone)]
pub struct Added {
    /// `wrap://agent/<name>`.
    pub principal: String,
    /// The key's fingerprint.
    pub fp: String,
    /// The access file written.
    pub file: PathBuf,
    /// Its content without the private key.
    pub host: AccessHost,
    /// The policy rule written; empty with `--existing-rule`.
    pub rule: String,
    /// Load-time warnings about that rule.
    pub warnings: Vec<String>,
    /// Unix ms.
    pub expires_ms: Option<i64>,
}

/// Generates a key pair for `name` and writes its access file.
pub fn create_key(name: &str, o: &KeyOptions) -> anyhow::Result<Added> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = cert::key_envelope(CaClass::Agents, name, &key)?;
    let public = PublicKey::from_spki(&key.public_key_der()).map_err(anyhow::Error::msg)?;
    register(
        name,
        &public,
        KeySource::Generated,
        Some((cert.pem(), key.serialize_pem())),
        o,
    )
}

/// Accepts the public key in `key` (its text, or the path of a file) for `name`.
pub fn add_key(name: &str, key: &str, o: &KeyOptions) -> anyhow::Result<Added> {
    let text = if Path::new(key).is_file() {
        let len = std::fs::metadata(key)?.len();
        if len > wrap_proto::keys::MAX_KEY_TEXT as u64 {
            bail!("{key} is too large to be a public key");
        }
        std::fs::read_to_string(key).with_context(|| format!("reading {key}"))?
    } else {
        key.to_owned()
    };
    let public = PublicKey::parse(&text).map_err(anyhow::Error::msg)?;
    register(name, &public, KeySource::Uploaded, None, o)
}

/// `role` of a key that uses a rule `wrapd key` did not write.
const ROLE_EXISTING: &str = "existing";

/// `--existing-rule`: the rule that decides for `principal` must exist and must not be pinned to
/// other credentials.
fn check_existing_rule(policy: &str, principal: &str, fp: &str) -> anyhow::Result<()> {
    let Some(first) = principals_matching(policy, principal).into_iter().next() else {
        bail!("policy.toml has no rule that matches {principal}; leave out --existing-rule");
    };
    let doc: toml::Table = policy.parse().context("policy.toml")?;
    let pins: Vec<&str> = doc
        .get("rule")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .find(|r| r.get("principal").and_then(toml::Value::as_str) == Some(first.as_str()))
        .and_then(|r| r.get("pin"))
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_str)
        .collect();
    if !pins.is_empty() && !pins.contains(&fp) {
        bail!("the rule for {first} is pinned to other credentials; add \"{fp}\" to its pin list first");
    }
    Ok(())
}

fn register(
    name: &str,
    public: &PublicKey,
    source: KeySource,
    private: Option<(String, String)>,
    o: &KeyOptions,
) -> anyhow::Result<Added> {
    let uri = WrapUri::new(Class::Agent, name).map_err(|_| {
        anyhow::anyhow!("{name:?} is not a valid name: use letters, digits, '.', '_' and '-'")
    })?;
    let principal = uri.to_string();
    let view = HostView::open(&o.data_dir)?;
    if let Some(k) = view
        .doc
        .keys
        .iter()
        .find(|k| k.name.eq_ignore_ascii_case(name))
    {
        bail!(
            "a key named {:?} already exists; remove it first or choose another name",
            k.name
        );
    }
    let encoded = public.to_base64();
    if let Some(k) = view.doc.keys.iter().find(|k| k.public_key == encoded) {
        bail!("this key is already accepted as {:?}", k.name);
    }
    if o.role != Role::Full && !o.run_as_users.is_empty() {
        bail!("--run-as-user needs --role full");
    }
    for u in &o.run_as_users {
        check_run_as_user(u)?;
    }

    // Everything that can fail is worked out before anything is written.
    let host = AccessHost {
        uri: view.uri.to_string(),
        key: view.key.clone(),
        addresses: view.addresses(&o.addresses)?,
    };
    let ext = if private.is_some() {
        ACCESS_KEY_EXT
    } else {
        ACCESS_HOST_EXT
    };
    let file = o
        .out
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("{name}.{ext}")));
    let file = std::path::absolute(&file).unwrap_or(file);
    if file.exists() {
        bail!("{} already exists; choose another --out", file.display());
    }
    let fp = public.fp();
    let policy_path = o.data_dir.join(crate::app::POLICY_FILE);
    let policy = read_policy(&policy_path).map_err(anyhow::Error::msg)?;
    let edit = if o.existing_rule {
        check_existing_rule(&policy, &principal, &fp)?;
        None
    } else {
        if existing_block(&policy, &principal).is_some() {
            bail!(
                "policy.toml already has a rule block for {principal} (a paired certificate?); choose another name"
            );
        }
        let body = match o.role {
            Role::Standard => format!(
                "{}pin            = [\"{fp}\"]\n",
                default_rule_body(&principal)
            ),
            Role::Full => {
                let layout = HostLayout::current().map_err(anyhow::Error::msg)?;
                full_rule_body(
                    &principal,
                    std::slice::from_ref(&fp),
                    &layout,
                    &o.run_as_users,
                    allow_service_run_as(&o.data_dir),
                )
                .replace(
                    "# wrapd pair approve --preset full: the widest access the policy allows, for the\n# pinned certificate(s) only. Renew with `wrapd pair approve --repin`.",
                    "# wrapd key --role full: the widest access the policy allows, for the pinned key only.",
                )
            }
        };
        let placed = insert_rule_block(&policy, &principal, &body).map_err(anyhow::Error::msg)?;
        if !placed.shadowed_by.is_empty() {
            bail!(
                "an earlier rule in policy.toml ({}) already matches {principal} and would decide instead; choose a name it does not match",
                placed.shadowed_by.join(", ")
            );
        }
        let warnings = check_policy_file(
            &ApproveOptions::new(o.data_dir.clone(), PathBuf::new()),
            &policy_path,
            &policy,
            &placed.text,
            &principal,
        )?;
        Some((placed.text, body, warnings))
    };

    let now = wrap_proto::time::now_ms();
    let expires_ms = o.days.map(|d| now + i64::from(d) * DAY_MS);
    let (certificate, private_key) = private.unzip();
    let access = AccessFile {
        wrap_access: ACCESS_FILE_VERSION,
        name: name.to_owned(),
        host: host.clone(),
        certificate,
        private_key,
    };
    write_new_private(&file, &access.to_json()).map_err(|e| denied_hint(e, &file))?;
    let written = (|| {
        // The rule is pinned to the key, so it is inert until the key is accepted.
        if let Some((text, _, _)) = &edit {
            replace_policy(&policy_path, &policy, text).map_err(anyhow::Error::msg)?;
        }
        let mut doc = view.doc.clone();
        doc.keys.push(AccessKey {
            name: name.to_owned(),
            public_key: encoded,
            source,
            role: if o.existing_rule {
                ROLE_EXISTING.to_owned()
            } else {
                o.role.as_str().to_owned()
            },
            comment: public.comment.clone(),
            created_ms: now,
            expires_ms,
        });
        if let Err(e) = view.save(&doc) {
            if let Some((text, _, _)) = &edit {
                let _ = replace_policy(&policy_path, text, &policy);
            }
            return Err(e);
        }
        Ok(())
    })();
    if let Err(e) = written {
        // The key was never accepted: its file is worthless.
        let _ = std::fs::remove_file(&file);
        return Err(e);
    }
    let (_, rule, warnings) = edit.unwrap_or_default();
    Ok(Added {
        principal,
        fp,
        file,
        host,
        rule,
        warnings,
        expires_ms,
    })
}

/// Removes the key of `name` and the rule written for it.
pub fn remove_key(name: &str, data_dir: &Path) -> anyhow::Result<AccessKey> {
    let view = HostView::open(data_dir)?;
    let mut doc = view.doc.clone();
    let i = doc
        .keys
        .iter()
        .position(|k| k.name.eq_ignore_ascii_case(name))
        .with_context(|| format!("there is no key named {name:?}"))?;
    let key = doc.keys.remove(i);
    // The key first: from here on it opens nothing, whatever happens to the rule.
    view.save(&doc)?;
    if key.role == ROLE_EXISTING {
        // The rule was there before the key and is not ours to delete.
        return Ok(key);
    }
    let principal = format!("wrap://agent/{}", key.name);
    let policy_path = data_dir.join(crate::app::POLICY_FILE);
    let policy = read_policy(&policy_path).map_err(anyhow::Error::msg)?;
    if let Some(text) = remove_rule_block(&policy, &principal) {
        replace_policy(&policy_path, &policy, &text)
            .map_err(|e| anyhow::anyhow!("the key is removed, but its rule is not: {e}"))?;
    }
    Ok(key)
}

/// Writes a new network table and brings the firewall in line. Returns the firewall outcome.
pub fn set_network(
    data_dir: &Path,
    edit: impl FnOnce(&Network) -> anyhow::Result<Network>,
) -> anyhow::Result<(Network, String)> {
    let view = HostView::open(data_dir)?;
    let network = edit(&view.doc.network)?;
    let doc = AccessDoc {
        network: network.clone(),
        keys: view.doc.keys.clone(),
    };
    view.save(&doc)?;
    // Only the installed service has a firewall rule; a `--dev` instance elsewhere has none.
    let installed = Path::new(wrap_proto::limits::DEFAULT_DATA_DIR) == data_dir;
    let firewall = if installed {
        install::sync_firewall(view.bind().port(), &network)
            .context("the service follows the new setting, but the firewall rule does not")?
    } else {
        "firewall rule left alone (not the installed host's data directory)".to_owned()
    };
    Ok((network, firewall))
}

fn date(ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000))
        .map(|t| t.date().to_string())
        .unwrap_or_default()
}

fn keys_json(doc: &AccessDoc) -> serde_json::Value {
    let now = wrap_proto::time::now_ms();
    doc.keys
        .iter()
        .map(|k| {
            let public = PublicKey::from_base64(&k.public_key).ok();
            json!({
                "name": k.name,
                "source": k.source.as_str(),
                "role": k.role,
                "comment": k.comment,
                "algorithm": public.as_ref().map(|p| p.algorithm.to_string()),
                "fp": public.as_ref().map(PublicKey::fp),
                "created": date(k.created_ms),
                "expires": k.expires_ms.map(date),
                "expired": k.expires_ms.is_some_and(|t| now >= t),
            })
        })
        .collect()
}

/// The JSON of `wrapd status`: everything the WRAP Host app shows.
pub fn status(data_dir: &Path) -> serde_json::Value {
    let (installed, running) = install::service_state().unwrap_or((false, false));
    let tailscale: Vec<String> = adapters::tailscale_addresses()
        .iter()
        .map(ToString::to_string)
        .collect();
    let mut v = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "installed": installed,
        "running": running,
        "tailscale_addresses": tailscale,
        "ready": false,
        "problem": null,
    });
    match HostView::open(data_dir) {
        Ok(view) => {
            v["ready"] = json!(true);
            v["host"] = json!(view.uri.to_string());
            v["host_key"] = json!(view.key);
            v["port"] = json!(view.bind().port());
            v["addresses"] = json!(view.addresses(&[]).unwrap_or_default());
            v["network"] = json!({
                "tailscale": view.doc.network.tailscale,
                "allow": view.doc.network.allow,
                "summary": view.doc.network.describe(),
            });
            v["keys"] = keys_json(&view.doc);
        }
        Err(e) => v["problem"] = json!(format!("{e:#}")),
    }
    v
}

fn print_added(a: &Added, generated: bool, as_json: bool) {
    if as_json {
        println!(
            "{}",
            json!({
                "principal": a.principal,
                "fp": a.fp,
                "file": a.file,
                "private_key": generated,
                "host": a.host,
                "expires": a.expires_ms.map(date),
                "warnings": a.warnings,
            })
        );
        return;
    }
    println!("{} is accepted now.", a.principal);
    println!("key:       {}", a.fp);
    println!("addresses: {}", a.host.addresses.join(", "));
    if let Some(t) = a.expires_ms {
        println!("expires:   {}", date(t));
    }
    println!("file:      {}", a.file.display());
    let f = a.file.display();
    if generated {
        println!("\nGive this file to the agent. It holds the private key: anyone who has it can connect,\nand it cannot be produced again. The agent runs:\n  wrap-client --access \"{f}\" hello");
    } else {
        println!("\nThe file says where the host is and how to recognise it; it holds no secret. The agent\nuses it with its own private key:\n  wrap-client --access \"{f}\" --identity <private key file> hello");
    }
    // Every role has a shell; saying so for each key would bury a real warning.
    for w in a
        .warnings
        .iter()
        .filter(|w| !w.contains("shell or interpreter"))
    {
        println!("note: {w}");
    }
}

/// Runs a `wrapd key` command.
pub fn run_key(cmd: KeyCmd) -> anyhow::Result<()> {
    match cmd {
        KeyCmd::New { name, opts } => print_added(&create_key(&name, &opts)?, true, opts.json),
        KeyCmd::Add {
            name,
            public_key,
            opts,
        } => print_added(&add_key(&name, &public_key, &opts)?, false, opts.json),
        KeyCmd::List { data_dir, json } => {
            let view = HostView::open(&data_dir)?;
            let keys = keys_json(&view.doc);
            if json {
                println!("{keys}");
                return Ok(());
            }
            let rows = keys.as_array().cloned().unwrap_or_default();
            if rows.is_empty() {
                println!("no access keys; add one with `wrapd key new <name>` or `wrapd key add <name> --public-key <file>`");
            }
            let s = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or("-").to_owned();
            for k in &rows {
                println!(
                    "{:<20} {:<9} {:<9} {:<12} since {}  until {}{}  {}",
                    s(k, "name"),
                    s(k, "source"),
                    s(k, "role"),
                    s(k, "algorithm"),
                    s(k, "created"),
                    k["expires"].as_str().unwrap_or("removed"),
                    if k["expired"] == json!(true) {
                        " (EXPIRED)"
                    } else {
                        ""
                    },
                    s(k, "fp"),
                );
            }
        }
        KeyCmd::Remove { name, data_dir } => {
            let k = remove_key(&name, &data_dir)?;
            println!(
                "{} is no longer accepted; its open sessions end now",
                k.name
            );
        }
    }
    Ok(())
}

/// Runs a `wrapd network` command.
pub fn run_network(cmd: NetworkCmd) -> anyhow::Result<()> {
    let (network, firewall) = match cmd {
        NetworkCmd::Show { data_dir } => {
            let view = HostView::open(&data_dir)?;
            println!("may connect: {}", view.doc.network.describe());
            println!(
                "agents dial: {}",
                view.addresses(&[])
                    .map_or_else(|e| e.to_string(), |a| a.join(", "))
            );
            return Ok(());
        }
        NetworkCmd::Set {
            mode,
            allow,
            data_dir,
        } => set_network(&data_dir, |_| {
            let connected = !adapters::tailscale_addresses().is_empty();
            choose_network(mode, &allow, connected)
        })?,
        NetworkCmd::Allow { address, data_dir } => set_network(&data_dir, |n| {
            let mut n = n.clone();
            if !n.allow.contains(&address) {
                n.allow.push(address);
            }
            Ok(n)
        })?,
        NetworkCmd::Deny { address, data_dir } => set_network(&data_dir, |n| {
            let mut n = n.clone();
            let before = n.allow.len();
            n.allow.retain(|c| c != &address);
            if n.allow.len() == before {
                bail!("{address} is not in the list ({})", n.describe());
            }
            Ok(n)
        })?,
    };
    println!("may connect: {}", network.describe());
    println!("{firewall}");
    Ok(())
}

/// Runs `wrapd status`.
pub fn run_status(data_dir: &Path, as_json: bool, out: &mut dyn Write) -> anyhow::Result<()> {
    let v = status(data_dir);
    if as_json {
        writeln!(out, "{v}")?;
        return Ok(());
    }
    let service = match (v["installed"] == json!(true), v["running"] == json!(true)) {
        (false, _) => "not installed",
        (true, false) => "installed, stopped",
        (true, true) => "running",
    };
    writeln!(out, "service:     {service}")?;
    if let Some(p) = v["problem"].as_str() {
        writeln!(out, "access:      {p}")?;
        return Ok(());
    }
    let list = |v: &serde_json::Value| {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    writeln!(
        out,
        "host:        {}",
        v["host"].as_str().unwrap_or_default()
    )?;
    writeln!(
        out,
        "host key:    {}",
        v["host_key"].as_str().unwrap_or_default()
    )?;
    writeln!(
        out,
        "may connect: {}",
        v["network"]["summary"].as_str().unwrap_or_default()
    )?;
    writeln!(out, "agents dial: {}", list(&v["addresses"]))?;
    writeln!(
        out,
        "access keys: {}",
        v["keys"].as_array().map_or(0, Vec::len)
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_get_the_port_once() {
        for (a, want) in [
            ("10.0.0.1", "10.0.0.1:9727"),
            ("10.0.0.1:80", "10.0.0.1:80"),
            ("fd00::1", "[fd00::1]:9727"),
            ("[fd00::1]:80", "[fd00::1]:80"),
            ("host.example", "host.example:9727"),
            ("host.example:80", "host.example:80"),
        ] {
            assert_eq!(with_port(a, 9727).expect(a), want);
        }
        for bad in ["", ":80", "h:0", "h:x", "a b", "http://h"] {
            assert!(with_port(bad, 1).is_err(), "{bad:?}");
        }
    }
}
