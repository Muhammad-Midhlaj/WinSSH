//! `wrapd install` / `wrapd uninstall` against the real SCM, LSA and file system (PROTOCOL.md
//! 16.13). Installs the `system` profile, starts the service, checks it runs and serves a
//! session as `WrapRunner`, re-runs the install (idempotency), stops the service and uninstalls
//! with `--purge`.
//!
//! This changes the machine (accounts, rights, a service, a scheduled task, `LongPathsEnabled`,
//! `%ProgramData%`), so it runs only inside the Windows build container
//! (`scripts/cargo-wincontainer.sh`), recognised by its `ContainerAdministrator` account; anywhere
//! else it is skipped.
#![cfg(windows)]

mod support;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::json;
use support::client::Client;
use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

const DATA_DIR: &str = r"C:\ProgramData\WRAP-install-test";

fn in_container() -> bool {
    std::env::var("USERNAME").is_ok_and(|u| u.eq_ignore_ascii_case("ContainerAdministrator"))
}

fn wrapd(args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_wrapd"))
        .args(args)
        .output()
        .expect("run wrapd");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    println!("$ wrapd {}\n{text}", args.join(" "));
    (out.status.success(), text)
}

fn service_state() -> Option<ServiceState> {
    let m =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).expect("SCM");
    let svc = m.open_service("wrapd", ServiceAccess::QUERY_STATUS).ok()?;
    Some(svc.query_status().expect("query status").current_state)
}

fn stop_service() {
    let m =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).expect("SCM");
    let svc = m
        .open_service("wrapd", ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)
        .expect("open service");
    svc.stop().expect("stop");
    let deadline = Instant::now() + Duration::from_secs(60);
    while svc.query_status().expect("status").current_state != ServiceState::Stopped {
        assert!(Instant::now() < deadline, "service did not stop");
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn account_exists(name: &str) -> bool {
    Command::new(r"C:\Windows\System32\net.exe")
        .args(["user", name])
        .output()
        .expect("net user")
        .status
        .success()
}

fn copy(from: &Path, to: &Path) {
    std::fs::copy(from, to)
        .unwrap_or_else(|e| panic!("copy {} -> {}: {e}", from.display(), to.display()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_start_stop_uninstall() {
    if !in_container() {
        eprintln!("skipped: changes the machine; runs only in the Windows build container");
        return;
    }
    let stage = tempfile::tempdir().expect("tempdir");
    let data = PathBuf::from(DATA_DIR);
    let data_s = data.display().to_string();

    // Leftovers of an earlier, interrupted run.
    let (ok, out) = wrapd(&["uninstall", "--data-dir", &data_s, "--purge"]);
    assert!(ok, "pre-clean uninstall failed:\n{out}");

    // Inputs: PKI under the names of 5.9, a listen config on loopback, a runner policy.
    let pki = wrapd::cert::generate_test_pki(&stage.path().join("ca")).expect("test pki");
    let pki_src = stage.path().join("pki");
    std::fs::create_dir_all(&pki_src).expect("pki dir");
    copy(&pki.host.cert_path, &pki_src.join("host.crt"));
    copy(&pki.host.key_path, &pki_src.join("host.key"));
    copy(&pki.agents_ca.cert_path, &pki_src.join("agents-ca.crt"));
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("free port")
        .port();
    let config = stage.path().join("wrapd.toml");
    std::fs::write(
        &config,
        format!("[host]\nmode = \"listen\"\ndata_dir = '{data_s}'\n\n[listen]\nbind = \"127.0.0.1:{port}\"\n"),
    )
    .expect("wrapd.toml");
    let policy = stage.path().join("policy.toml");
    std::fs::write(
        &policy,
        "[[rule]]\nprincipal = \"wrap://agent/*\"\nallowed_verbs = [\"hello\",\"execute\",\"stream_output\",\"heartbeat\",\"goodbye\"]\nexec_allowlist = ['C:\\Windows\\System32\\cmd.exe']\nread_roots = ['C:\\Windows']\nrun_as_allowed = [\"runner\"]\ndefault_run_as = \"runner\"\n",
    )
    .expect("policy.toml");
    let (config_s, policy_s, pki_s) = (
        config.display().to_string(),
        policy.display().to_string(),
        pki_src.display().to_string(),
    );
    let install_args = [
        "install",
        "--profile",
        "system",
        "--data-dir",
        &data_s,
        "--config",
        &config_s,
        "--policy",
        &policy_s,
        "--pki",
        &pki_s,
        // The container has no Windows Defender Firewall service (mpssvc); 16.9 is not exercised.
        "--no-firewall",
    ];

    // Dry run changes nothing.
    let mut dry = install_args.to_vec();
    dry.push("--dry-run");
    let (ok, out) = wrapd(&dry);
    assert!(ok && out.contains("dry run"), "dry run failed:\n{out}");
    assert!(!data.exists(), "dry run created the data directory");
    assert_eq!(service_state(), None, "dry run registered the service");

    // Install and start.
    let mut first = install_args.to_vec();
    first.push("--start");
    let (ok, out) = wrapd(&first);
    assert!(ok, "install failed:\n{out}");
    assert!(
        out.contains("service_start audit record confirmed"),
        "{out}"
    );
    assert_eq!(service_state(), Some(ServiceState::Running));
    assert!(account_exists("WrapRunner") && account_exists("WrapAuditRetention"));

    // The installed service serves a session and runs a command as WrapRunner (16.3).
    let addr = format!("127.0.0.1:{port}").parse().expect("addr");
    let mut c = Client::connect(addr, &pki.agent).await;
    let hello = c.hello(None).await;
    assert_eq!(hello.ok, Some(true), "hello: {:?}", hello.err);
    assert_eq!(hello.body["service_profile"], json!("system"));
    let id = c
        .request(
            "execute",
            json!({"program": "C:\\Windows\\System32\\cmd.exe", "args": ["/c", "whoami"]}),
            &[],
        )
        .await;
    let res = c.response(id).await;
    assert_eq!(res.ok, Some(true), "execute: {:?}", res.err);
    let (stdout, stderr, exit) = c.collect_job(id).await;
    let who = String::from_utf8_lossy(&stdout).to_ascii_lowercase();
    assert_eq!(
        exit["exit_code"],
        json!(0),
        "stderr: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(who.trim().ends_with("\\wraprunner"), "whoami: {who}");
    drop(c);

    // Idempotent: a second install converges without errors while the service runs.
    let (ok, out) = wrapd(&install_args);
    assert!(ok, "second install failed:\n{out}");
    assert!(out.contains("ok: WrapRunner exists"), "{out}");
    assert_eq!(service_state(), Some(ServiceState::Running));

    // Stop, then uninstall (keeping data first, then purging).
    stop_service();
    assert_eq!(service_state(), Some(ServiceState::Stopped));
    let (ok, out) = wrapd(&["uninstall", "--data-dir", &data_s]);
    assert!(ok, "uninstall failed:\n{out}");
    assert_eq!(service_state(), None, "service still registered");
    assert!(!account_exists("WrapRunner") && !account_exists("WrapAuditRetention"));
    assert!(
        data.join("audit").is_dir(),
        "uninstall without --purge removed data"
    );
    let (ok, out) = wrapd(&["uninstall", "--data-dir", &data_s, "--purge"]);
    assert!(ok, "purge failed:\n{out}");
    assert!(!data.exists(), "--purge left {}", data.display());
}
