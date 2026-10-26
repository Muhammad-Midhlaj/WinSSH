use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::Mutex;
use wrap_proto::envelope::ErrorCode;
use wrap_proto::messages::{QuotaEnforcement, RunAs, ServiceProfile};

use super::*;
use crate::config::LimitsCfg;
use crate::identity::Principal;
use crate::pathrules::{LexicalResolver, RootResolver};

/// The complete example of 13.2.
const EXAMPLE: &str = r#"
[defaults]
cpu_percent            = 50
process_memory_bytes   = 536870912
job_memory_bytes       = 2147483648
max_processes          = 64
process_cpu_time_ms    = 3600000
job_cpu_time_ms        = 28800000
exec_timeout_default_ms = 600000
exec_timeout_max_ms    = 14400000
session_max_ms         = 86400000
scratch_quota_bytes    = 1073741824
scratch_quota_mode     = "advisory"
max_output_bytes       = 10485760
retention_bytes        = 268435456
max_inflight           = 8
max_running_jobs       = 16
max_sessions           = 4
env_allow              = ["WRAP_*"]

[[rule]]
principal        = "wrap://agent/ci-*"
pin              = []
allowed_verbs    = ["hello","execute","stream_output","write_stdin",
                    "read_file","write_file","list_processes","kill_process","heartbeat","goodbye"]
exec_allowlist   = ['C:\Windows\System32\cmd.exe',
                    'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
                    'C:\Program Files\Git\cmd\git.exe',
                    'C:\ci\tools\*.exe']
read_roots       = ['C:\ci']
write_roots      = ['C:\ci\out']
env_allow        = ["WRAP_*","CI","CI_*","GIT_TRACE","GIT_TERMINAL_PROMPT"]
run_as_allowed   = ["runner","restricted"]
default_run_as   = "runner"
elevation_allowed = false
process_scope_all = false
kill_outside_session = false
cmdline_in_list  = false

  [rule.limits]
  cpu_percent      = 40
  max_sessions     = 2
  scratch_quota_bytes = 2147483648

  [rule.audit]
  redact_patterns  = ['(?i)(password|secret|token|pat)=\S+', '(?i)bearer\s+\S+']
  capture_output   = false

[[rule]]
principal        = "wrap://agent/deploy-01"
pin              = ["ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8"]
allowed_verbs    = ["hello","execute","read_file","list_processes","heartbeat","goodbye"]
exec_allowlist   = ['C:\deploy\run.exe']
read_roots       = ['C:\deploy']
write_roots      = []
run_as_allowed   = ["user:DEPLOYSVC","restricted"]
default_run_as   = "restricted"
elevation_allowed = true
process_scope_all = true
kill_outside_session = true
cmdline_in_list  = true
"#;

const DEPLOY_FP: &str = "ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8";

type Records = Arc<Mutex<Vec<PolicyLoadRecord>>>;

fn sink() -> (Records, Arc<dyn PolicyAuditSink>) {
    let recs: Records = Arc::default();
    let r = Arc::clone(&recs);
    (
        recs,
        Arc::new(move |rec: &PolicyLoadRecord| r.lock().push(rec.clone())),
    )
}

fn build(text: &str, profile: ServiceProfile, allow_service: bool) -> Result<Policy, PolicyError> {
    let ctx = rules::BuildCtx {
        profile,
        allow_service_run_as: allow_service,
        resolver: &LexicalResolver,
        scratch_root: None,
    };
    rules::build_policy(text.as_bytes(), &ctx)
}

fn principal(name: &str, fp: &str) -> Principal {
    Principal {
        uri: format!("wrap://agent/{name}").parse().unwrap(),
        fp: fp.to_owned(),
        subject: format!("CN={name}"),
    }
}

fn state_with(text: &str) -> (tempfile::TempDir, Arc<PolicyState>, Records) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("policy.toml");
    std::fs::write(&path, text).unwrap();
    let (recs, audit) = sink();
    let st = PolicyState::load(
        &path,
        ServiceProfile::System,
        false,
        Arc::new(LexicalResolver),
        audit,
    );
    (dir, st, recs)
}

fn rule_of(text: &str) -> Arc<Rule> {
    Arc::clone(&build(text, ServiceProfile::System, false).unwrap().rules[0])
}

#[test]
fn example_of_13_2_loads_with_defaults_merged() {
    let p = build(EXAMPLE, ServiceProfile::System, false).unwrap();
    assert_eq!(p.digest, sha256_hex(EXAMPLE.as_bytes()));
    assert_eq!(p.rules.len(), 2);
    let ci = &p.rules[0];
    assert_eq!(ci.limits.cpu_percent, 40);
    assert_eq!(ci.limits.max_sessions, 2);
    assert_eq!(ci.limits.scratch_quota_bytes, 2_147_483_648);
    assert_eq!(ci.limits.max_inflight, 8);
    assert_eq!(ci.limits.scratch_quota_mode, QuotaMode::Advisory);
    assert_eq!(ci.redact.len(), 2);
    assert_eq!(ci.read_roots[0].display, r"C:\ci");
    assert_eq!(ci.default_run_as, RunAs::Runner);
    // The deploy rule omits env_allow: it inherits [defaults].
    let deploy = &p.rules[1];
    assert!(deploy.env_allow.is_match("WRAP_X"));
    assert!(!deploy.env_allow.is_match("CI"));
    assert_eq!(deploy.limits, Limits::default());
    // cmd.exe and powershell.exe are warned about.
    assert!(
        p.warnings.iter().any(|w| w.contains("cmd.exe")),
        "{:?}",
        p.warnings
    );
    assert!(p.warnings.iter().any(|w| w.contains("powershell.exe")));
}

#[test]
fn unknown_keys_are_refused() {
    for bad in [
        "[defaults]\ncpu = 1\n",
        "[[rule]]\nprincipal = \"wrap://agent/x\"\nverbs = []\n",
        "[[rule]]\nprincipal = \"wrap://agent/x\"\n[rule.limits]\nfoo = 1\n",
        "[[rule]]\nprincipal = \"wrap://agent/x\"\n[rule.audit]\ncapture = true\n",
        "[other]\n",
        "[[rule]]\npin = []\n",
    ] {
        assert!(
            matches!(
                build(bad, ServiceProfile::System, false),
                Err(PolicyError::Parse(_))
            ),
            "{bad}"
        );
    }
}

#[test]
fn first_match_wins_and_star_does_not_cross_slash() {
    let text = "[[rule]]\nprincipal = \"wrap://agent/ci-*\"\nallowed_verbs=[\"hello\"]\n\
                [[rule]]\nprincipal = \"wrap://agent/*\"\nallowed_verbs=[\"heartbeat\"]\n\
                [[rule]]\nprincipal = \"wrap://*\"\nallowed_verbs=[\"goodbye\"]\n";
    let (_d, st, _) = state_with(text);
    let ci = st
        .match_principal(&principal("ci-07", "x"), ServiceProfile::System)
        .unwrap();
    assert!(ci.rule.allowed_verbs.contains("hello"));
    let other = st
        .match_principal(&principal("deploy", "x"), ServiceProfile::System)
        .unwrap();
    assert!(other.rule.allowed_verbs.contains("heartbeat"));
    // `wrap://*` never matches `wrap://agent/x` because `*` does not cross `/`.
    let p = build(text, ServiceProfile::System, false).unwrap();
    assert!(!p.rules[2].matches_principal("wrap://agent/x"));
    assert!(p.rules[1].matches_principal("wrap://agent/x"));
    assert!(!p.rules[1].matches_principal("wrap://host/x"));
    // Case-sensitive.
    assert!(!p.rules[0].matches_principal("wrap://agent/CI-07"));
    // `?` is one character.
    let q = build(
        "[[rule]]\nprincipal = \"wrap://agent/a?\"\n",
        ServiceProfile::System,
        false,
    )
    .unwrap();
    assert!(q.rules[0].matches_principal("wrap://agent/ab"));
    assert!(!q.rules[0].matches_principal("wrap://agent/abc"));
}

#[test]
fn no_rule_and_pin_mismatch() {
    let (_d, st, _) = state_with(EXAMPLE);
    let err = st
        .match_principal(&principal("stranger", "x"), ServiceProfile::System)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicyDenied);
    assert_eq!(err.details.as_ref().unwrap()["reason"], "no_rule");
    let err = st
        .match_principal(
            &principal("deploy-01", &"0".repeat(64)),
            ServiceProfile::System,
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AuthFailed);
    assert_eq!(err.details.as_ref().unwrap()["reason"], "pin_mismatch");
    let ok = st
        .match_principal(&principal("deploy-01", DEPLOY_FP), ServiceProfile::System)
        .unwrap();
    assert_eq!(ok.policy_digest, sha256_hex(EXAMPLE.as_bytes()));
}

#[test]
fn bad_pins_and_globs_are_refused() {
    for bad in [
        "[[rule]]\nprincipal = \"wrap://agent/x\"\npin = [\"abc\"]\n",
        "[[rule]]\nprincipal = \"\"\n",
        "[[rule]]\nprincipal = \"wrap://agent/[\"\n",
        "[[rule]]\nprincipal = \"wrap://agent/x\"\nexec_allowlist = ['C:\\x\\**\\a.exe']\n",
        "[[rule]]\nprincipal = \"wrap://agent/x\"\nexec_allowlist = ['relative.exe']\n",
        "[[rule]]\nprincipal = \"wrap://agent/x\"\nread_roots = ['\\\\srv\\share']\n",
        "[[rule]]\nprincipal = \"wrap://agent/x\"\nrun_as_allowed = [\"admin\"]\n",
        "[[rule]]\nprincipal = \"wrap://agent/x\"\nrun_as_allowed = [\"runner\"]\ndefault_run_as = \"restricted\"\n",
        "[[rule]]\nprincipal = \"wrap://agent/x\"\nenv_allow_dangerous = [\"P*\"]\n",
        "[[rule]]\nprincipal = \"wrap://agent/x\"\nenv_allow_dangerous = [\"FOO\"]\n",
        "[[rule]]\nprincipal = \"wrap://agent/x\"\n[rule.audit]\nredact_patterns = ['(']\n",
        "[defaults]\nenv_allow_dangerous = [\"FOO\"]\n",
    ] {
        assert!(build(bad, ServiceProfile::System, false).is_err(), "{bad}");
    }
    // Upper-case pins are accepted and normalised.
    let p = build(
        &format!(
            "[[rule]]\nprincipal = \"wrap://agent/x\"\npin = [\"{}\"]\n",
            DEPLOY_FP.to_uppercase()
        ),
        ServiceProfile::System,
        false,
    )
    .unwrap();
    assert_eq!(p.rules[0].pin, vec![DEPLOY_FP.to_owned()]);
}

#[test]
fn allowlist_under_write_root_or_scratch_is_refused() {
    let lit = "[[rule]]\nprincipal = \"wrap://agent/x\"\nexec_allowlist = ['C:\\ci\\out\\a.exe']\nwrite_roots = ['C:\\ci\\out']\n";
    assert!(matches!(
        build(lit, ServiceProfile::System, false),
        Err(PolicyError::Rule { .. })
    ));
    let glob = "[[rule]]\nprincipal = \"wrap://agent/x\"\nexec_allowlist = ['C:\\ci\\*.exe']\nwrite_roots = ['C:\\ci']\n";
    assert!(build(glob, ServiceProfile::System, false).is_err());
    // A glob whose base is above the write root is fine: its matches cannot be inside it.
    let fine = "[[rule]]\nprincipal = \"wrap://agent/x\"\nexec_allowlist = ['C:\\ci\\*.exe']\nwrite_roots = ['C:\\ci\\out']\n";
    assert!(build(fine, ServiceProfile::System, false).is_ok());
    let scratch = LexicalResolver
        .resolve(r"C:\ProgramData\WRAP\sessions")
        .unwrap();
    let ctx = rules::BuildCtx {
        profile: ServiceProfile::System,
        allow_service_run_as: false,
        resolver: &LexicalResolver,
        scratch_root: Some(&scratch),
    };
    let s = "[[rule]]\nprincipal = \"wrap://agent/x\"\nexec_allowlist = ['C:\\ProgramData\\WRAP\\sessions\\a\\scratch\\x.exe']\n";
    assert!(rules::build_policy(s.as_bytes(), &ctx).is_err());
}

#[test]
fn service_run_as_is_dropped_unless_allowed() {
    let text = "[[rule]]\nprincipal = \"wrap://agent/x\"\nrun_as_allowed = [\"service\",\"runner\"]\ndefault_run_as = \"service\"\n";
    let p = build(text, ServiceProfile::System, false).unwrap();
    assert_eq!(p.rules[0].run_as_allowed, vec![RunAs::Runner]);
    assert_eq!(p.rules[0].default_run_as, RunAs::Runner);
    assert!(p.warnings.iter().any(|w| w.contains("service")));
    let p = build(text, ServiceProfile::System, true).unwrap();
    assert_eq!(
        p.rules[0].run_as_allowed,
        vec![RunAs::Service, RunAs::Runner]
    );
    assert_eq!(p.rules[0].default_run_as, RunAs::Service);
}

#[test]
fn run_as_defaults_and_profile_intersection() {
    let text = "[[rule]]\nprincipal = \"wrap://agent/x\"\n";
    assert_eq!(
        build(text, ServiceProfile::System, false).unwrap().rules[0].run_as_allowed,
        vec![RunAs::Runner]
    );
    assert_eq!(
        build(text, ServiceProfile::Virtual, false).unwrap().rules[0].run_as_allowed,
        vec![RunAs::Restricted]
    );
    let p = build(EXAMPLE, ServiceProfile::System, false).unwrap();
    let deploy = &p.rules[1];
    let sys = effective_rule(deploy, &p.digest, ServiceProfile::System);
    assert_eq!(
        sys.run_as_allowed,
        vec![RunAs::User("DEPLOYSVC".into()), RunAs::Restricted]
    );
    assert!(sys.elevation_allowed);
    let virt = effective_rule(deploy, &p.digest, ServiceProfile::Virtual);
    assert_eq!(virt.run_as_allowed, vec![RunAs::Restricted]);
    assert!(!virt.elevation_allowed);
    assert_eq!(virt.default_run_as, RunAs::Restricted);
    // runner under virtual: removed, default falls to the first remaining entry.
    let ci = effective_rule(&p.rules[0], &p.digest, ServiceProfile::Virtual);
    assert_eq!(ci.run_as_allowed, vec![RunAs::Restricted]);
    assert_eq!(ci.default_run_as, RunAs::Restricted);
    // elevation without any user:<name> run-as is not effective.
    let e = rule_of("[[rule]]\nprincipal = \"wrap://agent/x\"\nelevation_allowed = true\n");
    assert!(!effective_rule(&e, "d", ServiceProfile::System).elevation_allowed);
}

#[test]
fn limits_are_clamped_with_warnings() {
    let text = "[defaults]\ncpu_percent = 500\nmax_inflight = 0\n[[rule]]\nprincipal = \"wrap://agent/x\"\n\
                [rule.limits]\nexec_timeout_max_ms = 5000\nexec_timeout_default_ms = 600000\nmax_output_bytes = 99999999999\nscratch_quota_mode = \"hard\"\n";
    let p = build(text, ServiceProfile::System, false).unwrap();
    let l = &p.rules[0].limits;
    assert_eq!(l.cpu_percent, 100);
    assert_eq!(l.max_inflight, 1);
    assert_eq!(l.exec_timeout_max_ms, 5000);
    assert_eq!(l.exec_timeout_default_ms, 5000);
    assert_eq!(l.max_output_bytes, wrap_proto::limits::MAX_OUTPUT_BYTES_MAX);
    assert_eq!(l.scratch_quota_mode, QuotaMode::Hard);
    assert!(p.warnings.len() >= 4, "{:?}", p.warnings);
}

#[test]
fn env_filtering_follows_13_6() {
    let p = build(EXAMPLE, ServiceProfile::System, false).unwrap();
    let ci = &p.rules[0];
    let env = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };
    assert!(check_env(
        ci,
        &env(&[
            ("CI", "1"),
            ("ci_job", "x"),
            ("wrap_foo", "y"),
            ("GIT_TRACE", "1")
        ])
    )
    .is_ok());
    assert_eq!(
        check_env(ci, &env(&[("GIT_SSH", "x")])).unwrap_err().code,
        ErrorCode::PolicyDenied
    );
    // Protected names are never reachable through a glob (WRAP_* would otherwise match).
    for name in [
        "WRAP_SID",
        "wrap_job_id",
        "WRAP_SCRATCH",
        "PATH",
        "Path",
        "TEMP",
        "SystemRoot",
    ] {
        assert_eq!(
            check_env(ci, &env(&[(name, "x")])).unwrap_err().code,
            ErrorCode::PolicyDenied,
            "{name}"
        );
    }
    assert_eq!(
        check_env(ci, &env(&[("A=B", "x")])).unwrap_err().code,
        ErrorCode::BadRequest
    );
    assert_eq!(
        check_env(ci, &env(&[("A\0", "x")])).unwrap_err().code,
        ErrorCode::BadRequest
    );
    assert_eq!(
        check_env(ci, &env(&[("CI", "a\0b")])).unwrap_err().code,
        ErrorCode::BadRequest
    );
    assert_eq!(
        check_env(ci, &env(&[("", "x")])).unwrap_err().code,
        ErrorCode::BadRequest
    );
    // env_allow_dangerous lists a protected name literally.
    let text = "[[rule]]\nprincipal = \"wrap://agent/x\"\nenv_allow = [\"*\"]\nenv_allow_dangerous = [\"path\"]\n";
    let p = build(text, ServiceProfile::System, false).unwrap();
    let r = &p.rules[0];
    assert!(check_env(r, &env(&[("PATH", "x"), ("ANYTHING", "y")])).is_ok());
    assert_eq!(
        check_env(r, &env(&[("COMSPEC", "x")])).unwrap_err().code,
        ErrorCode::PolicyDenied
    );
    assert!(p.warnings.iter().any(|w| w.contains("PATH")));
}

#[test]
fn program_resolution_follows_13_5() {
    let p = build(EXAMPLE, ServiceProfile::System, false).unwrap();
    let ci = &p.rules[0];
    assert_eq!(
        resolve_program(ci, "git.exe").unwrap(),
        ProgramRef::Literal(r"C:\Program Files\Git\cmd\git.exe".into())
    );
    assert_eq!(
        resolve_program(ci, "CMD.EXE").unwrap(),
        ProgramRef::Literal(r"C:\Windows\System32\cmd.exe".into())
    );
    // Bare names never reach glob entries and there is no PATH search.
    assert_eq!(
        resolve_program(ci, "build.exe").unwrap_err().code,
        ErrorCode::PolicyDenied
    );
    assert_eq!(
        resolve_program(ci, "git").unwrap_err().code,
        ErrorCode::PolicyDenied
    );
    assert_eq!(
        resolve_program(ci, "").unwrap_err().code,
        ErrorCode::BadRequest
    );
    // Absolute paths: syntactic check, then allowlist on the lexical form.
    assert_eq!(
        resolve_program(ci, r"c:\ci\tools\build.exe").unwrap(),
        ProgramRef::Absolute(r"C:\ci\tools\build.exe".into())
    );
    assert_eq!(
        resolve_program(ci, r"C:\ci\tools\sub\x.exe")
            .unwrap_err()
            .code,
        ErrorCode::PolicyDenied
    );
    assert_eq!(
        resolve_program(ci, r"C:\ci\out\x.exe").unwrap_err().code,
        ErrorCode::PolicyDenied
    );
    assert_eq!(
        resolve_program(ci, r"\\srv\x.exe").unwrap_err().code,
        ErrorCode::PathDenied
    );
    assert_eq!(
        resolve_program(ci, r"tools\x.exe").unwrap_err().code,
        ErrorCode::PathDenied
    );
    // program_allowed on canonical paths.
    assert!(program_allowed(ci, r"C:\CI\TOOLS\Build.EXE"));
    assert!(program_allowed(ci, r"C:\Windows\System32\cmd.exe"));
    assert!(!program_allowed(ci, r"C:\Windows\System32\cmd.exe.bak"));
    assert!(!program_allowed(ci, r"C:\ci\tools\sub\x.exe"));
    // Ambiguous bare name.
    let amb = rule_of("[[rule]]\nprincipal = \"wrap://agent/x\"\nexec_allowlist = ['C:\\a\\t.exe', 'C:\\b\\T.EXE']\n");
    assert_eq!(
        resolve_program(&amb, "t.exe").unwrap_err().code,
        ErrorCode::BadRequest
    );
}

#[test]
fn hello_policy_and_limits() {
    let (_d, st, _) = state_with(EXAMPLE);
    let eff = st
        .match_principal(&principal("ci-07", "x"), ServiceProfile::System)
        .unwrap();
    let hp = hello_policy(&eff);
    assert_eq!(
        hp.allowed_verbs,
        VERBS.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>()
    );
    assert_eq!(hp.exec_allowlist[0], r"C:\Windows\System32\cmd.exe");
    assert_eq!(hp.exec_allowlist[3], r"C:\ci\tools\*.exe");
    assert_eq!(hp.read_roots, vec![r"C:\ci".to_owned()]);
    assert_eq!(hp.write_roots, vec![r"C:\ci\out".to_owned()]);
    assert_eq!(hp.run_as_allowed, vec![RunAs::Runner, RunAs::Restricted]);
    assert!(!hp.elevation_allowed);
    let hl = hello_limits(&eff, &LimitsCfg::default(), QuotaEnforcement::Advisory);
    assert_eq!(hl.cpu_percent, 40);
    assert_eq!(hl.max_payload, wrap_proto::limits::MAX_PAYLOAD);
    assert_eq!(hl.max_header, wrap_proto::limits::MAX_HEADER);
    assert_eq!(hl.scratch_quota_enforced, QuotaEnforcement::Advisory);
    let v = serde_json::to_value(&hl).unwrap();
    assert_eq!(v.as_object().unwrap().len(), 17);
}

#[test]
fn reload_keeps_last_known_good_and_rematches() {
    let (dir, st, recs) = state_with(EXAMPLE);
    let path = dir.path().join("policy.toml");
    assert_eq!(recs.lock().len(), 1);
    assert!(recs.lock()[0].ok);
    assert_eq!(recs.lock()[0].trigger, LoadTrigger::Start);
    assert_eq!(recs.lock()[0].rules, Some(2));
    let good = st.current().unwrap().digest.clone();
    let mut events = st.subscribe();

    // Unchanged bytes: nothing happens.
    assert_eq!(st.reload(LoadTrigger::Change), ReloadOutcome::Unchanged);
    assert_eq!(recs.lock().len(), 1);

    // A broken file keeps the last-known-good policy and is audited once.
    std::fs::write(&path, "[[rule]\nbroken").unwrap();
    assert!(matches!(
        st.reload(LoadTrigger::Change),
        ReloadOutcome::Failed { .. }
    ));
    assert_eq!(st.current().unwrap().digest, good);
    assert_eq!(st.reload(LoadTrigger::Periodic), ReloadOutcome::Unchanged);
    {
        let r = recs.lock();
        assert_eq!(r.len(), 2);
        assert!(!r[1].ok);
        assert!(r[1].error.is_some());
        assert_eq!(r[1].rules, None);
    }

    let ci = principal("ci-07", "x");
    let admitted = st.match_principal(&ci, ServiceProfile::System).unwrap();
    let deploy = principal("deploy-01", DEPLOY_FP);
    let admitted_deploy = st.match_principal(&deploy, ServiceProfile::System).unwrap();

    // Narrow the ci rule (remove a verb): the ci session must close, deploy continues.
    let narrowed = EXAMPLE.replacen("\"write_file\",", "", 1);
    std::fs::write(&path, &narrowed).unwrap();
    assert!(matches!(
        st.reload(LoadTrigger::Change),
        ReloadOutcome::Loaded { .. }
    ));
    assert_eq!(
        events.try_recv().unwrap(),
        PolicyEvent::Reloaded {
            digest: sha256_hex(narrowed.as_bytes())
        }
    );
    assert!(!st.still_valid(&ci, &admitted));
    assert!(st.still_valid(&deploy, &admitted_deploy));
    assert!(recs.lock()[2].ok);

    // Removing the deploy rule closes that session too.
    let without = narrowed
        .split("[[rule]]\nprincipal        = \"wrap://agent/deploy-01\"")
        .next()
        .unwrap()
        .to_owned();
    std::fs::write(&path, without).unwrap();
    assert!(matches!(
        st.reload(LoadTrigger::Change),
        ReloadOutcome::Loaded { .. }
    ));
    assert!(!st.still_valid(&deploy, &admitted_deploy));
}

#[test]
fn never_valid_policy_denies_everything() {
    let (_d, st, recs) = state_with("not = [toml");
    assert!(st.current().is_none());
    let err = st
        .match_principal(&principal("ci-07", "x"), ServiceProfile::System)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicyDenied);
    assert!(!recs.lock()[0].ok);
    // A missing file is the same.
    let dir = tempfile::tempdir().unwrap();
    let (recs, audit) = sink();
    let st = PolicyState::load(
        &dir.path().join("absent.toml"),
        ServiceProfile::System,
        false,
        Arc::new(LexicalResolver),
        audit,
    );
    assert!(st.current().is_none());
    assert_eq!(recs.lock()[0].policy_digest, None);
}

#[test]
fn content_digest_tracks_rule_content_only() {
    let a = build(EXAMPLE, ServiceProfile::System, false).unwrap();
    let commented = format!("# a comment\n{EXAMPLE}");
    let b = build(&commented, ServiceProfile::System, false).unwrap();
    assert_ne!(a.digest, b.digest);
    assert_eq!(a.rules[0].content_digest, b.rules[0].content_digest);
    let c = build(
        &EXAMPLE.replacen("cpu_percent      = 40", "cpu_percent      = 41", 1),
        ServiceProfile::System,
        false,
    )
    .unwrap();
    assert_ne!(a.rules[0].content_digest, c.rules[0].content_digest);
    assert_eq!(a.rules[1].content_digest, c.rules[1].content_digest);
}

struct Hooked;
impl RootResolver for Hooked {
    fn resolve(&self, root: &str) -> Result<crate::pathrules::CanonicalRoot, String> {
        LexicalResolver.resolve(root)
    }
    fn writable_by(&self, _dir: &str, run_as: &[RunAs]) -> Vec<RunAs> {
        run_as
            .iter()
            .filter(|r| **r == RunAs::Runner)
            .cloned()
            .collect()
    }
    fn lacks_batch_logon_right(&self, user: &str) -> bool {
        user == "DEPLOYSVC"
    }
}

#[test]
fn resolver_hooks_produce_warnings() {
    let ctx = rules::BuildCtx {
        profile: ServiceProfile::System,
        allow_service_run_as: false,
        resolver: &Hooked,
        scratch_root: None,
    };
    let p = rules::build_policy(EXAMPLE.as_bytes(), &ctx).unwrap();
    assert!(
        p.warnings
            .iter()
            .any(|w| w.contains("writable by run_as runner")),
        "{:?}",
        p.warnings
    );
    assert!(p
        .warnings
        .iter()
        .any(|w| w.contains("user:DEPLOYSVC lacks SeBatchLogonRight")));
}

#[test]
fn helpers() {
    assert_eq!(parent_dir(r"C:\x\y.exe"), r"C:\x");
    assert_eq!(parent_dir(r"C:\y.exe"), r"C:\");
    assert_eq!(glob_base_dir(r"C:\ci\tools\*.exe"), r"C:\ci\tools");
    assert_eq!(glob_base_dir(r"C:\*\x.exe"), r"C:\");
    assert!(is_shell_name("Python3.11.EXE"));
    assert!(is_shell_name("pwsh.exe"));
    assert!(!is_shell_name("git.exe"));
    assert!(is_protected_env("psmodulepath"));
    assert_eq!(LoadTrigger::Periodic.as_str(), "periodic");
}

#[tokio::test]
async fn watcher_reloads_on_change() {
    let (dir, st, recs) = state_with(EXAMPLE);
    let path = dir.path().join("policy.toml");
    let shutdown = CancellationToken::new();
    let mut events = st.subscribe();
    st.start_watcher(path.clone(), shutdown.clone());
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let changed = EXAMPLE.replacen("max_sessions     = 2", "max_sessions     = 3", 1);
    std::fs::write(&path, &changed).unwrap();
    let ev = tokio::time::timeout(std::time::Duration::from_secs(10), events.recv()).await;
    shutdown.cancel();
    assert_eq!(
        ev.unwrap().unwrap(),
        PolicyEvent::Reloaded {
            digest: sha256_hex(changed.as_bytes())
        }
    );
    assert_eq!(recs.lock().last().unwrap().trigger, LoadTrigger::Change);
}
