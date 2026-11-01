//! Request bodies exactly as the WrapClient module builds them (PROTOCOL.md 17.7): they are part
//! of the argument digest (10.2) and of the audit `args` (15.5), so the same call from the module
//! and from this client must yield the same canonical body and payload.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::codepage;
use crate::error::Result;

/// The UTF-8 prelude injected before a `--shell powershell|pwsh` command (17.7), exactly.
pub const PS_PRELUDE: &str =
    "$u=New-Object System.Text.UTF8Encoding $false;[Console]::OutputEncoding=$u;$OutputEncoding=$u;";

/// The shells of `--shell` (17.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    /// `cmd.exe`, via a second `cmd.exe` started after `chcp 65001`.
    Cmd,
    /// `powershell.exe` with the UTF-8 prelude.
    PowerShell,
    /// `pwsh.exe` with the UTF-8 prelude.
    Pwsh,
}

/// What to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `--program` / `--arg` / `--raw-cmdline`: sent verbatim.
    Program {
        /// `program`.
        program: String,
        /// `args`.
        args: Vec<String>,
        /// `raw_cmdline`.
        raw_cmdline: Option<String>,
    },
    /// `--shell <shell> <command>`.
    Shell {
        /// The shell.
        shell: Shell,
        /// The command line, as the caller wrote it.
        command: String,
    },
}

/// Where the job's stdin comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stdin {
    /// `stdin:"none"`.
    None,
    /// Text, encoded with the declared code page (`stdin:"inline"`).
    Text(String),
    /// Bytes as given (`stdin:"inline"`).
    Bytes(Vec<u8>),
    /// `stdin:"stream"`, fed by `write_stdin`.
    Stream,
}

/// An `execute` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecSpec {
    /// What to run.
    pub command: Command,
    /// `cwd`.
    pub cwd: Option<String>,
    /// `env` (names and values).
    pub env: BTreeMap<String, String>,
    /// `--exec-timeout` in seconds (`timeout_ms` = seconds x 1000, omitted when 0).
    pub timeout_sec: u64,
    /// `run_as`.
    pub run_as: Option<String>,
    /// `elevated`.
    pub elevated: bool,
    /// Stdin.
    pub stdin: Stdin,
    /// `--codepage`; `None` = `hello.host.codepage` (ignored under `--shell`: 65001).
    pub codepage: Option<u32>,
    /// `max_output_bytes`, omitted when `None`.
    pub max_output_bytes: Option<u64>,
    /// `label`; `None` = the session's label.
    pub label: Option<String>,
}

/// A built `execute` request.
#[derive(Debug, Clone, PartialEq)]
pub struct ExecRequest {
    /// The request body.
    pub body: Value,
    /// The inline stdin payload (empty unless `stdin:"inline"`).
    pub payload: Vec<u8>,
    /// The declared code page.
    pub codepage: u32,
    /// The stdin mode sent.
    pub stdin_mode: &'static str,
}

/// `-Shell cmd` (17.7): `^` before every `^ & | < > ( )` outside double quotes, the quote state
/// tracked from the opening quote just before the command (so the scan starts inside quotes).
pub fn cmd_outer_escape(command: &str) -> String {
    let mut out = String::with_capacity(command.len() + 8);
    let mut quoted = true;
    for c in command.chars() {
        if c == '"' {
            quoted = !quoted;
        } else if !quoted && "^&|<>()".contains(c) {
            out.push('^');
        }
        out.push(c);
    }
    out
}

/// The `raw_cmdline` of `--shell cmd` (17.7).
pub fn cmd_raw_cmdline(command: &str) -> String {
    format!(
        "/d /s /c \"chcp 65001>nul && cmd.exe /d /s /c \"{}\"\"",
        cmd_outer_escape(command)
    )
}

/// Builds the `execute` body and payload as `Invoke-RemoteExecute` does (17.7).
pub fn execute(spec: &ExecSpec, host_codepage: u32, session_label: &str) -> Result<ExecRequest> {
    let (program, args, raw, cp): (String, Vec<String>, Option<String>, u32) = match &spec.command {
        Command::Shell { shell, command } => match shell {
            Shell::Cmd => (
                "cmd.exe".to_owned(),
                Vec::new(),
                Some(cmd_raw_cmdline(command)),
                codepage::UTF8,
            ),
            Shell::PowerShell | Shell::Pwsh => (
                if *shell == Shell::Pwsh {
                    "pwsh.exe"
                } else {
                    "powershell.exe"
                }
                .to_owned(),
                vec![
                    "-NoProfile".to_owned(),
                    "-NonInteractive".to_owned(),
                    "-Command".to_owned(),
                    format!("{PS_PRELUDE}{command}"),
                ],
                None,
                codepage::UTF8,
            ),
        },
        Command::Program {
            program,
            args,
            raw_cmdline,
        } => (
            program.clone(),
            args.clone(),
            raw_cmdline.clone().filter(|s| !s.is_empty()),
            spec.codepage.filter(|c| *c > 0).unwrap_or(host_codepage),
        ),
    };
    let (stdin_mode, payload) = match &spec.stdin {
        Stdin::None => ("none", Vec::new()),
        Stdin::Text(t) => ("inline", codepage::encode(t, cp)?),
        Stdin::Bytes(b) => ("inline", b.clone()),
        Stdin::Stream => ("stream", Vec::new()),
    };
    let env: Map<String, Value> = spec
        .env
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    let mut body = Map::new();
    body.insert("program".into(), json!(program));
    body.insert("args".into(), json!(args));
    body.insert("raw_cmdline".into(), json!(raw));
    body.insert(
        "cwd".into(),
        json!(spec.cwd.clone().filter(|s| !s.is_empty())),
    );
    body.insert("env".into(), Value::Object(env));
    body.insert("stdin".into(), json!(stdin_mode));
    if spec.timeout_sec > 0 {
        body.insert(
            "timeout_ms".into(),
            json!(spec.timeout_sec.saturating_mul(1000)),
        );
    }
    if let Some(r) = spec.run_as.as_ref().filter(|s| !s.is_empty()) {
        body.insert("run_as".into(), json!(r));
    }
    body.insert("elevated".into(), json!(spec.elevated));
    body.insert("codepage".into(), json!(cp));
    if let Some(m) = spec.max_output_bytes.filter(|m| *m > 0) {
        body.insert("max_output_bytes".into(), json!(m));
    }
    body.insert(
        "label".into(),
        json!(spec
            .label
            .clone()
            .unwrap_or_else(|| session_label.to_owned())),
    );
    Ok(ExecRequest {
        body: Value::Object(body),
        payload,
        codepage: cp,
        stdin_mode,
    })
}

/// `read_file` (9.5) as `Get-RemoteFile` sends it: `offset` 0 and `length` null by default.
pub fn read_file(path: &str, offset: u64, length: Option<u64>, chunk_bytes: u64) -> Value {
    json!({ "path": path, "offset": offset, "length": length, "chunk_bytes": chunk_bytes })
}

/// One `write_file` chunk (9.6) as `Send-RemoteFile` sends it; `sha256` only on the final one.
pub fn write_file(
    path: &str,
    mode: &str,
    write_id: &str,
    offset: u64,
    is_final: bool,
    total: u64,
    sha256: Option<&str>,
) -> Value {
    let mut b = json!({
        "path": path, "mode": mode, "write_id": write_id, "offset": offset,
        "final": is_final, "total_size": total,
    });
    if let Some(h) = sha256 {
        b["sha256"] = json!(h);
    }
    b
}

/// `write_stdin` (9.4).
pub fn write_stdin(job_id: &str, close: bool) -> Value {
    json!({ "job_id": job_id, "close": close })
}

/// `list_processes` (9.7) as `Get-RemoteProcess` sends it.
pub fn list_processes(
    scope: &str,
    name: Option<&str>,
    pid: Option<u64>,
    include_cmdline: bool,
    after_pid: Option<u64>,
) -> Value {
    json!({
        "scope": scope.to_lowercase(),
        "name": name.filter(|s| !s.is_empty()),
        "pid": pid.filter(|p| *p > 0),
        "include_cmdline": include_cmdline,
        "after_pid": after_pid,
    })
}

/// `kill_process` by pid with the `start_ft` guard (9.8).
pub fn kill_pid(pid: u64, start_ft: Option<u64>, tree: bool) -> Value {
    json!({ "pid": pid, "job_id": null, "start_ft": start_ft, "tree": tree })
}

/// `kill_process` by job (9.8).
pub fn kill_job(job_id: &str, tree: bool) -> Value {
    json!({ "pid": null, "job_id": job_id, "start_ft": null, "tree": tree })
}

/// `stream_output` (9.3).
pub fn stream_output(job_id: &str, stdout_seq: u64, stderr_seq: u64, detach: bool) -> Value {
    json!({ "job_id": job_id, "stdout_seq": stdout_seq, "stderr_seq": stderr_seq, "detach": detach })
}

/// Splits `data` into `write_stdin` / `write_file` payloads of at most `max` bytes. Empty data is
/// one empty chunk (an empty file is one final chunk; `close` may carry no payload).
pub fn chunks(data: &[u8], max: usize) -> Vec<&[u8]> {
    if data.is_empty() {
        return vec![&data[..0]];
    }
    data.chunks(max.max(1)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(command: Command) -> ExecSpec {
        ExecSpec {
            command,
            cwd: None,
            env: BTreeMap::new(),
            timeout_sec: 0,
            run_as: None,
            elevated: false,
            stdin: Stdin::None,
            codepage: None,
            max_output_bytes: None,
            label: None,
        }
    }

    #[test]
    fn cmd_caret_escaping() {
        // 17.7 / ConvertTo-WrapCmdOuterEscaped: the scan starts inside the quote opened just
        // before <Command> (after /s strips the outer pair, the first cmd.exe sees
        // `... /c "<Command>"`), so text before the first `"` of the command is quoted and is left
        // alone; each `"` of the command toggles the state, and every ^ & | < > ( ) outside quotes
        // gets a caret.
        assert_eq!(cmd_outer_escape("echo a&b"), "echo a&b");
        assert_eq!(cmd_outer_escape("dir | findstr x"), "dir | findstr x");
        assert_eq!(cmd_outer_escape("(echo 1)>out.txt"), "(echo 1)>out.txt");
        assert_eq!(cmd_outer_escape(r#"findstr "^" x"#), r#"findstr "^^" x"#);
        assert_eq!(
            cmd_outer_escape(r#"echo "a&b" & echo c"#),
            r#"echo "a^&b" & echo c"#
        );
        assert_eq!(
            cmd_outer_escape(r#"a "b" c "d&e|f<g>h(i)j^""#),
            r#"a "b" c "d^&e^|f^<g^>h^(i^)j^^""#
        );
        assert_eq!(cmd_outer_escape("echo %PATH%"), "echo %PATH%");
        assert_eq!(cmd_outer_escape(""), "");
        assert_eq!(
            cmd_raw_cmdline(r#"findstr "^" x"#),
            r#"/d /s /c "chcp 65001>nul && cmd.exe /d /s /c "findstr "^^" x"""#
        );
    }

    #[test]
    fn shell_bodies() {
        let r = execute(
            &spec(Command::Shell {
                shell: Shell::Cmd,
                command: "echo \"hi & ver\"".into(),
            }),
            437,
            "lbl",
        )
        .expect("body");
        assert_eq!(
            r.body,
            json!({
                "program": "cmd.exe", "args": [], "env": {}, "stdin": "none", "elevated": false,
                "raw_cmdline": "/d /s /c \"chcp 65001>nul && cmd.exe /d /s /c \"echo \"hi ^& ver\"\"\"",
                "cwd": null, "codepage": 65001, "label": "lbl",
            })
        );
        for (shell, prog) in [
            (Shell::PowerShell, "powershell.exe"),
            (Shell::Pwsh, "pwsh.exe"),
        ] {
            let r = execute(
                &spec(Command::Shell {
                    shell,
                    command: "Get-Date".into(),
                }),
                437,
                "",
            )
            .expect("body");
            assert_eq!(r.body["program"], json!(prog));
            assert_eq!(
                r.body["args"],
                json!(["-NoProfile", "-NonInteractive", "-Command",
                    "$u=New-Object System.Text.UTF8Encoding $false;[Console]::OutputEncoding=$u;$OutputEncoding=$u;Get-Date"])
            );
            assert_eq!(r.body["raw_cmdline"], Value::Null);
            assert_eq!(r.codepage, 65001);
        }
    }

    #[test]
    fn program_body_codepage_and_options() {
        let mut s = spec(Command::Program {
            program: "C:\\Windows\\System32\\cmd.exe".into(),
            args: vec!["/c".into(), "echo".into(), "x y".into()],
            raw_cmdline: None,
        });
        s.env.insert("WRAP_B".into(), "2".into());
        s.env.insert("WRAP_A".into(), "1".into());
        s.timeout_sec = 30;
        s.run_as = Some("restricted".into());
        s.max_output_bytes = Some(1000);
        s.cwd = Some("C:\\ci".into());
        s.label = Some("mine".into());
        let r = execute(&s, 850, "session").expect("body");
        assert_eq!(
            r.body,
            json!({
                "program": "C:\\Windows\\System32\\cmd.exe", "args": ["/c", "echo", "x y"],
                "raw_cmdline": null, "cwd": "C:\\ci", "env": {"WRAP_A": "1", "WRAP_B": "2"},
                "stdin": "none", "timeout_ms": 30000, "run_as": "restricted", "elevated": false,
                "codepage": 850, "max_output_bytes": 1000, "label": "mine",
            })
        );
        // Explicit code page wins over the host's.
        s.codepage = Some(1252);
        assert_eq!(
            execute(&s, 850, "").expect("b").body["codepage"],
            json!(1252)
        );
    }

    #[cfg(windows)]
    #[test]
    fn inline_stdin_uses_the_declared_codepage() {
        let mut s = spec(Command::Program {
            program: "cmd.exe".into(),
            args: vec![],
            raw_cmdline: None,
        });
        s.stdin = Stdin::Text("é\r\n".into());
        let r = execute(&s, 437, "").expect("body");
        assert_eq!(r.body["stdin"], json!("inline"));
        assert_eq!(r.payload, vec![0x82, b'\r', b'\n']);
        s.codepage = Some(1252);
        assert_eq!(
            execute(&s, 437, "").expect("b").payload,
            vec![0xE9, b'\r', b'\n']
        );
        // Under --shell the code page is 65001 and stdin is UTF-8.
        s.command = Command::Shell {
            shell: Shell::Cmd,
            command: "more".into(),
        };
        assert_eq!(execute(&s, 437, "").expect("b").payload, "é\r\n".as_bytes());
        s.stdin = Stdin::Stream;
        let r = execute(&s, 437, "").expect("b");
        assert_eq!(r.body["stdin"], json!("stream"));
        assert!(r.payload.is_empty());
    }

    #[test]
    fn chunking() {
        let data = vec![7u8; 2 * 1_048_576 + 5];
        let c = chunks(&data, 1_048_576);
        assert_eq!(c.len(), 3);
        assert_eq!(c[0].len(), 1_048_576);
        assert_eq!(c[2].len(), 5);
        let empty = chunks(&[], 1_048_576);
        assert_eq!(empty.len(), 1);
        assert!(empty[0].is_empty());
        assert_eq!(chunks(&data[..1_048_576], 1_048_576).len(), 1);
    }

    #[test]
    fn other_bodies() {
        assert_eq!(
            read_file("C:\\x", 0, None, 262_144),
            json!({"path": "C:\\x", "offset": 0, "length": null, "chunk_bytes": 262144})
        );
        assert_eq!(
            write_file("C:\\o", "create_new", "w", 0, true, 0, Some("e3b0")),
            json!({"path": "C:\\o", "mode": "create_new", "write_id": "w", "offset": 0, "final": true, "total_size": 0, "sha256": "e3b0"})
        );
        assert!(write_file("p", "append", "w", 0, false, 9, None)
            .get("sha256")
            .is_none());
        assert_eq!(
            list_processes("Session", None, None, false, None),
            json!({"scope": "session", "name": null, "pid": null, "include_cmdline": false, "after_pid": null})
        );
        assert_eq!(
            kill_pid(5012, Some(134_028_288_021_000_000), true),
            json!({"pid": 5012, "job_id": null, "start_ft": 134_028_288_021_000_000u64, "tree": true})
        );
        assert_eq!(
            kill_job("j", true),
            json!({"pid": null, "job_id": "j", "start_ft": null, "tree": true})
        );
    }
}
