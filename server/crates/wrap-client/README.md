# wrap-client

A standalone WRAP agent client: the library `wrap_client` and the command `wrap-client.exe`.
It speaks exactly the wire protocol, the host validation (PROTOCOL.md 5.6), the enrollment
(5.10) and the client rules (17.1, 17.4, 17.5, 17.7) of the `WrapClient` PowerShell module, so an
automation agent can call `wrap-client.exe` directly, without PowerShell. A certificate paired by
`Request-WrapEnrollment` works with `wrap-client --cert-thumbprint`, and one enrolled by
`wrap-client enroll` works with `Connect-WrapSession -Certificate <thumbprint>`.

What differs from the module's PowerShell wording (PROTOCOL.md 17.9): tokio + tokio-rustls
instead of a synchronous `SslStream` (17.1 rule 8 is a PowerShell constraint); a background reader
task instead of the reader runspace of 17.8 (it answers host heartbeats for the whole life of the
connection); a `rustls::sign::SigningKey` over `NCryptSignHash` for a certificate whose key lives
in CNG (ECDSA `r || s` converted to DER; RSA-PSS, or PKCS#1 v1.5 when only that is offered); and a
session file that carries the session across invocations.

## Build

```powershell
cd server
cargo build --release -p wrap-client      # target\release\wrap-client.exe
```

A single executable; it needs no PowerShell, no .NET and no installation. Windows 10 1809 /
Server 2019 or later (the host's floor). The library is written to build for other targets
without the CNG and certificate-store parts (PEM credentials only); that build is not verified.

```powershell
# Pair once (prints the token for `wrapd pair approve`), saving a connection profile:
wrap-client --host build-07:9727 --trust-root C:\agent\trust enroll --name ci-07 --save-connection
# Then, with the profile (%LOCALAPPDATA%\WRAP\connection.json) supplying host, trust and certificate:
wrap-client --json exec --shell cmd "git -C C:\ci\repo status"
wrap-client --json put .\build.zip C:\ci\out\build.zip --write-mode overwrite
wrap-client --json get C:\ci\out\report.xml .\report.xml
```

## Connecting with an access key

The host's operator gives you one file (PROTOCOL.md 5.12); nothing else is needed.

```powershell
wrap-client --access .\my-agent.wrapkey --json exec --shell cmd "hostname"              # the file holds the key
wrap-client --access .\laptop.wraphost --identity $HOME\.ssh\id_ed25519 hello           # your own key
wrap-client --host 100.64.1.2 --host-key <fp> --identity .\my.key hello                 # no file at all
```

| Option | Meaning |
|---|---|
| `--access <file>` | the access file; also read from `WRAP_ACCESS`. Its addresses are tried in order |
| `--identity <file>` | your private key: OpenSSH (Ed25519, ECDSA P-256 or P-384, no passphrase) or PKCS#8 PEM; also read from `WRAP_IDENTITY` |
| `--host-key <fp>` | the host's key fingerprint from `wrapd status`; without it (and without a file) the client shows the key it was offered and does not connect |
| `keygen <file>` | makes `<file>` and `<file>.pub`; give the `.pub` to the host (`wrapd key add`) |

Relay and wait mode need certificates.

## Connecting with a certificate

| Option | Meaning |
|---|---|
| `--host <addr:port>` | listen mode: the host's address (default port 9727), or `wrap://host/<name>` |
| `--host-uri wrap://host/<name>` / `--host-name <name>` | the URI the host certificate must carry (derived from `--host` when that is a name) |
| `--mode listen\|relay\|wait` | listen (default); relay: `--relay <addr:port> --relay-uri wrap://relay/<name>` (`--relay-pin <fp>`); wait (direct dial): `--listen-port <n>`, the host dials in |
| `--trust-root <dir>` | `root.crt`, `hosts-ca.crt` (and `relays-ca.crt` for relay mode): PEM, exactly one certificate per file; or `--root`, `--hosts-ca`, `--relays-ca` |
| `--host-pin <fp>` | optional host leaf fingerprints (SHA-256 hex), repeatable |
| `--cert-thumbprint <sha1>` | a certificate in `Cert:\CurrentUser\My` (`--machine-store`: `LocalMachine\My`) with a CNG key, possibly non-exportable |
| `--cert <pem> --key <pem>` | a certificate PEM and a PKCS#8 key PEM |
| `--connection <file>` | a connection profile (env `WRAP_CONNECTION`); without `--host` the setup wizard's `%LOCALAPPDATA%\WRAP\connection.json` is read when present. Options override profile fields |

Every trust refusal of 17.6 (a missing file, a file with more or fewer than one certificate, an
intermediate not issued by `root.crt`) happens before a socket is opened. The host is accepted
only when its leaf chains to `root.crt` through exactly the configured class intermediate, carries
an extendedKeyUsage extension that names serverAuth (a leaf without the extension is refused,
as `Test-WrapEku` refuses it) and exactly one `wrap://` URI SAN equal to the expected URI, and
matches the pins.

Global options: `--json`, `--label <s>` (hello and execute label), `--max-retries <n>` (default
5), `--timeout <sec>` (limit of the connection and the verb; the cleanup after it, below, is
bounded separately), `--session <file>`, `-v` / `-vv` (diagnostics / frame trace on stderr).
They may follow any subcommand, except after the command words of `exec --shell`: everything
from the first command word on is the remote command line, so options must come before it. A
global option name after it (`exec --shell cmd del x --session s.json`) is refused with a usage
error instead of being sent; `--` before the command sends it as is
(`exec --shell cmd -- echo --json` runs `echo --json`).

## Commands

| Command | Verb | Notes |
|---|---|---|
| `enroll [--name <agent>]` | `enroll`, `enroll_poll` | prints the token and `wrapd pair approve <token>`; polls until issued/denied/not_found/`--timeout` (default 900). `--key-store cng` (default on Windows: persisted non-exportable key in the user KSP, certificate in `Cert:\CurrentUser\My`, friendly name `WRAP agent <principal>`) or `--key-store file --out <dir>` (`<name>.crt` + `<name>.key`, ACL current user only; ECDSA only). `--key-algorithm ecdsa\|rsa`, `--poll-seconds` (3), `--save-connection [<file>]`. The key is deleted on any failure and on Ctrl+C. The key file is created owner-only (protected DACL, no sharing) from its first moment, and an `--out` directory the command creates is owner-only too. `--save-connection` names a trust directory in the profile: `--trust-root`, else the directory of `--root`/`--hosts-ca` when they are `root.crt` and `hosts-ca.crt` side by side, else the existing profile's; with none, or a profile that does not load, it is refused before any key is created. A profile that cannot be written after the enrollment succeeded is reported as `connection_error` next to the success object (exit 0) |
| `hello` | `hello` | principal, host, policy, limits, `heartbeat_ms`, `grace_ms`, `codepage`, `sid`, `resumed` |
| `exec` | `execute` | `--program <p> [--arg <a>]... [--raw-cmdline <s>]` or `--shell cmd\|powershell\|pwsh <command>` (options before the command); `--cwd`, `--env K=V`, `--run-as`, `--elevated`, `--exec-timeout <sec>`, `--stdin-text`, `--stdin-file` (inline, at most `max_payload` = 1 048 576 bytes; larger is a usage error, use `--stdin-stream`), `--stdin-stream`, `--codepage`, `--max-output-bytes`, `--no-wait`, `--binary` |
| `output <job_id>` | `stream_output` | from the stored cursor; `--follow` waits for the exit; `--from-start`. Text mode exits with the job's exit code once the exit arrived (as text-mode `exec`), 0 while it runs |
| `stdin <job_id>` | `write_stdin` | `--text <s> [--newline]`, `--file <f>`, `--close` |
| `get <remote> <local\|->` | `read_file` | `--offset`, `--length`, `--chunk-bytes`; written to `<local>.wrap-part`, SHA-256 and length verified, then renamed; the `.wrap-part` is removed on every failure, `--timeout` and Ctrl+C included |
| `put <local> <remote>` | `write_file` | `--write-mode create-new\|overwrite\|append` (default create-new; named `--write-mode` because `--mode` is the connection mode) |
| `ps` | `list_processes` | `--scope session\|all` (default **session**: only this session's processes), `--name`, `--pid`, `--cmdline` |
| `kill` | `kill_process` | `--pid <n>` (the start-time guard is looked up first; `--scope`), or `--job <id>`; `--no-tree` |
| `ping` | `heartbeat` | round trip time |
| `goodbye` | `goodbye` | with `--session`: ends that session and deletes the file; without: a probe (connect, hello, goodbye) |

Request bodies are those of the module for the same call (17.7): `--shell` sends the bare names
`cmd.exe`, `powershell.exe`, `pwsh.exe`, the UTF-8 prelude, the `chcp 65001` second `cmd.exe`
and its caret escaping, code page 65001; `--program`/`--arg` are sent verbatim and the code page
is always explicit (`--codepage` or the host's `hello.host.codepage`); text stdin is encoded with
the declared code page. `exec --dry-run` prints the body and its argument digest without
connecting.

## Sessions across invocations

Without `--session` every command is one-shot: connect, hello, the verb, goodbye, `close_notify`.
Running jobs are terminated by that goodbye (after the host's kill grace). This holds when the
command fails or is cut short too: after `--timeout` or Ctrl+C the goodbye goes out on the open
connection, or, when that connection is dead (or a frame write was cut), on a new connection
that resumes the session; this cleanup is bounded at 5 s and a second Ctrl+C abandons it (the
session then expires after `grace_ms`). So a timed-out command never leaves a detached session
running its job and counting against `max_sessions`.

With `--session <file>` the file holds the host URI, `sid`, label, per-job cursors and code
pages, and the jobs whose stdin is open. It is locked exclusively for the whole invocation (a
second process gets `session_in_use`). When it names a session, `hello` carries `resume_sid` and
`resume_streams`; at the end the client does **not** say goodbye: it sends `close_notify`, the
session detaches for `grace_ms` (reported in the output) and the file is rewritten. A resume that
comes back `resumed:false` is reported (`lost_session`): the old jobs are gone. `exec --no-wait`,
`exec --stdin-stream`, `output`, `stdin` and `kill --job` need `--session`.

A session command that fails, whether cut short by `--timeout` or Ctrl+C or failing on its own
(for example a connection lost beyond the retry budget), stops only the connection and the verb:
the file is still rewritten and the connection detached (with `close_notify` when it is intact,
which can add up to 5 s), so the session survives. The error object then carries `session` and,
when the command had started a job (an `exec` cut short while waiting for the exit, or whose
connection was lost after the host had accepted it), `job_ids`: the job runs on in the session
and `output <job_id>` and `kill --job` reach it. In `--json` mode the cursors are not advanced
past output that was received but never printed, so the next `output` delivers it; in text mode
what was printed counts as delivered. This makes `output <job_id> --follow --timeout <s>` a
polling primitive.

```
wrap-client --session s.json --json exec --stdin-stream --program cmd.exe --arg /c --arg more
wrap-client --session s.json --json stdin <job_id> --text "hello" --newline --close
wrap-client --session s.json --json output <job_id> --follow
wrap-client --session s.json --json goodbye
```

## Protocol behaviour

Ids, `seq` and `ts` are the client's. A request is retried with the same `op`, `id`, body and
payload (fresh `seq`/`ts`) only for `err.retryable == true`, with full-jitter backoff (base 1 s,
cap 30 s) up to `--max-retries`; `unknown_outcome`, `id_too_old`, `id_conflict` are never
retried, and an `execute` whose exit reason is `session_closed`, `service_stop` or `unknown` is
never reissued. Reads and writes time out after 3 x `heartbeat_ms` (60 s before `hello`); a dead
connection during a call is replaced (reconnect, `hello{resume_sid, resume_streams}`) and the
same id is sent again. A host `goodbye` is drained (17.5): `idle` resumes transparently,
`service_stop` returns a terminal result that arrived or resumes, `superseded` on a connection
this client did not replace is a takeover error, `policy`/`revoked`/`limit` end the session: a
call whose terminal frame (the exit event of the job the host terminated, a success response)
arrived during the drain returns that result (an `execute` with reason `session_closed`, exit 6);
only a call still in flight after the drain fails with the session-closed error. Every orderly
disconnect sends `close_notify`; a dead connection (one that failed during the drain too) is only
dropped. A request that cannot be framed (over `max_header`/`max_payload`) is a usage error
(`frame_too_large`) before anything is written; it never looks like a lost connection. A
`write_file` transfer the host lost (`not_found` for a later chunk, or for a first chunk that had
to be re-sent after a reconnect) restarts with a new `write_id`; a first-attempt `not_found` is
final. Output that never reached the client (a replay that starts after the cursor, an evicted
capture, `last_*_seq` of the exit beyond the cursor) is reported as `gap: true` by `exec` as by
`output`. After a resume the host replays every resumed job at once; `output` events of a job
that arrive while another call is waiting are kept in order (the cursor is not advanced) and
delivered before that job's next `stream_output`, which then asks only for what follows.

## Output

`--json`: stdout carries exactly one JSON object per command (enroll: one
`{"event":"token",...}` line as soon as the token is known, then the final object); diagnostics
go to stderr. Success objects carry `"ok":true`, errors are
`{"ok":false,"error":{"kind","code","message","retryable"}}`. With `--session` the object has a
`session` member `{file, sid, resumed, lost_session, grace_ms}`, and a failed command's object
also `job_ids` (above). A failed `exec` whose request reached the host and was not refused names
its job in `error.job_id` (plus `error.accepted: true` when the host had answered with a pid):
the job may be running. A side-effecting request (`exec`, `stdin`, `put`, `kill`) that reached the
host before its connection was lost beyond the retry budget fails with exit 3 and
`retryable: false`: it may have taken effect, so do not simply run the command again; with
`--session`, `output <job_id>` shows what became of the job. Usage errors name the missing or
unexpected arguments in `message`.

| Command | JSON fields |
|---|---|
| `hello` | the `hello` response body plus `codepage` |
| `exec` | `job_id`, `pid`, `codepage`, `exit_code`, `reason`, `duration_ms`, `stdout`, `stderr` (decoded with the declared code page), `stdout_bytes`, `stderr_bytes`, `stdout_sha256`, `stderr_sha256`, `truncated`, `gap`, `outcome_unknown`; `--binary`: `stdout_base64`, `stderr_base64`; `--no-wait`: `job_id`, `pid`, `codepage`, `stdin`, `running` |
| `output` | as `exec`, plus `state` (`running`, `completed`, `unknown`) |
| `stdin` | `job_id`, `bytes_written`, `closed` |
| `get` | `path`, `local`, `size`, `mtime_ms`, `offset`, `bytes`, `sha256` (`-`: `data_base64`) |
| `put` | `path`, `committed`, `bytes_written`, `sha256`, `write_id` |
| `ps` | `scope`, `processes` (the 9.7 entries; `start_ft` is a 64-bit integer) |
| `kill` | `killed`, `already_exited`, `not_found` |
| `ping` | `rtt_ms`, `host_ts`, `uptime_ms`, `inflight`, `session_deadline_ms` |
| `goodbye` | `sid`, `ended` |
| `enroll` | first line `{"event":"token","token","request_id","principal","host","expires_ms","wait_until_ms","approve"}`; then `principal`, `request_id`, `not_after_ms`, `fp`, `key_store`, `thumbprint` + `key_name` (cng) or `cert_file` + `key_file` (file), `connection_file` |

The command's own arguments (`exec` command and stdin source, the `put` source file, `stdin`
data options, `--chunk-bytes`) are checked before anything is sent: a usage error never opens a
connection.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success; JSON-mode `exec`: the job ran and reported an exit, whatever its code |
| 2 | usage (bad options, unreadable local input, `session_in_use`) |
| 3 | connection, TLS or trust failure (also a connection lost beyond the retry budget; with `retryable:false` and, for `exec`, `job_id`, the request may have taken effect) |
| 4 | `auth_failed`, `auth_clock`, `revoked`, `unsupported_version`, `policy_denied`, `path_denied`, `elevation_*` |
| 5 | `not_found`, `exists` |
| 6 | outcome unknown: `unknown_outcome`, `id_too_old`, `id_conflict`, or an `execute` whose reason is `session_closed`/`service_stop`/`unknown` (verify externally before running the work again) |
| 7 | other protocol errors (including `id_in_future` and retryable codes after the retry budget) |
| 8 | `timeout` (the wire code after the retry budget, or `--timeout`) |
| 9 | session closed (`goodbye` `policy`/`revoked`/`limit`) or taken over (`superseded`) |
| 130 | interrupted (Ctrl+C) |

Text-mode `exec` behaves like ssh: the process exits with the remote exit code when it is
0..=254; larger codes (NTSTATUS values such as `0xC000013A`) become 254; 255 means a client-side
failure or an indeterminate outcome (the error class is on stderr; use `--json` for the codes
above). Text-mode `output` follows the same rule once the job's exit has arrived (so
`exec --no-wait` followed by `output --follow` reports the job's code); while the job runs, or
when it is unknown, it exits 0.

## Library

```rust
use std::path::Path;
use std::sync::Arc;
use wrap_client::body::{Command, ExecSpec, Shell, Stdin};
use wrap_client::client::{BufferSink, Client, ClientOptions};
use wrap_client::creds::{Credential, CredentialSource};
use wrap_client::transport::{Endpoint, Mode};
use wrap_client::trust::TrustMaterial;

let trust = Arc::new(TrustMaterial::from_dir(Path::new(r"C:\agent\trust"), false)?);
let credential = Credential::load(&CredentialSource::Store { thumbprint: thumb, machine: false })?;
let mut c = Client::new(ClientOptions {
    endpoint: Endpoint {
        mode: Mode::Listen { addr: "build-07:9727".into() },
        host_uri: "wrap://host/build-07".into(),
        host_pins: Vec::new(),
        trust,
        credential: Some(credential),
    },
    client_id: wrap_client::client_id(),
    label: "my-agent".into(),
    max_retries: 5,
});
c.connect().await?;
let spec = ExecSpec {
    command: Command::Shell { shell: Shell::Cmd, command: "ver".into() },
    cwd: None, env: Default::default(), timeout_sec: 0, run_as: None, elevated: false,
    stdin: Stdin::None, codepage: None, max_output_bytes: None, label: None,
};
let mut out = BufferSink::default();
let r = c.execute(&spec, false, &mut out).await?;   // r.exit_code(), r.reason(), out.stdout
c.goodbye("done").await?;
```

`Client` keeps the protocol state in `client.state` (`sid`, cursors, jobs), which is what the
session file persists; set it before `connect` to resume. `wrap_client::enroll::enroll` is the
enrollment of 5.10.

## Tests

- `cargo test -p wrap-client`: unit tests (5.6 verifier, trust directory refusals, ECDSA
  `r || s` to DER, cmd escaping and the prelude, chunking, code pages, session file, profile,
  exit-code mapping) and in-process integration tests against `wrapd::app::start` dev hosts:
  `tests/session.rs` (every verb through the library; a connection dropped between calls and one
  cut during an `execute`, resumed with the same id and run once; takeover; service stop),
  `tests/cli.rs` (every verb through `wrap-client.exe --json`, the JSON shapes and exit codes,
  the `--session` flow across processes, `--timeout` on a session command, enrollment into files
  and into CNG approved with `wrapd::enroll::cli::approve`), `tests/enroll_cng.rs` (ECDSA and
  RSA keys in CNG signing the first session), `tests/topologies.rs` (relay mode through an
  in-process `wrap-relay`, wait mode), `tests/fake_host.rs` (a scripted TLS fake host for what a
  real host does only by accident: an accepted `exec` and an `output --follow` whose connection is
  lost beyond the retry budget, goodbye `policy` with the exit inside the drain, oversized
  requests, a re-sent first `write_file` chunk the host discarded, a `get` cut by `--timeout`).
  Every CNG key and certificate a test creates is named
  `wrapcli-test-*` and removed. The tests that start processes run one at a time
  (`common::serial`): `std::process::Command` inherits every inheritable handle of the test
  process, including the child pipe ends an in-process host holds inheritable while it creates a
  job, which would keep that job's pipes open.
- `client/tests/Invoke-WrapClientParity.ps1` (PowerShell 7, with Windows PowerShell 5.1 present):
  against the dev hosts of `New-WrapTestEnvironment.ps1`, the module and `wrap-client` send the
  same request bodies (one ledger `arg_digest` per call, PROTOCOL.md 20.2 test 64) and use each
  other's certificates (test 65). It needs `cargo build -p wrapd -p wrap-relay -p wrap-client
  --examples` (the `ledger-digest` example reads the host's ledger).

## Limitations

- `--key-store file` writes ECDSA keys only; RSA agent keys stay in CNG. `--cert`/`--key` take a
  PKCS#8 PEM; a PFX must be imported into the store and used by thumbprint.
- Wait mode accepts one dial per command (like `Connect-WrapSession -Mode Wait`); a failed
  handshake on it is an error, not a reason to wait for the next dial.
- The first connection of a command is not retried (as `Connect-WrapSession`); retries and
  reconnects apply within a call.
