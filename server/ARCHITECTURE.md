# WRAP server workspace — architecture

This document is the implementer's map of the `server/` Cargo workspace. The protocol itself is
defined in [docs/PROTOCOL.md](../docs/PROTOCOL.md) (section numbers below refer to it); this file
says how the code is organised, which module owns which responsibility, what the shared interfaces
are, and the conventions every module follows. When this file and the spec disagree, the spec wins
and this file is wrong.

## 1. Crates

```
server/
  Cargo.toml                 workspace; shared [workspace.dependencies] and lints
  rust-toolchain.toml        stable, x86_64-pc-windows-msvc
  crates/
    wrap-proto/              platform-independent protocol library (no Windows APIs)
    wrapd/                   the Windows host service (cfg(windows) only)
    wrap-relay/              the relay (Linux and Windows)
```

| Crate | Builds on | Depends on | Purpose |
|---|---|---|---|
| `wrap-proto` | all platforms | serde, serde_json, sha2, tokio (io only), bytes | framing, envelope, ids, canonical JSON, `arg_digest`, audit hash chain, typed message bodies, URIs, fingerprints, default constants. Shared so `wrapd` and `wrap-relay` can never disagree on bytes. |
| `wrapd` | Windows only | wrap-proto, tokio, rustls, redb, windows, windows-service, … | the host |
| `wrap-relay` | all platforms | wrap-proto, tokio, rustls | the relay |

### Dependency versions (workspace-wide)

```toml
tokio = { version = "1", features = ["full"] }
tokio-util = { version = "0.7", features = ["rt"] }
tokio-rustls = "0.26"
rustls = { version = "0.23", default-features = false, features = ["aws-lc-rs", "std", "tls12", "logging"] }
rustls-pki-types = "1"
rustls-pemfile = "2"
rustls-webpki = { version = "0.103", features = ["aws-lc-rs"] }   # must resolve to >= 0.103.10 (GHSA-pwjx-qhcg-rvj4)
x509-parser = "0.17"
rcgen = { version = "0.13", features = ["pem", "x509-parser"] }
redb = "2"
serde = { version = "1", features = ["derive"] }
serde_json = "1"                      # never enable preserve_order: canonical JSON needs sorted keys
toml = "0.8"
sha2 = "0.10"
hex = "0.4"
base64 = "0.22"
rand = "0.8"
bytes = "1"
arc-swap = "1"
parking_lot = "0.12"
globset = "0.4"
notify = "8"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter", "fmt"] }
clap = { version = "4", features = ["derive"] }
thiserror = "2"
anyhow = "1"
time = { version = "0.3", features = ["formatting", "macros"] }
windows-service = "0.8"
windows = { version = "0.61", features = [ ...listed in crates/wrapd/Cargo.toml... ] }
```

If a version above does not resolve, choose the nearest that does and record it here.

## 2. `wrap-proto` public API

Everything below is `pub`. Names are fixed; other crates code against them.

```rust
// ids.rs
pub struct RequestId([u8; 16]);          // 32 lowercase hex: 12 hex unix-ms (48-bit BE) + 20 hex random (7.3)
impl RequestId { pub fn new_now() -> Self; pub fn with_time(ms: i64) -> Self;
                 pub fn embedded_time_ms(&self) -> i64; pub const ZERO: RequestId; }
impl Display/FromStr/Serialize/Deserialize (the 32-hex string form); Eq/Hash/Ord.
pub struct Sid([u8; 16]);  impl Sid { pub fn random() -> Self }  // same string form
pub fn random_hex(n_bytes: usize) -> String;

// uri.rs
pub enum Class { Host, Agent, Relay }
pub struct WrapUri { pub class: Class, pub name: String }   // name: ^[A-Za-z0-9._-]{1,64}$
impl Display/FromStr/Serialize/Deserialize ("wrap://host/<name>")

// fingerprint.rs
pub fn fp_of_der(der: &[u8]) -> String;   // lowercase hex SHA-256 of the DER (5.4)

// canonical.rs
pub fn canonical_json(v: &serde_json::Value) -> Vec<u8>;   // sorted keys at every level, compact, UTF-8, shortest ints
pub fn sha256_hex(bytes: &[u8]) -> String;
pub fn arg_digest(op: &str, body: &serde_json::Value, payload: &[u8]) -> String;
   // body with null/absent members removed, then "__op": op and "__pay": sha256_hex(payload) appended, canonicalised, hashed (10.2)

// envelope.rs
pub enum Kind { Req, Res, Evt }                               // serde lowercase
pub enum Evt { Output, Exit, Chunk, Done, Goodbye }           // serde lowercase
pub enum ErrorCode { BadRequest, UnsupportedVersion, FrameError, AuthFailed, AuthClock, Revoked, PolicyDenied,
    PathDenied, NotFound, Exists, LimitExceeded, QuotaExceeded, Busy, Timeout, IdConflict, IdTooOld, IdInFuture,
    UnknownOutcome, OutOfOrder, StaleTarget, ElevationRequired, ElevationUnavailable, Superseded, Cancelled,
    ShuttingDown, ResumeFailed, Internal }                     // serde snake_case; fn retryable(self) -> bool per 7.7
pub struct ErrorObject { pub code: ErrorCode, pub message: String, pub retryable: bool, pub details: Option<Value> }
impl ErrorObject { pub fn new(code: ErrorCode, message: impl Into<String>) -> Self }  // retryable filled from code
pub struct Envelope { pub v: u32, pub kind: Kind, pub id: Option<RequestId>, pub op: String, pub sid: Option<Sid>,
    pub seq: u64, pub ts: i64, pub pay: u64, pub body: Value, pub ok: Option<bool>, pub err: Option<ErrorObject>,
    pub evt: Option<Evt> }                                     // Option fields skipped when None; unknown fields ignored
impl Envelope {
    pub fn req(op: &str, id: RequestId, sid: Option<Sid>, body: Value) -> Self;     // seq/ts filled by the writer
    pub fn res_ok(req: &Envelope, body: Value) -> Self;
    pub fn res_err(req_id: RequestId, op: &str, sid: Option<Sid>, err: ErrorObject) -> Self;
    pub fn evt(op: &str, id: Option<RequestId>, sid: Option<Sid>, evt: Evt, body: Value) -> Self;
    pub fn body_as<T: DeserializeOwned>(&self) -> Result<T, ErrorObject>;           // bad_request on failure
}
pub const MAX_DEPTH: usize = 8;  pub fn json_depth(v: &Value) -> usize;

// frame.rs
pub const MAGIC: [u8; 3] = *b"WRP"; pub const FRAME_VERSION: u8 = 1;
pub struct Caps { pub max_header: u32, pub max_payload: u32 }   // Default = 65536 / 1_048_576
pub struct Frame { pub envelope: Envelope, pub payload: Bytes }
pub enum FrameError { Io(std::io::Error), Eof, BadMagic, BadVersion(u8), HeaderLen(u32), PayloadLen(u32),
    Utf8, Json(String), Depth, PayMismatch { pay: u64, pay_len: u32 }, MissingField(&'static str) }
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, caps: &Caps) -> Result<Frame, FrameError>;
pub fn encode_frame(env: &Envelope, payload: &[u8], caps: &Caps) -> Result<Vec<u8>, FrameError>;
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, env: &Envelope, payload: &[u8], caps: &Caps) -> Result<(), FrameError>;
pub fn decode_header(h: &[u8; 12]) -> Result<(u32, u32), FrameError>;
pub struct SeqTracker { ... }  // per-direction: next_out() -> u64; check_in(seq) -> Result<(), FrameError> (gap/repeat)

// messages.rs — typed bodies, all `#[derive(Serialize, Deserialize, Clone, Debug)]`, with serde defaults
//   matching section 9. Enums: StdinMode{None,Inline,Stream}, RunAs{Runner,Restricted,Service,User(String)}
//   (serialised "runner" | "restricted" | "service" | "user:<name>"), ExitReason{Exited,TimedOut,Killed,LimitMemory,
//   LimitCpuTime,LimitProcessCount,SessionClosed,ServiceStop,Unknown}, Channel{Stdout,Stderr}, WriteMode{CreateNew,
//   Overwrite,Append}, Scope{Session,All}, GoodbyeReason{ServiceStop,Idle,Superseded,Policy,Revoked,Limit},
//   RelayRole{Host,Agent}, ServiceProfile{System,Virtual}, QuotaEnforcement{Advisory,Hard}, JobState{Running,
//   Completed,Unknown}.
//   Structs: HelloReq, HelloRes, HostInfo, PrincipalInfo, HelloPolicy, HelloLimits, HelloJob, ResumeStream,
//   ExecuteReq, ExecuteRes, ExitInfo, OutputEvt, StreamOutputReq, StreamOutputRes, Available, WriteStdinReq,
//   WriteStdinRes, ReadFileReq, ReadFileRes, ChunkEvt, DoneEvt, WriteFileReq, WriteFileRes, ListProcessesReq,
//   ListProcessesRes, ProcessEntry, KillProcessReq, KillProcessRes, HeartbeatRes, GoodbyeReq, GoodbyeEvt,
//   RelayRegisterReq/Res, RelayOpenReq, RelayConnectReq/Res, RelayDataReq/Res, RelaySealReq/Res.
//   Field names and defaults exactly as the spec tables (9.x, 14.3).

// audit.rs — shared by host and relay
pub const ZERO_HASH: &str = "000…0" (64 zeros);
pub fn record_hash(record: &serde_json::Map<String, Value>) -> String;   // canonical JSON of record minus "hash" (15.4)
pub struct Chain { pub seq: u64, pub prev: String }   // Chain::genesis(); Chain::resume(last_seq, last_hash)
impl Chain { pub fn append(&mut self, mut record: Map<String, Value>) -> Map<String, Value> }  // sets seq, prev, hash
pub fn verify_records<'a>(records: impl Iterator<Item = &'a Map<String, Value>>) -> Result<ChainSummary, ChainError>;
   // recomputes hash, checks prev linkage and seal.cumulative_hash; ChainError names the first divergent seq

// limits.rs — every default of table 18 as a `pub const`, named like the table (e.g. MAX_PAYLOAD, HEARTBEAT_MS,
//   GRACE_MS, LEDGER_TTL_MS, SKEW_ALLOWANCE_MS, OUTPUT_CHUNK_BYTES, FLUSH_BYTES, FLUSH_MS, RING_BUFFER_BYTES, …).

// time.rs
pub fn now_ms() -> i64;
```

Tests in `wrap-proto` must include: the hex dump of 6.8 round-trips byte for byte; the request-id
example of 7.3 decodes to the stated time; the audit chain of 15.6 reproduces the four stated
hashes exactly; `arg_digest` is insensitive to key order and to absent-vs-null; frame caps and
sequence gaps are rejected; every example message of the spec deserialises into its typed body.

## 3. `wrapd` module map

The per-module public interfaces (types and signatures the owners code against) are in
[INTERFACES.md](INTERFACES.md); this section gives the responsibilities.

`wrapd` is a library crate (`src/lib.rs`) plus a thin `src/main.rs` so that integration tests can
drive it in-process. Every module name below is a directory or file under `crates/wrapd/src/`.

| Module | Owns | Key items |
|---|---|---|
| `config` | `wrapd.toml` model (16.14), validation at start (unknown key / wrong-mode table / out-of-range = startup error), defaults from `wrap_proto::limits` | `Config`, `Mode { Listen, DirectDial, Relay }`, `Config::load(path) -> Result<Config, ConfigError>` |
| `tls` | rustls `ServerConfig` behind `ArcSwap`, `WrapClientVerifier` (5.5: CRL staleness, notBefore tolerance, `cert_time` deferral, lifetime cap), CRL loading/watching, host cert/key reload, `peer_identity(conn) -> PeerIdentity { uri, fp, subject, cert_time_invalid }` | `TlsState`, `WrapClientVerifier`, `CrlState` |
| `policy` | `policy.toml` model (13.3), `[defaults]` merge, rule matching by glob, effective policy per profile, `env` filtering + protected set (13.6), program resolution + load-time checks (13.5), hot reload with last-known-good and live-session re-match (13.8), digest | `Policy`, `Rule`, `EffectiveRule`, `PolicyState` (ArcSwap), `PolicyEvent::Reloaded` broadcast |
| `authz` | path canonicalisation pipeline (13.4) on top of `win::paths`: syntactic pre-check, impersonated open, final path, root check, final-component rules | `canonicalize(req_path, roots, identity) -> Result<CanonicalPath, ErrorObject>` |
| `ledger` | redb store keyed by (principal, request id) (10.2); write-ahead API; retry decision (10.5); TTL GC (10.6); crash reconciliation (10.7); write_id transfer discard | `Ledger`, `Entry`, `State`, `Ledger::admit(principal, id, op, digest) -> Admission { Fresh(Guard) | Retry(Entry) | Conflict | TooOld | InFuture }` |
| `audit` | append-only writer (15.1: FILE_APPEND_DATA handle, fsync policy, rotation), record builders for all 17 types (15.5), redaction (15.9), seals (15.7), Event Log mirror (16.12, behind a trait with a no-op impl for console mode), `verify-audit`, countersign records, capture files | `AuditLog`, `AuditEvent` builders, `EventLogSink` trait |
| `output` | per-job per-channel ring buffer (11.4), flush rule (65 536 B / 50 ms), retention store files (11.7), replay from cursors with the event index, hashing of the full stream (11.6), truncation | `JobOutput`, `RetentionStore`, `Cursor` |
| `session` | session manager and state machine (8.1–8.7), connection handling (frame loop, `SeqTracker`, `max_inflight`, heartbeats 8.4, idle timeout, goodbye ordering 9.10), resume/takeover (8.3), close sequence (8.6), per-session Job Object and scratch dir | `SessionManager`, `Session`, `Connection`, `SessionState` |
| `verbs` | one file per verb: decode body, authorize, ledger write-ahead, side effect, response/events (section 9). `execute.rs` owns the job lifecycle (12.2–12.4, 16.7), completion-port message mapping (12.1) | `dispatch(conn, env, payload)`; `Job` |
| `transport` | `listen` (TcpListener + pre-auth limits 12.8), `direct_dial` (outbound TCP, TLS server handshake, endpoint principal check 4.2, backoff), `relay_client` (control connection, register/open, data connections, countersign requests 14) | `Transport::run(ctx, shutdown)` |
| `win` | all Win32: `job` (Job Objects, completion port), `process` (CreateProcessAsUserW with attribute list: job list, handle list, mitigation policy; pipes), `token` (S4U via LSA, restricted tokens, elevation pipeline 16.3, default DACL, SIDs), `impersonate` (RAII guard + `impersonated(token, f)` = `spawn_blocking` wrapper, 16.4), `paths` (`GetFinalPathNameByHandleW`, `GetFileType`, reparse-point-safe directory traversal 12.5), `acl` (protected DACLs, service SID), `winsta` (16.6), `privileges` (16.2.1), `pipes`, `selftest` (16.5), `service` (SCM glue via windows-service, 16.10), `eventlog` (ETW provider for 16.12), `env` (`CreateEnvironmentBlock`), `vhdx` (hard quota, optional) | documented per file |
| `scratch` | session scratch dir create/ACL/quota walk/delete under the traversal rules (12.5, 12.6) | `Scratch` |
| `relay_countersign` | periodic `relay_seal` on the control connection, `countersign` audit records (14.7) | |
| `install` | installer/uninstaller steps of 16.13 (accounts, rights, directories + ACLs, service registration, SID type, failure actions, preshutdown, event manifest, scheduled task, firewall, LongPathsEnabled) | `wrapd install --profile system|virtual --mode …`, `wrapd uninstall` |
| `cert` | `wrapd cert …` subcommands with rcgen (5.10) | |
| `app` | wiring: `AppContext { config, policy, tls, ledger, audit, retention, sessions, shutdown: CancellationToken }`, startup sequence (self-tests → reconcile → audit genesis/unclean → transports), shutdown sequences (16.10) | `run(config, mode: RunMode) -> Result<()>` |
| `main` | clap: `run`, `service`, `install`, `uninstall`, `cert`, `verify-audit`, `audit-note` | |

### Run modes

- `wrapd service` — the SCM entry point (installed service). Profile is read from the process token.
- `wrapd run --config <file>` — console mode: same code path without the SCM, Ctrl-C = STOP. Used by
  the integration tests inside containers and by developers.
- `wrapd run --config <file> --dev` — console mode under an ordinary account (no SYSTEM, no S4U).
  Behaves as the `virtual` profile with the current user as the service identity: `run_as`
  `restricted` (restricted copy of the current token) and `service`; no runner account; the window
  station DACL step is skipped (same user); self-tests that need the service SID are reported as
  warnings instead of failures; `hello.service_profile` reports `virtual`. A loud warning is logged.
  Everything else (ledger, audit, policy, limits, Job Objects, transports) is real.

### Concurrency and safety conventions

- One tokio multi-thread runtime. Every Win32 call that impersonates runs inside
  `win::impersonate::impersonated(token, || …)` which is `spawn_blocking` + an RAII guard; **no
  `.await` while impersonating** (16.4). Clippy-visible rule: functions that take an
  `ImpersonationGuard` are never `async`.
- Child stdio: anonymous pipes read by blocking threads (`spawn_blocking`) that push `Bytes` into
  `output::JobOutput`; writes to stdin likewise. One reader thread per channel per running job is
  acceptable for v1 (`max_running_jobs` × 2 per session).
- All handles are wrapped in owned RAII types (`OwnedHandle`) created non-inheritable; the only
  inheritable handles are the three child pipe ends, passed through `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
- `unsafe` is confined to `win/*`; every `unsafe` block carries a `// SAFETY:` comment.
- Errors: `thiserror` enums inside modules; at the verb boundary everything becomes a
  `wrap_proto::ErrorObject` (7.7) via `From` impls; `anyhow` only in `main`/`install`/`cert`.
- Logging with `tracing`; never log secrets, environment values, file contents or payloads.
- Time: `wrap_proto::time::now_ms()` for wall clock, `tokio::time::Instant` for timers.
- Every numeric default comes from `wrap_proto::limits`; no literal numbers in logic.

### Persistence layout (`host.data_dir`, 16.13/16.14)

```
%ProgramData%\WRAP\
  wrapd.toml  policy.toml
  pki\        host.key host.crt agents-ca.crt relays-ca.crt root.crt [agents.crl]
  ledger\     wrap.redb
  retention\  <sid>\<job_id>.stdout .stderr .idx
  audit\      wrap-YYYYMMDD.jsonl   capture\YYYYMMDD-<req_id>.stdout|.stderr
  sessions\   <sid>\scratch\  <sid>\scratch\tmp\
```

### Ledger schema (redb)

- table `entries`: key = `principal_uri + "\0" + request_id` (bytes); value = serde_json of `Entry`
  `{state, op, arg_digest, received_at, completed_at, result (Value|null), sid, conn_id, chunk (write_file: {write_id, offset, length, sha256, temp_path?})}`.
- table `by_time`: key = `(received_at, principal + id)` for GC.
- table `writes`: key = `principal + "\0" + write_id` → `{ sid, temp_path, committed: bool }` for discard/reconcile.
- table `meta`: `last_clean_stop` and schema version.
- Every state transition is one write transaction + `commit()` (redb commits durably by default).

## 4. `wrap-relay` module map

| Module | Owns |
|---|---|
| `config` | `wrap-relay.toml` (16.14) |
| `tls` | server config with client verifier trusting Hosts-CA + Agents-CA, optional CRLs, peer identity extraction |
| `control` | per-connection frame loop: `relay_register`, `relay_connect`, `relay_seal`, `heartbeat`, `goodbye`; registration table; `relay_open` to hosts |
| `pairing` | pairing table and state machine (14.5), expiry, class and role binding (14.3), ACL (14.6), rate limits |
| `splice` | data connections: `relay_data` handshake, then `tokio::io::copy_bidirectional` with byte counters and idle teardown |
| `audit` | hash-chained JSONL (14.7) using `wrap_proto::audit`; `countersign` records; `export-countersigns` |
| `countersign` | per-host last (seq, hash), regression refusal, ECDSA P-256 signature over the 14.7 message |
| `main` | `wrap-relay run --config`, `wrap-relay export-countersigns --host <uri>` |

## 5. Testing strategy

- Unit tests next to the code (`#[cfg(test)]`), especially in `wrap-proto`, `ledger`, `policy`,
  `authz`, `output`, `audit`.
- `crates/wrapd/tests/`: in-process integration tests that start `app::run` in `--dev` mode on a
  loopback port with generated certificates (`cert` module) and a test policy, and drive it with a
  small Rust client built on `wrap-proto` (`tests/support/client.rs`). These implement the
  container-runnable rows of the conformance matrix (section 20.2) that do not need SYSTEM; the
  rest run in `test/`.
- `cargo test --workspace` must pass on Windows; `cargo test -p wrap-proto -p wrap-relay` on Linux.

## 6. Build notes

- On a Windows machine with Smart App Control enabled, freshly built unsigned executables (cargo
  build scripts, test binaries, `wrapd.exe`) are blocked. `scripts/cargo-linux.sh` runs cargo in a
  Linux container: native builds and tests for `wrap-proto` and `wrap-relay`, and, with the
  `wrap-xbuild` image (`scripts/Dockerfile.xbuild`), `--target x86_64-pc-windows-gnu` type-checks and
  cross builds of `wrapd`. Running `wrapd` and its tests still needs Windows: either that policy
  turned off, or a Hyper-V isolated Windows container or VM (`test/`).

- Toolchain: stable Rust (`rust-toolchain.toml`), MSVC target; Visual Studio 2022 Build Tools with
  the C++ workload supply `link.exe`, `rc.exe` and `mc.exe` (the Windows SDK).
- `wrapd`'s `build.rs` embeds the application manifest (`longPathAware`) with `embed-manifest`, and,
  when `mc.exe` is available, compiles `wrap.man` into the message resource for the Event Log
  channel; without `mc.exe` the build still succeeds and the Event Log sink logs a warning at start
  (console/dev mode).
