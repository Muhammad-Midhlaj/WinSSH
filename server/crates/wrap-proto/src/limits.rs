//! Default values and fixed limits of WRAP v1 (`docs/PROTOCOL.md` section 18).
//!
//! Every row of the defaults table is a `pub const` here so that no other crate carries a literal
//! number in its logic (`ARCHITECTURE.md` section 3, "every numeric default comes from
//! `wrap_proto::limits`"). Durations are milliseconds, sizes are bytes. Where table 18 and the
//! body of the spec disagree, table 18 wins, and so does this file.

/// Table 18 "wrapd listen port": default TCP port of a host in listen mode (`listen.bind`).
pub const LISTEN_PORT: u16 = 9727;
/// Table 18 "wrap-relay port": default TCP port of the relay (`relay.bind`).
pub const RELAY_PORT: u16 = 9728;

/// Table 18 `max_header`: largest envelope of one frame, both directions (6.2).
pub const MAX_HEADER: u32 = 65_536;
/// Table 18 `max_header` minimum a host may be configured with.
pub const MAX_HEADER_MIN: u32 = 4_096;
/// Table 18 `max_payload`: largest payload of one frame, both directions (6.2).
pub const MAX_PAYLOAD: u32 = 1_048_576;
/// Table 18 `max_payload` minimum a host may be configured with.
pub const MAX_PAYLOAD_MIN: u32 = 65_536;
/// Fixed frame header length in bytes (6.1): magic, version, `hdr_len`, `pay_len`.
pub const FRAME_HEADER_LEN: usize = 12;
/// Largest possible frame (6.1): `12 + max_header + max_payload`.
pub const MAX_FRAME_LEN: usize = FRAME_HEADER_LEN + MAX_HEADER as usize + MAX_PAYLOAD as usize;
/// Table 18 `output_chunk_bytes`: largest payload of one `output` event (6.2, 11.5).
pub const OUTPUT_CHUNK_BYTES: u32 = 262_144;
/// Table 18 `read_file.chunk_bytes`: default payload size of one `chunk` event (9.5).
pub const READ_FILE_CHUNK_BYTES: u32 = 262_144;
/// Table 18 `read_file.chunk_bytes` maximum (9.5): one `chunk` payload never exceeds this.
pub const READ_FILE_CHUNK_BYTES_MAX: u32 = 1_048_576;
/// Table 18 "frame envelope max depth": a frame whose envelope nests deeper is a framing error (7.5).
pub const FRAME_ENVELOPE_MAX_DEPTH: usize = 8;
/// Table 18 "client envelope depth target": the depth clients stay within (7.5 rule 2).
pub const CLIENT_ENVELOPE_DEPTH_TARGET: usize = 6;
/// Table 18 "output flush threshold", bytes part: an `output` event is emitted once this many bytes
/// have accumulated since the previous emission (6.3).
pub const FLUSH_BYTES: u32 = 65_536;
/// Table 18 "output flush threshold", time part: an `output` event is emitted this long after the
/// first unsent byte (6.3).
pub const FLUSH_MS: u64 = 50;
/// Table 18 "post-`goodbye` read window": how long a peer keeps reading after sending `goodbye` (6.6).
pub const GOODBYE_READ_WINDOW_MS: u64 = 5_000;

/// Table 18 `max_inflight`: requests admitted without a `res` per session (6.7, 12.7).
pub const MAX_INFLIGHT: u32 = 8;
/// Table 18 `max_processes`: active processes per session Job Object (12.7).
pub const MAX_PROCESSES: u32 = 64;
/// Table 18 `max_running_jobs`: jobs without an `exit` per session (12.7).
pub const MAX_RUNNING_JOBS: u32 = 16;
/// Table 18 `retention_bytes`: retained captures per session (11.4, 12.7).
pub const RETENTION_BYTES: u64 = 268_435_456;
/// Table 18 `max_sessions`: sessions per principal (12.7).
pub const MAX_SESSIONS: u32 = 4;
/// Table 18 `max_total_sessions`: sessions per host (12.7).
pub const MAX_TOTAL_SESSIONS: u32 = 64;
/// Table 18 `cpu_percent`: whole-system CPU hard cap of the session Job Object (12.1).
pub const CPU_PERCENT: u32 = 50;
/// Table 18 `process_memory_bytes`: per-process commit limit (12.1).
pub const PROCESS_MEMORY_BYTES: u64 = 536_870_912;
/// Table 18 `job_memory_bytes`: per-session-job commit limit (12.1).
pub const JOB_MEMORY_BYTES: u64 = 2_147_483_648;
/// Table 18 `process_cpu_time_ms`: per-process user CPU time limit (12.1).
pub const PROCESS_CPU_TIME_MS: u64 = 3_600_000;
/// Table 18 `job_cpu_time_ms`: per-session-job user CPU time limit (12.1).
pub const JOB_CPU_TIME_MS: u64 = 28_800_000;
/// Table 18 `exec_timeout_default_ms`: wall-clock limit of an `execute` that names none (9.2).
pub const EXEC_TIMEOUT_DEFAULT_MS: u64 = 600_000;
/// Table 18 `exec_timeout_max_ms`: larger `timeout_ms` values are clamped to this (9.2).
pub const EXEC_TIMEOUT_MAX_MS: u64 = 14_400_000;
/// Table 18 `session_max_ms`: hard session deadline (8.1).
pub const SESSION_MAX_MS: u64 = 86_400_000;
/// Table 18 `scratch_quota_bytes`: scratch directory quota (12.6).
pub const SCRATCH_QUOTA_BYTES: u64 = 1_073_741_824;
/// Table 18 `scratch_quota_mode`: how the scratch quota is enforced (`advisory` | `hard`, 12.6).
pub const SCRATCH_QUOTA_MODE: &str = "advisory";
/// Table 18 `max_output_bytes`: retained capture per channel (11.6).
pub const MAX_OUTPUT_BYTES: u64 = 10_485_760;
/// Table 18 `max_output_bytes` maximum a request or policy may ask for.
pub const MAX_OUTPUT_BYTES_MAX: u64 = 1_073_741_824;
/// Table 18 `ring_buffer_bytes`: in-memory replay window per job per channel (11.4).
pub const RING_BUFFER_BYTES: u64 = 4_194_304;
/// Table 18 `output_retention_ms`: how long a completed job's capture is kept (11.4, 11.7).
pub const OUTPUT_RETENTION_MS: u64 = 3_600_000;
/// Table 18 "retention store path": the default `host.data_dir` (`%ProgramData%\WRAP`, 16.13).
pub const DEFAULT_DATA_DIR: &str = r"C:\ProgramData\WRAP";
/// Table 18 "retention store path": the retention store lives in this subdirectory of
/// `host.data_dir` (11.7).
pub const RETENTION_SUBDIR: &str = "retention";

/// Table 18 `heartbeat_ms`: the host emits a frame at least this often on busy connections (8.4).
pub const HEARTBEAT_MS: u64 = 20_000;
/// Table 18 "host dead-detect" / "client read timeout during a call": `3 × heartbeat_ms` (8.4).
pub const DEAD_DETECT_MULTIPLIER: u64 = 3;
/// Table 18 "host dead-detect": an unanswered heartbeat for this long declares the connection dead.
pub const DEAD_DETECT_MS: u64 = DEAD_DETECT_MULTIPLIER * HEARTBEAT_MS;
/// Table 18 "client read timeout during a call": `3 × heartbeat_ms`, the stream read and write
/// timeout a client sets while a call is in progress (8.4 rule 6).
pub const CLIENT_READ_TIMEOUT_MS: u64 = DEAD_DETECT_MULTIPLIER * HEARTBEAT_MS;
/// Table 18 `grace_ms`: session grace after a detach (8.1).
pub const GRACE_MS: u64 = 120_000;
// Table 18: `grace_ms` must be at least the backoff cap so a re-pairing client can resume (14.9).
const _: () = assert!(GRACE_MS >= BACKOFF_CAP_MS);
/// Table 18 `kill_grace_ms`: time running jobs get before termination at session close (8.6).
pub const KILL_GRACE_MS: u64 = 5_000;
/// Table 18 `idle_timeout_ms`: connection idle timeout (8.5).
pub const IDLE_TIMEOUT_MS: u64 = 1_800_000;
/// Table 18 `write_idle_timeout_ms`: a `write_id` with no chunk for this long is discarded (9.6).
pub const WRITE_IDLE_TIMEOUT_MS: u64 = 600_000;
/// Table 18 `write_stall_ms`: a host write making no progress for this long closes the connection (6.7).
pub const WRITE_STALL_MS: u64 = 30_000;
/// Table 18 `host_op_timeout_ms`: admission timeout (7.7 `timeout`).
pub const HOST_OP_TIMEOUT_MS: u64 = 30_000;
/// Table 18 `takeover_cap`: takeovers of one `sid` per window (8.3).
pub const TAKEOVER_CAP: u32 = 3;
/// Table 18 `takeover_cap` window (`limits.takeover_window_ms`, 8.3).
pub const TAKEOVER_WINDOW_MS: u64 = 600_000;
/// Table 18 `ledger_ttl_ms`: ledger entry lifetime (10.6).
pub const LEDGER_TTL_MS: u64 = 86_400_000;
/// Table 18 `skew_allowance`: clock skew allowance (`limits.skew_allowance_ms`, 5.8, 7.3).
pub const SKEW_ALLOWANCE_MS: u64 = 3_600_000;
/// Derived from 7.3: an id older than `ledger_ttl − skew_allowance` is `id_too_old`.
pub const ID_TOO_OLD_MS: u64 = LEDGER_TTL_MS - SKEW_ALLOWANCE_MS;
/// Table 18 "ledger GC sweep": interval of the ledger garbage collection (10.6).
pub const LEDGER_GC_MS: u64 = 600_000;
/// Table 18 "ledger `result` inline cap": largest terminal `res` stored inline (10.2).
pub const LEDGER_RESULT_INLINE_CAP: u64 = 65_536;
/// Table 18 "scratch directory quota walk": interval of the quota walk (12.6).
pub const QUOTA_WALK_MS: u64 = 5_000;
/// Table 18 `seal_interval_ms`: audit seal interval (15.7).
pub const SEAL_INTERVAL_MS: u64 = 60_000;
/// Table 18 "`auth_fail` / `auth_ok` batching": `auth_fail` records are flushed within this time (15.2).
pub const AUTH_FAIL_FLUSH_MS: u64 = 1_000;
/// Table 18 "`auth_fail` / `auth_ok` batching": failures from one source are coalesced per window (15.2).
pub const AUTH_FAIL_COALESCE_WINDOW_MS: u64 = 60_000;
/// Table 18 "audit rotation size": the audit file rotates at this size (15.9).
pub const AUDIT_ROTATE_BYTES: u64 = 268_435_456;
/// Table 18 "audit retention": days the retention task keeps audit files (15.9).
pub const AUDIT_RETENTION_DAYS: u32 = 90;

/// Table 18 "TLS handshake timeout" (12.8).
pub const TLS_HANDSHAKE_TIMEOUT_MS: u64 = 10_000;
/// Table 18 "TLS floor": minimum TLS version (5.11).
pub const TLS_MIN_VERSION: &str = "1.2";
/// Table 18 "agent certificate lifetime cap": the verifier rejects longer-lived agent leaves (5.5).
pub const AGENT_MAX_LIFETIME_DAYS: u32 = 30;
/// Table 18 "`hello` deadline after handshake" (12.8).
pub const HELLO_DEADLINE_MS: u64 = 5_000;
/// Table 18 "per-source-IP pre-auth connections (listen)" (12.8).
pub const PREAUTH_PER_IP: u32 = 16;
/// Table 18 "backoff base": full-jitter exponential backoff base of every dialer (14.9).
pub const BACKOFF_BASE_MS: u64 = 1_000;
/// Table 18 "backoff cap": backoff cap of every dialer (14.9).
pub const BACKOFF_CAP_MS: u64 = 30_000;
/// Table 18 "client retry count": retries of retryable errors by the client module (17.1).
pub const CLIENT_MAX_RETRIES: u32 = 5;
/// Table 18 "SCM `STOP_PENDING` checkpoint interval" (16.10).
pub const SCM_STOP_PENDING_CHECKPOINT_MS: u64 = 2_000;
/// Table 18 "SCM failure actions": restart delays after the first, second and later failures (16.13).
pub const SCM_FAILURE_RESTART_MS: [u64; 3] = [5_000, 30_000, 60_000];
/// Table 18 "SCM failure actions": failure count reset period, seconds (16.13).
pub const SCM_FAILURE_RESET_S: u64 = 86_400;
/// Table 18 "CRL `thisUpdate` tolerance" (5.7).
pub const CRL_THIS_UPDATE_TOLERANCE_MS: u64 = 300_000;
/// Table 18 "`hello.client` length": maximum characters (9.1).
pub const MAX_CLIENT_LEN: usize = 128;
/// Table 18 "`label` length": maximum characters (9.1, 9.2).
pub const MAX_LABEL_LEN: usize = 256;
/// Table 18 "`goodbye.reason` length": maximum characters (9.10).
pub const MAX_GOODBYE_REASON_LEN: usize = 64;
/// Table 18 "`err.message` length": maximum characters (7.6).
pub const MAX_ERR_MESSAGE_LEN: usize = 1_024;
/// Table 18 "`resume_streams` items": maximum entries (9.1).
pub const MAX_RESUME_STREAMS: usize = 64;
/// Table 18 "`list_processes` page size": envelope bytes per page (9.7).
pub const LIST_PROCESSES_PAGE_BYTES: usize = 49_152;
/// Table 18 "agent cert lifetime": default days of an issued agent certificate (5.10).
pub const AGENT_CERT_DAYS: u32 = 7;
/// Table 18 "agent cert lifetime": maximum days of an issued agent certificate (5.10).
pub const AGENT_CERT_MAX_DAYS: u32 = 30;
/// Table 18 "host / relay cert lifetime": default days (5.10).
pub const HOST_CERT_DAYS: u32 = 90;
/// Table 18 "intermediate / root lifetime": intermediate CA years (5.1).
pub const INTERMEDIATE_CA_YEARS: u32 = 5;
/// Table 18 "intermediate / root lifetime": root CA years (5.1).
pub const ROOT_CA_YEARS: u32 = 10;
/// Table 18 "CRL max staleness past `nextUpdate`" (5.7).
pub const CRL_MAX_STALENESS_MS: u64 = 86_400_000;
/// Table 18 "cert `notBefore` tolerance" (5.8).
pub const NOTBEFORE_TOLERANCE_MS: u64 = 300_000;
/// Table 18 "CRL reload interval" (5.7).
pub const CRL_RELOAD_MS: u64 = 600_000;
/// Table 18 "preshutdown timeout (installed)" (16.10).
pub const PRESHUTDOWN_TIMEOUT_MS: u64 = 30_000;
/// Table 18 "STOP/PRESHUTDOWN drain budget" (16.10).
pub const DRAIN_BUDGET_MS: u64 = 20_000;
/// Table 18 "SHUTDOWN budget": the OS `WaitToKillServiceTimeout`, approximately (16.10).
pub const SHUTDOWN_BUDGET_MS: u64 = 5_000;
/// Table 18 `allow_service_run_as` (16.3).
pub const ALLOW_SERVICE_RUN_AS: bool = false;
/// Table 18 "relay countersigning": on by default in relay mode (14.7).
pub const RELAY_COUNTERSIGN: bool = true;
/// Table 18 "relay registration `ttl_ms` requested by the host" (14.3).
pub const RELAY_REGISTER_TTL_MS: u64 = 60_000;
/// Table 18 "relay `pairing_ttl_ms`" (14.5).
pub const RELAY_PAIRING_TTL_MS: u64 = 30_000;
/// Table 18 "relay register drop after last frame" (14.5).
pub const RELAY_REGISTER_DROP_MS: u64 = 60_000;
/// Table 18 "relay `ttl_ms` clamp": minimum (14.3).
pub const RELAY_TTL_MIN_MS: u64 = 10_000;
/// Table 18 "relay `ttl_ms` clamp": maximum (14.3).
pub const RELAY_TTL_MAX_MS: u64 = 120_000;
/// Table 18 "relay `relay_connect` rate": requests per window per agent principal (14.6).
pub const RELAY_CONNECT_PER_AGENT: u32 = 10;
/// Table 18 "relay `relay_register` rate": requests per window per `host_id` (14.6).
pub const RELAY_REGISTER_PER_HOST: u32 = 6;
/// Table 18 relay rate window (`limits.rate_window_ms`, 14.6).
pub const RELAY_RATE_WINDOW_MS: u64 = 60_000;
/// Table 18 "relay pending pairings / host" (14.6).
pub const RELAY_PENDING_PER_HOST: u32 = 16;
/// Table 18 "relay pending pairings / agent principal" (14.6).
pub const RELAY_PENDING_PER_AGENT: u32 = 4;
/// Table 18 "relay spliced sessions / host" (14.6).
pub const RELAY_SPLICED_PER_HOST: u32 = 64;
/// Table 18 "relay connections / process" (14.6).
pub const RELAY_MAX_CONNECTIONS: u32 = 4_096;
/// Table 18 "relay first-frame deadline after handshake" (14.6).
pub const RELAY_FIRST_FRAME_MS: u64 = 5_000;
/// Table 18 "relay `relay_idle_ms`": idle teardown of a spliced pairing (14.5).
pub const RELAY_IDLE_MS: u64 = 1_800_000;
/// Table 18 "command line length": maximum UTF-16 code units of `lpCommandLine` (9.2).
pub const MAX_CMDLINE_UTF16: usize = 32_767;
/// Table 18 "enrollment pending requests": `enroll.max_pending` (5.10).
pub const ENROLL_MAX_PENDING: u32 = 16;
/// Table 18 "enrollment pending TTL": `enroll.pending_ttl_ms` (5.10).
pub const ENROLL_PENDING_TTL_MS: u64 = 900_000;
/// Table 18 "enrollment pickup TTL": `enroll.pickup_ttl_ms` (5.10).
pub const ENROLL_PICKUP_TTL_MS: u64 = 3_600_000;
/// Table 18 "enrollment poll interval": `poll_after_ms` of the `enroll` response (5.10).
pub const ENROLL_POLL_AFTER_MS: u64 = 3_000;
/// Table 18 "enrollment replace cooldown" (5.10, 12.8): a new `enroll` for a key whose pending
/// request arrived less than this long ago is `limit_exceeded`, so a sender without a
/// certificate cannot make the host rewrite the store and append audit records on every connect.
pub const ENROLL_REPLACE_COOLDOWN_MS: u64 = 60_000;
/// Table 18 "enrollment token": random bytes of a pairing token (5.10); 52 base32 characters.
pub const ENROLL_TOKEN_BYTES: usize = 32;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_18_headline_values() {
        assert_eq!(MAX_HEADER, 65_536);
        assert_eq!(MAX_PAYLOAD, 1_048_576);
        assert_eq!(MAX_FRAME_LEN, 1_114_124);
        assert_eq!(OUTPUT_CHUNK_BYTES, 262_144);
        assert_eq!(FRAME_ENVELOPE_MAX_DEPTH, 8);
        assert_eq!(HEARTBEAT_MS, 20_000);
        assert_eq!(DEAD_DETECT_MS, 60_000);
        assert_eq!(GRACE_MS, 120_000);
        assert_eq!(LEDGER_TTL_MS, 86_400_000);
        assert_eq!(SKEW_ALLOWANCE_MS, 3_600_000);
        assert_eq!(ID_TOO_OLD_MS, 82_800_000);
        assert_eq!(FLUSH_BYTES, 65_536);
        assert_eq!(FLUSH_MS, 50);
        assert_eq!(RING_BUFFER_BYTES, 4_194_304);
        assert_eq!(RETENTION_BYTES, 268_435_456);
        assert_eq!(MAX_OUTPUT_BYTES, 10_485_760);
        assert_eq!(EXEC_TIMEOUT_DEFAULT_MS, 600_000);
        assert_eq!(EXEC_TIMEOUT_MAX_MS, 14_400_000);
        assert_eq!(SESSION_MAX_MS, 86_400_000);
        assert_eq!(SCRATCH_QUOTA_BYTES, 1_073_741_824);
        assert_eq!(SEAL_INTERVAL_MS, 60_000);
        assert_eq!(BACKOFF_CAP_MS, 30_000);
        assert_eq!(KILL_GRACE_MS, 5_000);
        assert_eq!(IDLE_TIMEOUT_MS, 1_800_000);
    }
}
