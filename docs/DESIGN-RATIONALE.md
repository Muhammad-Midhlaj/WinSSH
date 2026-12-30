# WRAP design rationale

This document records *why* the WRAP v1 protocol looks the way it does. The normative text is
[PROTOCOL.md](PROTOCOL.md); nothing here overrides it. Each entry names the decision, the
alternatives that were considered, and the reason the alternative lost. Read it before proposing a
change to the protocol: most "obvious simplifications" were rejected for a concrete reason listed
here.

## How the design was produced

Three independent designs were written for the same brief, each driven by a different lens:
security and threat model, Windows operational reality, and agent ergonomics. Three judges with
different angles (the implementer, a security reviewer, the AI agent that will call the client)
scored all three, named ideas to graft from the losers into the winner, ruled on every point where
the designs disagreed, and listed what none of them handled. The security design won; the spec is
that design with the grafts and rulings applied. The written spec was then attacked by five
reviewers (protocol correctness, security, Windows implementability, PowerShell 5.1/7
implementability, internal consistency), and their findings were applied. Several findings
overturned earlier decisions; those are called out below as "revised in review".

## ADR-1: JSON envelope plus raw binary payload, 12-byte fixed header

**Decision.** Every frame is `"WRP"` + version byte + two big-endian u32 lengths, then a UTF-8 JSON
envelope, then raw payload bytes. Header capped at 64 KiB, payload at 1 MiB.

**Alternatives rejected.**
- *Pure JSON with base64 payloads*: 33% wire bloat, and Windows PowerShell serialises a `byte[]`
  as a JSON array of integers, which is catastrophic for file transfer.
- *CBOR / MessagePack / protobuf*: no codec exists in PowerShell 5.1 or 7 built-ins, and the client
  is required to use built-ins only.
- *A second TCP connection for bulk bytes*: doubles relay pairing and NAT state and splits the
  security context.
- *An 8-byte header with only the two lengths*: four extra bytes of magic buy cheap desync
  detection on relay-spliced streams; a hand-written Read-Exact loop that mis-frames after a short
  read otherwise tries to allocate a multi-gigabyte buffer.
- *16 MiB payloads*: forces 16 MiB `byte[]` allocations and copies in PowerShell 5.1 and removes
  flow-control granularity. 1 MiB is the compromise.

**Consequence.** The PowerShell client can be written in a few hundred lines with `SslStream`,
`ConvertTo-Json` and `ConvertFrom-Json`; file bytes and stdout never touch JSON.

## ADR-2: TLS roles are fixed regardless of who dials TCP

**Decision.** The Windows host is always the TLS server and holds the host certificate; the agent
is always the TLS client. Listen, relay and direct-dial modes differ only in who opens the socket.

**Why.** TLS does not care who connected the socket. Keeping the roles fixed means one identity
model, one policy keyed on the agent certificate, one verifier on each side, and reverse-connect
costs nothing in security. The alternative, letting the dialer be the TLS client, would make the
host present a client certificate to an agent-run server and invert every verification rule for
one topology.

## ADR-3: A session outlives its connection, and the idempotency ledger is host-global and durable

**Decision.** A session is a logical context that survives a dropped connection for a grace
period (120 s). The ledger that makes retries safe is keyed by (principal, request id), lives in an
embedded on-disk store, and is written and fsync'd *before* any side effect.

**Alternatives rejected.**
- *Ledger scoped to the TCP connection*: the moment exactly-once matters most is "command ran,
  response lost, socket dropped", and a connection-scoped ledger is already gone at that moment.
- *In-memory ledger with durable mode opt-in*: a service crash in the side-effect-to-persist window
  double-runs the command in the shipped default. One fsync per side-effecting request is cheap
  next to process creation.
- *Ledger keyed on the certificate fingerprint*: agent certificates are short-lived; a renewal would
  make every outstanding id invisible and turn a retry into a re-run. The principal (SAN URI) is the
  key; the fingerprint is recorded for audit only.
- *600 s ledger TTL*: an orchestrator that was itself restarted can retry minutes to hours later.
  24 h.

**Consequence.** The host can answer a retry with exactly one of: the stored result, "still
running", or `unknown_outcome`. It can never run the command twice. `unknown_outcome` is a
deliberate answer for the crash window between the ledger write and spawn confirmation; the client
turns it into a terminal exception that is never auto-retried. Revised in review: a job that was *running* when the service died is reported as a terminal
exit with reason `service_stop` or `unknown` (so cursors, hashes and the audit trail stay
consistent), and the client treats those reasons exactly like `unknown_outcome`: it never
reissues the work on its own, because "running when we crashed" is by definition an unknown
outcome.

## ADR-4: Time-prefixed request ids and the `id_too_old` rule

**Decision.** A request id is 48 bits of creation time plus 80 random bits, in hex. The host
rejects an id whose embedded time is older than the ledger TTL minus a skew allowance.

**Why.** With purely random ids, a retry that arrives after the ledger entry was garbage-collected
is indistinguishable from a fresh request and executes again; the ledger TTL silently becomes a
double-execution window. With a time prefix the host can refuse such a retry as `id_too_old`
("verify externally") instead of running it. ULID was rejected because PowerShell has no built-in
for it; UUIDv7 was reduced to the simpler fixed layout because only the embedded time matters.
Revised in review: the ledger lookup is authoritative; the time window applies only when no entry
exists, so a result the host still holds is never withheld.

## ADR-5: Ten verbs

**Decision.** `hello`, `execute`, `stream_output`, `write_stdin`, `read_file`, `write_file`,
`list_processes`, `kill_process`, `heartbeat`, `goodbye`.

**Why.** The brief asked for seven. `hello` is unavoidable (session setup and resume). `write_stdin`
exists because feeding a console tool is a side effect that must be ledgered separately from the
execute that started it. `goodbye` exists so that an orderly close is distinguishable from a
truncation. Resume was folded into `hello`, and cancel into `kill_process` by job id, rather than
adding verbs. A separate `stream_input` verb and a `stream_control` verb with mixed actions were
rejected because mixing idempotent cursor control with ledgered side effects in one verb muddles the
retry rules.

## ADR-6: One delivery shape for execute output

**Decision.** `execute` always produces exactly one response (the accept), zero or more `output`
events, and exactly one `exit` event. There is no non-streaming response carrying stdout.

**Why.** A frame has one payload, so stdout and stderr cannot both ride raw in one response. Two
code paths (buffered and streamed) would double the retry and replay rules. The client module
buffers for callers who do not want streaming. On a retry of a completed job the host replays
retained output and re-emits the exit event, so the client has one loop for every case.

## ADR-7: The relay is a ciphertext byte pipe

**Decision.** The relay authenticates both dialers with an outer mutual-TLS layer, pairs them by
host id, and then splices bytes. The WRAP TLS session runs end-to-end through the splice; the relay
never holds either party's private key and never sees a WRAP frame. Control and data connections
are separate; pairings are identified by a random 128-bit id and expire in 30 s.

**Alternatives rejected.**
- *A TLS-terminating relay*: it would read every command. Unacceptable for a semi-trusted relay.
- *One parked connection per host that is spliced on the first connect*: serialises concurrent
  agents and forces a re-register race after every pairing.
- *QUIC/HTTP3*: no story for a PowerShell 5.1 client.

**What makes it safe.** The agent verifies that the host certificate's SAN URI equals the host id
it asked the relay for; a malicious relay that pairs the agent with the wrong host causes a
handshake failure, not a compromise. The relay's own pairing ACL is advisory. Revised in review:
registration is accepted only from host-class certificates and connection only from agent-class
certificates, data-connection roles are bound to the principals of the pairing, and a superseded
host backs off rather than fighting for its registration.

## ADR-8: PKI with class-separated intermediates and URI naming

**Decision.** One offline root, three intermediates (Hosts, Agents, Relays). Identity is a SAN URI
(`wrap://host/<name>`, `wrap://agent/<name>`, `wrap://relay/<name>`), never a DNS name. Host
certificates carry both `serverAuth` and `clientAuth` because the host dials the relay as a TLS
client. The fingerprint used everywhere is SHA-256 over the DER certificate.

**Why.** Reverse-connect has no DNS identity to validate, so names must live in the certificate.
Class separation means a leaked agent key can never pass as a host or a relay. SHA-256 of the DER
was chosen over an SPKI hash because .NET Framework 4.8 has no public-key-info export; the DER hash
is one line on every platform. Short-lived agent certificates are the primary revocation control;
a CRL is the backstop. Revised in review: the agent-side verifier pins the root *and* checks that
the issuing intermediate is the Hosts CA, otherwise any intermediate under the root (including the
high-volume Agents CA) could mint a host certificate.

## ADR-9: Two service-identity profiles, with LocalSystem as the default

**Decision.** `system` runs wrapd as LocalSystem with its privileges trimmed at startup, and runs
every agent-facing file and process operation under impersonation of a dedicated low-privilege
runner account. `virtual` runs wrapd as `NT SERVICE\wrapd` with fewer features (no run-as-user, no
elevation).

**Why.** Minting a token for another user without a password (S4U) needs `SeTcbPrivilege`, and
reading a user's linked elevated token needs the same; only LocalSystem has them. A virtual account
granted those privileges is "LocalSystem with extra steps" and worse ACL ergonomics. The honest
trade is stated: a bug in wrapd under `system` is a SYSTEM bug, mitigated by memory-safe Rust,
mandatory impersonation (the OS is the second authorization gate) and off-box audit anchoring.

**Revised in review (important).** The first draft defined `restricted` as a restricted copy of the
service token. Under `system` that token's user is still SYSTEM, so a "restricted" child could read
the host private key. `restricted` is now always derived from the runner token under `system`, and
under `virtual` it carries restricting SIDs so that WRAP's own data directories fail the second
access check. Also revised: batch and S4U logons of an administrator yield an *unfiltered* token
(UAC split tokens exist only for interactive logons), so the elevation model is now a deterministic
token pipeline (`TokenElevationType` → limited or full token) rather than "fetch the linked token".

## ADR-10: UAC is never prompted; elevation is a policy decision

**Decision.** wrapd lives in session 0, where no consent dialog can ever be shown (the Interactive
Services Detection service was removed in Windows 10 1803). A command that needs more rights than
its token has fails with a distinct error (`elevation_required` for `ERROR_ELEVATION_REQUIRED`,
`elevation_unavailable` when no full token can be obtained). Elevated execution is granted only by
policy, non-interactively.

**Why.** Every design that "forwards the UAC prompt" hangs the service. The two error codes exist
because they have different fixes for the agent: ask policy for an elevated run, versus "this can
never work here".

## ADR-11: Job Objects for isolation; disk quota is advisory by default

**Decision.** One Job Object per session (CPU rate hard cap, memory, process count, CPU time,
kill-on-close) and one nested Job Object per execute (so cancelling one command never touches
another). Breakaway is never permitted. The scratch quota is enforced by in-process metering and a
periodic directory walk, which a child writing directly can overshoot between walks; the host
reports `scratch_quota_enforced: "advisory"` so the agent knows. A per-session VHDX gives a hard
quota as an opt-in.

**Why.** `KILL_ON_JOB_CLOSE` is the whole crash-safety story for orphaned processes, and it holds
only if wrapd is the sole owner of a non-inheritable handle and children cannot break away; those
are stated as requirements, not assumptions. Windows has no cheap per-directory byte quota; the
design states the limitation rather than pretending. Revised in review: the CPU rate is a share of
the whole system (the first draft said "of one core"), the job list is applied parent-first (the
reverse order nests the session under the first execute), and the completion-port messages are
mapped to exit reasons with the specific caveats each message carries.

## ADR-12: Audit integrity is anchored off the box

**Decision.** Append-only JSONL with a SHA-256 hash chain, sealed every 60 s; each seal is mirrored
to the Windows Event Log (for forwarding to a collector) and, in relay mode, countersigned by the
relay. A `request` record is written and fsync'd before the side effect; the `result` record is
fsync'd before the result is sent.

**Why.** wrapd runs as SYSTEM, and nothing SYSTEM writes can be ACL-protected from SYSTEM. On-box
append-only ACLs stop the service's own bugs from rewriting history; they do not stop a local
administrator. A hash chain alone is recomputable in seconds by anyone who can edit the file. Only a
copy that leaves the box under a different authority makes tampering detectable. Host-key-signed
checkpoints were rejected as tamper evidence for the same reason: anything the host can sign, an
attacker on the host can sign. Revised in review: the relay refuses to countersign a regressed
sequence and keeps its own record, and verification uses the relay's export, not the host's copy.

## ADR-13: Liveness without a client-side heartbeat loop

**Decision.** Any inbound frame counts as liveness. The host emits a heartbeat request only on
connections that have work in flight, and declares a connection dead after three unanswered
intervals; the session then merely detaches and is resumable. Idle connections cost nothing. A
strictly sequential client is conformant.

**Why.** The caller is a PowerShell module without a background thread, and an LLM agent pauses
for minutes between calls. A design that required agent-initiated heartbeats every 15 s would kill
every session during ordinary thinking time. `SslStream.Read` is blocking and a timed-out read
leaves the stream unusable, so the client's recovery path is "treat any timeout as a dead
connection and resume", which the ledger makes safe.

## ADR-14: The client module owns all protocol state

**Decision.** `WrapClient` mints request ids, retries the same id transparently across reconnect
and resume, tracks output cursors, and maps error codes to typed exceptions. `unknown_outcome`,
`id_too_old` and `id_conflict` surface as a terminal exception that is never auto-retried.

**Why.** The host's at-most-once guarantee is only as good as the client's refusal to retry an
unknown outcome. Baking that into the module makes the guarantee hold for a careless caller.

## ADR-15: PowerShell 5.1 compatibility rules are normative

**Decision.** Integer timestamps, lower_snake keys with no case-variant or duplicate keys, nesting
depth limits, explicit `-Depth`, no byte arrays in JSON, a mandatory Read-Exact loop, specific
PFX key-storage flags, a certificate-selection callback, a hand-written chain validation callback
(the .NET 5+ `CustomRootTrust` API does not exist on 4.8), and a rule for choosing the TLS
protocol argument.

**Why.** These are the bugs that actually ship when one module must serve .NET Framework 4.8 and
.NET 8. Each rule traces to a verified runtime behaviour. Revised in review: the TLS argument is
chosen by detecting the .NET Framework compatibility quirk, because `SslProtocols.None` throws
before any network I/O on hosts that run with pre-4.7 defaults; and `SslStream.Close()` does not
send `close_notify` on either runtime, so `ShutdownAsync()` is required for an orderly close.

## ADR-16: Policy is TOML, default-deny, enforced on the canonical final path

**Decision.** Rules keyed by principal URI glob; a principal with no rule gets nothing. Paths are
authorised on the canonical final path returned by `GetFinalPathNameByHandleW`, so junctions,
8.3 names, alternate data streams and device paths cannot escape an allowlist. Programs resolve
only against the allowlist; a fixed set of environment variables can never be overridden.

**Why.** YAML was rejected (`serde_yaml` is unmaintained), JSON because it has no comments. The
confused-deputy bugs in remote-execution systems hide in path normalisation and environment
handling; the review added the never-overridable variable set, glob semantics that do not cross
separators, and a refusal to allowlist programs under a writable root.

## ADR-17: Access keys beside the PKI, and a network gate in the service

**Context.** The PKI of section 5 needs an offline Root, three intermediates and an approval with a CA key for every agent, repeated at most every 30 days. For one person with a few machines on a tailnet that is more work than the machines are worth, and work people avoid ends in one long-lived certificate copied everywhere.

**Decision.** A bare key pair is a second way to authenticate, in the shape of SSH: the host lists accepted public keys, the agent pins the host's key, and one file carries what the agent needs. The key rides in a self-issued certificate so that TLS, the session layer, policy and audit stay as they are. The service also checks source addresses itself, from the same table that generates the firewall rule.

**Consequences.**
- Revocation is deletion: no CRL and no expiry to wait for. In exchange a key without `--days` lives until someone removes it. `wrapd key list` shows them all.
- A `.wrapkey` is a bearer secret. The host writes it once, with a private ACL, and keeps no copy. Bringing one's own public key avoids moving a secret at all.
- The host holds no CA key, so a compromised host cannot mint agents for other hosts.
- `100.64.0.0/10` is not only Tailscale's, so the gate also requires the local address to sit on the Tailscale adapter. Whoever can create adapters on the host is already its administrator.
- Everyone on the tailnet reaches the port, though not past the handshake. Who is on the tailnet, and Tailscale's own ACLs, remain the operator's business.
- Relay and direct-dial modes stay certificate-only: the relay authenticates both sides by class, which bare keys do not have.

## Open risks (acknowledged, not solved in v1)

- Under the `system` profile, a bug in wrapd's control plane is a SYSTEM-level bug.
- The default disk quota is advisory; only the VHDX mode is a hard cap.
- TLS 1.2 stays enabled as long as any Windows PowerShell 5.1 client exists.
- The relay sees who talks to whom, when, and how much; no padding or cover traffic.
- The .NET host-certificate validation callback is hand-written and security-critical.
- Short-lived agent certificates shift risk onto whatever issues them; the repo ships CLI tooling,
  not an issuing service.
- A strictly sequential client that returns to its caller with a job still running will be detached
  by the host after the heartbeat window and must resume on its next call; this is specified as
  normal behaviour, but it costs a reconnect.
