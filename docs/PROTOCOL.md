# WRAP v1 — Windows Remote Agent Protocol

**Status:** Normative specification, protocol version 1, frame version 1.
**Audience:** implementers of a host (`wrapd`, Rust), a relay (`wrap-relay`, Rust) and a client (`WrapClient`, PowerShell 5.1 / 7+).
**Companion files:** `schema/wrap-v1.schema.json` (JSON Schema, draft 2020-12) and `schema/validate_examples.py` (validates every wire and audit example in this document against the schema).

The key words MUST, MUST NOT, REQUIRED, SHALL, SHOULD, SHOULD NOT, RECOMMENDED, MAY and OPTIONAL are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.

Every number in this document (default, limit, timeout) is repeated in the consolidated table in section 18. Where a number in the body and the table disagree, that is a defect in this document; the table is authoritative.

---

## Table of contents

1. Overview, goals, non-goals
2. Terminology and notation
3. Threat model and trust boundaries
4. Topologies and TLS roles
5. Identity and PKI
6. Transport and framing
7. Envelope
8. Session lifecycle
9. Verbs
10. Idempotency and the ledger
11. Streaming and output
12. Isolation and resource limits
13. Authorization policy
14. Relay protocol
15. Audit log
16. Windows service requirements
17. Client requirements (WrapClient)
18. Defaults and limits
19. Versioning and extensibility
20. Conformance test matrix
Appendix A. JSON Schema map
Appendix B. Worked end-to-end example
Appendix C. Deployment notes

---

## 1. Overview, goals, non-goals

### 1.1 What WRAP is

WRAP is a request/response/event protocol that lets an automated agent (typically an LLM-driven orchestrator running PowerShell) run programs, move files and inspect processes on a Windows machine through a single mutually authenticated TLS connection. The Windows side is a service, `wrapd`. The agent side is a PowerShell module, `WrapClient`. An optional relay, `wrap-relay`, lets both sides dial out so the Windows host needs no inbound port.

The wire unit is a **frame**: a 12-byte binary header, a UTF-8 JSON **envelope**, and an optional raw binary **payload**. Control data is JSON because PowerShell has `ConvertTo-Json`/`ConvertFrom-Json` built in; bulk bytes (stdout, stdin, file content) travel as raw payload because base64 inside JSON costs 33 % on the wire and far more in PowerShell memory.

Default TCP ports: `wrapd` in listen mode **9727**; `wrap-relay` **9728**.

### 1.2 Goals

1. **At-most-once execution with reliable result recovery.** A request id is executed at most once per host no matter how many times it is retried, across reconnects and across `wrapd` restarts. A retry yields the stored result, re-attaches to the still-running job, or reports that the outcome is unknown. It never runs the command a second time.
2. **Fixed TLS roles.** The host is always the TLS server and presents the host certificate; the agent is always the TLS client and presents the agent certificate. Who opens the TCP connection is irrelevant.
3. **No inbound port required.** Direct-dial and relay topologies work from behind NAT and host firewalls.
4. **Least privilege on the host.** Agent-facing file and process operations run under impersonation of a low-privilege identity; every child process lives in a Windows Job Object with CPU, memory, process-count and time limits, and dies with the session.
5. **Default-deny authorization** per principal: verbs, program allowlist, path roots, run-as identities, limits.
6. **Tamper-evident audit** with a hash chain, periodic seals mirrored to the Windows Event Log, and relay countersignatures.
7. **Implementable from built-ins** on Windows PowerShell 5.1 (.NET Framework 4.8) and PowerShell 7+: `TcpClient`, `SslStream`, `ConvertTo-Json`, `X509Chain`, `SHA256`. No native modules, no NuGet packages.
8. **One code path for output.** Program output is always delivered as channel-tagged events followed by exactly one exit event; the client module buffers it when the caller did not ask for streaming.

### 1.3 Non-goals for v1

The following are explicitly out of scope for version 1. A conforming implementation MUST NOT claim to provide them under the name WRAP v1.

- Pseudo-terminals (ConPTY) and interactive full-screen console applications.
- GUI applications and anything that needs an interactive desktop or a UAC consent prompt.
- Port forwarding or generic TCP tunnelling.
- Detach mode (work that outlives its session). "No live session, no running work" is an invariant of v1; detach is a possible future extension.
- OCSP. Revocation is short certificate lifetimes plus CRL files.
- QUIC, HTTP or WebSocket transports.
- Multiplexing several principals over one connection. One connection carries exactly one principal and one session.
- A TLS-terminating relay. The relay never holds a key that can decrypt WRAP traffic.

### 1.4 Deliverables and repository layout

This document governs the following deliverables, all in one repository:

| Path | Deliverable |
|---|---|
| `docs/PROTOCOL.md` | this specification; `docs/DESIGN-RATIONALE.md` records why it is the way it is |
| `schema/wrap-v1.schema.json`, `schema/validate_examples.py` | the JSON Schema and the example validator (Appendix A) |
| `server/` | one Cargo workspace with four crates: `wrap-proto` (framing, envelope types, canonical JSON, `arg_digest`, audit canonicalisation and the hash chain — shared by `wrapd`, `wrap-relay` and `wrap-client` so that they can never disagree on bytes), `wrapd` (the host service, sections 9–13, 15, 16), `wrap-relay` (the relay, section 14) and `wrap-client` (a second agent-side client: the library `wrap_client` and the command `wrap-client.exe`, 17.9) |
| `client/WrapClient/` | the PowerShell module (section 17) |
| `test/` | the conformance suite (section 20): `host.Dockerfile`, `run-container.ps1`, `vm.ps1`, `pki.ps1` |
| `README.md` | operator-facing deployment notes; it reproduces Appendix C and may not contradict this document |

Stack, fixed for v1: Rust with tokio, rustls (aws-lc-rs provider), tokio-rustls, the `windows-service` and `windows` crates; **no OpenSSL** anywhere in the server workspace. The client uses only what ships with Windows PowerShell 5.1 and PowerShell 7 (goal 7 of 1.2): no native modules, no NuGet packages. `wrap-client` is built from the server workspace's stack (tokio, tokio-rustls, the `windows` crate for CNG and the certificate store) and needs no PowerShell.

### 1.5 Supported platforms

**Host (`wrapd`).** Windows 10 version 1809 / Windows Server 2019 or later, x64 or arm64, is the supported and tested floor (the conformance suite's container image and VM, 20.1). Windows 10 version 1607 / Windows Server 2016 is supported with the fallbacks this document names — `CREATE_SUSPENDED` + `AssignProcessToJobObject` when `PROC_THREAD_ATTRIBUTE_JOB_LIST` fails (12.3), `MoveFileExW` where `FileRenameInfoEx` is unavailable (9.6) — and is not in the test matrix. Anything older (Windows Server 2012 R2, Windows 8.1) is **out of scope**: nested Job Objects under a container silo, `FileRenameInfoEx`, `LongPathsEnabled` (16.8) and the manifest-based Event Log channel install path (16.12) are not all available there and no further fallback is specified. TLS 1.3 on the host does not depend on the OS version: rustls implements it.

**Client (`WrapClient`).** Windows PowerShell 5.1 on .NET Framework 4.8, on Windows 10 1607+ / Windows Server 2016+ (on Windows 11 with the September 2022 or later .NET Framework cumulative update, 5.11); and PowerShell 7.2 or later on Windows. TLS 1.3 from the client needs the SChannel of Windows 11 / Windows Server 2022 (build 20348+); older clients negotiate TLS 1.2 (5.11). PowerShell 7 on Linux or macOS is not a v1 conformance target: the module relies on SChannel's key-container and certificate-store behaviour (5.9). `wrap-client` (17.9) supports the same Windows versions as the host; its library is written to build for other targets without the CNG and certificate-store parts (PEM credentials only), but that build is neither verified nor part of the test matrix.

**Relay (`wrap-relay`).** Any platform tokio and rustls support; the reference deployment and the test image are Linux x64 (20.1).

---

## 2. Terminology and notation

| Term | Meaning |
|---|---|
| **Host** | The Windows machine running `wrapd`. Always the TLS server. Identified by a certificate whose SAN URI is `wrap://host/<name>`. |
| **Agent** | The process that drives the host: the PowerShell module and whatever calls it. Always the TLS client. Identified by a certificate whose SAN URI is `wrap://agent/<name>`. |
| **Relay** | `wrap-relay`, an optional rendezvous service that splices two outbound TCP connections into one byte pipe. Identified by `wrap://relay/<name>`. It authenticates both parties on an *outer* TLS layer and sees only ciphertext of the *inner* WRAP TLS session. |
| **Principal** | The authenticated identity of an agent: the single `wrap://agent/<name>` URI in the agent certificate's Subject Alternative Name. Authorization, the idempotency ledger and session ownership are keyed by principal, never by certificate fingerprint. |
| **Connection** | One TCP connection carrying one inner WRAP TLS session. Identified by a host-assigned `conn_id`. Has its own frame sequence counters in each direction. |
| **Session** | A logical context identified by `sid`, created by `hello`, bound to one principal, that owns a Job Object, a scratch directory, running jobs and output buffers. A session outlives its connection for a grace period and can be resumed by a new connection of the same principal. |
| **Request** | A `kind:"req"` frame with a client-generated (or, for host-initiated requests, host-generated) request `id`. |
| **Response** | The single `kind:"res"` frame answering a request, carrying the same `id`. |
| **Event** | A `kind:"evt"` frame emitted by the host (or relay) that is not a response: output chunks, exit notices, file chunks, goodbye. |
| **Job** | One `execute` invocation and the process tree it created. `job_id` equals the request id of the `execute`. |
| **Frame** | 12-byte header + envelope + payload (section 6). |
| **Envelope** | The JSON object that is the frame's header body (section 7). |
| **Payload** | The raw bytes that follow the envelope in a frame. Never base64, never inside JSON. |
| **Ledger** | The host-global durable store of request outcomes keyed by (principal, request id) (section 10). |
| **Ledgered verb** | A verb whose requests are recorded in the ledger before their side effect: `execute`, `write_file`, `write_stdin`, `kill_process`. |
| **Runner** | The low-privilege local account `WrapRunner` under which agent commands run by default in the `system` service profile. |
| **fp** | Fingerprint: lowercase hex SHA-256 of a certificate's DER encoding (the whole certificate, not the SubjectPublicKeyInfo). |

Notation used in field tables:

- Types: `int` is a JSON integer; `u32`/`u64` are integers with the stated unsigned range; `bool`, `string`, `object`, `array<T>`, `T|null`.
- `ms` suffix means milliseconds; absolute times are Unix milliseconds (UTC), never strings.
- "32 hex" means exactly 32 lowercase hexadecimal characters; "64 hex" likewise.
- Paths in examples are Windows paths; inside JSON string literals backslashes are escaped as `\\`.

---

## 3. Threat model and trust boundaries

### 3.1 Parties and what each can do

**The host (`wrapd`)** is fully trusted by the agent for the host's own machine: whatever the host returns is the truth about that machine. The host trusts nothing the agent says except what the agent's certificate proves. Every agent-supplied string (`label`, `client`, paths, arguments, environment values) is untrusted input and is treated as data.

**The agent** is trusted exactly as far as the policy rule for its principal allows (section 13), and no further. A compromised or careless agent can do everything its rule permits, as often as its limits permit, and nothing else. In particular it cannot:

- run a program outside its `exec_allowlist`, read outside `read_roots`, or write outside `write_roots` (enforced on the canonical final path, then again by NTFS under impersonation);
- escape its Job Object's CPU, memory, process-count and time limits;
- kill processes outside its own session unless policy grants `kill_outside_session`, and then only with a start-time guard;
- cause a command to run twice by retrying;
- open the process or thread objects, scratch directory, pipes or output buffers of another session: each session's children run under a logon session of their own (one S4U logon per session, 16.3), the scratch ACL and the children's default DACL name that logon SID, and the session Job Object bounds the tree. What is isolated is exactly the Job Object, the scratch directory, the process/thread objects and the WRAP-side buffers; two sessions that run `run_as:"user:<name>"` for the same `<name>` share that user's files and registry, and under the `virtual` profile all `restricted` children share one identity (16.3);
- forge or alter audit records (it has no access to them).

**A leaked agent key** gives the thief the same rights as the agent until the certificate expires (default 7 days, maximum 30) or is listed in a CRL. It does not let the thief impersonate a host (host certificates chain to a different intermediate) or a relay. Short agent lifetimes are the primary revocation control; the per-rule limits (`max_sessions`, `max_inflight`, scratch quota, CPU) bound the damage rate.

**The relay** is semi-trusted. It authenticates both parties on its outer TLS layer and is relied upon for availability only. It **can** deny service, delay or drop traffic, observe metadata (which agent paired with which host, when, how many bytes, timing), and attempt to pair an agent with the wrong host. It **cannot** read or forge WRAP frames (it holds neither the host nor the agent private key, and the inner TLS session is end-to-end), impersonate either party, or replay inner frames (fresh inner keys per handshake, per-connection sequence numbers). Mispairing is defeated because the agent checks that the host certificate's SAN URI equals the host it asked for, and the host verifies the agent certificate. Metadata leakage is acknowledged and not mitigated in v1.

**A local administrator or SYSTEM on the host** can do anything on that machine, including rewriting any file `wrapd` writes. WRAP does not pretend otherwise. On-box ACLs on the audit log are a guard against bugs and against lower-privileged actors, not against SYSTEM. Tamper *evidence* against a local administrator comes only from copies that leave the box under a different authority: hash-chain seals mirrored to the Windows Event Log and forwarded off-box, and relay countersignatures over those seals (section 15).

**The network** is hostile. Everything crosses mutually authenticated TLS; TLS 1.2 is permitted only with ECDHE and AEAD cipher suites; TLS 1.3 is preferred.

### 3.2 What "tamper evidence" means here

A reader of the audit log can detect, after the fact, that records were edited, reordered, deleted from the interior, or removed from the tail, *provided that* at least one seal written after the tampered region exists in a place the tamperer could not also rewrite (the forwarded Event Log, or the relay's own record of a countersignature it issued). The hash chain alone is recomputable by anyone who can write the file; it is a consistency check, not evidence. A countersignature is evidence only when it is checked against the relay's copy (14.7): a host-side `countersign` record can be re-obtained by whoever holds the host key, because the relay signs what an authenticated host sends it.

### 3.3 Confused-deputy defences the implementation MUST keep

- Path authorization on the **canonical final path** returned by `GetFinalPathNameByHandleW`, never on the request string (section 13.4).
- `kill_process` outside the session Job Object requires policy **and** a start-time guard; PID reuse yields `stale_target`.
- Impersonation bracketed on one OS thread, never across an `.await` (section 16.4).
- Children inherit exactly three pipe handles and nothing else (section 16.5).
- Session Job Object handles are non-inheritable and owned solely by `wrapd`, so `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` actually fires when `wrapd` dies.
- Host-initiated traversal of a scratch directory (quota walk, deletion at close, orphan GC) never follows a reparse point and aborts when an entry resolves outside the scratch root (section 12.5): a junction planted by a child cannot redirect the host's own deletes into the ledger, audit or PKI directories.
- The `restricted` run-as token is never derived from the `LocalSystem` token, and no run-as value other than `service` yields a token whose user is `S-1-5-18` (section 16.3).

---

## 4. Topologies and TLS roles

In every topology the host runs the TLS **server** handshake and the agent runs the TLS **client** handshake. TLS does not care which side called `connect()`; `tokio-rustls`'s `TlsAcceptor` accepts over an outbound `TcpStream`, and .NET's `SslStream.AuthenticateAsClient` works on an accepted socket.

### 4.1 Listen mode

```
   agent (TLS client)                           host wrapd (TLS server)
   ------------------                           -----------------------
   TcpClient.Connect(host:9727)  ---- TCP ---->  TcpListener 0.0.0.0:9727
   SslStream.AuthenticateAsClient  <== mTLS ==>  TlsAcceptor.accept()
   hello ........................................ hello res
```

`wrapd` binds `0.0.0.0:9727` (`listen.bind` in `wrapd.toml`, 16.14). An inbound firewall rule is required (section 16.9). Pre-authentication limits apply (section 12.8).

### 4.2 Direct-dial mode

```
   agent (TLS client)                           host wrapd (TLS server)
   ------------------                           -----------------------
   TcpListener agent:port  <----- TCP --------  TcpStream::connect(agent:port)
   SslStream.AuthenticateAsClient  <== mTLS ==>  TlsAcceptor.accept() on the outbound socket
   hello ........................................ hello res
```

`wrapd` is configured with one or more agent endpoints (`[[direct_dial.endpoints]]` in `wrapd.toml`, 16.14: `addr` as `host:port` plus `principal`, the expected agent URI). For each endpoint it keeps at most one connection; after the session ends or the connection drops it redials with full-jitter exponential backoff (base 1 s, cap 30 s). The agent runs `Start-WrapListener` (or `Connect-WrapSession -Mode Wait`, its single-session form, 17.6), accepts the socket, and performs the TLS *client* handshake on it. No inbound port exists on the Windows host.

**Endpoint principal check.** The configured `principal` is consumed at `hello`: after the handshake the host compares the authenticated SAN URI with the endpoint's `principal` (5.5 step 5). A mismatch is answered `auth_failed` (audit `auth_fail` reason `endpoint_principal`, 15.5), the connection is closed, and the endpoint is redialled after backoff; the policy rule of whatever principal answered is never applied. Whoever answers the dialled socket is thereby held to the identity the operator configured for that address, not merely to "some agent that has a rule". The pre-authentication limits of 12.8 apply to the dialled connection except the per-source-IP cap, which is listen-mode only.

### 4.3 Relay mode

```
   agent                      wrap-relay :9728                       host wrapd
   -----                      ----------------                       ----------
                   outer mTLS (relay cert)       outer mTLS (relay cert)
   ---- control: relay_connect ---->  <---- control: relay_register ----
                                      ---- control: relay_open ------->
   ---- data: relay_data(agent) --->  <---- data: relay_data(host) -----
                 [relay splices the two data connections: copy_bidirectional]
   <=================== inner mTLS: agent = TLS client, host = TLS server ===================>
   hello .............................................................. hello res
```

Both parties dial the relay. Each opens an outer mTLS connection to the relay (relay certificate chains to Relays-CA; the host presents its host certificate, the agent its agent certificate). Control and data are separate connections. After both `relay_data` frames have arrived the relay stops parsing and copies bytes in both directions; the inner WRAP TLS handshake then runs end to end through the splice. Section 14 specifies the relay protocol.

### 4.4 Topology-independent rules

- The inner WRAP protocol (sections 6–13) is byte-identical in all three topologies.
- The agent names the host it wants by host URI (`wrap://host/<name>`), never by DNS name or IP. The host's certificate is verified against that URI (section 5.6).
- A session (`sid`) survives a change of transport: a client may lose its relay data path and resume the same session over a fresh pairing, or even over listen mode, as long as it presents the same principal within the grace period.

### 4.5 The network gate (listen mode)

With `access.enabled = true` (16.14) the host decides **before the TLS handshake** whether the source address of a connection may talk to it at all. The decision comes from the `[network]` table of `<data_dir>\access.toml`:

```toml
[network]
tailscale = true                 # admit every machine of the tailnet
allow     = ["192.168.1.20"]     # and these addresses or ranges
```

- A connection is admitted when its source is loopback, or lies in an `allow` entry, or, with `tailscale = true`, when source **and** local address both lie in Tailscale's ranges (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) **and** the local address belongs to an adapter of this machine named or described as Tailscale's. The range alone is not proof: `100.64.0.0/10` is shared address space that carriers and hotspots also hand out.
- `allow` takes IPv4 and IPv6 addresses and CIDR ranges. A range wider than /8 (IPv4) or /16 (IPv6), an unspecified or a multicast address makes the file invalid: "everyone" cannot be written.
- A refused connection is closed without a byte being read or sent and audited as `auth_fail` with reason `network`.
- The firewall rule of 16.9 is generated from the same table.
- Being admitted authenticates nobody. The peer still proves its identity as in 5.5 or 5.12.
- The table is hot-reloaded with the rest of `access.toml` (5.12). A live session whose agent connects from an address no longer admitted is closed (`goodbye` `revoked`).

With `access.enabled = false` (the default) there is no gate in the service and only the firewall rule scopes the port.

## 5. Identity and PKI

### 5.1 CA layout

WRAP uses a deployment-private PKI. An offline root signs three intermediates, one per class of participant. Verifiers trust the intermediate for the class they expect, never the root directly, so a certificate of one class can never satisfy a verifier expecting another.

```
                 WRAP Root CA  (offline, 10 y)
                 /      |       \
        Hosts-CA     Agents-CA     Relays-CA      (5 y each, pathLen 0)
           |            |             |
      host leaves   agent leaves   relay leaves
     wrap://host/*  wrap://agent/*  wrap://relay/*
```

| Verifier | Trust anchor(s) | Expects |
|---|---|---|
| Host verifying an agent (inner TLS) | Agents-CA only | agent leaf, EKU clientAuth |
| Agent verifying a host (inner TLS) | Root pinned as the chain anchor **and** Hosts-CA pinned as the leaf's issuer (both by `fp`); the Root is in the extra store so the chain terminates at a self-signed certificate | host leaf, EKU serverAuth, SAN URI = intended host |
| Relay verifying a dialer (outer TLS) | Hosts-CA and Agents-CA | host leaf (EKU clientAuth) or agent leaf |
| Host or agent verifying the relay (outer TLS) | Root pinned as anchor **and** Relays-CA pinned as issuer | relay leaf, EKU serverAuth, SAN URI = configured relay |

### 5.2 Certificate profiles

| Class | Issuer | Subject (RECOMMENDED) | SAN | EKU | Key usage | Key type | Lifetime default (max) |
|---|---|---|---|---|---|---|---|
| Root | self | `CN=<deployment> WRAP Root CA` | none | none | keyCertSign, cRLSign | ECDSA P-384 | 10 y |
| Hosts-CA / Agents-CA / Relays-CA | Root | `CN=WRAP Hosts CA` etc. | none | none | keyCertSign, cRLSign; basicConstraints CA, pathLen 0 | ECDSA P-384 | 5 y |
| Host leaf | Hosts-CA | `CN=<name>, OU=Hosts, O=<org>` | exactly one URI `wrap://host/<name>` (DNS SANs MAY be present and are ignored) | id-kp-serverAuth **and** id-kp-clientAuth | digitalSignature | ECDSA P-256 | 90 d |
| Agent leaf | Agents-CA | `CN=<name>, OU=Agents, O=<org>` | exactly one URI `wrap://agent/<name>` | id-kp-clientAuth | digitalSignature | ECDSA P-256 | 7 d (30 d) |
| Relay leaf | Relays-CA | `CN=<name>, OU=Relays, O=<org>` | exactly one URI `wrap://relay/<name>` | id-kp-serverAuth | digitalSignature | ECDSA P-256 (REQUIRED: countersignatures use this key) | 90 d |

Host leaves carry **both** EKUs because in relay mode the host dials the relay as a TLS *client*; `webpki` enforces EKU whenever the extension is present and would reject a serverAuth-only certificate presented as a client certificate. Verifiers MUST accept leaves that carry additional EKUs beyond the required ones. RSA keys (≥ 2048 bit) MAY be accepted by verifiers; the shipped `wrapd cert` tooling issues ECDSA only.

An issuing tool MUST refuse to issue a leaf with zero or more than one `wrap://` URI SAN. A verifier MUST reject a leaf that has zero or more than one `wrap://` URI SAN (`auth_failed`, reason `no_san`).

### 5.3 Naming

`<name>` in a WRAP URI matches `^[A-Za-z0-9._-]{1,64}$`. URIs are compared as exact, case-sensitive strings. The full URI grammar is `^wrap://(host|agent|relay)/[A-Za-z0-9._-]+$`. No DNS identity is used anywhere in WRAP: a host behind a relay or dialing out has no DNS name, and the URI is what the agent pins.

### 5.4 Fingerprints and pin sets

`fp` is the lowercase hex SHA-256 of the certificate's DER encoding (`X509Certificate2.RawData` on .NET; the `CertificateDer` bytes in rustls). It is **not** the SPKI hash and not the SHA-1 thumbprint. Wherever a pin is configurable (agent pins in policy, host pins in client configuration, relay pins on both) it is a **set** of fingerprints, so a rotation can overlap: the new certificate is added to the set before it is deployed and the old one removed afterwards. An empty set means "no pin".

### 5.5 Host-side verification of agents

The host builds its rustls `ServerConfig` as follows (names are rustls 0.23 / rustls-webpki 0.103 APIs; `rustls-webpki` MUST be at least 0.103.10, see GHSA-pwjx-qhcg-rvj4):

```rust
let mut roots = RootCertStore::empty();
roots.add(agents_ca_der)?;                         // Agents-CA ONLY: never the Root, never Hosts-CA
let inner = WebPkiClientVerifier::builder(Arc::new(roots))
    .with_crls(crls)                               // zero or one CRL issued by Agents-CA
    // default UnknownStatusPolicy::Deny and RevocationCheckDepth::Chain are kept:
    // do NOT call allow_unknown_revocation_status() or only_check_end_entity_revocation()
    .build()?;
let verifier = Arc::new(WrapClientVerifier {
    inner,
    tolerance: Duration::from_secs(300),           // notBefore tolerance
    time_defer: Duration::from_secs(86_400),       // cert_time deferral window (both sides)
    crl_next_update: loaded_crl_next_update,       // None when no CRL is configured
    crl_max_staleness: Duration::from_secs(86_400),
    agent_max_lifetime: Duration::from_secs(30 * 86_400),
});
let config = ServerConfig::builder_with_protocol_versions(&[&TLS13, &TLS12])
    .with_client_cert_verifier(verifier)
    .with_single_cert(host_chain, host_key)?;
config.alpn_protocols = vec![b"wrap/1".to_vec()];  // offered, not required (no ALPN API on .NET Framework)
```

`WrapClientVerifier` implements `ClientCertVerifier` by delegating to `inner` and adds four things rustls does not do by itself:

- **CRL staleness.** Before delegating, it checks `now > crl_next_update + crl_max_staleness` (24 h, 5.7) and, if so, returns `CertificateError::ExpiredRevocationList` (audit `auth_fail` reason `crl_stale`). rustls's own `enforce_revocation_expiration()` is **not** used: it has no tolerance and would refuse at `nextUpdate` exactly. The default rustls behaviour of not treating an expired CRL as an error is therefore overridden by this explicit check, never relied upon.
- **notBefore tolerance.** If `inner.verify_client_cert(end_entity, intermediates, now)` fails with `CertificateError::NotValidYet`, it calls it again with `now + tolerance` (300 s) and accepts if that succeeds.
- **Deferred time failure (`cert_time`).** If the only failure is `NotValidYet` or `Expired` **and** the certificate's validity window is within `time_defer` (24 h) of `now` on the failing side, the verifier accepts the handshake and marks the connection `cert_time_invalid`. Such a connection admits exactly one frame: a `hello`, which is answered `auth_clock` and then the connection is closed (audit `auth_fail` reason `cert_time`, Event Log 1202). No other verb is ever admitted on it. This is what makes a clock problem visible to the client as a WRAP error instead of an opaque TLS alert; a certificate further outside its validity than `time_defer` is rejected at the handshake (reason `cert_time` as well).
- **Agent lifetime cap.** `notAfter − notBefore ≤ agent_max_lifetime` (default 30 d, host config `tls.agent_max_lifetime_days`); otherwise the handshake is rejected (audit `auth_fail` reason `lifetime`). The issuing CLI enforces the same maximum, but the verifier does not trust the issuer to have done so.

Any other error is final. The `ServerConfig` lives behind an `arc_swap::ArcSwap` so certificate, key and CRL reloads swap in a new config without dropping listeners.

The handshake-level checks (performed by the verifier; failure aborts the handshake with a TLS alert, the client observes an `AuthenticationException`, and the host writes an `auth_fail` audit record whose `reason` is named in parentheses):

1. The chain terminates at Agents-CA (`chain`).
2. Signatures and key usage are valid; the leaf carries id-kp-clientAuth (`chain`).
3. `notBefore ≤ now + 300 s` and `notAfter > now`, subject to the `cert_time` deferral above (`cert_time`); `notAfter − notBefore ≤ agent_max_lifetime` (`lifetime`).
4. If a CRL is configured, one is loaded and not stale (`crl_stale`), and the leaf is not listed (`revoked`). A configured but missing, unparseable or stale CRL rejects every handshake (fail closed, 5.7).

The post-handshake checks (performed when the `hello` request arrives; failure is reported in the `hello` response, then the host closes the connection; every error that answers a `hello` is fatal to the connection):

5. The leaf carries exactly one `wrap://agent/<name>` URI SAN; otherwise `auth_failed` (`no_san`). The principal is that URI. In direct-dial mode the principal MUST additionally equal the dialled endpoint's configured `principal` (4.2, 16.14); otherwise `auth_failed` (`endpoint_principal`).
6. The connection is not marked `cert_time_invalid`; otherwise `auth_clock` (`cert_time`).
7. The principal matches a policy rule (section 13.3); otherwise `policy_denied`.
8. If the matched rule has a non-empty `pin` set, `fp` MUST be in it; otherwise `auth_failed` (`pin_mismatch`).
9. If a CRL loaded after the handshake lists the leaf: `revoked`.
10. `|hello.ts − host now| ≤ skew_allowance (3 600 000 ms)`; otherwise `auth_clock` (`skew`). The client's request ids embed its clock (section 7.3), so a skewed client would fail every request with `id_in_future`/`id_too_old`; failing at `hello` makes the cause visible.

### 5.6 Agent-side verification of hosts (normative recipe)

The agent has no DNS name to check. .NET's default validation therefore always reports `RemoteCertificateNameMismatch`, and because the CA is private it reports `RemoteCertificateChainErrors` too. The callback MUST ignore exactly those two conditions and perform its own verification. `CustomRootTrust`/`CustomTrustStore` exist only on .NET 5+ and MAY be used on PowerShell 7; the recipe below works on both runtimes and is the one conformance requires.

Inputs, per connection: `TrustChain` (the class intermediate — Hosts-CA for the inner connection, Relays-CA for the outer — **and** the Root certificate, as `X509Certificate2` objects), `RootFp` (the `fp`, 5.4, of the Root), `IssuerFp` (the `fp` of the class intermediate that MUST have issued the leaf), `ExpectedUri` (`wrap://host/<name>` or `wrap://relay/<name>`), optional `Pins` (set of leaf `fp`). All pins are SHA-256 `fp` values; the SHA-1 `Thumbprint` property is never used. The module derives `TrustChain`, `RootFp` and `IssuerFp` from the files of the `-TrustRoot` directory and from nothing else (17.6): the class of an intermediate is decided by the file it was read from, never by its Subject and never by trying which certificate of a bundle signed the leaf.

The callback is created **per connection** by `New-WrapValidationCallback`, which closes over a private, immutable copy of its configuration. A callback MUST NOT read mutable module or script state (`$script:...`): in relay mode two handshakes with different expected URIs and trust chains run on the same stream stack (14.10), and a module may hold sessions to several hosts in one runspace, so a shared configuration would validate a handshake against the wrong host.

```powershell
function New-WrapValidationCallback([hashtable]$Config) {
    # Private, immutable copy; the closure below sees only $cfg.
    $cfg = @{
        TrustChain  = @($Config.TrustChain)
        RootFp      = [string]$Config.RootFp
        IssuerFp    = [string]$Config.IssuerFp
        ExpectedUri = [string]$Config.ExpectedUri
        Pins        = @($Config.Pins)
    }
    $sb = {
        param($sender, $certificate, $chain, $sslPolicyErrors)
        try {
            if ($null -eq $certificate) { return $false }
            if ($sslPolicyErrors -band [System.Net.Security.SslPolicyErrors]::RemoteCertificateNotAvailable) { return $false }
            $leaf = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $certificate

            $c = New-Object System.Security.Cryptography.X509Certificates.X509Chain
            $c.ChainPolicy.RevocationMode      = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
            $c.ChainPolicy.VerificationFlags   = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::AllowUnknownCertificateAuthority
            $c.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromMilliseconds(1)   # never fetch AIA/CRL over the network
            foreach ($ca in $cfg.TrustChain) { [void]$c.ChainPolicy.ExtraStore.Add($ca) }
            [void]$c.Build($leaf)                      # return value is ignored; the status list is what counts
            foreach ($s in $c.ChainStatus) {
                if ($s.Status -ne [System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::NoError -and
                    $s.Status -ne [System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::UntrustedRoot) { return $false }
            }
            # PartialChain, NotTimeValid, NotSignatureValid, InvalidBasicConstraints, Revoked ... all return $false above.
            if ($c.ChainElements.Count -ne 3) { return $false }    # exactly leaf -> class intermediate -> Root
            if ((Get-WrapFingerprint -Certificate $c.ChainElements[2].Certificate) -ne $cfg.RootFp)   { return $false }
            if ((Get-WrapFingerprint -Certificate $c.ChainElements[1].Certificate) -ne $cfg.IssuerFp) { return $false }

            if (-not (Test-WrapEku -Certificate $leaf -Oid '1.3.6.1.5.5.7.3.1')) { return $false }   # id-kp-serverAuth
            $uri = Get-WrapSanUri -Certificate $leaf
            if ($uri -cne $cfg.ExpectedUri) { return $false }
            if ($cfg.Pins.Count -gt 0) {
                $fp = Get-WrapFingerprint -Certificate $leaf
                if ($cfg.Pins -notcontains $fp) { return $false }
            }
            return $true
        } catch { return $false }
    }.GetNewClosure()
    return [System.Net.Security.RemoteCertificateValidationCallback]$sb
}

function Get-WrapFingerprint([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { ([System.BitConverter]::ToString($sha.ComputeHash($Certificate.RawData))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Test-WrapEku($Certificate, [string]$Oid) {
    foreach ($ext in $Certificate.Extensions) {
        if ($ext.Oid.Value -eq '2.5.29.37') {
            $eku = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]$ext
            foreach ($o in $eku.EnhancedKeyUsages) { if ($o.Value -eq $Oid) { return $true } }
        }
    }
    return $false
}

# .NET Framework 4.8 has no typed accessor for URI SANs and X509Extension.Format() output is
# locale-dependent, so the SAN is parsed from DER. subjectAltName ::= SEQUENCE OF GeneralName;
# uniformResourceIdentifier is [6] IMPLICIT IA5String, i.e. tag byte 0x86.
function Get-WrapSanUri($Certificate) {
    foreach ($ext in $Certificate.Extensions) {
        if ($ext.Oid.Value -ne '2.5.29.17') { continue }
        $der = $ext.RawData
        if ($der[0] -ne 0x30) { return $null }
        $p = 1; $len = Read-WrapDerLength $der ([ref]$p)
        $end = $p + $len
        $found = @()
        while ($p -lt $end) {
            $tag = $der[$p]; $p++
            $l = Read-WrapDerLength $der ([ref]$p)
            if ($tag -eq 0x86) { $found += [System.Text.Encoding]::ASCII.GetString($der, $p, $l) }
            $p += $l
        }
        $wrap = @($found | Where-Object { $_ -clike 'wrap://*' })
        if ($wrap.Count -eq 1) { return $wrap[0] } else { return $null }   # zero or several wrap:// URIs: reject
    }
    return $null
}

function Read-WrapDerLength([byte[]]$Der, [ref]$Pos) {
    $b = $Der[$Pos.Value]; $Pos.Value++
    if ($b -lt 0x80) { return [int]$b }
    $n = $b -band 0x7F; $v = 0
    for ($i = 0; $i -lt $n; $i++) { $v = ($v * 256) + $Der[$Pos.Value]; $Pos.Value++ }
    return [int]$v
}
```

Rules the callback embodies:

- `RemoteCertificateNameMismatch` is expected and ignored. `RemoteCertificateChainErrors` is expected (private CA) and resolved by the manual chain build. `RemoteCertificateNotAvailable` fails.
- Accept only if every `ChainStatus` is `NoError` or `UntrustedRoot`. `PartialChain` (the Root was not supplied), `NotTimeValid`, `Revoked`, `NotSignatureValid` and everything else fail.
- The chain MUST have exactly three elements. Element 2 (the anchor) MUST equal `RootFp` and element 1 (the leaf's issuer) MUST equal `IssuerFp`, both compared as SHA-256 `fp`. Pinning the Root alone is **not** sufficient: every intermediate under the Root can mint a leaf with `serverAuth` and a `wrap://host/<name>` SAN (relay leaves carry `serverAuth` by profile), so without the issuer check a relay operator or a compromised Agents-CA could impersonate any host to every agent, contradicting 5.1 and 14.8. Pinning Hosts-CA as the *anchor* instead does not work: with the Root in `ExtraStore` the chain always terminates at the Root, and without it the status is `PartialChain`. Because the Root is in `ExtraStore`, the chain terminates at the Root even when it is absent from the machine's Trusted Root store (`UntrustedRoot`); if an operator did install it there the status is `NoError`, which is also accepted.
- The leaf's SAN URI MUST equal the host the agent intended to reach (the `-Host` argument or the `host_id` it asked the relay for). This single comparison is what defeats a mispairing relay.
- `targetHost` MUST NOT be null (`AuthenticateAsClient` throws `ArgumentNullException`). The client passes the `<name>` of the expected URI: non-empty, so that SNI is sent and SChannel's own name check produces the expected `RemoteCertificateNameMismatch`. An empty string is tolerated by both runtimes (the .NET Framework substitutes an internal placeholder) but disables SNI and MUST NOT be used. The host ignores SNI.
- The same recipe, with `TrustChain = {Relays-CA, Root}`, `IssuerFp` = the `fp` of Relays-CA, the relay URI as `ExpectedUri` and the relay pin set, is used for the outer relay connection; it gets its own callback instance (14.10).
- The callback runs on the thread that called the synchronous `AuthenticateAsClient`, which owns a PowerShell runspace. The asynchronous and Begin/End variants invoke it on thread-pool threads where a scriptblock delegate fails with "no Runspace available", the callback evaluates to `$false` and every handshake is rejected; the synchronous forms are therefore mandatory (17.1 rule 8).

### 5.7 Revocation and CRL semantics

- **Primary control:** agent certificates live 7 days by default and at most 30. Host and relay certificates live 90 days.
- **Backstop:** one CRL file per verifier, X.509 v2 CRL in PEM or DER, signed by the intermediate whose leaves it covers. Host configuration: `tls.agents_crl` in `wrapd.toml` (16.14; RECOMMENDED in production). Relay configuration: `tls.hosts_crl`, `tls.agents_crl` in `wrap-relay.toml` (16.14). The agent does not check host CRLs (`RevocationMode = NoCheck`); it relies on the 90-day lifetime and on pin sets.
- **Delivery** is out of band (configuration management, a scheduled task, or copying by hand). `wrapd` never fetches CRLs over the network in v1; a host that accepts no inbound connections has no in-band CRL path, and that is accepted.
- **Loading:** at start, on file change (directory watcher), and at least every 10 minutes. A load MUST verify the CRL signature against the issuing intermediate and `thisUpdate ≤ now + 300 s`. Every load, successful or not, writes a `crl_load` audit record and an Event Log entry.
- **Missing or invalid CRL:** if `tls.agents_crl` is configured and the file is missing, unparseable or fails its signature check **at start**, the host refuses every new handshake until a valid CRL loads (fail closed; audit `auth_fail` reason `crl_stale`). A failed **reload** keeps the last-known-good CRL in force; its own `nextUpdate` still governs staleness, so a CRL that cannot be replaced eventually fails closed on its own.
- **Staleness:** a loaded CRL is stale when `now > nextUpdate + 86 400 000 ms` (24 h). While stale, the host MUST refuse every new handshake (audit `auth_fail`, reason `crl_stale`; Event Log 1201) — fail closed for new sessions. Existing sessions continue. The check is performed by `WrapClientVerifier` itself (5.5), not by rustls's `enforce_revocation_expiration()`, which has no tolerance.
- **Effect on live sessions:** after each successful load the host scans live sessions; a session whose agent certificate is listed receives `evt goodbye` with reason `revoked`, the connection is closed with `close_notify`, and the session is closed immediately (kill sequence of section 8.6, no grace). The ledger is unaffected: a retry with a renewed certificate of the same principal returns stored results.
- rustls defaults are kept: unknown revocation status is denied; `allow_unknown_revocation_status` MUST NOT be used.

### 5.8 Clock tolerance

| Check | Tolerance |
|---|---|
| Agent certificate `notBefore` at handshake | 300 000 ms (5 min) into the future accepted |
| Agent certificate `notAfter` | none |
| Agent certificate time failure deferred to `hello` (`cert_time`, 5.5) | validity window within 86 400 000 ms (24 h) of `now`: handshake accepted, `hello` answered `auth_clock`, then closed |
| Agent certificate lifetime (`notAfter − notBefore`) | ≤ 30 d (`tls.agent_max_lifetime_days`); otherwise rejected at handshake |
| CRL `thisUpdate` | 300 000 ms into the future accepted |
| CRL `nextUpdate` | 86 400 000 ms past accepted (then stale) |
| `hello.ts` versus host clock | 3 600 000 ms (`skew_allowance`); beyond it `auth_clock` |
| Request id embedded time | section 7.3 (`id_too_old` / `id_in_future`) |

Audit `ts` values are wall clock and informational; ordering authority is the audit `seq`. `w32time` synchronisation is a mandatory install step (section 16.13).

### 5.9 Credential custody

**Host.** Files under `%ProgramData%\WRAP\pki\`: `host.key` (PKCS#8 PEM, unencrypted), `host.crt` (leaf followed by Hosts-CA), `agents-ca.crt`, `relays-ca.crt` (relay mode), `root.crt`, optional `agents.crl`. ACL of the directory and files (inheritance from `%ProgramData%` disabled, 16.13): `SYSTEM: Full`, `Administrators: Read`, and in the `virtual` service profile additionally `NT SERVICE\wrapd: Read`; **no** ACE for `Users`, `Everyone`, `WrapRunner` or any run-as identity. Under `virtual` a `restricted` child carries the service SID as its user and would otherwise inherit that Read; it is kept out by its restricting SIDs (16.3), which the directory grants nothing to. rustls consumes the key from memory; CNG/TPM-backed keys would need a custom `rustls::sign::SigningKey` over `NCryptSignHash` and are a documented future option, not part of v1.

**Agent.** The private key MUST be in a persisted CSP/KSP container, because SChannel cannot use an ephemeral key for client authentication (the handshake fails with `0x8009030E`, SEC_E_NO_CREDENTIALS). Acceptable forms:

- a PKCS#12 (PFX) file loaded with `X509KeyStorageFlags.UserKeySet` (interactive or per-user agent) or `MachineKeySet` (agent running as a service), never `EphemeralKeySet`; the PFX file ACL grants only the agent's own account;
- a certificate in `Cert:\CurrentUser\My` (or `LocalMachine\My` for a service) selected by thumbprint.

The host trusts Agents-CA directly, so the agent needs to present only the leaf; no client-side intermediate is required. Because SChannel otherwise chooses a client certificate by matching the server's acceptable-issuer list and may send none, the client MUST install a `LocalCertificateSelectionCallback` that returns the configured certificate unconditionally (section 17.2).

**Agent, `wrap-client` (17.9).** rustls, not SChannel, performs the handshake, so the persisted-container requirement above is SChannel's and does not bind it; the forms it accepts are:

- a certificate in `Cert:\CurrentUser\My` (or `LocalMachine\My`) selected by thumbprint whose private key is a CNG key, non-exportable or not: the key never leaves CNG; the client's `rustls::sign::SigningKey` acquires it with `CryptAcquireCertificatePrivateKey` (`CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG`) and signs with `NCryptSignHash` (ECDSA P-256: the `r || s` result converted to the DER `ECDSA-Sig-Value` TLS needs; RSA: PSS, or PKCS#1 v1.5 where only that is offered). This is the module's form, so a certificate paired by `Request-WrapEnrollment` or the setup wizard and one enrolled by `wrap-client enroll` (default key store) are interchangeable between the two clients;
- a certificate PEM and an unencrypted PKCS#8 key PEM, consumed from memory like the host's key. The key file MUST be readable by the agent's own account only: `wrap-client enroll --key-store file` creates it with a protected DACL granting only the current user already in the creating call's security attributes, with no sharing, so the file never exists with a wider ACL (an `--out` directory it creates is owner-only as well). Only ECDSA keys are written in this form; RSA agent keys stay in CNG.

A PFX file is not a `wrap-client` form; import it into the store and use the thumbprint. The client presents the configured leaf whatever acceptable-issuer list the host sends.

### 5.10 Enrollment and rotation

**CA, host and relay material** is issued out of band with `wrapd cert` (built on `rcgen`):

| Command | Produces |
|---|---|
| `wrapd cert init-root --name <deployment>` | Root key + certificate (keep offline) |
| `wrapd cert issue-ca --class hosts\|agents\|relays` | the three intermediates |
| `wrapd cert issue-host --name <n>` | host leaf with SAN `wrap://host/<n>`, both EKUs, PKCS#8 key |
| `wrapd cert issue-relay --name <n>` | relay leaf |
| `wrapd cert issue-agent --name <n> --days 7 --pfx <file>` | agent leaf, PFX export (max `--days 30`): the **manual** alternative to pairing for an agent that cannot reach the host before it has a certificate |
| `wrapd cert crl --class agents --revoke <serial>...` | CRL for the class |

**Agent enrollment (pairing).** An agent normally obtains its certificate from the host it will talk to, over the listen port, without a key or PFX file copied by hand: the private key is generated on the agent and never leaves it; the host signs only the agent's public key; a one-time **pairing token** shown to the person at the agent and typed by the host administrator ties the two together; and access is granted only by an explicit policy rule, which the approval writes as a narrow starting rule for the operator to edit. From the first session on, nothing differs from an agent enrolled by hand: every connection is mutual TLS and is checked exactly as in 5.5.

1. **Client.** `Request-WrapEnrollment` (17.6) creates an ECDSA P-256 key in a persisted, non-exportable key container (RSA ≥ 2048 MAY be used instead; SChannel needs a persisted key, 5.9), builds a PKCS#10 request for it (its subject and extensions are advisory: the issuer ignores them), and draws a token: 32 bytes from the CSPRNG, encoded as RFC 4648 base32 **without padding** (52 characters), displayed in groups of four separated by dashes (`XXXX-XXXX-…`). **Normalisation**, applied by both sides before any use: strip dashes and whitespace, upper-case. The token is never written to disk or to a log on either side, never put on a command line by the module, and the host stores and compares only its hash (below).
2. **Enrollment connection.** The client opens a TLS connection to the listen port **without a client certificate**: server authentication exactly as in 5.6 (the selection callback returns null), nothing else. It sends one `enroll` request, reads the one response, and the connection ends. A host with `enroll.enabled = true` (16.14; listen mode only) REQUESTS a client certificate in its handshake but completes the handshake without one; a certificate that *is* presented is verified exactly as in 5.5, with every check and audit reason of that section. With `enroll.enabled = false` (the default) the handshake fails without a client certificate as before.
3. **Pending.** The host validates the request (below), stores it as pending and answers `status:"pending"` with a `request_id`. The client shows the token and the instruction to run `wrapd pair approve <token>` on the host.
4. **Approval.** The host administrator runs `wrapd pair approve <token> --ca-dir <dir>` (`--ca-dir` holds `agents-ca.key` and `agents-ca.crt`; `--data-dir` is the host's `host.data_dir`, default `C:\ProgramData\WRAP`, for every `wrapd pair` command; `--org` sets the leaf's `O=`, default `WRAP`; the token is read from the console without echo when omitted; `wrapd pair list` shows what is pending by id, full name, key fingerprint and source; `wrapd pair deny <request_id|token>` refuses). Approval finds the pending request by token hash and, **before anything is signed or written**: verifies the request again (self-signature, key type, a signature algorithm that fits the key: `ecdsa-with-SHA256` for P-256, `sha256/384/512WithRSAEncryption` for RSA); works out the policy edit (below) and refuses a name that already has a `# wrapd pair:` block (another certificate for that name is in use, or the agent is renewing: `--replace` rewrites the block, `--no-rule` keeps it) or that an earlier rule's principal glob already matches (first match wins, 13.3: `--allow-shadowed`); builds the policy file with the block in place exactly as the host loads it (13.3–13.5, 13.8) and refuses it if the host would; and prints the request (id, name and principal, key type and full `key_fp`, source address, age, client string) and the policy action. On a console it then asks for confirmation (`--yes` skips the question; from a script there is none). Only then does it sign **only the request's public key** with Agents-CA as an agent leaf of the 5.2 profile: subject `CN=<name>, OU=Agents, O=<org>`, exactly one SAN `wrap://agent/<name>`, EKU clientAuth, digitalSignature, a fresh serial, default 7 days and at most 30 (`--days`); `<name>` is the request's, re-validated against 5.3, and the leaf's SubjectPublicKeyInfo is checked to be the request's byte for byte. It then writes the policy rule (below), the issued record, and deletes the pending one.
5. **Pickup.** The client polls `enroll_poll` every `poll_after_ms` (3 000) on a **new** enrollment connection each time until the answer is `issued` or `denied`, or `not_found` after a `pending` (the request expired or was consumed), or its own timeout passes. An issued certificate is handed out **once**: the poll that returns it deletes the record, and a later poll with the same token is `not_found`.
6. **Install.** On `issued` the client binds the certificate to its key container and installs it in `Cert:\CurrentUser\My` (5.9); its first `Connect-WrapSession -Certificate <thumbprint>` is an ordinary session.

**Wire contract.** Frames and envelopes are the normal ones (6, 7): `kind:"req"` with a module-minted `id` (7.3), `op` `enroll` or `enroll_poll`, no `sid`; the response is `kind:"res"` with `ok` and `body`, or `err`. The two operations are not verbs (9): they are accepted **only** on an enrollment connection, and only as its first and only frame.

| Message | Body |
|---|---|
| `enroll` request | `{"name": <agent name, 5.3>, "csr": <PEM PKCS#10>, "token": <token, any spelling>, "client": <client string, ≤ 128 chars>}` |
| `enroll` response | `{"status": "pending", "request_id": <32 hex>, "expires_ms": <Unix ms the request lapses>, "poll_after_ms": 3000, "host": "wrap://host/<name>"}`. A repeat `enroll` with the same token hash returns the same pending request (idempotent). |
| `enroll_poll` request | `{"token": <token>}` |
| `enroll_poll` response | `{"status": "pending"}`, `{"status": "denied"}`, or `{"status": "issued", "cert": <PEM leaf>, "principal": "wrap://agent/<name>", "not_after_ms": <Unix ms>}` |

Error codes reuse 7.7: `bad_request` (malformed or unverifiable CSR, a public key that is neither P-256 nor RSA ≥ 2048, a signature algorithm that does not fit the key, a name outside the 5.3 grammar, a missing field, an empty token); `limit_exceeded` (`enroll.max_pending` requests are pending, or a request for the same key arrived less than the replace cooldown ago; retryable); `not_found` (`enroll_poll` for a token no pending, issued or denied record carries); `auth_failed` with `details.reason = "enroll_only"` for any other op or kind on an enrollment connection, which also writes `auth_fail` reason `enroll_only`; `frame_error` for 6.5 conditions; `internal` when the store cannot be written. An enrollment connection gets the pre-authentication treatment of 12.8: the handshake timeout, the `hello` deadline as its first-frame deadline, the per-source-IP cap for its whole life, and one frame. After the one response the host sends `close_notify` and closes; a second frame is never read.

Examples (the CSR and the certificate are abbreviated). An `enroll` request, on its own connection:

<!-- wrap-schema: envelope_req_enroll -->
```json
{"v":1,"kind":"req","id":"01a173cc3b0a1f2e3d4c5b6a79880011","op":"enroll","seq":1,"ts":1792944600000,"pay":0,
 "body":{"name":"ws-01","csr":"-----BEGIN CERTIFICATE REQUEST-----\nMIH...\n-----END CERTIFICATE REQUEST-----\n",
  "token":"K7QM-3ZRX-PB2A-WYHC-WT4N-6DQS-GFJ5-L2UE-MVRA-QX7K-3HBT-ZCAP-N4YQ","client":"WrapClient/1.0 (PowerShell 7.4.6)"}}
```

Its response:

<!-- wrap-schema: envelope_res_enroll -->
```json
{"v":1,"kind":"res","id":"01a173cc3b0a1f2e3d4c5b6a79880011","op":"enroll","seq":1,"ts":1792944600040,"pay":0,"ok":true,
 "body":{"status":"pending","request_id":"7f0c2d9a4b1e8c3d5a6f7b8c9d0e1f2a","expires_ms":1792945500040,"poll_after_ms":3000,"host":"wrap://host/build-07"}}
```

The poll after the approval, on a new connection:

<!-- wrap-schema: envelope_req_enroll_poll -->
```json
{"v":1,"kind":"req","id":"01a173d807a05e6f7a8b9c0d1e2f3a4b","op":"enroll_poll","seq":1,"ts":1792944900000,"pay":0,
 "body":{"token":"K7QM3ZRXPB2AWYHCWT4N6DQSGFJ5L2UEMVRAQX7K3HBTZCAPN4YQ"}}
```

Its response, which hands the certificate out once:

<!-- wrap-schema: envelope_res_enroll_poll -->
```json
{"v":1,"kind":"res","id":"01a173d807a05e6f7a8b9c0d1e2f3a4b","op":"enroll_poll","seq":1,"ts":1792944900030,"pay":0,"ok":true,
 "body":{"status":"issued","cert":"-----BEGIN CERTIFICATE-----\nMII...\n-----END CERTIFICATE-----\n","principal":"wrap://agent/ws-01","not_after_ms":1793549700000}}
```

**Host rules.**

- **Token handling.** The host keeps `token_sha256` = lowercase hex SHA-256 of the UTF-8 bytes of the normalised token, and nothing else of the token; every lookup compares hashes in constant time (`subtle`) over all candidates without an early exit. `wrapd pair approve` reads the token without echo and hashes it the same way.
- **Store.** `<data_dir>\enroll\pending\<request_id>.json` holds `{request_id, token_sha256, name, csr_pem, key_fp, peer, received_ms, expires_ms, client}`, where `key_fp` is the lowercase hex SHA-256 of the request's SubjectPublicKeyInfo DER; `<data_dir>\enroll\issued\<request_id>.json` holds `{request_id, token_sha256, cert_pem, principal, not_after_ms, issued_ms, pickup_expires_ms, name, key_fp, peer}`; `<data_dir>\enroll\denied\<request_id>.json` holds `{request_id, token_sha256, name, key_fp, peer, denied_ms, expires_ms}`. The directory inherits the data directory ACL (16.13 step 2: SYSTEM and Administrators; the service identity reads and writes), which is why `wrapd pair`, run as an administrator (or as the user for a `--dev` instance), edits the store directly and needs no pipe to the service. Caps: at most `enroll.max_pending` pending requests; **one pending request per key** (`key_fp`): a new request with a known key replaces the old one, whatever its token, but not within the **replace cooldown** (60 000 ms, table 18) of the request it would replace, which is answered `limit_exceeded` and changes nothing (a replacement rewrites the store and writes two `enroll` records, so a sender without a certificate gets at most one per key per cooldown, 12.8); a repeat with a known token hash returns the existing request unchanged. A pending request lapses after `enroll.pending_ttl_ms` (900 000), an issued certificate or a denial after `enroll.pickup_ttl_ms` (3 600 000) from the approval; expired records are pruned at start and before every `enroll` / `enroll_poll`.
- **Policy rule.** Unless `--no-rule` is given, `approve` writes one `[[rule]]` into the policy file (default `<data_dir>\policy.toml`, `--policy <file>` otherwise) between the marker comments `# wrapd pair: wrap://agent/<name> (begin)` and `# wrapd pair: wrap://agent/<name> (end)`, appending it, or with `--replace` rewriting an earlier block for the same principal in place, by writing a temporary file and renaming it, so the hot reload of 13.8 picks it up as one change (a file that changed after `approve` read it is left alone and the approval refused). Without `--replace` an existing block for the principal refuses the approval, and without `--allow-shadowed` so does an earlier rule whose principal glob matches it, both before anything is signed: the name is the requester's choice, and either case would hand the requester an existing agent's identity or a broader rule than the one the operator sees. The default rule is a narrow **starting point** for the operator to edit: `principal` exact, `allowed_verbs` the ten verbs, `exec_allowlist` the full paths of `cmd.exe` and `powershell.exe` under `%SystemRoot%\System32` (shells: they can run any program as the rule's `run_as` identity, and the host's load warns so, 13.5), `read_roots` and `write_roots` empty (no file access beyond the session scratch directory), `run_as` and `limits` omitted (the profile defaults of 13.3); this is `--preset narrow`, the default. `--preset full` writes the **full-access** body instead (built for the host it runs on, and pinned): `pin` the `fp` of the certificate this approval issues (the body is checked with a placeholder `fp` and built again with the real one after signing, so the checked and the written body differ only in that value; another certificate for the name then gets `auth_failed`); `allowed_verbs` every verb; `exec_allowlist` `cmd.exe` and `powershell.exe` under `System32` of the Windows directory (as the OS reports it, `GetSystemWindowsDirectoryW`, not the caller's environment) and `%ProgramFiles%\PowerShell\7\pwsh.exe` when it exists, by full path, plus the globs `<Windows>\System32\*.exe` and `<Windows>\*.exe`; `read_roots` the root of every fixed drive (a `subst` letter, whose root resolves to another drive's directory, is left out); `write_roots` the root of every fixed drive that holds no allowlisted program and, on the drive that does, `<drive>:\Users` and `%ProgramData%` (13.5 refuses an allowlist entry under a write root, so the system drive's root cannot be one); `env_allow = ["*"]` (the protected names of 13.6 stay protected); `run_as_allowed` `runner`, `restricted`, `service` only when `wrapd.toml` has `service.allow_service_run_as = true` at approval (so the rule never carries a grant the host is not making), and `user:<name>` for each `--run-as-user <name>`, with `elevation_allowed = true`; `process_scope_all`, `kill_outside_session` and `cmdline_in_list` `true`; no `limits` or `audit` table (`[defaults]` and the host maxima apply, and the audit of section 15 is unchanged). It loads through the same checks as any other rule, and the host still narrows it: `service` is dropped whenever `service.allow_service_run_as` is off (13.3), the profile intersection of 16.2 removes `runner`, `user:<name>` and elevation under `virtual`, and elevation needs a `user:<name>` run-as (13.7). `approve` prints the body before it asks for confirmation. `--preset` cannot be combined with `--rule` or `--no-rule`; `--run-as-user` (an account name, without `user:`) needs `--preset full`. **`--repin`** renews an agent whose block pins its certificate: it adds the new certificate's `fp` to that block's `pin` set and keeps the rest of the block, comments and the operator's edits included, so the old certificate stays admitted until the operator removes its `fp` (5.4); it is refused for a name without a pairing block or with an unpinned one. Any approval that replaces a block (`--replace`) lists the pins it drops: those certificates are refused as soon as the host reloads. With `--no-rule`, when the name's pairing block is the first rule that matches it and pins other certificates, `approve` warns that it will refuse the new one. `--rule <file>` supplies the body instead (one rule, bare fields or a single `[[rule]]`; its `principal` is overwritten). Whatever the body, the policy file **with the block in place** is built with the host's own loader (13.3–13.5: paths, globs, pins, `run_as`, the 13.5 refusals with the scratch root `<data_dir>\sessions`) under `--profile system|virtual`, or, when that is not given, under every service profile (16.2) the file as it stands loads under; if it would be refused, nothing is written and no certificate is issued, and a file that does not load even now is reported instead of edited. The rule is written **before** the issued record, so a certificate is never handed out for a rule that could not be. The command prints the rule it wrote, the host's load warnings about it, and an `edit:` line saying what the rule grants and where to change it. Either way, what the agent may do is exactly what the rule in the file says, and the operator can narrow it there at any time.
- **Audit.** The `enroll` record (15.2, 15.5) is written by the service: `requested` when a new pending request is stored (a request that replaces another writes `expired` for the old one first); `issued` and `picked_up` at the pickup poll; `denied` at the poll that reports the denial; `expired` when a pending request or an unclaimed certificate is pruned (an unclaimed certificate writes `issued` first, an unpolled denial writes `denied`). The CLI never appends to the service's audit chain; it leaves the issued or denied record, and the service writes those phases when it next observes them. Every phase carries `request_id`, `name`, `key_fp`, `peer` and, once a certificate exists, `principal`.
- **Configuration.** `[enroll]` of 16.14: `enabled` (default `false`), `max_pending` (16), `pending_ttl_ms` (900 000), `pickup_ttl_ms` (3 600 000). `enabled = true` under `host.mode = "relay"` or `"direct_dial"` is a startup error: enrollment runs over the listen port only.

**Renewal and rotation.** Renewal is re-issuance. The host watches `host.key`/`host.crt`/`agents.crl` and hot-reloads; connections already established keep their old session keys; new handshakes use the new material. An agent renews by enrolling again under the same name (the operator approves with `--no-rule`, which keeps its rule block as it is, or `--replace`, which rewrites it; a block that pins the old certificate, as `--preset full` writes, is renewed with `--repin`, which adds the new `fp` and keeps the old one until the operator removes it; `approve` points there) or, for a hand-issued credential, by replacing the PFX; the principal (SAN URI) is unchanged either way, so sessions can be resumed and ledger entries retried with the new certificate (ledger and session ownership key on the principal, never on `fp`). When agent pins are used, the new `fp` is added to the pin set before the new certificate is deployed. An agent whose key was lost is simply enrolled again; the old certificate expires within 30 days or is revoked with `wrapd cert crl`.

### 5.11 TLS versions and cipher suites

- **Host:** TLS 1.3 and TLS 1.2 enabled; floor configurable with `tls.min_version = "1.2" | "1.3"` in `wrapd.toml` (default `"1.2"`, 16.14). TLS 1.2 is restricted to ECDHE key exchange with AEAD suites: `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` (and the `ECDHE_RSA` equivalents when the host key is RSA). rustls's defaults with the aws-lc-rs provider satisfy this; extended master secret is required.
- **Client:** chooses the protocol argument for `AuthenticateAsClient` **once per process**, as follows. Let `$q = $false; $quirk = [AppContext]::TryGetSwitch('Switch.System.Net.DontEnableSystemDefaultTlsVersions', [ref]$q) -and $q` (equivalently, on .NET Framework, `[Net.ServicePointManager]::SecurityProtocol -ne 'SystemDefault'`).
  - If `$quirk` is `$false` — every PowerShell 7 host; Windows PowerShell 5.1 whose `powershell.exe.config` carries `Switch.System.Net.DontEnableSystemDefaultTlsVersions=false` (Windows 11 ships this); or any host with `HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319\SystemDefaultTlsVersions = 1` — pass `SslProtocols.None` (operating-system default). The client MUST NOT hard-code a protocol in this case: `Tls12` forecloses 1.3 where it exists and `Tls13` breaks Windows 10 and Server 2019.
  - If `$quirk` is `$true` (.NET Framework running with the pre-4.7 compatibility defaults, e.g. the 5.1 engine hosted by an application targeting < 4.7, or an older `powershell.exe.config` without the override) pass exactly `[System.Security.Authentication.SslProtocols]::Tls12` (the client MAY OR in `Tls13` only when `[Environment]::OSVersion.Version.Build -ge 20348`). `None` throws `ArgumentException` ("not valid in the SslProtocolType enumeration") in `_SslState.ValidateCreateContext` before any network I/O in that configuration, and the 1-argument overload's default `Tls | Tls11 | Tls12` fails with "The function requested is not supported" on Windows 11 24H2+/Server 2025 where TLS 1.0/1.1 are disabled.
  - In no case may `Tls`, `Tls11`, `Ssl3` or `Default` be included. `checkCertificateRevocation` is `false` (revocation is handled as in section 5.7). Operators MAY set `SystemDefaultTlsVersions = 1` and `SchUseStrongCrypto = 1` (under `v4.0.30319` and `Wow6432Node\...\v4.0.30319`) to give Windows PowerShell 5.1 the system defaults, and TLS 1.3 where the OS has it; Appendix C (item 2) states this.
- **Required patch level:** on Windows 11, .NET Framework 4.8 could hang indefinitely during TLS 1.3 negotiation with a client certificate until the fix shipped in **KB5015732** (the August 9, 2022 Cumulative Update *Preview* for .NET Framework 3.5 and 4.8 for Windows 11) and in every later .NET Framework cumulative update. Deployments with Windows PowerShell 5.1 clients on Windows 11 MUST run the September 2022 (or later) .NET Framework cumulative update. Microsoft's documented mitigation for an unpatched machine is to disable TLS 1.3 with the AppContext switch `Switch.System.Net.DontEnableTls13`; the module MAY set it with `[AppContext]::SetSwitch` at import time when it detects an unpatched build. Appendix C (item 3) repeats this.
- ALPN `wrap/1` is offered by the host and is informational; .NET Framework exposes no ALPN API, so the `hello.version` field is the authoritative version check.

## 6. Transport and framing

### 6.1 Frame layout

Every WRAP message, on every connection (inner WRAP session and relay control plane alike), is one frame:

| Offset | Length | Field | Value / constraint |
|---|---|---|---|
| 0 | 3 | magic | `0x57 0x52 0x50` (ASCII `WRP`) |
| 3 | 1 | frame version | `0x01` |
| 4 | 4 | `hdr_len` | u32 big-endian, `1 ≤ hdr_len ≤ 65536` |
| 8 | 4 | `pay_len` | u32 big-endian, `0 ≤ pay_len ≤ 1048576` |
| 12 | `hdr_len` | envelope | one UTF-8 JSON object, no BOM, no NUL byte, nesting depth ≤ 8 |
| 12 + `hdr_len` | `pay_len` | payload | raw bytes, opaque to the framer |

Maximum frame size: 12 + 65 536 + 1 048 576 = 1 114 124 bytes. The envelope's `pay` field MUST equal `pay_len`.

### 6.2 Caps

| Cap | Value | Applies to |
|---|---|---|
| `max_header` | 65 536 bytes | every frame, both directions |
| `max_payload` | 1 048 576 bytes | every frame, both directions |
| `output_chunk_bytes` | 262 144 bytes | largest payload of one `output` event |
| `read_file.chunk_bytes` | default 262 144, max 1 048 576 | payload of one `chunk` event |
| `write_file` / `write_stdin` payload | ≤ 1 048 576 | one request |

A host MAY be configured with smaller caps and reports the effective values in `hello.limits.max_header` and `max_payload`; clients MUST respect them.

### 6.3 Reading and writing

- A receiver reads exactly 12 bytes, validates magic, version and both lengths, then reads exactly `hdr_len` bytes, then exactly `pay_len` bytes. TLS streams deliver short reads, so the reader loops until the count is complete (`read_exact` in Rust, a `Read-Exact` loop over `SslStream.Read` in PowerShell, section 17.3).
- A receiver buffers at most one inbound frame at a time per connection.
- A sender writes one frame contiguously (header, envelope, payload) under a single lock and then flushes. Frames never interleave within a frame; they may interleave between frames.
- Output flush rule (host): an `output` event for a channel is emitted when 65 536 bytes have accumulated since the previous emission or 50 ms have elapsed since the first unsent byte, whichever comes first. One `output` event never exceeds `output_chunk_bytes`.

### 6.4 Sequence numbers

Each direction of each connection has its own `seq`, starting at 1 and incrementing by exactly 1 per frame. A gap or repetition is a framing error. `seq` restarts at 1 on every new connection, including the new connection of a resumed session. Per-job output cursors are a separate mechanism (section 11.2).

### 6.5 Framing errors

The following end the connection. The receiver SHOULD send a `res` with `err.code = "frame_error"` (reusing the offending frame's `id` if one could be parsed, otherwise `00000000000000000000000000000000`), MUST NOT process the frame, and MUST close with TLS `close_notify`. These are never recovered in band:

- wrong magic or frame version; `hdr_len` = 0 or > `max_header`; `pay_len` > `max_payload`;
- envelope not valid UTF-8, contains BOM or NUL, is not a JSON object, or nests deeper than 8;
- a required common field is missing or mistyped; `v` ≠ 1 after `hello`; unknown `kind`; `pay` ≠ `pay_len`;
- `seq` gap or repetition; `sid` missing or not the connection's session after `hello`; a second `hello` on a connection;
- a `res` whose `id` matches none of the receiver's outstanding requests (the host treats this as a violation; a client MAY merely log it).

Unknown `op` and malformed bodies are not framing errors: they are answered with `bad_request` and the connection continues.

### 6.6 Close semantics

- An orderly close always carries TLS `close_notify`: `poll_shutdown` in tokio-rustls; in .NET `SslStream.ShutdownAsync().GetAwaiter().GetResult()` followed by `Close()`/`Dispose()`. `Close()`/`Dispose()` alone do **not** send `close_notify` on either .NET Framework or .NET (they only release the security context and the inner stream); `ShutdownAsync` exists on .NET Framework 4.7+ and .NET Core 2.0+. In relay mode the client shuts down the inner `SslStream` first, then the outer. A peer never attempts the shutdown on a connection it already considers dead (17.5 step 1).
- A stream that ends without `close_notify`, or inside a frame, is truncated. Every request the receiver still considers in flight becomes unknown until resumed or retried: the client reconnects, resumes, retries the same ids, and the ledger decides what each retry means (section 10).
- After sending `goodbye` a peer keeps reading until `close_notify` or EOF, for at most 5 000 ms, so the other side's final frames are not lost.

### 6.7 Flow control

- At most `max_inflight` (default 8) requests per session may be admitted without a `res`. A request beyond that is answered at once with `busy` (`retryable:true`) and is not ledgered. A running job is not an in-flight request once its `res` has been sent.
- The host MUST NOT require any client-initiated frame (acknowledgement, heartbeat, window update) for a response or event to make progress. Output is bounded by ring buffers and gap markers (section 11.4), never by client acknowledgements.
- A client MAY be strictly sequential. Multiplexing by `id` within one session is permitted and optional.
- A host write that makes no progress for 30 000 ms (`write_stall_ms`) closes the connection; the session enters grace.

### 6.8 Worked example: one complete frame

A host-initiated `heartbeat` request, empty body, no payload. Envelope (163 bytes):

```
{"v":1,"kind":"req","id":"01a173ca9ffc0f0e0d0c0b0a09080706","op":"heartbeat","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":7,"ts":1792944021500,"pay":0,"body":{}}
```

Frame bytes (175 = 12 + 163 + 0):

```
00000000  57 52 50 01 00 00 00 a3 00 00 00 00 7b 22 76 22   WRP.........{"v"
00000010  3a 31 2c 22 6b 69 6e 64 22 3a 22 72 65 71 22 2c   :1,"kind":"req",
00000020  22 69 64 22 3a 22 30 31 61 31 37 33 63 61 39 66   "id":"01a173ca9f
00000030  66 63 30 66 30 65 30 64 30 63 30 62 30 61 30 39   fc0f0e0d0c0b0a09
00000040  30 38 30 37 30 36 22 2c 22 6f 70 22 3a 22 68 65   080706","op":"he
00000050  61 72 74 62 65 61 74 22 2c 22 73 69 64 22 3a 22   artbeat","sid":"
00000060  32 36 62 37 66 39 64 32 33 32 35 31 32 34 35 34   26b7f9d232512454
00000070  62 62 31 66 64 66 36 33 33 39 62 34 64 36 37 36   bb1fdf6339b4d676
00000080  22 2c 22 73 65 71 22 3a 37 2c 22 74 73 22 3a 31   ","seq":7,"ts":1
00000090  37 39 32 39 34 34 30 32 31 35 30 30 2c 22 70 61   792944021500,"pa
000000a0  79 22 3a 30 2c 22 62 6f 64 79 22 3a 7b 7d 7d      y":0,"body":{}}
```

Bytes 0–2 are the magic, byte 3 the frame version, bytes 4–7 `0x000000a3` = 163 (`hdr_len`), bytes 8–11 zero (`pay_len`). A frame with a payload continues immediately after the closing `}` with `pay_len` raw bytes.

### 5.12 Access keys

An agent may authenticate with a bare key pair instead of a certificate issued by Agents-CA, as SSH does with `authorized_keys`. This needs `access.enabled = true` (16.14, listen mode only). It exists for deployments without a CA: a host set up by `wrapd setup` (16.15) has none, and `tls.agents_ca` may then be absent. Where Agents-CA is configured both ways work side by side.

**The host's list.** `<data_dir>\access.toml` holds one `[[key]]` per accepted key: `name`, `public_key` (base64 of the SubjectPublicKeyInfo DER), `source` (`generated` | `uploaded`), `role` and `comment` (information only), `created_ms` and the optional `expires_ms`. It holds **public** keys only and carries the ACL of `policy.toml`. Accepted algorithms: Ed25519, ECDSA P-256, ECDSA P-384, RSA of 2 048 to 8 192 bits. Two entries with one name (ignoring case) or one key make the file invalid.

**The fingerprint of a key** is the lowercase hex SHA-256 of its SubjectPublicKeyInfo DER. It is not the certificate fingerprint of 5.4.

**Agent authentication.** The key travels in a certificate because TLS needs one, but the certificate is only an envelope:

1. The agent presents a certificate whose issuer and subject are the same name (self-issued), carrying its public key.
2. The host looks the SubjectPublicKeyInfo up in `access.toml`. Nothing else in the certificate counts: not its names, its dates or its extensions. An unknown key fails the handshake (`auth_fail` `chain`), an expired one with `cert_time`. The CRL (5.7) does not apply.
3. The handshake signature proves possession of the private key, as for any client certificate.
4. The principal is `wrap://agent/<name>` with `name` **from `access.toml`**, and its `fp` is the key fingerprint. Policy (13) applies to it like to any other principal; the rule `wrapd key` writes pins that `fp`, so an Agents-CA certificate for the same name does not match it.

A certificate that is not self-issued takes the path of 5.5 unchanged. With access keys enabled the host sends no acceptable-issuer hints.

**Host authentication.** The access file names the host's key fingerprint and its URI. The agent accepts the host if and only if the host's certificate carries exactly that key (and the handshake signature verifies) and names itself with that URI. Issuer and dates do not count. An agent that knows no host key MUST NOT connect; it MAY show the fingerprint the host presented so that a person can compare it with `wrapd status`.

**The access file** is one JSON object: `wrap_access` (1), `name`, `host` = `{uri, key, addresses}` (`addresses`: `host:port` in the order to try), and, only when the host generated the pair, `certificate` and `private_key` (PEM; PKCS#8).

| Command | What it does |
|---|---|
| `wrapd key new <name>` | generates an ECDSA P-256 pair, keeps the public half and writes `<name>.wrapkey` with the private one. The host keeps no copy. The file is created readable by the current user, Administrators and `SYSTEM` only |
| `wrapd key add <name> --public-key <file or text>` | accepts an OpenSSH public key line or a PEM `PUBLIC KEY` block and writes `<name>.wraphost`, which holds no secret. Text that contains a private key is refused |
| `wrapd key list`, `wrapd key remove <name>` | list; stop accepting a key and remove its rule |

`key new` and `key add` write the key's `[[rule]]` between the markers of 5.10: `--role standard` (default) is the starting rule of `pair approve`, `--role full` its full preset, both with `pin` set to the key fingerprint. With `--existing-rule` they write no rule and the first rule that already matches the name decides; it must exist and must not be pinned to other credentials, and `key remove` leaves it in place. Otherwise they refuse a name that has a rule block or that an earlier rule's glob matches, and write nothing when any check fails.

**Reload.** The service watches `access.toml` and re-reads it at least every 30 s. Every load writes an `access_load` record. A file that does not load leaves the last good version in force; at start it is a startup error. After a change, and when a key expires, sessions of keys no longer accepted are closed (`goodbye` `revoked`).

---

## 7. Envelope

### 7.1 Common fields

| Field | Type | Present on | Meaning |
|---|---|---|---|
| `v` | int | all | Protocol version, MUST be `1`. |
| `kind` | `"req"` \| `"res"` \| `"evt"` | all | Frame kind. |
| `id` | string, 32 hex | req, res; evt except `goodbye` | Request id (7.3). On `res`: the request answered. On `evt`: the request the event belongs to (`job_id` for `output`/`exit`, the `read_file` id for `chunk`/`done`). Omitted on the connection-scoped `goodbye` event. |
| `op` | string | all | Verb name (section 9) or relay message name (section 14). `res` and `evt` echo the originating request's `op`. |
| `sid` | string, 32 hex | session frames after `hello` (see Meaning) | Session id, host-assigned in the `hello` response. Absent on the first `hello` request, on any `res` answering that `hello` when no session was created or resumed (a `hello` error), on a `frame_error` `res` sent before `hello`, and on every relay-plane frame; present on all other session frames. |
| `seq` | u64, ≥ 1 | all | Per-direction, per-connection sequence (6.4). |
| `ts` | int | all | Sender's wall clock, Unix milliseconds. Never an RFC 3339 string: PowerShell 6+ `ConvertFrom-Json` (Newtonsoft, `DateParseHandling.DateTime`) converts any string that parses as a timestamp into `[datetime]`, and Windows PowerShell 5.1 `ConvertTo-Json` re-emits `[datetime]` values as `\/Date(n)\/`; integers round-trip unchanged on both runtimes. (Windows PowerShell 5.1 `ConvertFrom-Json` converts only `\/Date(n)\/` literals, not ISO-8601 strings.) |
| `pay` | int | all | Byte length of the payload following the envelope; MUST equal the header's `pay_len`; `0` when none. |
| `body` | object | all | Verb-specific content. MUST be present; MAY be `{}`; on a failed `res` it SHOULD be `{}`. |
| `ok` | bool | res only | `true` on success. |
| `err` | object | res only, when `ok` is `false` | Error object (7.6). Absent when `ok` is `true`. |
| `evt` | `"output"` \| `"exit"` \| `"chunk"` \| `"done"` \| `"goodbye"` | evt only | Event name. |

Receivers MUST ignore fields they do not recognise at every level. Senders MUST NOT rely on a receiver acting on a field this document does not define.

### 7.2 Host-initiated requests

The host sends requests too: `heartbeat` on connections with in-flight work (8.4), and on the relay control plane the relay sends `relay_open`. Such requests carry an id minted by the sender in the format of 7.3; the receiver answers with a `res` carrying that id. A peer MUST be prepared to receive a `req` at any time while reading, including between the `res` and the events of its own request.

### 7.3 Request id format and the time window

A request id is 32 lowercase hexadecimal characters:

```
  id = hex12(unix_ms_at_creation, big-endian, 48 bits) || hex20(80 random bits)
       \________________ 12 chars _________________/    \_____ 20 chars _____/
```

Example: `01a173ca51dc7c1d9e2f3a4b5c6d7e8f` embeds `0x01a173ca51dc` = 1 792 944 001 500 ms = 2026-10-25T16:00:01.500Z.

- Ids are minted by the client module, never by the caller, with a cryptographically secure generator for the random part. On .NET the only form that works on both runtimes is the instance API: `[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)` with a 10-byte buffer (the static `Fill`/`GetBytes(int)` helpers are .NET Core-only and fail on 5.1); `[guid]::NewGuid()` is not a documented CSPRNG and MUST NOT be used. The time part is `'{0:x12}' -f [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()`. In Rust the random part comes from `getrandom`. Host-minted ids use the same format.
- The same id is reused byte for byte for every retry of the same logical request (10.4). An id is never reused for a different request.
- Time window (host rule). With `t` the embedded time and `now` the host clock: `t < now − (ledger_ttl − skew_allowance)` = `now − 82 800 000 ms` (23 h) → `id_too_old` (`retryable:false`, message `verify externally`); `t > now + 3 600 000 ms` → `id_in_future`. Neither is ledgered. The window is checked **only when the ledger holds no entry for (principal, id)** (10.5): an existing entry always answers the retry with its stored outcome, whatever the embedded time. An id old enough to have been garbage-collected (no entry remains) is therefore rejected rather than mistaken for a fresh request, while a retry whose entry is still held (the ledger TTL outlives the window by `skew_allowance`) still gets its result.
- The window applies to every request except `hello` (which has its own skew check, 5.5 step 10). A client MAY apply it to host-minted ids.

### 7.4 Session id and connection id

- `sid`: 32 lowercase hex, 128 random bits, host-assigned. A handle, not a secret: possession grants nothing without the owning principal.
- `conn_id`: host-assigned per TCP connection, `^[A-Za-z0-9._-]{1,64}$`; the reference implementation uses 16 lowercase hex characters. Returned in the `hello` response and recorded in audit; a client never sends it.
- `job_id` = the `execute` request's id. `write_id` uses the request-id format and is minted by the client.

### 7.5 JSON hygiene (normative; PowerShell 5.1 compatibility)

1. Keys are lower_snake ASCII, `^[a-z][a-z0-9_]*$`. An object MUST NOT contain the same key twice nor two keys that differ only by case: Windows PowerShell 5.1 `ConvertFrom-Json` throws on case variants and silently keeps the last of exact duplicates; PowerShell 7 `ConvertFrom-Json` errors on both unless `-AsHashtable` is used.
2. Maximum nesting depth of an envelope is 6 (the envelope object is depth 1). Clients pass `-Depth 10` to `ConvertTo-Json` and `ConvertFrom-Json` where supported; the host rejects depth > 8 as a framing error.
3. Integers MUST fit a signed 64-bit integer and, except `start_ft` (9.7), MUST NOT exceed 2^53. Receivers MUST treat every integer field as a 64-bit integer: the PowerShell parsers return `Int32`/`Int64`/`Decimal` on 5.1 and `Int64` (`BigInteger` beyond 2^63) on 7, all exact up to 2^63, and the client's access helper normalises them to `[int64]` (`[uint64]` for `start_ft`) before use (17.1 rule 6). No floats appear anywhere in WRAP.
4. Byte arrays never appear inside JSON (`ConvertTo-Json` renders `byte[]` as an array of integers). Bytes always travel in the payload.
5. Strings are UTF-8 with RFC 8259 escaping; the envelope contains no NUL and no BOM.
6. Unknown fields are ignored. Unknown `op` → `bad_request`. Unknown `evt` → ignored and logged by the client.
7. Booleans are JSON `true`/`false`. Absent optional fields take their documented default; `null` is allowed only where a field is typed `T|null`.
8. Timestamps are Unix ms integers; durations are ms integers; sizes are byte integers.
9. Senders SHOULD emit compact JSON (`ConvertTo-Json -Compress`); receivers MUST accept any whitespace.
10. Paths are sent as the sender has them; the host canonicalises (13.4) and returns canonical paths.

### 7.6 Error object

| Field | Type | Required | Meaning |
|---|---|---|---|
| `code` | string (enum, 7.7) | yes | Stable machine-readable code. |
| `message` | string | yes | Human-readable, ≤ 1024 chars. MUST NOT contain secrets (environment values, file contents, key material); MAY name the offending path or program. |
| `retryable` | bool | yes | The fixed value from 7.7. A generic retry loop retries only when `true`, and only with the same id. |
| `details` | object | no | Code-specific structured data; unknown members are ignored. |

### 7.7 Error codes

"Class" says where the error is raised for ledgered verbs. **Admission** errors are raised before the ledger entry is written and are never recorded; a retry with the same id is evaluated afresh. **Execution** errors are recorded as the request's terminal result and returned verbatim on retry; all execution errors have `retryable:false`. "Fatal" means the connection is closed after the response. **Every error that answers a `hello` is fatal regardless of this column** (9.1): `policy_denied`, `limit_exceeded` and `shutting_down` close the connection when they answer a `hello` and are ordinary admission errors everywhere else.

| Code | retryable | Class | Raised when |
|---|---|---|---|
| `bad_request` | false | admission | Unknown `op`; a body that fails validation: missing required field, wrong type, out-of-range value, both or neither of `pid`/`job_id`, `elevated:true` without `user:<name>`, `raw_cmdline` together with non-empty `args`, command line over 32 767 UTF-16 code units, environment name containing `=` or NUL, `write_stdin` to a job whose stdin mode is not `stream`, `sha256` missing on a final `write_file` chunk, program not a valid executable image (`ERROR_BAD_EXE_FORMAT`, 193). |
| `unsupported_version` | false | admission, fatal | `hello.version` unsupported; `details.supported` lists versions, e.g. `{"supported":[1]}`. |
| `frame_error` | false | fatal | Any condition of 6.5. |
| `auth_failed` | false | admission, fatal | At `hello`: the leaf has zero or several `wrap://agent/` SAN URIs, `fp` is not in the rule's pin set, or (direct-dial) the principal is not the dialled endpoint's configured `principal` (4.2). |
| `auth_clock` | false | admission, fatal | At `hello`: client/host clock skew beyond `skew_allowance`, or the certificate is outside its validity at `hello` time. |
| `revoked` | false | admission, fatal | At `hello`: the certificate is listed in the current CRL. Live sessions get `evt goodbye` reason `revoked` instead. |
| `policy_denied` | false | admission | No rule for the principal (at `hello`); verb not in `allowed_verbs`; program not in `exec_allowlist`; `run_as` not in `run_as_allowed`; `elevated:true` without `elevation_allowed`; `scope:"all"` without `process_scope_all`; `include_cmdline` without `cmdline_in_list`; target pid outside the session without `kill_outside_session`; environment name outside `env_allow`; a hard-quota rule on a host that cannot provide it. |
| `path_denied` | false | admission; execution for the OS case | A path does not canonicalise under the applicable roots or the scratch dir, uses a forbidden form (UNC, device, `\\?\`, alternate data stream, relative), or the OS refused access under impersonation (`ERROR_ACCESS_DENIED`, 5). |
| `not_found` | false | admission or execution | Path, parent directory or `cwd` does not exist (only when the request string is syntactically under a root, 13.4); program missing at spawn (`ERROR_FILE_NOT_FOUND` 2, `ERROR_PATH_NOT_FOUND` 3); `write_stdin`/`write_file` chunk naming a job or `write_id` the host no longer holds, including a retried chunk of a `write_id` whose transfer was discarded (9.6); relay: unknown `host_id` or `pairing_id`. |
| `exists` | false | execution | `write_file` mode `create_new` and the target exists at commit time. |
| `limit_exceeded` | true | admission | `max_sessions` for the principal or `max_total_sessions` for the host reached; the session is at `max_processes` or `max_running_jobs`; `resume_streams` has more than 64 entries; the takeover cap of 8.3; relay abuse limits (14.6). |
| `quota_exceeded` | false | admission | The scratch quota would be exceeded by this `write_file` chunk (12.6). |
| `busy` | true | admission | More than `max_inflight` requests outstanding on the session; a `write_stdin` chunk arrives while a previous chunk for the same job is still being written (9.4). |
| `timeout` | true | admission | The host could not admit the request within `host_op_timeout_ms` (30 000): no impersonation thread free, a file open or process snapshot that did not return in time. Relay: a pairing expired before both data connections arrived. |
| `id_conflict` | false | admission | Same id, different argument digest (10.4); a `write_file` chunk at an already committed offset with different content; relay: a `relay_seal` whose `seq` does not advance past the last countersigned `seq` for that host (14.7). |
| `id_too_old` | false | admission | Embedded id time older than `ledger_ttl − skew_allowance` (7.3). The caller must verify the outcome externally. |
| `id_in_future` | false | admission | Embedded id time more than `skew_allowance` ahead of the host clock. |
| `unknown_outcome` | false | admission | The ledger holds the id in state `received` or `unknown` and no live request is processing it: a crash hit the window between durable receipt and confirmation of the side effect. The caller must verify externally (10.8). |
| `out_of_order` | false | admission | `write_file` chunk whose `offset` is greater than `committed_offset`; `write_stdin` for a job whose stdin is already closed. Permanent conditions only; the transient "previous chunk still being written" case is `busy`. |
| `stale_target` | false | admission | `kill_process` guard mismatch: the process with that pid has a different creation time than `start_ft`. |
| `elevation_required` | false | execution | `CreateProcess` failed with `ERROR_ELEVATION_REQUIRED` (740): the image's manifest requires administrator rights and the chosen token is not elevated. |
| `elevation_unavailable` | false | admission | The host cannot mint the requested token: `elevated:true` under the `virtual` service profile, `user:<name>` under `virtual`, or `elevated:true` for a user who is not an administrator (no full token is obtainable, 16.3). |
| `superseded` | false | admission | Reserved for responses on a connection that has already been replaced by a newer connection of the same session (newest wins, 8.3). Normally the older connection receives `evt goodbye` reason `superseded` rather than a response. |
| `cancelled` | false | execution | The request was abandoned because its session or job ended while it was being processed (`write_stdin` to a job that exited; `write_file` whose session closed before commit). |
| `shutting_down` | true | admission | The host or relay is stopping, or `goodbye` has already been emitted on this connection. Reconnect later. |
| `resume_failed` | true | admission, fatal | `hello.resume_sid` names a session of this principal that is in state `closing`. Retry `hello` after a short delay (with or without `resume_sid`). |
| `internal` | false | execution | Unexpected host failure (unmapped Win32 error, Job Object nesting refused, I/O failure on the ledger or retention store). The message names the Win32 error code when there is one. |

### 7.8 Envelope examples

A request (`execute`, no payload):

<!-- wrap-schema: envelope_req_execute -->
```json
{"v":1,"kind":"req","id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","op":"execute","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":2,"ts":1792944001500,"pay":0,
 "body":{"program":"C:\\Windows\\System32\\cmd.exe","args":["/c","echo","hello"],"env":{"WRAP_BUILD_ID":"4411"},"stdin":"none","timeout_ms":600000,"label":"ci-runner-07/job-4411"}}
```

A failed response (`write_file` outside the write roots):

<!-- wrap-schema: envelope_res_error -->
```json
{"v":1,"kind":"res","id":"01a173cb5d701111222233334444aaaa","op":"write_file","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":12,"ts":1792944070011,"pay":0,
 "ok":false,"err":{"code":"path_denied","message":"C:\\Windows\\win.ini is not under a write root","retryable":false},"body":{}}
```

A connection-scoped event (`goodbye`, no `id`):

<!-- wrap-schema: envelope_evt_goodbye -->
```json
{"v":1,"kind":"evt","evt":"goodbye","op":"goodbye","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":40,"ts":1792945800000,"pay":0,
 "body":{"reason":"idle","grace_ms":120000}}
```

---

## 8. Session lifecycle

### 8.1 Definitions

A **session** is created by the first `hello` of a connection and identified by `sid`. It is bound to one principal and owns: the session Job Object (section 12), the scratch directory, every job started in it, the per-job output ring buffers, and the per-connection attachment cursors. It is a host-local object: sessions never survive a `wrapd` restart.

A session is in exactly one of these states:

| State | Meaning |
|---|---|
| `attached` | Exactly one live connection carries the session. |
| `detached` | No live connection; the grace timer (`grace_ms`, default 120 000) is running. Running jobs continue; output accumulates in ring buffers. |
| `closing` | Teardown has begun (section 8.6). `hello` with this `resume_sid` gets `resume_failed`. |
| `closed` | Job Object closed, scratch directory deleted, ring buffers released. The `sid` is forgotten; a later `resume_sid` naming it yields a fresh session with `resumed:false`. |

Retry safety never depends on session state: the ledger is host-global and durable (section 10). Grace exists only so that running work and output streams survive a dropped connection.

### 8.2 Session creation

On a connection the host expects `hello` as the first frame within 5 000 ms (`hello_deadline_ms`) of the TLS handshake completing; otherwise it closes the connection and writes `auth_fail` reason `hello_timeout`. For a `hello` without a usable `resume_sid` the host, in this order:

1. performs the post-handshake identity checks of 5.5 (steps 5–9);
2. counts live sessions (states `attached` and `detached`) of the principal; at `max_sessions` (default 4) → `limit_exceeded`; counts live sessions on the host; at `max_total_sessions` (default 64) → `limit_exceeded`. Both checks happen before any Job Object is created;
3. refuses with `shutting_down` if the host is stopping;
4. creates the session Job Object, the scratch directory and its ACL, assigns `sid` and `conn_id`, records the effective policy rule and limits;
5. writes `auth_ok` and `session_open` audit records (fsync) and mirrors `session_open` to the Event Log;
6. answers `hello` with `resumed:false`.

The connection is then `attached` and ordinary verbs are accepted.

### 8.3 Resume and takeover

`hello.resume_sid` requests re-attachment to an existing session. Resume is best effort:

- If the `sid` is unknown, `closed`, or owned by a different principal, the host creates a fresh session exactly as in 8.2 and answers `resumed:false`. This is not an error. The principal comparison is by SAN URI; the certificate fingerprint MAY differ (certificate rotation).
- If the session is `closing` → `resume_failed` (retryable), connection closed.
- If the session is `detached` → it becomes `attached` to this connection; the host writes `session_resume`, applies `resume_streams` (section 11.3), answers `resumed:true`, then replays buffered output after each listed cursor and re-emits `exit` for every listed job that has completed.
- If the session is `attached` to another live connection → **newest wins**. The host sends `evt goodbye` reason `superseded` on the older connection, closes it with `close_notify`, writes `session_takeover` with both peer addresses (and mirrors it to the Event Log), and proceeds as for `detached`. In-flight requests of the older connection continue to completion; their results are reachable by retry on the new connection.
- **Takeover cap.** More than 3 takeovers of one `sid` within 600 000 ms (`takeover_cap`, table 18) means two holders of one credential are fighting over the session or a stolen key is in use. The host then closes the session with `evt goodbye` reason `limit` (8.6), writes `session_close` with reason `takeover_limit`, and raises an Event Log alert (1504). The Event Log mirror of `session_takeover` is rate-limited per principal as in 12.8. A client that receives `goodbye` `superseded` on a connection it did not itself replace MUST NOT resume automatically (17.5).

Resume does not count as a new session for `max_sessions`.

### 8.4 Liveness and the heartbeat model

1. Any inbound frame counts as liveness for the receiver.
2. On any connection that has in-flight work — an admitted request without `res`, a running job, an open `write_id`, or an attached stream — the host MUST emit at least one frame every `heartbeat_ms` (default 20 000). When nothing else is due it sends a `heartbeat` request. The client answers every `heartbeat` request with a `heartbeat` response from inside its read loop. The host MUST NOT block any response or event on that answer.
3. Host-side dead detection: a host `heartbeat` request unanswered for 3 × `heartbeat_ms` (60 000 ms) declares the connection dead; the host closes it and the session enters `detached`.
4. Connections without in-flight work receive no heartbeats.
5. The client sends its own `heartbeat` request only when idle and it wants to probe (`Test-WrapSession`).
6. Client-side dead detection (implementable on PowerShell 5.1): during a call the client sets a read timeout **and** a write timeout of 3 × `heartbeat_ms` on the stream (60 000 ms before `hello` has returned `heartbeat_ms`); because of rule 2 a healthy host always produces a frame within that window. `SslStream.WriteTimeout` is a separate setting (it maps to `Socket.SendTimeout`) and is not implied by `ReadTimeout`; without it a 1 MiB `write_stdin`/`write_file` chunk sent while the host is streaming to a client that is not draining blocks until the host's write-stall close. A read or write timeout or any `IOException` means the connection is dead — `SslStream` is unusable after a timed-out read — so the client closes the socket, reconnects, sends `hello` with `resume_sid` and its cursors, and retries the same request id (section 17.5).
7. A connection declared dead for unanswered heartbeats (rule 3) or for a write stall (6.7) is closed with `close_notify` and the session merely **detaches**; running jobs continue and their output remains replayable within the ring buffer (11.4). A client that stops reading for more than 3 × `heartbeat_ms` while work is in flight — a strictly sequential client that returned to its caller with a `stdin:"stream"` job still running, a `-Stream` scriptblock that runs longer than the window, a caller that pauses between calls while a job runs — MUST expect this and reconnect + resume transparently on its next call. This is normal operation, not an error; nothing is run twice, and at most the output that overran the ring buffer is reported as a gap. The client rules of 17.1 (9–11) say how a module keeps the connection alive instead.

### 8.5 Idle timeout

A connection with no frames in either direction for `idle_timeout_ms` (default 1 800 000, 30 min) receives `evt goodbye` reason `idle` with `grace_ms`, then `close_notify`. The session enters `detached` and the grace timer runs as usual. A client that later issues a request reconnects transparently with `resume_sid`; if grace has expired it gets a fresh session.

### 8.6 Closing a session

A session enters `closing` when: the client sends `goodbye`; grace expires while `detached`; the session reaches `session_max_ms` (default 86 400 000); its certificate is found on a freshly loaded CRL; a policy reload leaves the principal without a rule or changes the rule it was admitted under (13.8); the session Job Object's job time limit fires (12.1); the takeover cap is hit (8.3); or the service stops. The close sequence is:

1. If a connection is attached, send `evt goodbye` with the reason (`policy`, `revoked`, `limit`, `service_stop`) and `grace_ms` = `kill_grace_ms` (5 000), and reject new requests on it with `shutting_down`. `idle` (8.5) and `superseded` (8.3) are **connection-level** goodbyes: they carry `grace_ms` = `grace_ms` (120 000), move the session to `detached`, and never start this close sequence. When the trigger is the client's own `goodbye`, the host has already answered `res {}` and closed the connection (9.10) before this sequence runs, so no goodbye event is sent.
2. For every running job: close the child's stdin pipe (so tools that read to EOF can finish), then wait up to `kill_grace_ms` (5 000) for the job to finish on its own. A client `goodbye` therefore terminates the session's running jobs after the kill grace: "no live session, no running work" (1.3).
3. `TerminateJobObject` on every still-running execute job (exit code `0xC000013A`), then on the session job; mark each terminated job's ledger entry `completed` with an exit object whose `reason` is `session_closed` (or `service_stop` during service stop, or `limit_cpu_time` when the job time limit fired), fsync; write `result` audit records.
4. Close the session Job Object handle. `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` is the backstop for anything step 3 missed.
5. Delete the scratch directory under the traversal rules of 12.5 (impersonated, reparse points deleted as entries and never followed) and delete the session's in-flight `write_file` temporary files (9.6). Incomplete `write_file` transfers are discarded: the ledger entries of their non-committed chunks are rewritten to `failed` with error `not_found` (so a later retry tells the client to start a new `write_id`, 9.6), and a chunk request still being processed is answered `cancelled`.
6. Write `session_close` (fsync) and mirror it to the Event Log; close the connection with `close_notify` if it is still open.
7. State `closed`.

### 8.7 State diagram

```
                 TLS ok, hello (fresh)                 goodbye / grace expired / session_max /
   [no session] ----------------------> [attached] --- revoked / policy / job time / service_stop --> [closing] --> [closed]
        ^                                 ^    |                                                        ^
        |         hello resume_sid        |    | connection lost, idle goodbye, write stall,            |
        |  (same principal, in grace)     |    | 3x heartbeat unanswered, superseded                    |
        |                                 |    v                                                        |
        +--- resume of closed/unknown --- [detached] ----------- grace_ms elapsed ----------------------+
             sid => fresh session
```

---

## 9. Verbs

WRAP v1 has exactly ten verbs: `hello`, `execute`, `stream_output`, `write_stdin`, `read_file`, `write_file`, `list_processes`, `kill_process`, `heartbeat`, `goodbye`. Resume is a field of `hello`; cancel is `kill_process` by `job_id`; there is no separate cancel, resume or stream-input verb. `enroll` and `enroll_poll` (5.10) are **not** verbs: they are pre-authentication operations, accepted only as the single frame of an enrollment connection (one that presented no client certificate, on a host with `enroll.enabled`); on an authenticated connection they are unknown ops (`frame_error` before `hello`, which must come first; `bad_request` after it).

Conventions for this section: "Required" in a request table means the field must be present in the body; absent optional fields take the stated default. Every verb can additionally raise `bad_request`, `busy`, `shutting_down`, `frame_error`, `policy_denied` (verb not allowed), `id_too_old`, `id_in_future` and `internal`; the per-verb error lists name only the codes specific to the verb. The summary of ledger treatment per verb is in 10.3.

### 9.1 hello

**Purpose.** First frame on every connection. Establishes or resumes a session, delivers the effective policy and limits, and performs the post-handshake identity checks. Not ledgered. A second `hello` on the same connection is a framing error.

**Request body**

| Field | Type | Required | Default | Constraints |
|---|---|---|---|---|
| `version` | int | yes | — | MUST be `1`. |
| `client` | string | yes | — | ≤ 128 chars, e.g. `WrapClient/1.0 (PowerShell 5.1.26100)`. Logged as untrusted. |
| `label` | string | no | `""` | ≤ 256 chars; free text identifying the orchestrator instance; logged as untrusted in every audit record of the session. |
| `resume_sid` | string \| null | no | `null` | 32 hex. Session to resume (8.3). |
| `resume_streams` | array | no | `[]` | ≤ 64 items of `{job_id: 32 hex, stdout_seq: u64, stderr_seq: u64}`: the last `seq` seen per channel (`0` = none). Ignored unless the resume succeeds. More than 64 items → `limit_exceeded`. |
| `features` | array<string> | no | `[]` | Feature names the client supports. v1 defines none; the host ignores unknown names. |

**Response body**

| Field | Type | Meaning |
|---|---|---|
| `sid` | string | Session id (new or resumed). |
| `conn_id` | string | This connection's id. |
| `resumed` | bool | `true` if `resume_sid` was honoured. |
| `host` | object | `{uri, name, os, wrapd, codepage}`: host URI, its `<name>`, OS version `major.minor.build`, wrapd version string, and `codepage`, the host's `GetOEMCP()` — the code page an `execute` that declares none is given (11.5); the module uses it to encode the text it sends to a job's stdin (17.7). |
| `principal` | object | `{uri, fp, subject}` as authenticated from the TLS client certificate. `subject` is the RFC 4514 string of the leaf's subject. |
| `policy` | object | The effective rule: `allowed_verbs`, `exec_allowlist` (canonical entries), `read_roots`, `write_roots`, `run_as_allowed`, `default_run_as`, `elevation_allowed`, `process_scope_all`, `kill_outside_session`, `cmdline_in_list` (section 13). `run_as_allowed` and `elevation_allowed` are already intersected with what the service profile can provide. |
| `limits` | object | `max_inflight`, `max_payload`, `max_header`, `cpu_percent`, `process_memory_bytes`, `job_memory_bytes`, `max_processes`, `max_running_jobs`, `process_cpu_time_ms`, `job_cpu_time_ms`, `exec_timeout_default_ms`, `exec_timeout_max_ms`, `session_max_ms`, `scratch_quota_bytes`, `scratch_quota_enforced` (`"advisory"` \| `"hard"`), `max_output_bytes`, `retention_bytes` (12.7). All 17 names are always present (schema `hello_limits`). |
| `scratch_dir` | string | Absolute path of the session scratch directory. |
| `heartbeat_ms`, `grace_ms`, `idle_timeout_ms`, `ledger_ttl_ms` | int | Host timers (8.4, 8.1, 8.5, 10.6). |
| `policy_digest` | string, 64 hex | SHA-256 of the policy file bytes in force. |
| `service_profile` | `"system"` \| `"virtual"` | Service identity profile (16.2). |
| `server_ts` | int | Host clock at the time of the response (Unix ms). |
| `features` | array<string> | Features the host enables for this session (intersection with the request). Empty in v1. |
| `jobs` | array | Present when `resumed` is `true`: one entry per `resume_streams` item, `{job_id, state: "running"|"completed"|"unknown", available_stdout: {first_seq, last_seq}, available_stderr: {first_seq, last_seq}, gap: bool}` with the semantics (including the `gap` formula) of 9.3. |

**Events.** None of its own. After a successful resume the host emits `output` and `exit` events for the listed jobs (11.3).

**Errors.** `unsupported_version`, `auth_failed`, `auth_clock`, `revoked`, `policy_denied` (no rule for the principal), `limit_exceeded` (`max_sessions`, `max_total_sessions`, too many `resume_streams`), `shutting_down`, `resume_failed`. After any `hello` error the host closes the connection.

**Idempotency.** Not ledgered. A `hello` carrying a `resume_sid` never creates a second session for a session it can resume; a `hello` without one always creates a fresh session.

**Example — request (fresh session)**

<!-- wrap-schema: envelope_req_hello -->
```json
{"v":1,"kind":"req","id":"01a173ca4c001a2b3c4d5e6f70819203","op":"hello","seq":1,"ts":1792944000000,"pay":0,
 "body":{"version":1,"client":"WrapClient/1.0 (PowerShell 5.1.26100)","label":"ci-runner-07/job-4411","resume_sid":null,"resume_streams":[],"features":[]}}
```

**Example — response (fresh session)**

<!-- wrap-schema: envelope_res_hello -->
```json
{"v":1,"kind":"res","id":"01a173ca4c001a2b3c4d5e6f70819203","op":"hello","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":1,"ts":1792944000120,"pay":0,"ok":true,
 "body":{"sid":"26b7f9d232512454bb1fdf6339b4d676","conn_id":"b367bf881dc31d7d","resumed":false,
  "host":{"uri":"wrap://host/build-07","name":"build-07","os":"10.0.26100","wrapd":"1.0.0","codepage":437},
  "principal":{"uri":"wrap://agent/ci-07","fp":"ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8","subject":"CN=ci-07,OU=Agents,O=Example"},
  "policy":{"allowed_verbs":["hello","execute","stream_output","write_stdin","read_file","write_file","list_processes","kill_process","heartbeat","goodbye"],
   "exec_allowlist":["C:\\Windows\\System32\\cmd.exe","C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","C:\\Program Files\\Git\\cmd\\git.exe"],
   "read_roots":["C:\\ci"],"write_roots":["C:\\ci\\out"],"run_as_allowed":["runner","restricted"],"default_run_as":"runner",
   "elevation_allowed":false,"process_scope_all":false,"kill_outside_session":false,"cmdline_in_list":false},
  "limits":{"max_inflight":8,"max_payload":1048576,"max_header":65536,"cpu_percent":50,"process_memory_bytes":536870912,"job_memory_bytes":2147483648,
   "max_processes":64,"max_running_jobs":16,"process_cpu_time_ms":3600000,"job_cpu_time_ms":28800000,"exec_timeout_default_ms":600000,"exec_timeout_max_ms":14400000,
   "session_max_ms":86400000,"scratch_quota_bytes":1073741824,"scratch_quota_enforced":"advisory","max_output_bytes":10485760,"retention_bytes":268435456},
  "scratch_dir":"C:\\ProgramData\\WRAP\\sessions\\26b7f9d232512454bb1fdf6339b4d676\\scratch",
  "heartbeat_ms":20000,"grace_ms":120000,"idle_timeout_ms":1800000,"ledger_ttl_ms":86400000,
  "policy_digest":"f17fa1bff1e6f0507f9eac4165234c07f5a39cef2c1805ae21b1f90150e3137a","service_profile":"system","server_ts":1792944000120,"features":[]}}
```

**Example — request (resume with cursors, on a new connection)**

<!-- wrap-schema: envelope_req_hello -->
```json
{"v":1,"kind":"req","id":"01a173cafbc86666777788889999abcd","op":"hello","seq":1,"ts":1792944045000,"pay":0,
 "body":{"version":1,"client":"WrapClient/1.0 (PowerShell 5.1.26100)","label":"ci-runner-07/job-4411",
  "resume_sid":"26b7f9d232512454bb1fdf6339b4d676","resume_streams":[{"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","stdout_seq":3,"stderr_seq":0}],"features":[]}}
```

**Example — response (resumed)**: identical to the fresh response except `conn_id` is the new connection's id, `resumed` is `true`, and `jobs` is present:

<!-- wrap-schema: envelope_res_hello -->
```json
{"v":1,"kind":"res","id":"01a173cafbc86666777788889999abcd","op":"hello","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":1,"ts":1792944045090,"pay":0,"ok":true,
 "body":{"sid":"26b7f9d232512454bb1fdf6339b4d676","conn_id":"f5c5e9d4ee1417e3","resumed":true,
  "host":{"uri":"wrap://host/build-07","name":"build-07","os":"10.0.26100","wrapd":"1.0.0","codepage":437},
  "principal":{"uri":"wrap://agent/ci-07","fp":"ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8","subject":"CN=ci-07,OU=Agents,O=Example"},
  "policy":{"allowed_verbs":["hello","execute","stream_output","write_stdin","read_file","write_file","list_processes","kill_process","heartbeat","goodbye"],
   "exec_allowlist":["C:\\Windows\\System32\\cmd.exe","C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","C:\\Program Files\\Git\\cmd\\git.exe"],
   "read_roots":["C:\\ci"],"write_roots":["C:\\ci\\out"],"run_as_allowed":["runner","restricted"],"default_run_as":"runner",
   "elevation_allowed":false,"process_scope_all":false,"kill_outside_session":false,"cmdline_in_list":false},
  "limits":{"max_inflight":8,"max_payload":1048576,"max_header":65536,"cpu_percent":50,"process_memory_bytes":536870912,"job_memory_bytes":2147483648,
   "max_processes":64,"max_running_jobs":16,"process_cpu_time_ms":3600000,"job_cpu_time_ms":28800000,"exec_timeout_default_ms":600000,"exec_timeout_max_ms":14400000,
   "session_max_ms":86400000,"scratch_quota_bytes":1073741824,"scratch_quota_enforced":"advisory","max_output_bytes":10485760,"retention_bytes":268435456},
  "scratch_dir":"C:\\ProgramData\\WRAP\\sessions\\26b7f9d232512454bb1fdf6339b4d676\\scratch",
  "heartbeat_ms":20000,"grace_ms":120000,"idle_timeout_ms":1800000,"ledger_ttl_ms":86400000,
  "policy_digest":"f17fa1bff1e6f0507f9eac4165234c07f5a39cef2c1805ae21b1f90150e3137a","service_profile":"system","server_ts":1792944045090,"features":[],
  "jobs":[{"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","state":"running","available_stdout":{"first_seq":1,"last_seq":5},"available_stderr":{"first_seq":0,"last_seq":0},"gap":false}]}}
```

### 9.2 execute

**Purpose.** Start a program on the host inside the session's Job Object and stream its output. Ledgered. The most important verb: at-most-once execution per request id is guaranteed by section 10.

**Request body**

| Field | Type | Required | Default | Constraints |
|---|---|---|---|---|
| `program` | string | yes | — | An absolute drive-letter path, or a bare file name without any separator. A bare name resolves **only** against literal entries of the policy `exec_allowlist` whose final component equals it case-insensitively (exactly one match required); there is no `PATH` search. The canonical path must match the allowlist (13.5). |
| `args` | array<string> | no | `[]` | Arguments **excluding** the program. The host builds the command line with the quoting rules below. |
| `raw_cmdline` | string \| null | no | `null` | Verbatim replacement for the argument part of the command line, for programs with non-standard parsing (`cmd.exe`, `msiexec.exe`). MUST NOT be combined with non-empty `args`. The executable is still `program`: the host passes the resolved program as `lpApplicationName`, so `raw_cmdline` cannot change which image runs. |
| `cwd` | string \| null | no | scratch dir | Absolute path; must canonicalise under a read root, a write root or the scratch dir (13.4). |
| `env` | object<string,string> | no | `{}` | Merged onto the base environment (below). Each name must match a policy `env_allow` glob (case-insensitive) or the request fails with `policy_denied`. Names must not contain `=` or NUL; values must not contain NUL. |
| `stdin` | `"none"` \| `"inline"` \| `"stream"` | no | `"none"` | `none`: the child's stdin pipe is closed at spawn, so console tools see EOF immediately. `inline`: this frame's payload is written to stdin, then stdin is closed. `stream`: stdin stays open and is fed by `write_stdin`. |
| `timeout_ms` | int | no | `limits.exec_timeout_default_ms` | ≥ 1. Values above `limits.exec_timeout_max_ms` are clamped to it (the client module warns). Wall-clock limit from spawn to exit. |
| `run_as` | string | no | `policy.default_run_as` | `"runner"`, `"restricted"`, `"service"` or `"user:<name>"`; must be in `policy.run_as_allowed` (16.3). |
| `elevated` | bool | no | `false` | Only with `user:<name>`; requires `policy.elevation_allowed`. Uses the user's full (administrator) token derived as in 16.3, never a prompt (16.7). |
| `codepage` | int \| null | no | `null` → host `GetOEMCP()` | 1..65535. The client's declaration of the code page the child will write. Echoed on every `output` event. The host never transcodes. |
| `max_output_bytes` | int | no | `limits.max_output_bytes` | 0..`limits.max_output_bytes`; larger values are clamped. Cap on retained capture per channel (11.6). |
| `label` | string | no | `""` | ≤ 256 chars; audit only. |

A payload is permitted only with `stdin:"inline"` (≤ 1 048 576 bytes; longer inputs use `stream`).

**Command-line construction.** `lpCommandLine` = quote(`program` canonical path) + for each argument: a space + the argument quoted by the Microsoft C runtime convention: an argument that is non-empty and contains no space, tab, double quote or newline is emitted as is; otherwise it is wrapped in double quotes, every double quote inside becomes `\"`, every run of backslashes immediately before a double quote (or before the closing quote) is doubled, and other backslashes are left alone. The total MUST NOT exceed 32 767 UTF-16 code units (`bad_request`). With `raw_cmdline`, `lpCommandLine` = quote(program path) + space + `raw_cmdline` verbatim.

**Base environment.** `CreateEnvironmentBlock(token, FALSE)` for the run-as token (system variables plus the account's variables; no profile is loaded), then the host sets `TEMP` and `TMP` to `<scratch>\tmp`, `WRAP_SID`, `WRAP_JOB_ID` and `WRAP_SCRATCH`, then merges the request's `env` (request wins for names that match `env_allow`; the protected names of 13.6 — `PATH`, `COMSPEC`, `TEMP`, `WRAP_*` and the rest of that fixed set — are never overridable through a glob). The base block sets no search variable that depends on `cwd`. The block is passed with `CREATE_UNICODE_ENVIRONMENT`. Children are additionally created with `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` = `PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON`, so a DLL that exists in `System32` is loaded from there even when a same-named file sits in `cwd` or beside the image (the agent controls `cwd` and the scratch content).

**Response body**

| Field | Type | Meaning |
|---|---|---|
| `job_id` | string | Equals the request id. |
| `pid` | u32 | Process id of the root process. |
| `state` | `"running"` \| `"completed"` | `running` on first acceptance and on retry of a live job; `completed` on retry of a finished job. |
| `exit` | object | Present when `state` is `completed`: the same object as the `exit` event body. |
| `output_evicted` | bool | `true` when `state` is `completed` and the retained output has aged out (only the `exit` event follows). |

**Events** (`op:"execute"`, `id` = `job_id`)

- `evt:"output"`, body `{channel: "stdout"|"stderr", seq: u64 (per job, per channel, from 1), codepage: int}` + payload bytes (1..`output_chunk_bytes`). Raw bytes exactly as the child wrote them.
- `evt:"exit"` (terminal, exactly one per job per attachment), body:

| Field | Type | Meaning |
|---|---|---|
| `exit_code` | u32 | Raw `DWORD` from `GetExitCodeProcess`; NTSTATUS values such as `0xC0000005` (3221225477) are never sign-mangled. For host-initiated termination it is `0xC000013A` (3221225786). |
| `reason` | enum | `exited`, `timed_out`, `killed` (by `kill_process`), `limit_memory`, `limit_cpu_time`, `limit_process_count`, `session_closed`, `service_stop`, `unknown` (reconciled after an unclean restart). **`session_closed`, `service_stop` and `unknown` mean the command started and ran for an indeterminate time**: it may have applied all, some or none of its side effects before it was terminated or before `wrapd` died. A caller MUST treat such an exit like `unknown_outcome` (10.8) — verify externally before issuing the work again under a new id — and the client module MUST NOT reissue it automatically. |
| `duration_ms` | int | Spawn to exit. |
| `stdout_bytes`, `stderr_bytes` | u64 | Total bytes the child wrote, including bytes beyond `max_output_bytes`. |
| `stdout_sha256`, `stderr_sha256` | 64 hex | Over the full raw byte stream of each channel, including bytes not retained. |
| `truncated` | bool | Capture on at least one channel exceeded `max_output_bytes`. |
| `last_stdout_seq`, `last_stderr_seq` | u64 | Highest `seq` emitted per channel (`0` if none). |

Delivery has one shape in all cases: exactly one `res` (the accept), zero or more `output` events, exactly one `exit` event. There is no response that carries stdout: a frame has one payload. The client module buffers output for callers that did not ask for streaming.

**Timeout.** When `timeout_ms` elapses the host calls `TerminateJobObject` on the execute's own Job Object and reports `reason:"timed_out"`. There is no console attached to the child (`CREATE_NO_WINDOW`, never `CREATE_NEW_CONSOLE`), so there is no `CTRL_C`/`CTRL_BREAK` signalling and nothing like SIGTERM: termination is always `TerminateProcess`/`TerminateJobObject`.

**Isolation.** Each `execute` runs in its own Job Object nested inside the session Job Object; the process is a member of both before its first instruction executes (12.3). Limits live on the session job; tree termination targets the execute job.

**Elevation.** The host never prompts. `ERROR_ELEVATION_REQUIRED` (740) from `CreateProcess` → `elevation_required`. A child that itself attempts interactive elevation (`ShellExecute` with the `runas` verb) fails inside the child: session 0 has no interactive desktop and Interactive Services Detection (UI0Detect) was removed in Windows 10 version 1803, so no consent dialog can exist; WRAP sees only the child's exit code (16.7).

**Retry behaviour** (same id, same argument digest; see 10.4):

| Ledger state | Response |
|---|---|
| `running` (job alive) | `ok:true`, `state:"running"`, `pid`; the connection is attached to the job from its current cursor for that job (`0` → from `seq` 1, or the cursor set by `hello.resume_streams`/`stream_output`); output events continue, then `exit`. |
| `completed` (an exit object exists, whatever its `reason`: `exited`, `timed_out`, `killed`, `limit_*`, `session_closed`, `service_stop`, `unknown`) | `ok:true`, `state:"completed"`, `exit`; then the host replays retained output from the connection's cursor (default `seq` 1) and re-emits `exit`. If retention has expired or been evicted: `output_evicted:true` and only the `exit` event follows. |
| `failed` (the spawn failed; an error response was stored) | The stored error response. |
| `received` with a live request still processing it | The retry is held and answered with the same `res` as the original when the original reaches step 8 of 10.4. |
| `received` / `unknown` with no live processing | `unknown_outcome`. |

**Errors.** `policy_denied`, `path_denied` (program, `cwd`), `not_found` (program or `cwd` missing), `elevation_required`, `elevation_unavailable`, `limit_exceeded` (session at `max_processes` or `max_running_jobs`), `id_conflict`, `unknown_outcome`, `timeout` (admission), `internal`.

**Idempotency.** Ledgered. The ledger entry (`received`, with the argument digest) is fsync'd before `CreateProcess`; the command is never spawned twice for one id.

**Example — accept response**

<!-- wrap-schema: envelope_res_execute -->
```json
{"v":1,"kind":"res","id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","op":"execute","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":2,"ts":1792944001530,"pay":0,"ok":true,
 "body":{"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","pid":4820,"state":"running","output_evicted":false}}
```

**Example — output event** (followed by 7 payload bytes, `hello\r\n`)

<!-- wrap-schema: envelope_evt_output -->
```json
{"v":1,"kind":"evt","evt":"output","id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","op":"execute","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":3,"ts":1792944001640,"pay":7,
 "body":{"channel":"stdout","seq":1,"codepage":437}}
```

**Example — exit event**

<!-- wrap-schema: envelope_evt_exit -->
```json
{"v":1,"kind":"evt","evt":"exit","id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","op":"execute","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":4,"ts":1792944002400,"pay":0,
 "body":{"exit_code":0,"reason":"exited","duration_ms":812,"stdout_bytes":7,"stderr_bytes":0,
  "stdout_sha256":"cd2eca3535741f27a8ae40c31b0c41d4057a7a7b912b33b9aed86485d1c84676","stderr_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "truncated":false,"last_stdout_seq":1,"last_stderr_seq":0}}
```

**Example — retry of a completed id, answered from the ledger** (then the host replays `output` seq 1 and re-emits `exit`)

<!-- wrap-schema: envelope_res_execute -->
```json
{"v":1,"kind":"res","id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","op":"execute","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":2,"ts":1792944045200,"pay":0,"ok":true,
 "body":{"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","pid":4820,"state":"completed","output_evicted":false,
  "exit":{"exit_code":0,"reason":"exited","duration_ms":812,"stdout_bytes":7,"stderr_bytes":0,
   "stdout_sha256":"cd2eca3535741f27a8ae40c31b0c41d4057a7a7b912b33b9aed86485d1c84676","stderr_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
   "truncated":false,"last_stdout_seq":1,"last_stderr_seq":0}}}
```

### 9.3 stream_output

**Purpose.** Cursor control for a job's output on this connection: attach from a position, learn what is still available, or detach. Not ledgered; naturally idempotent (re-attaching just resets the cursor).

**Request body**

| Field | Type | Required | Default | Constraints |
|---|---|---|---|---|
| `job_id` | string | yes | — | 32 hex. |
| `stdout_seq` | u64 | no | `0` | Last stdout `seq` the client has; `0` = from the beginning. |
| `stderr_seq` | u64 | no | `0` | Same for stderr. |
| `detach` | bool | no | `false` | `true`: stop delivering this job's events on this connection; the cursors are ignored. |

**Response body**

| Field | Type | Meaning |
|---|---|---|
| `state` | `"running"` \| `"completed"` \| `"unknown"` | `unknown`: the job is not known to this session or the ledger (no events follow). |
| `available_stdout`, `available_stderr` | `{first_seq, last_seq}` | `first_seq`: lowest `seq` the host can still replay (`0` if nothing is retained); `last_seq`: highest `seq` produced so far (`0` if none). |
| `gap` | bool | `true` when, on either channel, `last_seq > cursor` **and** (`first_seq == 0` **or** `cursor + 1 < first_seq`): data the client has not seen is no longer available. The `first_seq == 0` clause covers a completed job whose whole capture has been evicted (11.4) while `exit` is still known; without it a far-behind cursor against an empty retention would read as "nothing lost". |

After a non-detach response for a known job the host emits the retained `output` events with `seq > cursor` (starting at `first_seq` when there is a gap; nothing when `first_seq` is `0`) and then, if the job has completed, the `exit` event. For a running job, events continue live.

**Errors.** `bad_request`. A job of another session or an unknown id is reported as `state:"unknown"`, not as an error.

**Example — request**

<!-- wrap-schema: envelope_req_stream_output -->
```json
{"v":1,"kind":"req","id":"01a173cae93a5a5b5c5d5e5f60616263","op":"stream_output","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":4,"ts":1792944040250,"pay":0,
 "body":{"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","stdout_seq":3,"stderr_seq":0,"detach":false}}
```

**Example — response** (the client asked from stdout 3; the ring buffer now begins at 5, so there is a gap)

<!-- wrap-schema: envelope_res_stream_output -->
```json
{"v":1,"kind":"res","id":"01a173cae93a5a5b5c5d5e5f60616263","op":"stream_output","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":9,"ts":1792944040260,"pay":0,"ok":true,
 "body":{"state":"running","available_stdout":{"first_seq":5,"last_seq":212},"available_stderr":{"first_seq":0,"last_seq":0},"gap":true}}
```

### 9.4 write_stdin

**Purpose.** Feed bytes to a job started with `stdin:"stream"` and optionally close its stdin. Ledgered; the payload hash is part of the argument digest, so a retried chunk is never written twice.

**Request body** (+ payload ≤ 1 048 576 bytes; MAY be empty when `close` is `true`)

| Field | Type | Required | Default | Constraints |
|---|---|---|---|---|
| `job_id` | string | yes | — | A job of this session with `stdin:"stream"`. |
| `close` | bool | no | `false` | After writing the payload, close the child's stdin (EOF). |

Chunks are applied in arrival order on the connection. The client MUST await each response before sending the next chunk for the same job; the host MAY answer `busy` (`retryable:true`, not ledgered) to a chunk that arrives while a previous chunk for the same job is still being written — a transient condition that clears on its own. `out_of_order` (`retryable:false`) is reserved for the permanent case of a stdin that is already closed.

**Response body**

| Field | Type | Meaning |
|---|---|---|
| `bytes_written` | int | Bytes written to the pipe (equals the payload length on success). |
| `closed` | bool | stdin is now closed. |

**Errors.** `not_found` (job gone or exited), `bad_request` (stdin mode is not `stream`), `out_of_order` (stdin already closed), `busy` (previous chunk still in flight), `cancelled` (the job exited while the write was pending), `id_conflict`.

**Idempotency.** Retry returns the stored response; the bytes are never written twice.

**Example — request** (followed by 6 payload bytes, `exit\r\n`)

<!-- wrap-schema: envelope_req_write_stdin -->
```json
{"v":1,"kind":"req","id":"01a173ca57b89988776655443322aabb","op":"write_stdin","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":5,"ts":1792944003000,"pay":6,
 "body":{"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","close":true}}
```

**Example — response**

<!-- wrap-schema: envelope_res_write_stdin -->
```json
{"v":1,"kind":"res","id":"01a173ca57b89988776655443322aabb","op":"write_stdin","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":11,"ts":1792944003004,"pay":0,"ok":true,
 "body":{"bytes_written":6,"closed":true}}
```

### 9.5 read_file

**Purpose.** Read a byte range of a file under a read root and stream it in chunks. Not ledgered; naturally idempotent (a retry re-reads; a changed file yields a different `sha256`).

**Request body**

| Field | Type | Required | Default | Constraints |
|---|---|---|---|---|
| `path` | string | yes | — | Absolute path; must canonicalise under a read root (13.4). |
| `offset` | u64 | no | `0` | Byte offset. An offset beyond EOF yields `length:0`. |
| `length` | u64 \| null | no | `null` | `null` = to EOF. |
| `chunk_bytes` | int | no | `262144` | 1..1 048 576; payload size of each `chunk` event (the last may be shorter). |

The file is opened under impersonation of the **session file identity** (13.4: the session's runner logon token under the `system` profile, the `restricted` token under `virtual`; never `service`, `user:<name>` or an elevated token) with `GENERIC_READ`, share mode `FILE_SHARE_READ | FILE_SHARE_WRITE`, `FILE_FLAG_BACKUP_SEMANTICS` (so the same open serves canonicalisation), and read with that handle on the same impersonating thread.

**Response body**

| Field | Type | Meaning |
|---|---|---|
| `path` | string | Canonical final path. |
| `size` | u64 | File size at open. |
| `mtime_ms` | int | Last write time, Unix ms. |
| `offset` | u64 | Effective start offset. |
| `length` | u64 | Number of bytes that will be delivered. |

**Events** (`op:"read_file"`, `id` = request id)

- `evt:"chunk"`, body `{seq: u64 from 1, offset: u64}` + payload.
- `evt:"done"` (terminal), body `{bytes: u64, sha256: 64 hex over the delivered bytes, last_seq: u64, error: object|null}`. `error` is non-null when the read failed after the response had been sent (I/O error); it is an error object (7.6) and the delivered prefix is still described by `bytes`/`sha256`.

A zero-length range produces the response, no `chunk` events, and `done` with `bytes:0`, `last_seq:0` and the SHA-256 of the empty string.

**Errors.** `path_denied`, `not_found`, `timeout`, `internal` (before the response); after the response, failures are reported in `done.error`.

**Example — request**

<!-- wrap-schema: envelope_req_read_file -->
```json
{"v":1,"kind":"req","id":"01a173cb366033445566778899aabbcc","op":"read_file","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":6,"ts":1792944060000,"pay":0,
 "body":{"path":"C:\\ci\\logs\\build.log","offset":0,"length":null,"chunk_bytes":262144}}
```

**Example — response, chunk and done** (file of 20 bytes)

<!-- wrap-schema: envelope_res_read_file -->
```json
{"v":1,"kind":"res","id":"01a173cb366033445566778899aabbcc","op":"read_file","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":12,"ts":1792944060010,"pay":0,"ok":true,
 "body":{"path":"C:\\ci\\logs\\build.log","size":20,"mtime_ms":1792943000000,"offset":0,"length":20}}
```

<!-- wrap-schema: envelope_evt_chunk -->
```json
{"v":1,"kind":"evt","evt":"chunk","id":"01a173cb366033445566778899aabbcc","op":"read_file","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":13,"ts":1792944060011,"pay":20,
 "body":{"seq":1,"offset":0}}
```

<!-- wrap-schema: envelope_evt_done -->
```json
{"v":1,"kind":"evt","evt":"done","id":"01a173cb366033445566778899aabbcc","op":"read_file","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":14,"ts":1792944060012,"pay":0,
 "body":{"bytes":20,"sha256":"6612d9c94c2da8d2544e1188348fc7baf717ffff1bacde51929a166404a41ffc","last_seq":1,"error":null}}
```

### 9.6 write_file

**Purpose.** Write a file under a write root, in one or more chunks grouped by `write_id`, committed atomically on the final chunk. Ledgered per chunk.

**Request body** (+ payload ≤ 1 048 576 bytes)

| Field | Type | Required | Default | Constraints |
|---|---|---|---|---|
| `path` | string | yes | — | Absolute target path; its parent directory must canonicalise under a write root (13.4). The final component must be a plain name: no separators, not `.`/`..`, no `:`, not ending in a dot or a space, and not a reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, `CONIN$`, `CONOUT$`) with or without an extension (13.4 step 6). |
| `mode` | `"create_new"` \| `"overwrite"` \| `"append"` | yes | — | `create_new` fails with `exists` if the target exists at commit; `overwrite` replaces; `append` adds to the end. |
| `write_id` | string | yes | — | 32 hex, client-minted, identifies the whole transfer. The first chunk MAY use its own request id as `write_id`. |
| `offset` | u64 | no | `0` | Offset of this chunk within the content being sent (not within the target file). Chunks are sent in order; the first chunk has offset 0. |
| `final` | bool | no | `false` | Last chunk; triggers commit. |
| `total_size` | u64 \| null | no | `null` | Expected total size, used for quota admission. |
| `sha256` | string \| null | no | `null` | REQUIRED when `final` is `true`: SHA-256 of the complete content sent under `write_id`. |

All chunks of one `write_id` MUST carry the same `path` and `mode`; a mismatch is `id_conflict`.

**Host state per `write_id`.** A temporary file, `committed_offset` (high-water mark), a running SHA-256, and the per-chunk `(offset, length, sha256)` list that the ledger entries of the accepted chunks also carry. All file I/O of a transfer runs under impersonation of the session file identity (13.4) on one impersonating thread per operation (16.4).

- *Temporary file.* Created in the **target's canonical parent directory** as `<name>.<write_id>.wrap-part` with the hidden attribute, `CREATE_NEW`, `GENERIC_READ | GENERIC_WRITE | DELETE`, and **share mode 0**. The host keeps this handle open for the life of the transfer; because nothing else can open, rename or delete the file while the handle is held, a child process in this or any other session cannot alter the bytes between chunks even though the directory is under a write root. The temporary file lives on the target's volume so the commit is always a same-volume, atomic rename (a temporary file under `%ProgramData%` would make every cross-volume commit fail with `ERROR_NOT_SAME_DEVICE`, 17, and `MOVEFILE_COPY_ALLOWED` would silently turn the commit into a non-atomic copy; it is never set). In-flight bytes are still metered against the scratch quota (advisory, 12.6) although the file is not in the scratch directory. Chunks are written to the temporary file only.
- *On `final`.* The host re-reads the whole temporary file **through its own open handle**, recomputes SHA-256, and requires that value to equal both the running hash and the request's `sha256`; any mismatch is `bad_request` and the transfer is discarded. Then:
  - `create_new`/`overwrite`: the temporary file is renamed onto the target with `SetFileInformationByHandle(h, FileRenameInfoEx, FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS)` on the already-open handle, so the rename does not re-resolve any path component (no junction race between canonicalisation and commit); where `FileRenameInfoEx` is unavailable the host falls back to `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` on the `\\?\` canonical path. For `create_new` the host first creates the target with `CREATE_NEW` as an exclusive claim and fails with `exists` if that fails; an existing target that is a reparse point is `path_denied` (13.4). The handle is flushed (`FlushFileBuffers`) and the hidden attribute of the temporary file is cleared before the rename, so the target is an ordinary visible file.
  - `append`: the target is opened with `GENERIC_WRITE`, `FILE_FLAG_OPEN_REPARSE_POINT` (a reparse point is `path_denied`) and **no sharing**, the temporary content is appended at the current end of file in one write, the handle is flushed, and the temporary file is deleted. The append lands at the commit-time end of file under that exclusive open; there is no stored target offset (the ledgered `final` is what makes a retry append nothing a second time).
- *Cleanup.* The temporary file is deleted after commit or discard. Temporary files of transfers that were in flight when a session closed, when a transfer expired, or when `wrapd` crashed are deleted at session close and during startup reconciliation (10.7); the temporary path is recorded in the first chunk's ledger entry so the startup pass can find it.

**Response body**

| Field | Type | Meaning |
|---|---|---|
| `bytes_written` | int | Bytes accepted from this chunk (payload length, or 0 for a duplicate). |
| `committed_offset` | u64 | High-water mark after this chunk. |
| `committed` | bool | The transfer is complete and the target is in place. |
| `sha256` | string \| null | Hash of the committed content (non-null only when `committed`). |
| `path` | string | Canonical final path of the target. |

**Chunk rules**

| Condition | Result |
|---|---|
| `offset == committed_offset`, new id | Chunk written; `committed_offset += pay`. |
| Retried id (same digest), transfer live or committed | Stored response returned; nothing rewritten. |
| `offset < committed_offset`, unknown id | Acknowledged as a duplicate (`bytes_written:0`) only if `(offset, pay)` exactly matches a previously accepted chunk and the payload's SHA-256 equals that chunk's hash stored in the ledger; otherwise `id_conflict`. The comparison never re-reads the file. |
| `offset > committed_offset` | `out_of_order`. |
| `final` retried after commit | `committed:true` with the stored hash (always, even after the session or the host has gone: the commit happened). |
| No chunk for `write_idle_timeout_ms` (600 000) | Transfer discarded (below); further chunks get `not_found`; the client restarts with a new `write_id`. |

**A transfer is bound to its session.** The temporary file, high-water mark, running hash and chunk list exist only while the session that opened the `write_id` is live. A transfer is **discarded** when it idles out, when its session closes (8.6 step 5), and at every `wrapd` start (10.7: sessions never survive a restart). Discarding rewrites the ledger entries of the transfer's non-committed chunks to `failed` with error `not_found` (message `write_id discarded`) and deletes the temporary file; a committed `final` keeps its stored success. Consequently, after `hello` returns `resumed:false` or after a restart, every further chunk of that `write_id` — new offsets and retries of non-final chunks alike — is answered `not_found`, and the client MUST begin again with a **new** `write_id` from offset 0. "Retries never rewrite" and the truncate-and-restart prohibition below apply within a live transfer; across session loss the transfer simply no longer exists, and the ledger says so instead of pretending the bytes are still staged.

Truncate-and-restart on retry is forbidden: the host MUST NOT discard accepted bytes of a `write_id` because a chunk was retried.

**Errors.** `path_denied`, `not_found` (parent directory, expired or discarded `write_id`), `exists`, `quota_exceeded`, `out_of_order`, `id_conflict`, `bad_request` (hash mismatch, missing `sha256`), `cancelled`, `internal`.

**Idempotency.** Each chunk is ledgered; the argument digest is computed exactly as in 10.2, over the full canonical request body (so `path`, `mode`, `write_id`, `offset`, `final`, `total_size` and `sha256` all count) plus `__op` and the payload hash. Retries never rewrite.

**Example — single-chunk write** (followed by 20 payload bytes)

<!-- wrap-schema: envelope_req_write_file -->
```json
{"v":1,"kind":"req","id":"01a173cb5d701111222233334444aaaa","op":"write_file","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":7,"ts":1792944070000,"pay":20,
 "body":{"path":"C:\\ci\\out\\result.txt","mode":"overwrite","write_id":"01a173cb59881212343456567878abab","offset":0,"final":true,"total_size":20,
  "sha256":"6612d9c94c2da8d2544e1188348fc7baf717ffff1bacde51929a166404a41ffc"}}
```

**Example — response (committed)**

<!-- wrap-schema: envelope_res_write_file -->
```json
{"v":1,"kind":"res","id":"01a173cb5d701111222233334444aaaa","op":"write_file","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":15,"ts":1792944070020,"pay":0,"ok":true,
 "body":{"bytes_written":20,"committed_offset":20,"committed":true,"sha256":"6612d9c94c2da8d2544e1188348fc7baf717ffff1bacde51929a166404a41ffc","path":"C:\\ci\\out\\result.txt"}}
```

### 9.7 list_processes

**Purpose.** Snapshot of processes, by default only those inside the session Job Object. Not ledgered. The client cmdlet help MUST state that the default scope is the session, so that an agent does not conclude the machine is idle.

**Request body**

| Field | Type | Required | Default | Constraints |
|---|---|---|---|---|
| `scope` | `"session"` \| `"all"` | no | `"session"` | `all` requires `policy.process_scope_all`. |
| `name` | string \| null | no | `null` | Glob on the image name (`*`, `?`), case-insensitive. |
| `pid` | int \| null | no | `null` | Restrict to one pid. |
| `include_cmdline` | bool | no | `false` | Requires `policy.cmdline_in_list` (command lines leak secrets). |
| `after_pid` | int \| null | no | `null` | Paging cursor: return only entries whose `pid` is greater than this value (entries are ordered by `pid` ascending). `null` = from the beginning. |

**Response body:** `{processes: [entry...], next_pid: int|null}`. The host fills at most as many entries as fit in 49 152 bytes (48 KiB) of envelope and sets `next_pid` to the last `pid` included when more entries remain (the client repeats the request with `after_pid = next_pid`); `next_pid` is `null` on the last page. Without paging a `scope:"all"` snapshot of a few hundred processes would exceed `max_header` (64 KiB) and could not be sent. An entry is:

| Field | Type | Meaning |
|---|---|---|
| `pid`, `ppid` | u32 | Process and parent ids. |
| `name` | string | Image file name. |
| `exe` | string \| null | Full image path (`QueryFullProcessImageNameW`), `null` if inaccessible. |
| `user` | string \| null | `DOMAIN\name` of the token owner, `null` if inaccessible. |
| `start_ft` | u64 | Creation time as a Windows `FILETIME` (100-ns units since 1601-01-01 UTC). This is the kill guard. It exceeds 2^53 and MUST be handled as a 64-bit integer (7.5 rule 3). |
| `cpu_ms` | u64 | User + kernel time in ms. |
| `working_set_bytes` | u64 | Current working set. |
| `in_session` | bool | Member of this session's Job Object. |
| `job_id` | string \| null | The execute job it belongs to, if any. |
| `cmdline` | string \| null | Only with `include_cmdline`; otherwise `null`. |

For `scope:"session"` the host enumerates the members with `QueryInformationJobObject(session_job, JobObjectBasicProcessIdList)`; for `scope:"all"` it uses `CreateToolhelp32Snapshot`. In both cases each pid is opened with `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` **under the service token** — impersonation is not used for process enumeration (a runner token cannot open `user:<name>` or `service` children of the same session, whose default DACL names another identity, so `exe`, `user` and `start_ft` would come back `null` for exactly the processes the kill guard needs); authorization is the policy check already performed. `in_session` = `IsProcessInJob(h, session_job)`; `job_id` = the execute job for which `IsProcessInJob(h, execute_job)` is true, else `null`. Processes that still cannot be opened (protected processes, for example) are listed with `null` fields. The audit `result` record logs only the count.

**Errors.** `policy_denied`.

**Example — request and response**

<!-- wrap-schema: envelope_req_list_processes -->
```json
{"v":1,"kind":"req","id":"01a173cb84802222333344445555cccc","op":"list_processes","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":8,"ts":1792944080000,"pay":0,
 "body":{"scope":"session","name":null,"pid":null,"include_cmdline":false,"after_pid":null}}
```

<!-- wrap-schema: envelope_res_list_processes -->
```json
{"v":1,"kind":"res","id":"01a173cb84802222333344445555cccc","op":"list_processes","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":16,"ts":1792944080015,"pay":0,"ok":true,
 "body":{"processes":[
  {"pid":4820,"ppid":1288,"name":"cmd.exe","exe":"C:\\Windows\\System32\\cmd.exe","user":"BUILD-07\\WrapRunner","start_ft":134028288015000000,
   "cpu_ms":31,"working_set_bytes":5242880,"in_session":true,"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","cmdline":null},
  {"pid":5012,"ppid":4820,"name":"ping.exe","exe":"C:\\Windows\\System32\\PING.EXE","user":"BUILD-07\\WrapRunner","start_ft":134028288021000000,
   "cpu_ms":15,"working_set_bytes":4194304,"in_session":true,"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","cmdline":null}],"next_pid":null}}
```

### 9.8 kill_process

**Purpose.** Terminate a process tree or an entire job. `kill_process` by `job_id` is how a running `execute` is cancelled. Ledgered.

**Request body**

| Field | Type | Required | Default | Constraints |
|---|---|---|---|---|
| `pid` | int \| null | no | `null` | Exactly one of `pid`/`job_id` MUST be non-null. |
| `job_id` | string \| null | no | `null` | An execute job of this session. |
| `start_ft` | u64 \| null | no | `null` | Guard: the target's creation `FILETIME` as returned by `list_processes` (9.7); the `execute` response does not carry it, so `Stop-RemoteProcess -Id` calls `list_processes` first. REQUIRED for a `pid` outside the session job; optional inside; the client module always supplies it. |
| `tree` | bool | no | `true` | Terminate descendants too. Ignored for `job_id` (a job is always terminated whole) and for a `pid` outside the session job (only the named process is terminated). |

**Semantics**

- `job_id`: `TerminateJobObject` on that execute's Job Object with exit code `0xC000013A`; the job's `exit` event reports `reason:"killed"`. `killed` lists the pids that were members at that moment.
- For any `pid` the host opens **one** handle (`PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE`), compares `GetProcessTimes` creation time with `start_ft` on that handle, and calls `TerminateProcess` on that **same** handle. Because a handle pins the process object, a pid recycled between the check and the kill cannot be hit. The host refuses its own pid, pid 0 and pid 4 with `bad_request`.
- `pid` inside the session job: if `start_ft` is given it is compared as above (mismatch → `stale_target`); the process is terminated with `TerminateProcess(h, 0xC000013A)`; with `tree:true` its descendants within the session job are terminated too. Descendants are found by `ppid` among the job's members (`JobObjectBasicProcessIdList`), children first, and a candidate counts as a descendant **only if its creation time is later than its parent's** (a process whose dead parent's pid was recycled is unrelated and is left alone). If the pid is the root process of an execute job, the whole execute job is terminated instead and the job reports `reason:"killed"`.
- `pid` outside the session job: requires `policy.kill_outside_session` **and** a non-null `start_ft`; `tree` is ignored and only the named process is terminated (a `ppid` walk over all processes is pid-reuse-unsafe). The open and the comparison are performed with the service token (not under impersonation), so this is bounded only by policy and by the OS's protected-process rules. Operators SHOULD leave `kill_outside_session` false.
- A pid that does not exist or has already exited is reported in the response (`not_found:true` or `already_exited:true`), never as an error. An unknown `job_id` is reported as `not_found:true`.

**Response body**

| Field | Type | Meaning |
|---|---|---|
| `killed` | array<u32> | Pids terminated by this request. |
| `already_exited` | bool | The target had already exited (ledger says so, or `GetExitCodeProcess` ≠ `STILL_ACTIVE`). |
| `not_found` | bool | No such pid/job. |

**Errors.** `policy_denied`, `stale_target`, `bad_request`, `id_conflict`.

**Idempotency.** Retry returns the stored result; a retried request never terminates a recycled pid.

**Example — cancel a job**

<!-- wrap-schema: envelope_req_kill_process -->
```json
{"v":1,"kind":"req","id":"01a173cbab903333444455556666dddd","op":"kill_process","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":9,"ts":1792944090000,"pay":0,
 "body":{"pid":null,"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","start_ft":null,"tree":true}}
```

<!-- wrap-schema: envelope_res_kill_process -->
```json
{"v":1,"kind":"res","id":"01a173cbab903333444455556666dddd","op":"kill_process","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":17,"ts":1792944090008,"pay":0,"ok":true,
 "body":{"killed":[4820,5012],"already_exited":false,"not_found":false}}
```

**Example — pid with guard**

<!-- wrap-schema: envelope_req_kill_process -->
```json
{"v":1,"kind":"req","id":"01a173cbb2c07777888899990000eeee","op":"kill_process","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":10,"ts":1792944091840,"pay":0,
 "body":{"pid":5012,"job_id":null,"start_ft":134028288021000000,"tree":true}}
```

### 9.9 heartbeat

**Purpose.** Liveness probe. Either peer may send it (8.4). Not ledgered.

**Request body:** `{}`.

**Response body**

| Field | Type | Meaning |
|---|---|---|
| `ts` | int | Responder's clock, Unix ms. |
| `uptime_ms` | int | Responder process uptime. |
| `inflight` | array<string> | Request ids the responder considers in flight for this session (host: admitted requests without `res` plus running jobs; client: requests awaiting a `res`). |
| `session_deadline_ms` | int \| null | Host: ms remaining until the session's hard deadline (`session_max_ms`). Client: `null`. Relay: ms until the registration expires. |

**Errors.** None specific.

**Idempotency.** Stateless.

**Example — host request, client response**

<!-- wrap-schema: envelope_req_heartbeat -->
```json
{"v":1,"kind":"req","id":"01a173ca9ffc0f0e0d0c0b0a09080706","op":"heartbeat","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":7,"ts":1792944021500,"pay":0,"body":{}}
```

<!-- wrap-schema: envelope_res_heartbeat -->
```json
{"v":1,"kind":"res","id":"01a173ca9ffc0f0e0d0c0b0a09080706","op":"heartbeat","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":3,"ts":1792944021504,"pay":0,"ok":true,
 "body":{"ts":1792944021504,"uptime_ms":415000,"inflight":["01a173ca51dc7c1d9e2f3a4b5c6d7e8f"],"session_deadline_ms":null}}
```

### 9.10 goodbye

**Purpose.** Orderly end of a connection or session. As a client request it closes the session; as a host event it announces that the host is ending the connection and why.

**Client request body:** `{reason: string}` (≤ 64 chars, e.g. `"done"`). **Response body:** `{}`. Ordering is fixed so that the client's post-goodbye read window (5 000 ms, 6.6) can never collide with the kill grace: the host sends `res {}` **immediately**, then sends `close_notify` on this connection at once; the client sends its own `close_notify` and closes. Only then does the session enter `closing` and run the close sequence of 8.6 — stdin close, `kill_grace_ms`, `TerminateJobObject`, scratch deletion, `session_close` — entirely after the connection has gone, so it never delays `close_notify`. Running jobs **are** terminated by a client `goodbye` (after the kill grace); a caller that wants work to finish waits for its `exit` first.

**Host event** (`evt:"goodbye"`, no `id`), body:

| Field | Type | Meaning |
|---|---|---|
| `reason` | `"service_stop"` \| `"idle"` \| `"superseded"` \| `"policy"` \| `"revoked"` \| `"limit"` | Why. `idle` and `superseded` end only the connection (the session stays resumable); the others end the session. |
| `grace_ms` | int | For `idle`/`superseded`: the session grace (`grace_ms`). For the others: how long running jobs have before termination (`kill_grace_ms`). |

After emitting `goodbye` the host rejects new requests on that connection with `shutting_down`, finishes sending responses and events already due, then closes with `close_notify`.

**Errors.** None. **Idempotency.** A second `goodbye` on a closing connection is answered `{}` and otherwise ignored.

**Example — client request and response**

<!-- wrap-schema: envelope_req_goodbye -->
```json
{"v":1,"kind":"req","id":"01a173cbf9b05555666677778888ffff","op":"goodbye","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":10,"ts":1792944110000,"pay":0,"body":{"reason":"done"}}
```

<!-- wrap-schema: envelope_res_goodbye -->
```json
{"v":1,"kind":"res","id":"01a173cbf9b05555666677778888ffff","op":"goodbye","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":18,"ts":1792944110003,"pay":0,"ok":true,"body":{}}
```

**Example — host event during service stop**

<!-- wrap-schema: envelope_evt_goodbye -->
```json
{"v":1,"kind":"evt","evt":"goodbye","op":"goodbye","sid":"26b7f9d232512454bb1fdf6339b4d676","seq":19,"ts":1792944200000,"pay":0,"body":{"reason":"service_stop","grace_ms":5000}}
```

---

## 10. Idempotency and the ledger

### 10.1 Guarantee

WRAP provides **at-most-once execution** of ledgered verbs and reliable recovery of their results. Exactly-once over a lossy link is impossible, but the combination — a command runs at most once per request id, and a retry can always learn the outcome or be told the outcome is unknown — gives a careful caller effective exactly-once. The client module is what makes callers careful (section 17): it mints the id, retries only the same id, and never auto-retries an `unknown_outcome`/`id_too_old`/`id_conflict`.

### 10.2 The ledger

The ledger is a host-global, durable, always-on store. The reference implementation uses `redb` as a single file under `%ProgramData%\WRAP\ledger\`, keyed by (principal URI, request id). It is keyed by **principal**, not by certificate fingerprint, so a retry across a certificate rotation still hits its entry; the `fp` is recorded for audit only. There is no in-memory-only mode.

Entry layout:

| Field | Meaning |
|---|---|
| `state` | `received` \| `running` \| `completed` \| `failed` \| `unknown`. For `execute`, an entry is `completed` whenever an **exit object exists** — whatever its `reason`, including `timed_out`, `killed`, `limit_*`, `session_closed`, `service_stop` and `unknown` — and `failed` only when the spawn failed and an error `res` was stored. For the other ledgered verbs `completed` holds a success `res` and `failed` an error `res`. |
| `op` | The verb. |
| `arg_digest` | SHA-256 over the canonical JSON of the request body (keys sorted, no whitespace, UTF-8, `null`/absent omitted) with two synthetic fields appended: `__op` (the verb, so that two verbs with identical bodies — `write_stdin {job_id}` with an empty payload and `kill_process {job_id}` with defaults omitted, say — never collide) and `__pay` (the payload's SHA-256; the SHA-256 of the empty string when there is no payload). Envelope fields (`seq`, `ts`, `sid`) are not part of it. |
| `received_at` | Host clock when the entry was first written (Unix ms). |
| `completed_at` | Host clock when the terminal result was written (`completed`/`failed`), or the reconciliation time for an entry reconciled at start (10.7); `null` while the entry is `received` or `running`. Output retention counts from it (11.7). |
| `result` | The terminal `res` JSON (≤ 64 KiB inline). Output bytes are not here; they live in the retention store (11.7). For a `write_file` chunk the entry also holds the chunk's `(offset, length, sha256)` and, on the first chunk of a `write_id`, the temporary file path (9.6). |
| `sid`, `conn_id` | The session and connection that created the entry (audit aid; a retry from another connection is still honoured). |

### 10.3 Which verbs are ledgered

| Verb | Ledgered | Notes |
|---|---|---|
| `execute` | yes | One entry per `job_id`. |
| `write_file` | yes | One entry per chunk request id; grouped by `write_id`. |
| `write_stdin` | yes | One entry per chunk request id. |
| `kill_process` | yes | One entry per request id. |
| `hello`, `stream_output`, `read_file`, `list_processes`, `heartbeat`, `goodbye` | no | Idempotent or connection-scoped; a retry simply re-executes (reads re-read, snapshots re-snapshot). |

### 10.4 Write-ahead ordering

For every ledgered (side-effecting) verb the host performs these steps in this order:

1. **Authorize** (policy, path canonicalisation). An admission error here is returned without creating a ledger entry.
2. **Write `received`** with `arg_digest`, **fsync**.
3. **Audit `request` record**, **fsync** (15.2). A `request` record exists on disk before any side effect of the request.
4. **Side effect** (`CreateProcess`; write a chunk to the temporary file; write to the stdin pipe; `TerminateJobObject`/`TerminateProcess`).
5. **`execute` only:** write **`running`** after `CreateProcess` returns and the process is confirmed in both jobs, **fsync**; **send the accept `res`** (`state:"running"`) and begin streaming `output` events.
6. **`completed`/`failed`** with the terminal result (for `execute`, the exit object once the tree has exited and both pipes have reached EOF), **fsync**.
7. **Audit `result` record**, **fsync**.
8. **Send the terminal frame**: the `res` for `write_file`, `write_stdin` and `kill_process`; the `exit` event for `execute`.

A crash between step 2 and the confirmation in step 5 leaves the entry `received`: on a later retry the host answers `unknown_outcome`. A crash after a child started is safe because the child was a member of a `KILL_ON_JOB_CLOSE` job and died when `wrapd` exited; on restart such `running` entries are reconciled (10.7). Because the audit `result` is fsync'd before the terminal frame is sent (step 7 before 8), a crash can never produce a result the agent saw but the log did not; because the `request` record precedes the side effect (step 3 before 4), a crash mid-command always leaves evidence that the command started.

### 10.5 Retry decision table

A request whose (principal, id) already has an entry is a retry.

| Ledger state | Same `arg_digest` | Different `arg_digest` |
|---|---|---|
| `received`, a live request still processing it (steps 2–8 of 10.4 in progress, e.g. a retry right after a takeover, 8.3) | The retry is **held** and answered with the same frame as the original when the original reaches step 8. | `id_conflict` |
| `received`, no live processing | `unknown_outcome` | `id_conflict` |
| `running` | `execute`: `res state:"running"`, re-attach (9.2). Other verbs cannot be `running`. | `id_conflict` |
| `completed` | The stored `res`; for `execute`, `state:"completed"` with the exit object (any `reason`), then replay retained output and re-emit `exit`; for `write_file` `final`, `committed:true` with the stored hash. | `id_conflict` |
| `failed` | The stored error `res` (a failed spawn; a discarded `write_file` chunk, 9.6). | `id_conflict` |
| `unknown` | `unknown_outcome` | `id_conflict` |

**The ledger lookup is authoritative and comes first.** Only if no entry exists does the host apply the id time window (7.3): an embedded time outside it is answered `id_too_old` or `id_in_future` without creating an entry. An entry that still exists always answers with its stored outcome, however old its embedded time; this matters because the ledger TTL (24 h) outlives the window (23 h) by `skew_allowance`, and rejecting such a retry would discard a result the host still holds. A non-ledgered verb with a repeated id simply runs again.

### 10.6 TTL and garbage collection

Entries live `ledger_ttl_ms` (86 400 000, 24 h) from `received_at`. A sweep every 600 000 ms (10 min) deletes expired entries and any retention-store output they reference, and the captures whose own retention has lapsed (11.7). Because `received_at ≥ t` (the embedded time) and the window of 7.3 is `ledger_ttl − skew_allowance`, an id old enough to have been garbage-collected (no entry remains) is always outside the window and is rejected as `id_too_old` when the ledger lookup finds nothing (10.5), so a retry after GC can never be mistaken for a fresh request. Output retention (1 h, 11.7) is independent of and shorter than the ledger TTL: the exit object and hashes outlive the captured bytes.

### 10.7 Crash reconciliation

On start, before accepting connections, the host scans the ledger:

- `running` entries: the job is gone (killed by `KILL_ON_JOB_CLOSE`). If the previous shutdown was clean (a final audit seal is present, 15.7) the entry becomes `completed` with an exit object whose `reason` is `service_stop`; if unclean it becomes `completed` with `reason` `unknown` (exit code `0xC000013A`, hashes and byte counts as captured so far, `truncated` as observed). Either way a retry returns a terminal result (`ok:true`, `state:"completed"`), never a re-run. Both reasons tell the caller that the command ran for an indeterminate time and that its side effects must be verified externally before the work is issued again (9.2, 10.8); the client module never reissues such a job on its own.
- `received` entries: left as `received`, so a retry yields `unknown_outcome`.
- `completed`/`failed` entries: unchanged.
- `write_file` transfers: every `write_id` whose transfer was in flight is discarded as in 9.6 — the non-committed chunk entries become `failed` with `not_found`, the temporary file recorded in the first chunk's entry is deleted, and a retry tells the client to start a new `write_id`. A committed `final` keeps its stored success.

Sessions never survive a restart (their Job Objects are gone); a resume after a restart yields a fresh session with `resumed:false`, but the ledger still answers retries correctly because it is host-global and durable.

### 10.8 What `unknown_outcome` means for the caller

`unknown_outcome` means: the host durably recorded that it received this exact request, but it cannot prove whether the side effect happened, because a crash fell in the window between recording receipt and confirming the effect. The host will never run it. The caller MUST NOT blindly retry (the id is burned; a retry returns `unknown_outcome` again). The caller MUST verify externally — read the target file, list processes, inspect the audit log — and then, if it wants to act again, issue a **new** request with a **new** id. The client module surfaces this as a distinct terminal exception (`WrapOutcomeUnknownException`) that is never auto-retried (17.4). `id_too_old` carries the same "verify externally" meaning for retries that arrived too late. An `execute` that completed with `reason` `session_closed`, `service_stop` or `unknown` is the same situation one step later: the host knows the command *started* and was cut off, but not what it had already done; the result is returned as a normal exit object (so that cursors, hashes and the audit trail stay consistent) and the caller treats it exactly like `unknown_outcome` before reissuing the work.

---

## 11. Streaming and output

### 11.1 Channels

A job has two output channels, `stdout` and `stderr`, captured from separate anonymous pipes. `read_file` has one logical channel delivered as `chunk` events. Channels are independent: each has its own `seq` space.

### 11.2 Per-job sequence

Each `output` event carries a `seq` that is per job and per channel, starting at 1 and incrementing by 1 for each event on that channel. This is distinct from the connection-level frame `seq` (6.4). The per-job `seq` is what a client tracks across reconnects; it is stable for a given run of a job (replays use the same numbers). `read_file` `chunk` events number per request from 1.

### 11.3 Cursors and replay

A cursor is "the last per-channel `seq` the client has". A client supplies cursors in `hello.resume_streams` (per job, both channels) and in `stream_output` (one job). After a successful resume or a `stream_output`, the host (re)emits that job's retained `output` events with `seq` greater than the cursor, then the `exit` event if the job has completed. Re-attaching is idempotent: it only moves the cursor. A client that reconnects and resends an `execute` (same id) is attached from its current cursor for that job (default `seq` 1).

### 11.4 Ring buffer, retention and gaps

- While a job runs, the host keeps a per-job per-channel ring buffer of `ring_buffer_bytes` (default 4 194 304, 4 MiB) of the most recent output, so a reconnecting client can replay recent events.
- After the job completes, the full retained capture (up to `max_output_bytes` per channel) is kept for `output_retention_ms` (default 3 600 000, 1 h), then evicted. The exit object and hashes remain in the ledger for `ledger_ttl_ms`. Retention is also bounded per session by `limits.retention_bytes` (default 268 435 456, 256 MiB, 12.7): when the session's retained captures would exceed it, the oldest completed job's capture is evicted early, and a later replay of that job reports `output_evicted:true` (`execute` retry) or `first_seq:0` with `gap:true` (`stream_output`).
- A **gap** exists when the client's cursor is older than the oldest `seq` still held, or when nothing is held at all (`first_seq` = 0 with `last_seq` > cursor; the formula is in 9.3). `stream_output` reports it with `gap:true` and `available_*`; the host then resumes from `first_seq` (the client has lost the bytes in between). A gap is never an error and never blocks the child. There is no acknowledgement-based backpressure: a slow client gets a gap, never a stalled job.

### 11.5 Flush rule, code pages and decoding

- The host emits an `output` event when 65 536 bytes have accumulated on a channel or 50 ms have elapsed since that channel's first unsent byte (6.3). One event never exceeds `output_chunk_bytes`.
- Every `output` event carries `codepage`: the value the client declared in `execute.codepage`, or, when that was `null`, the host's `GetOEMCP()`. The host uses `GetOEMCP()` and not `GetConsoleOutputCP()`, because a session-0 service has no console and `GetConsoleOutputCP()` would describe the service, not the redirected child pipe. The host never transcodes; it ships the child's bytes verbatim.
- The client decodes with `[System.Text.Encoding]::GetEncoding($codepage)`. For UTF-8 output the client's `-Shell powershell`/`pwsh` sugar injects a prelude that sets `[Console]::OutputEncoding` to UTF-8 and declares `codepage` 65001 (`powershell.exe` has no `-OutputEncoding` switch); `-Shell cmd` runs the command in a second `cmd.exe` started after `chcp 65001`. The exact program names, prelude text and command-line shapes are fixed in 17.7, because they are part of the request body and therefore of the argument digest (10.2) and the audit `args` (15.5). The module always declares `codepage` explicitly — 65001 under `-Shell`, otherwise the caller's `-CodePage` or `hello.host.codepage` — so it always knows the code page with which to encode text it sends to the job's stdin (17.7).

### 11.6 Hashes and truncation

- `stdout_sha256`/`stderr_sha256` in the `exit` event are over the **full raw byte streams** the child wrote, including bytes beyond `max_output_bytes` that were not retained. The host hashes incrementally as bytes arrive, so the hash is complete even when capture is truncated.
- `truncated` is `true` when either channel produced more than `max_output_bytes`. Retained (replayable) bytes are the first `max_output_bytes` per channel; `stdout_bytes`/`stderr_bytes` report the true totals.
- `read_file` `done.sha256` is over the delivered range only.

### 11.7 Retention store

The **retention store** holds the captured output bytes that a ledger entry refers to (10.2). It is on disk, outside the session directory, because it outlives the session: `%ProgramData%\WRAP\retention\<sid>\<job_id>.stdout`, `<job_id>.stderr` and `<job_id>.idx` (`<data_dir>\retention`, 16.14).

- **Content.** `.stdout`/`.stderr` hold the raw bytes of each channel exactly as the child wrote them, appended as they arrive and capped at `max_output_bytes` per channel (bytes beyond the cap are hashed and counted, 11.6, but not stored). `.idx` is the event index — channel, per-channel `seq`, offset and length of every `output` event emitted — so that a replay carries the same `seq` numbers and the same event boundaries as the original delivery (11.2); its record format is implementation-defined, the faithfulness of the replay is not. The ring buffer of 11.4 is the in-memory window from which a *running* job's events are replayed; a *completed* job replays from these files.
- **ACL.** Identical to `ledger` (16.13 step 2): `Administrators`, `SYSTEM` and the service identity only — no `Users`, no `WrapRunner`, no run-as identity. Captured output can contain secrets, so an agent's children must not be able to read any job's capture, their own included, through the file system.
- **Survives a restart.** Neither the shutdown sequence (16.10) nor crash recovery (16.11) touches the files. After the reconciliation of 10.7 a `completed` job's capture remains replayable until `completed_at + output_retention_ms` (10.2), exactly as if the host had not restarted; a job that was `running` at the crash keeps whatever had been captured and is replayable the same way, and its reconciled exit object's `stdout_sha256`/`stderr_sha256` and byte counts are recomputed over the retained files (the incremental hash state of 11.6 did not survive), so for such a job they describe the retained prefix and `truncated` is `true` when a channel's retained length equals its cap. A retry after a restart therefore replays output, and reports `output_evicted:true` only when retention has genuinely lapsed or been evicted (test 4).
- **Eviction and GC.** A capture is deleted when `output_retention_ms` has elapsed since `completed_at` (checked by the ledger sweep of 10.6), when the session's `retention_bytes` cap evicts it early (12.7, immediately), and in any case when its ledger entry expires (10.6). An empty `<sid>` directory is removed. The store is never traversed on behalf of agent-controlled content and contains no reparse points, so the rules of 12.5 do not apply to it; the host nevertheless opens its files with `FILE_FLAG_OPEN_REPARSE_POINT` and refuses to follow one.
- **Capacity.** The store is bounded by `retention_bytes` per session across live and recently closed sessions, with `output_retention_ms` as the horizon; operators size the `%ProgramData%` volume accordingly (18).

---

## 12. Isolation and resource limits

### 12.1 Session Job Object

At session creation the host calls `CreateJobObjectW(NULL, NULL)` (unnamed; the handle is the only reference, non-inheritable, and `wrapd` is the sole owner — the preconditions that make `KILL_ON_JOB_CLOSE` actually reap). It then configures:

`SetInformationJobObject(JobObjectExtendedLimitInformation, JOBOBJECT_EXTENDED_LIMIT_INFORMATION)` with `BasicLimitInformation.LimitFlags`:

| Flag | Value from | Default |
|---|---|---|
| `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` | always | on |
| `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION` | always | on (suppresses WER dialogs in session 0) |
| `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (`ActiveProcessLimit`) | `limits.max_processes` | 64 |
| `JOB_OBJECT_LIMIT_PROCESS_MEMORY` (`ProcessMemoryLimit`) | `limits.process_memory_bytes` | 536 870 912 (512 MiB) |
| `JOB_OBJECT_LIMIT_JOB_MEMORY` (`JobMemoryLimit`) | `limits.job_memory_bytes` | 2 147 483 648 (2 GiB) |
| `JOB_OBJECT_LIMIT_PROCESS_TIME` (`PerProcessUserTimeLimit`) | `limits.process_cpu_time_ms` | 3 600 000 (1 h user CPU) |
| `JOB_OBJECT_LIMIT_JOB_TIME` (`PerJobUserTimeLimit`) | `limits.job_cpu_time_ms` | 28 800 000 (8 h user CPU) |

`JOB_OBJECT_LIMIT_BREAKAWAY_OK` and `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK` are **never** set, so no child can escape the job. (A few installers that rely on breakaway will fail; this is a documented incompatibility, not a silent escape.)

`SetInformationJobObject(JobObjectCpuRateControlInformation, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION)` with `ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP` and `CpuRate = cpu_percent * 100`. `cpu_percent` (default 50) is a share of the **whole system's** CPU across **all** logical processors, in hundredths of a percent; the default 50 therefore sets `CpuRate = 5000`. It is not a share of one core.

`SetInformationJobObject(JobObjectEndOfJobTimeInformation)` with `EndOfJobTimeAction = JOB_OBJECT_POST_AT_END_OF_JOB`. Without this the kernel's default (`JOB_OBJECT_TERMINATE_AT_END_OF_JOB`) silently terminates every process in the session job with exit code `ERROR_NOT_ENOUGH_QUOTA` (1816) and posts **no** message, so the "job time limit fires" trigger of 8.6 could never be observed.

**Completion port and exit reasons.** One I/O completion port per host is associated (`JobObjectAssociateCompletionPortInformation`) with the session job (`CompletionKey` = the session) **and** with every execute job (`CompletionKey` = that `job_id`) before the first process is created in it. Messages for a nested job are delivered to the ports of the whole parent chain with each job's own key, so a message received under an execute key identifies the execute. Delivery of these messages is best-effort by design (only `JobObjectNotificationLimitInformation` messages are guaranteed), so every mapping below has a fallback that does not depend on the message:

| Message (key) | Host action | `exit.reason` |
|---|---|---|
| `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` (execute key) | The execute's tree has fully exited; the host also waits for EOF on both pipes before building the exit object. | as determined below, else `exited` |
| `JOB_OBJECT_MSG_END_OF_JOB_TIME` (session key) | The session's `PerJobUserTimeLimit` is exhausted and, because of `POST_AT_END_OF_JOB`, nothing has been terminated yet: the host runs the close sequence of 8.6; every running job of the session is terminated there. | `limit_cpu_time` |
| `JOB_OBJECT_MSG_END_OF_PROCESS_TIME` (`lpOverlapped` = pid) | The kernel has already terminated that process; the host maps the pid to its execute job. | `limit_cpu_time` for that execute |
| `JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT` / `JOB_OBJECT_MSG_JOB_MEMORY_LIMIT` (`lpOverlapped` = pid) | **Advisory**: a commit failed, the process was **not** terminated and may continue or exit 0 later. The host maps the pid to its execute job (`IsProcessInJob` against each execute handle) and calls `TerminateJobObject(execute, 0xC000013A)`; the termination is what makes the reason true. | `limit_memory` |
| `JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT` (execute key; `lpOverlapped` is NULL) | The kernel refused a new child of that execute (the association failed and the new process was terminated; the execute itself keeps running). The execute's exit, when it comes, carries the reason. The same message under the session key carries no pid and is audit-only. | `limit_process_count` |
| (no message) root process exit code `ERROR_NOT_ENOUGH_QUOTA` (1816) | Fallback for a lost end-of-job-time message. | `limit_cpu_time` |
| (no message) `wrapd` wall-clock timer | 12.4 | `timed_out` |

The host closes each child process handle as soon as its exit code has been read, because `ActiveProcessLimit` counts a terminated process until all handles to it are closed.

### 12.2 Per-execute nested job

Each `execute` gets its own Job Object. It carries `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` = `limits.max_processes` (equal to the session job's value, so it never tightens the session cap; its only purpose is that an `ACTIVE_PROCESS_LIMIT` message arrives under the execute's completion key, 12.1) and the completion-port association with its `job_id` as key. Every other limit lives on the session job only. The child is a member of both the execute job and the session job. Tree termination (timeout, `kill_process` by `job_id`) is `TerminateJobObject` on the execute job; the session and its other jobs are untouched.

### 12.3 Process creation sequence

The child must be in both jobs before it runs any instruction. Preferred path (Windows 10 1607+ / Server 2016+): `STARTUPINFOEX` with `PROC_THREAD_ATTRIBUTE_JOB_LIST` = `[session_job, execute_job]` — **parent first; the order is significant**. The list is applied in order, and a process already in one job that is added to another makes the second job a child of the first, so listing the execute job first would nest the *session* job under the first execute (its timeout or cancel would then terminate the whole session, and a second `execute` would fail because the session job cannot take a second parent). `CreateProcessW` with `EXTENDED_STARTUPINFO_PRESENT`. Fallback (older hosts, or when the job list attribute fails): `CREATE_SUSPENDED`, then `AssignProcessToJobObject` for the session job and then the execute job (the same order), then `ResumeThread`; a child that is suspended cannot spawn grandchildren before assignment, which is why assignment precedes `ResumeThread`. The startup self-test (16.5) creates a probe process with the job list, verifies `IsProcessInJob` is true for both handles, and verifies that `TerminateJobObject` on the probe's execute job leaves a second probe in the session job alive. If `wrapd` is itself already inside a job that forbids nesting, `execute` fails with `internal` and the condition is logged once at startup.

### 12.4 CPU and wall-clock timeouts

`CpuRate` throttles; the CPU-time limits (`PROCESS_TIME`/`JOB_TIME`) stop a process that spins. The per-execute **wall-clock** timeout (`execute.timeout_ms`) is enforced by `wrapd` with a tokio timer independent of the job limits: on expiry it calls `TerminateJobObject` on the execute job and reports `reason:"timed_out"`.

### 12.5 Scratch directory

Each session has `%ProgramData%\WRAP\sessions\<sid>\scratch` (and `\tmp` inside it for `TEMP`/`TMP`). It is created at session open and deleted at session close.

**ACL at creation** (protected: no inheritance from `%ProgramData%\WRAP\sessions`; owner = the service SID): ACEs, all `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE`, for the service SID (`FULL`), `SYSTEM` (`FULL`) and the **logon SID** (`S-1-5-5-X-Y`, `FULL`) of the session's runner logon session (16.3: one S4U logon per session, so the logon SID is the per-session identity; the `WrapRunner` user SID itself is **not** granted, which is what keeps one session's children out of another session's scratch). On the first `execute` of each further run-as identity in the session (`user:<name>`), the host adds an inheritable `FULL` ACE for that identity's logon SID before spawning; ACEs are never removed until session close. `run_as:"service"` needs no ACE. Under the `virtual` profile the `restricted` token shares the service's logon session, so its logon SID is the one granted; the restricting SIDs of that token (16.3) include it, which is why a restricted child can use scratch at all. Because every ACE is inheritable, files a child creates are deletable by the service at close.

**Host-initiated traversal** (the quota walk of 12.6, deletion at close, orphan GC at start, 16.11) runs over a tree the agent's children can write, and a child can plant a directory junction or symbolic link inside it. Therefore every such traversal MUST: run under impersonation of the session file identity (13.4), never the service token; open each entry **relative to a directory handle** taken at session creation (`NtOpenFile`/`CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS` on the parent handle, never by re-resolving the full path); treat a reparse point as a leaf — delete it as an entry, count it as zero bytes, and **never descend into it**; and, before deleting or sizing anything, verify with `GetFinalPathNameByHandleW` that the entry's final path is under the scratch root, aborting the whole traversal otherwise. An abort writes a `scratch_tamper` audit record (15.5) and an Event Log alert (1701), closes the session if it is still open, and leaves the directory for the operator. A junction pointing at `%ProgramData%\WRAP\ledger`, `audit`, `pki` or another session's scratch is thereby deleted as a junction, not followed.

### 12.6 Disk quota

The shipped default is **advisory**. The host meters bytes written through `write_file` (including in-flight temporary files, 9.6) and walks the scratch directory every 5 000 ms under the traversal rules of 12.5 (reparse points are never followed); a `write_file` chunk that would push the metered total past `scratch_quota_bytes` (default 1 073 741 824, 1 GiB) is refused with `quota_exceeded`. A child writing directly to the scratch directory can overshoot between walks — this is stated plainly and reported to the agent as `scratch_quota_enforced:"advisory"` in `hello`. Hard mode (policy opt-in, `scratch_quota_mode = "hard"`) mounts a per-session fixed-size VHDX at the scratch path so the filesystem enforces the cap; `hello` then reports `"hard"`. Mounting needs `SeManageVolumePrivilege`, which the host retains only when hard mode is configured (16.2.1). A hard-quota rule on a host that cannot mount a VHDX makes `hello` fail with `policy_denied` for that principal. The shipped default is advisory.

### 12.7 Session and host caps

| Cap | Default | Checked |
|---|---|---|
| `max_inflight` | 8 / session | On each request admission (`busy`). |
| `max_processes` | 64 / session | Job Object `ACTIVE_PROCESS`; `execute` admission also rejects at the limit (`limit_exceeded`). |
| `max_running_jobs` | 16 / session | At `execute` admission (`limit_exceeded`, retryable): the number of jobs whose exit has not yet been produced. Bounds ring buffers and pipes per session (a running job stops counting against `max_inflight` once its accept `res` is sent, so `max_inflight` alone bounds nothing here). |
| `retention_bytes` | 268 435 456 / session | Continuously: when the session's retained captures (11.4, 11.7) would exceed it, the oldest completed job's capture is evicted early (`output_evicted:true` on replay). |
| `max_sessions` | 4 / principal | At `hello`, before Job Object creation (`limit_exceeded`). |
| `max_total_sessions` | 64 / host | At `hello`, before Job Object creation (`limit_exceeded`). |

### 12.8 Pre-authentication limits

Before a connection is authenticated it can consume only bounded resources:

| Limit | Value |
|---|---|
| TLS handshake timeout | 10 000 ms |
| `hello` deadline after handshake | 5 000 ms |
| Per-source-IP concurrent pre-auth connections (listen mode) | 16 |
| Bytes read before `hello` completes | one frame (≤ `max_header` + `max_payload`) |
| Enrollment connection (5.10) | the same deadlines and cap; one request frame, one response, then `close_notify` |

A handshake or `hello` that breaches these is dropped and audited (`auth_fail`); the Event Log entry for repeated failures from one source is rate-limited to avoid log flooding. An enrollment connection (5.10) never leaves the pre-authentication state: the `hello` deadline is its first-frame deadline, it is counted against the per-source-IP cap for its whole life, and anything but one `enroll` / `enroll_poll` request closes it (`auth_fail` reason `enroll_only`). The `enroll` records an enrollment connection can cause are bounded the same way: a new request is capped by `enroll.max_pending`, a replacement by the replace cooldown per key (5.10), and a refused request (`limit_exceeded`, `bad_request`) writes none. `auth_fail` records are **not** fsync'd individually (15.2): they are batched and flushed within 1 s, and failures from one source address within one minute are coalesced into a single record carrying `count` and the distinct `reasons`, so an unauthenticated sender cannot drive one `fsync` per TCP connect.

---

## 13. Authorization policy

### 13.1 File and format

Policy is a single TOML file at `%ProgramData%\WRAP\policy.toml`. Its ACL grants write only to Administrators and SYSTEM and read only to those and the service identity — no `Users`/`Everyone` ACE (16.13 step 2), since the file names other principals' rules, pins and user accounts. TOML is chosen because it has comments (JSON does not) and a maintained Rust parser (`serde_yaml` is unmaintained). The file is hot-reloaded on change (a directory watcher); the SHA-256 of its bytes is the `policy_digest` reported in `hello` and recorded in every `session_open` audit record.

### 13.2 Complete example

```toml
# WRAP policy. First matching [[rule]] by principal glob wins. Default-deny:
# a principal matching no rule is refused at hello with policy_denied.

[defaults]
# Applied to any field a matched rule omits.
cpu_percent            = 50
process_memory_bytes   = 536870912      # 512 MiB
job_memory_bytes       = 2147483648     # 2 GiB
max_processes          = 64
process_cpu_time_ms    = 3600000        # 1 h user CPU per process
job_cpu_time_ms        = 28800000       # 8 h user CPU per job
exec_timeout_default_ms = 600000        # 10 min
exec_timeout_max_ms    = 14400000       # 4 h
session_max_ms         = 86400000       # 24 h
scratch_quota_bytes    = 1073741824     # 1 GiB
scratch_quota_mode     = "advisory"     # "advisory" | "hard"
max_output_bytes       = 10485760       # 10 MiB retained per channel
retention_bytes        = 268435456      # 256 MiB of retained captures per session
max_inflight           = 8
max_running_jobs       = 16
max_sessions           = 4
env_allow              = ["WRAP_*"]
# env_allow_dangerous = []              # literal names from the protected set of 13.6 (PATH, COMSPEC, ...)

[[rule]]
principal        = "wrap://agent/ci-*"           # glob on the SAN URI
pin              = []                             # optional set of cert fingerprints (64 hex); [] = no pin
allowed_verbs    = ["hello","execute","stream_output","write_stdin",
                    "read_file","write_file","list_processes","kill_process","heartbeat","goodbye"]
# An allowlisted shell or interpreter (cmd.exe, powershell.exe, python.exe) grants unrestricted
# execution to the principal; list one only when that is intended. Likewise, a glob such as GIT_*
# or PATH-style names in env_allow lets a request redirect an allowlisted program to arbitrary
# helpers (GIT_SSH, GIT_EXEC_PATH, GIT_CONFIG_*); name the variables you need individually.
exec_allowlist   = ['C:\Windows\System32\cmd.exe',
                    'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
                    'C:\Program Files\Git\cmd\git.exe',
                    'C:\ci\tools\*.exe']          # absolute paths or globs; * and ? never cross a separator
read_roots       = ['C:\ci']
write_roots      = ['C:\ci\out']                  # C:\ci\tools must not be under a write root (13.5)
env_allow        = ["WRAP_*","CI","CI_*","GIT_TRACE","GIT_TERMINAL_PROMPT"]
run_as_allowed   = ["runner","restricted"]
default_run_as   = "runner"
elevation_allowed = false
process_scope_all = false
kill_outside_session = false
cmdline_in_list  = false

  [rule.limits]                                   # per-rule overrides of [defaults]
  cpu_percent      = 40
  max_sessions     = 2
  scratch_quota_bytes = 2147483648

  [rule.audit]
  redact_patterns  = ['(?i)(password|secret|token|pat)=\S+', '(?i)bearer\s+\S+']
  capture_output   = false                        # true = also store output bytes in audit (off by default)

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
```

### 13.3 Fields

| Field | Type | Default | Meaning |
|---|---|---|---|
| `principal` | string | — (required) | Glob on the agent SAN URI (`*` any run of non-`/`, `?` one char). First matching rule in file order wins. |
| `pin` | array<64 hex> | `[]` | If non-empty, the agent's `fp` must be in the set, else `auth_failed`. |
| `allowed_verbs` | array<string> | `[]` | Verbs the principal may use. A verb outside the set → `policy_denied`. `hello` and `goodbye` SHOULD always be included. |
| `exec_allowlist` | array<string> | `[]` | Absolute paths or globs. A program must canonicalise to a path matching an entry (13.5). Empty = `execute` denied. |
| `read_roots` | array<string> | `[]` | Absolute directory prefixes `read_file` and `cwd` may resolve under. |
| `write_roots` | array<string> | `[]` | Absolute directory prefixes `write_file` targets and `cwd` may resolve under. |
| `env_allow` | array<string> | `["WRAP_*"]` | Globs on environment variable names (case-insensitive) a request may set. A glob never matches a name in the protected set of 13.6. |
| `env_allow_dangerous` | array<string> | `[]` | Literal (non-glob) names from the protected set of 13.6 that a request may nevertheless set, e.g. `["PATH"]`. Each listed name is reported in the `policy_load` record's `warnings`. |
| `run_as_allowed` | array<string> | `["runner"]` (system) / `["restricted"]` (virtual) | Permitted `run_as` values; `user:<name>` entries name specific users. `service` is dropped from the effective set (with a `policy_load` warning and Event Log 1302) unless `wrapd.toml` sets `service.allow_service_run_as = true` (16.14), because a `service` child (and a `user:<name>` child whose user is an administrator) can read `host.key`, the ledger and the audit files (16.2). |
| `default_run_as` | string | first of `run_as_allowed` | Used when `execute` omits `run_as`. |
| `elevation_allowed` | bool | `false` | Permits `execute.elevated:true`. |
| `process_scope_all` | bool | `false` | Permits `list_processes scope:"all"`. |
| `kill_outside_session` | bool | `false` | Permits `kill_process` of a pid outside the session job (guard still required). |
| `cmdline_in_list` | bool | `false` | Permits `list_processes include_cmdline:true`. |
| `limits` | table | `[defaults]` | Per-rule overrides of the limit fields (`cpu_percent`, `process_memory_bytes`, `job_memory_bytes`, `max_processes`, `max_running_jobs`, `process_cpu_time_ms`, `job_cpu_time_ms`, `exec_timeout_default_ms`, `exec_timeout_max_ms`, `session_max_ms`, `scratch_quota_bytes`, `scratch_quota_mode`, `max_output_bytes`, `retention_bytes`, `max_inflight`, `max_sessions`). Values above a host maximum are clamped and the clamp is logged. |
| `audit.redact_patterns` | array<regex> | `[]` | Regexes; any argv token or `raw_cmdline` substring that matches is replaced in the audit record by `[redacted:sha256:<hex>]` (15.5). |
| `audit.capture_output` | bool | `false` | When `true`, output bytes are additionally written to the audit capture directory and the `result` record names the files (15.9); every rule that turns it on is named in the `policy_load` record's `warnings` (Event Log 1302). Off by default so the audit is not a secret store. |

The effective `run_as_allowed`/`elevation_allowed` reported in `hello.policy` are intersected with what the service profile can provide (16.2): e.g. under `virtual`, `user:<name>`, `elevated` and `runner` are removed. A request for something the rule allows but the profile removed is answered `elevation_unavailable` (the host cannot mint that token), unlike one the rule never allowed, which is `policy_denied`.

### 13.4 Path canonicalisation (step by step)

Applied to every agent-supplied path (`read_file.path`, `write_file.path` parent, `execute.cwd`, `execute.program` when absolute) before authorization.

**Which token.** The **session file identity** is fixed per session: the session's runner logon token under the `system` profile, the `restricted` token under `virtual`. It is never `service`, `user:<name>` or an elevated token. Every step below for `read_file` and `write_file` — the authorization open, temporary-file I/O, `GetFinalPathNameByHandleW`, the rename or append write, `FlushFileBuffers` — runs under impersonation of that identity on one OS thread (16.4). For `execute.program` and `execute.cwd` the open runs under impersonation of the execute's run-as token, so the OS gate matches the identity the child will run as. The scratch ACL of 12.5 grants the file identity's logon SID.

1. Reject at once if the string is not an absolute drive-letter path (`^[A-Za-z]:\\`): a relative path, a UNC path (`\\server\share`), a device path (`\\.\`, `\\?\`), or a path containing an alternate-data-stream marker (`:` after the drive letter) → `path_denied`. Then, **before opening anything**, normalise the string lexically (collapse `.`/`..` and separators) and check it is syntactically under at least one applicable root or the scratch dir; if it is not, answer `path_denied` without opening. This keeps `not_found` versus `path_denied` from acting as an existence oracle for paths outside the roots: `not_found` is only ever returned for a path whose canonical parent lies under a root.
2. Open a handle to the path (for `write_file`, to the parent directory) with `CreateFileW`, `FILE_FLAG_BACKUP_SEMANTICS`, `FILE_SHARE_READ | FILE_SHARE_WRITE`, `OPEN_EXISTING`, under impersonation of the token named above. Open failure maps to `not_found` (2/3) or `path_denied` (5); any other error is `internal`.
3. Call `GetFinalPathNameByHandleW(h, VOLUME_NAME_DOS)` to obtain the canonical final path. This resolves `..`, 8.3 short names, symbolic links, junctions and mount points to their real target, and returns a `\\?\` form; strip the `\\?\` prefix for comparison. If `GetFinalPathNameByHandleW` fails, or `GetFileType(h)` is not `FILE_TYPE_DISK` (a device such as `NUL` or `COM1` was opened), the request fails with `path_denied`.
4. Reject if the canonical path is a UNC path (`\\?\UNC\...`) or names a volume other than a fixed local volume, unless policy roots explicitly include it (they are drive-letter paths, so by default they do not) → `path_denied`.
5. Compare the canonical path case-insensitively against each canonicalised root (roots are canonicalised the same way at policy load). A path P is under root R iff `P == R` or `P` starts with `R` followed by a path separator. The separator-boundary check prevents `C:\ci-secret` from matching root `C:\ci`.
6. For `write_file`, validate the final component: a plain file name — no separator, not `.`/`..`, no `:`, not ending in a dot or a space (Win32 strips those and the file would land under a different name), and not a reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, `CONIN$`, `CONOUT$`) with or without an extension, compared case-insensitively → `bad_request`. For `append` and `create_new`, an existing target is opened with `FILE_FLAG_OPEN_REPARSE_POINT` and rejected with `path_denied` if it is a reparse point (a file symlink must never be followed by the append write or the claim).
7. The operation uses **the canonical final path from step 3** (already in `\\?\` form), never the request string, plus, for `write_file`, the validated final component; normalisation differences between the two (trailing dots, forward slashes) therefore cannot make the operated target differ from the checked one. The `\\?\` prefix is applied to every file API call; `lpCommandLine` carries the plain canonical path (without the prefix) as `argv[0]`, because the child sees that string as its own path and some programs mis-parse the prefix. For the same reason `lpApplicationName` (the child's own image path, from which .NET Framework derives its configuration file and fails to start from a prefixed one) and `lpCurrentDirectory` (the child's own current directory; `cmd.exe` refuses a prefixed one as a UNC path) are the plain canonical path whenever Win32 normalisation leaves it unchanged and it is short enough (at most 259 characters for the image, 258 for the directory; no component ending in `.` or a space, none that is a DOS device name), and the prefixed form otherwise, so the child always gets exactly the file and directory that were checked. The prefix is added only now because it disables normalisation. Long paths need both the `longPathAware` manifest and `LongPathsEnabled` (16.8).

Because comparison is on the final path returned by the OS, junctions, symlinks, 8.3 names and `..` cannot escape the roots: whatever the string, the kernel resolves it to a real path and that is what is checked.

### 13.5 Program resolution

- Absolute `program`: canonicalised as in 13.4 (open with `GENERIC_READ | GENERIC_EXECUTE` under the run-as token), then required to match an `exec_allowlist` entry. A glob entry matches by case-insensitive glob against the canonical path. In `exec_allowlist` globs `*` and `?` **never match a path separator**, and there is no recursive glob (`**`): `C:\ci\tools\*.exe` matches `C:\ci\tools\build.exe` and not `C:\ci\tools\sub\x.exe`.
- Bare `program` (no separator): the host collects `exec_allowlist` entries that are literal paths (not globs) whose final component equals the bare name case-insensitively. Exactly one match is required (zero → `policy_denied`; more than one → `bad_request`); that literal path is the program. There is no `PATH` search, ever.
- The resolved canonical path is passed as `lpApplicationName` to `CreateProcessW`, so the command line cannot redirect execution to another image. `CreateProcessAsUserW` itself runs after `RevertToSelf` (16.4); the OS gate on the image is the preceding impersonated open, which MUST be of the same canonical path that is passed as `lpApplicationName`.
- **Load-time checks.** At policy load the host refuses a rule (`policy_load` `ok:false` for that file) whose allowlist entry, or whose glob's base directory, lies under any of that rule's `write_roots` or under the scratch root: an agent that can write the image, or plant a DLL beside it, controls what runs. It warns (`policy_load` `warnings`, Event Log 1302) when an allowlisted directory is writable by any run-as identity of the rule, and when the allowlist names a shell or interpreter (`cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`, `cscript.exe`, `python*.exe`, `node.exe`, `msiexec.exe`, `rundll32.exe`, `regsvr32.exe`, `mshta.exe`), because such an entry grants unrestricted execution.

### 13.6 Environment filtering

Each name in `execute.env` must match an `env_allow` glob (case-insensitive); a name that does not → `policy_denied`. Names are also rejected if they contain `=` or NUL (`bad_request`). Values are passed verbatim (NUL forbidden). The host always provides `WRAP_SID`, `WRAP_JOB_ID`, `WRAP_SCRATCH` and `TEMP`/`TMP` regardless of `env_allow`.

**Protected names.** The fixed set `{PATH, PATHEXT, COMSPEC, SystemRoot, windir, PSModulePath, TEMP, TMP, USERPROFILE, APPDATA, LOCALAPPDATA, ProgramData, WRAP_SID, WRAP_JOB_ID, WRAP_SCRATCH}` (case-insensitive) is **never overridable through a glob**, whatever `env_allow` says: allowlisted programs use these to find helpers, interpreters and their own configuration, so a request that could set them would make the exec allowlist decorative (and the default `WRAP_*` glob would otherwise let a request forge the host-set `WRAP_*` values). A rule may list one of them **literally** in `env_allow_dangerous` (13.3) to permit it; a request naming a protected variable that is not so listed → `policy_denied`.

### 13.7 run_as and elevation gating

`execute.run_as` must be in the effective `run_as_allowed`. `execute.elevated:true` requires `elevation_allowed` and a `user:<name>` run-as, and is available only under the `system` profile (otherwise `elevation_unavailable`). The mechanics are in section 16.3 and 16.7.

### 13.8 Hot reload and failure modes

- On a change the host parses the new file. On success it swaps it in atomically (an `ArcSwap`) and records `policy_load` (with the new `policy_digest`) in the audit log and Event Log. **After a successful reload the host re-matches every live session**: if the session's principal no longer matches any rule, or the canonical content of the rule it now matches differs from the rule it was admitted under (any change — a verb removed, a root narrowed, a run-as dropped, a pin added, a limit changed), the session is closed with `evt goodbye` reason `policy` (8.6); otherwise it continues unchanged. Operators narrowing policy in response to an incident therefore get an immediate effect, and the `policy_digest` in every `request` record is the digest of the file the session's rule actually came from, which is the file in force for that session.
- On a parse error the host keeps the last-known-good policy, writes `policy_load` with `ok:false` and an Event Log alert (1301), and continues.
- If no valid policy has ever loaded (first start with a broken or missing file), the host authenticates agents normally but answers every `hello` with `policy_denied` (no rule), and writes an Event Log alert. It never falls back to allow.
- An optional detached signature over the policy file, verified before activation, is a documented future extension (not required in v1).

### 13.9 Policy digest

`policy_digest` = lowercase hex SHA-256 of the exact bytes of `policy.toml`. It appears in the `hello` response, in `session_open` audit records, and in `policy_load` records. An auditor correlates a command to the exact policy in force by matching digests.

---

## 14. Relay protocol

### 14.1 Outer TLS

In relay mode both the host and the agent dial `wrap-relay` (default `:9728`) and establish an **outer** mutually authenticated TLS session with it. The relay presents its relay certificate (Relays-CA, SAN `wrap://relay/<name>`); the host presents its host certificate (which carries clientAuth EKU for exactly this reason, 5.2), the agent its agent certificate. The relay's client verifier trusts Hosts-CA and Agents-CA. Host and agent verify the relay with the recipe of 5.6 using Relays-CA/Root as the trust chain, the configured relay URI as the expected URI, and the relay pin set.

The relay control and data planes use the same 12-byte framing as the inner protocol (section 6), with `op` values from the relay message set and **no `sid`** (the relay has no sessions). Relay frames carry `v`, `kind`, `id`, `op`, `seq`, `ts`, `pay`, `body`, and `ok`/`err` on responses.

### 14.2 Connections

Each party keeps one **control** connection to the relay and opens one **data** connection per pairing. The host's control connection is long-lived (it registers and awaits `relay_open` requests). The agent's control connection carries one `relay_connect` and its response. Data connections carry a single `relay_data` handshake and then nothing but spliced inner-TLS bytes.

### 14.3 Message set

| `op` | Dir | Body (request) | Body (response) |
|---|---|---|---|
| `relay_register` | host→relay (control) | `{host_id, ttl_ms}` | `{relay_id, expires_ms}` |
| `relay_open` | relay→host (control) | `{pairing_id, agent_uri, expires_ms}` | `{}` |
| `relay_connect` | agent→relay (control) | `{host_id}` | `{pairing_id, expires_ms}` |
| `relay_data` | host→relay and agent→relay (data) | `{pairing_id, role}` | `{paired}` |
| `relay_seal` | host→relay (control) | `{seq, cumulative_hash}` | `{signature, relay_fp, relay_ts, relay_audit_seq}` |
| `heartbeat` | either (control) | `{}` | `{ts, uptime_ms, inflight, session_deadline_ms}` — from the relay, `session_deadline_ms` is the ms until the registration expires (9.9) and `inflight` lists the requests outstanding on that control connection (schema `relay_req_heartbeat` / `relay_res_heartbeat`, no `sid`) |
| `goodbye` | host→relay / agent→relay (control), request | `{reason}` | `{}` (schema `relay_req_goodbye` / `relay_res_goodbye`, no `sid`) |
| `goodbye` | relay→host / relay→agent (control), **event** | `evt`, body `{reason: "superseded" \| "shutting_down", grace_ms: 0}`, no `id`, no `sid` (schema `relay_evt_goodbye`) | — |

Field notes:

- `host_id`, `agent_uri`: WRAP URIs. **Class binding:** `relay_register` is accepted only from a certificate chaining to Hosts-CA whose SAN URI matches `^wrap://host/` and equals `host_id`; `relay_connect` only from a certificate chaining to Agents-CA, and its `host_id` must match `^wrap://host/`. Anything else → `auth_failed`, connection closed. An agent can therefore never register itself as a host and have another agent `relay_connect` to it (an agent-to-agent byte tunnel is a stated non-goal, 1.3). The schema patterns enforce the class prefixes.
- `ttl_ms`: requested registration lifetime, clamped to `[10000, 120000]`; the relay drops a registration `60000` ms after the last frame on its control connection regardless (14.5).
- `pairing_id`: 32 hex, relay-minted.
- `role`: `"host"` or `"agent"`. A pairing records the host principal and the agent principal; `relay_data` with `role:"host"` is accepted only from the registered host principal and `role:"agent"` only from the agent principal that issued the `relay_connect` (else `auth_failed`, connection closed), so a third party that learns a `pairing_id` cannot occupy a role.
- `paired`: `true` once both data connections have arrived (the relay sends the response only then; before that the first arriver waits).
- `relay_ts`, `relay_audit_seq`: the relay's clock (Unix ms) and the `seq` of the relay's own `countersign` audit record for this signature (14.7).

### 14.4 Pairing sequence

```
host: connect, outer mTLS
host → relay   relay_register {host_id:"wrap://host/build-07", ttl_ms:60000}
relay → host   res {relay_id:"...", expires_ms:...}
host keeps the control connection, sending heartbeat every 20 s

agent: connect, outer mTLS
agent → relay  relay_connect {host_id:"wrap://host/build-07"}
relay: host registered? agent→host allowed by the pairing ACL? -> mint pairing_id
relay → host   relay_open {pairing_id, agent_uri:"wrap://agent/ci-07", expires_ms}
host → relay   res {}
relay → agent  res {pairing_id, expires_ms}            (pairing now PENDING, 30 s)

host: open a NEW data connection, outer mTLS
host → relay   relay_data {pairing_id, role:"host"}
agent: open a NEW data connection, outer mTLS
agent → relay  relay_data {pairing_id, role:"agent"}
relay: both present -> res {paired:true} to each, then copy_bidirectional; stops parsing

[inner WRAP mTLS runs end to end over the splice: agent=client, host=server]
agent ↔ host   hello ... (the relay sees only ciphertext)
```

The agent MUST open a **new** connection for `relay_data`; it never reuses the `relay_connect` control connection for data (one rule, no exceptions). The host likewise opens a fresh data connection per `relay_open`.

### 14.5 State machine

```
   (host control)                         (per pairing)
   DISCONNECTED --register--> REGISTERED     PENDING --both relay_data--> PAIRED --either side closes--> CLOSED
        ^                      |  ^             |  ^                          |
        |  60 s no frame       |  | duplicate   | 30 s, only one side        | inner session ends
        +----------------------+  | register:   | arrived: EXPIRED           |
                                  | newest wins, +----------------------------+
                                  | old control gets goodbye superseded
```

- **Duplicate register** for the same `host_id`: newest wins; the older control connection receives `evt goodbye` (14.3) reason `superseded` and is closed (audited with both peer addresses, relay `register` record with `superseded_conn_id`). A host that is superseded at the relay MUST back off to the full 30 000 ms backoff cap before re-registering and writes an Event Log alert (1801): a stolen host key hijacking the registration must not turn the legitimate host into a re-register loop. The relay rate-limits `relay_register` to 6 per 60 000 ms per `host_id` (`limit_exceeded`) and writes an alert on every supersession.
- **Pairing expiry:** a `PENDING` pairing whose two data connections have not both arrived within `pairing_ttl_ms` (30 000) is discarded; a late `relay_data` for it gets `not_found` and the connection is closed. The waiting side's pending response becomes `timeout`. An expired pairing still counts against the agent's `relay_connect` rate and pending-pairing caps (14.6).
- **Data before open / unknown pairing_id:** a `relay_data` whose `pairing_id` the relay does not hold → `not_found`, connection closed.
- **Role conflict:** two `relay_data` for the same pairing with the same `role`, or a `role` other than `host`/`agent` → `bad_request`, connection closed. A `relay_data` from a principal other than the one recorded for that role → `auth_failed`, connection closed (14.3).
- Once `PAIRED`, the relay copies bytes and parses nothing further; it tears the pairing down when either socket closes or on `relay-level` idle (no bytes for `relay_idle_ms`, default 1 800 000).

### 14.6 Pairing ACL and abuse limits

The relay consults an advisory ACL mapping agent URI globs to host URI globs (default: allow any authenticated agent to reach any registered host). It is defence in depth; the security boundary is the inner mTLS and the agent's SAN URI check, not this ACL. A denied pairing → `policy_denied` on `relay_connect`.

**ACL format.** TOML at the path given by `relay.pairing_acl` in `wrap-relay.toml` (16.14; absent = allow all). Globs use the syntax of 13.3 (`*` any run of non-`/`, `?` one character); rules are evaluated in file order and the **first match wins**; a `relay_connect` that matches no rule is allowed unless `default = "deny"` is set. The file is hot-reloaded like the host policy (parse error → last-known-good + Event Log alert).

```toml
default = "deny"                       # "allow" (default when omitted) | "deny"

[[pair]]
agent = "wrap://agent/ci-*"
host  = "wrap://host/build-*"          # allow = true is the default

[[pair]]
agent = "wrap://agent/deploy-01"
host  = "wrap://host/prod-*"
allow = false                          # an explicit deny that stops evaluation
```

| Limit | Value |
|---|---|
| `relay_connect` per agent principal | 10 per 60 000 ms (`limit_exceeded`); an expired pairing counts |
| `relay_register` per `host_id` | 6 per 60 000 ms (`limit_exceeded`) |
| Pending pairings per host | 16 (`limit_exceeded`) |
| Pending pairings per agent principal | 4 (`limit_exceeded`) — so one agent cannot fill a host's 16 and deny every other agent of that host |
| Spliced sessions per host | 64 |
| Connections per relay process | 4096 |
| Outer handshake timeout | 10 000 ms |
| First-frame deadline after handshake | 5 000 ms |

### 14.7 Audit and countersignature

The relay keeps its own append-only JSONL audit at `<relay data dir>/audit/relay-YYYYMMDD.jsonl`, hash-chained exactly like the host's (15.3, 15.4: `ts`, `seq`, `prev`, `hash`, `type`, plus `relay_uri` in place of `host_uri`), recording the record types below. Metadata leakage (who paired with whom, when, how much) is acknowledged and not mitigated in v1.

| `type` | When | Fields beyond the common ones |
|---|---|---|
| `register` | `relay_register` accepted | `host_id`, `host_fp`, `conn_id` (relay-assigned), `peer {ip, port}`, `ttl_ms`, `superseded_conn_id` (string \| null: the control connection this one replaced) |
| `connect` | `relay_connect` processed | `agent_uri`, `agent_fp`, `host_id`, `peer`, `pairing_id` (string \| null), `result` (`pending` \| `not_found` \| `policy_denied` \| `limit_exceeded`) |
| `pair` | both data connections arrived | `pairing_id`, `host_id`, `agent_uri`, `host_peer`, `agent_peer`, `wait_ms` (from `connect` to splice) |
| `close` | a splice ended or a pairing expired | `pairing_id`, `host_id`, `agent_uri`, `reason` (`host_closed` \| `agent_closed` \| `idle` \| `expired` \| `relay_stop`), `bytes_host_to_agent`, `bytes_agent_to_host`, `duration_ms` |
| `countersign` | a `relay_seal` was answered or refused | `host_id`, `seal_seq`, `cumulative_hash`, `relay_ts`, `refused` (bool) |

Schema: `relay_audit_record_<type>`; examples in 14.11.

**Countersignature.** With countersigning on (`relay.countersign` in `wrapd.toml`, 16.14; `true` by default in relay mode), the host sends `relay_seal {seq, cumulative_hash}` on its control connection every `seal_interval_ms` (60 000). The relay keeps a per-`host_id` record of the last signed `seq` and `cumulative_hash`. It MUST refuse with `id_conflict`, and write a `countersign` record with `refused:true` and an Event Log alert, a `relay_seal` whose `seq` is less than or equal to the last signed `seq` for that `host_id` unless `cumulative_hash` is identical (a retransmission). Otherwise it first appends its own `countersign` audit record (obtaining `relay_audit_seq`), then signs `host_id || seq (8 bytes big-endian) || cumulative_hash (32 bytes) || relay_ts (8 bytes big-endian, relay clock, Unix ms) || relay_audit_seq (8 bytes big-endian)` with its relay private key (ECDSA P-256 over SHA-256) and returns `{signature (base64 of the DER ECDSA signature), relay_fp (64 hex), relay_ts, relay_audit_seq}`. The host appends a `countersign` audit record carrying all four (15.5). A local administrator who holds `host.key` can obtain *fresh* countersignatures over a rewritten chain, so a host-side `countersign` record proves nothing by itself: the evidence is the **relay's** record, which shows what `(seq, cumulative_hash)` was presented for that `host_id` and when, and refuses regressions. `wrapd verify-audit` therefore verifies against the relay's exported countersign records (`wrap-relay export-countersigns --host <uri>`), not against the host-side copies (15.9).

### 14.8 What the relay sees and cannot do

The relay sees: the outer identities of both parties, the `host_id` requested, pairing timing, byte counts and the ciphertext of the inner session. It does not see inner plaintext (no inner key), cannot impersonate either party (no host or agent key), cannot forge or replay inner frames (fresh inner keys, per-connection `seq`, TLS AEAD), and cannot MITM by mispairing (the agent aborts the inner handshake when the host certificate's SAN URI is not the one it asked for). Its maximum power is denial of service, delay, and metadata observation.

### 14.9 Dialer backoff and resume

All dialers (host control, agent control, data connections) reconnect with full-jitter exponential backoff, base 1 000 ms, cap 30 000 ms. A data-path drop does not kill the inner session: the client re-pairs and resumes the same `sid` within the session grace (120 000 ms, which is ≥ the backoff cap), replaying output from its cursors.

### 14.10 PowerShell TLS-in-TLS note

In relay mode the client constructs the **inner** `SslStream` over the **outer** `SslStream` (not over the raw socket): the inner stream's underlying stream is the outer stream. Both are driven by the same `Read-Exact` loop at their own layers. The outer relay certificate is validated with the recipe of 5.6 (Relays-CA/Root, relay URI, relay pins); the inner host certificate with the same recipe (Hosts-CA/Root, host URI, host pins). `AuthenticateAsClient` is called twice, outer first; each needs a non-empty `targetHost` (the relay `<name>` then the host `<name>`).

### 14.11 Relay message examples

<!-- wrap-schema: relay_req_register -->
```json
{"v":1,"kind":"req","id":"01a173ca4c001a2b3c4d5e6f70819203","op":"relay_register","seq":1,"ts":1792944000000,"pay":0,"body":{"host_id":"wrap://host/build-07","ttl_ms":60000}}
```

<!-- wrap-schema: relay_res_register -->
```json
{"v":1,"kind":"res","id":"01a173ca4c001a2b3c4d5e6f70819203","op":"relay_register","seq":1,"ts":1792944000030,"pay":0,"ok":true,"body":{"relay_id":"rl-7b1c2d3e","expires_ms":1792944060000}}
```

<!-- wrap-schema: relay_req_connect -->
```json
{"v":1,"kind":"req","id":"01a173ca57b89988776655443322aabb","op":"relay_connect","seq":1,"ts":1792944003000,"pay":0,"body":{"host_id":"wrap://host/build-07"}}
```

<!-- wrap-schema: relay_res_connect -->
```json
{"v":1,"kind":"res","id":"01a173ca57b89988776655443322aabb","op":"relay_connect","seq":1,"ts":1792944003040,"pay":0,"ok":true,"body":{"pairing_id":"f9f5cf73e6038b91418b0f090fdaf9df","expires_ms":1792944033040}}
```

<!-- wrap-schema: relay_req_open -->
```json
{"v":1,"kind":"req","id":"01a173ca57c0aaaa0000bbbb1111cccc","op":"relay_open","seq":5,"ts":1792944003041,"pay":0,"body":{"pairing_id":"f9f5cf73e6038b91418b0f090fdaf9df","agent_uri":"wrap://agent/ci-07","expires_ms":1792944033040}}
```

<!-- wrap-schema: relay_res_open -->
```json
{"v":1,"kind":"res","id":"01a173ca57c0aaaa0000bbbb1111cccc","op":"relay_open","seq":9,"ts":1792944003045,"pay":0,"ok":true,"body":{}}
```

<!-- wrap-schema: relay_req_data -->
```json
{"v":1,"kind":"req","id":"01a173ca57d0dddd2222eeee3333ffff","op":"relay_data","seq":1,"ts":1792944003060,"pay":0,"body":{"pairing_id":"f9f5cf73e6038b91418b0f090fdaf9df","role":"agent"}}
```

<!-- wrap-schema: relay_res_data -->
```json
{"v":1,"kind":"res","id":"01a173ca57d0dddd2222eeee3333ffff","op":"relay_data","seq":1,"ts":1792944003075,"pay":0,"ok":true,"body":{"paired":true}}
```

<!-- wrap-schema: relay_req_seal -->
```json
{"v":1,"kind":"req","id":"01a173cb6f100000111122223333aaaa","op":"relay_seal","seq":21,"ts":1792944050000,"pay":0,"body":{"seq":4,"cumulative_hash":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9"}}
```

<!-- wrap-schema: relay_res_seal -->
```json
{"v":1,"kind":"res","id":"01a173cb6f100000111122223333aaaa","op":"relay_seal","seq":25,"ts":1792944050020,"pay":0,"ok":true,"body":{"signature":"MEUCIQDf2b1Xk3m0dG9mQ2x0aU5c8xk0b2p3a4b5c6d7e8f9gAIgA1B2C3D4E5F6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4","relay_fp":"433b44fcb593598e0216ac5203b28da5bbccec6d71ad94943078f1ce7a5dbed2","relay_ts":1792944050018,"relay_audit_seq":911}}
```

A relay-plane `goodbye` event (superseded control connection, 14.5):

<!-- wrap-schema: relay_evt_goodbye -->
```json
{"v":1,"kind":"evt","evt":"goodbye","op":"goodbye","seq":40,"ts":1792944100000,"pay":0,"body":{"reason":"superseded","grace_ms":0}}
```

Control-plane `heartbeat` (the host's request every 20 s and the relay's response) and the host's orderly `goodbye` request when it deregisters (16.10 step 2) — all without `sid` (14.1):

<!-- wrap-schema: relay_req_heartbeat -->
```json
{"v":1,"kind":"req","id":"01a173ca9ffc7777000011112222bbbb","op":"heartbeat","seq":2,"ts":1792944021500,"pay":0,"body":{}}
```

<!-- wrap-schema: relay_res_heartbeat -->
```json
{"v":1,"kind":"res","id":"01a173ca9ffc7777000011112222bbbb","op":"heartbeat","seq":2,"ts":1792944021503,"pay":0,"ok":true,"body":{"ts":1792944021503,"uptime_ms":86400000,"inflight":[],"session_deadline_ms":38497}}
```

<!-- wrap-schema: relay_req_goodbye -->
```json
{"v":1,"kind":"req","id":"01a173cbf9b0aaaa111122223333cccc","op":"goodbye","seq":44,"ts":1792944110000,"pay":0,"body":{"reason":"service_stop"}}
```

<!-- wrap-schema: relay_res_goodbye -->
```json
{"v":1,"kind":"res","id":"01a173cbf9b0aaaa111122223333cccc","op":"goodbye","seq":47,"ts":1792944110002,"pay":0,"ok":true,"body":{}}
```

Relay audit records (one per type; a chain of their own with `relay_uri` in place of `host_uri`; `seq` 908–912 of the relay's lifetime). The `countersign` record is the one whose `seq` the `relay_res_seal` example above returns as `relay_audit_seq`:

<!-- wrap-schema: relay_audit_record_register -->
```json
{"ts":1792944000030,"seq":908,"prev":"7a1d3c5e9f0b2d4f6a8c0e1f3b5d7f9a1c3e5a7c9e0b2d4f6a8c0e1f3b5d7f9a","type":"register","relay_uri":"wrap://relay/edge-01","host_id":"wrap://host/build-07","host_fp":"353bfb7220c425b98f6c766649289f01d4ffcbb4da857e42ff52fe014d57e4bd","conn_id":"rc-0b9f3a1d","peer":{"ip":"203.0.113.40","port":58822},"ttl_ms":60000,"superseded_conn_id":null,"hash":"05dc6498ab60ac494debc97663028fe34f16c1049ee880ea55c103cd0f1280a4"}
```

<!-- wrap-schema: relay_audit_record_connect -->
```json
{"ts":1792944003040,"seq":909,"prev":"05dc6498ab60ac494debc97663028fe34f16c1049ee880ea55c103cd0f1280a4","type":"connect","relay_uri":"wrap://relay/edge-01","agent_uri":"wrap://agent/ci-07","agent_fp":"ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8","host_id":"wrap://host/build-07","peer":{"ip":"198.51.100.17","port":41022},"pairing_id":"f9f5cf73e6038b91418b0f090fdaf9df","result":"pending","hash":"d73f2d6ec83b45c80110d16761aebeaa00fd637a33331720032a6382f9530d31"}
```

<!-- wrap-schema: relay_audit_record_pair -->
```json
{"ts":1792944003075,"seq":910,"prev":"d73f2d6ec83b45c80110d16761aebeaa00fd637a33331720032a6382f9530d31","type":"pair","relay_uri":"wrap://relay/edge-01","pairing_id":"f9f5cf73e6038b91418b0f090fdaf9df","host_id":"wrap://host/build-07","agent_uri":"wrap://agent/ci-07","host_peer":{"ip":"203.0.113.40","port":58830},"agent_peer":{"ip":"198.51.100.17","port":41023},"wait_ms":35,"hash":"f5b5b15e18412a8affb74bdce158b70a6f8fae14fa60d36835d5375dd6ccba62"}
```

<!-- wrap-schema: relay_audit_record_countersign -->
```json
{"ts":1792944050018,"seq":911,"prev":"f5b5b15e18412a8affb74bdce158b70a6f8fae14fa60d36835d5375dd6ccba62","type":"countersign","relay_uri":"wrap://relay/edge-01","host_id":"wrap://host/build-07","seal_seq":4,"cumulative_hash":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9","relay_ts":1792944050018,"refused":false,"hash":"e9898ad725e1f46d0d99c5fd3156faaab91afecc0d1ad0a1f61fc4c2f7e94821"}
```

<!-- wrap-schema: relay_audit_record_close -->
```json
{"ts":1792944110500,"seq":912,"prev":"e9898ad725e1f46d0d99c5fd3156faaab91afecc0d1ad0a1f61fc4c2f7e94821","type":"close","relay_uri":"wrap://relay/edge-01","pairing_id":"f9f5cf73e6038b91418b0f090fdaf9df","host_id":"wrap://host/build-07","agent_uri":"wrap://agent/ci-07","reason":"agent_closed","bytes_host_to_agent":18422,"bytes_agent_to_host":6210,"duration_ms":107425,"hash":"8373c3d19172fd5ce8ae002faa757d94c51b4b83bcc1c6664cbacd04d7c9d6ca"}
```

---

## 15. Audit log

### 15.1 File layout

Append-only JSONL at `%ProgramData%\WRAP\audit\wrap-YYYYMMDD.jsonl`, one JSON object per line, UTF-8, LF-terminated. The file is opened with `CreateFileW(FILE_APPEND_DATA | SYNCHRONIZE, FILE_SHARE_READ, OPEN_ALWAYS)` so every write lands at the current end of file and the handle cannot seek-and-overwrite. Records are fsync'd (`FlushFileBuffers`) at the points named below. `FlushFileBuffers` succeeds on an append-only handle — the kernel requires `FILE_WRITE_DATA` **or** `FILE_APPEND_DATA`, although the Win32 documentation says `GENERIC_WRITE` — and the startup self-test relies on nothing undocumented silently: it opens the current audit file this way, appends a probe record and verifies `FlushFileBuffers` returns `TRUE`, failing fast otherwise. An implementation MAY instead add `FILE_FLAG_WRITE_THROUGH` to the open and treat each completed `WriteFile` as durable.

**Audit DACL set at install** (exact; "service SID" is `NT SERVICE\wrapd`, 16.1):

| Object | ACE |
|---|---|
| Directory (this folder only, no inheritance from `%ProgramData%`) | service SID **DENY** `FILE_DELETE_CHILD \| DELETE \| WRITE_DAC \| WRITE_OWNER` (this folder only); service SID **ALLOW** `FILE_LIST_DIRECTORY \| FILE_ADD_FILE \| FILE_READ_ATTRIBUTES \| FILE_TRAVERSE \| SYNCHRONIZE`; `Administrators` ALLOW `READ`; `WRAP Audit Operators` (the break-glass group, 16.13 step 2b) ALLOW `FULL`; `SYSTEM` ALLOW `FULL` |
| Files (`INHERIT_ONLY_ACE \| OBJECT_INHERIT_ACE` on the directory) | service SID **DENY** `FILE_WRITE_DATA \| FILE_WRITE_ATTRIBUTES \| FILE_WRITE_EA \| DELETE \| WRITE_DAC \| WRITE_OWNER`; service SID ALLOW `FILE_APPEND_DATA \| FILE_READ_DATA \| FILE_READ_ATTRIBUTES \| SYNCHRONIZE`; `OWNER RIGHTS` (`S-1-3-4`) ALLOW `READ_CONTROL` only; `Administrators` ALLOW `READ`; `WRAP Audit Operators` ALLOW `FULL` |

Three mechanics make this precise. First, on a *directory* `FILE_WRITE_DATA` is the same bit as `FILE_ADD_FILE` (0x2) and `FILE_APPEND_DATA` is `FILE_ADD_SUBDIRECTORY` (0x4), so the file deny ACE is **inherit-only for files**: applied to the directory object itself it would deny the service the right to create the next daily file (the directory's own deny ACE therefore names only delete and re-ACL rights). Second, the creator of a file becomes its owner (or `Administrators` for a SYSTEM-created object) and an owner implicitly holds `READ_CONTROL | WRITE_DAC`, which would let the service's own code re-ACL a file and defeat the deny; the `OWNER RIGHTS` ACE replaces the implicit owner rights with `READ_CONTROL` alone. Third, Windows lets a caller delete or rename a file when it holds `DELETE` on the file **or** `FILE_DELETE_CHILD` on the parent directory, so both are denied to the service SID: the file deny names `DELETE`, the directory deny names `FILE_DELETE_CHILD`, and `wrapd` cannot delete or rename an audit file at all (retention is performed by another actor, 15.9). The directory deny is what makes this hold under the `system` profile: there the service's token user *is* `SYSTEM`, whose `FULL` grant on the directory includes `FILE_DELETE_CHILD` and `WRITE_DAC`, but a deny ACE matching any enabled group in the token wins over that allow, and the token carries the service SID as an enabled group (16.1). The deny ACEs bind the `wrapd` process, not `SYSTEM` as such: other code running as `SYSTEM` keeps the `FULL` grant, and nothing on the box can bind it (next paragraph). The `SYSTEM` grant stays for that reason and for backup and servicing components; privilege trimming (16.2.1) removes `SeBackupPrivilege`, `SeRestorePrivilege` and `SeTakeOwnershipPrivilege` from `wrapd`'s token, so the service cannot step around the deny ACEs with backup semantics or by taking ownership.

**This must be stated plainly in deployment docs and here:** on-box ACLs cannot bind SYSTEM or a local administrator, who can re-ACL or take ownership of any file. The ACL stops the service's own code (and bugs in it) and lower-privileged actors from rewriting history; it is not a wall against SYSTEM. Tamper *evidence* against such an actor comes only from the hash chain **plus** seals mirrored to the Windows Event Log and forwarded off-box, **plus** relay countersignatures checked against the relay's own records (14.7). The chain alone is recomputable by anyone who can write the file.

### 15.2 Record types

The closed set of host record types (schema `audit_record_type`; a record whose `type` is not one of these is invalid):

| `type` | When | fsync |
|---|---|---|
| `service_start` | at start (genesis on first-ever start) | yes |
| `service_stop` | clean stop (before the final seal) | yes |
| `unclean_shutdown` | at start, right after `service_start`, when the previous run left no final seal | yes |
| `policy_load` | policy loaded or reload attempted | yes |
| `crl_load` | CRL loaded or reload attempted | yes |
| `access_load` | `access.toml` loaded or reload attempted (4.5, 5.12) | yes |
| `auth_ok` | agent authenticated at `hello` | yes (it immediately precedes the fsync'd `session_open`) |
| `auth_fail` | handshake or `hello` rejected; also pre-auth limit breaches (12.8) | batched, flushed within 1 s; failures from one source address within 60 000 ms are coalesced into one record (`count`, `reasons`) |
| `session_open` | session created | yes |
| `session_resume` | session resumed | yes |
| `session_takeover` | newest-wins takeover (both peers) | yes |
| `session_close` | session closed | yes |
| `request` | a side-effecting request admitted, **before its side effect** (10.4 step 3) | yes |
| `result` | a request completed (before the terminal `res`/`exit` is sent) | yes |
| `seal` | every `seal_interval_ms` and on rotation/stop | yes |
| `countersign` | a relay countersignature received | yes |
| `rotate` | file rotation, and retention deletion performed by the retention task (15.9) | yes |
| `scratch_tamper` | a host-initiated scratch traversal found an entry resolving outside the scratch root (12.5) | yes |
| `enroll` | a pairing request was received, issued, denied, expired or picked up (5.10) | yes |

Two records bracket every side-effecting request (`request` at receipt, `result` at completion) so a crash mid-command still leaves evidence that it started. A `request` record MUST exist on disk before any side effect of that request.

### 15.3 Common fields

Every record has: `ts` (Unix ms wall clock), `seq` (u64, host-lifetime monotonic, the ordering authority), `prev` (64 hex SHA-256 of the previous record; all zeroes for genesis), `hash` (64 hex, 15.4), `type`, `host_uri`.

### 15.4 Canonicalisation and the hash chain

`hash` = lowercase hex SHA-256 of the **canonical JSON** of the record with the `hash` field removed: object keys sorted ascending by Unicode code point at every level, no insignificant whitespace, UTF-8, integers in shortest form, strings with RFC 8259 minimal escaping. `prev` of record N is the `hash` of record N−1. The first record of the host's life (`service_start` with `genesis:true`) has `prev` all zeroes and pins `host_uri`, `host_fp` and `policy_digest`. On rotation the new file's first record chains from the last `hash` of the previous file (its `prev` is that hash). Any edit, reordering or interior deletion breaks the chain at that point; a verifier recomputes `hash` forward and compares.

### 15.5 Request/result fields

| Field | On | Meaning |
|---|---|---|
| `sid`, `conn_id`, `req_id`, `op` | request, result | identifiers |
| `principal` | request, result | `{uri, fp, subject}` from the TLS certificate (never agent-claimed) |
| `peer` | request, result | `{ip, port, relay_id, relay_peer}`; `relay_id`/`relay_peer` non-null in relay mode |
| `label` | request | the untrusted `hello.label` |
| `args` | request | redacted summary, keyed by verb: `execute` → `program`, `args` (tokens matching `redact_patterns` replaced by `[redacted:sha256:<hex>]`), `cwd`, `run_as`, `elevated`, `stdin` (mode), `timeout_ms`, `env_names` (environment **names** only, never values); `write_file` → `path`, `mode`, `write_id`, `offset`, `final`, `payload {sha256, length}`; `write_stdin` → `job_id`, `close`, `payload {sha256, length}`; `kill_process` → `pid`, `job_id`, `start_ft`, `tree` |
| `result` | result | `{ok, code}` (`code` is `null` when `ok`) |
| `exit` | result (execute) | `{exit_code, reason}` |
| `output` | result (execute) | `{stdout_sha256, stderr_sha256, stdout_bytes, stderr_bytes, truncated}`, plus `capture_paths` (the two capture file paths, `[stdout, stderr]`) only when the rule has `audit.capture_output = true` (15.9) |
| `pid`, `job_id` | result (execute) | the started process / job |
| `bytes_in`, `bytes_out` | result | payload bytes received / sent for the request |
| `duration_ms` | result | processing time |
| `run_as_sid` | result (execute) | the SID the child actually ran under |
| `policy_digest` | request | the digest of the policy file the session's rule came from (13.8) |

Secrets never appear: environment values are never logged (names only); file contents and stdin/stdout bytes are logged as SHA-256 and length; argv tokens matching `redact_patterns` are hashed. `list_processes` results log the process count only, not the list. This keeps the append-only, long-retained audit from becoming a durable secret store.

**Fields of the other record types** (beyond the common fields of 15.3; `principal` and `peer` have the shapes above):

| `type` | Fields |
|---|---|
| `service_start` | `wrapd` (version string), `os`, `service_profile` (`system` \| `virtual`), `mode` (`listen` \| `direct_dial` \| `relay`), `genesis` (bool), `prev_shutdown` (`none` \| `clean` \| `unclean`), `host_fp`, `policy_digest` (64 hex \| null when no valid policy has loaded), `privileges` (array<string>: the privileges retained after trimming, 16.2.1) |
| `service_stop` | `reason` (`stop` \| `preshutdown` \| `shutdown`), `sessions_closed`, `jobs_terminated`, `duration_ms` (stop sequence) |
| `unclean_shutdown` | `last_seal_seq` (int \| null), `last_record_seq` (last record found in the previous run), `reconciled {running, received, write_ids}` (counts of ledger entries reconciled, 10.7) |
| `policy_load` | `ok`, `trigger` (`start` \| `change` \| `periodic`), `policy_digest` (64 hex \| null), `rules` (int \| null), `error` (string \| null), `warnings` (array<string>; the load-time warnings of 13.3/13.5/16.3) |
| `access_load` | `ok`, `trigger`, `access_digest` (SHA-256 of the file \| null), `keys` (int \| null), `tailscale` (bool \| null), `allow` (array of strings), `error` (string \| null) |
| `crl_load` | `ok`, `trigger`, `class` (`agents` \| `hosts`), `path`, `this_update` (int \| null), `next_update` (int \| null), `revoked_count` (int \| null), `error` (string \| null) |
| `auth_ok` | `conn_id`, `principal`, `peer`, `client` (the untrusted `hello.client`), `tls {version, cipher}` |
| `auth_fail` | `conn_id` (string \| null), `peer`, `reason` (first reason in the window), `count`, `reasons` (array of distinct reasons), `window_ms`, `principal` (object \| null, when a certificate was presented). `reason` enum: `chain`, `no_san`, `pin_mismatch`, `cert_time`, `lifetime`, `crl_stale`, `revoked`, `skew`, `no_rule`, `unsupported_version`, `hello_timeout`, `handshake_timeout`, `preauth_limit`, `network` (the source address is not admitted, 4.5), `endpoint_principal` (direct-dial, 4.2), `enroll_only` (a connection without a client certificate sent something other than one `enroll` / `enroll_poll`, 5.10). Every `hello` rejection writes one, not only handshake failures. |
| `session_open` | `sid`, `conn_id`, `principal`, `peer`, `label`, `rule` (the matched principal glob), `policy_digest`, `scratch_dir`, `file_identity_sid` (the logon SID of the session file identity, 13.4) |
| `session_resume` | `sid`, `conn_id`, `prev_conn_id` (string \| null), `principal`, `peer`, `jobs` (number of `resume_streams` entries) |
| `session_takeover` | `sid`, `principal`, `old_conn_id`, `new_conn_id`, `old_peer`, `new_peer`, `count` (takeovers of this `sid` in the current 600 000 ms window, 8.3) |
| `session_close` | `sid`, `principal`, `reason` (`goodbye` \| `grace_expired` \| `session_max` \| `revoked` \| `policy` \| `limit` \| `job_time` \| `service_stop` \| `takeover_limit` \| `scratch_tamper`), `jobs_terminated`, `duration_ms`, `bytes_in`, `bytes_out` |
| `seal` | `cumulative_hash`, `count`, `first_seq`, `last_seq` (15.7) |
| `countersign` | `seal_seq`, `cumulative_hash`, `relay_fp`, `signature`, `relay_ts`, `relay_audit_seq` (14.7) |
| `rotate` | `reason` (`daily` \| `size` \| `retention` \| `stop`), `file` (the file closed, or deleted for `retention`), `next_file` (string \| null) |
| `scratch_tamper` | `sid`, `principal`, `entry` (the offending entry's path inside scratch), `final_path` (where it resolved), `action` (`aborted`) |
| `enroll` | `phase` (`requested` \| `issued` \| `denied` \| `expired` \| `picked_up`), `request_id` (32 hex), `name` (the requested agent name), `key_fp` (SHA-256 of the request's SubjectPublicKeyInfo DER, 64 hex), `peer`, `principal` (string \| null: `wrap://agent/<name>` once a certificate carries it, from `issued` on). Written by the service only (5.10): `wrapd pair` leaves records in the enrollment store, and the service writes `issued` / `denied` when it next observes them. |

### 15.6 Worked hash-chain example

Four consecutive records (`service_start` genesis, `request`, `result`, `seal`). Each is shown in canonical form (the exact bytes hashed) followed by its `hash`; on disk each line is the same object with `"hash":"<value>"` added (key order on disk is irrelevant: the hash is always over the canonical form).

Record 1 (`service_start`, genesis), canonical bytes:

```
{"genesis":true,"host_fp":"353bfb7220c425b98f6c766649289f01d4ffcbb4da857e42ff52fe014d57e4bd","host_uri":"wrap://host/build-07","mode":"listen","os":"10.0.26100","policy_digest":"f17fa1bff1e6f0507f9eac4165234c07f5a39cef2c1805ae21b1f90150e3137a","prev":"0000000000000000000000000000000000000000000000000000000000000000","prev_shutdown":"none","privileges":["SeImpersonatePrivilege","SeAssignPrimaryTokenPrivilege","SeIncreaseQuotaPrivilege","SeChangeNotifyPrivilege","SeTcbPrivilege"],"seq":1,"service_profile":"system","ts":1792943990000,"type":"service_start","wrapd":"1.0.0"}
```
`hash = c34786440be192d6d161470b001e8f800bca961f988b2dd8e3214c3451cdb80f`

Record 2 (`request`), canonical bytes:

```
{"args":{"args":["/c","echo","hello"],"cwd":"C:\\ProgramData\\WRAP\\sessions\\26b7f9d232512454bb1fdf6339b4d676\\scratch","elevated":false,"env_names":["WRAP_BUILD_ID"],"program":"C:\\Windows\\System32\\cmd.exe","run_as":"runner","stdin":"none","timeout_ms":600000},"conn_id":"b367bf881dc31d7d","host_uri":"wrap://host/build-07","label":"ci-runner-07/job-4411","op":"execute","peer":{"ip":"10.20.0.15","port":51234,"relay_id":null,"relay_peer":null},"policy_digest":"f17fa1bff1e6f0507f9eac4165234c07f5a39cef2c1805ae21b1f90150e3137a","prev":"c34786440be192d6d161470b001e8f800bca961f988b2dd8e3214c3451cdb80f","principal":{"fp":"ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8","subject":"CN=ci-07,OU=Agents,O=Example","uri":"wrap://agent/ci-07"},"req_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","seq":2,"sid":"26b7f9d232512454bb1fdf6339b4d676","ts":1792944001500,"type":"request"}
```
`hash = fde1d531d3078d99fcc7c3794756173050b5a9eb583603184bec03481216974b`

Record 3 (`result`), canonical bytes:

```
{"bytes_in":0,"bytes_out":7,"conn_id":"b367bf881dc31d7d","duration_ms":812,"exit":{"exit_code":0,"reason":"exited"},"host_uri":"wrap://host/build-07","job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","op":"execute","output":{"stderr_bytes":0,"stderr_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","stdout_bytes":7,"stdout_sha256":"cd2eca3535741f27a8ae40c31b0c41d4057a7a7b912b33b9aed86485d1c84676","truncated":false},"pid":4820,"prev":"fde1d531d3078d99fcc7c3794756173050b5a9eb583603184bec03481216974b","principal":{"fp":"ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8","subject":"CN=ci-07,OU=Agents,O=Example","uri":"wrap://agent/ci-07"},"req_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","result":{"code":null,"ok":true},"run_as_sid":"S-1-5-21-1004336348-1177238915-682003330-1104","seq":3,"sid":"26b7f9d232512454bb1fdf6339b4d676","ts":1792944002400,"type":"result"}
```
`hash = 12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9`

Record 4 (`seal`), canonical bytes:

```
{"count":3,"cumulative_hash":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9","first_seq":1,"host_uri":"wrap://host/build-07","last_seq":3,"prev":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9","seq":4,"ts":1792944050000,"type":"seal"}
```
`hash = e297600c8d0174b01cdfb9d75f08c9705d032b89463120fad41d74c9e637e634`

Here `cumulative_hash` is the `hash` of the last data record covered by the seal (record 3), which is also this seal's `prev`. A verifier recomputes each record's `hash`, checks `prev` linkage, checks that each `seal.cumulative_hash` equals the covered tail, and cross-checks seals against the Event Log and the relay's countersign records (14.7).

These exact values are reproduced by `schema/validate_examples.py`, which recomputes the `hash` of **every** tagged `audit_record_*` and `relay_audit_record_*` example in this document and checks `prev` linkage between consecutive records, failing the run on any mismatch; they are also the records validated against the schema below.

### 15.7 Seals, Event Log mirroring, countersign

- A `seal` is written every `seal_interval_ms` (60 000) and on rotation and stop: `{seq, cumulative_hash, count, first_seq, last_seq}`. Each seal is **mirrored to the Windows Event Log** (channel `WRAP/Operational`, mandatory) so a copy exists under the Event Log's separate authority; Windows Event Forwarding to an off-box collector is the documented deployment requirement that makes seals real tamper evidence.
- In relay mode each seal is also sent as `relay_seal` and the returned signature stored in a `countersign` record (14.7). This includes the **final seal** of a stop (16.10 step 7), so the last records of a run are covered by a countersignature the relay holds.
- A run **ended cleanly** when, ignoring `countersign` records, the log ends with a `seal` (the final seal) and the last record before it that is neither a `seal` nor a `rotate` is `service_stop`. `countersign` records are ignored because the final seal's countersignature necessarily follows it. Otherwise the next start writes `unclean_shutdown` and `wrapd verify-audit` reports the start as unclean (15.9).
- The genesis record pins `host_uri`, `host_fp` and `policy_digest`.

### 15.8 Record examples validated against the schema

Nineteen consecutive records, one chain (`seq` 1–19). Every record is tagged for the validator; the chain self-test recomputes each `hash` and checks every `prev`.

Records 1–5 are the chain of 15.6 continued by the matching `countersign`:

<!-- wrap-schema: audit_record_service_start -->
```json
{"ts":1792943990000,"seq":1,"prev":"0000000000000000000000000000000000000000000000000000000000000000","type":"service_start","host_uri":"wrap://host/build-07","host_fp":"353bfb7220c425b98f6c766649289f01d4ffcbb4da857e42ff52fe014d57e4bd","policy_digest":"f17fa1bff1e6f0507f9eac4165234c07f5a39cef2c1805ae21b1f90150e3137a","wrapd":"1.0.0","os":"10.0.26100","service_profile":"system","mode":"listen","genesis":true,"prev_shutdown":"none","privileges":["SeImpersonatePrivilege","SeAssignPrimaryTokenPrivilege","SeIncreaseQuotaPrivilege","SeChangeNotifyPrivilege","SeTcbPrivilege"],"hash":"c34786440be192d6d161470b001e8f800bca961f988b2dd8e3214c3451cdb80f"}
```

<!-- wrap-schema: audit_record_request -->
```json
{"ts":1792944001500,"seq":2,"prev":"c34786440be192d6d161470b001e8f800bca961f988b2dd8e3214c3451cdb80f","type":"request","host_uri":"wrap://host/build-07","sid":"26b7f9d232512454bb1fdf6339b4d676","conn_id":"b367bf881dc31d7d","req_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","op":"execute","principal":{"uri":"wrap://agent/ci-07","fp":"ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8","subject":"CN=ci-07,OU=Agents,O=Example"},"peer":{"ip":"10.20.0.15","port":51234,"relay_id":null,"relay_peer":null},"label":"ci-runner-07/job-4411","args":{"program":"C:\\Windows\\System32\\cmd.exe","args":["/c","echo","hello"],"cwd":"C:\\ProgramData\\WRAP\\sessions\\26b7f9d232512454bb1fdf6339b4d676\\scratch","run_as":"runner","elevated":false,"stdin":"none","env_names":["WRAP_BUILD_ID"],"timeout_ms":600000},"policy_digest":"f17fa1bff1e6f0507f9eac4165234c07f5a39cef2c1805ae21b1f90150e3137a","hash":"fde1d531d3078d99fcc7c3794756173050b5a9eb583603184bec03481216974b"}
```

<!-- wrap-schema: audit_record_result -->
```json
{"ts":1792944002400,"seq":3,"prev":"fde1d531d3078d99fcc7c3794756173050b5a9eb583603184bec03481216974b","type":"result","host_uri":"wrap://host/build-07","sid":"26b7f9d232512454bb1fdf6339b4d676","conn_id":"b367bf881dc31d7d","req_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","op":"execute","principal":{"uri":"wrap://agent/ci-07","fp":"ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8","subject":"CN=ci-07,OU=Agents,O=Example"},"result":{"ok":true,"code":null},"exit":{"exit_code":0,"reason":"exited"},"output":{"stdout_sha256":"cd2eca3535741f27a8ae40c31b0c41d4057a7a7b912b33b9aed86485d1c84676","stderr_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","stdout_bytes":7,"stderr_bytes":0,"truncated":false},"pid":4820,"job_id":"01a173ca51dc7c1d9e2f3a4b5c6d7e8f","bytes_in":0,"bytes_out":7,"duration_ms":812,"run_as_sid":"S-1-5-21-1004336348-1177238915-682003330-1104","hash":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9"}
```

<!-- wrap-schema: audit_record_seal -->
```json
{"ts":1792944050000,"seq":4,"prev":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9","type":"seal","host_uri":"wrap://host/build-07","cumulative_hash":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9","count":3,"first_seq":1,"last_seq":3,"hash":"e297600c8d0174b01cdfb9d75f08c9705d032b89463120fad41d74c9e637e634"}
```

<!-- wrap-schema: audit_record_countersign -->
```json
{"ts":1792944050030,"seq":5,"prev":"e297600c8d0174b01cdfb9d75f08c9705d032b89463120fad41d74c9e637e634","type":"countersign","host_uri":"wrap://host/build-07","seal_seq":4,"cumulative_hash":"12f2ecdb2c9781e4bb32a8af09479f7e361abe2a888e3b1f5b4056c2ff3143a9","relay_fp":"433b44fcb593598e0216ac5203b28da5bbccec6d71ad94943078f1ce7a5dbed2","signature":"MEUCIQDf2b1Xk3m0dG9mQ2x0aU5c8xk0b2p3a4b5c6d7e8f9gAIgA1B2C3D4E5F6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4","relay_ts":1792944050018,"relay_audit_seq":911,"hash":"b71236bb2ed8783431fdd56c53aee7d58723cdf7822733f2a751c66c89076954"}
```

A second session's lifecycle (`auth_ok` through `session_close`), a policy and a CRL reload, a coalesced `auth_fail`, and a `scratch_tamper` abort:

<!-- wrap-schema: audit_record_auth_ok -->
```json
{"ts":1792944120000,"seq":6,"prev":"b71236bb2ed8783431fdd56c53aee7d58723cdf7822733f2a751c66c89076954","type":"auth_ok","host_uri":"wrap://host/build-07","conn_id":"c9a0e2b17f4d6e85","principal":{"uri":"wrap://agent/ci-07","fp":"ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8","subject":"CN=ci-07,OU=Agents,O=Example"},"peer":{"ip":"10.20.0.15","port":51240,"relay_id":null,"relay_peer":null},"client":"WrapClient/1.0 (PowerShell 7.4.6)","tls":{"version":"1.3","cipher":"TLS_AES_128_GCM_SHA256"},"hash":"51a3224b39eeeb6970cce2703339edf219c0daddbabf67b70cda03246c5807fd"}
```

<!-- wrap-schema: audit_record_session_open -->
```json
{"ts":1792944120005,"seq":7,"prev":"51a3224b39eeeb6970cce2703339edf219c0daddbabf67b70cda03246c5807fd","type":"session_open","host_uri":"wrap://host/build-07","sid":"7d3e0f9a1b2c4d5e6f708192a3b4c5d6","conn_id":"c9a0e2b17f4d6e85","principal":{"uri":"wrap://agent/ci-07","fp":"ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8","subject":"CN=ci-07,OU=Agents,O=Example"},"peer":{"ip":"10.20.0.15","port":51240,"relay_id":null,"relay_peer":null},"label":"ci-runner-07/job-4412","rule":"wrap://agent/ci-*","policy_digest":"f17fa1bff1e6f0507f9eac4165234c07f5a39cef2c1805ae21b1f90150e3137a","scratch_dir":"C:\\ProgramData\\WRAP\\sessions\\7d3e0f9a1b2c4d5e6f708192a3b4c5d6\\scratch","file_identity_sid":"S-1-5-5-0-1842077","hash":"91d7cc3cd8d6ebf5b446244633857db2382b40a7b2d7b041125afa9c387ebc97"}
```

<!-- wrap-schema: audit_record_session_resume -->
```json
{"ts":1792944185000,"seq":8,"prev":"91d7cc3cd8d6ebf5b446244633857db2382b40a7b2d7b041125afa9c387ebc97","type":"session_resume","host_uri":"wrap://host/build-07","sid":"7d3e0f9a1b2c4d5e6f708192a3b4c5d6","conn_id":"0f1e2d3c4b5a6978","prev_conn_id":"c9a0e2b17f4d6e85","principal":{"uri":"wrap://agent/ci-07","fp":"ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8","subject":"CN=ci-07,OU=Agents,O=Example"},"peer":{"ip":"10.20.0.15","port":51302,"relay_id":null,"relay_peer":null},"jobs":1,"hash":"42896e007f886f6785e29723ea629175968f9c8448b4f96e2039332211d814e5"}
```

<!-- wrap-schema: audit_record_session_takeover -->
```json
{"ts":1792944190000,"seq":9,"prev":"42896e007f886f6785e29723ea629175968f9c8448b4f96e2039332211d814e5","type":"session_takeover","host_uri":"wrap://host/build-07","sid":"7d3e0f9a1b2c4d5e6f708192a3b4c5d6","principal":{"uri":"wrap://agent/ci-07","fp":"ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8","subject":"CN=ci-07,OU=Agents,O=Example"},"old_conn_id":"0f1e2d3c4b5a6978","new_conn_id":"5a6b7c8d9e0f1a2b","old_peer":{"ip":"10.20.0.15","port":51302,"relay_id":null,"relay_peer":null},"new_peer":{"ip":"10.20.0.16","port":40110,"relay_id":null,"relay_peer":null},"count":1,"hash":"02eb054f7a3c0a2acf3ee6a2c0266f7c507542041ae75d9d564cf17a0c9a59d2"}
```

<!-- wrap-schema: audit_record_auth_fail -->
```json
{"ts":1792944200000,"seq":10,"prev":"02eb054f7a3c0a2acf3ee6a2c0266f7c507542041ae75d9d564cf17a0c9a59d2","type":"auth_fail","host_uri":"wrap://host/build-07","conn_id":null,"peer":{"ip":"10.20.0.99","port":0,"relay_id":null,"relay_peer":null},"reason":"chain","count":7,"reasons":["chain","no_san"],"window_ms":60000,"principal":null,"hash":"d545b83dfedcf73ddc924058b5ad6b96b8bdeae1bc4e3aba094ed151bba70e25"}
```

<!-- wrap-schema: audit_record_policy_load -->
```json
{"ts":1792944260000,"seq":11,"prev":"d545b83dfedcf73ddc924058b5ad6b96b8bdeae1bc4e3aba094ed151bba70e25","type":"policy_load","host_uri":"wrap://host/build-07","ok":true,"trigger":"change","policy_digest":"a3c1e5f7092b4d6e8f0a1c3e5a7c9e1b3d5f7a9c0e2b4d6f8a1c3e5b7d9f0a2c","rules":2,"error":null,"warnings":["rule 1: exec_allowlist names a shell or interpreter (cmd.exe, powershell.exe)"],"hash":"5d96cb4cd6206c084c41183439d054f728b0fbdca80471b3c9cee34d9b28b6e1"}
```

<!-- wrap-schema: audit_record_crl_load -->
```json
{"ts":1792944260500,"seq":12,"prev":"5d96cb4cd6206c084c41183439d054f728b0fbdca80471b3c9cee34d9b28b6e1","type":"crl_load","host_uri":"wrap://host/build-07","ok":true,"trigger":"periodic","class":"agents","path":"C:\\ProgramData\\WRAP\\pki\\agents.crl","this_update":1792900000000,"next_update":1793504800000,"revoked_count":2,"error":null,"hash":"71ef2822b2f5aaef6b814b52db87fa3dd445602ae69edcfa2b5ccd296208b6ec"}
```

<!-- wrap-schema: audit_record_scratch_tamper -->
```json
{"ts":1792944300000,"seq":13,"prev":"71ef2822b2f5aaef6b814b52db87fa3dd445602ae69edcfa2b5ccd296208b6ec","type":"scratch_tamper","host_uri":"wrap://host/build-07","sid":"7d3e0f9a1b2c4d5e6f708192a3b4c5d6","principal":{"uri":"wrap://agent/ci-07","fp":"ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8","subject":"CN=ci-07,OU=Agents,O=Example"},"entry":"C:\\ProgramData\\WRAP\\sessions\\7d3e0f9a1b2c4d5e6f708192a3b4c5d6\\scratch\\out\\link","final_path":"C:\\ProgramData\\WRAP\\ledger","action":"aborted","hash":"895d52e12624df30931b1dff378e63eb9d5bd2d3a6ffd774e9fea46492b1357e"}
```

<!-- wrap-schema: audit_record_session_close -->
```json
{"ts":1792944300010,"seq":14,"prev":"895d52e12624df30931b1dff378e63eb9d5bd2d3a6ffd774e9fea46492b1357e","type":"session_close","host_uri":"wrap://host/build-07","sid":"7d3e0f9a1b2c4d5e6f708192a3b4c5d6","principal":{"uri":"wrap://agent/ci-07","fp":"ce5e9407c938b880784dc931297b78fc4bb988aef154e117ea1d89b0bca19bb8","subject":"CN=ci-07,OU=Agents,O=Example"},"reason":"scratch_tamper","jobs_terminated":1,"duration_ms":180005,"bytes_in":4096,"bytes_out":18422,"hash":"f665f0571d1a205a0c1a7a6e66db5d160206483ee864c9c6eafc788f96d9c926"}
```

Daily rotation, then the start of a second run after a crash (`service_start` with `prev_shutdown:"unclean"`, followed by `unclean_shutdown`), a later clean stop and its final seal:

<!-- wrap-schema: audit_record_rotate -->
```json
{"ts":1792972800000,"seq":15,"prev":"f665f0571d1a205a0c1a7a6e66db5d160206483ee864c9c6eafc788f96d9c926","type":"rotate","host_uri":"wrap://host/build-07","reason":"daily","file":"C:\\ProgramData\\WRAP\\audit\\wrap-20261025.jsonl","next_file":"C:\\ProgramData\\WRAP\\audit\\wrap-20261026.jsonl","hash":"d4ec6291161d2de7c65e6eb08b2bd69bc901b0652b817e378a1b847d0e1dbf06"}
```

<!-- wrap-schema: audit_record_service_start -->
```json
{"ts":1793000000000,"seq":16,"prev":"d4ec6291161d2de7c65e6eb08b2bd69bc901b0652b817e378a1b847d0e1dbf06","type":"service_start","host_uri":"wrap://host/build-07","host_fp":"353bfb7220c425b98f6c766649289f01d4ffcbb4da857e42ff52fe014d57e4bd","policy_digest":"a3c1e5f7092b4d6e8f0a1c3e5a7c9e1b3d5f7a9c0e2b4d6f8a1c3e5b7d9f0a2c","wrapd":"1.0.0","os":"10.0.26100","service_profile":"system","mode":"listen","genesis":false,"prev_shutdown":"unclean","privileges":["SeImpersonatePrivilege","SeAssignPrimaryTokenPrivilege","SeIncreaseQuotaPrivilege","SeChangeNotifyPrivilege","SeTcbPrivilege"],"hash":"25eded41a06fa42e4bfcecc397ca273fcf17af5b27b407e7b9538984642503cf"}
```

<!-- wrap-schema: audit_record_unclean_shutdown -->
```json
{"ts":1793000000005,"seq":17,"prev":"25eded41a06fa42e4bfcecc397ca273fcf17af5b27b407e7b9538984642503cf","type":"unclean_shutdown","host_uri":"wrap://host/build-07","last_seal_seq":4,"last_record_seq":15,"reconciled":{"running":1,"received":0,"write_ids":1},"hash":"71e4552b87bdd5a207dc342235a586632f0269b550f6bf32e4412b97e4dbbaeb"}
```

<!-- wrap-schema: audit_record_service_stop -->
```json
{"ts":1793030000000,"seq":18,"prev":"71e4552b87bdd5a207dc342235a586632f0269b550f6bf32e4412b97e4dbbaeb","type":"service_stop","host_uri":"wrap://host/build-07","reason":"stop","sessions_closed":2,"jobs_terminated":1,"duration_ms":5200,"hash":"13321cc593f07b10b39bb84faaec10ee7f47b153409a4157cd2ee7bac496d7f6"}
```

<!-- wrap-schema: audit_record_seal -->
```json
{"ts":1793030000050,"seq":19,"prev":"13321cc593f07b10b39bb84faaec10ee7f47b153409a4157cd2ee7bac496d7f6","type":"seal","host_uri":"wrap://host/build-07","cumulative_hash":"13321cc593f07b10b39bb84faaec10ee7f47b153409a4157cd2ee7bac496d7f6","count":14,"first_seq":5,"last_seq":18,"hash":"e7f4e173b7004e4577de743956698f8a8c9be1a47b3d3e466f4a7fdd185c0180"}
```

### 15.9 Redaction, rotation, retention, verify

- **Redaction** is governed by `rule.audit.redact_patterns` (13.3). Matching argv tokens become `[redacted:sha256:<hex>]`; environment values are never recorded; payloads are `{sha256, length}`.
- **Rotation** daily or at 256 MiB, whichever first; the new file's first record chains from the previous file's last `hash`; a `rotate` record marks the boundary. Retention 90 days. **`wrapd` itself never deletes an audit file** (it holds no `DELETE` right, 15.1). Retention is enforced by a scheduled task `WRAP Audit Retention`, installed by the installer and running as the `WrapAuditRetention` account (a member of the `WRAP Audit Operators` group and of nothing else, 16.13 step 2b — a task runs as an account, not as a group, and it is deliberately not `SYSTEM`), which deletes files older than `audit.retention_days` (90; 16.14) and then invokes `wrapd audit-note retention <file>` so that the service appends a `rotate` record with `reason` `retention` naming the deleted file; rotation and deletion are thereby both audited.
- **`wrapd audit-note`** reaches the running service over the local named pipe `\\.\pipe\wrapd-audit-note`, which the service creates at start with `FILE_FLAG_FIRST_PIPE_INSTANCE` and `PIPE_REJECT_REMOTE_CLIENTS`. Its DACL grants the service's token user `GENERIC_ALL`, and grants `SYSTEM`, `Administrators` and `WRAP Audit Operators` only `FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE`: on a pipe `FILE_CREATE_PIPE_INSTANCE` is the bit of `FILE_APPEND_DATA`, which `GENERIC_WRITE` includes, and a client holding it could create instances of the service's pipe and answer other clients. The CLI first checks with `GetNamedPipeServerProcessId` that the pipe's server is the process the SCM reports for the `wrapd` service (when one is installed), opens the pipe with `SECURITY_IDENTIFICATION`, and sends one JSON line `{"kind":"retention","file":"<name>"}`. The service accepts only kind `retention` and a bare audit log file name (`wrap-YYYYMMDD.jsonl` or `wrap-YYYYMMDD-<n>.jsonl`) that no longer exists in the audit directory. It appends `rotate {reason:"retention", file:<full path>, next_file:null}` and answers `{"ok":true,"seq":<seq>}`, or `{"ok":false,"error":"..."}`, which the CLI reports with a non-zero exit (the scheduled task's history then shows the failure). The listener stops at step 2 of the stop sequence (16.10), so no note follows the final seal. If another process already holds the pipe name at start, the service logs an error and runs without the listener; the CLI then refuses to talk to that process.
- **Captured output.** When the rule sets `audit.capture_output = true` (13.3), the host also writes each `execute`'s raw output to `%ProgramData%\WRAP\audit\capture\<YYYYMMDD>-<req_id>.stdout` and `.stderr` — the day is that of the `request` record, the bytes are the child's, written as they arrive and capped at `max_output_bytes` per channel like the retention copy. The `capture` directory is created by the installer with the DACL of 15.1 (the service may add files but never write into, delete or re-ACL one; `WRAP Audit Operators` and `SYSTEM` full; `Administrators` read), and the files are opened with `FILE_APPEND_DATA` exactly like the log. The `result` record then carries `output.capture_paths = [<stdout path>, <stderr path>]`. The files are **not** part of the hash chain and are never embedded in a record (a record stays one line and under the 64 KiB inline assumption of 10.2); their integrity is attested by the `stdout_sha256`/`stderr_sha256` already in the chained `result` record, which a verifier recomputes over the files whenever `truncated` is `false`. The retention task deletes a day's capture files together with that day's log file. Because the capture directory is by construction a durable store of whatever the commands printed, the default is off and the `policy_load` warnings (Event Log 1302) name every rule that turns it on.
- **`wrapd verify-audit`** recomputes the whole chain across files, verifies `prev` linkage and each seal's `cumulative_hash`, cross-checks seals against the `WRAP/Operational` Event Log and (relay mode) against the **relay's exported countersign records** (`wrap-relay export-countersigns --host <uri>`, 14.7) — never against the host-side `countersign` copies alone, which whoever holds `host.key` can re-obtain — and reports the first divergence. Absence of a final seal before a `service_start` is reported as an unclean shutdown (and the host writes `unclean_shutdown` at that next start).

---

## 16. Windows service requirements

### 16.1 Service registration

`wrapd` runs as a Windows service registered through the `windows-service` crate (`service_dispatcher`, `service_control_handler`). Its control handler accepts `STOP`, `SHUTDOWN` and `PRESHUTDOWN` (`SERVICE_ACCEPT_PRESHUTDOWN`). SCM failure actions are configured by the installer to restart `wrapd` with backoff: after 5 000, 30 000 and 60 000 ms, with a reset period of 86 400 s (16.13 step 5).

**Service SID.** The installer sets the service SID type to `SERVICE_SID_TYPE_UNRESTRICTED` (`ChangeServiceConfig2(SERVICE_CONFIG_SERVICE_SID_INFO)`; `windows-service` `Service::set_config_service_sid_info`; equivalent `sc sidtype wrapd unrestricted`) **before the first start**. Throughout this document "service SID" means `NT SERVICE\wrapd` (`S-1-5-80-<SHA-1 of "wrapd">`), which is the token **user** under the `virtual` profile and an **enabled group** under `system`. Without the unrestricted SID type a `LocalSystem` service token carries no per-service SID at all, and every allow and deny ACE written for it (5.9, 12.5, 15.1) would be inert, leaving `SYSTEM`'s own ACEs to govern. A deny ACE for this SID is effective even though the `system` token's user is `SYSTEM`, because deny ACEs are evaluated in canonical order before allows. The startup self-test fails fast if the process token does not contain the service SID.

### 16.2 Service identity profiles and decision tree

The installer picks a profile (reported in `hello.service_profile`).

| Profile | Account | Supports `run_as` | Supports `elevated` |
|---|---|---|---|
| `system` (default) | `LocalSystem` | `runner` (default), `restricted` (derived from the runner token), `service`, `user:<name>` | yes (full token of an administrator, 16.3) |
| `virtual` | `NT SERVICE\wrapd` virtual account | `restricted` (default; derived from the service token with restricting SIDs), `service` | no |

`run_as:"service"` — and `user:<name>` for a user who is an administrator — hands agent code a token that can read `host.key`, the ledger and the audit files (the service identity must be able to; an administrator can). `service` is therefore dropped from any rule's effective `run_as_allowed` unless `wrapd.toml` sets `service.allow_service_run_as = true` (13.3, 16.14), and `user:<name>` with an administrator account SHOULD be paired with `elevation_allowed = false` and a pin.

Privilege facts that drive the tree:

- `CreateProcessAsUserW` with an arbitrary other user's primary token needs `SeAssignPrimaryTokenPrivilege` (and usually `SeIncreaseQuotaPrivilege`). An `NT SERVICE\<name>` virtual account holds neither by default (`LOCAL SERVICE` and `NETWORK SERVICE` do, but WRAP does not use them). The check is made against the thread's effective token, so `CreateProcessAsUserW` is always called after `RevertToSelf` (16.4).
- `CreateProcessAsUserW` with a **restricted token derived from the caller's own primary token** (`CreateRestrictedToken` of the service token) does **not** need `SeAssignPrimaryTokenPrivilege`. This is why `virtual` can still offer `restricted`. Under `system`, `restricted` is derived from the runner token instead (never from `LocalSystem`, whose restricted copy would still be `SYSTEM`), and so needs the privilege like `runner` does — which `LocalSystem` holds.
- `CreateProcessWithTokenW` needs `SeImpersonatePrivilege`.
- S4U logon (minting a token for another local user without a password) needs `SeTcbPrivilege` (`LsaRegisterLogonProcess` fails with `STATUS_PORT_CONNECTION_REFUSED` without it), which only `LocalSystem` has among non-interactive service identities. (S4U via the Kerberos package requires a domain; the MSV1_0 S4U path is what WRAP uses.) Fetching a `TokenLinkedToken` as a *primary* token likewise needs `SeTcbPrivilege`; without it the linked token is identification-level and cannot spawn.

Decision tree:

```
Need run_as:user:<name> or elevated (linked admin token)?
  yes -> profile = system (LocalSystem); trim privileges at startup (16.2.1)
  no  -> Need to run children as a reduced version of the service identity only (de-elevation)?
           yes -> profile = virtual (smaller blast radius; restricted + service)
           no  -> either profile; virtual recommended
```

**16.2.1 Privilege trimming (`system` profile).** At startup `wrapd` calls `AdjustTokenPrivileges` to remove every privilege from its process token except `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`, `SeIncreaseQuotaPrivilege`, `SeChangeNotifyPrivilege` and `SeTcbPrivilege` (needed for S4U). `SeDebugPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeTakeOwnershipPrivilege` and the rest are removed. When any loaded policy rule (or host config) enables `scratch_quota_mode = "hard"`, `wrapd` additionally retains `SeManageVolumePrivilege` (without it `AttachVirtualDisk` fails and hard mode could never work), keeps it **disabled**, and enables it only on the thread performing `CreateVirtualDisk`/`AttachVirtualDisk`/`SetVolumeMountPointW`, disabling it again afterwards. Under `virtual` the installer grants the account `SeManageVolumePrivilege` (`LsaAddAccountRights`) when hard mode is configured; otherwise `hello` fails with `policy_denied` as 12.6 states. The retained privilege set is recorded in the `service_start` audit record (`privileges`, 15.5). Trimming reduces the long-running listener's attack surface; agent-facing operations still run under impersonation (16.4), which is the second authorization gate.

### 16.3 Runner account and run_as mechanics

**Logons.** All `runner` and `user:<name>` tokens are obtained with **logon type Batch**: `LsaRegisterLogonProcess` (requires `SeTcbPrivilege`) + `LsaLookupAuthenticationPackage(MSV1_0_PACKAGE_NAME)` + `LsaLogonUser(Batch, MSV1_0_S4U_LOGON {UserPrincipalName = <user>, DomainName = <computer name>})`, which returns a **primary** token directly. The Network logon type is **not** used: it yields an impersonation token that would need `DuplicateTokenEx`, it requires `SeNetworkLogonRight`, and Microsoft's and CIS's baselines deny network logon to local accounts ("Deny access to this computer from the network: Local account"), which `WrapRunner` is. A batch logon requires `SeBatchLogonRight` on the **target** account, which by default only Administrators (and Backup Operators / Performance Log Users on servers) hold; the installer grants it (16.13). `user:<name>` tokens are obtained by S4U **only** — the host has no password for arbitrary users; `LogonUserW` appears solely in the `WrapRunner` fallback below. A logon failing with `STATUS_LOGON_TYPE_NOT_GRANTED` (`0xC000015B`, Win32 1385) is reported as `internal` with message `logon type not granted`, and policy load warns (Event Log 1302) for every `user:<name>` in `policy.toml` that lacks the right.

**One logon per session.** The host performs one S4U logon of `WrapRunner` per session at session open (and one per distinct `user:<name>` on first use in that session). Each logon creates a logon session with its own logon SID (`S-1-5-5-X-Y`); that logon SID is the per-session identity used by the scratch ACL (12.5), the window station and desktop DACLs (16.6) and the children's default DACL. Before the first spawn from a logon, the host sets the token's default DACL (`SetTokenInformation(TokenDefaultDacl)`) to `{logon SID: GENERIC_ALL, service SID: GENERIC_ALL, SYSTEM: GENERIC_ALL, OWNER RIGHTS (S-1-3-4): empty mask}`, so process and thread objects created from it are not openable from another session's children even though they share the `WrapRunner` user SID (the owner's implicit `READ_CONTROL | WRITE_DAC` is removed by the `OWNER RIGHTS` ACE). Two sessions that both run `user:<name>` for the same `<name>` still share that user's files and registry; that is inherent and stated in 3.1.

- `run_as:"runner"` — the `WrapRunner` local account (created at install: no administrators membership; `SeBatchLogonRight`; `SeDenyInteractiveLogonRight`, `SeDenyRemoteInteractiveLogonRight`, `SeDenyNetworkLogonRight`, `SeDenyServiceLogonRight`). Token by S4U as above; the implementation MAY fall back to a DPAPI-protected random password with `LogonUserW(LOGON32_LOGON_BATCH)`. The profile is not loaded (no HKCU); the environment comes from `CreateEnvironmentBlock(runner_token, FALSE)`.
- `run_as:"restricted"` — **never derived from the `LocalSystem` token** (a restricted copy of it would still have user SID `S-1-5-18`, which nearly every DACL grants Full, and Medium integrity blocks only writes, not reads of `host.key`).
  - Under `system`: `CreateRestrictedToken(runner_token, DISABLE_MAX_PRIVILEGE | LUA_TOKEN, SidsToDisable = [BUILTIN\Administrators])`, then `SetTokenInformation(TokenIntegrityLevel, S-1-16-8192)` (Medium). It is a runner token with less, so it needs `SeAssignPrimaryTokenPrivilege` exactly like `runner`, and it shares the session's runner logon SID.
  - Under `virtual`: `CreateRestrictedToken(service_token, DISABLE_MAX_PRIVILEGE | LUA_TOKEN, SidsToDisable = [BUILTIN\Administrators], SidsToRestrict = [Everyone (S-1-1-0), BUILTIN\Users (S-1-5-32-545), the service's logon SID])`, then Medium integrity. Because of the restricting SIDs every access check must pass **twice** — once against the token's normal SIDs and once against the restricting list — so an object is reachable only if its DACL grants `Everyone`, `Users` or that logon SID as well. System directories grant `Users` read/execute, so programs run; `pki`, `ledger`, `audit` and `policy.toml` carry no `Users`/`Everyone` ACE (16.13), so the child is denied even though its user SID is `NT SERVICE\wrapd`, which has Read on `pki`; the scratch directory and the window station/desktop grant the service's logon SID (12.5, 16.6). This is the classic "limited" restricted-token layout and needs no `SeAssignPrimaryTokenPrivilege`, which is why `virtual` can offer it.
  - **Invariant:** no `run_as` value other than `service` may produce a token whose `TokenUser` is `S-1-5-18`; the host asserts `TokenUser ≠ S-1-5-18` and `TokenElevation == 0` on every non-`service`, non-`elevated` token immediately before `CreateProcessAsUserW`, and fails the request with `internal` if the assertion does not hold.
- `run_as:"service"` — the service's own primary token (`LocalSystem` or the virtual account). Policy-gated (`service.allow_service_run_as` in `wrapd.toml`, 13.3, 16.14); the broadest option.
- `run_as:"user:<name>"` — `system` profile only. Windows creates UAC-split (filtered + linked) tokens **only for interactive logons**; a batch or S4U logon of an administrator returns the **unfiltered** full token. The host therefore derives both tokens deterministically:
  1. `T` = the batch S4U logon token. `et = GetTokenInformation(T, TokenElevationType)`.
  2. `et == TokenElevationTypeLimited` (an interactive-style split token was produced): `limited = T`; `full = GetTokenInformation(T, TokenLinkedToken)`, which is a primary token because `wrapd` holds `SeTcbPrivilege` (otherwise it would be identification-level; `DuplicateTokenEx(TokenPrimary)` is the fallback).
  3. `et == TokenElevationTypeFull`: `full = T`; `limited = CreateRestrictedToken(T, LUA_TOKEN | DISABLE_MAX_PRIVILEGE, SidsToDisable = [BUILTIN\Administrators])` with Medium integrity.
  4. `et == TokenElevationTypeDefault`: if `CheckTokenMembership(T, BUILTIN\Administrators)` is true (UAC disabled on the host) treat `T` as Full (step 3); otherwise the user is a standard user — `limited = T` and `elevated:true` → `elevation_unavailable`.
  5. The child receives `limited` unless the request carries `elevated:true` (policy-gated by `elevation_allowed`), in which case it receives `full`. The host verifies `TokenElevation == 0` on `limited` before spawning; a rule with `elevation_allowed = false` can therefore never run an administrator's unfiltered token by accident.
- `execute.elevated:true` — only with `user:<name>` and `elevation_allowed`: the child receives `full` from the pipeline above, non-interactively. If no full token is obtainable (the user is not an administrator) → `elevation_unavailable`.

### 16.4 Impersonation versus tokio (normative)

Every operation performed on behalf of an agent under a non-service token runs inside `tokio::task::spawn_blocking` (or a dedicated impersonation thread pool), bracketed by `ImpersonateLoggedOnUser` and `RevertToSelf` on the **same OS thread** via an RAII guard. No `.await` occurs while impersonating. A debug assertion verifies `RevertToSelf` ran before the blocking task returns. This is required because tokio's work-stealing runtime migrates tasks across threads at every `.await`, and `ImpersonateLoggedOnUser` is per thread; without this rule one session's token (or SYSTEM) could leak into another session's I/O.

Which operations impersonate which token:

- **Under impersonation of the session file identity** (13.4): the authorization opens and canonicalisation for `read_file` and `write_file`, every read of a `read_file` handle, the temporary-file create/write/re-read of a `write_file` transfer, `GetFinalPathNameByHandleW`, the `FileRenameInfoEx`/`MoveFileExW` commit, the append write, `FlushFileBuffers`, the `create_new` claim, and every host-initiated scratch traversal (12.5).
- **Under impersonation of the execute's run-as token**: the authorization open of `execute.program` (`GENERIC_READ | GENERIC_EXECUTE`) and `execute.cwd`, and their canonicalisation.
- **After `RevertToSelf`, with the trimmed service token**: `CreateProcessAsUserW` itself, with the run-as primary token as `hToken`. The `SeAssignPrimaryTokenPrivilege` check is evaluated against the thread's effective token, and neither the `WrapRunner` nor a `user:<name>` token holds that privilege, so calling it while impersonating would fail every default spawn with `ERROR_PRIVILEGE_NOT_HELD` (1314). The OS gate on the image is provided by the preceding impersonated open, which MUST be of the same canonical path that is passed as `lpApplicationName`. Token queries, `SetTokenInformation` and Job Object calls likewise run as the service.

### 16.5 Handle inheritance (normative)

Children are created with a `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` naming exactly the three pipe ends (child stdin read, child stdout write, child stderr write), and `bInheritHandles = TRUE`. Every other handle `wrapd` holds — the session and execute Job Object handles, ledger and audit file handles, other sessions' pipe ends, listening sockets — is created non-inheritable. A startup self-test enumerates `wrapd`'s handles and fails fast if any long-lived handle is inheritable; the same self-test verifies the service SID (16.1), the audit flush (15.1) and the job nesting order (12.3). This, together with `wrapd` being the sole, non-inheritable owner of each Job Object handle, is what makes `KILL_ON_JOB_CLOSE` reap reliably.

### 16.6 Window station and desktop

A non-SYSTEM child in session 0 fails `user32` initialisation (`0xC0000142`, `STATUS_DLL_INIT_FAILED`) unless it can open the service's window station and desktop, and the DACLs must grant the user **or the logon session** of the `hToken` passed to `CreateProcessAsUserW`. At startup `wrapd` obtains its window station and desktop names with `GetUserObjectInformationW(UOI_NAME)` on `GetProcessWindowStation()` / `GetThreadDesktop(GetCurrentThreadId())` and re-opens them by name with `OpenWindowStationW(name, FALSE, READ_CONTROL | WRITE_DAC)` and `OpenDesktopW(name, 0, FALSE, READ_CONTROL | WRITE_DAC | DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS)` — the handles returned by the `Get*` functions are not guaranteed to carry `WRITE_DAC`, so `SetUserObjectSecurity` on them can fail. For each run-as **logon SID** the first time it is used (the session's runner logon at session open; a `user:<name>` logon on first `execute`), the host appends with `SetUserObjectSecurity(DACL_SECURITY_INFORMATION)`:

- to the window-station DACL: `GENERIC_ALL` with `CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE | OBJECT_INHERIT_ACE`, and `WINSTA_ALL` (= `WINSTA_ENUMDESKTOPS | WINSTA_READATTRIBUTES | WINSTA_ACCESSCLIPBOARD | WINSTA_CREATEDESKTOP | WINSTA_WRITEATTRIBUTES | WINSTA_ACCESSGLOBALATOMS | WINSTA_EXITWINDOWS | WINSTA_ENUMERATE | WINSTA_READSCREEN | STANDARD_RIGHTS_REQUIRED`) with `NO_PROPAGATE_INHERIT_ACE`;
- to the desktop DACL: `DESKTOP_ALL` (= `DESKTOP_READOBJECTS | DESKTOP_CREATEWINDOW | DESKTOP_CREATEMENU | DESKTOP_HOOKCONTROL | DESKTOP_JOURNALRECORD | DESKTOP_JOURNALPLAYBACK | DESKTOP_ENUMERATE | DESKTOP_WRITEOBJECTS | DESKTOP_SWITCHDESKTOP | STANDARD_RIGHTS_REQUIRED`).

The ACEs are removed when the logon session ends (session close). `STARTUPINFO.lpDesktop` = `L"<winsta>\\<desktop>"` for every child. Under `virtual` the `restricted` token's logon SID is the service's own, and the host appends the same ACEs for it once at start: a restricted token is granted access only if its restricting SIDs are granted as well, and the service's window station and desktop do not name the logon SID, so without these ACEs every `restricted` child fails `user32` initialisation. An implementation MAY instead pass `lpDesktop = L""`, letting the system create a per-logon-session window station (window station connection rule 3), at the cost of one window station and desktop heap per logon session.

### 16.7 Process creation flags and UAC

Flags: `CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT` (plus `CREATE_SUSPENDED` only in the job-assignment fallback, 12.3). Never `CREATE_NEW_CONSOLE` (there is no "hidden console" trick — `CREATE_NO_WINDOW` is honoured only without `CREATE_NEW_CONSOLE`), never `CREATE_BREAKAWAY_FROM_JOB`. stdio is three anonymous pipes (`CreatePipe`), with only the child ends inheritable (and passed via the handle list). Because no console is attached, console control signalling (`CTRL_C`/`CTRL_BREAK`) is unavailable; termination is `TerminateProcess`/`TerminateJobObject`. No code path ever calls `ShellExecute` with `runas`. UAC consent cannot be displayed in session 0 (no interactive desktop; UI0Detect removed in Windows 10 1803), so WRAP never prompts: elevation is the policy-gated full token of 16.3, and `ERROR_ELEVATION_REQUIRED` becomes `elevation_required`.

### 16.8 Console code page and long paths

The declared default code page is `GetOEMCP()` (not `GetConsoleOutputCP()`, which describes the caller's console; a session-0 service has none and it never describes a redirected child's pipe). The host never transcodes; hashes are over raw bytes (11.6).

Long-path support: `wrapd.exe` embeds an application manifest with `<longPathAware>true</longPathAware>` (a Rust binary needs an explicit build step for this: `build.rs` with `embed-manifest` or `winres`). The manifest is necessary but not sufficient — the opt-in works only when `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled = 1` — so the installer sets `LongPathsEnabled = 1`, and Appendix C (item 4) states that paths longer than 259 characters require it. Independently of that, the `\\?\` prefix is applied after authorization to every file API call, while `lpCommandLine` always carries the plain canonical path as `argv[0]`, and `lpApplicationName` and `lpCurrentDirectory` carry it whenever it names the same file or directory (13.4 step 7).

### 16.9 Firewall (listen mode only)

Install:

```powershell
New-NetFirewallRule -DisplayName "WRAP wrapd" -Direction Inbound -Action Allow `
  -Protocol TCP -LocalPort 9727 -Program "C:\Program Files\WRAP\wrapd.exe" `
  -RemoteAddress 10.20.0.0/24 -Profile Domain,Private
```
or with `netsh`:
```
netsh advfirewall firewall add rule name="WRAP wrapd" dir=in action=allow ^
  protocol=TCP localport=9727 program="C:\Program Files\WRAP\wrapd.exe" ^
  remoteip=10.20.0.0/24 profile=domain,private
```
Uninstall:
```powershell
Remove-NetFirewallRule -DisplayName "WRAP wrapd"
```
```
netsh advfirewall firewall delete rule name="WRAP wrapd"
```
Relay and direct-dial modes create **no** inbound rule (outbound 9728/443 is normally already allowed). The rule is scoped by program and remote address; it is never opened to the Public profile by default.

With `access.enabled = true` the rule follows the network gate (4.5) instead of `--firewall-remote`: `remoteip` is Tailscale's two ranges when `tailscale = true` plus the `allow` list, on **every** profile, since the scope is explicit and Windows often files a Tailscale adapter or an office Wi-Fi under Public. When the gate admits nobody there is no rule. `wrapd network` updates the rule together with `access.toml`.

### 16.10 Shutdown sequences and budgets

The installer MUST call `ChangeServiceConfig2(SERVICE_CONFIG_PRESHUTDOWN_INFO)` to set the preshutdown timeout to 30 000 ms. This is mandatory because since Windows 10 version 1703 (build 15063) the OS default dropped to 10 000 ms (it was 180 000 ms before), and the value is read only at service start; without this call there is too little time to drain. `wrapd` reads the effective value at start and budgets accordingly.

**STOP / PRESHUTDOWN (budget 20 000 ms — `service.drain_budget_ms`, 16.14 — under the 30 000 ms preshutdown window):**

1. Report `SERVICE_STOP_PENDING`, bump `dwCheckPoint` with `dwWaitHint` every 2 000 ms so the SCM does not consider the service hung.
2. Stop listeners. In relay mode stop accepting pairings (`relay_open` is answered `shutting_down`) but keep the relay registration: the final seal of step 7 is countersigned over it.
3. Send `evt goodbye` reason `service_stop`, `grace_ms = kill_grace_ms`, to every connection.
4. Mark every running job's ledger entry `completed` with an exit object whose `reason` is `service_stop` (exit code `0xC000013A`, hashes and counts as captured so far), fsync.
5. Close child stdin; wait `kill_grace_ms` (5 000 ms).
6. `TerminateJobObject` on all jobs.
7. Write final `result` records, a `service_stop` record, a final `seal`, fsync; mirror the seal to the Event Log. In relay mode with countersigning on, send the final seal as `relay_seal`, wait up to 2 000 ms for the answer and append its `countersign` record (14.7, 15.7); then deregister from the relay (`goodbye` reason `service_stop`). This step's 2 000 ms reserve is kept out of the drain budget; the countersignature wait comes on top of it and still ends well inside the 30 000 ms preshutdown window.
8. `close_notify` on every connection; report `SERVICE_STOPPED`.

If the deadline looms at any step, escalate immediately to step 6 (then 7–8). The preshutdown branch MUST reach step 6 within the **effective** preshutdown timeout read at start (not the installed 30 000 ms, which an administrator may have changed), because the SCM proceeds with shutdown when it expires.

**SERVICE_CONTROL_SHUTDOWN (budget ≈ `WaitToKillServiceTimeout`, ~5 000 ms):** because `wrapd` accepts `PRESHUTDOWN`, the SCM normally never sends `SERVICE_CONTROL_SHUTDOWN` to it (a service that registered for preshutdown has already stopped by then). This branch is a fallback for hosts where `SERVICE_ACCEPT_PRESHUTDOWN` could not be set, or where the preshutdown window expired with the service still `STOP_PENDING`: skip `goodbye` and grace; go straight to marking the ledger (`service_stop`), `TerminateJobObject` on all jobs, final audit records + seal + fsync, deregister from the relay without waiting for a countersignature, then stop.

### 16.11 Crash recovery on start

Before accepting connections: `KILL_ON_JOB_CLOSE` has already reaped children; reconcile the ledger (`running` → `completed` with `reason` `service_stop` if clean / `unknown` if unclean; `received` stays `received` → `unknown_outcome` on retry; in-flight `write_file` transfers discarded and their temporary files deleted, 10.7); detect an unclean prior shutdown by the missing final `seal` and write an `unclean_shutdown` audit record and Event Log entry **before** accepting connections; GC orphaned scratch directories under the traversal rules of 12.5 (impersonating a fresh runner logon, never following reparse points, aborting with `scratch_tamper` on an entry that resolves outside the scratch root). Sessions never survive a restart.

### 16.12 Event Log channel

`WRAP/Operational` is a **manifest-based** channel; it cannot be created from the registry, and a classic event source (`RegisterEventSourceW`/`ReportEventW`) cannot write to it, so the two mechanisms are not mixed. The repository ships `wrap.man` (an instrumentation manifest: provider `WRAP-wrapd`, channel `WRAP/Operational`, the events below). The build (`crates/wrapd/build.rs`) runs `mc.exe -um` and embeds the resulting event metadata (`WEVT_TEMPLATE`) and message table (`RT_MESSAGETABLE`) into `wrapd.exe` as a linked `.res`; where `mc.exe` is unavailable or fails it uses the checked-in `mc.exe` output under `crates/wrapd/eventlog/`, but only when that output's recorded SHA-256 matches `wrap.man`, so a stale copy fails the build instead of shipping an inert mirror. The installer runs `wevtutil im wrap.man /rf:<path to wrapd.exe> /mf:<path to wrapd.exe>` and `wevtutil um wrap.man` on uninstall. `wrapd` writes with `EventRegister`/`EventWriteTransfer` (`windows` crate, `Win32::System::Diagnostics::Etw`) using descriptors generated from the manifest. Every event carries its payload (for a seal: `seq`, `cumulative_hash`, `count`) as **event strings**, so a collector can verify it without the message file.

| Event id | Level | Mirrors |
|---|---|---|
| 1101 | Information | every `seal` (`seq`, `cumulative_hash`, `count`) |
| 1102 | Error | `unclean_shutdown` |
| 1201 | Warning | `auth_fail` (rate-limited per source), including `crl_stale` |
| 1202 | Warning | `auth_fail` reason `cert_time` (clock problem on an agent) |
| 1301 | Error | `policy_load` with `ok:false` |
| 1302 | Warning | policy load warnings (13.3, 13.5, 16.3) |
| 1303 | Information | `policy_load` with `ok:true` |
| 1401 | Information / Error | `crl_load` |
| 1501 / 1502 | Information | `session_open` / `session_close` |
| 1503 | Warning | `session_takeover` (rate-limited per principal) |
| 1504 | Error | takeover cap reached (8.3) |
| 1601 | Information | `kill_process` |
| 1701 | Error | `scratch_tamper` |
| 1801 | Warning | this host was superseded at the relay (14.5) |

Windows Event Forwarding to an off-box collector is the documented deployment requirement that turns the mirror into real tamper evidence (15.1).

### 16.13 Install checklist

1. Create `WrapRunner` (no admin). Grant `SeBatchLogonRight`; grant `SeDenyInteractiveLogonRight`, `SeDenyRemoteInteractiveLogonRight`, `SeDenyNetworkLogonRight` and `SeDenyServiceLogonRight` (`LsaAddAccountRights`). 1b. For every `user:<name>` in `policy.toml` grant `SeBatchLogonRight` (policy load warns, Event Log 1302, for any that lacks it).
2. Lay down `%ProgramData%\WRAP\` with subdirectories `pki`, `ledger`, `retention` (11.7), `audit`, `audit\capture` (15.9), `sessions` and the files `policy.toml` and `wrapd.toml` (16.14). **Disable inheritance** on `%ProgramData%\WRAP` and set explicit ACLs: `WRAP`, `pki`, `policy.toml`, `wrapd.toml`, `ledger`, `retention`, `audit` carry **no** ACE for `Users`, `Authenticated Users`, `Everyone`, `WrapRunner` or any run-as identity (the `%ProgramData%` default grants `Users` read plus create-file/create-folder, which would otherwise propagate and let agent children read `policy.toml`, the audit files, the ledger and captured output); `pki` as in 5.9; `policy.toml`, `wrapd.toml`, `ledger` and `retention` writable by `Administrators`, `SYSTEM` and the service identity only (the service needs write on `ledger` and `retention`); `audit` and `audit\capture` exactly as in 15.1 and 15.9; `sessions` service identity and `SYSTEM` only, each scratch directory granting its session logon SID (12.5).
   2b. Create the local group **`WRAP Audit Operators`** — empty by default; operators add break-glass administrators to it and nothing else, since it is the only identity besides `SYSTEM` that may delete or rewrite audit files (15.1) — and the local service account **`WrapAuditRetention`**: a member of `WRAP Audit Operators` and of no other group, granted `SeBatchLogonRight` and denied interactive, remote-interactive and network logon (`SeDenyInteractiveLogonRight`, `SeDenyRemoteInteractiveLogonRight`, `SeDenyNetworkLogonRight`). Its password is random, generated by the installer and handed to the Task Scheduler for the `WRAP Audit Retention` task (step 6), which keeps it as an LSA secret; the installer retains no copy and rotates it on every upgrade. On a domain-joined host a group Managed Service Account MAY take the place of the local account. A scheduled task runs as an account, not as a group, which is why the group alone is not enough; and the account is deliberately not `SYSTEM`, because under the `system` profile `SYSTEM` is the very identity the deny ACEs of 15.1 are kept separate from — running retention as `SYSTEM` would void "retention is performed by another actor".
3. Install host key/cert and the CA certificates; (relay mode) relay CA and relay pin.
4. Install `policy.toml`.
5. Register the service with the chosen profile; set the service SID type to `SERVICE_SID_TYPE_UNRESTRICTED` (16.1); set the failure actions to restart after 5 000, 30 000 and 60 000 ms with a reset period of 86 400 s (`sc failure wrapd reset= 86400 actions= restart/5000/restart/30000/restart/60000`, 16.1); call `ChangeServiceConfig2(SERVICE_CONFIG_PRESHUTDOWN_INFO, 30000)`; under `virtual` with hard quota configured, grant `SeManageVolumePrivilege` (16.2.1).
6. Install the `WRAP/Operational` manifest (`wevtutil im wrap.man ...`, 16.12); configure Windows Event Forwarding. Install the `WRAP Audit Retention` scheduled task (15.9), running as `WrapAuditRetention` (step 2b).
7. Listen mode only: create the firewall rule (16.9). Set `LongPathsEnabled = 1` (16.8).
8. Ensure `w32time` is running and synchronised (short-lived certificates and the id time window make a correct clock mandatory, 5.8).
9. Start the service; confirm a `service_start` (genesis on first start) audit record and Event Log entry.

### 16.14 Host and relay configuration (normative)

**Files.** The host reads `%ProgramData%\WRAP\wrapd.toml` (or the path given by `wrapd --config <path>`); the relay reads `<relay data dir>\wrap-relay.toml` (`wrap-relay --config <path>`; the default data directory is `/var/lib/wrap-relay` on Linux and `%ProgramData%\WRAP-Relay` on Windows). Both are TOML, for the reasons of 13.1, and carry the ACL of `policy.toml` (16.13 step 2: writable by Administrators and SYSTEM, readable by the service identity, no `Users` ACE). Both are read **once, at start**: there is no hot reload of these files, and a change takes effect at the next service start. The files that *are* watched and hot-reloaded are exactly `policy.toml` (13.8), the CRLs (5.7), `host.crt`/`host.key` (5.10) and the relay pairing ACL (14.6). An unknown key, a table that belongs to another `host.mode`, a missing required key, or a value outside the Min / Max column of section 18 is a **startup error** — the service stops with an Event Log entry and a non-zero exit code — so that a typo can never silently leave a default in force. Every key has the default of section 18, so a minimal file is a few lines. Relative paths resolve against `host.data_dir` (host) or `relay.data_dir` (relay). The identity of the host and of the relay is **not** a configuration key: it is the SAN URI of the certificate named under `[tls]` (5.2), and a certificate with zero or several `wrap://` URI SANs is a startup error.

**`wrapd.toml` — complete example.** Every key is shown at its default unless noted; exactly one of `[listen]`, `[[direct_dial.endpoints]]` or `[relay]` is present, matching `host.mode`:

```toml
[host]
mode     = "listen"                         # "listen" | "direct_dial" | "relay" (15.5 service_start.mode)
data_dir = 'C:\ProgramData\WRAP'            # ledger\, retention\, audit\, sessions\, pki\ and policy.toml live under it

[listen]                                    # mode = "listen" only
bind           = "0.0.0.0:9727"             # "[::]:9727" for IPv6; port 1..65535
preauth_per_ip = 16                         # 12.8

# [[direct_dial.endpoints]]                 # mode = "direct_dial" only; one table per agent endpoint (4.2)
# addr      = "10.20.0.15:9729"             # host:port the host dials
# principal = "wrap://agent/ci-07"          # the only principal accepted on that socket (auth_fail endpoint_principal)

# [relay]                                   # mode = "relay" only (section 14)
# addr            = "relay.example:9728"
# uri             = "wrap://relay/edge-01"  # expected SAN URI of the relay certificate (5.6 ExpectedUri)
# pins            = []                      # optional set of relay leaf fp (5.4)
# countersign     = true                    # 14.7
# register_ttl_ms = 60000                   # ttl_ms sent in relay_register (clamped by the relay to 10000..120000)

[tls]
host_cert               = 'pki\host.crt'    # leaf followed by Hosts-CA (5.9); its SAN URI is the host identity
host_key                = 'pki\host.key'    # PKCS#8 PEM
agents_ca               = 'pki\agents-ca.crt'
relays_ca               = 'pki\relays-ca.crt'   # relay mode only
root                    = 'pki\root.crt'    # relay mode only (anchor of the outer verification, 5.1)
# agents_crl            = 'pki\agents.crl'  # absent = no CRL; RECOMMENDED in production (5.7); fail-closed once set
min_version             = "1.2"             # "1.2" | "1.3" (5.11)
agent_max_lifetime_days = 30                # 5.5
handshake_timeout_ms    = 10000             # 12.8
notbefore_tolerance_ms  = 300000            # 5.8
crl_this_update_tolerance_ms = 300000       # 5.7
crl_max_staleness_ms    = 86400000          # 5.7
crl_reload_ms           = 600000            # 5.7

[limits]                                    # host-wide timers and caps (NOT the per-rule policy limits of 13.3)
max_total_sessions    = 64
max_header            = 65536
max_payload           = 1048576
output_chunk_bytes    = 262144
ring_buffer_bytes     = 4194304
output_retention_ms   = 3600000
heartbeat_ms          = 20000
grace_ms              = 120000              # MUST be >= backoff_cap_ms
kill_grace_ms         = 5000
idle_timeout_ms       = 1800000
write_idle_timeout_ms = 600000
write_stall_ms        = 30000
host_op_timeout_ms    = 30000
hello_deadline_ms     = 5000
takeover_cap          = 3
takeover_window_ms    = 600000
ledger_ttl_ms         = 86400000
skew_allowance_ms     = 3600000
ledger_gc_ms          = 600000
quota_walk_ms         = 5000
backoff_base_ms       = 1000                # every dialer in this process (direct-dial, relay)
backoff_cap_ms        = 30000

[audit]
seal_interval_ms = 60000
rotate_bytes     = 268435456
retention_days   = 90                       # read by the WRAP Audit Retention task (15.9)

[service]
allow_service_run_as = false                # 13.3, 16.2
drain_budget_ms      = 20000                # 16.10

[enroll]                                    # client-initiated pairing (5.10); listen mode only
enabled        = false                      # true: a connection without a client certificate may send enroll / enroll_poll
max_pending    = 16                         # pending requests kept at once
pending_ttl_ms = 900000                     # a request waits this long for `wrapd pair approve`
pickup_ttl_ms  = 3600000                    # an issued certificate waits this long to be picked up

[access]                                    # access keys and the network gate (4.5, 5.12); listen mode only
enabled        = false                      # true: access.toml says which keys authenticate and who may connect
```

`[enroll]` and `[access]` are honoured in listen mode only: `enabled = true` under `host.mode = "relay"` or `"direct_dial"` is a startup error (4.5, 5.10). The service identity profile (`system` / `virtual`, 16.2) is not in the file: it is the account the installer registered the service under, which `wrapd` reads from its own token at start and reports in `hello.service_profile`.

**`wrap-relay.toml` — complete example:**

```toml
[relay]
bind             = "0.0.0.0:9728"
data_dir         = "/var/lib/wrap-relay"    # audit/ and pki/ live under it (14.7)
# pairing_acl    = "pairing-acl.toml"       # 14.6; absent = every authenticated agent may reach every host
pairing_ttl_ms   = 30000                    # 14.5
register_drop_ms = 60000                    # 14.5: registration dropped this long after the last control frame
relay_idle_ms    = 1800000                  # 14.5: splice torn down after this long without bytes

[tls]
cert                 = "pki/relay.crt"      # leaf followed by Relays-CA; its SAN URI is the relay identity
key                  = "pki/relay.key"      # PKCS#8 PEM, ECDSA P-256 (the countersigning key, 14.7)
hosts_ca             = "pki/hosts-ca.crt"   # client-verifier trust anchors (14.1)
agents_ca            = "pki/agents-ca.crt"
# hosts_crl          = "pki/hosts.crl"      # 5.7; each fail-closed once set
# agents_crl         = "pki/agents.crl"
min_version          = "1.2"
handshake_timeout_ms = 10000

[limits]                                    # 14.6
connect_per_agent = 10                      # relay_connect per agent principal per rate_window_ms
register_per_host = 6                       # relay_register per host_id per rate_window_ms
rate_window_ms    = 60000
pending_per_host  = 16
pending_per_agent = 4
spliced_per_host  = 64
max_connections   = 4096
first_frame_ms    = 5000

[audit]
rotate_bytes   = 268435456
retention_days = 90
```

The relay's audit directory follows 15.1 in spirit (append-only for the relay's own identity, deletion by another actor); on Linux that is a matter of file-system ownership and mode in the deployment, which this document does not prescribe.

Appendix A documents both files in the schema as `config_file` and `relay_config_file` (documentation models, like `policy_file`); the test harness (`test/host.Dockerfile`, `test/vm.ps1`) writes them from the templates above (20.1).

### 16.15 `wrapd setup`

`wrapd setup`, run elevated, turns a machine into a host that agents reach with access keys (5.12). It

1. chooses the network gate (4.5): `--network auto` (default) admits the tailnet when this machine has a Tailscale address and the `--allow` list otherwise; `tailscale` and `direct` force one. `direct`, or `auto` without Tailscale, with no `--allow` is an error, never an open port;
2. generates the host key when the host has none (ECDSA P-256, self-signed, `wrap://host/<name>`, `--name` or the computer name);
3. writes `wrapd.toml` with `[access] enabled = true` (an existing file keeps every other setting and its comments) and `access.toml`;
4. stops the service, copies `wrapd.exe` and its Event Log manifest to `%ProgramFiles%\WRAP`, runs the checklist of 16.13 and starts the service.

Run again it keeps the host key, the access keys, the policy and, unless `--network` or `--allow` is given, the network gate. `--dry-run` prints the plan. `wrap-host.exe` (`host-app/`) is a window over `setup`, `key`, `network` and `status`.

---

## 17. Client requirements (WrapClient)

### 17.1 Normative rules

A conforming client MUST:

1. Own all protocol state. It mints every request id (7.3); the caller never supplies or sees one.
2. Retry a transient failure by re-sending a request with the same `op`, the same `id`, a body whose canonical JSON is identical (same field values; absent and `null` are equivalent; key order is irrelevant) and the identical payload bytes, across a transparent reconnect and resume. `seq` and `ts` are per-frame fields and MUST be fresh: `seq` continues the current connection's counter (6.4 — a stored frame re-sent verbatim after a reconnect is a `frame_error`) and `ts` is the time of the retry. The module MUST build retries from its own stored request body (or stored envelope JSON minus `seq`/`ts`), never from a parsed copy of a frame. It retries only errors whose `err.retryable` is `true`, with full-jitter exponential backoff (base 1 000 ms, cap 30 000 ms) up to a configurable count (default 5).
3. Never auto-retry `unknown_outcome`, `id_too_old` or `id_conflict`: surface them as the terminal exception type `WrapOutcomeUnknownException` (never retried); `id_conflict` is raised as `WrapIdConflictException`, a subclass of `WrapOutcomeUnknownException`, so one `catch` covers all three while the code stays distinguishable. Map other non-retryable `err.code` values to typed exceptions (17.4). Never reissue, under a new id, an `execute` whose exit `reason` is `session_closed`, `service_stop` or `unknown` (9.2): return the object and let the caller verify.
4. Track per-job per-channel cursors and resume with them (`hello.resume_streams`, `stream_output`).
5. Read with a `Read-Exact` loop over `SslStream.Read` (short reads, no `Peek`); parse big-endian lengths by byte reversal on 5.1 or `BinaryPrimitives` on 7; verify magic and version on every frame and treat a violation as fatal.
6. Serialise with `ConvertTo-Json -Compress -Depth 10` and parse with a parser that keeps every JSON string a string: `ConvertFrom-Json` qualifies on Windows PowerShell 5.1 and with `-DateKind String` on PowerShell 7.5+, but not on PowerShell 7.0–7.4, which turns any string that looks like a timestamp into a `[datetime]` whose original text no coercion can recover (a `label` of `2026-10-27T10:00:00Z` would come back as `10/27/2026 10:00:00`); a module that supports those versions ships its own parser (the reference module compiles one, which also gives both editions the same numeric types); keep envelopes ≤ 6 deep; never place `byte[]` in JSON; send `ts` as integers and keys as lower_snake; normalise `PSCustomObject` vs `Hashtable` access through one helper. That helper MUST coerce every string-typed field with `[string]` before comparing or logging it — on PowerShell 7 any string whose value happens to look like a timestamp (`label`, `err.message`, `cmdline`, `client`, `reason`, paths) arrives as `[datetime]` — and MUST normalise every numeric field with `[int64]` (`[uint64]` for `start_ft`), because the parsers return `Int32`/`Int64`/`Decimal` on 5.1 and `Int64`/`BigInteger` on 7 (`start_ft` is exact as `Int64` on both). Retries are built from the module's stored request body, never from a parsed frame (rule 2).
7. Load the agent PFX with `UserKeySet`/`MachineKeySet` (never `EphemeralKeySet`) or select from the certificate store by thumbprint; install a `LocalCertificateSelectionCallback` that returns the configured certificate.
8. Validate the host certificate with a per-connection callback from `New-WrapValidationCallback` (5.6); pass the protocol argument chosen once per process by the rule of 5.11 (`SslProtocols.None` when the system-default switch is on, exactly `Tls12` under the pre-4.7 compatibility quirk) with a non-empty `targetHost`. Use the **synchronous** `AuthenticateAsClient`, `Read`, `Write` and `ShutdownAsync().GetAwaiter().GetResult()`: the asynchronous and Begin/End variants invoke the PowerShell scriptblock callbacks on threads without a runspace, where they fail and every handshake is rejected.
9. Set **both** `ReadTimeout` and `WriteTimeout` to 3 × `heartbeat_ms` during a call (60 000 ms before `hello` has returned) and treat a write timeout exactly like a read timeout or an `IOException`: a dead connection (reconnect + resume + retry the same id).
10. Answer host `heartbeat` requests from inside the read loop; send its own only when idle (`Test-WrapSession`). 10a. The `-Stream` scriptblock runs on the read path: the module MUST either keep each invocation shorter than `heartbeat_ms` and answer pending heartbeats between invocations, or pump the socket from a second runspace (the reader runspace of 17.8, which answers heartbeats itself and lets `-Stream` run as long as it likes).
11. Operate correctly when strictly sequential; multiplexing by id is optional. A strictly sequential module SHOULD keep a background reader while any job of the session is running (on PowerShell 5.1: the reader runspace of 17.8 — a second runspace that owns `Read`, a bounded queue towards the caller and a write lock shared with it) so that heartbeats are answered and output is drained; if it does not, the host will detach the connection after 3 × `heartbeat_ms` (8.4 rule 7) and the module MUST implement the transparent reconnect of 17.5 on the next call.
12. Send `close_notify` with `ShutdownAsync()` before closing on every orderly disconnect (after the `goodbye` response, and in `Disconnect-WrapSession`); never on a connection it already considers dead (17.5 step 1). `Close()`/`Dispose()` alone send nothing (6.6).

### 17.2 Connection and certificate selection

```powershell
# $conn is a per-connection object: its ClientCertificate, the host config for New-WrapValidationCallback
# (TrustChain, RootFp, IssuerFp, ExpectedUri, Pins) and nothing shared with any other connection.
$cert = $conn.ClientCertificate
$selection = [System.Net.Security.LocalCertificateSelectionCallback]{
    param($sender, $targetHost, $localCerts, $remoteCert, $acceptableIssuers)
    return $cert                                     # always the configured leaf; do not let SChannel choose
}.GetNewClosure()
$validation = New-WrapValidationCallback -Config $conn.HostValidationConfig   # 5.6: private, immutable copy
$ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $validation, $selection)
$ssl.AuthenticateAsClient($hostName, $certCollection, $script:WrapTlsProtocols, $false)   # synchronous (rule 8)
```

`$script:WrapTlsProtocols` is computed once at module import by the rule of 5.11 (it is the only process-wide TLS setting; everything that identifies a peer is per connection). `$certCollection` is an `X509CertificateCollection` holding the agent leaf (loaded as in 5.9). `$hostName` is the `<name>` from the expected host URI. In relay mode the inner `SslStream` is constructed over the outer `SslStream`, each with its own callback instances (14.10).

### 17.3 Read-Exact and framing

```powershell
function Read-WrapExact([System.IO.Stream]$s, [int]$n) {
    $buf = New-Object byte[] $n; $off = 0
    while ($off -lt $n) {
        $r = $s.Read($buf, $off, $n - $off)
        if ($r -le 0) { throw [System.IO.EndOfStreamException]::new('wrap: connection closed') }
        $off += $r
    }
    return ,$buf
}
function Read-WrapFrame([System.IO.Stream]$s) {
    $h = Read-WrapExact $s 12
    if ($h[0] -ne 0x57 -or $h[1] -ne 0x52 -or $h[2] -ne 0x50 -or $h[3] -ne 0x01) { throw 'wrap: bad frame magic/version' }
    $hdrLen = Get-WrapUInt32BE $h 4
    $payLen = Get-WrapUInt32BE $h 8
    if ($hdrLen -lt 1 -or $hdrLen -gt 65536 -or $payLen -gt 1048576) { throw 'wrap: frame caps exceeded' }
    $json = [System.Text.Encoding]::UTF8.GetString((Read-WrapExact $s $hdrLen))
    $pay  = if ($payLen -gt 0) { Read-WrapExact $s $payLen } else { ,([byte[]]@()) }
    return @{ env = ($json | ConvertFrom-Json); pay = $pay }
}
function Get-WrapUInt32BE([byte[]]$b, [int]$o) {
    return ([uint32]$b[$o] -shl 24) -bor ([uint32]$b[$o+1] -shl 16) -bor ([uint32]$b[$o+2] -shl 8) -bor [uint32]$b[$o+3]
}
```

Writing mirrors this: `ConvertTo-Json -Compress -Depth 10`, UTF-8 encode, assemble the 12-byte header with big-endian lengths, write header + envelope + payload, `Flush`.

### 17.4 Exception mapping

| `err.code` | Exception type | Auto-retried |
|---|---|---|
| `busy`, `limit_exceeded`, `timeout`, `shutting_down`, `resume_failed` | `WrapRetryableException` | yes (backoff) |
| `unknown_outcome`, `id_too_old` | `WrapOutcomeUnknownException` | **never** |
| `id_conflict` | `WrapIdConflictException` (subclass of `WrapOutcomeUnknownException`) | never |
| `id_in_future` | `WrapClockException` (the client clock is more than `skew_allowance` ahead of the host; nothing ran, but a new id would be rejected too until the clock is fixed) | never |
| `policy_denied`, `path_denied` | `WrapPolicyException` | never |
| `not_found`, `exists` | `WrapNotFoundException` / `WrapExistsException` | never |
| `auth_failed`, `auth_clock`, `revoked`, `unsupported_version` | `WrapAuthException` | never |
| `elevation_required`, `elevation_unavailable` | `WrapElevationException` | never |
| `quota_exceeded`, `out_of_order`, `stale_target`, `cancelled`, `bad_request`, `frame_error`, `internal`, `superseded` | `WrapProtocolException` (code in a property) | never |
| (no code) `evt goodbye` reason `superseded` on a connection this client did not itself replace | `WrapTakeoverException` | never (17.5) |
| (no code) `evt goodbye` reason `policy`, `revoked` or `limit` | `WrapSessionClosedException` (`Code` = the reason), raised for every call still in flight after the drain of 17.5; the session object becomes unusable until `Connect-WrapSession` is called again | never: these end the session, and a reconnect would meet `policy_denied`, a failed handshake or the takeover cap respectively |
| (no code) `evt goodbye` reason `service_stop` | no exception of its own: a call whose terminal frame arrives during the drain returns normally (an `execute` returns its exit object with `Reason` `service_stop`, which the module never reissues); a call still in flight afterwards follows 17.5 from step 1 | reconnect with backoff, `resumed:false` expected, ledgered ids re-sent (17.5 step 5) |

A read timeout or `IOException` is not an `err`; it triggers reconnect + resume + retry of the same id for a retryable in-flight request, and `WrapOutcomeUnknownException` for a side-effecting request whose outcome the ledger reports as unknown after resume. Every exception type exposes the `err.code` (or the goodbye reason) in a `Code` property.

### 17.5 Reconnect and resume algorithm

**Drain after a host `goodbye`.** On any `evt goodbye` the module stops sending on that connection (the host answers anything further with `shutting_down`), keeps reading until the host's `close_notify` or EOF for at most `grace_ms + 5 000 ms` (the grace the event announced plus the read window of 6.6), dispatching the responses and `exit` events that still arrive — for `policy`, `revoked`, `limit` and `service_stop` those include the `exit` events of the jobs the host terminates after its kill grace (8.6 step 3) — then answers the host's `close_notify` with its own (`ShutdownAsync`, 6.6) and closes the socket. What follows depends on the reason: `idle` → the steps below (transparent resume); `superseded` → step 0; `policy`, `revoked`, `limit` → `WrapSessionClosedException` for every call still in flight and no reconnection (17.4); `service_stop` → the steps below from step 1, both for the calls still in flight and for the next call on the session.

On a dead connection during a call (read or write timeout, `IOException`, EOF without `goodbye`, `evt goodbye` with reason `idle`, or — after the drain — `evt goodbye` with reason `service_stop`):

0. If the connection ended with `evt goodbye` reason `superseded` and this client did **not** itself open the replacing connection, do **not** resume: raise `WrapTakeoverException` and mark the session object unusable until the operator reconnects explicitly (`Connect-WrapSession` again). Two holders of one credential must not ping-pong a session, and a stolen key must not get a silent takeover that includes `write_stdin` into the victim's running job.
1. Close the socket (do not reuse a timed-out `SslStream`; do not attempt `ShutdownAsync` on it).
2. Reconnect the transport (listen: redial; relay: re-pair; direct-dial: await a new inbound dial).
3. Send `hello` with `resume_sid` = the current `sid` and `resume_streams` = the cursors of every job the caller still awaits.
4. If `resumed:true`: for each in-flight request, re-send it with the same `op`, `id`, body and payload and a fresh `seq`/`ts` (17.1 rule 2). `execute` retries re-attach or return the stored result; `write_file`/`write_stdin` retries return stored responses; reads re-read.
5. If `resumed:false` (grace expired, a `service_stop` goodbye, or a restart): the session is new. Re-send ledgered requests with their original ids anyway — the host-global ledger still answers them correctly (stored result, or `unknown_outcome`). Non-ledgered requests simply run again. An in-flight `write_file` transfer does not survive this (9.6): the retried chunks come back `not_found`, and the module restarts the transfer with a new `write_id` from offset 0, or, if its `final` had already been committed, receives `committed:true` and is done.
6. Surface `unknown_outcome`/`id_too_old` as `WrapOutcomeUnknownException`; do not retry.

### 17.6 Module surface

| Cmdlet | Key parameters | Returns |
|---|---|---|
| `Connect-WrapSession` | `-Host <uri or host:port>`, `-Mode Listen\|Relay\|Wait`, `-Relay <host:port>`, `-ListenPort <n>` (Wait), `-Certificate <X509Certificate2 or PFX path>`, `-TrustRoot <dir>` (or `-Root`/`-HostsCA`/`-RelaysCA`, below), `-HostPin <fp...>`, `-RelayPin <fp...>`, `-MaxRetries <n>` (default 5) | a session object |
| `Disconnect-WrapSession` | `-Session` | — |
| `Invoke-RemoteExecute` | `-Program/-Args` or `-Shell cmd\|powershell\|pwsh -Command`, `-Stream <scriptblock>`, `-TimeoutSec`, `-RunAs`, `-Elevated`, `-WorkingDirectory`, `-Env`, `-Stdin` | object `{ExitCode, StdOut, StdErr, Reason, Truncated, DurationMs, JobId}` |
| `Get-RemoteFile` | `-Path`, `-Destination` or `-AsBytes` | file or bytes |
| `Send-RemoteFile` | `-Path`, `-Destination`, `-Mode` | commit result |
| `Get-RemoteProcess` | `-Scope`, `-Name`, `-IncludeCommandLine` | process list (help states default scope is the session) |
| `Stop-RemoteProcess` | `-Id` or `-JobId` (fetches the start-time guard itself) | kill result |
| `Send-RemoteInput` | `-JobId`, `-Text`/`-Bytes`, `-Close` | write result |
| `Test-WrapSession` | `-Session` | liveness bool |
| `Get-WrapPolicy` | `-Session` | the `hello.policy` object |
| `Start-WrapListener` | `-ListenPort`, `-Host <uri>`, `-Certificate`, `-TrustRoot`, `-HostPin` | the long-running direct-dial form: binds the port and, on each inbound dial from the host named by `-Host`, runs the TLS client handshake and hands out a session; it can hand out successive sessions |
| `Request-WrapEnrollment` | `-Host <addr:port>` (alias `-Target`), `-HostUri`, `-TrustRoot <dir>` (or `-Root`/`-HostsCA`), `-HostPin`, `-Name <agent name>` (default: the computer name, lower-cased and sanitised to 5.3), `-TimeoutSec` (default 900), `-OnToken <scriptblock>` (receives the display token and a hashtable with the request id, the host's expiry and this command's own deadline; the default prints it with the instruction to run `wrapd pair approve <token>` on the host, and says so when the command gives up before the host drops the request), `-OnKeyCreated <scriptblock>` (receives the key container's name and provider right after it is created, before anything is sent, so a caller that may kill the command can delete it), `-PollSeconds` (default 3), `-KeyAlgorithm ECDSA|RSA` (default ECDSA), `-PassThru` | `{Thumbprint, Principal, NotAfter, Certificate}`: pairing (5.10): generates a persisted, non-exportable key in the user KSP and a PKCS#10 request, sends `enroll` over a certificate-less connection with the host validation of 5.6, polls `enroll_poll` until `issued` (then installs the certificate in `Cert:\CurrentUser\My`), `denied` (`WrapPolicyException`, `policy_denied`), `not_found` after a `pending` (`WrapProtocolException`) or the timeout; a host that drops the certificate-less connection before answering `enroll` (no `[enroll]`: under TLS 1.3 the handshake completes and the refusal arrives on the first frame) is `WrapAuthException` `auth_failed` naming `[enroll] enabled = true`; the key is deleted on failure |

`Invoke-RemoteExecute` without `-Stream` buffers output and returns it in `StdOut`/`StdErr`; with `-Stream` it invokes the scriptblock per `output` chunk (on the read path, 17.1 rule 10a) and still returns the terminal object. `-Shell powershell` injects the UTF-8 prelude and declares `codepage` 65001 (11.5). The returned `Reason` is the exit `reason` of 9.2; `session_closed`, `service_stop` and `unknown` mean the work's side effects are indeterminate, and the module never reissues such a command on its own.

**Trust material (`-TrustRoot`).** `-TrustRoot <dir>` names a directory holding `root.crt`, `hosts-ca.crt` and, for relay mode, `relays-ca.crt`: PEM, exactly one certificate per file, the file names of 5.9. The module computes `RootFp` from `root.crt`, `IssuerFp` from `hosts-ca.crt` for the inner callback and from `relays-ca.crt` for the outer one, and sets `TrustChain = {that intermediate, root}` (5.6). The class of an intermediate is decided **only** by the file it came from — never by its Subject (5.2 only recommends subjects) and never by trying which certificate of a bundle signed the leaf, which would re-open exactly the weakening 5.6 forbids. The module MUST refuse to start a connection (before any socket is opened) if a required file is missing, if any file holds more or fewer than one certificate, or if `hosts-ca.crt` (or `relays-ca.crt`) is not issued by `root.crt`; it checks issuance with the chain build of 5.6 applied to the intermediate (`ExtraStore = {root}`, accepted only with `ChainElements.Count` equal to 2, every status `NoError` or `UntrustedRoot`, and element 1's `fp` equal to `RootFp`). An Agents-CA certificate placed in the directory under any name is simply never used. The explicit parameters `-Root`, `-HostsCA` and `-RelaysCA` (each an `X509Certificate2` or a PEM path) MAY be given instead of `-TrustRoot`, under the same rules.

**`-Mode Wait` versus `Start-WrapListener`.** `Connect-WrapSession -Mode Wait -ListenPort <n> -Host <uri>` is sugar for `Start-WrapListener`: it binds the port, blocks until **one** inbound dial from the host named by `-Host` arrives (16.14 `direct_dial.endpoints`), verifies the dialling host like any other (its SAN URI must equal `-Host`), returns that session and stops listening. `Start-WrapListener` is the long-running form that keeps the port and hands out successive sessions, one per inbound dial. A session obtained either way is the same object, and reconnects (17.5 step 2) by awaiting the host's next dial.

### 17.7 Cmdlet wire behaviour (normative)

What a cmdlet puts on the wire is part of the request body, hence of the argument digest (10.2) and of the audit `args` (15.5); two builds of the module MUST therefore produce identical bytes for the same call.

- **`-Shell`.** `-Shell cmd|powershell|pwsh` sends `program` as the **bare name** `cmd.exe`, `powershell.exe` or `pwsh.exe`, which the host resolves only against literal `exec_allowlist` entries (13.5), so the shell must be allowlisted by full path. The code page is declared as `65001`.
  - `powershell` and `pwsh`: `args = ["-NoProfile", "-NonInteractive", "-Command", <prelude> + <Command>]`, `raw_cmdline = null`, where `<prelude>` is exactly
    `$u=New-Object System.Text.UTF8Encoding $false;[Console]::OutputEncoding=$u;$OutputEncoding=$u;`
    (no BOM: `[Text.Encoding]::UTF8` carries a preamble). `-ExecutionPolicy` is not passed; the host's execution policy is the operator's business.
  - `cmd`: `args = []` and `raw_cmdline` exactly `/d /s /c "chcp 65001>nul && cmd.exe /d /s /c "<Escaped>""` (`/s` makes each `cmd.exe` strip only the outer quotes; `/d` skips AutoRun). The second `cmd.exe` is required: `cmd.exe` fixes a command line's output code page before running it, so `chcp 65001>nul && <Command>` on one line still writes `<Command>`'s output in the previous OEM code page, while a `cmd.exe` started after the `chcp` writes UTF-8. Because the first `cmd.exe` parses the line once before the second runs it, `<Escaped>` is `<Command>` with a `^` inserted before every `^ & | < > ( )` that lies outside double quotes, the quote state being tracked from the opening quote just before `<Command>` (so `findstr "^"` becomes `findstr "^^"`); the first pass removes exactly those carets and the second `cmd.exe` parses `<Command>` as written. `%VAR%` references are expanded by the first pass, as they would be by a single `cmd.exe`.
- **`-Program`/`-Args`.** Sent verbatim as `program` and `args`; `raw_cmdline` only when the caller passes `-RawCommandLine`. `codepage` = `-CodePage` when given, else `hello.host.codepage`; the module always sends an explicit value.
- **`-Stdin <string>`** is encoded with the job's declared code page and sent as the `stdin:"inline"` payload; `-Stdin <byte[]>` is sent as is; `-StdinStream` opens `stdin:"stream"` for `Send-RemoteInput`.
- **`Send-RemoteInput -Text`** encodes with the job's declared code page (the value the module sent in `execute.codepage`), appends nothing unless `-NewLine` (which appends `\r\n`), and sends one `write_stdin` per call, awaiting the response before the next (9.4); text longer than 1 048 576 encoded bytes is split into consecutive chunks at byte boundaries. `-Bytes` sends the bytes as is; `-Close` sets `close:true` (allowed with an empty payload).
- **`Get-RemoteFile`** writes `chunk` payloads in `seq` order to `<Destination>.wrap-part`, verifies `done.sha256` over the bytes it wrote (and that `done.bytes` equals their count), then renames onto `-Destination`; a mismatch is `WrapProtocolException` (`Code` `hash_mismatch`) and the partial file is deleted. A non-null `done.error` is raised as the exception 17.4 maps its `code` to, with the delivered prefix length in a `PartialLength` property, and the partial file is deleted. `-AsBytes` returns a `byte[]` (files above 2 GiB are refused: a .NET array cannot hold them).
- **`Send-RemoteFile`** mints one `write_id` for the transfer, reads the local file in 1 048 576-byte chunks, sends each with `offset` = bytes sent so far and `total_size` = the local file length, computes the SHA-256 while streaming and sends it on the final chunk (an empty file is one final chunk with `pay:0`, `offset:0` and the hash of the empty string). `-Mode CreateNew|Overwrite|Append` maps to `create_new`/`overwrite`/`append` (default `CreateNew`). Retries follow 17.5, including the restart with a new `write_id` from offset 0 when a chunk comes back `not_found` after `resumed:false` (9.6).
- **`Stop-RemoteProcess -Id <pid>`** first calls `list_processes` with the `pid` filter to obtain `start_ft` and sends it as the guard; `-JobId` sends `job_id` with `start_ft:null`. **`Get-RemoteProcess`** defaults to `scope:"session"` and its help says so (9.7).
- **Ids and labels.** Every id (request, `write_id`) is minted as in 7.3; `label` is the caller's `-Label` or, absent that, the session's label.

### 17.8 Reader runspace pattern (PowerShell 5.1)

The background reader of 17.1 rule 11 is one specific layout; a module built this way satisfies rules 9–11 and `SslStream`'s rule of at most one concurrent `Read` and one concurrent `Write`:

- **Ownership.** Per connection: the `SslStream` (the inner one, in relay mode); a **write lock** object (`New-Object object`, taken with `[System.Threading.Monitor]::Enter`/`Exit` in `try`/`finally`); the outbound `seq` counter, which is read and incremented **only while the write lock is held**, so that frames from two runspaces never interleave and the sequence never gaps (6.4); and a bounded inbound queue, `[System.Collections.Concurrent.BlockingCollection[object]]` with capacity 256. The reader runspace owns `Read` exclusively; both runspaces may `Write`, each under the lock.
- **The reader runspace** is created with `[runspacefactory]::CreateRunspace($iss)` from an `InitialSessionState` that imports the module (so `Read-WrapFrame` and the frame writer exist there) and receives the stream, the lock, the seq holder and the queue as script arguments — never through `$script:` state of the caller's runspace. It loops on `Read-WrapFrame` with `ReadTimeout = 3 × heartbeat_ms`. A host `heartbeat` **request** it answers itself (a `heartbeat` response written under the write lock) and does not enqueue; every other frame — responses, events, host requests of other kinds — it enqueues with `Add`. When `Add` blocks because the queue is full the reader stops reading, TCP backpressure builds, and the host detaches the connection after `write_stall_ms` (6.7): the same outcome 8.4 rule 7 prescribes for a client that stops draining, recovered by 17.5. On a read timeout, an `IOException`, EOF (`Read` returned 0) or a framing error the reader enqueues a sentinel `@{dead = $true; error = <exception>}` and exits.
- **The caller's runspace** never calls `Read`. It sends under the write lock, then dequeues with `TryTake([ref]$frame, 3 × heartbeat_ms)`: a `$false` return (nothing arrived in the window although work is in flight) and a `dead` sentinel are the dead-connection signal of 17.5. It dispatches each frame by `id` to the call that owns it, invokes the `-Stream` scriptblock **itself** (the scriptblock belongs to this runspace; invoked from the reader it fails with "no Runspace available" or corrupts state), and answers host requests other than `heartbeat`. With the reader alive, heartbeats keep being answered however long `-Stream` or the caller takes, which is what makes the second branch of rule 10a true.
- **Stopping the reader.** Always `Socket.Close()` from the caller's runspace: the blocked `Read` throws, the reader enqueues its sentinel and exits, and the runspace is disposed. On an orderly disconnect the caller first sends `goodbye`, takes its response from the queue, then calls `ShutdownAsync().GetAwaiter().GetResult()` — a write, legal while the reader is blocked in `Read` — and the host's `close_notify` ends the reader's `Read` with 0; only then is the socket closed. A timed-out `SslStream` is never reused (8.4 rule 6).
- **Lifetime.** The reader is started right after `hello` and kept for the life of the connection, not only while a job runs: the cost is one idle thread, and it removes the window in which a heartbeat could arrive with nobody reading. On PowerShell 7 the same layout applies; a module MAY use a dedicated thread instead of a runspace, but never the asynchronous `SslStream` methods (17.1 rule 8).

### 17.9 The Rust client (`wrap-client`)

`server/crates/wrap-client` is a second agent-side client for callers that cannot or will not host PowerShell (an automation agent starting one process per action): the library `wrap_client` and the command `wrap-client.exe`. It is held to this section's rules, applied by their intent where they are written in PowerShell terms; what differs:

- **TLS stack.** tokio + tokio-rustls with the versions and suites of 5.11, not `SslStream`. Rule 8's synchronous-API constraint and 17.8 exist because of PowerShell runspaces and do not apply; their purpose does: one background reader task per connection owns every read for the life of the connection, answers host `heartbeat` requests itself at any time, and queues everything else for the caller, whose read and write timeouts are 3 × `heartbeat_ms` (60 000 ms before `hello`) as in rule 9. Rules 5 and 6 are met by `wrap-proto`'s framing and JSON types (exact reads, magic and version checked, strings stay strings). Rule 12 holds: `close_notify` on every orderly disconnect, nothing on a dead connection.
- **Host validation.** The recipe of 5.6 implemented as a rustls server-certificate verifier, built per connection from the trust material: the chain is exactly {leaf, the class intermediate of the right trust file, `root.crt`}, `RootFp` and `IssuerFp` are checked, exactly one `wrap://` SAN URI equal to the expected URI, serverAuth exactly as `Test-WrapEku` checks it (the leaf's extendedKeyUsage extension must be present and name it; webpki's own usage check, which passes a leaf without the extension because the intermediates have none, is not enough), the optional pin set, and the certificate validity of 5.6 (strict: the tolerances of 5.8 are for the host's checks of agents). The trust directory rules of 17.6 (`root.crt`, `hosts-ca.crt`, `relays-ca.crt`, one certificate per file, class by file name only, intermediates issued by `root.crt`) are enforced before a socket is opened. In relay mode the inner handshake runs over the outer TLS stream (14.10), each with its own verifier.
- **Credentials.** The `wrap-client` forms of 5.9: a store certificate whose CNG key signs through `NCryptSignHash`, or a PEM certificate and PKCS#8 key file. The configured leaf is always presented (17.2's selection callback, by construction).
- **Access keys.** `--access <file>` (or `WRAP_ACCESS`) connects with an access file (5.12) and tries its addresses in order; `--identity <file>` (or `WRAP_IDENTITY`) supplies the agent's own private key (OpenSSH Ed25519 or ECDSA without a passphrase, or PKCS#8 PEM); `--host-key <fp>` replaces the file's host key. `wrap-client keygen <file>` makes a pair. The module's form is `Connect-WrapSession -AccessFile`, for ECDSA keys: SChannel does not sign with Ed25519.
- **Enrollment.** `wrap-client enroll` is `Request-WrapEnrollment` (5.10, 17.6): a certificate-less connection with the host validation of 5.6, `enroll`, `enroll_poll` until `issued`, `denied`, `not_found` or the timeout; by default a persisted non-exportable key in the user's Microsoft Software Key Storage Provider and the certificate installed in `Cert:\CurrentUser\My`, exactly as the module does, or (`--key-store file`) the files of 5.9. The display token is printed as soon as the host answers `pending`, never written to a file or a log; the key is deleted on every failure and on interruption; a host that drops the certificate-less connection is `auth_failed` naming `[enroll] enabled = true`.
- **Wire behaviour.** 17.1 rules 1–4 and 17.5 as written (ids minted as in 7.3, retries with the same `op`, `id`, body and payload and fresh `seq`/`ts`, the 17.4 retry set, never reissuing an `execute` whose reason is `session_closed`, `service_stop` or `unknown`, the goodbye drain and the takeover rule of step 0). Every request body is byte-identical, in the sense of the argument digest of 10.2, to the module's for the same call (17.7): the bare shell names, the UTF-8 prelude, the `cmd` raw command line and its caret escaping, verbatim `program`/`args`, an explicit `codepage`, stdin text encoded with the declared code page, the `write_file` chunking, the `read_file` `.wrap-part` verification and the `start_ft` lookup before a kill by pid. Test 64 checks this against the module. An `output` event of one of the session's jobs that arrives while another call is waiting (after a resume the host replays every resumed job at once, 11.3) is kept in order, without advancing the cursor, and delivered before that job's next `stream_output` or `execute` retry is sent, which then asks only for what follows; it is never persisted, so a chunk the process did not deliver is asked for again. After `goodbye` `policy`/`revoked`/`limit` a call whose terminal frame arrived during the drain (the `exit` event of a job the host terminated, a success response) returns its result, an `execute` with reason `session_closed` (outcome unknown); only a call still in flight after the drain raises the session-closed error (17.4; the module's `Invoke-WrapGoodbyeDrain` raises in both cases, a deviation from 17.4 that the Rust client does not copy). A drain whose connection dies sends no `close_notify` (rule 12). A request that cannot be framed (over `max_header` or `max_payload`; inline stdin over 1 048 576 bytes) is a usage error before anything is written, never a lost connection. A `write_file` chunk answered `not_found` restarts the transfer with a new `write_id` (9.6, 17.5 step 5) also at offset 0 when that chunk had been re-sent after a reconnect. Output that never reached the client is reported as a gap (8.4 rule 7) by `execute` too: a replay that starts after the cursor, or an `exit` whose `last_*_seq` is beyond it (an `output_evicted` retry included).
- **Sessions across processes.** One process per command cannot keep a connection, so a session outlives the process through a session file (`--session <file>`): the host URI, `sid`, label, `grace_ms`, the per-job cursors and code pages, and the jobs whose stdin is open. The file is locked exclusively for the whole command (two processes resuming one `sid` would fight a takeover, 8.3). A command with a session file resumes it (`hello.resume_sid`, `resume_streams` from the stored cursors), runs, and closes with `close_notify` **without** `goodbye`, so the session detaches and survives `grace_ms` until the next command; `goodbye` ends it and deletes the file. A resume answered `resumed:false` is reported (`lost_session`): the session and its jobs are gone, ledgered ids still answer (17.5 step 5). A command that fails — cut short by its time limit or an interrupt, or failing on its own, such as a connection lost beyond the retry budget — still rewrites the file and detaches; it does not advance a cursor past output it did not print, and it keeps and names (`job_ids`) a job whose `execute` reached the host and was not refused, since that job may be running. Without a session file every command is one connection: `hello`, the verb, `goodbye`, `close_notify` — its jobs end with that session, also when the command is cut short or its connection died (the `goodbye` then goes out on the open connection, or on a new one that resumes the session, within 5 s), so the commands that start work for later (`exec --no-wait`, `exec --stdin-stream`, `output`, `stdin`, `kill --job`) require a session file.
- **Exceptions.** The types of 17.4 become an error `kind` and a process exit code: 2 usage, 3 connection, TLS or trust, 4 `auth_failed`/`auth_clock`/`revoked`/`unsupported_version`/`policy_denied`/`path_denied`/`elevation_*`, 5 `not_found`/`exists`, 6 outcome unknown (`unknown_outcome`, `id_too_old`, `id_conflict`, or an `execute` whose reason is `session_closed`, `service_stop` or `unknown`), 7 other protocol errors (`id_in_future` included, and retryable codes once the retry budget is spent), 8 `timeout`, 9 session closed (`goodbye` `policy`/`revoked`/`limit`) or taken over, 130 interrupted. With `--json` the standard output carries exactly one JSON object per command (`enroll`: a token event line, then the result), errors as `{"ok":false,"error":{"kind","code","message","retryable"}}`. A side-effecting request (`execute`, `write_stdin`, `write_file`, `kill_process`) that reached the host before its connection was lost beyond the retry budget keeps exit 3 (17.4: a dead connection is not itself an outcome-unknown answer) but reports `retryable:false`, and a failed `execute` names its job (`error.job_id`, `error.accepted` when a `pid` had come back), because the work may have run.
- **Connection profile.** Without `--host` the client reads the setup wizard's profile (`%LOCALAPPDATA%\WRAP\connection.json`) and writes one only when asked (`enroll --save-connection`), in the wizard's format.

The command reference (options, JSON fields, session files) is `server/crates/wrap-client/README.md`.

---

## 18. Defaults and limits

This is the authoritative table. Every number elsewhere in this document matches it; where the body and this table disagree, this table wins. The **Key** column names the configuration key that sets the value: for "host config" a key of `wrapd.toml`, for "relay config" a key of `wrap-relay.toml` (both 16.14), for policy `limits` a key of `policy.toml` (`[defaults]` or `[rule.limits]`, 13.3), and for "request" the request-body field. A value outside Min / Max is a startup error for a configuration file (16.14), a clamp for a policy limit (13.3) and `bad_request` for a request field.

| Name | Default | Configurable where | Key | Min / Max |
|---|---|---|---|---|
| wrapd listen port | 9727 | host config | `listen.bind` | 1 / 65535 |
| wrap-relay port | 9728 | relay config | `relay.bind` | 1 / 65535 |
| `max_header` | 65 536 bytes | host config | `limits.max_header` | 4 096 / 65 536 |
| `max_payload` | 1 048 576 bytes | host config | `limits.max_payload` | 65 536 / 1 048 576 |
| `output_chunk_bytes` | 262 144 bytes | host config | `limits.output_chunk_bytes` | 4 096 / 1 048 576 |
| `read_file.chunk_bytes` | 262 144 bytes | request | `chunk_bytes` | 1 / 1 048 576 |
| frame envelope max depth | 8 | fixed | — | — |
| client envelope depth target | ≤ 6 | fixed | — | — |
| output flush threshold | 65 536 bytes or 50 ms since the first unsent byte | fixed | — | — |
| post-`goodbye` read window | 5 000 | fixed | — | — |
| `max_inflight` | 8 / session | policy `limits` | `max_inflight` | 1 / 64 |
| `max_processes` | 64 / session | policy `limits` | `max_processes` | 1 / 4 096 |
| `max_running_jobs` | 16 / session | policy `limits` | `max_running_jobs` | 1 / 256 |
| `retention_bytes` (retained captures per session) | 268 435 456 (256 MiB) | policy `limits` | `retention_bytes` | 0 / — |
| `max_sessions` | 4 / principal | policy `limits` | `max_sessions` | 1 / 1 024 |
| `max_total_sessions` | 64 / host | host config | `limits.max_total_sessions` | 1 / 65 536 |
| `cpu_percent` (whole-system, HARD_CAP) | 50 (`CpuRate` 5 000) | policy `limits` | `cpu_percent` | 1 / 100 |
| `process_memory_bytes` | 536 870 912 (512 MiB) | policy `limits` | `process_memory_bytes` | 16 MiB / host RAM |
| `job_memory_bytes` | 2 147 483 648 (2 GiB) | policy `limits` | `job_memory_bytes` | 64 MiB / host RAM |
| `process_cpu_time_ms` (user CPU) | 3 600 000 (1 h) | policy `limits` | `process_cpu_time_ms` | 1 000 / — |
| `job_cpu_time_ms` (user CPU) | 28 800 000 (8 h) | policy `limits` | `job_cpu_time_ms` | 1 000 / — |
| `exec_timeout_default_ms` (wall) | 600 000 (10 min) | policy `limits` / request | `exec_timeout_default_ms` / `timeout_ms` | 1 / `exec_timeout_max_ms` |
| `exec_timeout_max_ms` (wall) | 14 400 000 (4 h) | policy `limits` | `exec_timeout_max_ms` | 1 000 / — |
| `session_max_ms` | 86 400 000 (24 h) | policy `limits` | `session_max_ms` | 60 000 / — |
| `scratch_quota_bytes` | 1 073 741 824 (1 GiB) | policy `limits` | `scratch_quota_bytes` | 0 / — |
| `scratch_quota_mode` | `advisory` | policy `limits` | `scratch_quota_mode` | `advisory` / `hard` |
| `max_output_bytes` (retained per channel) | 10 485 760 (10 MiB) | policy `limits` / request | `max_output_bytes` | 0 / 1 073 741 824 |
| `ring_buffer_bytes` (per job per channel) | 4 194 304 (4 MiB) | host config | `limits.ring_buffer_bytes` | 65 536 / 67 108 864 |
| `output_retention_ms` | 3 600 000 (1 h) | host config | `limits.output_retention_ms` | 60 000 / `ledger_ttl_ms` |
| retention store path (11.7) | `<data_dir>\retention` = `%ProgramData%\WRAP\retention` | host config | `host.data_dir` | — |
| `heartbeat_ms` | 20 000 | host config | `limits.heartbeat_ms` | 1 000 / 300 000 |
| host dead-detect | 3 × `heartbeat_ms` = 60 000 | derived | — | — |
| client read timeout during a call | 3 × `heartbeat_ms` = 60 000 | derived | — | — |
| `grace_ms` (session grace) | 120 000 | host config | `limits.grace_ms` | ≥ backoff cap (30 000) / 600 000 |
| `kill_grace_ms` | 5 000 | host config | `limits.kill_grace_ms` | 0 / 60 000 |
| `idle_timeout_ms` | 1 800 000 (30 min) | host config | `limits.idle_timeout_ms` | 60 000 / — |
| `write_idle_timeout_ms` | 600 000 (10 min) | host config | `limits.write_idle_timeout_ms` | 60 000 / — |
| `write_stall_ms` (host write stall) | 30 000 | host config | `limits.write_stall_ms` | 5 000 / — |
| `host_op_timeout_ms` (admission) | 30 000 | host config | `limits.host_op_timeout_ms` | 1 000 / — |
| `takeover_cap` (takeovers per `sid` per window) | 3 / 600 000 ms | host config | `limits.takeover_cap` / `limits.takeover_window_ms` | 1 / — |
| `ledger_ttl_ms` | 86 400 000 (24 h) | host config | `limits.ledger_ttl_ms` | 3 600 000 / — |
| `skew_allowance` | 3 600 000 (1 h) | host config | `limits.skew_allowance_ms` | 0 / `ledger_ttl_ms` |
| ledger GC sweep | 600 000 (10 min) | host config | `limits.ledger_gc_ms` | 60 000 / — |
| ledger `result` inline cap | 65 536 bytes | fixed | — | — |
| scratch directory quota walk | every 5 000 | host config | `limits.quota_walk_ms` | 1 000 / — |
| `seal_interval_ms` | 60 000 | host config | `audit.seal_interval_ms` | 10 000 / — |
| `auth_fail` / `auth_ok` batching | `auth_ok` fsync'd; `auth_fail` flushed within 1 000, coalesced per source per 60 000 | fixed | — | — |
| audit rotation size | 268 435 456 (256 MiB) | host config | `audit.rotate_bytes` | 16 MiB / — |
| audit retention | 90 days | host config (read by the retention task) | `audit.retention_days` | 1 / — |
| TLS handshake timeout | 10 000 | host / relay config | `tls.handshake_timeout_ms` | 1 000 / 60 000 |
| TLS floor | 1.2 | host / relay config | `tls.min_version` | `"1.2"` / `"1.3"` |
| agent certificate lifetime cap (verifier, 5.5) | 30 d | host config | `tls.agent_max_lifetime_days` | 1 / 30 |
| `hello` deadline after handshake | 5 000 | host config | `limits.hello_deadline_ms` | 1 000 / 30 000 |
| per-source-IP pre-auth connections (listen) | 16 | host config | `listen.preauth_per_ip` | 1 / — |
| backoff base / cap (all dialers) | 1 000 / 30 000 | host config; fixed in the client | `limits.backoff_base_ms` / `limits.backoff_cap_ms` | — |
| client retry count (retryable errors) | 5 | client | `Connect-WrapSession -MaxRetries` | 0 / — |
| SCM `STOP_PENDING` checkpoint interval | 2 000 | fixed | — | — |
| SCM failure actions | restart after 5 000 / 30 000 / 60 000, reset 86 400 s | installer | `sc failure` (16.13 step 5) | — |
| CRL `thisUpdate` tolerance | 300 000 (5 min) | host config | `tls.crl_this_update_tolerance_ms` | 0 / — |
| `hello.client` / `label` / `goodbye.reason` / `err.message` length | 128 / 256 / 64 / 1 024 chars | fixed | — | — |
| `resume_streams` items | — | fixed | — | / 64 |
| `list_processes` page size | 49 152 bytes of envelope | fixed | — | — |
| agent cert lifetime | 7 d (max 30 d) | issuer | `wrapd cert issue-agent --days` | 1 h / 30 d |
| host / relay cert lifetime | 90 d | issuer | `--days` | 1 h / — |
| intermediate / root lifetime | 5 y / 10 y | issuer | — | — |
| CRL max staleness past `nextUpdate` | 86 400 000 (24 h) | host config | `tls.crl_max_staleness_ms` | 0 / — |
| cert `notBefore` tolerance | 300 000 (5 min) | host config | `tls.notbefore_tolerance_ms` | 0 / `skew_allowance` |
| CRL reload interval | 600 000 (10 min) | host config | `tls.crl_reload_ms` | 60 000 / — |
| preshutdown timeout (installed) | 30 000 | installer | `ChangeServiceConfig2(SERVICE_CONFIG_PRESHUTDOWN_INFO)` | 10 000 / 180 000 |
| STOP/PRESHUTDOWN drain budget | 20 000 | host config | `service.drain_budget_ms` | 5 000 / preshutdown |
| SHUTDOWN budget | ~5 000 (`WaitToKillServiceTimeout`) | OS | — | — |
| `allow_service_run_as` | `false` | host config | `service.allow_service_run_as` | — |
| relay countersigning | on in relay mode | host config | `relay.countersign` | — |
| relay registration `ttl_ms` requested by the host | 60 000 | host config | `relay.register_ttl_ms` | 10 000 / 120 000 |
| relay `pairing_ttl_ms` | 30 000 | relay config | `relay.pairing_ttl_ms` | 5 000 / 120 000 |
| relay register drop after last frame | 60 000 | relay config | `relay.register_drop_ms` | 20 000 / — |
| relay `ttl_ms` clamp | — | fixed | — | 10 000 / 120 000 |
| relay `relay_connect` rate | 10 / 60 000 / agent | relay config | `limits.connect_per_agent` / `limits.rate_window_ms` | — |
| relay `relay_register` rate | 6 / 60 000 / `host_id` | relay config | `limits.register_per_host` / `limits.rate_window_ms` | — |
| relay pending pairings / host | 16 | relay config | `limits.pending_per_host` | — |
| relay pending pairings / agent principal | 4 | relay config | `limits.pending_per_agent` | — |
| relay spliced sessions / host | 64 | relay config | `limits.spliced_per_host` | — |
| relay connections / process | 4 096 | relay config | `limits.max_connections` | — |
| relay first-frame deadline after handshake | 5 000 | relay config | `limits.first_frame_ms` | 1 000 / 30 000 |
| relay `relay_idle_ms` | 1 800 000 | relay config | `relay.relay_idle_ms` | 60 000 / — |
| command line length | — | fixed | — | / 32 767 UTF-16 units |
| access keys and network gate enabled (4.5, 5.12) | `false` | host config | `access.enabled` | — (listen mode only) |
| `access.toml` re-read and expiry sweep (5.12) | 30 000 | fixed | — | — |
| enrollment enabled (5.10) | `false` | host config | `enroll.enabled` | — (listen mode only) |
| enrollment pending requests | 16 | host config | `enroll.max_pending` | 1 / — |
| enrollment pending TTL | 900 000 (15 min) | host config | `enroll.pending_ttl_ms` | 10 000 / — |
| enrollment pickup TTL | 3 600 000 (1 h) | host config | `enroll.pickup_ttl_ms` | 10 000 / — |
| enrollment poll interval (`poll_after_ms`) | 3 000 | fixed | — | — |
| enrollment replace cooldown (same key, 5.10, 12.8) | 60 000 | fixed | — | — |
| pairing token | 32 random bytes = 52 base32 characters, no padding | fixed | — | — |
| paired agent cert lifetime | 7 d (max 30 d) | issuer | `wrapd pair approve --days` | 1 d / 30 d |
| host OS (1.5) | Windows 10 1809 / Server 2019 or later recommended; 1607 / 2016 the floor | fixed | — | — |
| client runtime (1.5) | Windows PowerShell 5.1 (.NET Framework 4.8); PowerShell 7.2 or later | fixed | — | — |

---

## 19. Versioning and extensibility

- The frame version byte and the envelope `v` are both `1` in this specification. They evolve together only on a **major** change.
- **Minor evolution** adds optional fields; receivers ignore unknown fields (7.1, 7.5 rule 6), so new optional fields do not break old peers. New enum members in open-ended positions are ignored when unknown (unknown `evt` ignored); closed enums (`kind`, `op`, error `code`, `reason`, `mode`, `channel`) are fixed for v1 and extended only by a new feature or version.
- **New verbs** require a `hello.features` negotiation: a client advertises a feature name, the host echoes the subset it enables in `hello.features`, and only then may the new verb be used. v1 defines no features.
- **Major evolution** uses a new frame version byte and a new `v`. A host that receives a `hello` with an unsupported `version` answers `unsupported_version` with `details.supported` listing the versions it supports, then closes. A host that receives a frame whose magic is `WRP` but whose frame version byte it does not support treats it as a framing error (it cannot safely parse the lengths' meaning), except that the very first frame of a connection with an unknown frame version SHOULD be answered, when the header still parses as this document's layout, with `unsupported_version`.
- Fingerprint, URI and digest formats are fixed for v1. The ledger entry layout and audit record schema may gain optional fields under the same ignore-unknown rule; the hash chain covers whatever fields a record actually has.

---

## 20. Conformance test matrix

A conforming implementation MUST pass these integration tests. Each is numbered for reference by the test suite in `test/`.

### 20.1 Test environment

1. Host tests run in a **Windows Server Core process-isolated container** (`test/host.Dockerfile`, base image `mcr.microsoft.com/windows/servercore:ltsc2022`, build 20348). Process isolation requires the container host's build to match the image; on another build the suite falls back to `--isolation=hyperv`, which changes nothing the tests observe. `wrapd` runs as a service inside the container and Job Objects nest inside the container silo. What cannot be exercised there runs instead on a Hyper-V VM driven by `test/vm.ps1`: the firewall rule of 16.9 checked over a real network from the Hyper-V host (containers have no Windows Defender Firewall service), Event Log forwarding (tests 18–19), the VHDX hard-quota variant of tests 20/37 (`AttachVirtualDisk` and volume mount points are unavailable inside a silo; no Hyper-V role and no nested virtualization are needed in the VM for it), and UAC with the administrator-token pipeline of tests 25 and 25b (containers have no UAC). The virtual profile and `user:<name>` logons run in both places.
2. **VM provisioning** (`test/vm.ps1 -Provision`): Windows Server 2022 Datacenter evaluation (Server 2019 is accepted; the 1607/2016 floor of 1.5 is not exercised), 2 vCPU / 4 GiB; UAC on (`EnableLUA = 1`, `ConsentPromptBehaviorAdmin` at its default); local accounts `wraptest-admin` (member of `Administrators`) and `wraptest-user` (standard user), both granted `SeBatchLogonRight`, created by the script and named in the test policy's `run_as_allowed`; a Windows Event Forwarding subscription from the VM to a collector — a second VM, or the VM itself after `wecutil qc` with a local source-initiated subscription — against which tests 18–19 verify seals; `w32time` synchronised.
3. The agent image carries **both** Windows PowerShell 5.1 and PowerShell 7 (7.4, the current LTS; 7.2 is the floor of 1.5); the whole matrix runs under each (test 27 is the explicit pair, but every test is executed twice).
4. `wrap-relay` runs **inside the host container**, next to the relay-mode host; relay tests (14–16, 42) use it. (A Linux container, `debian:bookworm-slim`, is the reference deployment, but Docker Desktop runs Windows and Linux containers only one engine at a time; the relay's Linux build is covered by the workspace's Linux build checks.)
5. `test/pki.ps1` drives `wrapd cert` to produce the Root, Hosts-CA/Agents-CA/Relays-CA and leaves with the SAN URIs and EKUs of 5.2, plus the deliberately wrong leaves tests 14b and 25b need. All material is regenerated **per run** inside the container or VM (never committed), and the client trust directories of 17.6 are laid out from it.
6. **Entry points.** `test/run-container.ps1` (container suite) and `test/vm.ps1 -Suite all` (VM suite; `test/vm.ps1 -Provision -IsoPath <iso>` builds the VM once and checkpoints it, and every suite run starts from that checkpoint) each build the binaries and the image or reuse the VM, write `wrapd.toml`, `policy.toml` and `wrap-relay.toml` from the templates of 16.14, install `wrapd` as a service, run their tests under both PowerShell runtimes, print one line per test, and exit **non-zero on any failure**. Expected wall time on a 4-core host: at most 30 min for the container suite and 60 min for the VM suite. `-Test <pattern>` runs the tests whose name matches, `-Runtime 5.1|7` one runtime.
7. Per test, "C" below means the container suite and "VM" the Hyper-V script; a test without a mark runs in the container.

### 20.2 Tests

1. **Retry on a live connection.** Re-send a completed `execute` id on the same connection; the response bytes and `exit` are identical; the command ran once (one `request`/`result` pair in the audit log).
2. **Retry after TCP drop while running.** Drop the connection mid-run; reconnect, resume, re-attach; exactly one run; output continues from the cursor with no duplication.
3. **Retry after completion with the response lost.** Complete a run, discard the `res`, drop the connection; reconnect, resume, re-send the id; the stored result and replayed output are returned; one run.
4. **Retry after wrapd restart.** Restart the service; a completed id returns the cached result and replays its retained output from the retention store (`output_evicted:false`, 11.7); a `received` id returns `unknown_outcome`; a `running`-at-crash id returns `ok:true`, `state:"completed"` with `exit.reason` `service_stop` (clean stop) or `unknown` (crash), and the module does not reissue it.
5. **id_conflict.** Re-send an id with a different body; `id_conflict`, no second run.
6. **id_too_old.** Send an id whose embedded time is older than `ledger_ttl − skew_allowance`; `id_too_old`, not ledgered.
7. **id_in_future.** Send an id whose embedded time is beyond `skew_allowance` ahead; `id_in_future`.
8. **write_file chunk retry.** Retry a chunk; `bytes_written:0`, no rewrite; the committed content is correct.
9. **write_file lost final ack.** Retry `final` after commit; `committed:true` with the stored hash; the file is not rewritten.
10. **write_file out_of_order.** Send a chunk past the high-water mark; `out_of_order`.
11. **write_file append resolution.** Retried chunks and a retried `final` under one `write_id` append the content exactly once, as one contiguous write at the commit-time end of file; another writer appending to the target between the first chunk and the commit never interleaves inside the appended content (exclusive open); truncate-on-retry never occurs.
12. **kill guard mismatch.** `kill_process` a pid whose `start_ft` no longer matches; `stale_target`; the recycled process is untouched.
13. **kill by job_id (cancel).** `kill_process` by `job_id`; the job's `exit` reports `reason:"killed"`; a retry returns the stored result.
14. **Relay mispair rejected.** Pair an agent with the wrong host; the inner handshake aborts on the SAN URI mismatch; no session.
14b. **Wrong issuer rejected.** A `serverAuth` leaf with SAN `wrap://host/<name>` issued by Agents-CA or by Relays-CA is rejected by the client callback (issuer `fp` check, 5.6); the same leaf issued by Hosts-CA is accepted. The module refuses to start a connection when the `-TrustRoot` directory lacks `root.crt` or `hosts-ca.crt`, when a file holds two certificates (a bundle), or when `hosts-ca.crt` is not issued by `root.crt` (17.6); an Agents-CA certificate copied into the directory as `relays-ca.crt` never validates a host leaf.
15. **Relay pairing expiry.** Only one data connection arrives within `pairing_ttl_ms`; the pairing expires; the late `relay_data` gets `not_found`.
16. **Relay duplicate register.** A second `relay_register` for the same `host_id`; newest wins; the older control connection gets `goodbye` reason `superseded`.
17. **Audit chain verify + detect edit.** `wrapd verify-audit` passes on an untouched log; after an interior edit it reports the first divergence.
18. **Audit tail-truncation detection via seal.** Remove the tail after a seal; verification against the Event Log / countersignature detects the missing records.
19. **Event Log seal present.** Every `seal` has a matching `WRAP/Operational` Event Log entry.
20. **Job limit: memory.** A child exceeding `job_memory_bytes` yields `exit.reason` `limit_memory`.
21. **Job limit: timeout.** A child exceeding `execute.timeout_ms` yields `reason` `timed_out`.
22. **Job limit: process count.** Spawning past `max_processes` yields `limit_process_count` (or `execute` admission `limit_exceeded`).
23. **Preshutdown drain marks ledger.** On STOP, running jobs become `completed` with `exit.reason` `service_stop`, a `service_stop` record and a final seal are written within budget, and the `request` record of each job precedes its `CreateProcess` in the log. A client with an `execute` in flight receives `goodbye` reason `service_stop`, then that job's `exit` with `reason` `service_stop` before `close_notify`, returns it with `Reason` `service_stop` without reissuing, and its next call reconnects with `resumed:false` (17.4, 17.5).
24. **Path escapes denied.** `..`, a junction, an 8.3 short name, an alternate data stream, a `\\?\` path and a UNC path are each denied (`path_denied`).
25. **Elevation.** (VM) A `requireAdministrator` image under a non-elevated token yields `elevation_required`; `elevated:true` under `virtual` yields `elevation_unavailable`.
25b. **Administrator token pipeline.** (VM) `user:<admin>` with `elevated:false`: `whoami /groups` in the child shows `Administrators` as deny-only and Medium integrity, `TokenElevation` is 0; with `elevated:true` (policy allows): High integrity and `Administrators` enabled; `elevated:true` for a standard user → `elevation_unavailable`.
26. **Code page declaration.** Output events carry the declared/`GetOEMCP()` code page; hashes are over raw bytes; the client decodes losslessly.
27. **Sequential 5.1 vs multiplexed 7.** A strictly sequential PowerShell 5.1 client and a multiplexing PowerShell 7 client both pass the full matrix; the host never requires a client-initiated frame for progress.
28. **Resume with a renewed cert.** Resume a session and retry ids with a renewed certificate of the same principal (different `fp`); both succeed.
29. **Superseded takeover.** A second connection resumes an attached session; the older connection gets `goodbye` reason `superseded`; `session_takeover` logs both peers.
30. **Heartbeat liveness and read-timeout recovery.** With in-flight work the host sends heartbeats; a client read timeout triggers reconnect + resume + retry with no double-run.
31. **Idle goodbye + transparent reconnect.** An idle connection gets `goodbye` reason `idle`; a later request reconnects and resumes within grace.
32. **write_stdin retry.** Re-send a `write_stdin` id after its `res` was dropped; the stored `res` is returned and a child that echoes stdin shows the bytes exactly once.
33. **frame_error.** A `seq` gap, a bad magic byte and a second `hello` each produce `frame_error` and `close_notify`; a retry re-sent after a reconnect with a fresh `seq` is accepted.
34. **CRL.** A session whose certificate appears in a reloaded CRL receives `goodbye` reason `revoked`; with `nextUpdate` + 24 h passed, new handshakes are refused and `auth_fail` reason `crl_stale` is logged; a missing CRL at start refuses all handshakes until one loads.
35. **Admission limits.** `busy` at `max_inflight`; `limit_exceeded` at `max_sessions`, `max_total_sessions` and `max_running_jobs`; the 17th pre-auth connection from one source address is dropped and one coalesced `auth_fail` record carries the count.
36. **Policy reload.** A broken file keeps the last-known-good policy and logs `policy_load` `ok:false`; a never-valid file yields `policy_denied` at `hello`; narrowing a live session's rule closes it with `goodbye` reason `policy`, and the client raises `WrapSessionClosedException` (`Code` `policy`) for the call in flight and does not reconnect on its own (17.4); a rule whose allowlist entry lies under its `write_roots` is refused at load.
37. **write_file edge cases.** `create_new` against an existing target → `exists`; a chunk after `write_idle_timeout_ms` → `not_found`; a target on a different volume than `%ProgramData%` commits atomically; a target named `NUL`, `x.txt.` or `CON.log` → `bad_request`; a chunk retried after `resumed:false` → `not_found` and the module restarts with a new `write_id`; the temporary file is not openable by a child of the same session while the transfer is live. (VM for the hard-quota variant.)
38. **Temp file tamper.** A child that tries to alter the `.wrap-part` file during a transfer gets a sharing violation; a transfer whose bytes were altered (simulated by a test hook) is refused at commit with `bad_request`.
39. **Gap marker.** After a ring-buffer overrun `stream_output` reports `gap:true` and resumes from `first_seq`; after retention eviction of a completed job it reports `first_seq:0`, `gap:true`, and `execute` retry reports `output_evicted:true`.
40. **Truncated capture.** A child writing more than `max_output_bytes` yields `truncated:true`, correct `stdout_bytes` and a `stdout_sha256` over the full stream.
41. **Unclean shutdown.** After a simulated crash the next start writes `unclean_shutdown` (Event Log 1102) before accepting connections; `running` entries reconcile to `reason` `unknown`.
42. **Relay class and role binding.** `relay_register` from an agent certificate → `auth_failed`; `relay_connect` naming `wrap://agent/*` → `auth_failed`; `relay_data` for a known `pairing_id` from a third principal → `auth_failed`; a fifth pending pairing from one agent → `limit_exceeded`; a `relay_seal` with a regressing `seq` → `id_conflict` and a `countersign` record with `refused:true`.
43. **Startup self-tests.** The handle-inheritance test fails fast on an inheritable long-lived handle; the service-SID test fails fast when the SID type is not unrestricted; the job-nesting probe confirms `[session_job, execute_job]` order.
44. **kill_process outside the session.** A pid outside the session without `kill_outside_session` → `policy_denied`; with it but without `start_ft` → `bad_request`; pid 4 → `bad_request`.
45. **Program resolution and environment.** A bare name resolves only against literal allowlist entries (no `PATH` search; a same-named binary on `PATH` is never run); an environment name outside `env_allow` → `policy_denied`; `PATH` or `WRAP_SID` under a `WRAP_*`-style glob → `policy_denied`, and succeeds only when listed in `env_allow_dangerous`; a `*.exe` glob does not match a file in a subdirectory.
46. **Scratch junction.** A child creates a junction inside scratch pointing at the ledger directory; session close deletes only the junction entry, the ledger is intact, and no `scratch_tamper` is raised; a test hook that makes an entry resolve outside the scratch root aborts the traversal with `scratch_tamper` and Event Log 1701.
47. **restricted token.** A `restricted` child reading `%ProgramData%\WRAP\pki\host.key` (and the ledger and audit directories) gets `ERROR_ACCESS_DENIED` under both profiles; `whoami /groups` shows no `SYSTEM` user and `TokenElevation` is 0; under `virtual` the child runs as `NT SERVICE\wrapd`, an account `host.key` grants read, yet is denied it: the restricting SIDs at work (`whoami` does not list restricting SIDs, so their effect is what is checked).
48. **Cross-session isolation.** A child in session A cannot `OpenProcess` a child of session B (`ERROR_ACCESS_DENIED`) and cannot list B's scratch directory; both sessions run as `WrapRunner`.
49. **Job nesting.** Two concurrent executes; cancelling the first (`kill_process` by `job_id`) leaves the second running; the session job survives.
50. **TLS compatibility quirk.** A Windows PowerShell 5.1 client running with `Switch.System.Net.DontEnableSystemDefaultTlsVersions=true` connects (TLS 1.2) and passes the matrix; the module sends `close_notify` (`ShutdownAsync`) on every orderly disconnect, and the host logs no truncation for a clean `goodbye`.
51. **goodbye timing.** A client `goodbye` with a running job receives `res {}` and `close_notify` within the 5 000 ms read window; the job is terminated after `kill_grace_ms`; `session_close` follows.
52. **Takeover cap and client behaviour.** A fourth takeover of one `sid` within 600 000 ms closes the session with `goodbye` reason `limit` and Event Log 1504; a client whose connection was superseded by another holder raises `WrapTakeoverException` and does not resume.
53. **Direct-dial endpoint principal.** An agent holding a valid certificate for a principal other than the endpoint's configured `principal` answers the dialled socket: the handshake succeeds, `hello` is answered `auth_failed`, an `auth_fail` record with reason `endpoint_principal` is written, no session exists, and the host redials after backoff; the configured principal then connects normally (4.2). A `wrapd.toml` with an unknown key, or with a `[listen]` table under `mode = "direct_dial"`, refuses to start with an Event Log entry (16.14).
54. **Reader runspace.** On Windows PowerShell 5.1 an `Invoke-RemoteExecute -Stream` whose scriptblock sleeps 2 × `heartbeat_ms` per chunk completes without a detach (heartbeats answered by the reader runspace, 17.8), and a caller that pauses 4 × `heartbeat_ms` between calls while a `stdin:"stream"` job runs is detached by the host and resumed transparently on the next call (8.4 rule 7). The `-Shell powershell` and `-Shell cmd` requests carry exactly the program names, arguments and `raw_cmdline` of 17.7, and the same `Invoke-RemoteExecute` call from two module builds yields one ledger entry (no `id_conflict`) on retry.
55. **Enrollment and first session.** With `enroll.enabled = true` on the listen host, `Request-WrapEnrollment` sends `enroll` over a certificate-less connection and shows a 52-character token; `wrapd pair approve <token> --ca-dir <ca> --data-dir <data>` signs the request's public key only (the issued leaf carries `CN=<name>, OU=Agents`, exactly one `wrap://agent/<name>` SAN, EKU clientAuth and the requester's key), appends the marked `[[rule]]` block to `policy.toml` (which the host hot-reloads) and the next `enroll_poll` returns `issued`; the certificate lands in `Cert:\CurrentUser\My` bound to a non-exportable key, and `Connect-WrapSession -Certificate <thumbprint>` followed by `Invoke-RemoteExecute` runs `cmd.exe`. The audit log holds `enroll` records `requested`, `issued` and `picked_up` for the request (5.10).
56. **Wrong token.** `enroll_poll` with a token nobody enrolled with is `not_found`; `wrapd pair approve` with it changes nothing and says so.
57. **Enrollment-only connection.** A `hello` (or any other op) on a certificate-less connection is answered `auth_failed` with `details.reason` `enroll_only`, the connection is closed, and an `auth_fail` record with reason `enroll_only` is written; a certificate-less connection never gets a session.
58. **Enrollment disabled.** With `enroll.enabled = false` a handshake without a client certificate fails (5.5) and no frame is ever answered (under TLS 1.3 the client sees the refusal on its first frame), and `Request-WrapEnrollment` against such a host fails with `WrapAuthException` `auth_failed` naming `[enroll] enabled = true`; `enabled = true` under relay or direct-dial mode refuses to start (16.14).
59. **One-time pickup.** A second `enroll_poll` after the one that returned `issued` is `not_found`; the issued record is gone from the store.
60. **Expiry.** A pending request past `enroll.pending_ttl_ms` is pruned at the next `enroll` / `enroll_poll` (or at start), its poll is `not_found`, an `enroll` record with phase `expired` is written, and `wrapd pair approve` refuses it; an issued certificate past `enroll.pickup_ttl_ms` is pruned with `issued` + `expired`.
61. **max_pending and replacement.** With `max_pending` pending requests from distinct keys the next `enroll` from a new key is `limit_exceeded`; a repeat `enroll` with a known token returns the same `request_id`; an `enroll` with a new token for a known key is `limit_exceeded` within the replace cooldown and replaces the earlier request after it (one pending request per key); a burst of same-key `enroll`s with fresh tokens stores one request and writes one `requested` record.
62. **Approval checks.** `wrapd pair approve` refuses, before signing and with the policy file and the store untouched: a name that already has a `# wrapd pair:` block (unless `--replace`; `--no-rule` keeps the block), a name an earlier rule's glob matches (unless `--allow-shadowed`), a `--rule` body the host would refuse (a relative `exec_allowlist` entry, a pin that is not 64 hex, a `default_run_as` outside `run_as_allowed`, an allowlist entry under a write root or the scratch root), and a policy file that does not load now; a CSR whose signature algorithm does not fit its key is `bad_request` at `enroll`.
63. **Full-access preset.** `wrapd pair approve --preset full` writes the 5.10 full-access body, which the host's loader accepts under both profiles; the block's `pin` is the issued certificate's `fp`; `hello` with that certificate reports every verb, a `read_roots` entry for the system drive and the three process flags, with `run_as_allowed` and `elevation_allowed` intersected with the profile (16.2); `execute` of `cmd.exe` by bare name and of a System32 program through the glob succeeds; a second certificate for the same name from the same Agents-CA is `auth_failed`; a later approval for the name is refused and points at `--repin`; `--repin` adds the new `fp` to the block, keeps the operator's edits, and both certificates then pass `hello`; `--replace --preset full` lists the pins it drops; `--no-rule` warns only when the pinned block is the first matching rule; `service` is in the rule only when `service.allow_service_run_as` is on; an agent name equal to the placeholder `fp` is pinned correctly. The same body with the system drive's root as a write root is refused at load (13.5).

Tests 64–69 cover `wrap-client` (17.9). 64 and 65 run against the dev hosts of `client/tests/New-WrapTestEnvironment.ps1` (`client/tests/Invoke-WrapClientParity.ps1`); 66–69 are the in-process cargo tests of `server/crates/wrap-client/tests`.

64. **wrap-client request parity.** The same `execute` calls — `-Shell cmd` with `^ & | < > ( )`, double quotes and `%VAR%`; `-Shell powershell`; `-Shell pwsh`; `-Program` with arguments, environment, working directory, `run_as`, timeout and output cap; `-RawCommandLine`; `-Stdin` text in code page 850, in the host's code page and under `-Shell cmd` — made through `Invoke-RemoteExecute` on Windows PowerShell 5.1 and on PowerShell 7 and through `wrap-client exec` leave ledger entries with one `arg_digest` per call (10.2), equal to the digest `wrap-client exec --dry-run` prints without connecting, and return identical exit codes and output. Where `pwsh.exe` is not allowlisted the `pwsh` body is compared with the module's own body builder instead.
65. **wrap-client credentials both ways.** A certificate paired by `Request-WrapEnrollment` (ECDSA and RSA keys) runs a command through `wrap-client --cert-thumbprint`; a certificate enrolled by `wrap-client enroll` into CNG (ECDSA and RSA) runs one through `Connect-WrapSession -Certificate <thumbprint>` on both PowerShell editions. Every certificate and key the test creates is removed.
66. **wrap-client enrollment and verbs.** `wrap-client enroll` prints the token event (52 characters in groups of 4), is approved with `wrapd pair approve`, and stores the credential in files (owner-only key) or in CNG (`Cert:\CurrentUser\My`), each then used for a session; against a host without `[enroll]` it fails with `auth_failed` (exit 4) and leaves no key. Each of the ten verbs through `wrap-client --json` prints exactly one JSON object with `ok:true` and its documented fields; JSON-mode `exec` exits 0 whatever the remote exit code and text-mode `exec` with it; `policy_denied` and `path_denied` exit 4, `not_found` and `exists` 5, a host pin or host URI mismatch and an incomplete trust directory 3 (the latter before any socket), a session-only command without `--session` 2; every error is `{"ok":false,"error":{"kind","code","message","retryable"}}`.
67. **wrap-client session file.** Across separate processes: `exec --stdin-stream` returns while the job runs; `stdin`, `output`, `ps`, `kill` and `ping` each resume the same `sid` (`resumed:true`); `output` never delivers a chunk twice and `--from-start` replays; `kill --job` ends the job with `reason` `killed`; `kill --pid` fetches the start-time guard and is `not_found` for a pid outside the session; a command cut short by `--timeout` exits 8, keeps the session and the cursor, and names the job it started; `goodbye` ends the session and deletes the file; a stored `sid` the host does not know comes back `resumed:false` with `lost_session:true` and no jobs.
68. **wrap-client topologies and recovery.** Relay mode (outer TLS to `wrap-relay`, inner TLS to the host over it; a trust directory without `relays-ca.crt` or a wrong relay pin exits 3) and wait mode (the host's dial accepted on `--listen-port`), through the library and the binary; a connection cut while an `execute` waits for its exit is replaced, the session resumed and the same id re-sent: every output chunk arrives exactly once, the byte count and hash match the `exit` event, and the audit log holds one `request` record for the id (test 2); a connection dropped between calls is replaced on the next call within the same session; a takeover by another holder of the credential is not resumed (exit 9); a host stop during a running `execute` returns its `exit` with `reason` `service_stop`, which is not reissued.
69. **wrap-client failure paths.** Against a scripted host and a dev host: an `execute` accepted (`pid`) whose connection is then lost beyond the retry budget, with a session file, exits 3 with `retryable:false`, `error.job_id`, `error.accepted:true` and `job_ids`, the job stays in the file with its cursor unadvanced, an `output --follow` cut the same way leaves the cursor too, and the next `output` delivers every chunk; `goodbye` `policy` followed by the job's `exit` inside the drain returns the exit object (reason `session_closed`, exit 6), and without it exit 9; inline stdin over `max_payload` and an envelope over `max_header` fail at once with a usage error on the same connection (one connection, no re-send); a re-sent first `write_file` chunk answered `not_found` after a `resumed:false` reconnect restarts under a new `write_id`, a first-attempt one does not; a `get` cut by `--timeout` leaves no `.wrap-part` and still says `goodbye`; a one-shot `exec` cut by `--timeout` makes the host close the session with reason `goodbye` and terminate its job at once; text-mode `output --follow` exits with the job's code; a host leaf without an extendedKeyUsage extension is refused; the file-store key is created with a protected one-ACE DACL.

---

## Appendix A. JSON Schema map

`schema/wrap-v1.schema.json` (draft 2020-12, `$id` `https://wrap.dev/schema/wrap-v1.schema.json`) defines, under `$defs`, a base envelope plus one definition per message kind/op (the verbs of 9, the relay plane of 14 and the enrollment operations of 5.10) and per audit record. Each message definition is `allOf [envelope_base, {properties:{kind:const, op:const, [evt:const,] body:{$ref body-def}}, required:[...]}]`. Bodies use `additionalProperties:true` (forward compatibility) with `required` lists matching this specification, enums for closed sets, integer bounds for caps, and patterns for ids, `sid`, `fp` and URIs.

| Message / record | `$defs` key | Covers section |
|---|---|---|
| Envelope base (common fields) | `envelope_base` | 7.1 |
| Error object | `error_object` | 7.6 |
| hello req / res | `envelope_req_hello` / `envelope_res_hello` | 9.1 |
| execute req / res | `envelope_req_execute` / `envelope_res_execute` | 9.2 |
| execute output / exit events | `envelope_evt_output` / `envelope_evt_exit` | 9.2 |
| stream_output req / res | `envelope_req_stream_output` / `envelope_res_stream_output` | 9.3 |
| write_stdin req / res | `envelope_req_write_stdin` / `envelope_res_write_stdin` | 9.4 |
| read_file req / res / chunk / done | `envelope_req_read_file` / `envelope_res_read_file` / `envelope_evt_chunk` / `envelope_evt_done` | 9.5 |
| write_file req / res | `envelope_req_write_file` / `envelope_res_write_file` | 9.6 |
| list_processes req / res | `envelope_req_list_processes` / `envelope_res_list_processes` | 9.7 |
| kill_process req / res | `envelope_req_kill_process` / `envelope_res_kill_process` | 9.8 |
| heartbeat req / res | `envelope_req_heartbeat` / `envelope_res_heartbeat` | 9.9 |
| goodbye req / res / event | `envelope_req_goodbye` / `envelope_res_goodbye` / `envelope_evt_goodbye` | 9.10 |
| generic failed response (`sid` present only after `hello`, 7.1) | `envelope_res_error` | 7.6 |
| enroll / enroll_poll req + res (enrollment connection: no `sid`; pre-authentication operations, not verbs) | `envelope_req_enroll` `envelope_res_enroll` `envelope_req_enroll_poll` `envelope_res_enroll_poll` | 5.10 |
| relay register / connect / open / data / seal (req + res), relay goodbye event | `relay_req_register` `relay_res_register` `relay_req_connect` `relay_res_connect` `relay_req_open` `relay_res_open` `relay_req_data` `relay_res_data` `relay_req_seal` `relay_res_seal` `relay_evt_goodbye` | 14 |
| relay control-plane heartbeat and goodbye (req + res; same bodies as 9.9/9.10, no `sid`) | `relay_req_heartbeat` `relay_res_heartbeat` `relay_req_goodbye` `relay_res_goodbye` | 14.3 |
| hello sub-objects | `hello_policy` `hello_limits` `hello_job` | 9.1 |
| audit sub-objects and type enum | `audit_principal` `audit_peer` `audit_args` `audit_record_type` | 15 |
| host audit records (one per type) | `audit_record_service_start` `audit_record_service_stop` `audit_record_unclean_shutdown` `audit_record_policy_load` `audit_record_crl_load` `audit_record_access_load` `audit_record_auth_ok` `audit_record_auth_fail` `audit_record_session_open` `audit_record_session_resume` `audit_record_session_takeover` `audit_record_session_close` `audit_record_request` `audit_record_result` `audit_record_seal` `audit_record_countersign` `audit_record_rotate` `audit_record_scratch_tamper` `audit_record_enroll` | 15 |
| relay audit records | `relay_audit_record_register` `relay_audit_record_connect` `relay_audit_record_pair` `relay_audit_record_close` `relay_audit_record_countersign` | 14.7 |
| policy file model (documentation) | `policy_file` | 13 |
| host and relay configuration file models (documentation; `additionalProperties:false`, because an unknown key is a startup error) | `config_file` `relay_config_file` | 16.14 |

Body shapes are also defined (`body_req_execute`, `body_res_hello`, and so on) and referenced by the message definitions; the exit object has a single definition (`body_exit`) shared by the `execute` response and the `exit` event. Fields the specification types as `T|null` are **required** (present, possibly `null`), not optional. `schema/validate_examples.py` extracts every `<!-- wrap-schema: NAME -->` comment in this document and validates the JSON block that immediately follows against `{"$ref":"wrap-v1.schema.json#/$defs/NAME"}`; it also recomputes the hash and `prev` linkage of every tagged `audit_record_*` and `relay_audit_record_*` example in document order (15.6).

---

## Appendix B. Worked end-to-end example

One `execute` with streaming, a dropped connection, resume and retry, frame by frame. Session `26b7f9d232512454bb1fdf6339b4d676`, principal `wrap://agent/ci-07`, job `01a173ca51dc7c1d9e2f3a4b5c6d7e8f`. "C→H" is client→host, "H→C" host→client; `fseq` is the connection frame `seq`.

**Phase 1 — connect and hello (connection A, `conn_id` `b367bf881dc31d7d`).**

```
C→H  fseq 1  req hello {version:1, client:"WrapClient/1.0 (PowerShell 5.1.26100)", label:"ci-runner-07/job-4411", resume_sid:null}
H→C  fseq 1  res hello {sid:..., conn_id:"b367bf881dc31d7d", resumed:false, policy:..., limits:..., heartbeat_ms:20000, grace_ms:120000, ...}
```

The host writes `auth_ok` and `session_open` (fsync), mirrors `session_open` to the Event Log.

**Phase 2 — execute, ledger before spawn.**

```
C→H  fseq 2  req execute id=01a173ca51dc7c1d9e2f3a4b5c6d7e8f {program:"C:\\Windows\\System32\\cmd.exe", args:["/c","for /L %i in (1,1,3) do @echo line %i"], stdin:"none", timeout_ms:600000}
            host: authorize -> ledger received+arg_digest (fsync) -> audit request (fsync) -> CreateProcess in [session_job, execute_job] -> ledger running (fsync) -> res
H→C  fseq 2  res execute {job_id:..., pid:4820, state:"running", output_evicted:false}
H→C  fseq 3  evt output {channel:"stdout", seq:1, codepage:437}  + "line 1\r\n"
H→C  fseq 4  evt output {channel:"stdout", seq:2, codepage:437}  + "line 2\r\n"
```

**Phase 3 — connection drops after stdout seq 2.** The client's read times out at 3×`heartbeat_ms`; it closes the socket. The host's write/heartbeat detects the dead connection within 3×`heartbeat_ms` and moves the session to `detached`; the job keeps running, stdout seq 3 and the exit accumulate in the ring buffer.

**Phase 4 — reconnect and resume (connection B, `conn_id` `f5c5e9d4ee1417e3`).**

```
C→H  fseq 1  req hello {version:1, resume_sid:26b7f9d232512454bb1fdf6339b4d676, resume_streams:[{job_id:01a173ca51dc7c1d9e2f3a4b5c6d7e8f, stdout_seq:2, stderr_seq:0}]}
H→C  fseq 1  res hello {resumed:true, conn_id:"f5c5e9d4ee1417e3", jobs:[{job_id:..., state:"running"|"completed", available_stdout:{first_seq:1,last_seq:3}, gap:false}], ...}
            host writes session_resume (fsync)
H→C  fseq 2  evt output {channel:"stdout", seq:3, codepage:437}  + "line 3\r\n"     (replayed after the cursor)
H→C  fseq 3  evt exit {exit_code:0, reason:"exited", duration_ms:120, stdout_bytes:24, stderr_bytes:0, stdout_sha256:..., truncated:false, last_stdout_seq:3, last_stderr_seq:0}
```

Output resumes exactly after the client's cursor (seq 2): no duplicate, no gap. The client's frame `seq` restarted at 1 on connection B (6.4); its next frame is 2.

**Phase 5 — retry of the same execute id (the response in phase 2 is what was lost, not the run).** Had the accept in phase 2 been lost, the client would still have listed the job in `resume_streams` (it minted the id) and would re-send the request on connection B with the same `op`, `id`, body and payload and a fresh `seq`/`ts` (17.1 rule 2):

```
C→H  fseq 2  req execute id=01a173ca51dc7c1d9e2f3a4b5c6d7e8f {identical body and payload; seq 2, fresh ts}
            host: ledger lookup (principal, id) -> completed, same arg_digest
H→C  fseq 4  res execute {job_id:..., pid:4820, state:"completed", output_evicted:false, exit:{exit_code:0, reason:"exited", ...}}
H→C  fseq 5  evt exit {exit_code:0, reason:"exited", ...}
```

The command ran exactly once (phase 2). The retry returns the stored result; because connection B's cursor for the job is already 3 after the replay of phase 4 (11.3: a retried `execute` is attached from the connection's current cursor), no `output` event is replayed before `exit`. Had connection B's `hello` carried no `resume_streams`, the cursor would be 0 and the host would replay stdout seq 1–3 before `exit`. The audit log holds one `request`/`result` pair for the id. Had `wrapd` crashed between the `received` fsync and the spawn confirmation, phase 5 would instead return `unknown_outcome` and the client would raise `WrapOutcomeUnknownException` for the caller to resolve by external verification.

**Phase 6 — close.**

```
C→H  fseq 3  req goodbye {reason:"done"}
H→C  fseq 6  res goodbye {}
            host close_notify at once, client close_notify (ShutdownAsync); then the host runs the 8.6 close sequence
            and writes session_close (fsync), mirroring it to the Event Log
```

---

## Appendix C. Deployment notes

The operator-facing notes this document defers to (5.11, 16.8). `README.md` at the repository root reproduces them for operators who never open this specification (1.4); where the two differ, this appendix wins.

1. **Clock.** `w32time` running and synchronised on every host and client (16.13 step 8): agent certificates live days, `hello` is refused beyond 1 h of skew, and request ids embed the client clock (5.8, 7.3).
2. **Windows PowerShell 5.1 and TLS.** Set `SystemDefaultTlsVersions = 1` and `SchUseStrongCrypto = 1` (DWORD) under both `HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319` and `HKLM\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319`, then start a new PowerShell process. This gives 5.1 the operating-system TLS defaults, and TLS 1.3 where the OS has it (Windows 11 / Server 2022 and later); without it the module passes exactly `Tls12` (5.11), which every host accepts.
3. **Required patch level for 5.1 clients on Windows 11.** The September 2022 or later .NET Framework cumulative update (the KB5015732 fix): without it a TLS 1.3 handshake with a client certificate can hang indefinitely. An unpatched machine can instead set the AppContext switch `Switch.System.Net.DontEnableTls13`; the module MAY set it itself when it detects an unpatched build (5.11).
4. **Long paths.** Paths longer than 259 characters need `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled = 1` in addition to the manifest `wrapd.exe` carries; the installer sets it (16.8).
5. **Event Forwarding.** Subscribe the `WRAP/Operational` channel to an off-box collector with Windows Event Forwarding. Without it the seal mirror lives on the same box as the log and proves nothing against a local administrator (3.2, 15.7).
6. **Firewall.** Listen mode needs the inbound rule of 16.9, scoped to the agents' addresses; relay and direct-dial modes need no inbound rule.
7. **Configuration files.** `wrapd.toml` and `policy.toml` under `%ProgramData%\WRAP`; `wrap-relay.toml` in the relay data directory (16.14, 13). `policy.toml`, the CRLs and the host certificate are hot-reloaded; `wrapd.toml` and `wrap-relay.toml` take effect at the next start.
8. **Audit retention identity.** The installer creates the `WRAP Audit Operators` group and the `WrapAuditRetention` account (16.13 step 2b). Add break-glass administrators to the group when they must rotate or remove audit files by hand; add nothing else to it, and never re-point the retention task at `SYSTEM`.
9. **Client trust directory.** `-TrustRoot` names a directory with `root.crt`, `hosts-ca.crt` and (relay mode) `relays-ca.crt`, one PEM certificate each (17.6). Do not copy `agents-ca.crt` there: it is never used, and its presence usually means the wrong bundle was copied.
10. **Agent credentials.** Pair agents with `Request-WrapEnrollment` and `wrapd pair approve` (5.10): the key is generated on the agent, non-exportable, and never copied; edit the starting rule the approval writes (it allows `cmd.exe` and `powershell.exe`, which run anything, and no file roots); use `--preset full` only for an agent that is meant to administer the host, whose rule is then pinned to its one certificate, and keep `service.allow_service_run_as` off unless that agent needs the service identity; check the name `approve` shows before you confirm. Where a PFX is used instead, load it with `UserKeySet`/`MachineKeySet`, never `EphemeralKeySet`, and let its file ACL grant only the agent's account (5.9). Rotate agent certificates on the 7-day default (re-enrol under the same name) and add a new `fp` to any pin set before deploying it (5.10). Turn `enroll.enabled` on only while agents are being paired if the host is reachable from untrusted networks: an enrollment connection costs the host a pending record (capped by `enroll.max_pending`) but grants nothing until an administrator approves it.
11. **Relay.** Runs on Linux by default; place the data directory on a volume sized for the audit retention you need (90 days of JSONL by default), and remember that the relay sees who talked to whom and when (3.1).

