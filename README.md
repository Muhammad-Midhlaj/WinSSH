# WRAP (WinSSH): Windows Remote Agent Protocol

WRAP lets an automated agent (typically an AI orchestrator driving PowerShell) run programs, move files and manage processes on Windows machines over one mutually authenticated TLS connection. It's SSH-like, but built for agents:

- **Every request is safe to retry.** Each request carries a unique id, and the host's durable ledger answers a retry with the stored result instead of running the command again, across dropped connections and service restarts.
- **Keys, not passwords.** Give an agent one key file the host made, or let the host accept the agent's own SSH public key. Larger deployments can use a private PKI instead, or both.
- **Closed by default.** Only your Tailscale network, or only the addresses you list, can reach the port at all.
- **No inbound port required.** The host can listen, dial out to the agent, or meet it through a relay that only ever sees ciphertext.
- **Isolated sessions.** Every session's processes run in Windows Job Objects with CPU, memory, process-count and time limits, under a low-privilege identity, and die with the session.
- **A tamper-evident audit log.** Records are hash-chained and append-only, with seals mirrored to the Windows Event Log and countersigned by the relay.

| Component | What it is |
|---|---|
| `wrapd` | The host: a Windows service (Rust, tokio + rustls). Default port **9727**. |
| `wrap-relay` | Optional rendezvous relay (Rust, any OS). Default port **9728**. |
| `WrapClient` | The agent side: a PowerShell module for Windows PowerShell 5.1 and PowerShell 7.2+. |

The normative specification is [docs/PROTOCOL.md](docs/PROTOCOL.md); [docs/DESIGN-RATIONALE.md](docs/DESIGN-RATIONALE.md) explains why it is built this way. This README is the operator's guide. Its [deployment notes](#deployment-notes) reproduce the spec's Appendix C, and where the two differ the specification wins.

## How it works

```
 agent (PowerShell)                                   Windows host
 ┌──────────────────┐   mutual TLS, frames:           ┌──────────────────────────────┐
 │ WrapClient       │   12-byte header + JSON         │ wrapd (service)              │
 │  Invoke-Remote…  │ ─ envelope + raw payload ─────► │  policy ─ ledger ─ audit     │
 │  retries by id   │ ◄──── responses, output ──────  │  per-session Job Objects     │
 └──────────────────┘          events                 │  jobs as WrapRunner / user   │
                                                      └──────────────────────────────┘
```

A session starts with `hello`, after which the agent sends requests from a small verb set: `execute`, `stream_output`, `write_stdin`, `read_file`, `write_file`, `list_processes`, `kill_process`, `heartbeat`, `goodbye`. Output streams back as events, followed by exactly one `exit`. If a connection drops, the module reconnects, resumes the session and resends the same request id. The host then re-attaches to the running job or returns its stored result; nothing runs twice and no output is duplicated.

## Quick start with access keys

This is the short way: no CA, no certificates to issue. For the certificate way see [With a private PKI](#with-a-private-pki).

**On the Windows machine agents should reach**, run `wrap-host.exe` (the WRAP Host app). It asks for administrator rights, then:

1. Choose who may connect: every machine on your Tailscale network, or only the addresses you list. Press **Set up this machine**.
2. Give an agent access, one of two ways:
   - **Create a key and download it.** You get one file, `<name>.wrapkey`. Give it to the agent. It holds the private key, the host keeps no copy, and anyone who has the file can connect.
   - **Add a public key.** Paste the agent's `~/.ssh/id_ed25519.pub` (or open the file). You get `<name>.wraphost`, which only says where the host is and holds no secret.

The same from an elevated prompt:

```powershell
wrapd setup                                             # Tailscale if this machine is on a tailnet
wrapd setup --network direct --allow 192.168.1.20       # no Tailscale: only this agent address
wrapd key new claude-agent                              # writes claude-agent.wrapkey
wrapd key add laptop --public-key .\id_ed25519.pub      # writes laptop.wraphost
wrapd status                                            # who may connect, where, the host key
```

**On the agent's machine:**

```powershell
wrap-client --access .\claude-agent.wrapkey exec --shell cmd "hostname"
wrap-client --access .\laptop.wraphost --identity $HOME\.ssh\id_ed25519 exec --shell cmd "hostname"
```

or from PowerShell, without `wrap-client.exe`:

```powershell
Import-Module .\client\WrapClient\WrapClient.psd1
$s = Connect-WrapSession -AccessFile .\claude-agent.wrapkey
Invoke-RemoteExecute -Shell cmd -Command hostname
```

Set `WRAP_ACCESS` (and `WRAP_IDENTITY`) to leave the options out. `wrap-client keygen <file>` makes a key pair for an agent that has none.

**Changing access later:**

| To | Run (or use the app) |
|---|---|
| Admit one more address | `wrapd network allow 192.168.1.21` |
| Stop admitting it | `wrapd network deny 192.168.1.21` |
| Switch between Tailscale and a list | `wrapd network set --mode tailscale`, or `--mode direct --allow ...` |
| Let a key lapse by itself | `wrapd key new <name> --days 30` |
| Take a key back | `wrapd key remove <name>` (ends its open sessions) |
| Move an agent from a certificate to a key, same rights | `wrapd key add <name> --public-key <file> --existing-rule` |
| Let an agent administer the host | `wrapd key new <name> --role full` |

Good to know:

- **What a key may do** is its rule in `%ProgramData%\WRAP\policy.toml`. The default role runs any command as `WrapRunner`, a local account without administrator rights, and moves no files outside the session's scratch directory. Edit the rule to allow folders.
- **Tailscale mode checks the adapter,** not just the address: `100.64.0.0/10` is also used by some carriers and hotspots.
- **The host key is what agents trust.** `wrapd uninstall --purge` followed by a new setup makes a new one, and every access file must be handed out again.
- **Keys with a passphrase** do not work unattended, and SSH keys of type RSA need converting first; `wrap-client` prints the command.
- **An existing certificate host** can run `wrapd setup` too: its certificates, agents and policy keep working, and access keys are added. The network gate then applies to every agent.

Build the app with `powershell -File host-app\Build-HostApp.ps1` after `cargo build --release -p wrapd -p wrap-client`. It is one file and needs nothing else on the target.

## With a private PKI

### 1. Build

The server is one Cargo workspace (`server/`). It needs Rust (stable), the Visual Studio 2022 Build Tools (C++ workload) and NASM:

```bash
cd server && cargo build --release -p wrapd -p wrap-relay
```

The binaries are `server/target/release/wrapd.exe` and `wrap-relay.exe`. The C runtime is linked statically, so a host needs nothing else installed. Without a local toolchain, or on a machine where Smart App Control blocks freshly built executables, build inside the Windows build container:

```bash
server/scripts/cargo-wincontainer.sh build --release -p wrapd -p wrap-relay
```

The agent side ships as `wrap-client-setup.exe`, a setup wizard that installs the `WrapClient` module (just for the user, or for all users), imports the agent certificate, tests and saves the connection, and adds a WRAP Shell shortcut ([client/README.md](client/README.md#install)). It needs no toolchain: Windows' own C# compiler builds it.

```powershell
powershell -ExecutionPolicy Bypass -File client\setup\Build-Setup.ps1   # or pwsh -File; writes client\setup\bin\wrap-client-setup.exe
```

### 2. Issue certificates

WRAP uses one offline Root with three class intermediates (Hosts-CA, Agents-CA, Relays-CA). Every leaf carries exactly one `wrap://host/<name>`, `wrap://agent/<name>` or `wrap://relay/<name>` URI. `wrapd cert` does all of it:

```powershell
wrapd cert init-root --name "Example WRAP Root" --ca-dir C:\wrap-ca          # keep this offline
wrapd cert issue-ca --class hosts  --ca-dir C:\wrap-ca
wrapd cert issue-ca --class agents --ca-dir C:\wrap-ca
wrapd cert issue-ca --class relays --ca-dir C:\wrap-ca                         # relay mode only
wrapd cert issue-host  --name build-07 --ca-dir C:\wrap-ca --out C:\wrap-out    # 90 days
```

Leaves are written as PEM (`<name>.crt` with the chain, `<name>.key` in PKCS#8).

**Agents are paired, not issued by hand.** Once the host runs with `[enroll] enabled = true` (step 3), an agent asks the host for its own certificate: `Request-WrapEnrollment` (step 4) generates a non-exportable key on the agent and shows a one-time pairing token; on the host an administrator approves it with the Agents-CA key:

```powershell
wrapd pair list                                      # what is waiting: id, full name, key fingerprint, source, age
wrapd pair approve --ca-dir C:\wrap-ca               # prompts for the token (no echo); or: wrapd pair approve <token> --ca-dir C:\wrap-ca
wrapd pair approve --ca-dir C:\wrap-ca --preset full # an agent meant to administer the host: the widest rule, pinned to its certificate
wrapd pair deny <request_id>                         # the agent's next poll is told "denied"
```

`approve` first shows the request (the name the agent asked for, its principal, key fingerprint, source address and age) and the policy change, and asks you to confirm (`--yes` skips the question in scripts). It refuses, before signing anything, a name that already has a pairing block in `policy.toml` (another certificate for that name is in use, or the agent is renewing: `--no-rule` keeps the current rule, `--replace` rewrites it) and a name that an earlier rule's principal glob already matches (that rule would decide what the agent may do: `--allow-shadowed` if that is what you want). It then signs only the agent's public key (name from the request, 7 days by default, `--days` up to 30) and appends a `[[rule]]` for `wrap://agent/<name>` to `policy.toml` between `# wrapd pair: … (begin)` / `(end)` markers. That rule is a **starting point to edit**, not a safe default: it allows the ten verbs and `cmd.exe` and `powershell.exe` by full path, which can run any program as the agent's run-as account, and no read or write roots (no file transfers outside the session's scratch directory). `approve` prints it with an `edit:` line; narrow or extend the block to what the agent needs, and the host hot-reloads the file. `--preset full` writes the widest rule the policy allows instead, for an agent meant to administer the host: every verb, the shells and every program in `%SystemRoot%` and `System32`, read on every fixed drive, write on the other fixed drives and on `C:\Users` and `%ProgramData%` (the host refuses a write root that holds an allowed program, so not `C:\` itself), `runner` and `restricted` (plus `service` when `wrapd.toml` has `service.allow_service_run_as = true`) with elevation (`--run-as-user <name>` adds `user:<name>`, which elevation needs), and all processes. That rule is pinned to the certificate the approval issues. Renew such an agent with `--repin`: it adds the new certificate's fingerprint to the block and keeps the old one and your edits, so remove the old fingerprint from `pin` once the agent uses its new certificate. The host still applies its own limits: no `runner`, `user:` or elevation under the `virtual` profile. `--rule <file>` writes your own rule body instead, `--no-rule` leaves the policy alone, and `--data-dir` names the data directory of a `--dev` instance. Before writing, `approve` loads the edited `policy.toml` with the host's own checks (`--profile system|virtual` when the file only loads under one), so an approval never leaves a policy the host refuses. The token itself is never stored or logged by either side; the host keeps only its SHA-256.

For an agent that cannot reach the host before it has a certificate, `wrapd cert issue-agent --name ci-07 --ca-dir C:\wrap-ca --out C:\wrap-out` still issues a PEM pair (7 days by default), and with PowerShell 7 you can make a PFX from it:

```powershell
$c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile('C:\wrap-out\ci-07.crt', 'C:\wrap-out\ci-07.key')
[IO.File]::WriteAllBytes('C:\agent\ci-07.pfx', $c.Export('Pfx', (Read-Host -AsSecureString 'PFX password')))
```

`wrapd cert issue-agent --pfx <file>` prints the equivalent `openssl` / `certutil -MergePFX` commands.

### 3. Install the host

From an elevated prompt on the Windows host, put the host's material in one directory: `host.crt`, `host.key`, `agents-ca.crt`, plus `relays-ca.crt` and `root.crt` for relay mode, and optionally `agents.crl`. Then:

```powershell
wrapd install --pki C:\wrap-out\host-pki --policy .\policy.toml --firewall-remote 10.20.0.0/24 --start
```

The installer is idempotent; run it again to repair or upgrade. Pass `--dry-run` to see the plan. It sets up:

- the `wrapd` service (default `--profile system`: LocalSystem, with jobs run as the low-privilege `WrapRunner` account; or `--profile virtual`: `NT SERVICE\wrapd`);
- the accounts `WrapRunner` and `WrapAuditRetention` and the group `WRAP Audit Operators`;
- `%ProgramData%\WRAP` with its ACLs: the audit log is append-only even for the service itself;
- the `WRAP/Operational` Event Log channel and the `WRAP Audit Retention` scheduled task;
- the listen-mode firewall rule, scoped to `--firewall-remote` (default `localsubnet`; `--no-firewall` skips it);
- `LongPathsEnabled`, plus a check that `w32time` is running and synchronised.

`wrapd uninstall` removes it again; `--purge` also deletes the data directory.

Without `--config` the installer writes the complete `wrapd.toml` template (spec 16.14), set to listen mode on 9727, with pairing **off**. To let agents pair, set `enabled = true` in its `[enroll]` table (listen mode only; `max_pending`, `pending_ttl_ms` and `pickup_ttl_ms` bound what a stranger can leave behind) and restart the service: a connection without a client certificate may then send exactly one enrollment request and nothing else, and it gets nothing until you run `wrapd pair approve`. Without `--policy` the installer writes a policy with **no rules**: WRAP is default-deny, so nothing can connect until you add one, or until a pairing approval adds its block. A minimal policy:

```toml
[[rule]]
principal      = "wrap://agent/ci-*"
allowed_verbs  = ["hello","execute","stream_output","write_stdin","read_file","write_file",
                  "list_processes","kill_process","heartbeat","goodbye"]
exec_allowlist = ['C:\Windows\System32\cmd.exe', 'C:\Program Files\Git\cmd\git.exe']
read_roots     = ['C:\ci']
write_roots    = ['C:\ci\out']
run_as_allowed = ["runner"]
default_run_as = "runner"
```

Every field, default and limit is in spec section 13. Note that an allowlisted shell (`cmd.exe`, `powershell.exe`) grants unrestricted execution to that principal. `policy.toml` is hot-reloaded.

### 4. Connect

```powershell
Import-Module .\client\WrapClient\WrapClient.psd1
# trust\ holds root.crt and hosts-ca.crt (and relays-ca.crt for relay mode), one PEM certificate each

# First time: pair with the host. Prints a token such as K7QM-3ZRX-…; the host administrator runs
# `wrapd pair approve <token> --ca-dir C:\wrap-ca`, and the certificate lands in Cert:\CurrentUser\My.
$cert = Request-WrapEnrollment -Host build-07:9727 -HostUri wrap://host/build-07 -TrustRoot C:\agent\trust -Name ci-07 -PassThru
$s = Connect-WrapSession -Host build-07:9727 -Certificate $cert.Thumbprint -TrustRoot C:\agent\trust
# (or, with a hand-issued PFX: -Certificate C:\agent\ci-07.pfx)

Invoke-RemoteExecute -Shell cmd -Command 'git -C C:\ci\repo status'
Invoke-RemoteExecute -Program 'C:\Program Files\Git\cmd\git.exe' -ArgumentList '--version'
Send-RemoteFile -Path .\build.zip -Destination C:\ci\out\build.zip -Mode Overwrite
Get-RemoteFile -Path C:\ci\out\report.xml -Destination .\report.xml
Disconnect-WrapSession
```

[client/README.md](client/README.md) documents every cmdlet, the typed exceptions and the retry rules.

### Without PowerShell: wrap-client

`wrap-client.exe` is a standalone Rust client with the module's wire protocol, host validation and enrollment, for automation that starts one process per action. Every protocol verb is a subcommand; `--json` prints exactly one JSON object per command and the exit code classifies failures (4 policy or authentication, 5 not found or exists, 6 outcome unknown, ...). Certificates are interchangeable with the module: one paired by `Request-WrapEnrollment` works with `--cert-thumbprint`, and one enrolled by `wrap-client enroll` works with `Connect-WrapSession -Certificate`.

```powershell
cd server; cargo build --release -p wrap-client      # target\release\wrap-client.exe

wrap-client --host build-07:9727 --trust-root C:\agent\trust enroll --name ci-07 --save-connection
wrap-client --json exec --shell cmd "git -C C:\ci\repo status"
wrap-client --json put .\build.zip C:\ci\out\build.zip --write-mode overwrite
# A session across invocations: start a job, feed it, collect it, end the session.
wrap-client --session s.json --json exec --stdin-stream --program C:\Windows\System32\cmd.exe --arg /c --arg more
wrap-client --session s.json --json stdin <job_id> --text "hello" --newline --close
wrap-client --session s.json --json output <job_id> --follow
wrap-client --session s.json --json goodbye
```

[server/crates/wrap-client/README.md](server/crates/wrap-client/README.md) lists every command, the JSON shapes and the exit codes.

## Topologies

| Mode | Host config (`[host] mode`) | Agent | Inbound port on the host |
|---|---|---|---|
| Listen | `listen`, `[listen] bind = "0.0.0.0:9727"` | `Connect-WrapSession -Host build-07:9727` | 9727 (firewall rule created by the installer) |
| Direct dial | `direct_dial`, `[[direct_dial.endpoints]] addr = "agent:9729"`, `principal = "wrap://agent/ci-07"` | `Connect-WrapSession -Mode Wait -ListenPort 9729 -Host wrap://host/build-07`, or `Start-WrapListener` | none |
| Relay | `relay`, `[relay] addr = "relay.example:9728"`, `uri = "wrap://relay/edge-01"` | `Connect-WrapSession -Mode Relay -Host wrap://host/build-07 -Relay relay.example:9728` | none |

The host is always the TLS server and the agent always the TLS client, whoever opens the TCP connection. In relay mode the agent and host run their own TLS session end to end, inside the TLS connection each has to the relay. The relay authenticates both sides but can never read or forge WRAP traffic; it only sees who talked to whom, when, and how much.

Run the relay with `wrap-relay run --config <dir>\wrap-relay.toml`. Its file format is in spec 16.14: bind address, data directory, the relay leaf and key, and `hosts_ca` / `agents_ca`. `wrap-relay export-countersigns --host <uri>` exports the relay's record of the seals it countersigned; `wrapd verify-audit` checks a host's log against it.

## Operating it

- **Audit.** `%ProgramData%\WRAP\audit\wrap-YYYYMMDD.jsonl` holds one hash-chained record per event. A `request` record is written before any side effect, and a `result` record after. Seals go to the Event Log (`WRAP/Operational`, event 1101) and, in relay mode, to the relay for countersigning. Check a log with `wrapd verify-audit --dir C:\ProgramData\WRAP\audit`.
- **Retention.** The `WRAP Audit Retention` task deletes logs older than `audit.retention_days` (90). Each deletion is itself recorded as a `rotate` record through `wrapd audit-note`. The service cannot delete audit files.
- **Certificates.** `host.crt` / `host.key` and the CRL are hot-reloaded. Agent certificates are short-lived on purpose (7 days by default, 30 at most): an agent renews by pairing again under the same name (`Request-WrapEnrollment`, then `wrapd pair approve --no-rule` to keep its rule block, or `--replace` to rewrite it; `--repin` for an agent whose block pins its certificate, as `--preset full` writes), and `wrapd cert crl --class agents --revoke <serial>` revokes one early. `wrapd pair list` shows pending requests; the `enroll` audit records trace every request from `requested` to `picked_up`, `denied` or `expired`.
- **Stopping.** On stop, the service tells connected agents it is going away and finishes or terminates running jobs within 20 s. It then writes a final audit seal and, in relay mode, has the relay countersign it.

## Deployment notes

Reproduced from spec Appendix C.

1. **Clock.** Keep `w32time` running and synchronised on every host and client. Agent certificates live for days, `hello` is refused beyond 1 h of clock skew, and request ids embed the client's clock.
2. **Windows PowerShell 5.1 and TLS.** Set `SystemDefaultTlsVersions = 1` and `SchUseStrongCrypto = 1` (DWORD) under both `HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319` and `HKLM\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319`, then start a new PowerShell process. This gives 5.1 the operating system's TLS defaults, including TLS 1.3 where the OS has it (Windows 11 / Server 2022 and later). Without it the module uses exactly TLS 1.2, which every host accepts.
3. **Required patch level for 5.1 clients on Windows 11.** Install the September 2022 or later .NET Framework cumulative update (the KB5015732 fix). Without it, a TLS 1.3 handshake with a client certificate can hang indefinitely.
4. **Long paths.** Paths longer than 259 characters need `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled = 1`; the installer sets it.
5. **Event Forwarding.** Subscribe the `WRAP/Operational` channel to an off-box collector with Windows Event Forwarding. Without it the seal mirror lives on the same box as the log and proves nothing against a local administrator.
6. **Firewall.** With access keys the rule follows `wrapd network` and needs no care. Otherwise listen mode needs the inbound rule, scoped to the agents' addresses (`--firewall-remote`). Relay and direct-dial modes need no inbound rule.
7. **Configuration files.** `wrapd.toml` and `policy.toml` live in `%ProgramData%\WRAP`; `wrap-relay.toml` lives in the relay's data directory. `policy.toml`, the CRLs and the host certificate are hot-reloaded. Changes to `wrapd.toml` and `wrap-relay.toml` take effect at the next start.
8. **Audit retention identity.** The installer creates the `WRAP Audit Operators` group and the `WrapAuditRetention` account. Add break-glass administrators to the group when they must rotate or remove audit files by hand. Add nothing else to it, and never re-point the retention task at `SYSTEM`.
9. **Client trust directory.** `-TrustRoot` names a directory holding `root.crt`, `hosts-ca.crt` and (relay mode) `relays-ca.crt`, one PEM certificate each. Don't copy `agents-ca.crt` there: it is never used, and its presence usually means the wrong bundle was copied.
10. **Agent credentials.** The agent PFX is loaded with `UserKeySet`/`MachineKeySet`, never `EphemeralKeySet`, and its file ACL should grant only the agent's account. Rotate agent certificates on the 7-day default, and add a new fingerprint to any pin set before deploying it.
11. **Relay.** It runs on Linux by default. Put its data directory on a volume sized for the audit retention you need (90 days of JSONL by default). Remember that the relay sees who talked to whom, and when.

## Security model in brief

- **Agents can do only what their policy rule allows.** That covers verbs, programs (absolute-path allowlist), file roots (checked on the final resolved path, then again by NTFS under impersonation), run-as identities and resource limits. A leaked agent key is worth exactly that rule until the certificate expires or is revoked.
- **Hosts and agents can't impersonate each other,** because their certificates come from different intermediates. The agent checks the host's issuer, `serverAuth` usage and exact `wrap://host/<name>`, with optional fingerprint pins.
- **UAC is never prompted.** Elevation is a policy decision: `elevated:true` with `run_as = "user:<admin>"` gives that administrator's full token, and only when the rule allows it.
- **A local administrator or SYSTEM on the host can do anything,** including rewrite the audit log. Tamper evidence against them comes only from copies that leave the box: forwarded Event Log seals and the relay's countersignature records.

Spec section 3 has the full threat model; the design rationale lists the open risks v1 accepts.

## Repository layout

| Path | Contents |
|---|---|
| `docs/PROTOCOL.md` | The normative WRAP v1 specification |
| `docs/DESIGN-RATIONALE.md` | Architecture decision records and open risks |
| `schema/` | JSON Schema of every message and audit record, and the validator for the spec's examples |
| `server/` | Cargo workspace: `wrap-proto` (framing, envelopes, canonical JSON, audit chain), `wrapd`, `wrap-relay`, `wrap-client` (the Rust agent client); [ARCHITECTURE.md](server/ARCHITECTURE.md), [INTERFACES.md](server/INTERFACES.md) |
| `host-app/` | The WRAP Host app `wrap-host.exe` (C#, .NET Framework 4.8): setup, network and keys in one window |
| `client/` | The `WrapClient` module and its end-to-end tests; `client/setup`, the setup wizard `wrap-client-setup.exe` (C#, .NET Framework 4.8); `client/dist`, the download page |
| `test/` | Integration suites: Windows container and Hyper-V VM ([test/README.md](test/README.md)) |

## Development and tests

| What | Command | Runs |
|---|---|---|
| Server unit and integration tests | `server/scripts/cargo-wincontainer.sh test --workspace` | In a Hyper-V isolated Windows container: framing, ledger, audit, policy and relay tests, in-process dev-mode hosts, a relay-mode host, and a real `wrapd install` of the service |
| Lints | `server/scripts/cargo-wincontainer.sh clippy --workspace --all-targets -- -D warnings` and `... fmt --all --check` | |
| Client suite (quick) | `client/tests/run-container-tests.sh` | WrapClient against dev-mode listen, relay and direct-dial hosts, on PowerShell 5.1 and 7 |
| Access files from PowerShell | `powershell -File client\tests\Invoke-AccessFileTests.ps1` | `Connect-WrapSession -AccessFile` against a dev host |
| Network gate on real addresses | `cargo test -p wrap-client --test access -- --ignored` | Refusal and admission over the LAN and Tailscale addresses of this machine; Windows Firewall may ask about the test program |
| wrap-client parity | `pwsh client/tests/Invoke-WrapClientParity.ps1 -Root <dir> -Bin server\target\debug` | `wrap-client` and WrapClient against dev hosts: identical request bodies (ledger `arg_digest`), certificates usable both ways |
| Container suite | `pwsh test/run-container.ps1` | WrapClient against the installed service, plus host tests (virtual profile, `user:<name>`, Event Log), on both runtimes |
| Native suite | `.\test\run-native.ps1` (elevated; Smart App Control off) | Both suites on this machine against the real service, plus UAC and the administrator token (tests 25, 25b) and the firewall rule; asks before it changes the machine and cleans up after |
| VM suite | `.\test\vm.ps1 -Provision -IsoPath <iso>`, then `.\test\vm.ps1 -Suite all` (elevated) | The same on a disposable VM, plus Event Log forwarding and the firewall rule enforced from another machine |

Server tests also run natively (`cd server; cargo test --workspace`) on a machine that can run freshly built executables. The container scripts exist for machines where Smart App Control blocks them. Docker Desktop must be in Windows-container mode for the container suites. `$env:WRAP_TRACE = 1` makes the module print every frame it sends and receives to stderr.

## Status

WRAP v1 is implemented end to end.

**Verified so far:**
- Access keys and the network gate, natively on Windows 11 Pro 26300 (the whole workspace: 411 tests, clippy and format clean): downloaded keys, uploaded SSH keys (Ed25519, ECDSA P-256 and P-384), removal ending a live session, forged and expired keys, refusal and admission over real LAN and Tailscale addresses, and `Connect-WrapSession -AccessFile` on Windows PowerShell 5.1.
- The Rust workspace (296 tests, clippy and format clean), in the Windows container and natively.
- The client suite on Windows PowerShell 5.1 and PowerShell 7 (31 tests each against the installed service, in listen, relay and direct-dial modes).
- The container host suite (9 tests per runtime).
- `wrap-client`, natively on Windows 11 Pro 26300: the workspace's 392 tests (67 of them wrap-client's: every verb through the binary, the session file across processes, enrollment into files and CNG, relay and wait mode, a connection cut during an `execute`, and the failure paths against a scripted host); `client/tests/Invoke-WrapClientParity.ps1` (23 checks: identical ledger `arg_digest` and output for the same calls from the module on 5.1 and 7 and from `wrap-client`, certificates of either client used by the other, ECDSA and RSA); the WrapClient suite unchanged (37 per runtime). Its Linux build is not verified.
- The native suite on Windows 11 Pro 26300 with UAC on, Windows PowerShell 5.1 and PowerShell 7.6: the client suite (31 per runtime) and the host suite (18 per runtime). It covers user:<name> logons, UAC and the administrator token (tests 25, 25b), the virtual profile's restricted children (test 47), the Event Log mirror of every seal (19) and the firewall rule (16.9). Everything passed.

- `wrapd setup` as an upgrade of a certificate host on Windows 11 (2026-12-30): policy and host key kept, firewall rule rewritten, an agent moved to a key with `--existing-rule`, its old certificate still accepted.

**Not yet verified:**
- **The WRAP Host app elevated, and a first-time `wrapd setup`.** The app was driven against a dev instance only, and `setup` has run for real only as an upgrade. `-AccessFile` on PowerShell 7 has not run either.
- **`-Shell pwsh` natively.** That machine had only the Store/winget PowerShell 7, which no job account can execute: Program Files\WindowsApps grants execute only to tokens carrying the package's app id. Hosts that offer pwsh to agents need the MSI or zip install; the container suite covers the leg with one.
- **The VM suite** (Event Log forwarding, firewall enforcement from another machine) has not run; it needs a Hyper-V host and a Windows Server ISO.
- The suites cover a large part of the conformance matrix in spec section 20.2, but not all 69 tests as named cases. Notably missing: the wrong-issuer certificates of tests 14b/25b, the VHDX hard-quota variant, and the CRL, takeover-cap and admission-limit scenarios as end-to-end tests.

## Contributing

Issues and pull requests are welcome. Before you send a change, run `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` in `server/`, and the module suites in `client/tests` when you touch the client. A change to the wire format or to host behaviour also changes [docs/PROTOCOL.md](docs/PROTOCOL.md).

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

## License

Copyright (C) 2026 Muhammad Midhlaj.

WRAP (WinSSH) is free software: you can redistribute it and modify it under the terms of the GNU General Public License, version 3 only ([LICENSE](LICENSE), SPDX `GPL-3.0-only`). It comes without any warranty. The libraries it uses keep their own licenses.
