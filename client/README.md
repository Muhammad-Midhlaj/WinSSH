# WrapClient

The PowerShell client for WRAP v1, the Windows Remote Agent Protocol ([docs/PROTOCOL.md](../docs/PROTOCOL.md), section 17). It opens mutually authenticated TLS sessions with `wrapd` hosts and runs programs, moves files and controls processes on them, with every request safe to retry.

Runs on **Windows PowerShell 5.1** (.NET Framework 4.8) and **PowerShell 7.2+** on Windows. The end-to-end tests run on both against real `wrapd` hosts.

## Install

`wrap-client-setup.exe` is a setup wizard that carries the module; it is the only file an agent machine needs (Windows 10 or 11, whose .NET Framework 4.8 it uses). Build it with `client\setup\Build-Setup.ps1` (Windows PowerShell 5.1 or PowerShell 7; it uses the C# compiler that ships with Windows) and find it in `client\setup\bin\`. The wizard walks through:

1. **Who gets it.** *Just for me*, the default, needs no administrator rights: the module goes to `Documents\WindowsPowerShell\Modules` and `Documents\PowerShell\Modules` (the folders the two editions search, OneDrive redirection included), WRAP Shell and a copy of setup to `%LOCALAPPDATA%\WRAP`. *All users of this computer* asks for administrator permission once and installs to `%ProgramFiles%\WindowsPowerShell\Modules` (found by 5.1 and 7) and `%ProgramFiles%\WRAP Client`. Installing replaces earlier versions in that scope, including copies the old console installer left in Program Files, and then checks that both editions import the module.
2. **The execution policy.** Windows PowerShell 5.1 on Windows clients defaults to `Restricted`, which refuses script modules. When it would block the module, a check box (ticked by default) sets `RemoteSigned` for your account (all users: for the computer). Setup never touches a policy set by Group Policy, or PowerShell 7's, and leaves the policy alone when the box is cleared. WRAP Shell runs with `-ExecutionPolicy Bypass` and works either way, except under Group Policy: a policy set there (`Restricted` or `AllSigned`) outranks `-ExecutionPolicy Bypass`, so Windows PowerShell 5.1 cannot load the module at all. Setup then says so, installs anyway when PowerShell 7 is there (WRAP Shell and the connection test use it), and asks you to install PowerShell 7 first when it is not; nothing is changed in that case.
3. **The connection (optional).** First the trust folder (`root.crt`, `hosts-ca.crt`, and `relays-ca.crt` for relay mode) and the host: address, port and `wrap://host/<name>`, or a relay. Then the agent certificate, in one of two ways:
   - **Pair with the host (no certificate file yet)** (PROTOCOL.md 5.10; the host must have `[enroll] enabled = true` and be reachable directly: with *Through a relay* chosen this option is unavailable, and agents behind a relay get a `.pfx` from the administrator). Setup suggests this computer's name as the **Agent name**; **Request certificate** makes an ECDSA P-256 key in your user key store (persisted, not exportable; it never leaves the machine), sends a certificate request to the host and shows a **pairing token** (13 groups of four letters and digits, with a Copy button). Give the token to the host's administrator, who approves it there with `wrapd pair approve <token>` after checking the agent name it shows; that signs the request and adds a starting policy rule for the new agent, which the administrator edits. Setup waits up to 15 minutes, picks the certificate up (the host hands it out once), puts it in `Cert:\CurrentUser\My` and uses it from then on. **Stop request** (or Esc) gives up at any point; the key is deleted and the request on the host expires by itself. A denied or expired request, or a host without pairing enabled, is reported in plain words, with the raw error under *Show details* right below it.
   - **I have a certificate file (.pfx)**: choose the `.pfx` and its password. Setup checks it as you type (a private key, exactly one `wrap://agent/<name>`, the expiry) and shows each problem under the box it is about.

   Trust files are checked too (one PEM certificate per file, each issued by the root). **Test connection** runs `Connect-WrapSession` and `Get-WrapPolicy` with Windows PowerShell 5.1 (PowerShell 7 when Group Policy blocks 5.1) and says in plain words what the host allows or what went wrong (nothing listening, unknown address, no answer within 30 seconds, wrong host name, untrusted host certificate, refused agent certificate, clock skew), with the raw error under *Show details*. **Stop test** (or Esc) ends a test early; the test always deletes the temporary key it loaded from a `.pfx`. **Next** imports a chosen `.pfx` into `Cert:\CurrentUser\My` (key not exportable; it replaces the WRAP certificate imported before), copies the trust files to `%LOCALAPPDATA%\WRAP\trust` and saves `%LOCALAPPDATA%\WRAP\connection.json` (UTF-8). Neither the password nor the pairing token is stored anywhere.
4. **WRAP Shell** (Start menu; a desktop shortcut on request) opens PowerShell 7 when you have it and setup saw it load the module, else Windows PowerShell, imports the module and connects with the saved connection. The session is the default for every cmdlet and is also in `$WrapSession`.

Running setup again, *WRAP Client Setup* in the Start menu, or *Modify* in Settings > Apps opens a page with **Update / Repair**, **Set up the connection** (for a renewed agent certificate) and **Uninstall**. A copy the old console installer left in Program Files (the module only, without WRAP Shell or an Apps & Features entry) shows up there with **Finish installing** and **Install just for me**. Setup never installs an older version over a newer one without asking, and a module folder that is a link (a junction to a source tree, say) is replaced as a link: the files it points to are not touched. Uninstall removes the module copies, shortcuts, the Apps & Features entry, the program folder and, unless you clear its box, the WRAP certificate setup imported, key included. It leaves the execution policy as it is.

For scripts (`--help` prints the details):

```text
wrap-client-setup.exe --quiet [--all-users] [--set-execution-policy] [--log <file>]
wrap-client-setup.exe --uninstall [--quiet] [--all-users] [--keep-certificate] [--log <file>]
```

Exit codes: 0 done, 1 failed, 2 wrong arguments, 3 administrator rights needed (`--quiet --all-users` must run from an elevated prompt). It is a Windows program, so PowerShell does not wait for it: use `Start-Process wrap-client-setup.exe '--quiet' -Wait -PassThru`. The sources are in `client/setup`: `src/` (C#), `scripts/WrapShell.ps1` (the launcher), `scripts/TestConnection.ps1` (the connection test) and `scripts/Pair.ps1` (pairing, which runs `Request-WrapEnrollment` and reports the token on a tagged output line), `app.manifest` and `Build-Setup.ps1`.

The executable is not code-signed: SmartScreen asks before the first run of a downloaded copy (More info, then Run anyway), and on a machine with Smart App Control on it is blocked. Without the installer, copy `client\WrapClient` anywhere and `Import-Module <path>\WrapClient.psd1` (run `Unblock-File` on the files of a downloaded copy first).

## Quick start

```powershell
Import-Module .\client\WrapClient\WrapClient.psd1

# Given an access file by the host's operator (`wrapd key new`)? That is all you need.
$s = Connect-WrapSession -AccessFile .\my-agent.wrapkey

# No agent certificate yet? Pair with the host (PROTOCOL.md 5.10): a new, non-exportable key in
# your user key store, a token to give the host's administrator (who runs
# `wrapd pair approve <token>` there), and the issued certificate in Cert:\CurrentUser\My.
$e = Request-WrapEnrollment -Host build-07:9727 -TrustRoot .\trust -PassThru
$s = Connect-WrapSession -Host build-07:9727 -Certificate $e.Thumbprint -TrustRoot .\trust

# Or with a certificate you were given (PFX, store thumbprint or X509Certificate2) and the trust
# directory holding root.crt, hosts-ca.crt and, for relay mode, relays-ca.crt (PROTOCOL.md 17.6).
$s = Connect-WrapSession -Host build-07:9727 -Certificate .\ci-07.pfx -TrustRoot .\trust

Invoke-RemoteExecute -Shell cmd -Command 'dir C:\ci'
Invoke-RemoteExecute -Program C:\Windows\System32\cmd.exe -ArgumentList '/c', 'ver'
Invoke-RemoteExecute -Shell pwsh -Command 'Get-Date' -Stream { Write-Host $_.Text -NoNewline }

Send-RemoteFile -Path .\build.zip -Destination C:\ci\in\build.zip -Mode Overwrite
Get-RemoteFile -Path C:\ci\out\report.xml -Destination .\report.xml

Disconnect-WrapSession
```

The last session opened is the default for every cmdlet; pass `-Session` to use another.

## Topologies

| Mode | Command | Ports |
|---|---|---|
| Listen | `Connect-WrapSession -Host build-07:9727 ...` | the host listens on 9727 |
| Relay | `Connect-WrapSession -Mode Relay -Host wrap://host/build-07 -Relay relay.example:9728 ...` | both sides dial out to the relay; TLS-in-TLS end to end |
| Direct dial | `Connect-WrapSession -Mode Wait -ListenPort 9729 -Host wrap://host/build-07 ...` or `Start-WrapListener` | the host dials the agent; no inbound port on the host |

When the address's host part is not the host's name (an IP address, say), add `-HostUri wrap://host/<name>`; likewise `-RelayUri` for the relay. The host's certificate must carry exactly that SAN URI and chain to the configured Root through Hosts-CA (relay: Relays-CA). `-HostPin` / `-RelayPin` add fingerprint pins (SHA-256 of the certificate, 64 hex).

## Cmdlets

| Cmdlet | Does |
|---|---|
| `Request-WrapEnrollment` | Pairs this machine with a listen-mode host (5.10): makes an ECDSA P-256 key in the user key store (persisted, not exportable; `-KeyAlgorithm RSA` for RSA-2048), sends a certificate request over host-verified TLS without a client certificate, shows a one-time pairing token (`-OnToken` to show it your own way) and polls every `-PollSeconds` until the host's administrator has run `wrapd pair approve <token>`, then puts the issued certificate in `Cert:\CurrentUser\My`. `-Name` (default: the computer name, lower case), `-TimeoutSec` (default 900), `-PassThru` returns `Thumbprint`, `Principal`, `NotAfter`, `Certificate`. A denied request throws `WrapPolicyException` (`policy_denied`), an expired one `WrapProtocolException` (`not_found`), running out of time `WrapRetryableException` (`timeout`); the key is deleted on any failure. |
| `Connect-WrapSession` | Opens a session (any mode) and makes it the default. `-AccessFile <file>` connects with an access key (PROTOCOL.md 5.12); keys must be ECDSA or RSA here, since Windows' TLS does not sign with Ed25519 (`wrap-client` does). |
| `Disconnect-WrapSession` | `goodbye`, TLS close_notify, close. |
| `Invoke-RemoteExecute` | Runs a program (`-Program`/`-ArgumentList`) or a shell command (`-Shell cmd\|powershell\|pwsh -Command`). Returns `ExitCode`, `StdOut`, `StdErr`, `Reason`, `Truncated`, `Gap`, `DurationMs`, `JobId`, `Pid`. `-Stream` sees chunks live; `-NoWait` returns a job handle; `-Stdin` feeds input inline; `-StdinStream` keeps stdin open. |
| `Wait-RemoteJob` | Collects a `-NoWait` job's output and result. |
| `Send-RemoteInput` | Writes to a `-StdinStream` job's stdin; `-Close` closes it. |
| `Get-RemoteFile` | Downloads to `-Destination` (via `<file>.wrap-part`, SHA-256 verified) or `-AsBytes`. |
| `Send-RemoteFile` | Uploads in 1 MiB chunks; the host commits atomically after checking the SHA-256. `-Mode CreateNew\|Overwrite\|Append`. |
| `Get-RemoteProcess` | Lists the session's processes (`-Scope All` if the policy allows). |
| `Stop-RemoteProcess` | Kills by `-Id` (with a start-time guard against pid reuse) or by `-JobId`. |
| `Test-WrapSession` | Heartbeat; `$true` if the host answers. |
| `Get-WrapPolicy` | The policy and limits the host applies to this session. |
| `Start-WrapListener` | Direct dial: accepts the host's dials and hands out a session for each. |

`Get-Help <cmdlet> -Full` has the details.

## Retries and failures

Every request carries an id minted by the module. A lost connection is reconnected and the session resumed transparently, then the same request is sent again with the same id: the host's ledger answers a retry with the stored result or re-attaches to the running job, so **nothing runs twice** and no output is duplicated. Retryable errors (`busy`, `limit_exceeded`, `timeout`, `shutting_down`, `resume_failed`) back off with full jitter (1 s base, 30 s cap) up to `-MaxRetries` (default 5).

Everything else is a typed exception with the protocol code in `.Code`:

| Exception | Codes |
|---|---|
| `WrapClient.WrapOutcomeUnknownException` | `unknown_outcome`, `id_too_old`; never retried: check the host before re-running |
| `WrapClient.WrapIdConflictException` (subclass of the above) | `id_conflict` |
| `WrapClient.WrapPolicyException` | `policy_denied`, `path_denied` |
| `WrapClient.WrapNotFoundException` / `WrapExistsException` | `not_found` / `exists` |
| `WrapClient.WrapAuthException` | `auth_failed` (including a rejected host certificate, with the reason), `auth_clock`, `revoked`, `unsupported_version` |
| `WrapClient.WrapElevationException` | `elevation_required`, `elevation_unavailable` |
| `WrapClient.WrapClockException` | `id_in_future` |
| `WrapClient.WrapTakeoverException` | another holder of the same credential took the session over |
| `WrapClient.WrapSessionClosedException` | the host ended the session (`policy`, `revoked`, `limit`) |
| `WrapClient.WrapProtocolException` | everything else, including `hash_mismatch` from `Get-RemoteFile` |

All derive from `WrapClient.WrapException`. An `execute` whose `Reason` is `session_closed`, `service_stop` or `unknown` may or may not have had its effects; the module returns it and never re-runs it on its own.

## Design notes

- **One reader runspace per connection** (PROTOCOL.md 17.8) owns the socket reads and answers the host's heartbeats, so a long `-Stream` scriptblock or a slow caller never gets the connection declared dead. The caller's runspace only sends (under a write lock) and dequeues.
- **Certificate checks are compiled C#** (`Private/WrapClient.cs`), one validator per connection with its own immutable copy of the trust configuration. A scriptblock callback would need a runspace on SChannel's thread and could not see the module's private functions.
- **Synchronous TLS only** (`AuthenticateAsClient`, `Read`, `Write`, `ShutdownAsync().GetAwaiter().GetResult()`), and the TLS version is the OS default unless the pre-4.7 compatibility switch is set (5.11).
- **JSON** goes through one accessor that coerces strings and integers, because Windows PowerShell 5.1 and PowerShell 7 parse numbers and date-like strings differently (7.5).

## Tests

```bash
client/tests/run-container-tests.sh            # all tests, both editions
client/tests/run-container-tests.sh 'relay*'   # a subset, by name pattern
```

The script builds `wrapd` and `wrap-relay` in the Windows build container (`test/windows-build`), then in a fresh Hyper-V isolated container issues a test PKI with `wrapd cert`, starts a listen-mode host, a relay-mode host behind `wrap-relay` and a direct-dial host, and runs [tests/Invoke-WrapClientTests.ps1](tests/Invoke-WrapClientTests.ps1) on Windows PowerShell 5.1 and on PowerShell 7. Finally it checks that every host's audit chain still verifies.
