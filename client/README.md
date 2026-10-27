# WrapClient

The PowerShell client for WRAP v1, the Windows Remote Agent Protocol ([docs/PROTOCOL.md](../docs/PROTOCOL.md), section 17). It opens mutually authenticated TLS sessions with `wrapd` hosts and runs programs, moves files and controls processes on them, with every request safe to retry.

Runs on **Windows PowerShell 5.1** (.NET Framework 4.8) and **PowerShell 7.2+** on Windows. The end-to-end tests run on both against real `wrapd` hosts.

## Install

`wrap-client-setup.exe` (built with `cargo build --release -p wrap-client-setup` in `server/`, at `server\target\release\`) carries the module and installs it for all users under `%ProgramFiles%\WindowsPowerShell\Modules\WrapClient\<version>`, where both Windows PowerShell 5.1 and PowerShell 7 find it. Double-click it and accept the UAC prompt. It replaces any earlier version, checks that `Import-Module WrapClient` works, and warns if the execution policy (Windows PowerShell's default on Windows clients is Restricted) would block the module. Scripts can run `wrap-client-setup.exe --no-pause`, and `--uninstall` removes the module.

The executable is not code-signed: SmartScreen asks before the first run of a downloaded copy (More info, then Run anyway), and on a machine with Smart App Control on it is blocked. Without the installer, copy `client\WrapClient` anywhere and `Import-Module <path>\WrapClient.psd1` (run `Unblock-File` on the files of a downloaded copy first).

## Quick start

```powershell
Import-Module .\client\WrapClient\WrapClient.psd1

# The agent certificate (PFX, store thumbprint or X509Certificate2) and the trust directory
# holding root.crt, hosts-ca.crt and, for relay mode, relays-ca.crt (PROTOCOL.md 17.6).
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
| `Connect-WrapSession` | Opens a session (any mode) and makes it the default. |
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
