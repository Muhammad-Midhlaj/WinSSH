# Tests and what they prove

How to run every suite, and an honest list of what has and hasn't been verified. To send a change, see [CONTRIBUTING.md](../CONTRIBUTING.md).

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

GitHub runs the lints, the server tests, the access-file checks and the quick client suite (PowerShell 5.1 and 7) on every push and pull request, builds the setup wizard and the WRAP Host app, and does a first-time `wrapd setup` on a clean Windows Server 2025 machine ([ci.yml](../.github/workflows/ci.yml)). The container, native and VM suites are run by hand.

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
