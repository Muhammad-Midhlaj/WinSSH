# WRAP integration tests

Two suites run the real `wrapd`, `wrap-relay` and WrapClient together (PROTOCOL.md section 20). Both run every test under **Windows PowerShell 5.1 and PowerShell 7**, print one line per test, and exit non-zero on any failure.

| Suite | Entry point | Where | Covers |
|---|---|---|---|
| Container | `test/run-container.ps1` | Hyper-V isolated Windows Server Core container | The WrapClient suite against `wrapd` **installed as a service** (system profile, jobs as `WrapRunner`), a `wrap-relay` with a relay-mode host behind it, a direct-dial host; the host suite: `user:<name>` logons, the virtual profile and its restricted token, Event Log seals |
| Native | `test/run-native.ps1` (elevated) | This machine (Smart App Control off) | Both suites against the real service on a real machine, including what containers cannot do: UAC and the administrator-token pipeline (tests 25, 25b) and the firewall rule's properties |
| VM | `test/vm.ps1` | Hyper-V VM, Windows Server 2022 | The same on a disposable machine, plus what a workstation should not be set up for: Windows Event Forwarding (18, 19) and the firewall rule enforced against traffic from another machine |

## Container suite

Needs Docker Desktop in **Windows-container mode** (Docker Desktop menu: *Switch to Windows containers*). No administrator rights.

```powershell
pwsh test/run-container.ps1                          # build, then client + host suites
pwsh test/run-container.ps1 -Suite host -Runtime 5.1 # one suite, one runtime
pwsh test/run-container.ps1 -Test '*relay*' -NoBuild # tests whose name matches, reusing the image
```

It builds `wrapd` and `wrap-relay` in the build image (`test/windows-build`, created on first use), stages a repository-shaped context in `test/.state/context`, builds `test/host.Dockerfile` as `wrap-host`, and runs `test/Invoke-Suite.ps1` in a fresh container. Inside, `test/pki.ps1` issues a new PKI with `wrapd cert` for every run. The listen-mode host runs with `[enroll] enabled = true`, so the client suite can pair a new agent with it: `Request-WrapEnrollment` on the client side, `wrapd pair approve <token> --ca-dir <CaDir> --data-dir <ListenData> --yes` on the host side (both paths are in `env.json`; `--yes` because a test has no one to answer the confirmation). The test policy names only `wrap://agent/ci-07`, so the rule the approval appends is the one that governs the paired agent (first match wins, 13.3), and `approve` would refuse a name an earlier rule matched. A second listen-mode `--dev` host on port 19730 (`NoEnrollAddr` in `env.json`) runs **without** `[enroll]`, so the suite can check that pairing against it fails with the `[enroll]` hint instead of a bare socket error. Tests that need the VM print `SKIP`.

`client/tests/run-container-tests.sh` is the quicker inner loop for the client alone: dev-mode hosts in the build image, no image build.

## wrap-client

The Rust client `wrap-client` (PROTOCOL.md 17.9) is tested in two places, neither of which needs administrator rights:

- `cd server; cargo test -p wrap-client` runs its unit tests and in-process integration tests against `--dev` hosts on loopback, a relay-mode host behind an in-process `wrap-relay`, a direct-dial host and a scripted TLS fake host for the failure paths (20.2 tests 66–69). They create and remove `wrapcli-test-*` keys and certificates in the current user's stores.
- `client/tests/Invoke-WrapClientParity.ps1` (tests 64–65) compares it with the WrapClient module against the dev hosts of `New-WrapTestEnvironment.ps1`: the same `execute` calls from the module on Windows PowerShell 5.1 and PowerShell 7 and from `wrap-client` must leave the same `arg_digest` in the host's ledger, and certificates enrolled by either client must work in the other. Build first with `cargo build -p wrapd -p wrap-relay -p wrap-client --examples`, then run it from PowerShell 7:

```powershell
pwsh client/tests/Invoke-WrapClientParity.ps1 -Root $env:TEMP\wrap-parity -Bin server\target\debug
```

It prints one line per check, exits non-zero on any failure, stops the hosts it started and removes every certificate and key it created.

## Native suite

On a development machine that can run freshly built executables (Smart App Control off), from an **elevated** PowerShell with Rust, the VS Build Tools and PowerShell 7 installed:

```powershell
.\test\run-native.ps1                                  # asks before changing the machine
.\test\run-native.ps1 -Suite host -Test '*elevated*' -Force
```

It builds `wrapd` and `wrap-relay` locally, then runs the WrapClient suite against the installed service and the host suite with the `machine` tests enabled: UAC filtering and elevation for `user:wraptest-admin`, the `requireAdministrator` probe, and the firewall rule.

While it runs it installs the service, accounts, Event Log channel, scheduled task and firewall rule, and it removes them again at the end. `Get-Help .\test\run-native.ps1 -Full` lists every change. It refuses to run if a `wrapd` service is already installed elsewhere.

Windows Event Forwarding is left to the VM. So is firewall enforcement, because Windows Firewall does not filter a machine's traffic to itself.

## VM suite

Needs an **elevated** PowerShell on a Hyper-V host (Hyper-V and its management tools enabled), a Windows Server 2022 ISO (the free 180-day evaluation is enough; 2019 works too) and about 60 GB of disk.

```powershell
# Once: builds the VM from the ISO (about 30 minutes) and checkpoints it.
.\test\vm.ps1 -Provision -IsoPath D:\iso\SERVER_EVAL_x64FRE_en-us.iso

# Every run: reverts to the checkpoint, copies the binaries in, runs the suites.
.\test\vm.ps1 -Suite all
.\test\vm.ps1 -Suite firewall
.\test\vm.ps1 -Suite host -Test '*elevated*' -Runtime 5.1
```

Provisioning applies the ISO's Datacenter (Server Core) image straight to a VHDX with an unattend file, so there is no installer UI. It then configures the guest over PowerShell Direct:

- UAC on;
- the accounts `wraptest-admin` (Administrators) and `wraptest-user`, with `SeBatchLogonRight`;
- the network set to Private, because the firewall rule covers the domain and private profiles;
- `w32time`, PowerShell 7, and a local Windows Event Forwarding collector.

The Administrator password is random and kept DPAPI-protected for your user in `test/.state/vm-admin.xml`. The VM uses the `Default Switch` (NAT) unless you pass `-SwitchName`. `-KeepRunning` leaves it on after a run for inspection.

The firewall suite installs the listen-mode service with its firewall rule and checks the rule's properties. From the Hyper-V host it then checks that the port is reachable and that a full WRAP session runs a job as `WrapRunner`. With the rule disabled the port must be unreachable, and uninstalling must remove the rule.

## Files

| File | Role |
|---|---|
| `pki.ps1` | Test PKI with `wrapd cert`: Root, class intermediates, host/relay/agent leaves, agent PFX files, the client trust directory and the `wrapd install --pki` layout |
| `Build-TestContext.ps1` | Builds the binaries and stages `test/.state/context` |
| `host.Dockerfile` | The `wrap-host` image (Server Core + PowerShell 7 + the context) |
| `run-container.ps1` | Container suite entry point |
| `vm.ps1` | VM provisioning and VM suite entry point |
| `Invoke-Suite.ps1` | Inside the container or VM: the client suite, then the host suite |
| `Invoke-HostSuite.ps1` | Installs the service per test group and runs `HostTests.ps1` under both runtimes |
| `run-native.ps1` | Native suite entry point (elevated) |
| `HostTests.ps1` | The host tests; each is marked `any` (everywhere), `machine` (VM or native) or `vm` (VM only) |
| `TestAccounts.ps1` | The `wraptest-*` accounts and their logon right |
| `windows-build/Dockerfile` | The build image (MSVC, Rust, NASM, PowerShell 7) |

Everything generated (`test/.state/`, certificates, keys) is git-ignored and recreated on each run.
