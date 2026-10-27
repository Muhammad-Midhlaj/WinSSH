# WRAP integration tests

Two suites run the real `wrapd`, `wrap-relay` and WrapClient together (PROTOCOL.md section 20). Both run every test under **Windows PowerShell 5.1 and PowerShell 7**, print one line per test, and exit non-zero on any failure.

| Suite | Entry point | Where | Covers |
|---|---|---|---|
| Container | `test/run-container.ps1` | Hyper-V isolated Windows Server Core container | The WrapClient suite against `wrapd` **installed as a service** (system profile, jobs as `WrapRunner`), a `wrap-relay` with a relay-mode host behind it, a direct-dial host; the host suite: `user:<name>` logons, the virtual profile and its restricted token, Event Log seals |
| VM | `test/vm.ps1` | Hyper-V VM, Windows Server 2022 | Everything containers cannot do: the firewall rule over a real network, UAC and the administrator-token pipeline (tests 25, 25b), Windows Event Forwarding (18, 19), plus both suites above on a real machine |

## Container suite

Needs Docker Desktop in **Windows-container mode** (Docker Desktop menu: *Switch to Windows containers*). No administrator rights.

```powershell
pwsh test/run-container.ps1                          # build, then client + host suites
pwsh test/run-container.ps1 -Suite host -Runtime 5.1 # one suite, one runtime
pwsh test/run-container.ps1 -Test '*relay*' -NoBuild # tests whose name matches, reusing the image
```

It builds `wrapd` and `wrap-relay` in the build image (`test/windows-build`, created on first use), stages a repository-shaped context in `test/.state/context`, builds `test/host.Dockerfile` as `wrap-host`, and runs `test/Invoke-Suite.ps1` in a fresh container. Inside, `test/pki.ps1` issues a new PKI with `wrapd cert` for every run. Tests that need the VM print `SKIP`.

`client/tests/run-container-tests.sh` is the quicker inner loop for the client alone: dev-mode hosts in the build image, no image build.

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
| `HostTests.ps1` | The host tests; each is marked `any` or `vm` |
| `TestAccounts.ps1` | The `wraptest-*` accounts and their logon right |
| `windows-build/Dockerfile` | The build image (MSVC, Rust, NASM, PowerShell 7) |

Everything generated (`test/.state/`, certificates, keys) is git-ignored and recreated on each run.
