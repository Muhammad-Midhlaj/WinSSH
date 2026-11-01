#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
    Runs the integration suites natively on this machine: the WrapClient suite against the
    installed service and the host suite including the tests containers cannot run (UAC and the
    administrator-token pipeline, the firewall rule).

.DESCRIPTION
    For a development machine that can run freshly built executables (Smart App Control off).
    Builds wrapd and wrap-relay with the local toolchain, stages them in C:\wrapnative\bin (outside
    any user profile, so that NT SERVICE\wrapd and the job accounts can read them),
    then runs, under Windows PowerShell 5.1 and PowerShell 7:
      * client/tests/Invoke-ContainerTests.ps1 -ListenHost Service (31 tests per runtime),
      * test/Invoke-HostSuite.ps1 -Environment Native (users and UAC, virtual profile, Event Log,
        firewall rule).

    This changes the machine while it runs, and undoes it at the end:
      - installs and uninstalls the wrapd service several times (system and virtual profiles),
      - creates the accounts WrapRunner, WrapAuditRetention, wraptest-user, wraptest-admin
        (Administrators) and the group WRAP Audit Operators, and removes them again,
      - registers the WRAP/Operational Event Log channel and the WRAP Audit Retention task,
      - creates the inbound firewall rule "WRAP wrapd" (TCP 19727, local subnet) and removes it,
      - sets LongPathsEnabled = 1 and makes w32time automatic (the installer does; both stay),
      - uses C:\wrapnative, C:\wraptest and C:\wraphost and TCP ports 19727-19730.
    It refuses to run when a wrapd service is already installed outside those directories.

    The Windows Event Forwarding test needs a collector and WinRM, which it does not set up on a
    workstation; it stays in the VM suite (test/vm.ps1). Windows Firewall does not filter traffic
    from a machine to itself, so the firewall rule's properties are checked here but not its
    enforcement from another machine.

.EXAMPLE
    # from an elevated PowerShell in the repository
    .\test\run-native.ps1
    .\test\run-native.ps1 -Suite host -Test '*elevated*' -Runtime 5.1 -Force
#>
[CmdletBinding()]
param(
    [ValidateSet('all', 'client', 'host')][string]$Suite = 'all',
    [ValidateSet('all', '5.1', '7')][string]$Runtime = 'all',
    [string[]]$Test,
    [switch]$NoBuild,
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
# Outside any user profile: under --profile virtual the service runs as NT SERVICE\wrapd, which
# cannot read C:\Users\<you>\..., and the job accounts must be able to read it too.
$bin = 'C:\wrapnative\bin'

if (-not (Get-Command pwsh.exe -ErrorAction SilentlyContinue)) { throw 'PowerShell 7 (pwsh.exe) is required on PATH' }
$existing = Get-CimInstance Win32_Service -Filter "Name = 'wrapd'" -ErrorAction SilentlyContinue
# A service left by an interrupted run of this script (from this location or the earlier
# test\.state\native\bin) is cleaned up by the suites' own pre-install uninstall.
if ($existing -and $existing.PathName -notmatch [regex]::Escape($bin) -and $existing.PathName -notmatch [regex]::Escape((Join-Path $PSScriptRoot '.state\native\bin'))) {
    throw "a wrapd service is already installed ($($existing.PathName)); this script will not touch it"
}
foreach ($port in 19727, 19728, 19729, 19730) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { throw "TCP port $port is in use" }
}
if (-not $Force) {
    Write-Host 'This run installs and removes the wrapd service, local test accounts, an Event Log channel,' -ForegroundColor Yellow
    Write-Host 'a scheduled task and a firewall rule on THIS machine (Get-Help .\test\run-native.ps1 -Full).' -ForegroundColor Yellow
    if ((Read-Host 'Continue? [y/N]') -notmatch '^(y|yes)$') { Write-Host 'aborted'; exit 1 }
}

if (-not $NoBuild) {
    Write-Host '== cargo build -p wrapd -p wrap-relay' -ForegroundColor Cyan
    $cargo = (Get-Command cargo.exe -ErrorAction SilentlyContinue).Source
    if (-not $cargo) { $cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
    Push-Location (Join-Path $repo 'server')
    try {
        & $cargo build -p wrapd -p wrap-relay
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
    } finally { Pop-Location }
}
# The service runs from the staged copy, never from target\ (a later build would replace it).
$null = New-Item -ItemType Directory -Force -Path $bin
foreach ($f in 'wrapd.exe', 'wrap-relay.exe') { Copy-Item (Join-Path $repo "server\target\debug\$f") $bin -Force }
Copy-Item (Join-Path $repo 'server\crates\wrapd\wrap.man') $bin -Force

$pwsh = (Get-Command pwsh.exe).Source
$failures = 0
$only = @($Test | Where-Object { $_ } | ForEach-Object { $_ -split ',' })
if ($Suite -in 'all', 'client') {
    $a = @('-NoProfile', '-NonInteractive', '-File', (Join-Path $repo 'client\tests\Invoke-ContainerTests.ps1'),
        '-Bin', $bin, '-ListenHost', 'Service', '-Runtime', $Runtime)
    if ($only) { $a += @('-Only', ($only -join ',')) }
    & $pwsh @a
    $failures += $LASTEXITCODE
}
if ($Suite -in 'all', 'host') {
    $a = @('-NoProfile', '-NonInteractive', '-File', (Join-Path $PSScriptRoot 'Invoke-HostSuite.ps1'),
        '-Environment', 'Native', '-Bin', $bin, '-Runtime', $Runtime)
    if ($only) { $a += @('-Test', ($only -join ',')) }
    & $pwsh @a
    $failures += $LASTEXITCODE
}
if ($failures -gt 0) { Write-Host "native suite: $failures failure(s)" -ForegroundColor Red }
else { Write-Host 'native suite: all passed' -ForegroundColor Green }
exit $failures
