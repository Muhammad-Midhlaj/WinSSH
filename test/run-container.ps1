#requires -Version 5.1
<#
.SYNOPSIS
    The container suite of PROTOCOL.md 20.1: builds wrapd and wrap-relay, the host test image,
    and runs the tests in a fresh Windows container under both PowerShell runtimes.

.DESCRIPTION
    1. Builds wrapd and wrap-relay in the build image (test/windows-build, tag wrap-winbuild),
       building that image first when it is missing.
    2. Stages a repository-shaped context under test/.state/context (binaries, the WrapClient
       module, the client tests, test/pki.ps1 and the host suite) and builds test/host.Dockerfile
       as wrap-host.
    3. Runs a fresh wrap-host container (Hyper-V isolated) in which the listen-mode host is the
       real service, installed with `wrapd install` (system profile, jobs as WrapRunner), next to
       a wrap-relay with a relay-mode host behind it and a direct-dial host. The WrapClient suite
       runs under Windows PowerShell 5.1 and PowerShell 7, then the host suite
       (test/Invoke-HostSuite.ps1: virtual profile, user:<name> logons, Event Log seals) runs in
       the same container.

    One line per test; the exit code is non-zero on any failure. Needs Docker Desktop in
    Windows-container mode. Expected wall time on a 4-core host: well under 30 minutes.

.PARAMETER Test
    Runs only tests whose name matches one of these wildcard patterns.

.PARAMETER Runtime
    Runs the tests under one runtime only.

.PARAMETER NoBuild
    Reuses the binaries already in the cargo target volume and the existing wrap-host image.

.EXAMPLE
    pwsh test/run-container.ps1
    pwsh test/run-container.ps1 -Test '*relay*' -Runtime 5.1
#>
[CmdletBinding()]
param(
    [string[]]$Test,
    [ValidateSet('all', '5.1', '7')][string]$Runtime = 'all',
    [ValidateSet('client', 'host', 'all')][string]$Suite = 'all',
    [switch]$Release,
    [switch]$NoBuild,
    [string]$Memory = '8g',
    [int]$Cpus = 8,
    [string]$TargetVolume = 'wrap-win-target'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$state = Join-Path $PSScriptRoot '.state'
$context = Join-Path $state 'context'

if (-not $NoBuild) {
    & (Join-Path $PSScriptRoot 'Build-TestContext.ps1') -Release:$Release -Memory $Memory -Cpus $Cpus -TargetVolume $TargetVolume
    Write-Host '== building wrap-host (test/host.Dockerfile)' -ForegroundColor Cyan
    & docker build --isolation=hyperv -m $Memory -t wrap-host -f (Join-Path $repo 'test\host.Dockerfile') $context
    if ($LASTEXITCODE -ne 0) { throw "docker build failed ($LASTEXITCODE)" }
}

$inner = @('-NoProfile', '-NonInteractive', '-File', 'C:\wrap\test\Invoke-Suite.ps1', '-Environment', 'Container', '-Suite', $Suite, '-Runtime', $Runtime)
if ($Test) { $inner += @('-Test', ($Test -join ',')) }
Write-Host '== running the suite in a fresh wrap-host container' -ForegroundColor Cyan
& docker run --rm --isolation=hyperv -m $Memory --cpus $Cpus wrap-host C:\tools\pwsh\pwsh.exe @inner
$code = $LASTEXITCODE
if ($code -ne 0) { Write-Host "container suite: $code failure(s)" -ForegroundColor Red } else { Write-Host 'container suite: all passed' -ForegroundColor Green }
exit $code
