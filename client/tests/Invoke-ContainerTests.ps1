#requires -Version 7.2
<#
.SYNOPSIS
    Container entry point: builds the test environment, runs the WrapClient tests on Windows
    PowerShell 5.1 and PowerShell 7, and tears everything down.

.DESCRIPTION
    Run by client/tests/run-container-tests.sh (build image, dev-mode hosts) and by
    test/run-container.ps1 (test/host.Dockerfile, the listen host installed as the real service).
    The exit code is the total number of failed tests (or 100 when the environment could not be
    built).
#>
[CmdletBinding()]
param(
    [string[]]$Only,
    [string]$Bin = 'C:\target\debug',
    [ValidateSet('Dev', 'Service')][string]$ListenHost = 'Dev',
    [ValidateSet('system', 'virtual')][string]$InstallProfile = 'system',
    [ValidateSet('all', '5.1', '7')][string]$Runtime = 'all'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$root = 'C:\wraptest'

try {
    $manifest = Join-Path $here '..\..\server\crates\wrapd\wrap.man'
    $envArgs = @{ Root = $root; Bin = $Bin; ListenHost = $ListenHost; InstallProfile = $InstallProfile }
    if (Test-Path -LiteralPath $manifest) { $envArgs.Manifest = (Resolve-Path $manifest).Path }
    & (Join-Path $here 'New-WrapTestEnvironment.ps1') @envArgs
} catch {
    Write-Host "test environment failed: $_" -ForegroundColor Red
    Get-ChildItem $root -Filter *.log -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "--- $($_.Name)"; Get-Content $_.FullName -Tail 30 }
    exit 100
}
$envInfo = Get-Content (Join-Path $root 'env.json') -Raw | ConvertFrom-Json

$tests = Join-Path $here 'Invoke-WrapClientTests.ps1'
$onlyArgs = @()
if ($Only) { $onlyArgs = @('-Only', ($Only -join ',')) }
$failures = 0
$editions = @(
    @{ Key = '5.1'; Name = 'Windows PowerShell 5.1'; Exe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"; Pre = @('-ExecutionPolicy', 'Bypass') },
    @{ Key = '7'; Name = 'PowerShell 7'; Exe = (Get-Command pwsh.exe).Source; Pre = @() }
) | Where-Object { $Runtime -eq 'all' -or $_.Key -eq $Runtime }
$summary = @()
foreach ($ed in $editions) {
    Write-Host "`n===== $($ed.Name) =====" -ForegroundColor Cyan
    & $ed.Exe -NoProfile -NonInteractive @($ed.Pre) -File $tests @onlyArgs
    $code = $LASTEXITCODE
    $failures += $code
    $summary += "{0}: {1}" -f $ed.Name, $(if ($code -eq 0) { 'all passed' } else { "$code failed" })
}

# Stop the installed service first: its final seal then closes the chain (16.10).
if ($envInfo.Hosts.listen.Installed) {
    $null = & sc.exe stop wrapd
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Service wrapd).Status -ne 'Stopped' -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
}

# The hosts' audit chains must still verify after everything the tests did (15.9).
foreach ($h in 'listen', 'relay', 'direct_dial') {
    $dir = Join-Path $envInfo.Hosts.$h.Data 'audit'
    $out = & $envInfo.Wrapd verify-audit --dir $dir 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        $failures++
        $summary += "audit chain of the $h host: FAILED`n$out"
    } else {
        $summary += "audit chain of the $h host: verifies"
    }
}

if ($failures -gt 0) {
    Get-ChildItem $root -Filter *.err.log | ForEach-Object { Write-Host "--- $($_.Name)"; Get-Content $_.FullName -Tail 40 }
}
$noEnrollPid = if ($envInfo.Hosts.PSObject.Properties['listen_noenroll']) { $envInfo.Hosts.listen_noenroll.Pid } else { $null }
foreach ($id in @($envInfo.Hosts.relay.Pid, $envInfo.Hosts.direct_dial.Pid, $envInfo.Hosts.listen.Pid, $noEnrollPid, $envInfo.RelayPid)) {
    if ($id) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
}
if ($envInfo.Hosts.listen.Installed) {
    $out = & $envInfo.Wrapd uninstall --data-dir $envInfo.Hosts.listen.Data --purge 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { $failures++; $summary += "uninstall: FAILED`n$out" } else { $summary += 'uninstall: clean' }
}
Write-Host "`n===== summary =====" -ForegroundColor Cyan
$summary | ForEach-Object { Write-Host $_ }
exit $failures
