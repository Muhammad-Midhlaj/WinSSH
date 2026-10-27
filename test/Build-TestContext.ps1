#requires -Version 5.1
<#
.SYNOPSIS
    Builds wrapd and wrap-relay in the Windows build container and stages the test context that
    the container suite (test/host.Dockerfile) and the VM suite (test/vm.ps1) run from.

.DESCRIPTION
    Builds the build image (test/windows-build, tag wrap-winbuild) when it is missing, runs
    `cargo build -p wrapd -p wrap-relay` in it (Hyper-V isolation; the cargo registry and target
    directory live in named volumes), then lays out test/.state/context like the repository:

      bin\                 wrapd.exe, wrap-relay.exe, wrap.man
      client\WrapClient\   the module
      client\tests\        the WrapClient suite and its environment script
      test\                pki.ps1 and the suite scripts

    Needs Docker Desktop in Windows-container mode.
#>
[CmdletBinding()]
param(
    [switch]$Release,
    [string]$Memory = '8g',
    [int]$Cpus = 8,
    [string]$TargetVolume = 'wrap-win-target'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$context = Join-Path $PSScriptRoot '.state\context'
$profileDir = $(if ($Release) { 'release' } else { 'debug' })

function Invoke-Docker([string[]]$Arguments) {
    & docker @Arguments
    if ($LASTEXITCODE -ne 0) { throw "docker $($Arguments[0]) failed ($LASTEXITCODE)" }
}

if ((docker info --format '{{.OSType}}' 2>$null) -ne 'windows') {
    throw 'Docker is not in Windows-container mode (Docker Desktop: Switch to Windows containers).'
}
if (-not (docker image ls -q wrap-winbuild)) {
    Write-Host '== building the build image (test/windows-build)' -ForegroundColor Cyan
    Invoke-Docker @('build', '--isolation=hyperv', '-m', $Memory, '-t', 'wrap-winbuild', (Join-Path $repo 'test\windows-build'))
}
Write-Host "== cargo build ($profileDir) -p wrapd -p wrap-relay" -ForegroundColor Cyan
$cargo = @('build', '-p', 'wrapd', '-p', 'wrap-relay')
if ($Release) { $cargo += '--release' }
Invoke-Docker (@('run', '--rm', '--isolation=hyperv', '-m', $Memory, '--cpus', "$Cpus",
        '-v', "${repo}:C:\src", '-v', 'wrap-win-registry:C:\rust\cargo\registry', '-v', "${TargetVolume}:C:\target",
        'wrap-winbuild', 'cargo') + $cargo)

Write-Host "== staging $context" -ForegroundColor Cyan
if (Test-Path -LiteralPath $context) { Remove-Item -LiteralPath $context -Recurse -Force }
$bin = Join-Path $context 'bin'
$null = New-Item -ItemType Directory -Force -Path $bin, (Join-Path $context 'client'), (Join-Path $context 'test')
Invoke-Docker @('run', '--rm', '--isolation=hyperv', '-v', "${TargetVolume}:C:\target", '-v', "${bin}:C:\out",
    'wrap-winbuild', 'cmd', '/c', "copy /y C:\target\$profileDir\wrapd.exe C:\out\ && copy /y C:\target\$profileDir\wrap-relay.exe C:\out\")
Copy-Item (Join-Path $repo 'server\crates\wrapd\wrap.man') $bin
Copy-Item (Join-Path $repo 'client\WrapClient') (Join-Path $context 'client') -Recurse
Copy-Item (Join-Path $repo 'client\tests') (Join-Path $context 'client') -Recurse
Get-ChildItem (Join-Path $repo 'test') -Filter *.ps1 | Copy-Item -Destination (Join-Path $context 'test')
