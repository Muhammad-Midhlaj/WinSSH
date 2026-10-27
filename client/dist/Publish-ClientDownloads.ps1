#requires -Version 5.1
<#
.SYNOPSIS
    Stages the WrapClient download page: wrap-client-setup.exe, a zip of the module and
    index.html with sizes and SHA-256 hashes filled in.

.DESCRIPTION
    Builds wrap-client-setup in release mode (unless -NoBuild) and writes the files to -Out
    (default C:\wrapdist), replacing what is there. Serve that directory on the tailnet with
        tailscale serve --bg --https=443 --set-path /wrap C:\wrapdist
    Never put agent certificates or keys in it.
#>
[CmdletBinding()]
param(
    [string]$Out = 'C:\wrapdist',
    [switch]$NoBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path

if (-not $NoBuild) {
    $cargo = (Get-Command cargo.exe -ErrorAction SilentlyContinue).Source
    if (-not $cargo) { $cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
    Push-Location (Join-Path $repo 'server')
    try {
        & $cargo build --release -p wrap-client-setup
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
    } finally { Pop-Location }
}

$version = (Import-PowerShellDataFile (Join-Path $repo 'client\WrapClient\WrapClient.psd1')).ModuleVersion
if (Test-Path -LiteralPath $Out) { Remove-Item -LiteralPath $Out -Recurse -Force }
$null = New-Item -ItemType Directory -Path $Out
$exe = Join-Path $Out 'wrap-client-setup.exe'
Copy-Item (Join-Path $repo 'server\target\release\wrap-client-setup.exe') $exe
$zip = Join-Path $Out "WrapClient-$version.zip"
Compress-Archive -Path (Join-Path $repo 'client\WrapClient') -DestinationPath $zip

function Format-Size([long]$n) { if ($n -ge 1MB) { '{0:N1} MB' -f ($n / 1MB) } else { '{0:N0} KB' -f ($n / 1KB) } }
$page = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'index.html') -Raw
$page = $page.Replace('{{VERSION}}', $version).
    Replace('{{BUILT}}', (Get-Date -Format 'yyyy-MM-dd')).
    Replace('{{EXE_SIZE}}', (Format-Size (Get-Item $exe).Length)).
    Replace('{{EXE_SHA}}', (Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()).
    Replace('{{ZIP_SIZE}}', (Format-Size (Get-Item $zip).Length)).
    Replace('{{ZIP_SHA}}', (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant())
[IO.File]::WriteAllText((Join-Path $Out 'index.html'), $page, (New-Object Text.UTF8Encoding $false))
Get-ChildItem -LiteralPath $Out | Select-Object Name, Length
