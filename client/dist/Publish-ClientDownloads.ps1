#requires -Version 5.1
<#
.SYNOPSIS
    Stages the WrapClient download page: wrap-client-setup.exe (the setup wizard), a zip of the
    module and index.html with sizes and SHA-256 hashes filled in.

.DESCRIPTION
    Builds the setup wizard with client\setup\Build-Setup.ps1 (unless -NoBuild; it needs only
    the C# compiler that ships with Windows) and writes the files to -Out (default C:\wrapdist),
    replacing what is there. Serve that directory on the tailnet with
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
# Literal paths throughout: a checkout under "C:\src\wrap [old]" must not be read as a wildcard.
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$built = Join-Path $repo 'client\setup\bin\wrap-client-setup.exe'

if (-not $NoBuild) {
    $null = & (Join-Path $repo 'client\setup\Build-Setup.ps1')
}
if (-not (Test-Path -LiteralPath $built)) { throw "missing $built (run client\setup\Build-Setup.ps1)" }

$version = (Import-PowerShellDataFile -LiteralPath (Join-Path $repo 'client\WrapClient\WrapClient.psd1')).ModuleVersion
if (Test-Path -LiteralPath $Out) { Remove-Item -LiteralPath $Out -Recurse -Force }
$null = [IO.Directory]::CreateDirectory($Out)
$exe = Join-Path $Out 'wrap-client-setup.exe'
Copy-Item -LiteralPath $built -Destination $exe
$zip = Join-Path $Out "WrapClient-$version.zip"
# The zip holds WrapClient\... with '/' separators. Written with ZipArchive itself: Compress-Archive
# of Windows PowerShell 5.1 fails on a path with [ ] even with -LiteralPath.
Add-Type -AssemblyName System.IO.Compression
$moduleSrc = Join-Path $repo 'client\WrapClient'
$fs = [IO.File]::Open($zip, [IO.FileMode]::CreateNew)
try {
    $archive = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($f in Get-ChildItem -LiteralPath $moduleSrc -Recurse -File | Sort-Object FullName) {
            $entry = $archive.CreateEntry('WrapClient/' + $f.FullName.Substring($moduleSrc.Length + 1).Replace('\', '/'),
                [System.IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = $f.LastWriteTime
            $source = [IO.File]::OpenRead($f.FullName)
            $target = $entry.Open()
            try { $source.CopyTo($target) } finally { $target.Dispose(); $source.Dispose() }
        }
    } finally { $archive.Dispose() }
} finally { $fs.Dispose() }

function Format-Size([long]$n) { if ($n -ge 1MB) { '{0:N1} MB' -f ($n / 1MB) } else { '{0:N0} KB' -f ($n / 1KB) } }
$page = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'index.html') -Raw
$page = $page.Replace('{{VERSION}}', $version).
    Replace('{{BUILT}}', (Get-Date -Format 'yyyy-MM-dd')).
    Replace('{{EXE_SIZE}}', (Format-Size (Get-Item -LiteralPath $exe).Length)).
    Replace('{{EXE_SHA}}', (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()).
    Replace('{{ZIP_SIZE}}', (Format-Size (Get-Item -LiteralPath $zip).Length)).
    Replace('{{ZIP_SHA}}', (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant())
[IO.File]::WriteAllText((Join-Path $Out 'index.html'), $page, (New-Object Text.UTF8Encoding $false))
Get-ChildItem -LiteralPath $Out | Select-Object Name, Length
