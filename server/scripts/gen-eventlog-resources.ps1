# Regenerates the checked-in mc.exe output for crates/wrapd/wrap.man (PROTOCOL.md 16.12).
#
#   powershell -File server/scripts/gen-eventlog-resources.ps1
#
# build.rs runs mc.exe itself when it can. The mc.exe of the Windows SDK in the build container
# (10.0.26100 on Server Core ltsc2022) crashes on instrumentation manifests, so build.rs falls back
# to crates/wrapd/eventlog/, whose wrap.man.sha256 must equal the SHA-256 of wrap.man with CR bytes
# removed; a stale copy fails the build. Run this after every change to wrap.man and commit the
# result. It needs only the SDK's mc.exe, which is signed and runs under Smart App Control.
$ErrorActionPreference = 'Stop'
$crate = Join-Path $PSScriptRoot '..\crates\wrapd' | Resolve-Path
$man = Join-Path $crate 'wrap.man'
$out = Join-Path $crate 'eventlog'
$kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
$mc = Get-ChildItem -LiteralPath $kits -Directory |
    Where-Object { $_.Name -match '^\d+(\.\d+)+$' -and (Test-Path (Join-Path $_.FullName 'x64\mc.exe')) } |
    Sort-Object { [version]$_.Name } | Select-Object -Last 1
if (-not $mc) { throw "mc.exe not found under $kits" }
$mc = Join-Path $mc.FullName 'x64\mc.exe'

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("wrap-mc-" + [guid]::NewGuid())
New-Item -ItemType Directory $tmp | Out-Null
try {
    & $mc -um -h $tmp -r $tmp $man
    if ($LASTEXITCODE -ne 0) { throw "mc.exe failed ($LASTEXITCODE)" }
    New-Item -ItemType Directory -Force $out | Out-Null
    foreach ($f in 'wrap.rc', 'wrapTEMP.BIN', 'MSG00001.bin') {
        $src = Join-Path $tmp $f
        if (-not (Test-Path -LiteralPath $src)) { throw "mc.exe did not write $f" }
        Copy-Item -LiteralPath $src -Destination (Join-Path $out $f) -Force
    }
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force
}

$bytes = [IO.File]::ReadAllBytes($man) | Where-Object { $_ -ne 13 }
$sha = [Security.Cryptography.SHA256]::Create().ComputeHash([byte[]]$bytes)
$hex = -join ($sha | ForEach-Object { $_.ToString('x2') })
[IO.File]::WriteAllText((Join-Path $out 'wrap.man.sha256'), "$hex`n")
Write-Host "regenerated $out ($hex)"
