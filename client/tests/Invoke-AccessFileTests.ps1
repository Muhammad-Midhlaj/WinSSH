#requires -Version 5.1
<#
.SYNOPSIS
    WrapClient with access files (PROTOCOL.md 5.12) against a `--dev` host: a key the host made,
    a key that was removed, a wrong host key, and an address list whose first entry is dead.

.DESCRIPTION
    Starts `wrapd run --dev` on loopback in a new directory under -Root (default: %TEMP%) and
    stops it again. Needs only the binaries of `cargo build -p wrapd -p wrap-client`. Exits 1
    when a check fails.
#>
[CmdletBinding()]
param(
    [string]$Bin,   # default: server\target\debug ($PSScriptRoot is not set yet in a 5.1 param block)
    [string]$Root = $env:TEMP
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Bin) { $Bin = Join-Path $PSScriptRoot '..\..\server\target\debug' }
$wrapd = (Resolve-Path (Join-Path $Bin 'wrapd.exe')).Path
Import-Module (Join-Path $PSScriptRoot '..\WrapClient\WrapClient.psd1') -Force
$dir = Join-Path $Root ('wrap-access-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$data = Join-Path $dir 'data'
$null = New-Item -ItemType Directory -Path (Join-Path $data 'pki') -Force
$script:failed = 0
function Check([string]$Name, [scriptblock]$Test) {
    try { $ok = [bool](& $Test); $why = '' } catch { $ok = $false; $why = " ($($_.Exception.Message))" }
    if ($ok) { "PASS  $Name" } else { $script:failed++; "FAIL  $Name$why" }
}
function ErrorOf([scriptblock]$Call) { try { $null = & $Call; '' } catch { $_.Exception.Message } }
$utf8 = New-Object Text.UTF8Encoding $false
$proc = $null
try {
    # The host key (what `wrapd setup` makes), as a self-signed certificate in PEM.
    $k = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value,   # no name: never stored
        (New-Object Security.Cryptography.CngKeyCreationParameters -Property @{ ExportPolicy = 'AllowPlaintextExport' }))
    $req = New-Object Security.Cryptography.X509Certificates.CertificateRequest('CN=ps-host', (New-Object Security.Cryptography.ECDsaCng($k)), [Security.Cryptography.HashAlgorithmName]::SHA256)
    $san = New-Object Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder
    $san.AddUri('wrap://host/ps-host')
    $req.CertificateExtensions.Add($san.Build())
    $cert = $req.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddYears(5))
    function Pem($Label, [byte[]]$Der) { "-----BEGIN $Label-----`n" + (([Convert]::ToBase64String($Der) -replace '(.{64})', "`$1`n").TrimEnd()) + "`n-----END $Label-----`n" }
    [IO.File]::WriteAllText("$data\pki\host.crt", (Pem 'CERTIFICATE' $cert.RawData), $utf8)
    [IO.File]::WriteAllText("$data\pki\host.key", (Pem 'PRIVATE KEY' $k.Export([Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)), $utf8)
    $l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $l.Start(); $port = $l.LocalEndpoint.Port; $l.Stop()
    [IO.File]::WriteAllText("$data\wrapd.toml", "[host]`nmode = `"listen`"`ndata_dir = '$data'`n`n[listen]`nbind = `"127.0.0.1:$port`"`n`n[access]`nenabled = true`n", $utf8)
    [IO.File]::WriteAllText("$data\access.toml", "[network]`ntailscale = false`nallow = []`n", $utf8)
    $proc = Start-Process -FilePath $wrapd -ArgumentList 'run', '--dev', '--config', "`"$data\wrapd.toml`"" -PassThru -WindowStyle Hidden -RedirectStandardOutput "$dir\out.log" -RedirectStandardError "$dir\err.log"
    foreach ($i in 1..100) {
        try { $t = New-Object Net.Sockets.TcpClient('127.0.0.1', $port); $t.Close(); break } catch { Start-Sleep -Milliseconds 100 }
    }

    $file = "$dir\ps-agent.wrapkey"
    # The first address answers nothing: the module goes on to the second.
    $made = & $wrapd key new ps-agent --data-dir $data --out $file --address 127.0.0.1:1 --json | ConvertFrom-Json
    Check 'wrapd key new writes the access file' { $made.principal -eq 'wrap://agent/ps-agent' -and (Test-Path $file) }
    Start-Sleep -Seconds 1
    $s = $null
    Check 'the access file alone opens a session' {
        $script:s = Connect-WrapSession -AccessFile $file
        [string]$script:s.Principal -match 'wrap://agent/ps-agent'
    }
    Check 'a command runs over it' { (Invoke-RemoteExecute -Shell cmd -Command 'echo from-powershell').Stdout -match 'from-powershell' }
    Disconnect-WrapSession

    $json = [IO.File]::ReadAllText($file)
    [IO.File]::WriteAllText("$dir\wrong.wrapkey", ($json -replace '"key": "[0-9a-f]{64}"', ('"key": "' + ('0' * 64) + '"')), $utf8)
    Check 'a wrong host key is refused' { (ErrorOf { Connect-WrapSession -AccessFile "$dir\wrong.wrapkey" }) -match 'another machine' }
    [IO.File]::WriteAllText("$dir\bad.wrapkey", '{"wrap_access": 1}', $utf8)
    Check 'a file that is not an access file is refused' { (ErrorOf { Connect-WrapSession -AccessFile "$dir\bad.wrapkey" }) -match 'not a WRAP access file' }
    $null = & $wrapd key remove ps-agent --data-dir $data
    Start-Sleep -Seconds 1
    Check 'a removed key no longer connects' { (ErrorOf { Connect-WrapSession -AccessFile $file }) -ne '' }
} finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force; $null = $proc.WaitForExit(5000) }
    if ($script:failed -eq 0) { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue } else { "kept for inspection: $dir" }
}
"$($script:failed) failed ($($PSVersionTable.PSVersion))"
if ($script:failed) { exit 1 }
