#requires -Version 7.2
<#
.SYNOPSIS
    Issues a throwaway WRAP test PKI with `wrapd cert` (PROTOCOL.md 5.1, 5.10, 20.1 item 5).

.DESCRIPTION
    Under -Out it writes
      ca\        root.crt/.key and the three class intermediates (hosts-ca, agents-ca, relays-ca)
      leaves\    host build-07, relay edge-01, agents ci-07 and intruder-01 (PEM, from wrapd cert)
      trust\     the client trust directory of 17.6: root.crt, hosts-ca.crt, relays-ca.crt
      install\   the layout `wrapd install --pki` copies: host.crt, host.key, agents-ca.crt,
                 relays-ca.crt, root.crt
      ci-07.pfx, intruder-01.pfx   agent leaf and key, no password, for the module (5.9)
      pki.json   the paths above

    PowerShell 7 is required: the PFX files are assembled with X509Certificate2.CreateFromPemFile.
    Nothing here is secret or long-lived; it is regenerated on every run and never committed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Wrapd,
    [Parameter(Mandatory)][string]$Out,
    [string]$HostName = 'build-07',
    [string]$RelayName = 'edge-01',
    [string[]]$Agents = @('ci-07', 'intruder-01')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $text = & $Exe @Arguments 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "$Exe $($Arguments -join ' ') failed ($LASTEXITCODE):`n$text" }
}

$ca = Join-Path $Out 'ca'
$leaves = Join-Path $Out 'leaves'
$trust = Join-Path $Out 'trust'
$install = Join-Path $Out 'install'
$null = New-Item -ItemType Directory -Force -Path $ca, $leaves, $trust, $install

Invoke-Native $Wrapd @('cert', 'init-root', '--name', 'WRAP Test Root', '--ca-dir', $ca, '--force')
foreach ($class in 'hosts', 'agents', 'relays') {
    Invoke-Native $Wrapd @('cert', 'issue-ca', '--class', $class, '--ca-dir', $ca, '--force')
}
Invoke-Native $Wrapd @('cert', 'issue-host', '--name', $HostName, '--ca-dir', $ca, '--out', $leaves)
Invoke-Native $Wrapd @('cert', 'issue-relay', '--name', $RelayName, '--ca-dir', $ca, '--out', $leaves)
$pfx = [ordered]@{}
foreach ($agent in $Agents) {
    Invoke-Native $Wrapd @('cert', 'issue-agent', '--name', $agent, '--ca-dir', $ca, '--out', $leaves)
    $pem = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile(
        (Join-Path $leaves "$agent.crt"), (Join-Path $leaves "$agent.key"))
    $path = Join-Path $Out "$agent.pfx"
    [System.IO.File]::WriteAllBytes($path, $pem.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx))
    $pfx[$agent] = $path
}

foreach ($f in 'root.crt', 'hosts-ca.crt', 'relays-ca.crt') { Copy-Item (Join-Path $ca $f) (Join-Path $trust $f) -Force }
Copy-Item (Join-Path $leaves "$HostName.crt") (Join-Path $install 'host.crt') -Force
Copy-Item (Join-Path $leaves "$HostName.key") (Join-Path $install 'host.key') -Force
foreach ($f in 'agents-ca.crt', 'relays-ca.crt', 'root.crt') { Copy-Item (Join-Path $ca $f) (Join-Path $install $f) -Force }

$info = [ordered]@{
    Ca       = $ca
    Leaves   = $leaves
    Trust    = $trust
    Install  = $install
    HostUri  = "wrap://host/$HostName"
    HostCert = Join-Path $leaves "$HostName.crt"
    HostKey  = Join-Path $leaves "$HostName.key"
    RelayUri = "wrap://relay/$RelayName"
    RelayCert = Join-Path $leaves "$RelayName.crt"
    RelayKey = Join-Path $leaves "$RelayName.key"
    Pfx      = $pfx
}
$info | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Out 'pki.json') -Encoding utf8NoBOM
return [pscustomobject]$info
