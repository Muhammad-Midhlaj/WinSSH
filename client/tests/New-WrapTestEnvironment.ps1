#requires -Version 7.2
<#
.SYNOPSIS
    Builds a throwaway WRAP test environment and starts the hosts the WrapClient tests talk to.

.DESCRIPTION
    Runs inside a Windows container (the build image or test/host.Dockerfile) or the test VM,
    under PowerShell 7 (test/pki.ps1 needs it). It

      * issues the PKI of PROTOCOL.md 5.1 with test/pki.ps1 (host build-07, relay edge-01, agent
        ci-07, and a second agent intruder-01 the direct-dial endpoint does not accept),
      * starts the listen-mode host on 19727: with -ListenHost Service the real service, installed
        with `wrapd install --profile <InstallProfile>` (16.13) and running jobs as WrapRunner by default;
        with -ListenHost Dev a `wrapd run --dev` process (restricted run-as); either way with
        [enroll] enabled, so the client suite can pair a new agent with it (5.10),
      * starts a `wrap-relay` on 19728 with a relay-mode `wrapd run --dev` host behind it, a
        direct-dial `wrapd run --dev` host dialling the agent on 19729, and a second listen-mode
        `wrapd run --dev` host on 19730 WITHOUT [enroll] (pairing against it must say so),
      * writes env.json describing all of it for Invoke-WrapClientTests.ps1.

    Nothing here is secret or long-lived; it is regenerated on every run.
#>
[CmdletBinding()]
param(
    [string]$Root = 'C:\wraptest',
    [string]$Bin = 'C:\target\debug',
    [ValidateSet('Dev', 'Service')][string]$ListenHost = 'Dev',
    [ValidateSet('system', 'virtual')][string]$InstallProfile = 'system',
    [string]$Manifest,
    [int]$ListenPort = 19727,
    [int]$RelayPort = 19728,
    [int]$DialPort = 19729,
    [int]$NoEnrollPort = 19730
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$wrapd = Join-Path $Bin 'wrapd.exe'
$relayExe = Join-Path $Bin 'wrap-relay.exe'
foreach ($exe in $wrapd, $relayExe) {
    if (-not (Test-Path -LiteralPath $exe)) { throw "missing $exe (cargo build -p wrapd -p wrap-relay first)" }
}
if (Test-Path -LiteralPath $Root) { Remove-Item -LiteralPath $Root -Recurse -Force }
$null = New-Item -ItemType Directory -Path $Root

$pkiScript = Join-Path $PSScriptRoot '..\..\test\pki.ps1'
$pki = & $pkiScript -Wrapd $wrapd -Out (Join-Path $Root 'pki')
$ca = $pki.Ca

function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $out = & $Exe @Arguments 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "$Exe $($Arguments -join ' ') failed ($LASTEXITCODE):`n$out" }
    return $out
}

# --- Hosts -----------------------------------------------------------------------------------
$files = Join-Path $Root 'files'           # read and write root of the policy
$null = New-Item -ItemType Directory -Path $files
# A pwsh.exe the jobs' accounts can execute. Never an app-execution alias (under the user's
# profile), nor a packaged (Store/winget MSIX) install: its files under Program Files\WindowsApps
# grant execute only to tokens carrying the package's app id, so CreateProcess as any job account
# fails with access denied. Without an MSI/zip install the -Shell pwsh leg is skipped.
$pwsh = @((Join-Path $PSHOME 'pwsh.exe'), "$env:ProgramFiles\PowerShell\7\pwsh.exe") |
    Where-Object { $_ -notlike '*\WindowsApps\*' -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
$pwshAllow = if ($pwsh) { ", '$pwsh'" } else { '' }
function Get-Policy([string[]]$RunAs, [string]$Default) {
    $allowed = ($RunAs | ForEach-Object { "`"$_`"" }) -join ', '
    return @"
[defaults]
env_allow = ["WRAP_*"]

[[rule]]
principal = "wrap://agent/ci-07"
allowed_verbs = ["hello","execute","stream_output","write_stdin","read_file","write_file","list_processes","kill_process","heartbeat","goodbye"]
exec_allowlist = ['C:\Windows\System32\cmd.exe', 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'$pwshAllow]
read_roots = ['$files']
write_roots = ['$files']
run_as_allowed = [$allowed]
default_run_as = "$Default"
"@
}
$devPolicy = Get-Policy -RunAs 'restricted' -Default 'restricted'

$tls = @"
[tls]
host_cert = '$($pki.HostCert)'
host_key = '$($pki.HostKey)'
agents_ca = '$ca\agents-ca.crt'
"@

# The listen host accepts client-initiated enrollment (5.10): the client suite pairs a new agent
# with it and approves the token with `wrapd pair approve`.
$enrollToml = "[enroll]`nenabled = true"

function Start-TestHost([string]$Name, [string]$ModeToml, [string]$ExtraTls = '', [string]$Dir = $Name) {
    $data = Join-Path $Root "host-$Dir"
    $null = New-Item -ItemType Directory -Path $data
    Set-Content -LiteralPath (Join-Path $data 'policy.toml') -Value $devPolicy -Encoding utf8NoBOM
    $config = Join-Path $data 'wrapd.toml'
    Set-Content -LiteralPath $config -Encoding utf8NoBOM -Value "[host]`nmode = `"$Name`"`ndata_dir = '$data'`n`n$ModeToml`n`n$tls`n$ExtraTls"
    $p = Start-Process -FilePath $wrapd -ArgumentList @('run', '--dev', '--config', "`"$config`"") -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $Root "host-$Dir.out.log") -RedirectStandardError (Join-Path $Root "host-$Dir.err.log")
    return [ordered]@{ Pid = $p.Id; Data = $data; Config = $config; Installed = $false }
}

function Install-TestHost {
    # The real service (16.13): accounts, ACLs, Event Log manifest, scheduled task; no firewall
    # rule (containers have no Windows Defender Firewall service, and the VM suite tests it).
    $data = Join-Path $Root 'host-listen'
    $stage = Join-Path $Root 'install-input'
    $null = New-Item -ItemType Directory -Path $stage
    $config = Join-Path $stage 'wrapd.toml'
    Set-Content -LiteralPath $config -Encoding utf8NoBOM -Value "[host]`nmode = `"listen`"`ndata_dir = '$data'`n`n[listen]`nbind = `"127.0.0.1:$ListenPort`"`n`n$enrollToml"
    $policyFile = Join-Path $stage 'policy.toml'
    $runAs = @(if ($InstallProfile -eq 'system') { 'runner', 'restricted' } else { 'restricted' })
    Set-Content -LiteralPath $policyFile -Encoding utf8NoBOM -Value (Get-Policy -RunAs $runAs -Default $runAs[0])
    $installArgs = @('install', '--profile', $InstallProfile, '--data-dir', $data, '--config', $config, '--policy', $policyFile,
        '--pki', $pki.Install, '--no-firewall', '--start')
    $man = $Manifest
    if (-not $man) { $man = Join-Path $Bin 'wrap.man' }
    if (Test-Path -LiteralPath $man) { $installArgs += @('--manifest', $man) }
    $null = Invoke-Native $wrapd (@('uninstall', '--data-dir', $data, '--purge'))
    Invoke-Native $wrapd $installArgs | Set-Content -LiteralPath (Join-Path $Root 'install.log')
    # The jobs run as WrapRunner (system profile): it must be able to use the test file root.
    if ($InstallProfile -eq 'system') { $null = icacls $files /grant 'WrapRunner:(OI)(CI)M' }
    return [ordered]@{ Pid = $null; Data = $data; Config = Join-Path $data 'wrapd.toml'; Installed = $true }
}

function Wait-Port([int]$Port, [string]$What) {
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        $c = New-Object System.Net.Sockets.TcpClient
        try { $c.Connect('127.0.0.1', $Port); return } catch { Start-Sleep -Milliseconds 200 } finally { $c.Dispose() }
    }
    throw "$What did not open port $Port"
}

# The relay first: the relay-mode host registers with it.
$relayData = Join-Path $Root 'relay'
$null = New-Item -ItemType Directory -Path $relayData
$relayConfig = Join-Path $relayData 'wrap-relay.toml'
Set-Content -LiteralPath $relayConfig -Encoding utf8NoBOM -Value @"
[relay]
bind = "127.0.0.1:$RelayPort"
data_dir = '$relayData'

[tls]
cert = '$($pki.RelayCert)'
key = '$($pki.RelayKey)'
hosts_ca = '$ca\hosts-ca.crt'
agents_ca = '$ca\agents-ca.crt'
"@
$relayProc = Start-Process -FilePath $relayExe -ArgumentList @('run', '--config', "`"$relayConfig`"") -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $Root 'relay.out.log') -RedirectStandardError (Join-Path $Root 'relay.err.log')
Wait-Port $RelayPort 'wrap-relay'

if ($ListenHost -eq 'Service') {
    $listen = Install-TestHost
    $serviceProfile = $InstallProfile
} else {
    $listen = Start-TestHost 'listen' "[listen]`nbind = `"127.0.0.1:$ListenPort`"`n`n$enrollToml"
    $serviceProfile = 'virtual'          # --dev has virtual-profile semantics
}
# Relay mode also needs the relay's trust anchors (14.1).
$relay = Start-TestHost 'relay' "[relay]`naddr = `"127.0.0.1:$RelayPort`"`nuri = `"$($pki.RelayUri)`"" `
    "relays_ca = '$ca\relays-ca.crt'`nroot = '$ca\root.crt'"
$dial = Start-TestHost 'direct_dial' "[[direct_dial.endpoints]]`naddr = `"127.0.0.1:$DialPort`"`nprincipal = `"wrap://agent/ci-07`""
# A listen host without [enroll]: it requires a client certificate in every handshake.
$noEnroll = Start-TestHost 'listen' "[listen]`nbind = `"127.0.0.1:$NoEnrollPort`"" -Dir 'listen-noenroll'
Wait-Port $ListenPort 'listen-mode wrapd'
Wait-Port $NoEnrollPort 'listen-mode wrapd without [enroll]'

$envInfo = [ordered]@{
    Root           = $Root
    Wrapd          = $wrapd
    CaDir          = $ca                      # `wrapd pair approve --ca-dir` (Agents-CA key)
    ListenData     = $listen.Data             # the listen host's data dir (`wrapd pair --data-dir`)
    Trust          = $pki.Trust
    AgentPfx       = $pki.Pfx['ci-07']
    IntruderPfx    = $pki.Pfx['intruder-01']
    HostUri        = $pki.HostUri
    RelayUri       = $pki.RelayUri
    ListenAddr     = "127.0.0.1:$ListenPort"
    NoEnrollAddr   = "127.0.0.1:$NoEnrollPort"   # listen host without [enroll]
    RelayAddr      = "127.0.0.1:$RelayPort"
    DialPort       = $DialPort
    Files          = $files
    Pwsh           = $pwsh
    ListenHost     = $ListenHost
    ServiceProfile = $serviceProfile
    Hosts          = [ordered]@{ listen = $listen; relay = $relay; direct_dial = $dial; listen_noenroll = $noEnroll }
    RelayPid       = $relayProc.Id
    RelayData      = $relayData
}
$envInfo | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $Root 'env.json') -Encoding utf8NoBOM
Write-Host "test environment ready under $Root (listen host: $ListenHost, profile $serviceProfile)"
