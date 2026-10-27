#requires -Version 7.2
<#
.SYNOPSIS
    Builds a throwaway WRAP test environment and starts the hosts the WrapClient tests talk to.

.DESCRIPTION
    Runs inside the Windows build container (test/windows-build), under PowerShell 7 because the
    agent PFX is assembled with X509Certificate2.CreateFromPemFile (.NET 5+). It

      * issues the PKI of PROTOCOL.md 5.1 with `wrapd cert` (Root, the three class intermediates,
        host build-07, agent ci-07, relay edge-01, and a second agent intruder-01 the
        direct-dial endpoint does not accept),
      * writes the client trust directory of 17.6 (root.crt, hosts-ca.crt, relays-ca.crt) and
        agent PFX files,
      * starts three `wrapd run --dev` hosts that share one policy: listen mode on 19727, relay
        mode through a `wrap-relay` on 19728, and direct-dial mode dialling the agent on 19729,
      * writes env.json describing all of it for Invoke-WrapClientTests.ps1.

    Nothing here is secret or long-lived; it is regenerated on every run.
#>
[CmdletBinding()]
param(
    [string]$Root = 'C:\wraptest',
    [string]$Bin = 'C:\target\debug',
    [int]$ListenPort = 19727,
    [int]$RelayPort = 19728,
    [int]$DialPort = 19729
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

function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $out = & $Exe @Arguments 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "$Exe $($Arguments -join ' ') failed ($LASTEXITCODE):`n$out" }
    return $out
}

# --- PKI (5.1, 5.10) -------------------------------------------------------------------------
$ca = Join-Path $Root 'ca'
$leaves = Join-Path $Root 'leaves'
$null = New-Item -ItemType Directory -Path $ca, $leaves
$null = Invoke-Native $wrapd @('cert', 'init-root', '--name', 'WRAP Test Root', '--ca-dir', $ca)
foreach ($class in 'hosts', 'agents', 'relays') {
    $null = Invoke-Native $wrapd @('cert', 'issue-ca', '--class', $class, '--ca-dir', $ca)
}
$null = Invoke-Native $wrapd @('cert', 'issue-host', '--name', 'build-07', '--ca-dir', $ca, '--out', $leaves)
$null = Invoke-Native $wrapd @('cert', 'issue-relay', '--name', 'edge-01', '--ca-dir', $ca, '--out', $leaves)
foreach ($agent in 'ci-07', 'intruder-01') {
    $null = Invoke-Native $wrapd @('cert', 'issue-agent', '--name', $agent, '--ca-dir', $ca, '--out', $leaves)
    # The PFX the module loads with UserKeySet (5.9): leaf and key, no password.
    $pem = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile(
        (Join-Path $leaves "$agent.crt"), (Join-Path $leaves "$agent.key"))
    [System.IO.File]::WriteAllBytes((Join-Path $Root "$agent.pfx"),
        $pem.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx))
}

# The client trust directory of 17.6.
$trust = Join-Path $Root 'trust'
$null = New-Item -ItemType Directory -Path $trust
foreach ($f in 'root.crt', 'hosts-ca.crt', 'relays-ca.crt') { Copy-Item (Join-Path $ca $f) (Join-Path $trust $f) }

# --- Hosts -----------------------------------------------------------------------------------
$files = Join-Path $Root 'files'           # read and write root of the policy
$null = New-Item -ItemType Directory -Path $files
$pwsh = (Get-Command pwsh.exe).Source
$policy = @"
[defaults]
env_allow = ["WRAP_*"]

[[rule]]
principal = "wrap://agent/*"
allowed_verbs = ["hello","execute","stream_output","write_stdin","read_file","write_file","list_processes","kill_process","heartbeat","goodbye"]
exec_allowlist = ['C:\Windows\System32\cmd.exe', 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', '$pwsh']
read_roots = ['$files']
write_roots = ['$files']
run_as_allowed = ["restricted"]
default_run_as = "restricted"
"@

$tls = @"
[tls]
host_cert = '$leaves\build-07.crt'
host_key = '$leaves\build-07.key'
agents_ca = '$ca\agents-ca.crt'
"@

function Start-TestHost([string]$Name, [string]$ModeToml, [string]$ExtraTls = '') {
    $data = Join-Path $Root "host-$Name"
    $null = New-Item -ItemType Directory -Path $data
    Set-Content -LiteralPath (Join-Path $data 'policy.toml') -Value $policy -Encoding utf8NoBOM
    $config = Join-Path $data 'wrapd.toml'
    Set-Content -LiteralPath $config -Encoding utf8NoBOM -Value "[host]`nmode = `"$Name`"`ndata_dir = '$data'`n`n$ModeToml`n`n$tls`n$ExtraTls"
    $p = Start-Process -FilePath $wrapd -ArgumentList @('run', '--dev', '--config', "`"$config`"") -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $Root "host-$Name.out.log") -RedirectStandardError (Join-Path $Root "host-$Name.err.log")
    return @{ Pid = $p.Id; Data = $data; Config = $config }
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
cert = '$leaves\edge-01.crt'
key = '$leaves\edge-01.key'
hosts_ca = '$ca\hosts-ca.crt'
agents_ca = '$ca\agents-ca.crt'
"@
$relayProc = Start-Process -FilePath $relayExe -ArgumentList @('run', '--config', "`"$relayConfig`"") -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $Root 'relay.out.log') -RedirectStandardError (Join-Path $Root 'relay.err.log')
Wait-Port $RelayPort 'wrap-relay'

$listen = Start-TestHost 'listen' "[listen]`nbind = `"127.0.0.1:$ListenPort`""
# Relay mode also needs the relay's trust anchors (14.1).
$relay = Start-TestHost 'relay' "[relay]`naddr = `"127.0.0.1:$RelayPort`"`nuri = `"wrap://relay/edge-01`"" `
    "relays_ca = '$ca\relays-ca.crt'`nroot = '$ca\root.crt'"
$dial = Start-TestHost 'direct_dial' "[[direct_dial.endpoints]]`naddr = `"127.0.0.1:$DialPort`"`nprincipal = `"wrap://agent/ci-07`""
Wait-Port $ListenPort 'listen-mode wrapd'

$envInfo = [ordered]@{
    Root        = $Root
    Wrapd       = $wrapd
    Trust       = $trust
    AgentPfx    = Join-Path $Root 'ci-07.pfx'
    IntruderPfx = Join-Path $Root 'intruder-01.pfx'
    HostUri     = 'wrap://host/build-07'
    RelayUri    = 'wrap://relay/edge-01'
    ListenAddr  = "127.0.0.1:$ListenPort"
    RelayAddr   = "127.0.0.1:$RelayPort"
    DialPort    = $DialPort
    Files       = $files
    Pwsh        = $pwsh
    Hosts       = [ordered]@{ listen = $listen; relay = $relay; direct_dial = $dial }
    RelayPid    = $relayProc.Id
    RelayData   = $relayData
}
$envInfo | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $Root 'env.json') -Encoding utf8NoBOM
Write-Host "test environment ready under $Root"
