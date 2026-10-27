#requires -Version 7.2
<#
.SYNOPSIS
    The host suite: installs wrapd as a real service in the shapes the host tests need and runs
    test/HostTests.ps1 against each, under Windows PowerShell 5.1 and PowerShell 7.

.DESCRIPTION
    Runs as an administrator inside the host test container (test/run-container.ps1) or the test
    VM (test/vm.ps1). For every group it installs the service, runs the group's tests under each
    runtime, then uninstalls with --purge:

      users     system profile; run_as runner, user:wraptest-user, user:wraptest-admin;
                elevation allowed (16.3, 20.2 tests 25, 25b)
      virtual   virtual profile; run_as restricted, user:wraptest-user (16.2, test 47)
      eventlog  system profile, 10 s seals; the service is stopped before the tests so that the
                final seal is on disk (15.7, tests 18, 19)
      firewall  system profile listening on all addresses with the firewall rule of 16.9 (VM and
                native runs only; containers have no firewall service); after the uninstall the
                rule must be gone

    The local accounts wraptest-user (standard) and wraptest-admin (Administrators) are created
    with SeBatchLogonRight when missing (the VM provisioning creates them; a container run creates
    and deletes them). Prints one line per test; the exit code is the number of failures.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Container', 'VM', 'Native')][string]$Environment,
    [string]$Bin = 'C:\wrap\bin',
    [ValidateSet('users', 'virtual', 'eventlog', 'firewall')][string[]]$Group,
    [ValidateSet('all', '5.1', '7')][string]$Runtime = 'all',
    [string[]]$Test,
    [string]$Root = 'C:\wraphost',
    [int]$Port = 19727
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$wrapd = Join-Path $Bin 'wrapd.exe'

function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $out = & $Exe @Arguments 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "$Exe $($Arguments -join ' ') failed ($LASTEXITCODE):`n$out" }
    return $out
}

# --- Accounts (20.1 item 2) --------------------------------------------------------------------
. (Join-Path $here 'TestAccounts.ps1')
$userName = $WrapTestUser
$adminName = $WrapTestAdmin
$createdAccounts = @()

# --- A requireAdministrator image (test 25) ---------------------------------------------------
# Compiled by Windows PowerShell's C# compiler with an embedded manifest; it prints "elevated".
function New-RequireAdminExe([string]$Path) {
    $dir = Split-Path $Path
    $manifest = Join-Path $dir 'requireadmin.manifest'
    Set-Content -LiteralPath $manifest -Encoding ascii -Value @'
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/></requestedPrivileges></security>
  </trustInfo>
</assembly>
'@
    $script = @"
`$p = New-Object System.CodeDom.Compiler.CompilerParameters
`$p.GenerateExecutable = `$true
`$p.OutputAssembly = '$Path'
`$p.CompilerOptions = '/win32manifest:"$manifest"'
`$r = (New-Object Microsoft.CSharp.CSharpCodeProvider).CompileAssemblyFromSource(`$p, 'public static class P { public static void Main() { System.Console.WriteLine("elevated"); } }')
if (`$r.Errors.HasErrors) { `$r.Errors | ForEach-Object { `$_.ToString() }; exit 1 }
"@
    $out = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command $script 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $Path)) { throw "compiling $Path failed: $out" }
}

# --- Install per group --------------------------------------------------------------------------
function Install-GroupHost([string]$Name, [string]$InstallProfile, [string[]]$RunAs, [string]$Default, [string]$ExtraConfig, [switch]$Firewall) {
    $data = Join-Path $Root "host-$Name"
    $stage = Join-Path $Root "input-$Name"
    $null = New-Item -ItemType Directory -Force -Path $stage
    $config = Join-Path $stage 'wrapd.toml'
    $bind = $(if ($Firewall) { "0.0.0.0:$Port" } else { "127.0.0.1:$Port" })
    Set-Content -LiteralPath $config -Encoding utf8NoBOM -Value "[host]`nmode = `"listen`"`ndata_dir = '$data'`n`n[listen]`nbind = `"$bind`"`n$ExtraConfig"
    $allowed = ($RunAs | ForEach-Object { "`"$_`"" }) -join ', '
    $policy = @"
[[rule]]
principal = "wrap://agent/*"
allowed_verbs = ["hello","execute","stream_output","write_stdin","read_file","write_file","list_processes","kill_process","heartbeat","goodbye"]
exec_allowlist = ['C:\Windows\System32\cmd.exe', '$requireAdmin']
read_roots = ['$Root\files']
write_roots = ['$Root\files']
run_as_allowed = [$allowed]
default_run_as = "$Default"
elevation_allowed = true
"@
    $policyFile = Join-Path $stage 'policy.toml'
    Set-Content -LiteralPath $policyFile -Encoding utf8NoBOM -Value $policy
    $null = Invoke-Native $wrapd @('uninstall', '--data-dir', $data, '--purge')
    $args2 = @('install', '--profile', $InstallProfile, '--data-dir', $data, '--config', $config, '--policy', $policyFile,
        '--pki', $pki.Install, '--start')
    if ($Firewall) { $args2 += @('--firewall-remote', 'localsubnet') } else { $args2 += '--no-firewall' }
    $man = Join-Path $Bin 'wrap.man'
    if (Test-Path -LiteralPath $man) { $args2 += @('--manifest', $man) }
    Invoke-Native $wrapd $args2 | Set-Content -LiteralPath (Join-Path $Root "install-$Name.log")
    $hostInfo = [ordered]@{
        ListenAddr      = "127.0.0.1:$Port"
        HostUri         = $pki.HostUri
        AgentPfx        = $pki.Pfx['ci-07']
        Trust           = $pki.Trust
        Data            = $data
        User            = $userName
        Admin           = $adminName
        RequireAdminExe = $requireAdmin
        Port            = $Port
        ServiceExe      = (Resolve-Path $wrapd).Path
        ExternalAddress = $external
    }
    $file = Join-Path $Root 'host.json'
    $hostInfo | ConvertTo-Json | Set-Content -LiteralPath $file -Encoding utf8NoBOM
    return @{ Data = $data; File = $file }
}

function New-WrapWefSubscription {
    <#
        A collector-initiated Windows Event Forwarding subscription from this machine to itself
        for WRAP/Operational (15.1, 15.7): the VM provisioning ran `wecutil qc` and enabled WinRM;
        the channel exists once wrapd install has registered the manifest.
    #>
    $xml = Join-Path $Root 'wef-subscription.xml'
    Set-Content -LiteralPath $xml -Encoding utf8NoBOM -Value @'
<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription">
  <SubscriptionId>wrap-operational</SubscriptionId>
  <SubscriptionType>CollectorInitiated</SubscriptionType>
  <Description>WRAP audit seals (PROTOCOL.md 15.7)</Description>
  <Enabled>true</Enabled>
  <Uri>http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog</Uri>
  <ConfigurationMode>MinLatency</ConfigurationMode>
  <Query><![CDATA[<QueryList><Query Id="0"><Select Path="WRAP/Operational">*</Select></Query></QueryList>]]></Query>
  <ReadExistingEvents>true</ReadExistingEvents>
  <TransportName>http</TransportName>
  <ContentFormat>Events</ContentFormat>
  <Locale Language="en-US"/>
  <LogFile>ForwardedEvents</LogFile>
  <CredentialsType>Default</CredentialsType>
  <EventSources><EventSource Enabled="true"><Address>localhost</Address></EventSource></EventSources>
</Subscription>
'@
    $null = & wecutil.exe ds wrap-operational 2>&1
    $out = & wecutil.exe cs $xml 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "wecutil cs failed: $out" }
}

function Stop-WrapService {
    $null = & sc.exe stop wrapd
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service wrapd -ErrorAction SilentlyContinue
        if (-not $svc -or $svc.Status -eq 'Stopped') { return }
        Start-Sleep -Milliseconds 250
    }
    throw 'wrapd did not stop within 60 s'
}

# --- Run ----------------------------------------------------------------------------------------
if (-not $Group) {
    $Group = @('users', 'virtual', 'eventlog')
    if ($Environment -ne 'Container') { $Group += 'firewall' }
}
# A non-loopback address of this machine, for the firewall group's session.
$external = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.PrefixOrigin -ne 'WellKnown' } |
        Select-Object -First 1).IPAddress
if (-not $external) { $external = '127.0.0.1' }
if (Test-Path -LiteralPath $Root) {
    # An interrupted run leaves a service and a data directory whose audit\capture even
    # administrators cannot delete (15.1): only the installer's purge takes ownership first.
    foreach ($d in Get-ChildItem -LiteralPath $Root -Directory -Filter 'host-*') {
        $null = Invoke-Native $wrapd @('uninstall', '--data-dir', $d.FullName, '--purge')
    }
    Remove-Item -LiteralPath $Root -Recurse -Force
}
$null = New-Item -ItemType Directory -Path $Root, (Join-Path $Root 'files'), (Join-Path $Root 'tools')
$pki = & (Join-Path $here 'pki.ps1') -Wrapd $wrapd -Out (Join-Path $Root 'pki')
$requireAdmin = Join-Path $Root 'tools\requireadmin.exe'
New-RequireAdminExe -Path $requireAdmin
if (New-WrapTestAccount -Name $userName) { $createdAccounts += $userName }
if (New-WrapTestAccount -Name $adminName -Administrator) { $createdAccounts += $adminName }

$editions = @(
    @{ Key = '5.1'; Exe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"; Pre = @('-ExecutionPolicy', 'Bypass') },
    @{ Key = '7'; Exe = (Get-Command pwsh.exe).Source; Pre = @() }
) | Where-Object { $Runtime -eq 'all' -or $_.Key -eq $Runtime }
$testArgs = @()
if ($Test) { $testArgs = @('-Only', ($Test -join ',')) }
$failures = 0
$summary = @()
try {
    foreach ($g in $Group) {
        Write-Host "`n===== host group: $g =====" -ForegroundColor Cyan
        # A group whose setup fails is a failure of that group only: it is uninstalled and the
        # next group still runs, so no run leaves a service behind.
        $h = $null
        try {
            switch ($g) {
                'users' { $h = Install-GroupHost 'users' 'system' @('runner', "user:$userName", "user:$adminName") 'runner' '' }
                'virtual' { $h = Install-GroupHost 'virtual' 'virtual' @('restricted', "user:$userName") 'restricted' '' }
                'firewall' { $h = Install-GroupHost 'firewall' 'system' @('runner') 'runner' '' -Firewall }
                'eventlog' {
                    $h = Install-GroupHost 'eventlog' 'system' @('runner') 'runner' "`n[audit]`nseal_interval_ms = 10000"
                    if ($Environment -eq 'VM') { New-WrapWefSubscription }
                    # Some traffic, at least one periodic seal, then a clean stop with its final seal.
                    Import-Module (Join-Path $here '..\client\WrapClient\WrapClient.psd1') -Force
                    $s = Connect-WrapSession -Host "127.0.0.1:$Port" -HostUri $pki.HostUri -Certificate $pki.Pfx['ci-07'] -TrustRoot $pki.Trust
                    $null = Invoke-RemoteExecute -Session $s -Shell cmd -Command 'ver'
                    Disconnect-WrapSession -Session $s
                    Start-Sleep -Seconds 12
                    Stop-WrapService
                }
            }
            foreach ($ed in $editions) {
                & $ed.Exe -NoProfile -NonInteractive @($ed.Pre) -File (Join-Path $here 'HostTests.ps1') -Group $g -Environment $Environment -HostFile $h.File @testArgs
                $code = $LASTEXITCODE
                $failures += $code
                $summary += "host group $g on $($ed.Key): $(if ($code -eq 0) { 'all passed' } else { "$code failed" })"
            }
            Stop-WrapService
            $out = & $wrapd verify-audit --dir (Join-Path $h.Data 'audit') 2>&1 | Out-String
            if ($LASTEXITCODE -ne 0) { $failures++; $summary += "audit chain of the $g host: FAILED`n$out" }
        } catch {
            $failures++
            $summary += "host group ${g}: setup FAILED: $($_.Exception.Message)"
            Write-Host "FAIL  host group $g setup`n      $($_.Exception.Message)" -ForegroundColor Red
        } finally {
            $data = Join-Path $Root "host-$g"
            $out = & $wrapd uninstall --data-dir $data --purge 2>&1 | Out-String
            if ($LASTEXITCODE -ne 0) { $failures++; $summary += "host group ${g}: uninstall FAILED`n$out" }
        }
        if ($g -eq 'firewall') {
            if (Get-NetFirewallRule -DisplayName 'WRAP wrapd' -ErrorAction SilentlyContinue) {
                $failures++; $summary += 'firewall: the rule survived wrapd uninstall'
            } else {
                $summary += 'firewall: wrapd uninstall removed the rule'
            }
        }
    }
} finally {
    foreach ($a in $createdAccounts) { Remove-LocalUser -Name $a -ErrorAction SilentlyContinue }
}
Write-Host "`n===== host suite summary =====" -ForegroundColor Cyan
$summary | ForEach-Object { Write-Host $_ }
exit $failures
