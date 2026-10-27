#requires -Version 5.1
<#
.SYNOPSIS
    Host-side conformance tests of PROTOCOL.md 20.2 that need an installed service: service
    profiles, run_as identities and UAC, the Event Log mirror.

.DESCRIPTION
    Run by test/Invoke-HostSuite.ps1 once per group and runtime, against the service that script
    installed (host.json describes it). Each test names where it can run: 'any' (container or VM)
    or 'vm' (needs UAC, which Windows containers do not have, or a real network). A 'vm' test in a
    container is reported as SKIP (see Test-HostCase). Prints PASS/FAIL/SKIP lines; the exit code is the number of
    failures.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('users', 'virtual', 'eventlog', 'firewall')][string]$Group,
    [Parameter(Mandatory)][ValidateSet('Container', 'VM', 'Native')][string]$Environment,
    [string]$HostFile = 'C:\wraphost\host.json',
    [string]$Module,
    [string[]]$Only
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Module) { $Module = Join-Path $PSScriptRoot '..\client\WrapClient\WrapClient.psd1' }
$Only = @($Only | Where-Object { $_ } | ForEach-Object { $_ -split ',' })
$H = Get-Content -LiteralPath $HostFile -Raw | ConvertFrom-Json
Import-Module $Module -Force
$edition = "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"
Write-Host "host tests [$Group] on $edition ($Environment)" -ForegroundColor Cyan
. (Join-Path $PSScriptRoot '..\client\tests\WrapTestHelpers.ps1')

# Where a test can run: 'any' (container, VM, this machine), 'machine' (a real Windows machine:
# the VM or a native run; needs UAC or Windows Defender Firewall, which containers lack), 'vm'
# (only the disposable VM: needs machine-wide setup such as a WEF collector).
function Test-HostCase([string]$Name, [ValidateSet('any', 'machine', 'vm')][string]$Where, [scriptblock]$Body) {
    $skip = $(switch ($Where) {
            'machine' { if ($Environment -eq 'Container') { 'needs a real machine: the VM or a native run' } }
            'vm' { if ($Environment -ne 'VM') { 'needs the VM' } }
        })
    if ($skip) {
        if (-not $Only -or ($Only | Where-Object { $Name -like $_ })) { Write-Host "SKIP  $Name ($skip)" -ForegroundColor DarkGray }
        return
    }
    Test-Case $Name $Body
}

function Connect-Host {
    $s = Connect-WrapSession -Host $H.ListenAddr -HostUri $H.HostUri -Certificate $H.AgentPfx -TrustRoot $H.Trust -Label 'host-tests'
    $script:Open += $s
    return $s
}

function Invoke-Cmd($Session, [string]$Command, [string]$RunAs, [switch]$Elevated) {
    $p = @{ Session = $Session; Shell = 'cmd'; Command = $Command }
    if ($RunAs) { $p.RunAs = $RunAs }
    if ($Elevated) { $p.Elevated = $true }
    return Invoke-RemoteExecute @p
}

# `whoami /groups /fo csv` as objects: Group Name, Type, SID, Attributes.
function Get-RemoteGroups($Session, [string]$RunAs, [switch]$Elevated) {
    $r = Invoke-Cmd $Session 'whoami /groups /fo csv /nh' -RunAs $RunAs -Elevated:$Elevated
    Assert-Equal 0 $r.ExitCode "whoami /groups ($($r.StdErr))"
    return @($r.StdOut -split "`r?`n" | Where-Object { $_ } |
        ConvertFrom-Csv -Header 'Name', 'Type', 'Sid', 'Attributes')
}

$computer = $env:COMPUTERNAME.ToLowerInvariant()

# --- users: run_as user:<name> (16.3) and the administrator-token pipeline (20.2 tests 25, 25b) ---
if ($Group -eq 'users') {
    Test-HostCase 'user:<name> runs the job as that local account (16.3)' 'any' {
        $s = Connect-Host
        Assert-Equal 'system' $s.ServiceProfile 'service profile'
        $r = Invoke-Cmd $s 'whoami' -RunAs "user:$($H.User)"
        Assert-Equal "$computer\$($H.User)" $r.StdOut.Trim().ToLowerInvariant() 'whoami'
    }

    Test-HostCase 'a user outside run_as_allowed is policy_denied (16.3)' 'any' {
        $s = Connect-Host
        $null = Assert-Throws ([WrapClient.WrapPolicyException]) { Invoke-Cmd $s 'whoami' -RunAs 'user:Administrator' } 'policy_denied'
    }

    Test-HostCase 'elevated:true for a standard user is elevation_unavailable (25b)' 'any' {
        $s = Connect-Host
        $null = Assert-Throws ([WrapClient.WrapElevationException]) { Invoke-Cmd $s 'whoami' -RunAs "user:$($H.User)" -Elevated } 'elevation_unavailable'
    }

    Test-HostCase 'UAC is on in the test machine (20.1 item 2)' 'machine' {
        $lua = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA
        Assert-Equal 1 $lua 'EnableLUA'
    }

    Test-HostCase 'an administrator without elevated runs filtered: Administrators deny-only, Medium (25b)' 'machine' {
        $s = Connect-Host
        $g = Get-RemoteGroups $s -RunAs "user:$($H.Admin)"
        $admins = $g | Where-Object { $_.Sid -eq 'S-1-5-32-544' }
        Assert-True ($null -ne $admins -and $admins.Attributes -match 'deny only') "Administrators is deny-only: $($admins.Attributes)"
        Assert-True ($null -ne ($g | Where-Object { $_.Sid -eq 'S-1-16-8192' })) 'Medium Mandatory Level'
    }

    Test-HostCase 'an administrator with elevated runs with the full token: High, Administrators enabled (25b)' 'machine' {
        $s = Connect-Host
        $g = Get-RemoteGroups $s -RunAs "user:$($H.Admin)" -Elevated
        $admins = $g | Where-Object { $_.Sid -eq 'S-1-5-32-544' }
        Assert-True ($null -ne $admins -and $admins.Attributes -match 'Enabled group' -and $admins.Attributes -notmatch 'deny only') "Administrators enabled: $($admins.Attributes)"
        Assert-True ($null -ne ($g | Where-Object { $_.Sid -eq 'S-1-16-12288' })) 'High Mandatory Level'
    }

    Test-HostCase 'a requireAdministrator image under a non-elevated token is elevation_required (25)' 'machine' {
        $s = Connect-Host
        $null = Assert-Throws ([WrapClient.WrapElevationException]) {
            Invoke-RemoteExecute -Session $s -Program $H.RequireAdminExe -RunAs "user:$($H.Admin)"
        } 'elevation_required'
    }

    Test-HostCase 'the same image with elevated:true runs (25)' 'machine' {
        $s = Connect-Host
        $r = Invoke-RemoteExecute -Session $s -Program $H.RequireAdminExe -RunAs "user:$($H.Admin)" -Elevated
        Assert-Equal 0 $r.ExitCode "exit ($($r.StdErr))"
        Assert-Equal "elevated`r`n" $r.StdOut 'output'
    }
}

# --- virtual: the virtual service profile (16.2, 16.3, 20.2 test 47) ---------------------------
if ($Group -eq 'virtual') {
    Test-HostCase 'the virtual profile runs as NT SERVICE\wrapd (16.2)' 'any' {
        $s = Connect-Host
        Assert-Equal 'virtual' $s.ServiceProfile 'hello.service_profile'
        $r = Invoke-Cmd $s 'whoami'
        Assert-Equal 'nt service\wrapd' $r.StdOut.Trim().ToLowerInvariant() 'restricted child identity'
    }

    Test-HostCase 'a restricted child cannot read host.key, the ledger or the audit log (47)' 'any' {
        $s = Connect-Host
        foreach ($target in @((Join-Path $H.Data 'pki\host.key'), (Join-Path $H.Data 'ledger'), (Join-Path $H.Data 'audit'))) {
            $verb = $(if (Test-Path -LiteralPath $target -PathType Container) { 'dir' } else { 'type' })
            $r = Invoke-Cmd $s "$verb `"$target`""
            # `dir` reports a directory it may not enumerate as "File Not Found"; the ledger and
            # audit directories are never empty, so for them that message is the denial.
            Assert-True ($r.ExitCode -ne 0 -and $r.StdErr -match 'Access is denied|File Not Found') "denied for ${target}: exit $($r.ExitCode), $($r.StdErr.Trim())"
        }
    }

    Test-HostCase 'a restricted child is the service account, de-elevated and restricted (47)' 'any' {
        $s = Connect-Host
        $g = Get-RemoteGroups $s
        Assert-True ($null -eq ($g | Where-Object { $_.Sid -eq 'S-1-5-18' })) 'no SYSTEM'
        Assert-True ($null -eq ($g | Where-Object { $_.Sid -eq 'S-1-5-32-544' })) 'no Administrators'
        Assert-True ($null -ne ($g | Where-Object { $_.Sid -eq 'S-1-16-8192' })) 'Medium integrity'
        $priv = (Invoke-Cmd $s 'whoami /priv /fo csv /nh').StdOut -split "`r?`n" | Where-Object { $_ } | ConvertFrom-Csv -Header 'Name', 'Description', 'State'
        Assert-Equal 'SeChangeNotifyPrivilege' (($priv | ForEach-Object Name) -join ',') 'privileges'
        # whoami does not list restricting SIDs; their effect does show: NT SERVICE\wrapd may read
        # host.key (the service needs it), yet the child running as that account may not (the
        # denial test above), which only the restricting SIDs explain.
        $key = Join-Path $H.Data 'pki\host.key'
        $grant = (Get-Acl -LiteralPath $key).Access | Where-Object { $_.IdentityReference -eq 'NT SERVICE\wrapd' -and $_.AccessControlType -eq 'Allow' }
        Assert-True ($null -ne $grant) "host.key grants NT SERVICE\wrapd: $((Get-Acl -LiteralPath $key).AccessToString)"
    }

    Test-HostCase 'user:<name> under the virtual profile is elevation_unavailable (16.3)' 'any' {
        $s = Connect-Host
        $null = Assert-Throws ([WrapClient.WrapElevationException]) { Invoke-Cmd $s 'whoami' -RunAs "user:$($H.User)" } 'elevation_unavailable'
    }

    Test-HostCase 'elevated:true under the virtual profile is elevation_unavailable (25)' 'any' {
        $s = Connect-Host
        $null = Assert-Throws ([WrapClient.WrapElevationException]) { Invoke-Cmd $s 'whoami' -RunAs "user:$($H.User)" -Elevated } 'elevation_unavailable'
    }
}

# --- eventlog: every seal mirrored to WRAP/Operational (20.2 tests 19, 18) --------------------
if ($Group -eq 'eventlog') {
    Test-HostCase 'every seal of a stopped service has its Event Log entry (19)' 'any' {
        # Invoke-HostSuite stopped the service before this group's tests: the chain is final.
        $seals = @(Get-ChildItem (Join-Path $H.Data 'audit') -Filter 'wrap-*.jsonl' | Sort-Object Name |
            ForEach-Object { Get-Content -LiteralPath $_.FullName } | ForEach-Object { $_ | ConvertFrom-Json } |
            Where-Object { $_.type -eq 'seal' })
        Assert-True ($seals.Count -ge 2) "at least the periodic and the final seal ($($seals.Count))"
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'WRAP/Operational'; Id = 1101 } -ErrorAction Stop)
        $mirrored = @{}
        foreach ($e in $events) { $mirrored["$($e.Properties[0].Value)|$($e.Properties[1].Value)"] = $true }
        foreach ($seal in $seals) {
            Assert-True $mirrored.ContainsKey("$($seal.seq)|$($seal.cumulative_hash)") "seal $($seal.seq) is in WRAP/Operational"
        }
    }

    Test-HostCase 'seals reach the Windows Event Forwarding collector (18, 19)' 'vm' {
        $last = Get-ChildItem (Join-Path $H.Data 'audit') -Filter 'wrap-*.jsonl' | Sort-Object Name | Select-Object -Last 1 |
            ForEach-Object { Get-Content -LiteralPath $_.FullName } | ForEach-Object { $_ | ConvertFrom-Json } |
            Where-Object { $_.type -eq 'seal' } | Select-Object -Last 1
        $deadline = (Get-Date).AddMinutes(3)
        $found = $false
        while (-not $found -and (Get-Date) -lt $deadline) {
            $found = [bool](Get-WinEvent -FilterHashtable @{ LogName = 'ForwardedEvents'; Id = 1101 } -ErrorAction SilentlyContinue |
                Where-Object { $_.Properties[1].Value -eq $last.cumulative_hash })
            if (-not $found) { Start-Sleep -Seconds 5 }
        }
        Assert-True $found "final seal $($last.seq) forwarded to ForwardedEvents"
    }
}

# --- firewall: the listen-mode rule of 16.9 ---------------------------------------------------
if ($Group -eq 'firewall') {
    Test-HostCase 'wrapd install creates the inbound rule "WRAP wrapd" (16.9)' 'machine' {
        $rule = Get-NetFirewallRule -DisplayName 'WRAP wrapd' -ErrorAction SilentlyContinue
        Assert-True ($null -ne $rule) 'the rule exists'
        Assert-Equal 'True' ([string]$rule.Enabled) 'enabled'
        Assert-Equal 'Inbound' ([string]$rule.Direction) 'direction'
        Assert-Equal 'Allow' ([string]$rule.Action) 'action'
    }

    Test-HostCase 'the rule admits only TCP on the listen port, to wrapd.exe (16.9)' 'machine' {
        $rule = Get-NetFirewallRule -DisplayName 'WRAP wrapd'
        $port = $rule | Get-NetFirewallPortFilter
        Assert-Equal 'TCP' ([string]$port.Protocol) 'protocol'
        Assert-Equal ([string]$H.Port) ([string]$port.LocalPort) 'local port'
        $app = ($rule | Get-NetFirewallApplicationFilter).Program
        Assert-Equal $H.ServiceExe.ToLowerInvariant() ([string]$app).ToLowerInvariant() 'program'
    }

    Test-HostCase 'the rule covers the domain and private profiles and the local subnet only (16.9)' 'machine' {
        $rule = Get-NetFirewallRule -DisplayName 'WRAP wrapd'
        $profiles = [string]$rule.Profile
        Assert-True ($profiles -match 'Domain' -and $profiles -match 'Private' -and $profiles -notmatch 'Public|Any') "profiles: $profiles"
        $remote = ($rule | Get-NetFirewallAddressFilter).RemoteAddress -join ','
        Assert-Equal 'LocalSubnet' $remote 'remote addresses'
    }

    Test-HostCase 'a session over the machine''s own address runs a job as WrapRunner (16.9, 16.3)' 'machine' {
        $s = Connect-WrapSession -Host "$($H.ExternalAddress):$($H.Port)" -HostUri $H.HostUri -Certificate $H.AgentPfx -TrustRoot $H.Trust
        $script:Open += $s
        $who = (Invoke-Cmd $s 'whoami').StdOut.Trim().ToLowerInvariant()
        Assert-True ($who.EndsWith('\wraprunner')) "whoami: $who"
    }
}

exit (Complete-TestRun "host tests [$Group] on $edition")
