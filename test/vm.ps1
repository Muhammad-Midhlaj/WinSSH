#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
    The VM suite of PROTOCOL.md 20.1: provisions a Windows Server 2022 Hyper-V VM and runs the
    tests Windows containers cannot: the firewall rule over a real network, UAC and the
    administrator-token pipeline, the virtual profile and user:<name> logons on a real machine,
    and Event Log forwarding.

.DESCRIPTION
    Run elevated on a Hyper-V host (Windows 10/11 Pro or Windows Server with the Hyper-V role).

    -Provision builds the VM once from a Windows Server 2022 (or 2019) ISO, the evaluation
    edition being enough: it applies the install image straight to a new VHDX with an unattend
    file (no installer UI), boots a generation-2 VM (2 vCPU, 4 GiB) on -SwitchName, then
    configures the guest over PowerShell Direct:
      * UAC on (EnableLUA = 1, ConsentPromptBehaviorAdmin left at its default),
      * local accounts wraptest-admin (Administrators) and wraptest-user, with SeBatchLogonRight,
      * the network marked Private (the installer's firewall rule covers the domain and private
        profiles, 16.9), w32time automatic and synchronised,
      * PowerShell 7 (7.4) next to Windows PowerShell 5.1, and a local Windows Event Forwarding
        collector (wecutil qc, WinRM, NETWORK SERVICE in Event Log Readers),
    and takes the checkpoint 'wrap-provisioned'. The Administrator password is generated and
    kept DPAPI-protected (current user) in test/.state/vm-admin.xml.

    -Suite runs from that checkpoint every time: it reverts, boots, copies the test context
    (binaries, module, tests; built and staged by test/Build-TestContext.ps1) into the guest and
    runs, under Windows PowerShell 5.1 and PowerShell 7:
      client    the WrapClient suite against the installed service (system profile),
      host      the host suite with the VM-only tests enabled (UAC 25/25b, WEF 18/19, users,
                virtual profile),
      firewall  the listen-mode install with its firewall rule, checked from this Hyper-V host
                over the virtual network: the port is reachable and a full WRAP session works
                from here; with the rule disabled it is not reachable; uninstall removes the rule.
    One line per test; the exit code is non-zero on any failure. Expected wall time: about
    30 minutes for provisioning (network-bound), at most 60 minutes for -Suite all.

.EXAMPLE
    .\test\vm.ps1 -Provision -IsoPath D:\iso\SERVER_EVAL_x64FRE_en-us.iso
    .\test\vm.ps1 -Suite all
    .\test\vm.ps1 -Suite host -Test '*elevated*' -Runtime 5.1
#>
[CmdletBinding(DefaultParameterSetName = 'Suite')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Provision')][switch]$Provision,
    [Parameter(Mandatory, ParameterSetName = 'Provision')][string]$IsoPath,
    [Parameter(ParameterSetName = 'Provision')][string]$ImageName,
    [Parameter(ParameterSetName = 'Provision')][int64]$DiskBytes = 60GB,
    [Parameter(ParameterSetName = 'Suite')][ValidateSet('all', 'client', 'host', 'firewall')][string[]]$Suite = @('all'),
    [Parameter(ParameterSetName = 'Suite')][string[]]$Test,
    [Parameter(ParameterSetName = 'Suite')][ValidateSet('all', '5.1', '7')][string]$Runtime = 'all',
    [Parameter(ParameterSetName = 'Suite')][switch]$NoBuild,
    [Parameter(ParameterSetName = 'Suite')][switch]$KeepRunning,
    [string]$VMName = 'wrap-test',
    [string]$SwitchName = 'Default Switch',
    [string]$VMPath = (Join-Path $env:ProgramData 'WRAP-test-vm'),
    [string]$PwshVersion = '7.4.6'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$state = Join-Path $PSScriptRoot '.state'
$credFile = Join-Path $state 'vm-admin.xml'
$checkpoint = 'wrap-provisioned'
$null = New-Item -ItemType Directory -Force -Path $state

if (-not (Get-Command New-VM -ErrorAction SilentlyContinue)) {
    throw 'The Hyper-V PowerShell module is not available (enable Hyper-V and its management tools).'
}

function Get-AdminCredential {
    if (-not (Test-Path -LiteralPath $credFile)) { throw "no ${credFile}: run .\test\vm.ps1 -Provision first" }
    return Import-Clixml -LiteralPath $credFile
}

function Wait-GuestSession([pscredential]$Credential, [int]$TimeoutMinutes = 30) {
    # PowerShell Direct: works over the VM bus, no guest network or WinRM needed.
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    while ((Get-Date) -lt $deadline) {
        try {
            return New-PSSession -VMName $VMName -Credential $Credential -ErrorAction Stop
        } catch {
            Start-Sleep -Seconds 10
        }
    }
    throw "no PowerShell Direct session to $VMName within $TimeoutMinutes minutes"
}

function Get-GuestIPv4 {
    $deadline = (Get-Date).AddMinutes(5)
    while ((Get-Date) -lt $deadline) {
        $ip = (Get-VMNetworkAdapter -VMName $VMName).IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' -and $_ -notlike '169.254.*' } | Select-Object -First 1
        if ($ip) { return $ip }
        Start-Sleep -Seconds 5
    }
    throw "$VMName reported no IPv4 address (integration services, or no DHCP on $SwitchName)"
}

# --- Provisioning -------------------------------------------------------------------------------

function New-UnattendXml([string]$Password) {
    $pw = [System.Security.SecurityElement]::Escape($Password)
    return @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>$VMName</ComputerName>
      <TimeZone>UTC</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <UserAccounts>
        <AdministratorPassword><Value>$pw</Value><PlainText>true</PlainText></AdministratorPassword>
      </UserAccounts>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <SkipMachineOOBE>true</SkipMachineOOBE>
        <SkipUserOOBE>true</SkipUserOOBE>
      </OOBE>
    </component>
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
  </settings>
</unattend>
"@
}

function Invoke-Provision {
    if (Get-VM -Name $VMName -ErrorAction SilentlyContinue) {
        throw "VM $VMName already exists; remove it (Remove-VM) or pass another -VMName"
    }
    if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) { throw "no Hyper-V switch '$SwitchName'" }
    $null = New-Item -ItemType Directory -Force -Path $VMPath
    $vhd = Join-Path $VMPath "$VMName.vhdx"

    # Administrator password: random, DPAPI-protected for this user only.
    $plain = 'Wr@p-' + [guid]::NewGuid().ToString('N').Substring(0, 16) + '!'
    $cred = New-Object pscredential "$VMName\Administrator", (ConvertTo-SecureString $plain -AsPlainText -Force)

    Write-Host "== applying the install image from $IsoPath to $vhd" -ForegroundColor Cyan
    $iso = Mount-DiskImage -ImagePath (Resolve-Path $IsoPath).Path -PassThru
    try {
        $isoDrive = ($iso | Get-Volume).DriveLetter + ':'
        $wim = Join-Path $isoDrive 'sources\install.wim'
        if (-not (Test-Path $wim)) { throw "$IsoPath has no sources\install.wim (install.esd media is not supported)" }
        $images = Get-WindowsImage -ImagePath $wim
        $image = $(if ($ImageName) { $images | Where-Object ImageName -eq $ImageName }
            else { $images | Where-Object { $_.ImageName -match 'Datacenter' -and $_.ImageName -notmatch 'Desktop Experience' } | Select-Object -First 1 })
        if (-not $image) { throw "no matching image in $wim; images: $(($images.ImageName) -join ', ')" }
        Write-Host "   image: $($image.ImageName)"

        $null = New-VHD -Path $vhd -SizeBytes $DiskBytes -Dynamic
        $disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
        try {
            Initialize-Disk -Number $disk.Number -PartitionStyle GPT
            $efi = New-Partition -DiskNumber $disk.Number -Size 260MB -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -AssignDriveLetter
            $null = Format-Volume -Partition $efi -FileSystem FAT32 -NewFileSystemLabel 'System' -Confirm:$false
            $null = New-Partition -DiskNumber $disk.Number -Size 16MB -GptType '{e3c9e316-0b5c-4db8-817d-f92df00215ae}'
            $win = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
            $null = Format-Volume -Partition $win -FileSystem NTFS -NewFileSystemLabel 'Windows' -Confirm:$false
            $w = "$($win.DriveLetter):"
            $s = "$($efi.DriveLetter):"
            $null = Expand-WindowsImage -ImagePath $wim -Index $image.ImageIndex -ApplyPath "$w\"
            $out = & "$env:SystemRoot\System32\bcdboot.exe" "$w\Windows" /s $s /f UEFI 2>&1 | Out-String
            if ($LASTEXITCODE -ne 0) { throw "bcdboot failed: $out" }
            $panther = Join-Path $w 'Windows\Panther'
            $null = New-Item -ItemType Directory -Force -Path $panther
            Set-Content -LiteralPath (Join-Path $panther 'unattend.xml') -Value (New-UnattendXml $plain) -Encoding UTF8
        } finally {
            Dismount-VHD -Path $vhd
        }
    } finally {
        $null = Dismount-DiskImage -ImagePath $iso.ImagePath
    }

    Write-Host "== creating VM $VMName" -ForegroundColor Cyan
    $vm = New-VM -Name $VMName -Generation 2 -MemoryStartupBytes 4GB -VHDPath $vhd -SwitchName $SwitchName -Path $VMPath
    Set-VMProcessor -VM $vm -Count 2
    Set-VMMemory -VM $vm -DynamicMemoryEnabled $false
    Set-VMFirmware -VM $vm -SecureBootTemplate MicrosoftWindows
    Enable-VMIntegrationService -VM $vm -Name 'Guest Service Interface'
    Set-VM -VM $vm -AutomaticCheckpointsEnabled $false -CheckpointType Standard
    Start-VM -VM $vm

    Write-Host '== waiting for the guest (first boot, specialize, OOBE)' -ForegroundColor Cyan
    $session = Wait-GuestSession -Credential $cred -TimeoutMinutes 30
    $cred | Export-Clixml -LiteralPath $credFile
    try {
        Copy-Item -ToSession $session -Path (Join-Path $PSScriptRoot 'TestAccounts.ps1') -Destination 'C:\Windows\Temp\TestAccounts.ps1'
        Invoke-Command -Session $session -ArgumentList $PwshVersion -ScriptBlock {
            param($PwshVersion)
            $ErrorActionPreference = 'Stop'
            # UAC on, consent prompt at its default (20.1 item 2).
            $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
            Set-ItemProperty $sys -Name EnableLUA -Value 1 -Type DWord
            Remove-ItemProperty $sys -Name ConsentPromptBehaviorAdmin -ErrorAction SilentlyContinue
            # The test accounts.
            . C:\Windows\Temp\TestAccounts.ps1
            $null = New-WrapTestAccount -Name $WrapTestAdmin -Administrator
            $null = New-WrapTestAccount -Name $WrapTestUser
            # The installer's firewall rule covers the domain and private profiles (16.9).
            Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private
            # Time (5.8).
            Set-Service w32time -StartupType Automatic
            Start-Service w32time
            $null = w32tm /resync /force 2>&1
            # PowerShell 7 next to 5.1 (20.1 item 3).
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $zip = 'C:\Windows\Temp\pwsh.zip'
            Invoke-WebRequest -UseBasicParsing -OutFile $zip "https://github.com/PowerShell/PowerShell/releases/download/v$PwshVersion/PowerShell-$PwshVersion-win-x64.zip"
            Expand-Archive -LiteralPath $zip -DestinationPath 'C:\tools\pwsh' -Force
            Remove-Item $zip
            [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';C:\tools\pwsh', 'Machine')
            # A local Windows Event Forwarding collector; the subscription to WRAP/Operational is
            # created by the host suite once the service has installed its manifest.
            Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
            $null = wecutil qc /q 2>&1
            $readers = (Get-LocalGroup -SID 'S-1-5-32-573').Name
            Add-LocalGroupMember -Group $readers -Member 'NT AUTHORITY\NETWORK SERVICE' -ErrorAction SilentlyContinue
            Remove-Item C:\Windows\Temp\TestAccounts.ps1
        }
    } finally {
        Remove-PSSession $session
    }
    # UAC and group membership take effect at the next boot.
    Restart-VM -Name $VMName -Force -Wait -For Heartbeat
    $session = Wait-GuestSession -Credential $cred
    Remove-PSSession $session
    Stop-VM -Name $VMName
    Checkpoint-VM -Name $VMName -SnapshotName $checkpoint
    Write-Host "provisioned $VMName (checkpoint '$checkpoint'); run .\test\vm.ps1 -Suite all" -ForegroundColor Green
}

# --- Suites -------------------------------------------------------------------------------------

$script:Failures = 0
function Write-Result([string]$Name, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { Write-Host "PASS  $Name" -ForegroundColor Green }
    else { Write-Host "FAIL  $Name`n      $Detail" -ForegroundColor Red; $script:Failures++ }
}

function Test-TcpPort([string]$Address, [int]$Port, [int]$TimeoutMs = 3000) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $t = $c.ConnectAsync($Address, $Port)
        return ($t.Wait($TimeoutMs) -and $c.Connected)
    } catch { return $false } finally { $c.Dispose() }
}

function Invoke-FirewallSuite($Session, [string]$GuestIp) {
    # 16.9: listen mode on all addresses, rule "WRAP wrapd" (inbound TCP, program, localsubnet).
    $guest = Invoke-Command -Session $Session -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $root = 'C:\wrapfw'
        if (Test-Path $root) { Remove-Item $root -Recurse -Force }
        $null = New-Item -ItemType Directory -Path $root
        $pki = & C:\tools\pwsh\pwsh.exe -NoProfile -Command "& C:\wrap\test\pki.ps1 -Wrapd C:\wrap\bin\wrapd.exe -Out $root\pki | ConvertTo-Json -Depth 4" | Out-String | ConvertFrom-Json
        Set-Content "$root\wrapd.toml" -Encoding ascii -Value "[host]`nmode = `"listen`"`ndata_dir = '$root\data'`n`n[listen]`nbind = `"0.0.0.0:9727`""
        Set-Content "$root\policy.toml" -Encoding ascii -Value @'
[[rule]]
principal = "wrap://agent/*"
allowed_verbs = ["hello","execute","heartbeat","goodbye"]
exec_allowlist = ['C:\Windows\System32\cmd.exe']
read_roots = []
write_roots = []
run_as_allowed = ["runner"]
default_run_as = "runner"
'@
        $out = & C:\wrap\bin\wrapd.exe install --profile system --data-dir "$root\data" --config "$root\wrapd.toml" --policy "$root\policy.toml" --pki "$root\pki\install" --start 2>&1 | Out-String
        $rule = Get-NetFirewallRule -DisplayName 'WRAP wrapd' -ErrorAction SilentlyContinue
        $info = $null
        if ($rule) {
            $info = [pscustomobject]@{
                Enabled   = [string]$rule.Enabled
                Direction = [string]$rule.Direction
                Action    = [string]$rule.Action
                Profile   = [string]$rule.Profile
                Protocol  = [string]($rule | Get-NetFirewallPortFilter).Protocol
                Port      = [string]($rule | Get-NetFirewallPortFilter).LocalPort
                Program   = [string]($rule | Get-NetFirewallApplicationFilter).Program
                Remote    = [string](($rule | Get-NetFirewallAddressFilter).RemoteAddress -join ',')
            }
        }
        [pscustomobject]@{ Install = $out; ExitCode = $LASTEXITCODE; Rule = $info; Pki = $pki }
    }
    Write-Result 'firewall: wrapd install (listen 0.0.0.0:9727) succeeds' ($guest.ExitCode -eq 0) $guest.Install
    $r = $guest.Rule
    Write-Result 'firewall: rule "WRAP wrapd" exists' ($null -ne $r) $guest.Install
    if ($r) {
        Write-Result 'firewall: inbound allow, enabled' ($r.Direction -eq 'Inbound' -and $r.Action -eq 'Allow' -and $r.Enabled -eq 'True') ($r | Out-String)
        Write-Result 'firewall: TCP 9727 only' ($r.Protocol -eq 'TCP' -and $r.Port -eq '9727') ($r | Out-String)
        Write-Result 'firewall: scoped to wrapd.exe' ($r.Program -like '*\wrapd.exe') ($r | Out-String)
        Write-Result 'firewall: domain and private profiles, local subnet (16.9)' ($r.Profile -match 'Domain' -and $r.Profile -match 'Private' -and $r.Profile -notmatch 'Public' -and $r.Remote -match 'LocalSubnet') ($r | Out-String)
    }

    Write-Result 'firewall: the port is reachable from the Hyper-V host' (Test-TcpPort $GuestIp 9727)

    # A full WRAP session across the virtual network, from this machine.
    $local = Join-Path $state 'vm-pki'
    if (Test-Path $local) { Remove-Item $local -Recurse -Force }
    $null = New-Item -ItemType Directory -Path $local
    Copy-Item -FromSession $Session -Path 'C:\wrapfw\pki\trust' -Destination $local -Recurse
    Copy-Item -FromSession $Session -Path 'C:\wrapfw\pki\ci-07.pfx' -Destination $local
    try {
        Import-Module (Join-Path $repo 'client\WrapClient\WrapClient.psd1') -Force
        $s = Connect-WrapSession -Host "${GuestIp}:9727" -HostUri $guest.Pki.HostUri -Certificate (Join-Path $local 'ci-07.pfx') -TrustRoot (Join-Path $local 'trust')
        $who = (Invoke-RemoteExecute -Session $s -Shell cmd -Command 'whoami').StdOut.Trim().ToLowerInvariant()
        Disconnect-WrapSession -Session $s
        Write-Result 'firewall: a WRAP session from the Hyper-V host runs a job as WrapRunner' ($who -like '*\wraprunner') $who
    } catch {
        Write-Result 'firewall: a WRAP session from the Hyper-V host runs a job as WrapRunner' $false $_.Exception.Message
    }

    Invoke-Command -Session $Session -ScriptBlock { Disable-NetFirewallRule -DisplayName 'WRAP wrapd' }
    Write-Result 'firewall: with the rule disabled the port is unreachable' (-not (Test-TcpPort $GuestIp 9727))
    Invoke-Command -Session $Session -ScriptBlock { Enable-NetFirewallRule -DisplayName 'WRAP wrapd' }
    Write-Result 'firewall: re-enabled, reachable again' (Test-TcpPort $GuestIp 9727)

    $after = Invoke-Command -Session $Session -ScriptBlock {
        $out = & C:\wrap\bin\wrapd.exe uninstall --data-dir C:\wrapfw\data --purge 2>&1 | Out-String
        [pscustomobject]@{ ExitCode = $LASTEXITCODE; Out = $out; Rule = [bool](Get-NetFirewallRule -DisplayName 'WRAP wrapd' -ErrorAction SilentlyContinue) }
    }
    Write-Result 'firewall: uninstall removes the rule' ($after.ExitCode -eq 0 -and -not $after.Rule) $after.Out
}

function Invoke-Suites {
    $cred = Get-AdminCredential
    if (-not (Get-VMSnapshot -VMName $VMName -Name $checkpoint -ErrorAction SilentlyContinue)) {
        throw "VM $VMName has no checkpoint '$checkpoint': run .\test\vm.ps1 -Provision"
    }
    if (-not $NoBuild) { & (Join-Path $PSScriptRoot 'Build-TestContext.ps1') }
    $context = Join-Path $state 'context'
    if (-not (Test-Path (Join-Path $context 'bin\wrapd.exe'))) { throw "no staged test context in $context (run without -NoBuild)" }

    Write-Host "== reverting $VMName to '$checkpoint'" -ForegroundColor Cyan
    Stop-VM -Name $VMName -TurnOff -Force -ErrorAction SilentlyContinue
    Restore-VMSnapshot -VMName $VMName -Name $checkpoint -Confirm:$false
    Start-VM -Name $VMName
    $session = Wait-GuestSession -Credential $cred
    try {
        Write-Host '== copying the test context into the guest' -ForegroundColor Cyan
        Invoke-Command -Session $session -ScriptBlock { if (Test-Path C:\wrap) { Remove-Item C:\wrap -Recurse -Force } }
        Copy-Item -ToSession $session -Path $context -Destination 'C:\wrap' -Recurse

        $all = $Suite -contains 'all'
        if ($all -or $Suite -contains 'client' -or $Suite -contains 'host') {
            $which = $(if ($all -or ($Suite -contains 'client' -and $Suite -contains 'host')) { 'all' } elseif ($Suite -contains 'client') { 'client' } else { 'host' })
            Write-Host "== guest suites ($which)" -ForegroundColor Cyan
            $code = Invoke-Command -Session $session -ArgumentList $which, $Runtime, ($Test -join ',') -ScriptBlock {
                param($Which, $Runtime, $Test)
                $a = @('-NoProfile', '-NonInteractive', '-File', 'C:\wrap\test\Invoke-Suite.ps1', '-Environment', 'VM', '-Suite', $Which, '-Runtime', $Runtime)
                if ($Test) { $a += @('-Test', $Test) }
                & C:\tools\pwsh\pwsh.exe @a 2>&1 | ForEach-Object { Write-Host $_ }
                $LASTEXITCODE
            }
            if ($code -ne 0) { $script:Failures += [int]$code }
        }
        if ($all -or $Suite -contains 'firewall') {
            Write-Host '== firewall suite' -ForegroundColor Cyan
            Invoke-FirewallSuite -Session $session -GuestIp (Get-GuestIPv4)
        }
    } finally {
        Remove-PSSession $session
        if (-not $KeepRunning) { Stop-VM -Name $VMName -TurnOff -Force }
    }
    if ($script:Failures -gt 0) { Write-Host "VM suite: $($script:Failures) failure(s)" -ForegroundColor Red }
    else { Write-Host 'VM suite: all passed' -ForegroundColor Green }
    exit $script:Failures
}

if ($Provision) { Invoke-Provision } else { Invoke-Suites }
