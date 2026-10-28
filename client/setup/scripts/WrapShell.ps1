#requires -Version 5.1
<#
    WRAP Shell: PowerShell connected to the WRAP host saved by WRAP Client setup.

    Started by the "WRAP Shell" shortcut with -NoExit -NoProfile -ExecutionPolicy Bypass. Reads
    %LOCALAPPDATA%\WRAP\connection.json (written by setup; no secrets in it), connects with the
    agent certificate from Cert:\CurrentUser\My and leaves the session open as the default for
    every WrapClient cmdlet (also in $WrapSession).
#>
param([string]$ConnectionFile = (Join-Path $env:LOCALAPPDATA 'WRAP\connection.json'))

try { $Host.UI.RawUI.WindowTitle = 'WRAP Shell' } catch { }
$here = (Get-Location).Path
if ($here -like "$env:windir*" -or $here -like "$PSHOME*" -or $here -like '*\WindowsApps*') { Set-Location $HOME }

function Write-WrapHint {
    Write-Host ''
    Write-Host 'Try:' -ForegroundColor Cyan
    $examples = @(
        @("Invoke-RemoteExecute -Shell cmd -Command 'hostname'", 'run a command on the host'),
        @('Send-RemoteFile -Path .\a.txt -Destination C:\temp\a.txt', 'upload a file'),
        @('Get-RemoteFile -Path C:\temp\a.txt -Destination .\a.txt', 'download a file'),
        @('Get-WrapPolicy', 'what this agent may do there'),
        @('Disconnect-WrapSession', 'end the session'),
        @('Get-Help Invoke-RemoteExecute -Full', 'every cmdlet has full help')
    )
    foreach ($e in $examples) { Write-Host ('  {0,-58} {1}' -f $e[0], $e[1]) }
    Write-Host ''
}

try {
    Import-Module WrapClient -ErrorAction Stop
} catch {
    Write-Host "WRAP Shell could not load the WrapClient module: $($_.Exception.Message)" -ForegroundColor Red
    if ($_.Exception -is [System.Management.Automation.PSSecurityException]) {
        # -ExecutionPolicy Bypass does not override Group Policy.
        Write-Host 'Group Policy on this computer keeps Windows PowerShell from loading it. Install PowerShell 7'
        Write-Host '(for example: winget install Microsoft.PowerShell), then open "WRAP Client Setup" and choose Repair.'
    } else {
        Write-Host 'Open "WRAP Client Setup" from the Start menu and choose Update / Repair.'
    }
    return
}
$module = Get-Module WrapClient
Write-Host "WRAP Shell - WrapClient $($module.Version), PowerShell $($PSVersionTable.PSVersion)" -ForegroundColor Cyan

if (-not (Test-Path -LiteralPath $ConnectionFile)) {
    Write-Host ''
    Write-Host 'No connection is set up yet. Open "WRAP Client Setup" from the Start menu and choose'
    Write-Host '"Set up the connection", or connect yourself:'
    Write-Host '  $s = Connect-WrapSession -Host <host>:9727 -HostUri wrap://host/<name> -Certificate <agent.pfx> -TrustRoot <trust folder>'
    return
}

try {
    # Setup writes UTF-8 (with a BOM); say so anyway, as Windows PowerShell 5.1 would read a
    # file without one in the ANSI code page and garble a path like C:\Users\Jörg.
    $c = Get-Content -LiteralPath $ConnectionFile -Raw -Encoding UTF8 | ConvertFrom-Json
} catch {
    Write-Host "Cannot read $ConnectionFile ($($_.Exception.Message)). Run WRAP Client Setup again." -ForegroundColor Red
    return
}

$cert = Get-ChildItem -LiteralPath Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
    Where-Object { $_.Thumbprint -eq [string]$c.certificateThumbprint } | Select-Object -First 1
if (-not $cert) {
    Write-Host "Your WRAP agent certificate ($($c.agentUri)) is no longer in your certificate store." -ForegroundColor Red
    Write-Host 'Open "WRAP Client Setup" from the Start menu, choose "Set up the connection" and pick your .pfx file.'
    return
}
$left = $cert.NotAfter - (Get-Date)
if ($left.TotalSeconds -le 0) {
    Write-Host "Your WRAP agent certificate $($c.agentUri) expired on $($cert.NotAfter)." -ForegroundColor Red
    Write-Host 'Ask your WRAP administrator for a new one, then import it with "WRAP Client Setup".'
    return
}
if ($left.TotalDays -lt 2) {
    Write-Host "Note: your agent certificate expires on $($cert.NotAfter) - ask for a new one soon." -ForegroundColor Yellow
}

$p = @{ Certificate = $cert.Thumbprint; TrustRoot = [string]$c.trustDir }
$hostUri = 'wrap://host/' + [string]$c.hostName
if ([string]$c.mode -eq 'relay') {
    $relay = [string]$c.relayAddress
    if ($relay -match ':' -and $relay -notmatch '^\[') { $relay = "[$relay]" }
    $p.Mode = 'Relay'
    $p.Target = $hostUri
    $p.Relay = "${relay}:$($c.relayPort)"
    $p.RelayUri = 'wrap://relay/' + [string]$c.relayName
    $where = "through the relay $($p.Relay)"
} else {
    $address = [string]$c.address
    if ($address -match ':' -and $address -notmatch '^\[') { $address = "[$address]" }
    $p.Target = "${address}:$($c.port)"
    $p.HostUri = $hostUri
    $where = "at $($p.Target)"
}

Write-Host "Connecting to $hostUri $where ..."
try {
    $global:WrapSession = Connect-WrapSession @p
} catch {
    Write-Host "Could not connect: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'Run "WRAP Client Setup" from the Start menu and use "Test connection" for a plain explanation.'
    Write-WrapHint
    return
}
Write-Host "Connected to $($WrapSession.Host) as $($WrapSession.Principal)." -ForegroundColor Green
Write-WrapHint
