<#
    The connection test of WRAP Client setup (wrap-client-setup.exe embeds this file).

    Input: one line on standard input, the base64 of UTF-8 JSON
        { module, mode (direct|relay), target, hostUri, relay, relayUri,
          certificate (PFX path or store thumbprint), password, trustDir, timeoutSec, stopEvent }
    Output, each line a tag and the base64 of UTF-8 JSON:
        WRAPKEY:     the temporary key a .pfx was loaded into (kind, provider, name), printed
                     before connecting, so setup can delete it should this process be killed
        WRAPRESULT:  ok, stage, cancelled, timedOut, edition, psVersion, host, agent, the policy
                     (verbs, programs, readRoots, writeRoots) or the error (errorType, errorId,
                     code, socketError, message, details)

    The connection runs in a second runspace while this one watches the clock (timeoutSec from
    the start of the connection) and the named event setup signals to stop the test (Cancel, or
    its own time limit). The script then ends by itself and its clean-up runs: the .pfx key is
    deleted. A socket call blocked in the other runspace cannot be interrupted, so the process
    then exits at once after printing its result.

    Nothing here is built from the input as code: the values are passed to the cmdlets as
    parameters. The password never appears on a command line or in a file.
#>
$ErrorActionPreference = 'Stop'
$testCert = $null
$finished = $true

$result = [hashtable]::Synchronized(@{
    ok          = $false
    stage       = 'input'
    cancelled   = $false
    timedOut    = $false
    host        = ''
    agent       = ''
    verbs       = @()
    programs    = @()
    readRoots   = @()
    writeRoots  = @()
    errorType   = ''
    errorId     = ''
    code        = ''
    socketError = ''
    message     = ''
    details     = ''
    edition     = [string]$PSVersionTable.PSEdition
    psVersion   = $PSVersionTable.PSVersion.ToString()
    errorRecord = $null
})

function Write-Tagged([string]$Tag, $Object) {
    $json = $Object | ConvertTo-Json -Compress -Depth 4
    [Console]::Out.WriteLine($Tag + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)))
}

function Set-ErrorFields($ErrorRecord) {
    $chain = @()
    $x = $ErrorRecord.Exception
    while ($x) { $chain += $x; $x = $x.InnerException }
    $wrap = $chain | Where-Object { $_.GetType().FullName -like 'WrapClient.*' } | Select-Object -First 1
    $sock = $chain | Where-Object { $_ -is [System.Net.Sockets.SocketException] } | Select-Object -First 1
    $result.errorType = ($chain | ForEach-Object { $_.GetType().FullName }) -join ' > '
    $result.errorId = [string]$ErrorRecord.FullyQualifiedErrorId
    if ($wrap) { $result.code = [string]$wrap.Code; $result.message = $wrap.Message }
    else { $result.message = ($chain | Select-Object -Last 1).Message }
    if ($sock) { $result.socketError = [string]$sock.SocketErrorCode }
    $result.details = (($chain | ForEach-Object { $_.GetType().FullName + ': ' + $_.Message }) -join "`r`n") +
        "`r`n" + [string]$ErrorRecord.InvocationInfo.PositionMessage
}

# The key container a certificate loaded from a .pfx put its private key in (CNG or CAPI).
function Get-KeyInfo($Certificate) {
    try {
        $ec = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate)
        if ($ec -is [System.Security.Cryptography.ECDsaCng]) {
            return @{ kind = 'cng'; provider = $ec.Key.Provider.Provider; name = $ec.Key.KeyName }
        }
    } catch { }
    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        if ($rsa -is [System.Security.Cryptography.RSACng]) {
            return @{ kind = 'cng'; provider = $rsa.Key.Provider.Provider; name = $rsa.Key.KeyName }
        }
        if ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
            $info = $rsa.CspKeyContainerInfo
            return @{ kind = 'capi'; provider = $info.ProviderName; providerType = $info.ProviderType; name = $info.KeyContainerName }
        }
    } catch { }
    return $null
}

# The connection itself, in its own runspace.
$connect = {
    param($cfg, $cert, $result)
    $ErrorActionPreference = 'Stop'
    try {
        Import-Module -Name ([string]$cfg.module) -Force
        $p = @{
            Certificate = $(if ($cert) { $cert } else { [string]$cfg.certificate })
            TrustRoot   = [string]$cfg.trustDir
            MaxRetries  = 0
            TimeoutSec  = [int]$cfg.timeoutSec
        }
        if ([string]$cfg.mode -eq 'relay') {
            $p.Mode = 'Relay'
            $p.Target = [string]$cfg.hostUri
            $p.Relay = [string]$cfg.relay
            $p.RelayUri = [string]$cfg.relayUri
        } else {
            $p.Target = [string]$cfg.target
            $p.HostUri = [string]$cfg.hostUri
        }
        $session = Connect-WrapSession @p
        $result.host = [string]$session.Host
        $result.agent = [string]$session.Principal

        $result.stage = 'policy'
        $policy = Get-WrapPolicy -Session $session
        $result.verbs = @($policy.AllowedVerbs)
        $result.programs = @($policy.ExecAllowlist)
        $result.readRoots = @($policy.ReadRoots)
        $result.writeRoots = @($policy.WriteRoots)

        $result.stage = 'disconnect'
        Disconnect-WrapSession -Session $session
        $result.ok = $true
    } catch {
        $result.errorRecord = $_
    }
}

try {
    $line = [Console]::In.ReadLine()
    if (-not $line) { throw 'no input' }
    $line = $line -replace '[^A-Za-z0-9+/=]', ''
    $cfg = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($line)) | ConvertFrom-Json
    $stop = $null
    if ([string]$cfg.stopEvent) {
        try { $stop = [System.Threading.EventWaitHandle]::OpenExisting([string]$cfg.stopEvent) } catch { $stop = $null }
    }

    # In this runspace first: an execution policy that refuses the module is reported as such,
    # and the module's types are compiled once for both runspaces.
    $result.stage = 'import'
    Import-Module -Name ([string]$cfg.module) -Force

    $result.stage = 'connect'
    if ($stop -and $stop.WaitOne(0)) {
        $result.cancelled = $true
    } else {
        if (Test-Path -LiteralPath ([string]$cfg.certificate) -PathType Leaf) {
            # A .pfx not imported yet. Loaded with a temporary key (UserKeySet without
            # PersistKeySet: usable by SChannel, deleted by Reset below) so a test leaves nothing
            # in the user's key store; the module itself would persist it.
            $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet
            $password = [string]$cfg.password
            try {
                $testCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList ([string]$cfg.certificate), $password, $flags
            } catch {
                if ($password) { throw }
                $testCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList ([string]$cfg.certificate), ([string]$null), $flags
            }
            $key = Get-KeyInfo $testCert
            if ($key) { Write-Tagged 'WRAPKEY:' $key }
        }

        $ps = [PowerShell]::Create()
        [void]$ps.AddScript($connect).AddArgument($cfg).AddArgument($testCert).AddArgument($result)
        $async = $ps.BeginInvoke()
        $finished = $false
        $deadline = [DateTime]::UtcNow.AddSeconds([int]$cfg.timeoutSec)
        if ($stop) { $handles = [System.Threading.WaitHandle[]]@($async.AsyncWaitHandle, $stop) }
        else { $handles = [System.Threading.WaitHandle[]]@($async.AsyncWaitHandle) }
        while ($true) {
            $which = [System.Threading.WaitHandle]::WaitAny($handles, 250)
            if ($async.IsCompleted) { $finished = $true; break }
            if ($which -eq 1) { $result.cancelled = $true; break }
            if ([DateTime]::UtcNow -ge $deadline) { $result.timedOut = $true; break }
        }
        if ($finished) {
            $null = $ps.EndInvoke($async)
            if ($result.errorRecord) { Set-ErrorFields $result.errorRecord }
        }
    }
} catch {
    Set-ErrorFields $_
} finally {
    if ($testCert) { $testCert.Reset() }
}

$out = @{}
foreach ($k in @($result.Keys)) { if ($k -ne 'errorRecord') { $out[$k] = $result[$k] } }
Write-Tagged 'WRAPRESULT:' $out
# A connection still blocked in the other runspace cannot be interrupted: end the process.
if (-not $finished) { [Environment]::Exit(0) }
