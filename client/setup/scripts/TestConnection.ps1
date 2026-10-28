<#
    The connection test of WRAP Client setup (wrap-client-setup.exe embeds this file).

    Input: one line on standard input, the base64 of UTF-8 JSON
        { module, mode (direct|relay), target, hostUri, relay, relayUri,
          certificate (PFX path or store thumbprint), password, trustDir, timeoutSec }
    Output: one line "WRAPRESULT:" + the base64 of UTF-8 JSON with ok, stage, host, agent,
    the policy (verbs, programs, readRoots, writeRoots) or the error (errorType, code,
    socketError, message, details).

    Nothing here is built from the input as code: the values are passed to the cmdlets as
    parameters. The password never appears on a command line or in a file.
#>
$ErrorActionPreference = 'Stop'
$testCert = $null

$result = [ordered]@{
    ok          = $false
    stage       = 'input'
    host        = ''
    agent       = ''
    verbs       = @()
    programs    = @()
    readRoots   = @()
    writeRoots  = @()
    errorType   = ''
    code        = ''
    socketError = ''
    message     = ''
    details     = ''
    psVersion   = $PSVersionTable.PSVersion.ToString()
}

function Write-Result {
    $json = $result | ConvertTo-Json -Compress -Depth 4
    [Console]::Out.WriteLine('WRAPRESULT:' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)))
}

try {
    $line = [Console]::In.ReadLine()
    if (-not $line) { throw 'no input' }
    $line = $line -replace '[^A-Za-z0-9+/=]', ''
    $cfg = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($line)) | ConvertFrom-Json

    $result.stage = 'import'
    Import-Module -Name ([string]$cfg.module) -Force

    $result.stage = 'connect'
    $p = @{
        Certificate = [string]$cfg.certificate
        TrustRoot   = [string]$cfg.trustDir
        MaxRetries  = 0
        TimeoutSec  = [int]$cfg.timeoutSec
    }
    if (Test-Path -LiteralPath ([string]$cfg.certificate) -PathType Leaf) {
        # A .pfx not imported yet. Loaded here with a temporary key (UserKeySet without
        # PersistKeySet: usable by SChannel, deleted by Reset below) so a test leaves nothing in
        # the user's key store; the module itself would persist it.
        $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet
        $password = [string]$cfg.password
        try {
            $testCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList ([string]$cfg.certificate), $password, $flags
        } catch {
            if ($password) { throw }
            $testCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList ([string]$cfg.certificate), ([string]$null), $flags
        }
        $p.Certificate = $testCert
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
    $e = $_.Exception
    $chain = @()
    $x = $e
    while ($x) { $chain += $x; $x = $x.InnerException }
    $wrap = $chain | Where-Object { $_.GetType().FullName -like 'WrapClient.*' } | Select-Object -First 1
    $sock = $chain | Where-Object { $_ -is [System.Net.Sockets.SocketException] } | Select-Object -First 1
    $result.errorType = ($chain | ForEach-Object { $_.GetType().FullName }) -join ' > '
    if ($wrap) { $result.code = [string]$wrap.Code; $result.message = $wrap.Message }
    else { $result.message = ($chain | Select-Object -Last 1).Message }
    if ($sock) { $result.socketError = [string]$sock.SocketErrorCode }
    $result.details = (($chain | ForEach-Object { $_.GetType().FullName + ': ' + $_.Message }) -join "`r`n") +
        "`r`n" + [string]$_.InvocationInfo.PositionMessage
} finally {
    if ($testCert) { $testCert.Reset() }
}
Write-Result
