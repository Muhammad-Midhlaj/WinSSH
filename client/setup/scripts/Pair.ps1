<#
    Pairing with the host for WRAP Client setup (wrap-client-setup.exe embeds this file).

    Input: one line on standard input, the base64 of UTF-8 JSON
        { module, target, hostUri, trustDir, name, timeoutSec, pollSeconds, stopEvent }
    Output, each line a tag and the base64 of UTF-8 JSON:
        WRAPKEY:     the key container Request-WrapEnrollment created (kind, provider, name), as
                     soon as it exists (-OnKeyCreated, before the first connect), so setup can
                     delete it should this process be stopped or killed before it finishes
        WRAPTOKEN:   the pairing token to show (token, requestId, host, expiresMs); shown, never
                     written to a file
        WRAPRESULT:  ok, thumbprint, principal, notAfter, cancelled, timedOut, stage, edition,
                     psVersion, or the error (errorType, errorId, code, message, details)

    Request-WrapEnrollment runs in a second runspace while this one watches the clock and the
    named event setup signals to stop (Cancel, or its own time limit). It cannot interrupt the
    cmdlet, so on a stop it deletes the key the cmdlet created (reported by -OnKeyCreated before
    the first connect; nothing else exists yet), prints the result and ends the process.

    Nothing here is built from the input as code: the values are passed to the cmdlet as
    parameters. The token appears only on standard output, which setup reads.
#>
$ErrorActionPreference = 'Stop'
$finished = $true

$result = [hashtable]::Synchronized(@{
    ok          = $false
    stage       = 'input'
    cancelled   = $false
    timedOut    = $false
    thumbprint  = ''
    principal   = ''
    notAfter    = ''
    errorType   = ''
    errorId     = ''
    code        = ''
    message     = ''
    details     = ''
    edition     = [string]$PSVersionTable.PSEdition
    psVersion   = $PSVersionTable.PSVersion.ToString()
    errorRecord = $null
    token       = $null      # @{ token; requestId; host; expiresMs } once the host accepted the request
    key         = $null      # @{ kind; provider; name } from -OnKeyCreated, before the first connect
    keyShown    = $false
    tokenShown  = $false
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

# The pairing itself, in its own runspace. -OnToken only records what to show; this runspace
# prints it (one writer for standard output).
$pair = {
    param($cfg, $result)
    $ErrorActionPreference = 'Stop'
    try {
        Import-Module -Name ([string]$cfg.module) -Force
        # The key container is known before anything goes on the wire, so a stop at any point
        # (an unreachable host, a slow handshake) can still delete it.
        $onKey = {
            param($k)
            $result.key = @{ kind = 'cng'; provider = [string]$k.KeyProvider; name = [string]$k.KeyName }
        }
        $onToken = {
            param($display, $info)
            $result.token = @{ token = $display; requestId = [string]$info.RequestId; host = [string]$info.Host; expiresMs = [int64]$info.ExpiresMs }
        }
        $r = Request-WrapEnrollment -Host ([string]$cfg.target) -HostUri ([string]$cfg.hostUri) -TrustRoot ([string]$cfg.trustDir) `
            -Name ([string]$cfg.name) -TimeoutSec ([int]$cfg.timeoutSec) -PollSeconds ([int]$cfg.pollSeconds) -OnKeyCreated $onKey -OnToken $onToken -PassThru 6>$null
        $result.thumbprint = [string]$r.Thumbprint
        $result.principal = [string]$r.Principal
        $result.notAfter = ([DateTime]$r.NotAfter).ToUniversalTime().ToString('o')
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

    $result.stage = 'import'
    Import-Module -Name ([string]$cfg.module) -Force

    $result.stage = 'pair'
    if ($stop -and $stop.WaitOne(0)) {
        $result.cancelled = $true
    } else {
        $ps = [PowerShell]::Create()
        [void]$ps.AddScript($pair).AddArgument($cfg).AddArgument($result)
        $async = $ps.BeginInvoke()
        $finished = $false
        $deadline = [DateTime]::UtcNow.AddSeconds([int]$cfg.timeoutSec + 60)
        if ($stop) { $handles = [System.Threading.WaitHandle[]]@($async.AsyncWaitHandle, $stop) }
        else { $handles = [System.Threading.WaitHandle[]]@($async.AsyncWaitHandle) }
        while ($true) {
            $which = [System.Threading.WaitHandle]::WaitAny($handles, 250)
            if ($result.key -and -not $result.keyShown) {
                $result.keyShown = $true
                Write-Tagged 'WRAPKEY:' $result.key
            }
            if ($result.token -and -not $result.tokenShown) {
                $result.tokenShown = $true
                Write-Tagged 'WRAPTOKEN:' $result.token
                $result.stage = 'waiting'
            }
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
    if (-not $finished -and $result.key -and -not $result.ok) {
        # The cmdlet is still blocked in the other runspace: its key must not stay behind.
        try {
            $prov = New-Object System.Security.Cryptography.CngProvider([string]$result.key.provider)
            if ([System.Security.Cryptography.CngKey]::Exists([string]$result.key.name, $prov)) {
                [System.Security.Cryptography.CngKey]::Open([string]$result.key.name, $prov).Delete()
            }
        } catch { }
    }
}

$out = @{}
foreach ($k in @($result.Keys)) { if ($k -notin 'errorRecord', 'token', 'key', 'keyShown', 'tokenShown') { $out[$k] = $result[$k] } }
Write-Tagged 'WRAPRESULT:' $out
# A cmdlet still blocked in the other runspace cannot be interrupted: end the process.
if (-not $finished) { [Environment]::Exit(0) }
