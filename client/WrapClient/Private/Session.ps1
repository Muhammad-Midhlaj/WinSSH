<#
    The session object and the helpers every cmdlet shares (PROTOCOL.md 17.2, 17.6).

    A session is a hashtable owned by the caller's runspace: the transport configuration
    (mode, addresses, expected URIs, client certificate, trust material), the protocol state
    from hello (sid, policy, limits, heartbeat_ms, ...), the per-job cursors of 17.1 rule 4 and
    the requests in flight. Only $Session.Conn is shared with the reader runspace (17.8).
#>

function Resolve-WrapSession {
    <#
        -Session (the object Connect-WrapSession returned, or the session hashtable itself), or
        the default session (the last one Connect-WrapSession opened).
    #>
    param($Session)
    if ($Session -is [hashtable]) { return $Session }
    if ($Session -and $Session.PSObject.Properties['Session'] -and $Session.Session -is [hashtable]) {
        return $Session.Session
    }
    if ($Session) { throw "wrap: -Session is not a WrapClient session" }
    if ($script:WrapDefaultSession) { return $script:WrapDefaultSession }
    throw [WrapClient.WrapProtocolException]::new('wrap: no session; run Connect-WrapSession first or pass -Session', 'cancelled')
}

function ConvertTo-WrapHostUri {
    <#
        The expected host URI: -HostUri if given, the value itself when it is a wrap:// URI, else
        wrap://host/<name> from the host part of a host:port address.
    #>
    param([string]$Value, [string]$HostUri)
    if ($HostUri) { $null = Get-WrapUriName -Uri $HostUri; return $HostUri }
    if ($Value -match '^wrap://') { $null = Get-WrapUriName -Uri $Value; return $Value }
    $name = (ConvertTo-WrapAddress -Value $Value).Host
    if ($name -notmatch '^[A-Za-z0-9._-]+$' -or $name -match '^[0-9.]+$') {
        throw "wrap: cannot derive the host's wrap:// URI from '$Value'; pass -HostUri wrap://host/<name>"
    }
    return "wrap://host/$name"
}

function New-WrapSessionObject {
    <# A fresh, not yet connected session. #>
    param(
        [Parameter(Mandatory)][string]$Mode,
        [Parameter(Mandatory)][string]$ExpectedHostUri,
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [Parameter(Mandatory)][hashtable]$Trust,
        [string[]]$HostPin,
        [string[]]$RelayPin,
        [int]$MaxRetries = 5,
        [string]$Label = ''
    )
    $s = @{
        Mode                  = $Mode
        ExpectedHostUri       = $ExpectedHostUri
        ExpectedRelayUri      = $null
        DialAddress           = $null
        RelayAddress          = $null
        ListenPort            = 0
        Listener              = $null
        OwnsListener          = $false
        AcceptTimeoutMs       = 60000
        ClientCertificate     = $ClientCertificate
        HostValidationConfig  = @{
            TrustChain  = $Trust.HostTrustChain
            RootFp      = $Trust.RootFp
            IssuerFp    = $Trust.HostsIssuerFp
            ExpectedUri = $ExpectedHostUri
            Pins        = @($HostPin)
            HostKey     = $Trust['HostKey']
        }
        RelayValidationConfig = $null
        RelayPins             = @($RelayPin)
        Trust                 = $Trust
        Rng                   = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        ClientId              = $script:WrapClientId
        Label                 = $Label
        MaxRetries            = $MaxRetries
        State                 = 'new'
        ClosedReason          = $null
        SelfReplaced          = $false
        Cursors               = @{}       # job_id -> @{ stdout_seq; stderr_seq } (17.1 rule 4)
        Jobs                  = @{}       # job_id -> @{ Codepage }
        Pending               = @{}       # job_id -> events kept for its next call (Add-WrapPendingEvent)
        InFlight              = @{}
        Sid                   = $null
        ConnId                = $null
        HostInfo              = $null
        HostCodepage          = 0
        Principal             = $null
        Policy                = $null
        Limits                = $null
        HeartbeatMs           = 20000
        GraceMs               = 0
        IdleTimeoutMs         = 0
        LedgerTtlMs           = 0
        ScratchDir            = $null
        ServiceProfile        = $null
        PolicyDigest          = $null
        LastResumed           = $false
        Ssl                   = $null
        OuterSsl              = $null
        Tcp                   = $null
        Socket                = $null
        SeqHolder             = $null
        Lock                  = $null
        Conn                  = $null
        Reader                = $null
    }
    return $s
}

function Get-WrapSessionView {
    <# What Connect-WrapSession shows: a read-only summary with the session itself in .Session. #>
    param([Parameter(Mandatory)][hashtable]$Session)
    $p = $Session.Principal
    return [pscustomobject]@{
        PSTypeName     = 'WrapClient.SessionInfo'
        Host           = $Session.ExpectedHostUri
        Mode           = $Session.Mode
        Sid            = $Session.Sid
        Principal      = $(if ($p) { Get-WrapString -Object $p -Name 'uri' } else { $null })
        ServiceProfile = $Session.ServiceProfile
        State          = $Session.State
        Session        = $Session
    }
}

function Set-WrapCursor {
    <#
        Advances a job's cursor for a channel; returns $false for a chunk at or before the cursor
        (a replay after resume or a retried execute, 11.3), which the caller drops.
    #>
    param([hashtable]$Session, [string]$JobId, [string]$Channel, [int64]$Seq)
    if (-not $Session.Cursors.ContainsKey($JobId)) {
        $Session.Cursors[$JobId] = @{ stdout_seq = [int64]0; stderr_seq = [int64]0 }
    }
    $key = "$($Channel)_seq"
    if ($Seq -le [int64]$Session.Cursors[$JobId][$key]) { return $false }
    $Session.Cursors[$JobId][$key] = $Seq
    return $true
}

function ConvertTo-WrapCmdOuterEscaped {
    <#
        -Shell cmd (17.7): <Command> is parsed by the outer cmd.exe (inside `/c "... "<Command>""`)
        before the inner one runs it. Tracking the quote state from the inner opening quote, every
        cmd metacharacter ^ & | < > ( ) that falls outside double quotes is prefixed with ^, so
        the outer pass removes exactly those carets and the inner cmd.exe parses <Command> as the
        caller wrote it.
    #>
    param([string]$Command)
    $sb = New-Object System.Text.StringBuilder ($Command.Length + 8)
    $quoted = $true
    foreach ($c in $Command.ToCharArray()) {
        if ($c -eq '"') { $quoted = -not $quoted }
        elseif (-not $quoted -and '^&|<>()'.IndexOf($c) -ge 0) { [void]$sb.Append('^') }
        [void]$sb.Append($c)
    }
    return $sb.ToString()
}

function Get-WrapEncoding {
    <# The .NET encoding of a Windows code page (UTF-8 without BOM for 65001). #>
    param([int]$Codepage)
    if ($Codepage -eq 65001 -or $Codepage -le 0) { return (New-Object System.Text.UTF8Encoding $false) }
    return [System.Text.Encoding]::GetEncoding($Codepage)
}
