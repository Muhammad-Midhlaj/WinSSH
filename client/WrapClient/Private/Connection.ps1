<#
    Transport establishment and the hello handshake (PROTOCOL.md 4.x, 14.10, 17.2).

    Listen mode dials the host and runs AuthenticateAsClient directly over the TCP
    stream. Wait / direct-dial binds a port and runs the TLS client handshake over
    the accepted socket. Relay mode dials the relay (outer mTLS), pairs, then
    constructs the inner SslStream over the outer one (TLS-in-TLS). All handshakes
    use the synchronous AuthenticateAsClient with a non-empty targetHost and the
    per-process protocol argument of 5.11. Each callback instance is per connection.
#>

function ConvertTo-WrapAddress {
    <# Split "host:port" (or "host" with a default port) into @{Host; Port}. #>
    param([Parameter(Mandatory)][string]$Value, [int]$DefaultPort = 9727)
    $v = $Value
    if ($v -match '^wrap://') { throw "wrap: '$Value' is a URI, not a host:port address" }
    $idx = $v.LastIndexOf(':')
    if ($idx -lt 0) { return @{ Host = $v; Port = $DefaultPort } }
    $h = $v.Substring(0, $idx)
    $p = $v.Substring($idx + 1)
    return @{ Host = $h; Port = [int]$p }
}

function Get-WrapUriName {
    <# The <name> of a wrap://class/<name> URI. #>
    param([Parameter(Mandatory)][string]$Uri)
    if ($Uri -notmatch '^wrap://(host|agent|relay)/([A-Za-z0-9._-]+)$') {
        throw "wrap: '$Uri' is not a valid wrap:// URI"
    }
    return $Matches[2]
}

function New-WrapSslClientStream {
    <#
        Build an SslStream over $Inner and run the client handshake, validating the
        peer with a per-connection callback from New-WrapValidationCallback. Without
        -ClientCertificate the connection presents none: an enrollment connection (5.10).
    #>
    param(
        [Parameter(Mandatory)][System.IO.Stream]$Inner,
        [Parameter(Mandatory)][hashtable]$ValidationConfig,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$ClientCertificate,
        [Parameter(Mandatory)][string]$TargetHost,
        [int]$TimeoutMs = 60000
    )
    $validator = New-WrapPeerValidator -Config $ValidationConfig
    $selection = New-WrapCertSelectionCallback -Certificate $ClientCertificate
    $ssl = New-Object System.Net.Security.SslStream($Inner, $false, $validator.Callback, $selection)
    $cc = New-Object System.Security.Cryptography.X509Certificates.X509CertificateCollection
    if ($ClientCertificate) { [void]$cc.Add($ClientCertificate) }
    try { $Inner.ReadTimeout = $TimeoutMs; $Inner.WriteTimeout = $TimeoutMs } catch { }
    # Synchronous handshake (17.1 rule 8).
    try {
        $ssl.AuthenticateAsClient($TargetHost, $cc, $script:WrapTlsProtocols, $false)
    } catch {
        $why = $validator.LastFailure
        try { $ssl.Dispose() } catch { }
        if ($why) {
            throw [WrapClient.WrapAuthException]::new("wrap: TLS handshake with $TargetHost rejected: $why", 'auth_failed')
        }
        $inner = $_.Exception
        while ($inner.InnerException) { $inner = $inner.InnerException }
        throw [WrapClient.WrapAuthException]::new("wrap: TLS handshake with $TargetHost failed: $($inner.Message)", 'auth_failed')
    }
    try { $ssl.ReadTimeout = $TimeoutMs; $ssl.WriteTimeout = $TimeoutMs } catch { }
    return $ssl
}

function Invoke-WrapControlRequest {
    <#
        Send one request on a pre-reader stream and return the matching res
        (@{ Env; Pay; Id }). Answers any host heartbeat seen in between. Throws the
        mapped typed exception on an error res.
    #>
    param(
        [Parameter(Mandatory)][System.IO.Stream]$Stream,
        [Parameter(Mandatory)][hashtable]$SeqHolder,
        [Parameter(Mandatory)][object]$Lock,
        [Parameter(Mandatory)][string]$Op,
        $Body,
        [string]$Sid,
        [byte[]]$Payload,
        [int]$TimeoutMs = 60000,
        [System.Security.Cryptography.RandomNumberGenerator]$Rng
    )
    if ($null -eq $Payload) { $Payload = [byte[]]@() }
    try { $Stream.ReadTimeout = $TimeoutMs; $Stream.WriteTimeout = $TimeoutMs } catch { }
    $id = New-WrapRequestId -Rng $Rng
    $env = New-WrapReqEnvelope -Id $id -Op $Op -Sid $Sid -Body $Body -PayLen $Payload.Length
    Send-WrapFrameLocked -Stream $Stream -Lock $Lock -SeqHolder $SeqHolder -Envelope $env -Payload $Payload
    while ($true) {
        $frame = Read-WrapFrame -Stream $Stream
        $e = $frame.Env
        $kind = Get-WrapString -Object $e -Name 'kind'
        $op2 = Get-WrapString -Object $e -Name 'op'
        if ($kind -eq 'req' -and $op2 -eq 'heartbeat') {
            $hid = Get-WrapString -Object $e -Name 'id'
            $hb = [ordered]@{ ts = [int64][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds(); uptime_ms = [int64]0; inflight = @(); session_deadline_ms = $null }
            $res = New-WrapResEnvelope -Id $hid -Op 'heartbeat' -Sid $Sid -Ok $true -Body $hb
            Send-WrapFrameLocked -Stream $Stream -Lock $Lock -SeqHolder $SeqHolder -Envelope $res -Payload ([byte[]]@())
            continue
        }
        if ($kind -eq 'res' -and (Get-WrapString -Object $e -Name 'id') -eq $id) {
            $ok = Get-WrapBool -Object $e -Name 'ok' $false
            if (-not $ok) { throw (New-WrapErrorException -Err (Get-WrapField -Object $e -Name 'err')) }
            return @{ Env = $e; Pay = $frame.Pay; Id = $id }
        }
        # Ignore any other frame during a brief control exchange.
    }
}

function Connect-WrapTransport {
    <#
        Establish the transport for the session's mode and set $Session.Ssl (the
        inner framing stream), $Session.OuterSsl (relay only), $Session.Socket,
        $Session.Tcp, and a fresh per-connection $Session.SeqHolder / $Session.Lock.
        Does not send hello.
    #>
    param([Parameter(Mandatory)][hashtable]$Session)

    $seqHolder = @{ Seq = [int64]0 }
    $lock = New-Object object
    $hostName = Get-WrapUriName -Uri $Session.ExpectedHostUri

    switch ($Session.Mode) {
        'Listen' {
            $addr = $Session.DialAddress
            $tcp = New-Object System.Net.Sockets.TcpClient
            $tcp.Connect($addr.Host, $addr.Port)
            $ssl = New-WrapSslClientStream -Inner $tcp.GetStream() -ValidationConfig $Session.HostValidationConfig `
                -ClientCertificate $Session.ClientCertificate -TargetHost $hostName
            $Session.Tcp = $tcp; $Session.Socket = $tcp.Client; $Session.OuterSsl = $null; $Session.Ssl = $ssl
        }
        'Wait' {
            # Direct-dial (4.2): the host dials us. A session from Start-WrapListener accepts on
            # that listener; one from Connect-WrapSession -Mode Wait binds the port only while
            # it waits for the dial (the first one and every reconnect, 17.5 step 2).
            $listener = $Session.Listener
            $own = $false
            if (-not $listener) {
                $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Any, $Session.ListenPort)
                $listener.Start()
                $own = $true
            }
            try {
                $deadline = [DateTime]::UtcNow.AddMilliseconds($Session.AcceptTimeoutMs)
                while (-not $listener.Pending()) {
                    if ([DateTime]::UtcNow -ge $deadline) {
                        throw [WrapClient.WrapRetryableException]::new("wrap: no dial from $($Session.ExpectedHostUri) on port $($Session.ListenPort) within $($Session.AcceptTimeoutMs) ms", 'timeout')
                    }
                    Start-Sleep -Milliseconds 50
                }
                $tcp = $listener.AcceptTcpClient()
            } finally {
                if ($own) { $listener.Stop() }
            }
            $ssl = New-WrapSslClientStream -Inner $tcp.GetStream() -ValidationConfig $Session.HostValidationConfig `
                -ClientCertificate $Session.ClientCertificate -TargetHost $hostName
            $Session.Tcp = $tcp; $Session.Socket = $tcp.Client; $Session.OuterSsl = $null; $Session.Ssl = $ssl
        }
        'Relay' {
            $relayName = Get-WrapUriName -Uri $Session.ExpectedRelayUri
            $raddr = $Session.RelayAddress
            # Control connection: outer mTLS, relay_connect, then close.
            $ctlTcp = New-Object System.Net.Sockets.TcpClient
            $ctlTcp.Connect($raddr.Host, $raddr.Port)
            $ctlSsl = New-WrapSslClientStream -Inner $ctlTcp.GetStream() -ValidationConfig $Session.RelayValidationConfig `
                -ClientCertificate $Session.ClientCertificate -TargetHost $relayName
            $ctlSeq = @{ Seq = [int64]0 }; $ctlLock = New-Object object
            try {
                $connect = Invoke-WrapControlRequest -Stream $ctlSsl -SeqHolder $ctlSeq -Lock $ctlLock `
                    -Op 'relay_connect' -Body ([ordered]@{ host_id = $Session.ExpectedHostUri }) -Rng $Session.Rng
                $pairingId = Get-WrapString -Object (Get-WrapField -Object $connect.Env -Name 'body') -Name 'pairing_id'
            } finally {
                try { $null = $ctlSsl.ShutdownAsync().GetAwaiter().GetResult() } catch { }
                try { $ctlSsl.Dispose() } catch { }
                try { $ctlTcp.Close() } catch { }
            }
            # Data connection: outer mTLS, relay_data(agent), then inner TLS over it.
            $dataTcp = New-Object System.Net.Sockets.TcpClient
            $dataTcp.Connect($raddr.Host, $raddr.Port)
            $outer = New-WrapSslClientStream -Inner $dataTcp.GetStream() -ValidationConfig $Session.RelayValidationConfig `
                -ClientCertificate $Session.ClientCertificate -TargetHost $relayName
            $dataSeq = @{ Seq = [int64]0 }; $dataLock = New-Object object
            $null = Invoke-WrapControlRequest -Stream $outer -SeqHolder $dataSeq -Lock $dataLock `
                -Op 'relay_data' -Body ([ordered]@{ pairing_id = $pairingId; role = 'agent' }) -Rng $Session.Rng
            # Inner mTLS end to end over the splice (14.10).
            $inner = New-WrapSslClientStream -Inner $outer -ValidationConfig $Session.HostValidationConfig `
                -ClientCertificate $Session.ClientCertificate -TargetHost $hostName
            $Session.Tcp = $dataTcp; $Session.Socket = $dataTcp.Client; $Session.OuterSsl = $outer; $Session.Ssl = $inner
        }
        default { throw "wrap: unknown mode '$($Session.Mode)'" }
    }
    $Session.SeqHolder = $seqHolder
    $Session.Lock = $lock
    try { $Session.Ssl.ReadTimeout = 60000; $Session.Ssl.WriteTimeout = 60000 } catch { }
}

function Build-WrapConn {
    <# Assemble the shared $Session.Conn the reader runspace uses. #>
    param([Parameter(Mandatory)][hashtable]$Session)
    $Session.Conn = [hashtable]::Synchronized(@{
            Stream           = $Session.Ssl
            Lock             = $Session.Lock
            SeqHolder        = $Session.SeqHolder
            Queue            = (New-Object System.Collections.Concurrent.BlockingCollection[object] 256)
            HeartbeatMs      = $Session.HeartbeatMs
            ReaderSid        = $Session.Sid
            StartTicks       = [DateTime]::UtcNow.Ticks
            LastActivityTicks = [DateTime]::UtcNow.Ticks
            InflightIds      = @()
        })
}

function Invoke-WrapHello {
    <#
        Send hello (fresh or resume) on the current pre-reader stream, populate the
        session's protocol state, and return @{ Resumed; Jobs; Body }.
    #>
    param(
        [Parameter(Mandatory)][hashtable]$Session,
        [string]$ResumeSid,
        [object[]]$ResumeStreams
    )
    # Not $(...): a subexpression unrolls a one-element array and turns an empty one into $null.
    $streams = [object[]]@()
    if ($ResumeStreams) { $streams = [object[]]@($ResumeStreams) }
    $body = [ordered]@{
        version        = 1
        client         = $Session.ClientId
        label          = [string]$Session.Label
        resume_sid     = $(if ($ResumeSid) { $ResumeSid } else { $null })
        resume_streams = $streams
        features       = @()
    }
    $res = Invoke-WrapControlRequest -Stream $Session.Ssl -SeqHolder $Session.SeqHolder -Lock $Session.Lock `
        -Op 'hello' -Body $body -TimeoutMs 60000 -Rng $Session.Rng
    $b = Get-WrapField -Object $res.Env -Name 'body'

    $Session.Sid           = Get-WrapString -Object $b -Name 'sid'
    $Session.ConnId        = Get-WrapString -Object $b -Name 'conn_id'
    $Session.HostInfo      = Get-WrapField -Object $b -Name 'host'
    $Session.HostCodepage  = [int](Get-WrapInt64 -Object $Session.HostInfo -Name 'codepage')
    $Session.Principal     = Get-WrapField -Object $b -Name 'principal'
    $Session.Policy        = Get-WrapField -Object $b -Name 'policy'
    $Session.Limits        = Get-WrapField -Object $b -Name 'limits'
    $Session.HeartbeatMs   = [int](Get-WrapInt64 -Object $b -Name 'heartbeat_ms')
    $Session.GraceMs       = [int](Get-WrapInt64 -Object $b -Name 'grace_ms')
    $Session.IdleTimeoutMs = [int](Get-WrapInt64 -Object $b -Name 'idle_timeout_ms')
    $Session.LedgerTtlMs   = [int64](Get-WrapInt64 -Object $b -Name 'ledger_ttl_ms')
    $Session.ScratchDir    = Get-WrapString -Object $b -Name 'scratch_dir'
    $Session.ServiceProfile = Get-WrapString -Object $b -Name 'service_profile'
    $Session.PolicyDigest  = Get-WrapString -Object $b -Name 'policy_digest'
    if (-not $Session.HeartbeatMs -or $Session.HeartbeatMs -lt 1000) { $Session.HeartbeatMs = 20000 }

    $resumed = Get-WrapBool -Object $b -Name 'resumed' $false
    $jobs = Get-WrapField -Object $b -Name 'jobs'
    return @{ Resumed = $resumed; Jobs = $jobs; Body = $b }
}

function Close-WrapSockets {
    <# Drop the connection without close_notify (a dead connection, 6.6 / 17.5 step 1). #>
    param([Parameter(Mandatory)][hashtable]$Session)
    foreach ($k in 'Ssl', 'OuterSsl') {
        if ($Session[$k]) { try { $Session[$k].Dispose() } catch { } ; $Session[$k] = $null }
    }
    if ($Session.Tcp) { try { $Session.Tcp.Close() } catch { } ; $Session.Tcp = $null }
    $Session.Socket = $null
}

function Invoke-WrapShutdown {
    <# Orderly close_notify on the inner (then outer) stream, then close (6.6). #>
    param([Parameter(Mandatory)][hashtable]$Session)
    try { if ($Session.Ssl) { $null = $Session.Ssl.ShutdownAsync().GetAwaiter().GetResult() } } catch { }
    try { if ($Session.OuterSsl) { $null = $Session.OuterSsl.ShutdownAsync().GetAwaiter().GetResult() } } catch { }
}
