<#
    Reader runspace pattern (PROTOCOL.md 17.8) and envelope construction.

    A second runspace owns Read on the (inner) SslStream, answers host heartbeat
    requests itself under the shared write lock, and hands every other frame to the
    caller through a bounded BlockingCollection. The caller never calls Read; it
    sends under the lock and dequeues. The reader keeps the connection alive for its
    whole life so heartbeats are answered however long -Stream or the caller takes.
#>

function New-WrapReqEnvelope {
    <# Ordered request envelope in the canonical field order (seq/ts filled on send). #>
    param([string]$Id, [string]$Op, [string]$Sid, $Body, [int]$PayLen = 0)
    $e = [ordered]@{ v = 1; kind = 'req'; id = $Id; op = $Op }
    if ($Sid) { $e['sid'] = $Sid }
    $e['seq'] = 0
    $e['ts'] = 0
    $e['pay'] = [int]$PayLen
    if ($null -ne $Body) { $e['body'] = $Body } else { $e['body'] = @{} }
    return $e
}

function New-WrapResEnvelope {
    <# Ordered response envelope (the client only answers heartbeat requests). #>
    param([string]$Id, [string]$Op, [string]$Sid, [bool]$Ok, $Body)
    $e = [ordered]@{ v = 1; kind = 'res'; id = $Id; op = $Op }
    if ($Sid) { $e['sid'] = $Sid }
    $e['seq'] = 0
    $e['ts'] = 0
    $e['pay'] = 0
    $e['ok'] = $Ok
    if ($null -ne $Body) { $e['body'] = $Body } else { $e['body'] = @{} }
    return $e
}

function Invoke-WrapReaderLoop {
    <#
        The body of the reader runspace (17.8). It owns Read on the connection's stream,
        answers host heartbeat requests itself under the write lock, and hands every other
        frame to the caller through the bounded queue. On a read timeout, an IOException, EOF
        or a framing error it enqueues the sentinel @{ dead = $true; error = ... } and returns.
        It runs inside the module's scope in its own runspace and touches nothing but $Conn.
    #>
    param([Parameter(Mandatory)][hashtable]$Conn)
    $stream = $Conn.Stream
    try { $stream.ReadTimeout = [int](3 * $Conn.HeartbeatMs) } catch { }
    try { $stream.WriteTimeout = [int](3 * $Conn.HeartbeatMs) } catch { }
    while ($true) {
        $frame = $null
        try {
            $frame = Read-WrapFrame -Stream $stream
        } catch {
            try { $Conn.Queue.Add(@{ dead = $true; error = $_.Exception.Message }) } catch { }
            return
        }
        $Conn.LastActivityTicks = [DateTime]::UtcNow.Ticks
        $env = $frame.Env
        $kind = Get-WrapString -Object $env -Name 'kind'
        $op = Get-WrapString -Object $env -Name 'op'
        if ($kind -eq 'req' -and $op -eq 'heartbeat') {
            $hid = Get-WrapString -Object $env -Name 'id'
            $hbody = [ordered]@{
                ts                  = [int64][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
                uptime_ms           = [int64](([DateTime]::UtcNow.Ticks - $Conn.StartTicks) / 10000)
                inflight            = @($Conn.InflightIds)
                session_deadline_ms = $null
            }
            $res = New-WrapResEnvelope -Id $hid -Op 'heartbeat' -Sid $Conn.ReaderSid -Ok $true -Body $hbody
            try {
                Send-WrapFrameLocked -Stream $stream -Lock $Conn.Lock -SeqHolder $Conn.SeqHolder -Envelope $res -Payload ([byte[]]@())
            } catch {
                try { $Conn.Queue.Add(@{ dead = $true; error = $_.Exception.Message }) } catch { }
                return
            }
            continue
        }
        try { $Conn.Queue.Add($frame) } catch { return }
    }
}

# Runs in the reader runspace: re-enters the imported module so its private functions resolve,
# and passes the connection as an argument, never through the caller's $script: state (17.8).
$script:WrapReaderBootstrap = {
    param($Conn)
    $m = Get-Module -Name WrapClient
    & $m { param($c) Invoke-WrapReaderLoop -Conn $c } $Conn
}

function Start-WrapReader {
    <# Start the reader runspace for the current connection (right after hello). #>
    param([Parameter(Mandatory)][hashtable]$Session)
    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2()
    $iss.ImportPSModule(@($script:WrapModulePath))
    $rs = [runspacefactory]::CreateRunspace($iss)
    # The pipeline runs on the background thread ReaderThread starts, so an open session never
    # keeps the process alive after its script ends.
    $rs.ThreadOptions = [System.Management.Automation.Runspaces.PSThreadOptions]::UseCurrentThread
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript($script:WrapReaderBootstrap.ToString()).AddArgument($Session.Conn)
    $thread = [WrapClient.ReaderThread]::Start($ps)
    $Session.Reader = @{ Runspace = $rs; PowerShell = $ps; Thread = $thread }
    [WrapClient.ReaderThread]::Track($Session.Socket, [runspace]::DefaultRunspace.InstanceId)
}

function Stop-WrapReader {
    <# Stop the reader by closing the socket (its Read throws, it exits), then dispose. #>
    param([Parameter(Mandatory)][hashtable]$Session)
    [WrapClient.ReaderThread]::Untrack($Session.Socket)
    if (-not $Session.Reader) { return }
    try { if ($Session.Socket) { $Session.Socket.Close() } } catch { }
    try {
        $r = $Session.Reader
        $null = $r.Thread.Join(2000)
        $r.PowerShell.Dispose()
        $r.Runspace.Close()
        $r.Runspace.Dispose()
    } catch { }
    $Session.Reader = $null
}

function Receive-WrapFrame {
    <#
        Dequeue the next frame for the caller. Returns @{ Dead = $false; Frame = f }
        or @{ Dead = $true; Error = ... }. A dead sentinel or a liveness timeout
        (nothing for 3 x heartbeat_ms while the reader has recorded no activity)
        is the dead-connection signal of 17.5.
    #>
    param([Parameter(Mandatory)][hashtable]$Session)
    $conn = $Session.Conn
    $pollMs = [int](3 * $Session.HeartbeatMs)
    if ($pollMs -lt 1000) { $pollMs = 1000 }
    while ($true) {
        $item = $null
        $got = $conn.Queue.TryTake([ref]$item, $pollMs)
        if ($got) {
            if (($item -is [hashtable]) -and $item.ContainsKey('dead')) {
                return @{ Dead = $true; Error = $item.error }
            }
            return @{ Dead = $false; Frame = $item }
        }
        $idleMs = ([DateTime]::UtcNow.Ticks - $conn.LastActivityTicks) / 10000
        if ($idleMs -ge (3 * $Session.HeartbeatMs)) {
            return @{ Dead = $true; Error = 'wrap: liveness timeout (3 x heartbeat_ms)' }
        }
    }
}
