<#
    The request exchange engine: retry, reconnect and resume (PROTOCOL.md 17.1, 17.5).

    A request is sent with a module-minted id; a transient failure is retried with
    the same op/id/body/payload and a fresh seq/ts across a transparent reconnect and
    resume. Retryable err codes back off (full jitter, base 1 000, cap 30 000) up to
    MaxRetries; unknown_outcome / id_too_old / id_conflict are surfaced, never
    retried. A host goodbye is drained per 17.5 before acting on its reason.
#>

function Get-WrapBackoffMs {
    <# Full-jitter exponential backoff: random(0, min(cap, base * 2^attempt)). #>
    param([int]$Attempt, [int]$BaseMs = 1000, [int]$CapMs = 30000)
    if ($Attempt -lt 0) { $Attempt = 0 }
    $exp = [math]::Min($CapMs, $BaseMs * [math]::Pow(2, [math]::Min($Attempt, 20)))
    return [int](Get-Random -Minimum 0 -Maximum ([int]$exp + 1))
}

function Open-WrapConnection {
    <# Establish transport, run hello, build the shared conn, start the reader. #>
    param(
        [Parameter(Mandatory)][hashtable]$Session,
        [string]$ResumeSid,
        [object[]]$ResumeStreams
    )
    Connect-WrapTransport -Session $Session
    $hello = Invoke-WrapHello -Session $Session -ResumeSid $ResumeSid -ResumeStreams $ResumeStreams
    Build-WrapConn -Session $Session
    Start-WrapReader -Session $Session
    $Session.State = 'alive'
    $Session.LastResumed = [bool]$hello.Resumed
    return $hello
}

function Resume-WrapConnection {
    <# Reconnect (17.5 steps 1-3) and resume the session with the current cursors. #>
    param([Parameter(Mandatory)][hashtable]$Session)
    Stop-WrapReader -Session $Session
    Close-WrapSockets -Session $Session
    $streams = @()
    foreach ($jobId in @($Session.Cursors.Keys)) {
        $c = $Session.Cursors[$jobId]
        $streams += [ordered]@{ job_id = $jobId; stdout_seq = [int64]$c.stdout_seq; stderr_seq = [int64]$c.stderr_seq }
    }
    $hello = Open-WrapConnection -Session $Session -ResumeSid $Session.Sid -ResumeStreams $streams
    return $hello.Resumed
}

function Add-WrapPendingEvent {
    <#
        Keeps an output or exit event of another job the session awaits that arrives while this
        call is waiting (after a resume the host replays every resumed job at once, 11.3): in
        order, without advancing the cursor, for that job's next stream_output or execute retry.
        Returns $false for any other frame, which the caller ignores.
    #>
    param([Parameter(Mandatory)][hashtable]$Session, [Parameter(Mandatory)]$Frame)
    $e = $Frame.Env
    if ((Get-WrapString -Object $e -Name 'kind') -ne 'evt') { return $false }
    $evt = Get-WrapString -Object $e -Name 'evt'
    if ($evt -ne 'output' -and $evt -ne 'exit') { return $false }
    $jobId = Get-WrapString -Object $e -Name 'id'
    if (-not $jobId -or -not $Session.Cursors.ContainsKey($jobId)) { return $false }
    if (-not $Session.Pending.ContainsKey($jobId)) {
        $Session.Pending[$jobId] = @{ Frames = New-Object System.Collections.Generic.List[object]; stdout = [int64]0; stderr = [int64]0 }
    }
    $p = $Session.Pending[$jobId]
    if ($evt -eq 'output') {
        # A second replay of what is already kept (another resume) is not kept twice.
        $b = Get-WrapField -Object $e -Name 'body'
        $channel = Get-WrapString -Object $b -Name 'channel'
        $seq = Get-WrapInt64 -Object $b -Name 'seq'
        if ($p.ContainsKey($channel)) {
            if ($seq -le [int64]$p[$channel]) { return $true }
            $p[$channel] = $seq
        }
    }
    $p.Frames.Add($Frame)
    return $true
}

function Invoke-WrapPendingEvents {
    <#
        Delivers the events kept for job $EventId to $OnEvt, in order, before its request is
        sent, so the request asks only for what follows. Returns $true when one was terminal.
    #>
    param(
        [Parameter(Mandatory)][hashtable]$Session,
        [Parameter(Mandatory)][string]$EventId,
        [Parameter(Mandatory)][scriptblock]$OnEvt,
        [hashtable]$State
    )
    if (-not $Session.Pending.ContainsKey($EventId)) { return $false }
    $frames = $Session.Pending[$EventId].Frames
    [void]$Session.Pending.Remove($EventId)
    foreach ($f in $frames) {
        if (& $OnEvt $f $State) { return $true }
    }
    return $false
}

function Invoke-WrapGoodbyeDrain {
    <#
        Drain a host goodbye (17.5): stop sending, keep reading until close_notify /
        EOF or grace_ms + 5 000, dispatching the responses and exit events that still
        arrive to the active collector, then close_notify and act on the reason.
    #>
    param(
        [Parameter(Mandatory)][hashtable]$Session,
        [Parameter(Mandatory)]$Env,
        [Parameter(Mandatory)][string]$RequestId,
        [string]$EventId,
        [scriptblock]$OnRes,
        [scriptblock]$OnEvt,
        [hashtable]$State
    )
    if (-not $EventId) { $EventId = $RequestId }
    $body = Get-WrapField -Object $Env -Name 'body'
    $reason = Get-WrapString -Object $body -Name 'reason'
    $graceMs = [int](Get-WrapInt64 -Object $body -Name 'grace_ms')
    $deadline = [DateTime]::UtcNow.AddMilliseconds([double]($graceMs + 5000))
    $terminal = $false
    $pendingErr = $null
    while ([DateTime]::UtcNow -lt $deadline) {
        $r = Receive-WrapFrame -Session $Session
        if ($r.Dead) { break }                       # close_notify / EOF
        $frame = $r.Frame; $e = $frame.Env
        $kind = Get-WrapString -Object $e -Name 'kind'
        $evt = Get-WrapString -Object $e -Name 'evt'
        $fid = Get-WrapString -Object $e -Name 'id'
        if ($kind -eq 'evt' -and $evt -eq 'goodbye') { continue }
        if ($kind -eq 'req') { continue }
        if ($fid -ne $(if ($kind -eq 'evt') { $EventId } else { $RequestId })) {
            $null = Add-WrapPendingEvent -Session $Session -Frame $frame
            continue
        }
        if ($kind -eq 'res') {
            $ok = Get-WrapBool -Object $e -Name 'ok' $false
            if ($ok) { if ($OnRes -and (& $OnRes $e $State)) { $terminal = $true } }
            else { $pendingErr = Get-WrapField -Object $e -Name 'err' }
        } elseif ($kind -eq 'evt') {
            if ($OnEvt -and (& $OnEvt $frame $State)) { $terminal = $true }
        }
    }
    Invoke-WrapShutdown -Session $Session
    Stop-WrapReader -Session $Session
    Close-WrapSockets -Session $Session
    $Session.State = 'dead'

    switch ($reason) {
        'idle' { return @{ Action = 'resume' } }
        'service_stop' {
            if ($terminal) { return @{ Action = 'done' } }
            return @{ Action = 'resume' }
        }
        'superseded' {
            if ($Session.SelfReplaced) { return @{ Action = 'resume' } }
            $Session.State = 'unusable'; $Session.ClosedReason = 'superseded'
            return @{ Action = 'throw'; Exception = [WrapClient.WrapTakeoverException]::new('wrap: the session was superseded by another holder of the credential', 'superseded') }
        }
        default {
            # policy, revoked, limit: end the session.
            $Session.State = 'unusable'; $Session.ClosedReason = $reason
            if ($pendingErr) { return @{ Action = 'throw'; Exception = (New-WrapErrorException -Err $pendingErr) } }
            return @{ Action = 'throw'; Exception = [WrapClient.WrapSessionClosedException]::new("wrap: the host closed the session (reason=$reason)", $reason) }
        }
    }
}

function Receive-WrapForExchange {
    <#
        The receive loop for one request. Returns an action hashtable: 'done'
        (collector signalled terminal), 'retry' (retryable err), 'dead' (connection
        lost), 'resume' (goodbye wants a transparent reconnect) or 'throw'.
    #>
    param(
        [Parameter(Mandatory)][hashtable]$Session,
        [Parameter(Mandatory)][string]$RequestId,
        [string]$EventId,
        [scriptblock]$OnRes,
        [scriptblock]$OnEvt,
        [hashtable]$State,
        [int]$Attempt
    )
    if (-not $EventId) { $EventId = $RequestId }
    while ($true) {
        $r = Receive-WrapFrame -Session $Session
        if ($r.Dead) {
            return @{ Action = 'dead'; Exception = [WrapClient.WrapRetryableException]::new("wrap: connection lost ($($r.Error)); retries exhausted", 'connection_lost') }
        }
        $frame = $r.Frame; $e = $frame.Env
        $kind = Get-WrapString -Object $e -Name 'kind'
        $evt = Get-WrapString -Object $e -Name 'evt'
        $fid = Get-WrapString -Object $e -Name 'id'
        if ($kind -eq 'evt' -and $evt -eq 'goodbye') {
            return (Invoke-WrapGoodbyeDrain -Session $Session -Env $e -RequestId $RequestId -EventId $EventId -OnRes $OnRes -OnEvt $OnEvt -State $State)
        }
        if ($kind -eq 'req') { continue }               # reader answers heartbeats; ignore other host reqs
        # A response answers this request; an event belongs to the job it names, which is this
        # request for execute and the re-attached job for stream_output (9.3). Another awaited
        # job's events are kept for its own next call.
        if ($fid -ne $(if ($kind -eq 'evt') { $EventId } else { $RequestId })) {
            $null = Add-WrapPendingEvent -Session $Session -Frame $frame
            continue
        }
        if ($kind -eq 'res') {
            $ok = Get-WrapBool -Object $e -Name 'ok' $false
            if (-not $ok) {
                $err = Get-WrapField -Object $e -Name 'err'
                $code = Get-WrapString -Object $err -Name 'code'
                if ((Get-WrapRetryableCode -Code $code) -and $Attempt -lt $Session.MaxRetries) {
                    return @{ Action = 'retry' }
                }
                return @{ Action = 'throw'; Exception = (New-WrapErrorException -Err $err) }
            }
            if (& $OnRes $e $State) { return @{ Action = 'done' } }
            continue
        }
        if ($kind -eq 'evt') {
            if (& $OnEvt $frame $State) { return @{ Action = 'done' } }
            continue
        }
    }
}

function Invoke-WrapExchange {
    <#
        Send a request and collect its reply, retrying/reconnecting per 17.5. $OnRes
        receives the success res envelope and $State and returns $true when the
        exchange is terminal; $OnEvt receives each event frame (@{Env;Pay}) and $State.
        $OnSend runs with $State before every (re)send, so a collector can reset what a
        retried request will deliver again (a re-read). Returns $State.
    #>
    param(
        [Parameter(Mandatory)][hashtable]$Session,
        [Parameter(Mandatory)][string]$Op,
        $Body,
        [byte[]]$Payload,
        [string]$RequestId,
        [string]$EventId,
        [scriptblock]$OnRes,
        [scriptblock]$OnEvt,
        [scriptblock]$OnSend,
        [hashtable]$State
    )
    if ($Session.State -eq 'unusable') {
        throw [WrapClient.WrapSessionClosedException]::new('wrap: the session is unusable; reconnect with Connect-WrapSession', [string]$Session.ClosedReason)
    }
    if ($Session.State -eq 'closed') {
        throw [WrapClient.WrapProtocolException]::new('wrap: the session is closed', 'cancelled')
    }
    if (-not $RequestId) { $RequestId = New-WrapRequestId -Rng $Session.Rng }
    if (-not $EventId) { $EventId = $RequestId }
    if ($null -eq $Payload) { $Payload = [byte[]]@() }
    if ($null -eq $State) { $State = @{} }
    if (-not $OnRes) { $OnRes = { param($e, $s) $true } }
    if (-not $OnEvt) { $OnEvt = { param($f, $s) $false } }

    $Session.InFlight[$RequestId] = @{ Op = $Op; Body = $Body; Payload = $Payload }
    $attempt = 0
    try {
        while ($true) {
            if ($Session.State -ne 'alive') {
                $reconnected = $false
                while (-not $reconnected) {
                    try { $null = Resume-WrapConnection -Session $Session; $reconnected = $true }
                    catch {
                        $attempt++
                        if ($attempt -gt $Session.MaxRetries) { throw }
                        Start-Sleep -Milliseconds (Get-WrapBackoffMs -Attempt $attempt)
                    }
                }
            }
            try { $Session.Conn.InflightIds = @($RequestId) } catch { }
            # Events of this job kept by earlier calls go first; $OnSend then reads the cursors.
            if (Invoke-WrapPendingEvents -Session $Session -EventId $EventId -OnEvt $OnEvt -State $State) { return $State }
            if ($OnSend) { & $OnSend $State }
            $env = New-WrapReqEnvelope -Id $RequestId -Op $Op -Sid $Session.Sid -Body $Body -PayLen $Payload.Length
            try {
                Send-WrapFrameLocked -Stream $Session.Ssl -Lock $Session.Lock -SeqHolder $Session.SeqHolder -Envelope $env -Payload $Payload
            } catch {
                $Session.State = 'dead'; $attempt++
                if ($attempt -gt $Session.MaxRetries) { throw }
                continue
            }
            $signal = Receive-WrapForExchange -Session $Session -RequestId $RequestId -EventId $EventId -OnRes $OnRes -OnEvt $OnEvt -State $State -Attempt $attempt
            switch ($signal.Action) {
                'done' { return $State }
                'retry' {
                    Start-Sleep -Milliseconds (Get-WrapBackoffMs -Attempt $attempt)
                    $attempt++
                    continue
                }
                'dead' {
                    $Session.State = 'dead'; $attempt++
                    if ($attempt -gt $Session.MaxRetries) { throw $signal.Exception }
                    continue
                }
                'resume' { $Session.State = 'dead'; continue }
                'throw' { throw $signal.Exception }
            }
        }
    } finally {
        [void]$Session.InFlight.Remove($RequestId)
        try { $Session.Conn.InflightIds = @() } catch { }
    }
}
