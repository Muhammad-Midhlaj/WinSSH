<#
    Output collection for execute and stream_output (PROTOCOL.md 9.2, 9.3, 11.3, 17.1 rule 4).

    One collector state per call. Output chunks at or before the job's cursor are dropped (a
    replay after resume, or a retried execute); the rest go to a per-channel buffer and, with
    -Stream, to the caller's scriptblock, which runs here in the caller's runspace (17.8). The
    exchange is terminal on the job's exit event.
#>

function New-WrapJobCollector {
    <# The collector state for job $JobId. $Codepage is the declared code page (decoding). #>
    param(
        [Parameter(Mandatory)][hashtable]$Session,
        [Parameter(Mandatory)][string]$JobId,
        [int]$Codepage,
        [scriptblock]$Stream,
        [switch]$NoWait
    )
    if (-not $Session.Cursors.ContainsKey($JobId)) {
        $Session.Cursors[$JobId] = @{ stdout_seq = [int64]0; stderr_seq = [int64]0 }
    }
    $enc = Get-WrapEncoding -Codepage $Codepage
    return @{
        Session  = $Session
        JobId    = $JobId
        Codepage = $Codepage
        Stream   = $Stream
        NoWait   = [bool]$NoWait
        Out      = New-Object System.IO.MemoryStream
        Err      = New-Object System.IO.MemoryStream
        Decoders = @{ stdout = $enc.GetDecoder(); stderr = $enc.GetDecoder() }
        Pid      = $null
        Exit     = $null
        Gap      = $false
        Unknown  = $false
    }
}

# $OnRes for execute: record the pid; the call is terminal here only for -NoWait.
$script:WrapExecuteOnRes = {
    param($e, $st)
    $b = Get-WrapField -Object $e -Name 'body'
    $st.Pid = Get-WrapInt64 -Object $b -Name 'pid'
    return $st.NoWait
}

# $OnRes for stream_output: note a gap; an unknown job has no events to wait for.
$script:WrapStreamOnRes = {
    param($e, $st)
    $b = Get-WrapField -Object $e -Name 'body'
    if (Get-WrapBool -Object $b -Name 'gap') { $st.Gap = $true }
    if ((Get-WrapString -Object $b -Name 'state') -eq 'unknown') {
        $st.Unknown = $true
        return $true
    }
    return $false
}

# $OnEvt for both: output chunks and the exit event of the collector's job.
$script:WrapJobOnEvt = {
    param($frame, $st)
    $e = $frame.Env
    $evt = Get-WrapString -Object $e -Name 'evt'
    $b = Get-WrapField -Object $e -Name 'body'
    if ($evt -eq 'output') {
        $channel = Get-WrapString -Object $b -Name 'channel'
        $seq = Get-WrapInt64 -Object $b -Name 'seq'
        if (-not (Set-WrapCursor -Session $st.Session -JobId $st.JobId -Channel $channel -Seq $seq)) { return $false }
        [byte[]]$bytes = $frame.Pay
        $buf = if ($channel -eq 'stderr') { $st.Err } else { $st.Out }
        $buf.Write($bytes, 0, $bytes.Length)
        if ($st.Stream) {
            $dec = $st.Decoders[$channel]
            $chars = New-Object char[] ($dec.GetCharCount($bytes, 0, $bytes.Length))
            $n = $dec.GetChars($bytes, 0, $bytes.Length, $chars, 0)
            $chunk = [pscustomobject]@{
                PSTypeName = 'WrapClient.OutputChunk'
                JobId      = $st.JobId
                Channel    = $channel
                Seq        = $seq
                Text       = New-Object string ($chars, 0, $n)
                Bytes      = $bytes
            }
            # $_ and $args[0] are the chunk. Whatever the scriptblock outputs goes to the host:
            # this runs inside the exchange, whose return value must stay the terminal flag.
            $vars = New-Object 'System.Collections.Generic.List[psvariable]'
            $vars.Add((New-Object psvariable '_', $chunk))
            $out = $st.Stream.InvokeWithContext($null, $vars, @($chunk))
            if ($out -and $out.Count -gt 0) { $out | Out-Default }
        }
        return $false
    }
    if ($evt -eq 'exit') {
        $st.Exit = $b
        return $true
    }
    return $false
}

function Complete-WrapJob {
    <# The result object of a finished job (17.6), and the end of its cursor tracking. #>
    param([Parameter(Mandatory)][hashtable]$State)
    $s = $State.Session
    [void]$s.Cursors.Remove($State.JobId)
    [void]$s.Jobs.Remove($State.JobId)
    [void]$s.Pending.Remove($State.JobId)
    $x = $State.Exit
    $enc = Get-WrapEncoding -Codepage $State.Codepage
    if ($State.Unknown -or $null -eq $x) {
        return [pscustomobject]@{
            PSTypeName = 'WrapClient.ExecuteResult'
            ExitCode   = $null
            StdOut     = $enc.GetString($State.Out.ToArray())
            StdErr     = $enc.GetString($State.Err.ToArray())
            Reason     = 'unknown'
            Truncated  = $true
            Gap        = $State.Gap
            DurationMs = $null
            JobId      = $State.JobId
            Pid        = $State.Pid
        }
    }
    return [pscustomobject]@{
        PSTypeName = 'WrapClient.ExecuteResult'
        ExitCode   = Get-WrapInt64 -Object $x -Name 'exit_code'
        StdOut     = $enc.GetString($State.Out.ToArray())
        StdErr     = $enc.GetString($State.Err.ToArray())
        Reason     = Get-WrapString -Object $x -Name 'reason'
        Truncated  = Get-WrapBool -Object $x -Name 'truncated'
        Gap        = $State.Gap
        DurationMs = Get-WrapInt64 -Object $x -Name 'duration_ms'
        JobId      = $State.JobId
        Pid        = $State.Pid
    }
}
