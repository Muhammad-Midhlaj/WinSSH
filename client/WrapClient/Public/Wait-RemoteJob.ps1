function Wait-RemoteJob {
    <#
    .SYNOPSIS
        Waits for a job started with Invoke-RemoteExecute -NoWait and returns its result (9.3).

    .DESCRIPTION
        Re-attaches to the job's output with stream_output from the cursors the session holds,
        collects what the host still retains and the live output, and returns the same object
        Invoke-RemoteExecute returns once the job exits. Gap is $true when part of the output
        overran the host's ring buffer (11.4). A job the host no longer knows returns Reason
        'unknown'.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][string]$JobId,
        [scriptblock]$Stream,
        $Session
    )
    process {
        $s = Resolve-WrapSession -Session $Session
        $cp = $(if ($s.Jobs.ContainsKey($JobId)) { [int]$s.Jobs[$JobId].Codepage } else { [int]$s.HostCodepage })
        $st = New-WrapJobCollector -Session $s -JobId $JobId -Codepage $cp -Stream $Stream
        # Each (re)send re-attaches from the current cursors.
        $body = [ordered]@{ job_id = $JobId; stdout_seq = [int64]0; stderr_seq = [int64]0; detach = $false }
        $onSend = {
            param($state)
            $c = $state.Session.Cursors[$state.JobId]
            $body['stdout_seq'] = [int64]$c.stdout_seq
            $body['stderr_seq'] = [int64]$c.stderr_seq
        }.GetNewClosure()
        $null = Invoke-WrapExchange -Session $s -Op 'stream_output' -Body $body -EventId $JobId `
            -OnRes $script:WrapStreamOnRes -OnEvt $script:WrapJobOnEvt -OnSend $onSend -State $st
        Complete-WrapJob -State $st
    }
}
