function Stop-RemoteProcess {
    <#
    .SYNOPSIS
        Kills a process or a whole job on the host (PROTOCOL.md 9.8, 17.7).

    .DESCRIPTION
        -Id first looks the process up (list_processes) to get its start time and sends that as
        a guard, so a recycled pid is never killed by mistake. -JobId kills a job started by
        this session. -Tree (default) also kills the process's descendants. Killing outside the
        session needs the policy's kill_outside_session and -Scope All.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Job', SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Pid', Position = 0)][Alias('Pid')][int64]$Id,
        [Parameter(Mandatory, ParameterSetName = 'Job', ValueFromPipelineByPropertyName)][string]$JobId,
        [Parameter(ParameterSetName = 'Pid')][ValidateSet('Session', 'All')][string]$Scope = 'Session',
        [bool]$Tree = $true,
        $Session
    )
    process {
        $s = Resolve-WrapSession -Session $Session
        if ($PSCmdlet.ParameterSetName -eq 'Pid') {
            $p = @(Get-RemoteProcess -Session $s -Scope $Scope -Id $Id)
            if ($p.Count -eq 0) {
                throw [WrapClient.WrapNotFoundException]::new("wrap: process $Id was not found in scope $Scope", 'not_found')
            }
            $body = [ordered]@{ pid = $Id; job_id = $null; start_ft = $p[0].StartFt; tree = $Tree }
            $what = "process $Id ($($p[0].Name))"
        } else {
            $body = [ordered]@{ pid = $null; job_id = $JobId; start_ft = $null; tree = $Tree }
            $what = "job $JobId"
        }
        if (-not $PSCmdlet.ShouldProcess($what, 'Stop')) { return }
        $st = Invoke-WrapExchange -Session $s -Op 'kill_process' -Body $body `
            -OnRes { param($e, $st) $st.Body = Get-WrapField -Object $e -Name 'body'; $true } -State @{}
        $b = $st.Body
        [pscustomobject]@{
            PSTypeName    = 'WrapClient.KillResult'
            Killed        = @(Get-WrapField -Object $b -Name 'killed' | ForEach-Object { [int64]$_ })
            AlreadyExited = Get-WrapBool -Object $b -Name 'already_exited'
            NotFound      = Get-WrapBool -Object $b -Name 'not_found'
        }
    }
}
