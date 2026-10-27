function Get-RemoteProcess {
    <#
    .SYNOPSIS
        Lists processes on the host (PROTOCOL.md 9.7).

    .DESCRIPTION
        By default only the processes of this session (its Job Objects) are listed:
        -Scope Session. -Scope All lists every process, which the policy must allow
        (process_scope_all). -Name filters by image name, -Id by process id. -IncludeCommandLine
        asks for command lines (policy cmdline_in_list). Pages are fetched until the host
        reports no more.
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('Session', 'All')][string]$Scope = 'Session',
        [string]$Name,
        [Alias('Pid')][int64]$Id = 0,
        [switch]$IncludeCommandLine,
        $Session
    )
    $s = Resolve-WrapSession -Session $Session
    $after = $null
    do {
        $body = [ordered]@{
            scope           = $Scope.ToLowerInvariant()
            name            = $(if ($Name) { $Name } else { $null })
            pid             = $(if ($Id -gt 0) { $Id } else { $null })
            include_cmdline = [bool]$IncludeCommandLine
            after_pid       = $after
        }
        $st = Invoke-WrapExchange -Session $s -Op 'list_processes' -Body $body `
            -OnRes { param($e, $st) $st.Body = Get-WrapField -Object $e -Name 'body'; $true } -State @{}
        foreach ($p in @(Get-WrapField -Object $st.Body -Name 'processes')) {
            if ($null -eq $p) { continue }
            [pscustomobject]@{
                PSTypeName      = 'WrapClient.RemoteProcess'
                Id              = Get-WrapInt64 -Object $p -Name 'pid'
                ParentId        = Get-WrapInt64 -Object $p -Name 'ppid'
                Name            = Get-WrapString -Object $p -Name 'name'
                Path            = Get-WrapString -Object $p -Name 'exe'
                User            = Get-WrapString -Object $p -Name 'user'
                StartFt         = Get-WrapUInt64 -Object $p -Name 'start_ft'
                CpuMs           = Get-WrapInt64 -Object $p -Name 'cpu_ms'
                WorkingSetBytes = Get-WrapInt64 -Object $p -Name 'working_set_bytes'
                InSession       = Get-WrapBool -Object $p -Name 'in_session'
                JobId           = Get-WrapString -Object $p -Name 'job_id'
                CommandLine     = Get-WrapString -Object $p -Name 'cmdline'
            }
        }
        $after = Get-WrapInt64 -Object $st.Body -Name 'next_pid'
    } while ($null -ne $after)
}
