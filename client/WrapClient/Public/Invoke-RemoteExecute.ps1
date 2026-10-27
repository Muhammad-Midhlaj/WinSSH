function Invoke-RemoteExecute {
    <#
    .SYNOPSIS
        Runs a program on the host and returns its exit code and output (PROTOCOL.md 9.2, 17.7).

    .DESCRIPTION
        -Program/-ArgumentList runs an allowlisted program as given. -Shell cmd|powershell|pwsh
        -Command runs a command line through that shell with UTF-8 output (17.7); the shell must
        be in the policy's exec_allowlist by full path.

        The call is retried safely: a lost connection is resumed and the same request id is sent
        again, which re-attaches to the running job or returns its stored result; nothing runs
        twice. A Reason of session_closed, service_stop or unknown means the job's side effects
        are indeterminate; the module never reissues such a command on its own.

        Without -Stream the output is buffered and returned in StdOut/StdErr. With -Stream the
        scriptblock receives each chunk ($_ / $args[0]: JobId, Channel, Seq, Text, Bytes) as it
        arrives, and the terminal object is still returned; what the scriptblock outputs is
        written to the host. -NoWait returns as soon as the job has started
        (implied by -StdinStream); collect it later with Wait-RemoteJob.

    .EXAMPLE
        Invoke-RemoteExecute -Shell cmd -Command 'dir C:\ci'

    .EXAMPLE
        Invoke-RemoteExecute -Program C:\Windows\System32\cmd.exe -ArgumentList '/c', 'ver'
    #>
    [CmdletBinding(DefaultParameterSetName = 'Program')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Program', Position = 0)][string]$Program,
        [Parameter(ParameterSetName = 'Program', Position = 1)][Alias('Args')][string[]]$ArgumentList = @(),
        [Parameter(ParameterSetName = 'Program')][string]$RawCommandLine,
        [Parameter(Mandatory, ParameterSetName = 'Shell')][ValidateSet('cmd', 'powershell', 'pwsh')][string]$Shell,
        [Parameter(Mandatory, ParameterSetName = 'Shell', Position = 0)][string]$Command,
        [scriptblock]$Stream,
        [int]$TimeoutSec = 0,
        [string]$RunAs,
        [switch]$Elevated,
        [string]$WorkingDirectory,
        [hashtable]$Env,
        $Stdin,
        [switch]$StdinStream,
        [int]$CodePage = 0,
        [int64]$MaxOutputBytes = 0,
        [string]$Label,
        [switch]$NoWait,
        $Session
    )
    $s = Resolve-WrapSession -Session $Session
    if ($s.State -eq 'new') { throw 'wrap: the session is not connected' }
    if ($Stdin -and $StdinStream) { throw 'wrap: -Stdin and -StdinStream are exclusive' }
    if ($StdinStream) { $NoWait = [switch]$true }

    # The wire body of 17.7: identical bytes for identical calls.
    if ($PSCmdlet.ParameterSetName -eq 'Shell') {
        $cp = 65001
        $prelude = '$u=New-Object System.Text.UTF8Encoding $false;[Console]::OutputEncoding=$u;$OutputEncoding=$u;'
        switch ($Shell) {
            'cmd' {
                $program = 'cmd.exe'
                $argv = [string[]]@()
                # cmd.exe fixes a line's output code page before running it, so the command runs in
                # a second cmd.exe started after chcp (17.7), escaped so that the first cmd.exe
                # hands it over unchanged.
                $raw = "/d /s /c `"chcp 65001>nul && cmd.exe /d /s /c `"$(ConvertTo-WrapCmdOuterEscaped $Command)`"`""
            }
            default {
                $program = "$Shell.exe"
                $argv = [string[]]@('-NoProfile', '-NonInteractive', '-Command', ($prelude + $Command))
                $raw = $null
            }
        }
    } else {
        $program = $Program
        $argv = [string[]]@($ArgumentList)
        $raw = $(if ($RawCommandLine) { $RawCommandLine } else { $null })
        $cp = $(if ($CodePage -gt 0) { $CodePage } else { $s.HostCodepage })
    }

    $envMap = [ordered]@{}
    if ($Env) { foreach ($k in ($Env.Keys | Sort-Object)) { $envMap[[string]$k] = [string]$Env[$k] } }

    $payload = [byte[]]@()
    $stdinMode = 'none'
    if ($null -ne $Stdin) {
        $stdinMode = 'inline'
        if ($Stdin -is [byte[]]) { $payload = $Stdin }
        else { $payload = (Get-WrapEncoding -Codepage $cp).GetBytes([string]$Stdin) }
    } elseif ($StdinStream) {
        $stdinMode = 'stream'
    }

    $body = [ordered]@{
        program     = $program
        args        = $argv
        raw_cmdline = $raw
        cwd         = $(if ($WorkingDirectory) { $WorkingDirectory } else { $null })
        env         = $envMap
        stdin       = $stdinMode
    }
    if ($TimeoutSec -gt 0) { $body['timeout_ms'] = [int64]$TimeoutSec * 1000 }
    if ($RunAs) { $body['run_as'] = $RunAs }
    $body['elevated'] = [bool]$Elevated
    $body['codepage'] = [int64]$cp
    if ($MaxOutputBytes -gt 0) { $body['max_output_bytes'] = $MaxOutputBytes }
    $body['label'] = $(if ($PSBoundParameters.ContainsKey('Label')) { $Label } else { [string]$s.Label })

    $jobId = New-WrapRequestId -Rng $s.Rng
    $s.Jobs[$jobId] = @{ Codepage = $cp }
    $st = New-WrapJobCollector -Session $s -JobId $jobId -Codepage $cp -Stream $Stream -NoWait:$NoWait
    $null = Invoke-WrapExchange -Session $s -Op 'execute' -Body $body -Payload $payload -RequestId $jobId `
        -OnRes $script:WrapExecuteOnRes -OnEvt $script:WrapJobOnEvt -State $st

    if ($NoWait) {
        # Stop live delivery on this connection: nobody drains it while the caller is away.
        # Wait-RemoteJob re-attaches from the cursors (9.3).
        $detach = [ordered]@{ job_id = $jobId; stdout_seq = [int64]0; stderr_seq = [int64]0; detach = $true }
        $null = Invoke-WrapExchange -Session $s -Op 'stream_output' -Body $detach
        return [pscustomobject]@{
            PSTypeName = 'WrapClient.RemoteJob'
            JobId      = $jobId
            Pid        = $st.Pid
            CodePage   = $cp
            Stdin      = $stdinMode
        }
    }
    return (Complete-WrapJob -State $st)
}
