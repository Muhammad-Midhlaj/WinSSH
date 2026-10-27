function Send-RemoteInput {
    <#
    .SYNOPSIS
        Writes to the stdin of a job started with -StdinStream (PROTOCOL.md 9.4, 17.7).

    .DESCRIPTION
        -Text is encoded with the job's declared code page; -NewLine appends CRLF. Text longer
        than 1 048 576 encoded bytes is sent as consecutive writes, each awaited before the next.
        -Close closes the job's stdin (with or without data). Each write is retried safely: the
        host stores its response, so a resent write is never applied twice.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Text')]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)][string]$JobId,
        [Parameter(ParameterSetName = 'Text', Position = 0)][string]$Text,
        [Parameter(ParameterSetName = 'Bytes')][byte[]]$Bytes,
        [Parameter(ParameterSetName = 'Text')][switch]$NewLine,
        [switch]$Close,
        $Session
    )
    $s = Resolve-WrapSession -Session $Session
    if ($PSCmdlet.ParameterSetName -eq 'Text') {
        $cp = $(if ($s.Jobs.ContainsKey($JobId)) { [int]$s.Jobs[$JobId].Codepage } else { [int]$s.HostCodepage })
        $t = [string]$Text
        if ($NewLine) { $t += "`r`n" }
        $data = (Get-WrapEncoding -Codepage $cp).GetBytes($t)
    } else {
        $data = $(if ($Bytes) { $Bytes } else { [byte[]]@() })
    }
    $max = 1048576
    $written = [int64]0
    $closed = $false
    $off = 0
    do {
        $n = [math]::Min($max, $data.Length - $off)
        $chunk = New-Object byte[] $n
        if ($n -gt 0) { [Array]::Copy($data, $off, $chunk, 0, $n) }
        $off += $n
        $last = $off -ge $data.Length
        $body = [ordered]@{ job_id = $JobId; close = [bool]($Close -and $last) }
        $st = Invoke-WrapExchange -Session $s -Op 'write_stdin' -Body $body -Payload $chunk `
            -OnRes { param($e, $st) $st.Body = Get-WrapField -Object $e -Name 'body'; $true } -State @{}
        $written += [int64](Get-WrapInt64 -Object $st.Body -Name 'bytes_written')
        $closed = Get-WrapBool -Object $st.Body -Name 'closed'
    } while (-not $last)
    return [pscustomobject]@{
        PSTypeName   = 'WrapClient.WriteResult'
        JobId        = $JobId
        BytesWritten = $written
        Closed       = $closed
    }
}
