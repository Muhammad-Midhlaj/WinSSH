function Send-RemoteFile {
    <#
    .SYNOPSIS
        Writes a local file to the host (PROTOCOL.md 9.6, 17.7).

    .DESCRIPTION
        One transfer (write_id) of 1 048 576-byte chunks; the final chunk carries the SHA-256 of
        the whole file, and the host commits the file atomically only when it matches. -Mode
        CreateNew (default) fails if the destination exists; Overwrite replaces it; Append adds
        to it. Each chunk is retried safely across reconnects; if the host lost the transfer
        (a reconnect that could not resume the session), it is restarted from the beginning with
        a new write_id.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Path,
        [Parameter(Mandatory, Position = 1)][string]$Destination,
        [ValidateSet('CreateNew', 'Overwrite', 'Append')][string]$Mode = 'CreateNew',
        $Session
    )
    $s = Resolve-WrapSession -Session $Session
    $local = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
    $wireMode = @{ CreateNew = 'create_new'; Overwrite = 'overwrite'; Append = 'append' }[$Mode]
    $chunkSize = 1048576
    $restarts = 0
    while ($true) {
        $writeId = New-WrapRequestId -Rng $s.Rng
        $fs = [System.IO.File]::Open($local, 'Open', 'Read', 'Read')
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $total = [int64]$fs.Length
            $offset = [int64]0
            $restart = $false
            do {
                $n = [int][math]::Min([int64]$chunkSize, $total - $offset)
                $buf = New-Object byte[] $n
                $read = 0
                while ($read -lt $n) {
                    $r = $fs.Read($buf, $read, $n - $read)
                    if ($r -le 0) { throw "wrap: $local changed while it was being sent" }
                    $read += $r
                }
                $final = ($offset + $n) -ge $total
                $body = [ordered]@{
                    path       = $Destination
                    mode       = $wireMode
                    write_id   = $writeId
                    offset     = $offset
                    final      = $final
                    total_size = $total
                }
                if ($final) {
                    $null = $sha.TransformFinalBlock($buf, 0, $n)
                    $body['sha256'] = (-join ($sha.Hash | ForEach-Object { $_.ToString('x2') }))
                } else {
                    $null = $sha.TransformBlock($buf, 0, $n, $null, 0)
                }
                try {
                    $st = Invoke-WrapExchange -Session $s -Op 'write_file' -Body $body -Payload $buf `
                        -OnRes { param($e, $st) $st.Body = Get-WrapField -Object $e -Name 'body'; $true } -State @{}
                } catch [WrapClient.WrapNotFoundException] {
                    # 9.6: after a non-resumed reconnect the transfer is gone; start it again.
                    if ($offset -gt 0 -and $restarts -lt 2) { $restart = $true; break }
                    throw
                }
                $offset += $n
            } while (-not $final)
        } finally {
            $fs.Dispose()
            $sha.Dispose()
        }
        if (-not $restart) { break }
        $restarts++
        Write-Verbose "wrap: the host lost transfer $writeId; restarting from offset 0"
    }
    $b = $st.Body
    return [pscustomobject]@{
        PSTypeName   = 'WrapClient.WriteFileResult'
        Path         = Get-WrapString -Object $b -Name 'path'
        Committed    = Get-WrapBool -Object $b -Name 'committed'
        BytesWritten = Get-WrapInt64 -Object $b -Name 'committed_offset'
        Sha256       = Get-WrapString -Object $b -Name 'sha256'
        WriteId      = $writeId
    }
}
