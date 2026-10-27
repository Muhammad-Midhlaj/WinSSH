function Get-RemoteFile {
    <#
    .SYNOPSIS
        Reads a file from the host (PROTOCOL.md 9.5, 17.7).

    .DESCRIPTION
        The host streams the file as chunk events and ends with done {bytes, sha256}. With
        -Destination the chunks are written to <Destination>.wrap-part, the SHA-256 and length
        are verified, and the part file is renamed onto -Destination (replacing it). -AsBytes
        returns a byte[] instead (files above 2 GiB are refused). A hash mismatch raises
        WrapProtocolException (Code hash_mismatch); a read error the host reports after some data
        raises the mapped exception with the delivered length in PartialLength. The partial file
        is deleted in both cases. A lost connection restarts the read from the beginning.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Destination')]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'Destination', Position = 1)][string]$Destination,
        [Parameter(Mandatory, ParameterSetName = 'Bytes')][switch]$AsBytes,
        [ValidateRange(1, 1048576)][int]$ChunkBytes = 262144,
        $Session
    )
    $s = Resolve-WrapSession -Session $Session
    $part = $null
    if (-not $AsBytes) {
        $Destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
        $part = "$Destination.wrap-part"
    }
    $st = @{
        Part = $part; Sink = $null; Sha = $null; Count = [int64]0; NextSeq = [int64]1
        Size = $null; Done = $null; Failure = $null
    }
    $onSend = {
        param($st)
        # (Re)start: a retried read_file delivers everything again.
        if ($st.Sink) { $st.Sink.Dispose() }
        $st.Sink = $(if ($st.Part) { [System.IO.File]::Open($st.Part, 'Create', 'Write', 'None') } else { New-Object System.IO.MemoryStream })
        if ($st.Sha) { $st.Sha.Dispose() }
        $st.Sha = [System.Security.Cryptography.SHA256]::Create()
        $st.Count = [int64]0; $st.NextSeq = [int64]1; $st.Done = $null; $st.Failure = $null
    }
    $onRes = {
        param($e, $st)
        $b = Get-WrapField -Object $e -Name 'body'
        $st.Size = Get-WrapInt64 -Object $b -Name 'length'
        if ($null -eq $st.Part -and $st.Size -gt [int]::MaxValue) {
            $st.Failure = [WrapClient.WrapProtocolException]::new("wrap: $($st.Size) bytes do not fit a byte[]; use -Destination", 'bad_request')
            return $true
        }
        return $false
    }
    $onEvt = {
        param($frame, $st)
        $e = $frame.Env
        $b = Get-WrapField -Object $e -Name 'body'
        switch (Get-WrapString -Object $e -Name 'evt') {
            'chunk' {
                $seq = Get-WrapInt64 -Object $b -Name 'seq'
                if ($seq -ne $st.NextSeq) {
                    $st.Failure = [WrapClient.WrapProtocolException]::new("wrap: chunk $seq arrived where $($st.NextSeq) was expected", 'out_of_order')
                    return $true
                }
                [byte[]]$bytes = $frame.Pay
                $st.Sink.Write($bytes, 0, $bytes.Length)
                $null = $st.Sha.TransformBlock($bytes, 0, $bytes.Length, $null, 0)
                $st.Count += $bytes.Length
                $st.NextSeq++
                return $false
            }
            'done' {
                $st.Done = $b
                return $true
            }
        }
        return $false
    }
    $body = [ordered]@{ path = $Path; offset = [int64]0; length = $null; chunk_bytes = [int64]$ChunkBytes }
    $ok = $false
    try {
        $null = Invoke-WrapExchange -Session $s -Op 'read_file' -Body $body -OnSend $onSend -OnRes $onRes -OnEvt $onEvt -State $st
        if ($st.Failure) { throw $st.Failure }
        $err = Get-WrapField -Object $st.Done -Name 'error'
        if ($err) {
            $ex = New-WrapErrorException -Err $err
            $ex.PartialLength = $st.Count
            throw $ex
        }
        $null = $st.Sha.TransformFinalBlock([byte[]]@(), 0, 0)
        $hex = (-join ($st.Sha.Hash | ForEach-Object { $_.ToString('x2') }))
        $want = Get-WrapString -Object $st.Done -Name 'sha256'
        $wantBytes = Get-WrapInt64 -Object $st.Done -Name 'bytes'
        if ($hex -ne $want -or $wantBytes -ne $st.Count) {
            throw [WrapClient.WrapProtocolException]::new("wrap: $Path arrived with sha256 $hex over $($st.Count) bytes; the host reported $want over $wantBytes", 'hash_mismatch')
        }
        $ok = $true
        if ($AsBytes) { return , $st.Sink.ToArray() }
        $st.Sink.Dispose()
        if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Force }
        [System.IO.File]::Move($part, $Destination)
        return (Get-Item -LiteralPath $Destination)
    } finally {
        if ($st.Sink) { $st.Sink.Dispose() }
        if ($st.Sha) { $st.Sha.Dispose() }
        if (-not $ok -and $part -and (Test-Path -LiteralPath $part)) { Remove-Item -LiteralPath $part -Force }
    }
}
