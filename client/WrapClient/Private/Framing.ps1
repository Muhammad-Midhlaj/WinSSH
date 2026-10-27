<#
    Transport framing (PROTOCOL.md 6.1-6.3, 17.3).

    Every WRAP message is one frame: a 12-byte header (magic WRP, version 1, two
    big-endian u32 lengths) followed by a UTF-8 JSON envelope and raw payload.
    These functions are self-contained (no module/script state) so the reader
    runspace of 17.8 can call them after importing the module.
#>

$script:WrapMagic = [byte[]]@(0x57, 0x52, 0x50)      # 'WRP'
$script:WrapFrameVersion = [byte]0x01
$script:WrapMaxHeader = 65536
$script:WrapMaxPayload = 1048576

function Write-WrapTrace {
    <# With $env:WRAP_TRACE set, one line per frame to stderr (never to the pipeline). #>
    param([string]$Direction, $Envelope, [int]$PayLen)
    if (-not $env:WRAP_TRACE) { return }
    $f = { param($n) $v = Get-WrapField -Object $Envelope -Name $n; if ($null -eq $v) { '-' } else { [string]$v } }
    [Console]::Error.WriteLine(('wrap {0} {1} {2}{3} id={4} seq={5} pay={6}' -f [DateTime]::UtcNow.ToString('HH:mm:ss.fff'),
        $Direction, (& $f 'kind'), $(if ((& $f 'evt') -ne '-') { "/$(& $f 'evt')" } else { " $(& $f 'op')" }), (& $f 'id'), (& $f 'seq'), $PayLen))
}

function Get-WrapUInt32BE {
    param([byte[]]$Bytes, [int]$Offset)
    return ([uint32]$Bytes[$Offset] -shl 24) -bor `
           ([uint32]$Bytes[$Offset + 1] -shl 16) -bor `
           ([uint32]$Bytes[$Offset + 2] -shl 8) -bor `
            [uint32]$Bytes[$Offset + 3]
}

function Set-WrapUInt32BE {
    param([byte[]]$Bytes, [int]$Offset, [uint32]$Value)
    $Bytes[$Offset]     = [byte](($Value -shr 24) -band 0xFF)
    $Bytes[$Offset + 1] = [byte](($Value -shr 16) -band 0xFF)
    $Bytes[$Offset + 2] = [byte](($Value -shr 8)  -band 0xFF)
    $Bytes[$Offset + 3] = [byte]( $Value          -band 0xFF)
}

function Read-WrapExact {
    param([System.IO.Stream]$Stream, [int]$Count)
    $buf = New-Object byte[] $Count
    $off = 0
    while ($off -lt $Count) {
        $r = $Stream.Read($buf, $off, $Count - $off)
        if ($r -le 0) { throw [System.IO.EndOfStreamException]::new('wrap: connection closed') }
        $off += $r
    }
    return , $buf
}

function Read-WrapFrame {
    <#
        Reads exactly one frame and returns @{ Env = <PSCustomObject envelope>; Pay = <byte[]> }.
        Verifies magic, version and the caps on every frame (17.1 rule 5); a
        violation is fatal to the connection.
    #>
    param([System.IO.Stream]$Stream)
    $h = Read-WrapExact -Stream $Stream -Count 12
    if ($h[0] -ne 0x57 -or $h[1] -ne 0x52 -or $h[2] -ne 0x50 -or $h[3] -ne 0x01) {
        throw 'wrap: bad frame magic/version'
    }
    $hdrLen = Get-WrapUInt32BE -Bytes $h -Offset 4
    $payLen = Get-WrapUInt32BE -Bytes $h -Offset 8
    if ($hdrLen -lt 1 -or $hdrLen -gt 65536 -or $payLen -gt 1048576) {
        throw 'wrap: frame caps exceeded'
    }
    $jsonBytes = Read-WrapExact -Stream $Stream -Count ([int]$hdrLen)
    $json = [System.Text.Encoding]::UTF8.GetString($jsonBytes)
    if ($payLen -gt 0) { $pay = Read-WrapExact -Stream $Stream -Count ([int]$payLen) }
    else { $pay = , ([byte[]]@()) }
    $env = ConvertFrom-WrapJson -Json $json
    Write-WrapTrace -Direction '<-' -Envelope $env -PayLen ([int]$payLen)
    return @{ Env = $env; Pay = $pay }
}

function Write-WrapFrameBytes {
    <#
        Serialises an envelope hashtable (its `pay` must already equal the payload
        length) and writes header + envelope + payload to the stream under the
        caller's lock, then flushes. Big-endian lengths (6.1).
    #>
    param(
        [System.IO.Stream]$Stream,
        [hashtable]$Envelope,
        [byte[]]$Payload
    )
    if ($null -eq $Payload) { $Payload = [byte[]]@() }
    $json = ConvertTo-WrapJson -InputObject $Envelope
    $jsonBytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    if ($jsonBytes.Length -lt 1 -or $jsonBytes.Length -gt 65536) {
        throw "wrap: envelope header length $($jsonBytes.Length) outside 1..65536"
    }
    if ($Payload.Length -gt 1048576) {
        throw "wrap: payload length $($Payload.Length) exceeds max_payload"
    }
    $header = New-Object byte[] 12
    $header[0] = 0x57; $header[1] = 0x52; $header[2] = 0x50; $header[3] = 0x01
    Set-WrapUInt32BE -Bytes $header -Offset 4 -Value ([uint32]$jsonBytes.Length)
    Set-WrapUInt32BE -Bytes $header -Offset 8 -Value ([uint32]$Payload.Length)
    $Stream.Write($header, 0, $header.Length)
    $Stream.Write($jsonBytes, 0, $jsonBytes.Length)
    if ($Payload.Length -gt 0) { $Stream.Write($Payload, 0, $Payload.Length) }
    $Stream.Flush()
}

function Send-WrapFrameLocked {
    <#
        Assigns a fresh per-connection `seq` (read-and-incremented only while the
        write lock is held, 6.4/17.8) and a fresh `ts`, then writes the frame. Both
        the caller's runspace and the reader runspace use this so frames never
        interleave and the sequence never gaps.
    #>
    param(
        [System.IO.Stream]$Stream,
        [object]$Lock,
        [hashtable]$SeqHolder,
        [hashtable]$Envelope,
        [byte[]]$Payload
    )
    [System.Threading.Monitor]::Enter($Lock)
    try {
        $SeqHolder.Seq = [int64]$SeqHolder.Seq + 1
        $Envelope['seq'] = [int64]$SeqHolder.Seq
        $Envelope['ts'] = [int64][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        Write-WrapFrameBytes -Stream $Stream -Envelope $Envelope -Payload $Payload
        Write-WrapTrace -Direction '->' -Envelope $Envelope -PayLen $(if ($Payload) { $Payload.Length } else { 0 })
    } finally {
        [System.Threading.Monitor]::Exit($Lock)
    }
}
