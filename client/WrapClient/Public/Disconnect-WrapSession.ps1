function Disconnect-WrapSession {
    <#
    .SYNOPSIS
        Ends a WRAP session in order: goodbye, close_notify, close (PROTOCOL.md 6.6, 9.10, 17.8).

    .DESCRIPTION
        Sends goodbye and waits for its response, then sends TLS close_notify and closes the
        socket. A connection already considered dead is only closed. Jobs still running on the
        host keep running until the host's own session rules end them.
    #>
    [CmdletBinding()]
    param($Session, [string]$Reason = 'client_disconnect')
    $s = Resolve-WrapSession -Session $Session
    if ($s.State -eq 'alive') {
        try {
            $id = New-WrapRequestId -Rng $s.Rng
            $env = New-WrapReqEnvelope -Id $id -Op 'goodbye' -Sid $s.Sid -Body ([ordered]@{ reason = $Reason })
            Send-WrapFrameLocked -Stream $s.Ssl -Lock $s.Lock -SeqHolder $s.SeqHolder -Envelope $env -Payload ([byte[]]@())
            $deadline = [DateTime]::UtcNow.AddSeconds(5)
            while ([DateTime]::UtcNow -lt $deadline) {
                $r = Receive-WrapFrame -Session $s
                if ($r.Dead) { break }
                $e = $r.Frame.Env
                if ((Get-WrapString -Object $e -Name 'kind') -eq 'res' -and (Get-WrapString -Object $e -Name 'id') -eq $id) { break }
            }
            # A write, legal while the reader is blocked in Read; the host's close_notify then
            # ends that Read (17.8).
            Invoke-WrapShutdown -Session $s
        } catch {
            Write-Verbose "wrap: orderly disconnect failed: $($_.Exception.Message)"
        }
    }
    Stop-WrapReader -Session $s
    Close-WrapSockets -Session $s
    if ($s.Listener -and $s.OwnsListener) { try { $s.Listener.Stop() } catch { } }
    $s.State = 'closed'
    if ($script:WrapDefaultSession -eq $s) { $script:WrapDefaultSession = $null }
}
