function Test-WrapSession {
    <#
    .SYNOPSIS
        Sends a heartbeat and returns whether the host answered (PROTOCOL.md 9.9, 17.1 rule 10).

    .DESCRIPTION
        A dead connection is resumed transparently first (17.5); $false means the host could not
        be reached within the session's retry budget or the session is closed.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param($Session)
    $s = Resolve-WrapSession -Session $Session
    if ($s.State -in 'closed', 'unusable') { return $false }
    try {
        $null = Invoke-WrapExchange -Session $s -Op 'heartbeat' -Body ([ordered]@{})
        return $true
    } catch {
        Write-Verbose "wrap: heartbeat failed: $($_.Exception.Message)"
        return $false
    }
}
