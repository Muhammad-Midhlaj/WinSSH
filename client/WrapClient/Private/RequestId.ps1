<#
    Request id format and the embedded time window (PROTOCOL.md 7.3).

    id = hex12(unix_ms_at_creation, big-endian, 48 bits) || hex20(80 random bits).
    Ids are minted by the module only, with a cryptographically secure generator
    for the random part (the instance RandomNumberGenerator API, the only form that
    works on both runtimes; never [guid]).
#>

function New-WrapRequestId {
    <#
        Mint a 32-hex request id. -AtMs overrides the embedded time (tests that
        drive the host's id time window); -Rng reuses a caller-held generator.
    #>
    param(
        [Nullable[int64]]$AtMs,
        [System.Security.Cryptography.RandomNumberGenerator]$Rng
    )
    if ($null -eq $AtMs) { $ms = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
    else { $ms = [int64]$AtMs }
    $timePart = '{0:x12}' -f $ms

    $buf = New-Object byte[] 10
    if ($Rng) {
        $Rng.GetBytes($buf)
    } else {
        $localRng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $localRng.GetBytes($buf) } finally { $localRng.Dispose() }
    }
    $sb = New-Object System.Text.StringBuilder 20
    foreach ($b in $buf) { [void]$sb.AppendFormat('{0:x2}', $b) }
    return $timePart + $sb.ToString()
}

function Get-WrapRequestIdTime {
    <# The Unix-ms time embedded in a request id's first 12 hex characters. #>
    param([Parameter(Mandatory)][string]$Id)
    if ($Id.Length -ne 32) { throw "wrap: request id '$Id' is not 32 hex characters" }
    return [int64][Convert]::ToInt64($Id.Substring(0, 12), 16)
}

function Test-WrapRequestIdFormat {
    <# $true when $Id is exactly 32 lowercase hex characters. #>
    param([string]$Id)
    return ($Id -cmatch '^[0-9a-f]{32}$')
}
