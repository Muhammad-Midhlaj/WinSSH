<#
    Exception mapping (PROTOCOL.md 17.4).

    Maps an err.code to the typed exception the caller catches. Every type exposes
    Code; retryable codes map to WrapRetryableException (Retryable = $true).
#>

function Get-WrapRetryableCode {
    <# $true for the fixed retryable codes of 7.7 / 17.4. #>
    param([string]$Code)
    return @('busy', 'limit_exceeded', 'timeout', 'shutting_down', 'resume_failed') -contains $Code
}

function New-WrapErrorException {
    <#
        Build the typed exception for an err object (7.6). $Err is the parsed err
        (PSCustomObject or hashtable).
    #>
    param([Parameter(Mandatory)]$Err)
    $code = Get-WrapString -Object $Err -Name 'code'
    $message = Get-WrapString -Object $Err -Name 'message'
    if (-not $message) { $message = "wrap: $code" }
    if (-not $code) { $code = 'internal' }

    switch ($code) {
        { @('busy', 'limit_exceeded', 'timeout', 'shutting_down', 'resume_failed') -contains $_ } {
            return [WrapClient.WrapRetryableException]::new($message, $code)
        }
        { @('unknown_outcome', 'id_too_old') -contains $_ } {
            return [WrapClient.WrapOutcomeUnknownException]::new($message, $code)
        }
        'id_conflict' { return [WrapClient.WrapIdConflictException]::new($message, $code) }
        'id_in_future' { return [WrapClient.WrapClockException]::new($message, $code) }
        { @('policy_denied', 'path_denied') -contains $_ } {
            return [WrapClient.WrapPolicyException]::new($message, $code)
        }
        'not_found' { return [WrapClient.WrapNotFoundException]::new($message, $code) }
        'exists' { return [WrapClient.WrapExistsException]::new($message, $code) }
        { @('auth_failed', 'auth_clock', 'revoked', 'unsupported_version') -contains $_ } {
            return [WrapClient.WrapAuthException]::new($message, $code)
        }
        { @('elevation_required', 'elevation_unavailable') -contains $_ } {
            return [WrapClient.WrapElevationException]::new($message, $code)
        }
        default {
            # quota_exceeded, out_of_order, stale_target, cancelled, bad_request,
            # frame_error, internal, superseded and any unknown code.
            return [WrapClient.WrapProtocolException]::new($message, $code)
        }
    }
}
