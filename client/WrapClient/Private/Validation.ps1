<#
    Agent-side verification of hosts and relays (PROTOCOL.md 5.6, normative recipe).

    The checks themselves are compiled (WrapClient.cs, [WrapClient.PeerValidator]): status
    NoError/UntrustedRoot only, exactly three chain elements, element 2 == RootFp, element 1 ==
    IssuerFp, serverAuth EKU, SAN URI == ExpectedUri, and the pin set. One validator is created
    per connection and keeps a private immutable copy of its configuration.
#>

function New-WrapPeerValidator {
    <#
        A per-connection validator for $Config (TrustChain, RootFp, IssuerFp, ExpectedUri, Pins).
        Its .Callback is the RemoteCertificateValidationCallback; .LastFailure says why a
        handshake was rejected.
    #>
    param([Parameter(Mandatory)][hashtable]$Config)
    $chain = [System.Security.Cryptography.X509Certificates.X509Certificate2[]]@($Config.TrustChain)
    $pins = [string[]]@($Config.Pins | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $validator = [WrapClient.PeerValidator]::new($chain, [string]$Config.RootFp, [string]$Config.IssuerFp,
        [string]$Config.ExpectedUri, $pins)
    if ($Config['HostKey']) { $validator.HostKey = [string]$Config['HostKey'] }
    return $validator
}

function New-WrapValidationCallback {
    <# The callback of 17.2 (New-WrapValidationCallback -Config ...): a fresh validator's delegate. #>
    param([Parameter(Mandatory)][hashtable]$Config)
    return (New-WrapPeerValidator -Config $Config).Callback
}

function Get-WrapFingerprint {
    <# Lowercase hex SHA-256 of the certificate DER (5.4); not the SHA-1 thumbprint. #>
    param([Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
    return [WrapClient.Pki]::Fingerprint($Certificate)
}
