function Connect-WrapSession {
    <#
    .SYNOPSIS
        Opens a WRAP session with a host (PROTOCOL.md 4, 9.1, 17.2).

    .DESCRIPTION
        Establishes the transport for -Mode, authenticates both sides with certificates (mutual
        TLS; the host must present a certificate whose SAN URI is the expected host URI, issued
        by Hosts-CA under the configured Root), sends hello and starts the background reader
        that answers heartbeats (17.8). The session becomes the default for the other cmdlets.

        Listen  dial the host at -Host (host:port, or wrap://host/<name> on port 9727).
        Relay   reach the host named by -Host (wrap://host/<name>) through the relay at -Relay.
        Wait    direct-dial: bind -ListenPort and wait for the host named by -Host to dial in.

    .PARAMETER Host
        Listen: the address to dial (host:port, or a wrap://host/<name> URI). Relay and Wait:
        the host URI.

    .PARAMETER HostUri
        The expected host URI when -Host is an address whose host part is not the host's name
        (an IP address, for instance).

    .PARAMETER Certificate
        The agent certificate: an X509Certificate2 with its private key, a PFX path (loaded with
        UserKeySet, never EphemeralKeySet, 5.9) or a thumbprint in Cert:\CurrentUser\My or
        Cert:\LocalMachine\My.

    .PARAMETER TrustRoot
        A directory with root.crt, hosts-ca.crt and (relay mode) relays-ca.crt, one PEM
        certificate per file (17.6). -Root, -HostsCA and -RelaysCA may be given instead.

    .EXAMPLE
        $s = Connect-WrapSession -Host build-07:9727 -Certificate .\ci-07.pfx -TrustRoot .\trust
    #>
    [CmdletBinding(DefaultParameterSetName = 'TrustRoot')]
    param(
        [Parameter(Mandatory, Position = 0)][Alias('Host')][string]$Target,
        [ValidateSet('Listen', 'Relay', 'Wait')][string]$Mode = 'Listen',
        [string]$HostUri,
        [string]$Relay,
        [string]$RelayUri,
        [int]$ListenPort = 0,
        [Parameter(Mandatory)]$Certificate,
        [System.Security.SecureString]$CertificatePassword,
        [Parameter(Mandatory, ParameterSetName = 'TrustRoot')][string]$TrustRoot,
        [Parameter(Mandatory, ParameterSetName = 'Explicit')]$Root,
        [Parameter(Mandatory, ParameterSetName = 'Explicit')]$HostsCA,
        [Parameter(ParameterSetName = 'Explicit')]$RelaysCA,
        [string[]]$HostPin,
        [string[]]$RelayPin,
        [ValidateRange(0, 100)][int]$MaxRetries = 5,
        [string]$Label = '',
        [int]$TimeoutSec = 60
    )
    $isRelay = $Mode -eq 'Relay'
    # All local checks happen before any socket is opened (17.6).
    $trust = Resolve-WrapTrustMaterial -TrustRoot $TrustRoot -Root $Root -HostsCA $HostsCA -RelaysCA $RelaysCA -RequireRelay:$isRelay
    $cert = Import-WrapClientCertificate -Certificate $Certificate -CertificatePassword $CertificatePassword
    if (-not $cert.HasPrivateKey) { throw "wrap: the agent certificate has no private key" }

    if ($Mode -eq 'Listen') {
        $expected = ConvertTo-WrapHostUri -Value $Target -HostUri $HostUri
    } else {
        if ($Target -notmatch '^wrap://host/') { throw "wrap: -Mode $Mode needs -Host wrap://host/<name>" }
        $expected = ConvertTo-WrapHostUri -Value $Target -HostUri $HostUri
    }
    $session = New-WrapSessionObject -Mode $Mode -ExpectedHostUri $expected -ClientCertificate $cert -Trust $trust `
        -HostPin $HostPin -RelayPin $RelayPin -MaxRetries $MaxRetries -Label $Label
    $session.AcceptTimeoutMs = $TimeoutSec * 1000
    switch ($Mode) {
        'Listen' {
            if ($Target -match '^wrap://') {
                $session.DialAddress = @{ Host = (Get-WrapUriName -Uri $Target); Port = 9727 }
            } else {
                $session.DialAddress = ConvertTo-WrapAddress -Value $Target -DefaultPort 9727
            }
        }
        'Relay' {
            if (-not $Relay) { throw 'wrap: -Mode Relay needs -Relay <host:port>' }
            $session.RelayAddress = ConvertTo-WrapAddress -Value $Relay -DefaultPort 9728
            if (-not $RelayUri) {
                $name = $session.RelayAddress.Host
                if ($name -notmatch '^[A-Za-z0-9._-]+$' -or $name -match '^[0-9.]+$') {
                    throw "wrap: cannot derive the relay's wrap:// URI from '$Relay'; pass -RelayUri wrap://relay/<name>"
                }
                $RelayUri = "wrap://relay/$name"
            }
            $null = Get-WrapUriName -Uri $RelayUri
            $session.ExpectedRelayUri = $RelayUri
            $session.RelayValidationConfig = @{
                TrustChain  = $trust.RelayTrustChain
                RootFp      = $trust.RootFp
                IssuerFp    = $trust.RelaysIssuerFp
                ExpectedUri = $RelayUri
                Pins        = @($RelayPin)
            }
        }
        'Wait' {
            if ($ListenPort -le 0) { throw 'wrap: -Mode Wait needs -ListenPort' }
            $session.ListenPort = $ListenPort
        }
    }

    $hello = Open-WrapConnection -Session $session
    $session.LastResumed = [bool]$hello.Resumed
    $script:WrapDefaultSession = $session
    return (Get-WrapSessionView -Session $session)
}
