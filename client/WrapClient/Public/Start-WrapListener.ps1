function Start-WrapListener {
    <#
    .SYNOPSIS
        Accepts direct-dial connections from a host and hands out a session for each (PROTOCOL.md
        4.2, 17.6).

    .DESCRIPTION
        Binds -ListenPort and, for every inbound dial from the host named by -Host, runs the TLS
        client handshake (the agent is still the TLS client: it verifies the dialling host's
        certificate like any other) and writes the session to the pipeline. It stops after
        -Count sessions (0 = until the pipeline is stopped). A session it hands out reconnects by
        accepting the host's next dial on the same port while the listener runs.

    .EXAMPLE
        Start-WrapListener -ListenPort 9729 -Host wrap://host/build-07 -Certificate .\ci-07.pfx `
            -TrustRoot .\trust -Count 1 | ForEach-Object { Invoke-RemoteExecute -Session $_ -Shell cmd -Command ver }
    #>
    [CmdletBinding(DefaultParameterSetName = 'TrustRoot')]
    param(
        [Parameter(Mandatory)][int]$ListenPort,
        [Parameter(Mandatory)][Alias('Host')][string]$HostUri,
        [Parameter(Mandatory)]$Certificate,
        [System.Security.SecureString]$CertificatePassword,
        [Parameter(Mandatory, ParameterSetName = 'TrustRoot')][string]$TrustRoot,
        [Parameter(Mandatory, ParameterSetName = 'Explicit')]$Root,
        [Parameter(Mandatory, ParameterSetName = 'Explicit')]$HostsCA,
        [string[]]$HostPin,
        [int]$Count = 0,
        [ValidateRange(0, 100)][int]$MaxRetries = 5,
        [string]$Label = '',
        [int]$TimeoutSec = 0
    )
    if ($HostUri -notmatch '^wrap://host/') { throw 'wrap: -Host must be wrap://host/<name>' }
    $trust = Resolve-WrapTrustMaterial -TrustRoot $TrustRoot -Root $Root -HostsCA $HostsCA
    $cert = Import-WrapClientCertificate -Certificate $Certificate -CertificatePassword $CertificatePassword
    if (-not $cert.HasPrivateKey) { throw 'wrap: the agent certificate has no private key' }
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Any, $ListenPort)
    $listener.Start()
    $handed = New-Object System.Collections.Generic.List[hashtable]
    try {
        while ($Count -le 0 -or $handed.Count -lt $Count) {
            $session = New-WrapSessionObject -Mode 'Wait' -ExpectedHostUri $HostUri -ClientCertificate $cert -Trust $trust `
                -HostPin $HostPin -MaxRetries $MaxRetries -Label $Label
            $session.ListenPort = $ListenPort
            $session.Listener = $listener
            $session.AcceptTimeoutMs = $(if ($TimeoutSec -gt 0) { $TimeoutSec * 1000 } else { [int]::MaxValue })
            try {
                $hello = Open-WrapConnection -Session $session
            } catch [WrapClient.WrapAuthException] {
                # Someone other than the expected host dialled: keep listening.
                Write-Warning $_.Exception.Message
                Close-WrapSockets -Session $session
                continue
            }
            $session.LastResumed = [bool]$hello.Resumed
            $script:WrapDefaultSession = $session
            $handed.Add($session)
            Get-WrapSessionView -Session $session
        }
    } finally {
        # From now on the sessions handed out reconnect by binding the port themselves
        # (Connect-WrapTransport).
        foreach ($h in $handed) { $h.Listener = $null }
        $listener.Stop()
    }
}
