function Request-WrapEnrollment {
    <#
    .SYNOPSIS
        Pairs this machine with a WRAP host: a new agent key and certificate without any .pfx
        (PROTOCOL.md 5.10).

    .DESCRIPTION
        Creates an ECDSA P-256 key in your user key store (persisted, not exportable), builds a
        certificate request for it, generates a one-time pairing token and sends both to the
        host over TLS with the host verified as for any session (-TrustRoot, -HostUri, -HostPin)
        but no client certificate. It then shows the token and polls the host until an
        administrator there has approved it with

            wrapd pair approve <token>

        which signs the request with Agents-CA and adds a policy rule for the new agent. The
        issued certificate is picked up once, attached to the key and added to
        Cert:\CurrentUser\My; Connect-WrapSession -Certificate <thumbprint> uses it from then on.
        The token is never written to disk or to a log, and the key never leaves the key store.
        If anything fails the key is deleted again.

        The host must have enrollment enabled ([enroll] enabled = true in wrapd.toml) and run in
        listen mode; -Host is the listen address.

    .PARAMETER Target
        The host's listen address: host:port, or wrap://host/<name> on port 9727, as for
        Connect-WrapSession in listen mode. -Host is an alias. Pairing always goes to the host's
        own listen port, never through a relay.

    .PARAMETER HostUri
        The expected host URI (wrap://host/<name>) when the address's host part is not the
        host's name, for example an IP address.

    .PARAMETER TrustRoot
        A folder with root.crt and hosts-ca.crt from your WRAP administrator: the host's
        certificate must chain to them (5.6), exactly as for Connect-WrapSession -TrustRoot.

    .PARAMETER Root
        The root certificate (file path or X509Certificate2), with -HostsCA, instead of
        -TrustRoot.

    .PARAMETER HostsCA
        The Hosts-CA certificate (file path or X509Certificate2), with -Root, instead of
        -TrustRoot.

    .PARAMETER HostPin
        Optional SHA-256 fingerprints (64 hex) the host's certificate must match in addition to
        the chain check (5.4).

    .PARAMETER Name
        The agent name (wrap://agent/<Name>, grammar ^[A-Za-z0-9._-]{1,64}$). Default: this
        computer's name in lower case.

    .PARAMETER OnToken
        A scriptblock that receives the token to show (groups of four, dash-separated) and a
        hashtable with RequestId, Principal, Host, ExpiresMs (when the host drops the request),
        WaitUntilMs (when this command stops waiting), KeyName and KeyProvider. The default
        prints the token in a framed block with the command the administrator runs.

    .PARAMETER OnKeyCreated
        A scriptblock called right after the key container is created, before anything is sent,
        with a hashtable of KeyName, KeyProvider and Kind. The cmdlet deletes the key itself when
        it fails; this lets a caller that may have to kill it delete the key too.

    .PARAMETER TimeoutSec
        How long to wait for the approval (default 900 s, the host's default pending lifetime).
        The token banner says so when this is shorter than the host keeps the request.

    .PARAMETER PollSeconds
        Seconds between enroll_poll requests (default 3; each poll is a new connection).

    .PARAMETER KeyAlgorithm
        ECDSA (P-256, the default and the agent profile of 5.2) or RSA (2048) for the new key.

    .PARAMETER PassThru
        Return an object with Thumbprint, Principal, NotAfter and Certificate. Without it the
        cmdlet only prints where the certificate went.

    .EXAMPLE
        $e = Request-WrapEnrollment -Host build-07:9727 -TrustRoot .\trust -PassThru
        # shows the token; after "wrapd pair approve <token>" on build-07:
        Connect-WrapSession -Host build-07:9727 -Certificate $e.Thumbprint -TrustRoot .\trust

    .OUTPUTS
        With -PassThru: an object { Thumbprint, Principal, NotAfter, Certificate }.
    #>
    [CmdletBinding(DefaultParameterSetName = 'TrustRoot')]
    param(
        [Parameter(Mandatory, Position = 0)][Alias('Host')][string]$Target,
        [string]$HostUri,
        [Parameter(Mandatory, ParameterSetName = 'TrustRoot')][string]$TrustRoot,
        [Parameter(Mandatory, ParameterSetName = 'Explicit')]$Root,
        [Parameter(Mandatory, ParameterSetName = 'Explicit')]$HostsCA,
        [string[]]$HostPin,
        [string]$Name,
        [ValidateRange(5, 86400)][int]$TimeoutSec = 900,
        [scriptblock]$OnToken,
        [scriptblock]$OnKeyCreated,
        [ValidateRange(1, 600)][int]$PollSeconds = 3,
        [ValidateSet('ECDSA', 'RSA')][string]$KeyAlgorithm = 'ECDSA',
        [switch]$PassThru
    )
    # Every local check happens before a key is created or a socket opened (17.6).
    $trust = Resolve-WrapTrustMaterial -TrustRoot $TrustRoot -Root $Root -HostsCA $HostsCA
    if (-not $PSBoundParameters.ContainsKey('Name') -or -not $Name) { $Name = ConvertTo-WrapAgentName -Value $env:COMPUTERNAME }
    if (-not (Test-WrapAgentName -Name $Name)) {
        throw "wrap: -Name '$Name' is not a valid agent name (letters, digits, '.', '_' and '-', 1 to 64 characters)"
    }
    $principal = "wrap://agent/$Name"
    $expected = ConvertTo-WrapHostUri -Value $Target -HostUri $HostUri
    $hostName = Get-WrapUriName -Uri $expected
    if ($Target -match '^wrap://') { $address = @{ Host = $hostName; Port = 9727 } }
    else { $address = ConvertTo-WrapAddress -Value $Target -DefaultPort 9727 }
    $endpoint = @{
        Address          = $address
        HostName         = $hostName
        ValidationConfig = @{
            TrustChain  = $trust.HostTrustChain
            RootFp      = $trust.RootFp
            IssuerFp    = $trust.HostsIssuerFp
            ExpectedUri = $expected
            Pins        = @($HostPin)
        }
    }
    if (-not $OnToken) {
        $OnToken = {
            param($Display, $Info)
            $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            $span = {
                param($ms)
                $s = [int64][Math]::Max(1, [Math]::Round($ms / 1000))
                if ($s -lt 120) { "$s s" } else { "$([int64][Math]::Round($s / 60)) min" }
            }
            $hostLeft = [int64]$Info.ExpiresMs - $now
            $waitLeft = [int64]$Info.WaitUntilMs - $now
            if ($waitLeft -lt $hostLeft - 30000) {
                $validity = "this command waits about $(& $span $waitLeft) for the approval; the host keeps the request for about $(& $span $hostLeft)"
            } else {
                $validity = "valid for about $(& $span $hostLeft)"
            }
            $line = '-' * 70
            Write-Host ''
            Write-Host $line -ForegroundColor Cyan
            Write-Host "  WRAP pairing token for $($Info.Principal) ($validity):" -ForegroundColor Cyan
            Write-Host ''
            Write-Host "      $Display" -ForegroundColor Yellow
            Write-Host ''
            Write-Host "  Give it to the administrator of $($Info.Host), who approves it on the host with:"
            Write-Host "      wrapd pair approve $Display"
            Write-Host '  Waiting for the approval ...'
            Write-Host $line -ForegroundColor Cyan
        }
    }

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $keyInfo = $null
    $stored = $null
    try {
        $keyInfo = New-WrapEnrollmentKey -Name "WRAP agent $Name $([guid]::NewGuid().ToString('N'))" -Kind $KeyAlgorithm
        if ($OnKeyCreated) { & $OnKeyCreated @{ KeyName = $keyInfo.Name; KeyProvider = $keyInfo.Provider; Kind = $keyInfo.Kind } }
        $csr = New-WrapEnrollmentCsr -Name $Name -KeyInfo $keyInfo
        $tok = New-WrapEnrollmentToken -Rng $rng

        $body = [ordered]@{ name = $Name; csr = $csr; token = $tok.Token; client = $script:WrapClientId }
        try {
            # A host without [enroll] refuses the certificate-less connection: under TLS 1.3
            # Invoke-WrapEnrollmentRequest reports that itself; under TLS 1.2 the handshake fails.
            $pending = Invoke-WrapEnrollmentRequest -Endpoint $endpoint -Op 'enroll' -Body $body -Rng $rng
        } catch [WrapClient.WrapAuthException] {
            if ($_.Exception.Message -match 'handshake with .* failed:') {
                throw [WrapClient.WrapAuthException]::new("$($_.Exception.Message). The host does not have enrollment enabled ([enroll] enabled = true in wrapd.toml), or it is not a listen-mode host.", 'auth_failed')
            }
            throw
        }
        $status = Get-WrapString -Object $pending -Name 'status'
        if ($status -ne 'pending') {
            throw [WrapClient.WrapProtocolException]::new("wrap: unexpected enroll status '$status'", 'bad_request')
        }
        $requestId = Get-WrapString -Object $pending -Name 'request_id'
        $expiresMs = Get-WrapInt64 -Object $pending -Name 'expires_ms'
        if ($null -eq $expiresMs) { $expiresMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() + [int64]$TimeoutSec * 1000 }
        # Poll until issued, denied, expired on the host or out of time. A transport error while
        # the host restarts is retried until the deadline; a host that fails verification is not.
        $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
        $info = @{
            RequestId   = $requestId
            Principal   = $principal
            Host        = $(if (Get-WrapString -Object $pending -Name 'host') { Get-WrapString -Object $pending -Name 'host' } else { $expected })
            ExpiresMs   = [int64]$expiresMs
            WaitUntilMs = ([DateTimeOffset]$deadline).ToUnixTimeMilliseconds()
            KeyName     = $keyInfo.Name
            KeyProvider = $keyInfo.Provider
        }
        & $OnToken $tok.Display $info

        $leaf = $null
        $transportErrors = 0
        while ($true) {
            $wait = [Math]::Min([double]($PollSeconds * 1000), [Math]::Max(0, ($deadline - [DateTime]::UtcNow).TotalMilliseconds))
            if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]$wait) }
            if ([DateTime]::UtcNow -ge $deadline) {
                throw [WrapClient.WrapRetryableException]::new("wrap: nobody approved the enrollment of $principal within $TimeoutSec seconds (request $requestId)", 'timeout')
            }
            try {
                $poll = Invoke-WrapEnrollmentRequest -Endpoint $endpoint -Op 'enroll_poll' -Body ([ordered]@{ token = $tok.Token }) -Rng $rng
                $transportErrors = 0
            } catch [WrapClient.WrapNotFoundException] {
                throw [WrapClient.WrapProtocolException]::new("wrap: the host no longer has the enrollment request $requestId for $principal (it expired or was removed); run Request-WrapEnrollment again", 'not_found')
            } catch [WrapClient.WrapException] {
                throw
            } catch {
                $transportErrors++
                if ($transportErrors -ge 5) { throw }
                Write-Verbose "wrap: enroll_poll failed ($($_.Exception.Message)); retrying"
                continue
            }
            $status = Get-WrapString -Object $poll -Name 'status'
            switch ($status) {
                'pending' { continue }
                'denied' {
                    throw [WrapClient.WrapPolicyException]::new("wrap: the administrator of $($info.Host) denied the enrollment of $principal (request $requestId)", 'policy_denied')
                }
                'issued' {
                    $leaf = ConvertFrom-WrapPemCertificate -Pem (Get-WrapString -Object $poll -Name 'cert')
                    $issuedPrincipal = Get-WrapString -Object $poll -Name 'principal'
                    if ($issuedPrincipal -and $issuedPrincipal -cne $principal) {
                        throw [WrapClient.WrapProtocolException]::new("wrap: the host issued a certificate for $issuedPrincipal, not $principal", 'bad_request')
                    }
                    $san = [WrapClient.Pki]::SanUri($leaf)
                    if ($san -cne $principal) {
                        throw [WrapClient.WrapProtocolException]::new("wrap: the issued certificate names $(if ($san) { $san } else { 'no wrap:// URI' }), expected $principal", 'bad_request')
                    }
                    break
                }
                default { throw [WrapClient.WrapProtocolException]::new("wrap: unexpected enroll_poll status '$status'", 'bad_request') }
            }
            if ($leaf) { break }
        }

        $stored = Import-WrapIssuedCertificate -Leaf $leaf -KeyInfo $keyInfo -Principal $principal
    } finally {
        if (-not $stored -and $keyInfo) { Remove-WrapEnrollmentKey -KeyInfo $keyInfo }
        $rng.Dispose()
    }

    Write-Host "Enrolled as $principal`: certificate $($stored.Thumbprint) in Cert:\CurrentUser\My, valid until $($stored.NotAfter)."
    if ($PassThru) {
        return [pscustomobject]@{
            PSTypeName  = 'WrapClient.Enrollment'
            Thumbprint  = $stored.Thumbprint
            Principal   = $principal
            NotAfter    = $stored.NotAfter
            Certificate = $stored
        }
    }
}
