<#
    Client-initiated enrollment (PROTOCOL.md 5.10): the agent key and its PKCS#10 request, the
    pairing token, the certificate-less enrollment connection and the one-time pickup.

    The key is created in the user's software KSP, persisted and non-exportable, before anything
    goes on the wire; the request carries only the public key, the token and the name. The host
    returns a certificate for that key once an operator has approved the token; the module
    attaches the key to it and adds it to Cert:\CurrentUser\My, where Connect-WrapSession
    -Certificate <thumbprint> finds it. The token is never written to disk or to a log here.
#>

$script:WrapAgentNameRegex = '^[A-Za-z0-9._-]{1,64}$'

function ConvertTo-WrapAgentName {
    <#
        A default agent name from free text (the computer name): lower case, every run of
        characters outside the 5.3 grammar becomes one dash, at most 64 characters.
    #>
    param([string]$Value)
    $v = ([string]$Value).Trim().ToLowerInvariant()
    $v = $v -replace '[^a-z0-9._-]+', '-'
    $v = $v.Trim('-')
    if ($v.Length -gt 64) { $v = $v.Substring(0, 64) }
    if (-not $v) { $v = 'agent' }
    return $v
}

function Test-WrapAgentName {
    <# $true when $Name matches the <name> grammar of 5.3. #>
    param([string]$Name)
    return ([string]$Name -cmatch $script:WrapAgentNameRegex)
}

function New-WrapEnrollmentToken {
    <#
        32 bytes from the CSPRNG as RFC 4648 base32 without padding (52 characters). Returns
        @{ Token = <normalised form>; Display = <groups of four, dash-separated> }.
    #>
    param([System.Security.Cryptography.RandomNumberGenerator]$Rng)
    $buf = New-Object byte[] ([WrapClient.Enroll]::TokenBytes)
    if ($Rng) {
        $Rng.GetBytes($buf)
    } else {
        $local = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $local.GetBytes($buf) } finally { $local.Dispose() }
    }
    $token = [WrapClient.Enroll]::Base32($buf)
    return @{ Token = $token; Display = [WrapClient.Enroll]::Format($token) }
}

function ConvertTo-WrapNormalizedToken {
    <# Dashes and whitespace removed, upper case: the form that is sent and hashed. #>
    param([string]$Token)
    $n = [WrapClient.Enroll]::Normalize($Token)
    if (-not [WrapClient.Enroll]::IsValid($n)) {
        throw "wrap: '$Token' is not a pairing token (52 base32 characters, dashes optional)"
    }
    return $n
}

function New-WrapEnrollmentKey {
    <#
        A persisted, non-exportable signing key in the Microsoft Software Key Storage Provider
        of the current user: ECDSA P-256 (the agent profile of 5.2) or RSA-2048. Returns
        @{ Key = [CngKey]; Algorithm = [ECDsaCng] or [RSACng]; Kind; Name; Provider }.
    #>
    param(
        [Parameter(Mandatory)][string]$Name,
        [ValidateSet('ECDSA', 'RSA')][string]$Kind = 'ECDSA'
    )
    $p = New-Object System.Security.Cryptography.CngKeyCreationParameters
    $p.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::None
    $p.KeyUsage = [System.Security.Cryptography.CngKeyUsages]::Signing
    $p.Provider = [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
    $p.KeyCreationOptions = [System.Security.Cryptography.CngKeyCreationOptions]::None   # user key set
    if ($Kind -eq 'RSA') {
        $len = [BitConverter]::GetBytes([int]2048)
        $p.Parameters.Add((New-Object System.Security.Cryptography.CngProperty('Length', $len, [System.Security.Cryptography.CngPropertyOptions]::None)))
        $key = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::Rsa, $Name, $p)
        $alg = New-Object System.Security.Cryptography.RSACng($key)
    } else {
        $key = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, $Name, $p)
        $alg = New-Object System.Security.Cryptography.ECDsaCng($key)
    }
    return @{ Key = $key; Algorithm = $alg; Kind = $Kind; Name = $Name; Provider = $p.Provider.Provider }
}

function Remove-WrapEnrollmentKey {
    <# Delete the key container of New-WrapEnrollmentKey (an enrollment that did not finish). #>
    param([Parameter(Mandatory)][hashtable]$KeyInfo)
    try { $KeyInfo.Algorithm.Dispose() } catch { }
    try {
        $prov = New-Object System.Security.Cryptography.CngProvider($KeyInfo.Provider)
        if ([System.Security.Cryptography.CngKey]::Exists($KeyInfo.Name, $prov)) {
            $k = [System.Security.Cryptography.CngKey]::Open($KeyInfo.Name, $prov)
            $k.Delete()
        }
    } catch {
        Write-Verbose "wrap: could not delete the key container $($KeyInfo.Name): $($_.Exception.Message)"
    }
}

function ConvertTo-WrapPem {
    <# One PEM block, 64-character lines, LF line ends. #>
    param([Parameter(Mandatory)][string]$Label, [Parameter(Mandatory)][byte[]]$Der)
    $b64 = [Convert]::ToBase64String($Der)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("-----BEGIN $Label-----`n")
    for ($i = 0; $i -lt $b64.Length; $i += 64) {
        [void]$sb.Append($b64.Substring($i, [Math]::Min(64, $b64.Length - $i))).Append("`n")
    }
    [void]$sb.Append("-----END $Label-----`n")
    return $sb.ToString()
}

function ConvertFrom-WrapPemCertificate {
    <# The first CERTIFICATE block of a PEM string, as a public-only X509Certificate2. #>
    param([Parameter(Mandatory)][string]$Pem)
    $m = [System.Text.RegularExpressions.Regex]::Match($Pem, '-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----',
        [System.Text.RegularExpressions.RegexOptions]::Singleline)
    if (-not $m.Success) { throw [WrapClient.WrapProtocolException]::new('wrap: the host returned no PEM certificate', 'bad_request') }
    $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))
    return (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der))
}

function New-WrapEnrollmentCsr {
    <#
        A PKCS#10 request for the agent profile of 5.2: subject CN=<name>, OU=Agents; one SAN
        URI wrap://agent/<name>; EKU clientAuth; key usage digitalSignature. The host takes only
        the public key from it and sets every field itself. Returns the PEM text.
    #>
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][hashtable]$KeyInfo
    )
    $subject = New-Object System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=$Name, OU=Agents")
    $hash = [System.Security.Cryptography.HashAlgorithmName]::SHA256
    if ($KeyInfo.Kind -eq 'RSA') {
        $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest(
            $subject, [System.Security.Cryptography.RSA]$KeyInfo.Algorithm, $hash,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    } else {
        $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest(
            $subject, [System.Security.Cryptography.ECDsa]$KeyInfo.Algorithm, $hash)
    }
    $san = New-Object System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder
    $san.AddUri([uri]"wrap://agent/$Name")
    $req.CertificateExtensions.Add($san.Build($true))
    $eku = New-Object System.Security.Cryptography.OidCollection
    [void]$eku.Add((New-Object System.Security.Cryptography.Oid '1.3.6.1.5.5.7.3.2'))
    $req.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($eku, $false)))
    $req.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509KeyUsageExtension(
        [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true)))
    $der = $req.CreateSigningRequest()
    return (ConvertTo-WrapPem -Label 'CERTIFICATE REQUEST' -Der $der)
}

function Connect-WrapEnrollmentTransport {
    <#
        Dial the listen address and run the TLS handshake with the module's host validation and
        no client certificate (5.10). Returns @{ Tcp; Ssl; SeqHolder; Lock }.
    #>
    param(
        [Parameter(Mandatory)][hashtable]$Address,
        [Parameter(Mandatory)][hashtable]$ValidationConfig,
        [Parameter(Mandatory)][string]$HostName,
        [int]$TimeoutMs = 30000
    )
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $tcp.Connect($Address.Host, $Address.Port)
        $ssl = New-WrapSslClientStream -Inner $tcp.GetStream() -ValidationConfig $ValidationConfig -TargetHost $HostName -TimeoutMs $TimeoutMs
    } catch {
        try { $tcp.Close() } catch { }
        throw
    }
    return @{ Tcp = $tcp; Ssl = $ssl; SeqHolder = @{ Seq = [int64]0 }; Lock = (New-Object object) }
}

function Close-WrapEnrollmentTransport {
    <# close_notify (the host has sent its own after the one response) and close. #>
    param([Parameter(Mandatory)][hashtable]$Conn)
    try { $null = $Conn.Ssl.ShutdownAsync().GetAwaiter().GetResult() } catch { }
    try { $Conn.Ssl.Dispose() } catch { }
    try { $Conn.Tcp.Close() } catch { }
}

function Invoke-WrapEnrollmentRequest {
    <#
        One request (enroll or enroll_poll) on a fresh enrollment connection: exactly one frame
        each way, then close (5.10). Returns the response body; an error response is thrown as
        the typed exception of 17.4.
    #>
    param(
        [Parameter(Mandatory)][hashtable]$Endpoint,     # @{ Address; ValidationConfig; HostName }
        [Parameter(Mandatory)][string]$Op,
        [Parameter(Mandatory)]$Body,
        [System.Security.Cryptography.RandomNumberGenerator]$Rng,
        [int]$TimeoutMs = 30000
    )
    $c = Connect-WrapEnrollmentTransport -Address $Endpoint.Address -ValidationConfig $Endpoint.ValidationConfig -HostName $Endpoint.HostName -TimeoutMs $TimeoutMs
    try {
        try {
            $res = Invoke-WrapControlRequest -Stream $c.Ssl -SeqHolder $c.SeqHolder -Lock $c.Lock -Op $Op -Body $Body -TimeoutMs $TimeoutMs -Rng $Rng
        } catch {
            # A host without [enroll] requires a client certificate. Under TLS 1.3 SChannel
            # completes the handshake before the host's certificate_required alert arrives, so
            # the refusal shows up only here, as an aborted connection on the first write or
            # read. The first enroll is where that means "pairing is not enabled"; a poll after
            # an accepted enroll keeps the raw error (the caller retries transport failures).
            if ($Op -eq 'enroll' -and (Test-WrapConnectionDropped -ErrorRecord $_)) {
                throw [WrapClient.WrapAuthException]::new("wrap: $($Endpoint.HostName) closed the connection without a certificate before answering: it does not have enrollment enabled ([enroll] enabled = true in wrapd.toml), or it is not a listen-mode host", 'auth_failed')
            }
            throw
        }
        return (Get-WrapField -Object $res.Env -Name 'body')
    } finally {
        Close-WrapEnrollmentTransport -Conn $c
    }
}

function Test-WrapConnectionDropped {
    <#
        $true when the error is the peer closing or resetting the connection (IOException,
        EndOfStreamException, a socket reset or abort), not a WRAP error response and not a
        timeout.
    #>
    param([Parameter(Mandatory)]$ErrorRecord)
    $chain = @()
    $x = $ErrorRecord.Exception
    while ($x) { $chain += $x; $x = $x.InnerException }
    foreach ($e in $chain) {
        if ($e.GetType().FullName -like 'WrapClient.*') { return $false }
        if ($e -is [System.Net.Sockets.SocketException] -and $e.SocketErrorCode -eq [System.Net.Sockets.SocketError]::TimedOut) { return $false }
        if ($e -is [System.TimeoutException]) { return $false }
    }
    foreach ($e in $chain) {
        if ($e -is [System.IO.IOException] -or $e -is [System.Net.Sockets.SocketException] -or $e -is [System.ObjectDisposedException]) { return $true }
    }
    return $false
}

function Import-WrapIssuedCertificate {
    <#
        Attach the enrollment key to the issued leaf and add it to Cert:\CurrentUser\My with the
        friendly name the setup wizard uses ("WRAP agent <principal>"). The leaf must be for this
        key (checked with a signature round trip). Returns the certificate as the store holds it,
        private key attached.
    #>
    param(
        [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Leaf,
        [Parameter(Mandatory)][hashtable]$KeyInfo,
        [Parameter(Mandatory)][string]$Principal
    )
    $probe = [System.Text.Encoding]::ASCII.GetBytes('wrap enrollment key check')
    $sha = [System.Security.Cryptography.HashAlgorithmName]::SHA256
    if ($KeyInfo.Kind -eq 'RSA') {
        $pad = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
        $sig = $KeyInfo.Algorithm.SignData($probe, $sha, $pad)
        $pub = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Leaf)
        $ok = $pub -and $pub.VerifyData($probe, $sig, $sha, $pad)
    } else {
        $sig = $KeyInfo.Algorithm.SignData($probe, $sha)
        $pub = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Leaf)
        $ok = $pub -and $pub.VerifyData($probe, $sig, $sha)
    }
    if (-not $ok) {
        throw [WrapClient.WrapProtocolException]::new('wrap: the issued certificate is not for the key this enrollment created', 'bad_request')
    }
    if ($KeyInfo.Kind -eq 'RSA') {
        $withKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($Leaf, [System.Security.Cryptography.RSA]$KeyInfo.Algorithm)
    } else {
        $withKey = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::CopyWithPrivateKey($Leaf, [System.Security.Cryptography.ECDsa]$KeyInfo.Algorithm)
    }
    $withKey.FriendlyName = "WRAP agent $Principal"
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser')
    try {
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        foreach ($old in $store.Certificates.Find('FindByThumbprint', $withKey.Thumbprint, $false)) { $store.Remove($old) }
        $store.Add($withKey)
    } finally { $store.Close() }
    # The key must have persisted as a store-linked credential (CERT_KEY_PROV_INFO), or SChannel
    # could not use it for client authentication.
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser')
    try {
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        $found = @($store.Certificates.Find('FindByThumbprint', $withKey.Thumbprint, $false))
    } finally { $store.Close() }
    if ($found.Count -ne 1 -or -not $found[0].HasPrivateKey) {
        throw "wrap: the certificate $($withKey.Thumbprint) was added to Cert:\CurrentUser\My but its private key did not persist with it"
    }
    return $found[0]
}
