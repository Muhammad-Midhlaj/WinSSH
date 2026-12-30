<#
    Certificate custody (PROTOCOL.md 5.9) and trust material (17.6).

    The agent leaf is loaded with UserKeySet/MachineKeySet (never EphemeralKeySet,
    which SChannel cannot use for client auth) or selected from the store by
    thumbprint. Trust material comes from a -TrustRoot directory (root.crt,
    hosts-ca.crt, relays-ca.crt: PEM, exactly one certificate per file) or from the
    explicit -Root/-HostsCA/-RelaysCA parameters. The class of an intermediate is
    decided only by the file it came from, never by its Subject (5.6).
#>

function Import-WrapPemCertificateList {
    <# Every certificate in a PEM file, as X509Certificate2[] (public only). #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw [System.IO.FileNotFoundException]::new("wrap: trust file not found: $Path", $Path) }
    $text = Get-Content -LiteralPath $Path -Raw
    $matchesList = [System.Text.RegularExpressions.Regex]::Matches(
        $text, '-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----',
        [System.Text.RegularExpressions.RegexOptions]::Singleline)
    $result = @()
    foreach ($m in $matchesList) {
        $b64 = ($m.Groups[1].Value -replace '\s', '')
        $der = [Convert]::FromBase64String($b64)
        $result += (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der))
    }
    return , ([System.Security.Cryptography.X509Certificates.X509Certificate2[]]$result)
}

function Get-WrapSingleCertificate {
    <#
        Load a certificate source that MUST hold exactly one certificate. $Source is
        an X509Certificate2 or a PEM path. Throws when a file holds more or fewer
        than one certificate (17.6).
    #>
    param([Parameter(Mandatory)]$Source, [string]$Label = 'certificate')
    if ($Source -is [System.Security.Cryptography.X509Certificates.X509Certificate2]) { return $Source }
    $certs = Import-WrapPemCertificateList -Path ([string]$Source)
    if ($certs.Count -ne 1) {
        throw "wrap: $Label file '$Source' holds $($certs.Count) certificates; exactly one is required"
    }
    return $certs[0]
}

function Test-WrapIssuedBy {
    <#
        True when $Intermediate chains to $Root by the chain build of 5.6 applied to
        the intermediate: ExtraStore = {root}, ChainElements.Count == 2, every status
        NoError/UntrustedRoot, and element 1's fp equals RootFp (17.6).
    #>
    param(
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Intermediate,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Root,
        [string]$RootFp
    )
    if ($RootFp -and (Get-WrapFingerprint -Certificate $Root) -ne $RootFp) { return $false }
    return [WrapClient.Pki]::IssuedBy($Intermediate, $Root)
}

function Resolve-WrapTrustMaterial {
    <#
        Build the per-connection validation configs from -TrustRoot or the explicit
        -Root/-HostsCA/-RelaysCA parameters. Returns a hashtable with RootFp,
        HostsIssuerFp, RelaysIssuerFp (null when no relay material), HostTrustChain,
        RelayTrustChain. Refuses (before any socket) on a missing required file, a
        file with more/fewer than one certificate, or an intermediate not issued by
        the Root (17.6). -RequireRelay demands relays-ca.crt.
    #>
    param(
        [string]$TrustRoot,
        $Root,
        $HostsCA,
        $RelaysCA,
        [switch]$RequireRelay
    )
    if ($TrustRoot) {
        if (-not (Test-Path -LiteralPath $TrustRoot -PathType Container)) {
            throw "wrap: -TrustRoot '$TrustRoot' is not a directory"
        }
        $rootSrc   = Join-Path $TrustRoot 'root.crt'
        $hostsSrc  = Join-Path $TrustRoot 'hosts-ca.crt'
        $relaysSrc = Join-Path $TrustRoot 'relays-ca.crt'
        if (-not (Test-Path -LiteralPath $rootSrc))  { throw "wrap: trust directory '$TrustRoot' is missing root.crt" }
        if (-not (Test-Path -LiteralPath $hostsSrc)) { throw "wrap: trust directory '$TrustRoot' is missing hosts-ca.crt" }
        if ($RequireRelay -and -not (Test-Path -LiteralPath $relaysSrc)) {
            throw "wrap: trust directory '$TrustRoot' is missing relays-ca.crt (required for relay mode)"
        }
        if (-not (Test-Path -LiteralPath $relaysSrc)) { $relaysSrc = $null }
    } else {
        if (-not $Root)    { throw 'wrap: -Root is required when -TrustRoot is not given' }
        if (-not $HostsCA) { throw 'wrap: -HostsCA is required when -TrustRoot is not given' }
        if ($RequireRelay -and -not $RelaysCA) { throw 'wrap: -RelaysCA is required for relay mode' }
        $rootSrc = $Root; $hostsSrc = $HostsCA; $relaysSrc = $RelaysCA
    }

    $rootCert  = Get-WrapSingleCertificate -Source $rootSrc  -Label 'root'
    $hostsCert = Get-WrapSingleCertificate -Source $hostsSrc -Label 'hosts-ca'
    $rootFp = Get-WrapFingerprint -Certificate $rootCert
    if (-not (Test-WrapIssuedBy -Intermediate $hostsCert -Root $rootCert -RootFp $rootFp)) {
        throw 'wrap: hosts-ca.crt is not issued by root.crt'
    }
    $result = @{
        RootCert        = $rootCert
        RootFp          = $rootFp
        HostsIssuerFp   = (Get-WrapFingerprint -Certificate $hostsCert)
        HostTrustChain  = @($hostsCert, $rootCert)
        RelaysIssuerFp  = $null
        RelayTrustChain = $null
    }
    if ($relaysSrc) {
        $relaysCert = Get-WrapSingleCertificate -Source $relaysSrc -Label 'relays-ca'
        if (-not (Test-WrapIssuedBy -Intermediate $relaysCert -Root $rootCert -RootFp $rootFp)) {
            throw 'wrap: relays-ca.crt is not issued by root.crt'
        }
        $result.RelaysIssuerFp  = Get-WrapFingerprint -Certificate $relaysCert
        $result.RelayTrustChain = @($relaysCert, $rootCert)
    }
    return $result
}

function Import-WrapClientCertificate {
    <#
        Load the agent leaf. $Certificate is an X509Certificate2 (returned as is), a
        PFX path (loaded with UserKeySet or MachineKeySet, never EphemeralKeySet), or
        a store thumbprint (selected from Cert:\CurrentUser\My or LocalMachine\My).
    #>
    param(
        [Parameter(Mandatory)]$Certificate,
        [System.Security.SecureString]$CertificatePassword,
        [switch]$MachineKeySet
    )
    if ($Certificate -is [System.Security.Cryptography.X509Certificates.X509Certificate2]) {
        return $Certificate
    }
    $value = [string]$Certificate
    if (Test-Path -LiteralPath $value -PathType Leaf) {
        $flags = if ($MachineKeySet) {
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::MachineKeySet
        } else {
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet
        }
        $flags = $flags -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet
        if ($CertificatePassword) {
            return (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $value, $CertificatePassword, $flags)
        }
        return (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $value, ([string]$null), $flags)
    }
    # Treat as a thumbprint: search user then machine personal stores.
    $thumb = ($value -replace '\s', '').ToUpperInvariant()
    foreach ($loc in @('CurrentUser', 'LocalMachine')) {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', $loc)
        try {
            $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
            $hit = $store.Certificates | Where-Object { $_.Thumbprint -eq $thumb }
            if ($hit) { return $hit[0] }
        } finally { $store.Close() }
    }
    throw "wrap: -Certificate '$value' is not a file and no certificate with that thumbprint was found"
}

function Import-WrapAccessFile {
    <#
        Reads an access file of `wrapd key new` / `wrapd key add` (5.12). Returns a hashtable with
        Name, HostUri, HostKey, Addresses and, for a .wrapkey file, Certificate (with its private
        key, usable by SChannel); Certificate is $null when the file holds no key.
    #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "wrap: access file '$Path' does not exist" }
    if ((Get-Item -LiteralPath $Path).Length -gt 65536) { throw "wrap: '$Path' is too large to be an access file" }
    $full = (Resolve-Path -LiteralPath $Path).ProviderPath
    try { $f = [WrapClient.Json]::Parse([IO.File]::ReadAllText($full)) }
    catch { throw "wrap: '$Path' is not a WRAP access file: $($_.Exception.Message)" }
    if ($f -isnot [hashtable] -or $f['wrap_access'] -ne 1 -or $f['host'] -isnot [hashtable]) {
        throw "wrap: '$Path' is not a WRAP access file this module understands"
    }
    $h = $f['host']
    if ([string]$h['uri'] -cnotmatch '^wrap://host/[A-Za-z0-9._-]+$') { throw "wrap: '$Path' names no valid host" }
    if ([string]$h['key'] -cnotmatch '^[0-9a-f]{64}$') { throw "wrap: '$Path' holds no valid host key" }
    $addresses = [string[]]@($h['addresses'] | Where-Object { $_ })
    if ($addresses.Count -eq 0) { throw "wrap: '$Path' names no host address" }
    $cert = $null
    if ($f['private_key'] -and $f['certificate']) {
        $cert = ConvertTo-WrapKeyCertificate -CertificatePem $f['certificate'] -KeyPem $f['private_key']
    }
    return @{
        Name = [string]$f['name']; HostUri = [string]$h['uri']; HostKey = [string]$h['key']
        Addresses = $addresses; Certificate = $cert
    }
}

function ConvertTo-WrapKeyCertificate {
    <#
        A certificate and its PKCS#8 ECDSA key (PEM) as an X509Certificate2 SChannel can sign with.
        SChannel needs a key in a key container, so the pair goes through an in-memory PFX; the
        container is temporary and goes away with the certificate object.
    #>
    param([Parameter(Mandatory)][string]$CertificatePem, [Parameter(Mandatory)][string]$KeyPem)
    $body = {
        param($pem, $label)
        $m = [regex]::Match($pem, "-----BEGIN $label-----(.*?)-----END $label-----", 'Singleline')
        if (-not $m.Success) { throw "wrap: the access file holds no $label" }
        return , [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))
    }
    $leaf = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, (& $body $CertificatePem 'CERTIFICATE'))
    $key = $null; $alg = $null; $joined = $null
    try {
        $key = [System.Security.Cryptography.CngKey]::Import((& $body $KeyPem 'PRIVATE KEY'), [System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
        # NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG, for the PFX step only.
        $key.SetProperty((New-Object System.Security.Cryptography.CngProperty('Export Policy', [BitConverter]::GetBytes(3), [System.Security.Cryptography.CngPropertyOptions]::None)))
        $alg = New-Object System.Security.Cryptography.ECDsaCng($key)
        $joined = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::CopyWithPrivateKey($leaf, [System.Security.Cryptography.ECDsa]$alg)
        $password = [guid]::NewGuid().ToString('N')
        $pfx = $joined.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $password)
        return (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $pfx, $password, ([System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet))
    } catch {
        throw "wrap: the access file's key cannot be used: $($_.Exception.Message)"
    } finally {
        foreach ($o in $joined, $alg, $key, $leaf) { if ($o) { $o.Dispose() } }
    }
}

function New-WrapCertSelectionCallback {
    <#
        A LocalCertificateSelectionCallback that always returns the configured leaf
        (17.2); SChannel must not be allowed to choose or send none. With no
        -Certificate it returns null: an enrollment connection presents none (5.10).
    #>
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
    return [WrapClient.ClientCertificateSelector]::new($Certificate).Callback
}
