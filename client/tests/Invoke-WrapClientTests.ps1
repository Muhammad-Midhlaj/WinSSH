#requires -Version 5.1
<#
.SYNOPSIS
    End-to-end tests of the WrapClient module against real wrapd hosts.

.DESCRIPTION
    Runs on Windows PowerShell 5.1 and on PowerShell 7 against the environment that
    New-WrapTestEnvironment.ps1 started (env.json): a listen-mode host, a relay-mode host behind
    wrap-relay, and a direct-dial host that dials this machine. Every test is independent and
    prints PASS or FAIL; the exit code is the number of failures.
#>
[CmdletBinding()]
param(
    [string]$EnvFile = 'C:\wraptest\env.json',
    [string]$Module,
    [string[]]$Only
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 leaves $PSScriptRoot empty inside param() defaults.
if (-not $Module) { $Module = Join-Path $PSScriptRoot '..\WrapClient\WrapClient.psd1' }
# -File passes "a,b" as one string.
$Only = @($Only | Where-Object { $_ } | ForEach-Object { $_ -split ',' })
$E = Get-Content -LiteralPath $EnvFile -Raw | ConvertFrom-Json
Import-Module $Module -Force
$edition = "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"
Write-Host "WrapClient tests on $edition" -ForegroundColor Cyan

. (Join-Path $PSScriptRoot 'WrapTestHelpers.ps1')

function Connect-Listen([string]$Pfx = $E.AgentPfx) {
    $s = Connect-WrapSession -Host $E.ListenAddr -HostUri $E.HostUri -Certificate $Pfx -TrustRoot $E.Trust -Label 'wrapclient-tests'
    $script:Open += $s
    return $s
}
function New-RandomBytes([int]$Count) {
    $b = New-Object byte[] $Count
    $r = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $r.GetBytes($b) } finally { $r.Dispose() }
    return , $b
}
function Get-Sha256Hex([byte[]]$Bytes) {
    $h = [System.Security.Cryptography.SHA256]::Create()
    try { return (-join ($h.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') })) } finally { $h.Dispose() }
}
$cmd = 'C:\Windows\System32\cmd.exe'
$tag = $PSVersionTable.PSVersion.Major   # keeps the two editions' remote files apart

# --- Module surface and local checks ---------------------------------------------------------

Test-Case 'module exports the cmdlets of 17.6' {
    $names = (Get-Command -Module WrapClient).Name
    foreach ($n in 'Connect-WrapSession', 'Disconnect-WrapSession', 'Invoke-RemoteExecute', 'Get-RemoteFile',
        'Send-RemoteFile', 'Get-RemoteProcess', 'Stop-RemoteProcess', 'Send-RemoteInput', 'Test-WrapSession',
        'Get-WrapPolicy', 'Start-WrapListener', 'Wait-RemoteJob', 'Request-WrapEnrollment') {
        Assert-True ($names -contains $n) "exports $n"
    }
}

Test-Case 'exception hierarchy of 17.4' {
    Assert-True ([WrapClient.WrapIdConflictException]::new('x', 'id_conflict') -is [WrapClient.WrapOutcomeUnknownException]) 'id_conflict is an outcome-unknown exception'
    Assert-True ([WrapClient.WrapRetryableException]::new('x', 'busy').Retryable) 'retryable flag'
    $m = Get-Module WrapClient
    $ex = & $m { New-WrapErrorException -Err ([pscustomobject]@{ code = 'path_denied'; message = 'no' }) }
    Assert-True ($ex -is [WrapClient.WrapPolicyException]) 'path_denied maps to WrapPolicyException'
    Assert-Equal 'path_denied' $ex.Code 'Code'
}

Test-Case 'request ids are 32 hex with the time prefix of 7.3' {
    $m = Get-Module WrapClient
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $ids = & $m { 1..50 | ForEach-Object { New-WrapRequestId } }
    Assert-Equal 50 (@($ids | Sort-Object -Unique).Count) 'unique ids'
    foreach ($id in $ids) {
        Assert-True ($id -cmatch '^[0-9a-f]{32}$') "id format $id"
        $t = & $m { param($i) Get-WrapRequestIdTime -Id $i } $id
        Assert-True ([math]::Abs($t - $now) -lt 60000) 'embedded time'
    }
}

Test-Case 'JSON helpers coerce strings and numbers (7.5, 17.1 rule 6)' {
    $m = Get-Module WrapClient
    $r = & $m {
        $o = ConvertFrom-WrapJson -Json '{"label":"2026-10-27T10:00:00Z","n":5,"big":18446744073709551615,"ft":133000000000000000}'
        @{ Label = Get-WrapString -Object $o -Name 'label'; N = Get-WrapInt64 -Object $o -Name 'n'; Ft = Get-WrapUInt64 -Object $o -Name 'ft' }
    }
    Assert-True ($r.Label -is [string]) 'label stays a string'
    Assert-Equal '2026-10-27T10:00:00Z' $r.Label 'label text'
    Assert-True ($r.N -is [int64]) 'n is Int64'
    Assert-Equal ([uint64]133000000000000000) $r.Ft 'start_ft'
}

Test-Case 'output of another job that arrives during a call is kept for that job''s next call (11.3, local)' {
    $m = Get-Module WrapClient
    $r = & $m {
        $q = New-Object 'System.Collections.Concurrent.BlockingCollection[object]'
        $s = @{
            State = 'alive'; Sid = 's1'; MaxRetries = 0; HeartbeatMs = 20000
            Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
            Cursors = @{}; Jobs = @{}; Pending = @{}; InFlight = @{}
            Ssl = New-Object System.IO.MemoryStream; Lock = New-Object object; SeqHolder = @{ Seq = [int64]0 }
            Conn = @{ Queue = $q; LastActivityTicks = [DateTime]::UtcNow.Ticks; InflightIds = @() }
        }
        $job = New-WrapRequestId
        $s.Cursors[$job] = @{ stdout_seq = [int64]0; stderr_seq = [int64]0 }
        $frame = { param($json, [string]$text) @{ Env = (ConvertFrom-WrapJson -Json $json); Pay = [Text.Encoding]::ASCII.GetBytes($text) } }
        $out = { param($seq, $text) & $frame ('{"kind":"evt","op":"execute","id":"' + $job + '","evt":"output","body":{"channel":"stdout","seq":' + $seq + ',"codepage":65001}}') $text }

        # A heartbeat while the host replays the job after a resume: its events are kept, once each.
        $hb = New-WrapRequestId
        $q.Add((& $out 1 'a')); $q.Add((& $out 2 'b')); $q.Add((& $out 1 'a'))
        $q.Add((& $frame ('{"kind":"res","op":"heartbeat","id":"' + $hb + '","ok":true,"body":{}}') ''))
        $null = Invoke-WrapExchange -Session $s -Op 'heartbeat' -Body ([ordered]@{}) -RequestId $hb
        $kept = $s.Pending[$job].Frames.Count
        $cursorAfterHeartbeat = $s.Cursors[$job].stdout_seq

        # The job's stream_output delivers them first and asks only for what follows.
        $so = New-WrapRequestId
        $q.Add((& $frame ('{"kind":"res","op":"stream_output","id":"' + $so + '","ok":true,"body":{"state":"running","gap":false}}') ''))
        $q.Add((& $out 2 'b')); $q.Add((& $out 3 'c'))
        $q.Add((& $frame ('{"kind":"evt","op":"execute","id":"' + $job + '","evt":"exit","body":{"exit_code":0,"reason":"exited"}}') ''))
        $st = New-WrapJobCollector -Session $s -JobId $job -Codepage 65001
        $body = [ordered]@{ job_id = $job; stdout_seq = [int64]0; stderr_seq = [int64]0; detach = $false }
        $onSend = { param($state) $body['stdout_seq'] = [int64]$state.Session.Cursors[$state.JobId].stdout_seq }.GetNewClosure()
        $null = Invoke-WrapExchange -Session $s -Op 'stream_output' -Body $body -RequestId $so -EventId $job `
            -OnRes $script:WrapStreamOnRes -OnEvt $script:WrapJobOnEvt -OnSend $onSend -State $st
        $res = Complete-WrapJob -State $st
        @{ Kept = $kept; Cursor = $cursorAfterHeartbeat; Asked = $body['stdout_seq']; Out = $res.StdOut; Pending = $s.Pending.Count }
    }
    Assert-Equal 2 $r.Kept 'events kept during the heartbeat (a repeat replay not kept twice)'
    Assert-Equal 0 $r.Cursor 'cursor not advanced by kept events'
    Assert-Equal 2 $r.Asked 'stream_output asks after the kept events'
    Assert-Equal 'abc' $r.Out 'stdout complete, in order, nothing twice'
    Assert-Equal 0 $r.Pending 'nothing left kept after the job completed'
}

Test-Case 'a trust directory with a missing file is refused before any socket (17.6)' {
    $bad = Join-Path ([IO.Path]::GetTempPath()) "wrap-trust-$([guid]::NewGuid())"
    $null = New-Item -ItemType Directory $bad
    Copy-Item (Join-Path $E.Trust 'root.crt') $bad
    try {
        $err = $null
        try { Connect-WrapSession -Host $E.ListenAddr -HostUri $E.HostUri -Certificate $E.AgentPfx -TrustRoot $bad } catch { $err = $_ }
        Assert-True ($null -ne $err -and "$err" -match 'hosts-ca\.crt') "error names hosts-ca.crt: $err"
    } finally { Remove-Item $bad -Recurse -Force }
}

Test-Case 'a trust file with two certificates is refused (17.6)' {
    $bad = Join-Path ([IO.Path]::GetTempPath()) "wrap-trust-$([guid]::NewGuid())"
    $null = New-Item -ItemType Directory $bad
    Copy-Item (Join-Path $E.Trust 'root.crt') $bad
    $two = (Get-Content (Join-Path $E.Trust 'hosts-ca.crt') -Raw) + (Get-Content (Join-Path $E.Trust 'relays-ca.crt') -Raw)
    Set-Content -LiteralPath (Join-Path $bad 'hosts-ca.crt') -Value $two
    try {
        $err = $null
        try { Connect-WrapSession -Host $E.ListenAddr -HostUri $E.HostUri -Certificate $E.AgentPfx -TrustRoot $bad } catch { $err = $_ }
        Assert-True ($null -ne $err -and "$err" -match 'exactly one') "error: $err"
    } finally { Remove-Item $bad -Recurse -Force }
}

Test-Case 'enrollment: token, key and CSR are well-formed (5.10, local)' {
    $m = Get-Module WrapClient
    $t = & $m { New-WrapEnrollmentToken }
    Assert-True ($t.Token -cmatch '^[A-Z2-7]{52}$') "52 base32 characters: $($t.Token)"
    Assert-True ($t.Display -cmatch '^([A-Z2-7]{4}-){12}[A-Z2-7]{4}$') "display groups of four: $($t.Display)"
    Assert-Equal $t.Token (& $m { param($d) ConvertTo-WrapNormalizedToken -Token $d } (' ' + $t.Display.ToLowerInvariant())) 'normalisation'
    Assert-Equal 'MZXW6YTBOI' ([WrapClient.Enroll]::Base32([Text.Encoding]::ASCII.GetBytes('foobar'))) 'RFC 4648 vector'
    Assert-Equal 'my-laptop' (& $m { ConvertTo-WrapAgentName -Value 'My Laptop!!' }) 'default name sanitising'
    $key = & $m { param($n) New-WrapEnrollmentKey -Name $n } "WRAP agent test $([guid]::NewGuid().ToString('N'))"
    try {
        Assert-Equal 'None' ([string]$key.Key.ExportPolicy) 'key is not exportable'
        $csr = & $m { param($k) New-WrapEnrollmentCsr -Name 'enroll-test' -KeyInfo $k } $key
        Assert-True ($csr -match '^-----BEGIN CERTIFICATE REQUEST-----\n([A-Za-z0-9+/=]{1,64}\n)+-----END CERTIFICATE REQUEST-----\n$') 'PEM PKCS#10'
        $file = Join-Path ([IO.Path]::GetTempPath()) "wrap-csr-$([guid]::NewGuid()).pem"
        Set-Content -LiteralPath $file -Value $csr -NoNewline
        try {
            $dump = & certutil -dump $file 2>&1 | Out-String
            Assert-True ($dump -match 'wrap://agent/enroll-test') 'certutil sees the SAN URI'
            Assert-True ($dump -match 'CN=enroll-test' -and $dump -match 'OU=Agents') 'certutil sees the subject'
        } finally { Remove-Item $file -ErrorAction SilentlyContinue }
    } finally {
        & $m { param($k) Remove-WrapEnrollmentKey -KeyInfo $k } $key
    }
    Assert-True (-not [System.Security.Cryptography.CngKey]::Exists($key.Name, [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider)) 'key container deleted'
}

# --- Enrollment against the listen host (5.10) ------------------------------------------------

# The agent certificates and keys the enrollment tests create, removed by each test's finally.
function Remove-EnrolledCertificate([string]$Thumbprint) {
    if (-not $Thumbprint) { return }
    foreach ($c in @(Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq $Thumbprint })) {
        try {
            $k = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($c)
            if ($k -is [System.Security.Cryptography.ECDsaCng]) { $k.Key.Delete() }
        } catch { }
        Remove-Item -LiteralPath "Cert:\CurrentUser\My\$Thumbprint" -Force
    }
}
function Get-EnrollEndpoint {
    $m = Get-Module WrapClient
    return (& $m {
        param($E)
        $trust = Resolve-WrapTrustMaterial -TrustRoot $E.Trust
        @{
            Address          = ConvertTo-WrapAddress -Value $E.ListenAddr
            HostName         = Get-WrapUriName -Uri $E.HostUri
            ValidationConfig = @{ TrustChain = $trust.HostTrustChain; RootFp = $trust.RootFp; IssuerFp = $trust.HostsIssuerFp; ExpectedUri = $E.HostUri; Pins = @() }
        }
    } $E)
}

Test-Case 'enrollment: pair a new agent, approve with wrapd pair, open the first session (5.10)' {
    $name = "enroll-$tag-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    $shared = [hashtable]::Synchronized(@{ Token = $null; KeyName = $null })
    # The cmdlet runs in a background runspace (it blocks until the approval); the token comes
    # back through -OnToken, which the runspace defines itself.
    $rs = [runspacefactory]::CreateRunspace()
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript(@'
param($Module, $E, $Name, $Shared)
$ErrorActionPreference = 'Stop'
Import-Module $Module -Force
Request-WrapEnrollment -Host $E.ListenAddr -HostUri $E.HostUri -TrustRoot $E.Trust -Name $Name -TimeoutSec 120 -PollSeconds 1 -PassThru `
    -OnToken { param($d, $i) $Shared.KeyName = $i.KeyName; $Shared.Token = $d }
'@).AddArgument($Module).AddArgument($E).AddArgument($name).AddArgument($shared)
    $async = $ps.BeginInvoke()
    $thumb = $null
    try {
        $deadline = (Get-Date).AddSeconds(60)
        while (-not $shared.Token -and -not $async.IsCompleted -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }
        if ($async.IsCompleted -and -not $shared.Token) { $null = $ps.EndInvoke($async) }   # surfaces the error
        Assert-True ([bool]$shared.Token) 'the token was shown'
        Assert-True ($shared.Token -cmatch '^([A-Z2-7]{4}-){12}[A-Z2-7]{4}$') "token format $($shared.Token)"
        # The operator's side: approve the token on the host (the test passes it on the command
        # line; a person would let `wrapd pair approve` prompt for it). Windows PowerShell turns
        # a native stderr line into a terminating error under 2>&1 with ErrorActionPreference
        # Stop, so warnings from wrapd are collected with the preference relaxed.
        $eap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $out = & $E.Wrapd pair approve $shared.Token --ca-dir $E.CaDir --data-dir $E.ListenData --yes 2>&1 | ForEach-Object { "$_" } | Out-String
            $code = $LASTEXITCODE
        } finally { $ErrorActionPreference = $eap }
        Assert-True ($code -eq 0) "wrapd pair approve: $out"
        Assert-True ($out -notmatch 'warning: an earlier rule') "the pairing rule is the one that applies: $out"
        Assert-True ($out -match "wrap://agent/$name") "approve names the principal: $out"
        Assert-True ($out -match 'not_after:\s+\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC \(in 7 days\)') "approve shows the expiry as a date: $out"
        Assert-True ($out -match '(?m)^edit:\s+this starting rule') "approve says the rule is a starting point to edit: $out"
        $deadline = (Get-Date).AddSeconds(60)
        while (-not $async.IsCompleted -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }
        Assert-True $async.IsCompleted 'the cmdlet finished after the approval'
        $r = @($ps.EndInvoke($async))[0]
        Assert-True ($null -ne $r) 'a result came back'
        $thumb = $r.Thumbprint
        Assert-Equal "wrap://agent/$name" $r.Principal 'principal'
        $stored = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq $thumb }
        Assert-True ($null -ne $stored -and $stored.HasPrivateKey) 'certificate with key in Cert:\CurrentUser\My'
        Assert-True (($r.NotAfter - (Get-Date)).TotalDays -le 30.1) 'lifetime within the 5.2 maximum'
        # The first ordinary session with the new credential: the pairing rule allows cmd.exe.
        $s = Connect-WrapSession -Host $E.ListenAddr -HostUri $E.HostUri -Certificate $thumb -TrustRoot $E.Trust -Label 'enrolled'
        $script:Open += $s
        Assert-Equal "wrap://agent/$name" $s.Principal 'session principal'
        $x = Invoke-RemoteExecute -Session $s -Program $cmd -ArgumentList '/c', 'echo enrolled'
        Assert-Equal "enrolled`r`n" $x.StdOut 'stdout'
        # One-time pickup: the issued record is gone after the first poll that got it.
        $m = Get-Module WrapClient
        $ep = Get-EnrollEndpoint
        $norm = [WrapClient.Enroll]::Normalize($shared.Token)
        $null = Assert-Throws ([WrapClient.WrapNotFoundException]) {
            & $m { param($ep, $t) Invoke-WrapEnrollmentRequest -Endpoint $ep -Op 'enroll_poll' -Body ([ordered]@{ token = $t }) } $ep $norm
        } 'not_found'
    } finally {
        try { if (-not $async.IsCompleted) { $ps.Stop() } } catch { }
        $ps.Dispose(); $rs.Dispose()
        Remove-EnrolledCertificate $thumb
        if ($shared.KeyName -and [System.Security.Cryptography.CngKey]::Exists($shared.KeyName, [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider)) {
            [System.Security.Cryptography.CngKey]::Open($shared.KeyName, [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider).Delete()
        }
    }
}

Test-Case 'enrollment: a poll with an unknown token is not_found (5.10)' {
    $m = Get-Module WrapClient
    $ep = Get-EnrollEndpoint
    $null = Assert-Throws ([WrapClient.WrapNotFoundException]) {
        & $m { param($ep) $t = New-WrapEnrollmentToken; Invoke-WrapEnrollmentRequest -Endpoint $ep -Op 'enroll_poll' -Body ([ordered]@{ token = $t.Token }) } $ep
    } 'not_found'
}

Test-Case 'enrollment: hello on a certificate-less connection is refused and the connection closes (5.10, 12.8)' {
    $m = Get-Module WrapClient
    $ep = Get-EnrollEndpoint
    $ex = $null
    try {
        & $m { param($ep) Invoke-WrapEnrollmentRequest -Endpoint $ep -Op 'hello' -Body ([ordered]@{ version = 1; client = 'test'; label = ''; resume_sid = $null; resume_streams = @(); features = @() }) } $ep
    } catch { $ex = $_.Exception }
    # Either an auth_failed response or the host simply closing the connection.
    Assert-True (($ex -is [WrapClient.WrapAuthException] -and $ex.Code -eq 'auth_failed') -or $ex -is [System.IO.IOException] -or $ex -is [System.IO.EndOfStreamException]) "refused: $($ex.GetType().FullName): $($ex.Message)"
    # A second frame on the same connection is not possible: the host has closed it.
    $c = & $m { param($ep) Connect-WrapEnrollmentTransport -Address $ep.Address -ValidationConfig $ep.ValidationConfig -HostName $ep.HostName } $ep
    try {
        $closed = $false
        try {
            $null = & $m { param($c) Invoke-WrapControlRequest -Stream $c.Ssl -SeqHolder $c.SeqHolder -Lock $c.Lock -Op 'list_processes' -Body ([ordered]@{ scope = 'session' }) -TimeoutMs 10000 } $c
        } catch { $closed = $true }
        Assert-True $closed 'a non-enroll op got no success response'
        $eof = $false
        try { $null = & $m { param($c) Read-WrapFrame -Stream $c.Ssl } $c } catch { $eof = $true }
        Assert-True $eof 'the connection is closed afterwards'
    } finally { & $m { param($c) Close-WrapEnrollmentTransport -Conn $c } $c }
}

Test-Case 'enrollment: a host without [enroll] is reported as such, and the key is deleted (5.10, 17.6)' {
    $created = [hashtable]::Synchronized(@{ Name = $null; Provider = $null })
    $ex = $null
    try {
        Request-WrapEnrollment -Host $E.NoEnrollAddr -HostUri $E.HostUri -TrustRoot $E.Trust -Name "noenroll-$tag" -TimeoutSec 30 `
            -OnKeyCreated ({ param($k) $created.Name = $k.KeyName; $created.Provider = $k.KeyProvider }.GetNewClosure()) `
            -OnToken { param($d, $i) throw 'no token may be shown' }
    } catch { $ex = $_.Exception }
    Assert-True ($ex -is [WrapClient.WrapAuthException]) "WrapAuthException, not a bare socket error: $(if ($ex) { $ex.GetType().FullName + ': ' + $ex.Message })"
    Assert-Equal 'auth_failed' $ex.Code 'code'
    Assert-True ($ex.Message -match '\[enroll\] enabled = true') "names [enroll]: $($ex.Message)"
    Assert-True ([bool]$created.Name) '-OnKeyCreated ran before anything was sent'
    $prov = New-Object System.Security.Cryptography.CngProvider($created.Provider)
    $left = [System.Security.Cryptography.CngKey]::Exists($created.Name, $prov)
    if ($left) { [System.Security.Cryptography.CngKey]::Open($created.Name, $prov).Delete() }
    Assert-True (-not $left) 'the key container was deleted'
}

Test-Case 'enrollment: the token banner says when the command stops waiting before the host does (17.6)' {
    $iv = $null
    $ex = $null
    $key = [hashtable]::Synchronized(@{ Name = $null; Provider = $null })
    try {
        Request-WrapEnrollment -Host $E.ListenAddr -HostUri $E.HostUri -TrustRoot $E.Trust -Name "banner-$tag-$([guid]::NewGuid().ToString('N').Substring(0, 6))" `
            -TimeoutSec 6 -PollSeconds 1 -InformationVariable iv -OnKeyCreated ({ param($k) $key.Name = $k.KeyName; $key.Provider = $k.KeyProvider }.GetNewClosure())
    } catch { $ex = $_.Exception }
    $text = ($iv | ForEach-Object { "$_" }) -join "`n"
    Assert-True ($ex -is [WrapClient.WrapRetryableException] -and $ex.Code -eq 'timeout') "times out: $(if ($ex) { $ex.Message })"
    Assert-True ($text -match 'this command waits about \d+ s for the approval; the host keeps the request for about 15 min') "banner: $text"
    Assert-True ($text -match 'wrapd pair approve [A-Z2-7]{4}-') "banner shows the approve command: $text"
    $prov = New-Object System.Security.Cryptography.CngProvider($key.Provider)
    Assert-True (-not [System.Security.Cryptography.CngKey]::Exists($key.Name, $prov)) 'the key container was deleted after the timeout'
}

# --- Listen mode: session ---------------------------------------------------------------------

Test-Case 'connect, hello and policy (9.1)' {
    $s = Connect-Listen
    Assert-Equal 'alive' $s.State 'state'
    Assert-Equal 'wrap://agent/ci-07' $s.Principal 'principal'
    Assert-Equal $E.ServiceProfile $s.ServiceProfile 'service profile'
    Assert-True ($s.Sid -cmatch '^[0-9a-f]{32}$') 'sid'
    $p = Get-WrapPolicy -Session $s
    Assert-True ($p.ExecAllowlist -contains $cmd) 'cmd.exe allowlisted'
    Assert-True ($p.AllowedVerbs -contains 'execute') 'execute allowed'
    Assert-True (Test-WrapSession -Session $s) 'heartbeat'
}

Test-Case 'jobs run as the policy''s default identity (16.3)' {
    $s = Connect-Listen
    $who = (Invoke-RemoteExecute -Session $s -Shell cmd -Command 'whoami').StdOut.Trim().ToLowerInvariant()
    if ($E.ListenHost -eq 'Service' -and $E.ServiceProfile -eq 'system') {
        Assert-True ($who.EndsWith('\wraprunner')) "runs as WrapRunner: $who"
    } else {
        Assert-True ($who -and -not $who.EndsWith('\wraprunner')) "runs as the service account (restricted): $who"
    }
}

Test-Case 'a host presenting another name is rejected (5.6)' {
    $ex = Assert-Throws ([WrapClient.WrapAuthException]) {
        Connect-WrapSession -Host $E.ListenAddr -HostUri 'wrap://host/other-01' -Certificate $E.AgentPfx -TrustRoot $E.Trust
    } 'auth_failed'
    Assert-True ($ex.Message -match 'wrap://host/build-07' -and $ex.Message -match 'other-01') "message: $($ex.Message)"
}

Test-Case 'a pinned host with the wrong pin is rejected (5.4)' {
    $null = Assert-Throws ([WrapClient.WrapAuthException]) {
        Connect-WrapSession -Host $E.ListenAddr -HostUri $E.HostUri -Certificate $E.AgentPfx -TrustRoot $E.Trust -HostPin ('0' * 64)
    } 'auth_failed'
}

Test-Case 'disconnect ends the session; later calls fail' {
    $s = Connect-Listen
    Disconnect-WrapSession -Session $s
    Assert-Equal 'closed' $s.Session.State 'state'
    Assert-True (-not (Test-WrapSession -Session $s)) 'heartbeat on a closed session'
    $null = Assert-Throws ([WrapClient.WrapException]) { Invoke-RemoteExecute -Session $s -Shell cmd -Command 'ver' }
}

# --- execute ----------------------------------------------------------------------------------

Test-Case 'execute a program and collect stdout, stderr and the exit code (9.2)' {
    $s = Connect-Listen
    $r = Invoke-RemoteExecute -Session $s -Program $cmd -ArgumentList '/c', 'echo hello& echo oops 1>&2& exit 7'
    Assert-Equal "hello`r`n" $r.StdOut 'stdout'
    Assert-Equal "oops `r`n" $r.StdErr 'stderr'
    Assert-Equal 7 $r.ExitCode 'exit code'
    Assert-Equal 'exited' $r.Reason 'reason'
    Assert-True ($r.JobId -cmatch '^[0-9a-f]{32}$') 'job id'
    Assert-True ($r.Pid -gt 0) 'pid'
}

Test-Case '-Shell cmd, powershell and pwsh return UTF-8 output (17.7)' {
    $s = Connect-Listen
    $text = "h$([char]0xE9)llo $([char]0x2713)"
    $r = Invoke-RemoteExecute -Session $s -Shell cmd -Command "echo $text"
    Assert-Equal "$text`r`n" $r.StdOut 'cmd'
    $r = Invoke-RemoteExecute -Session $s -Shell powershell -Command "Write-Output ('h' + [char]0xE9 + 'llo ' + [char]0x2713)"
    Assert-Equal "$text`r`n" $r.StdOut 'powershell'
    if (-not $E.Pwsh) {
        Write-Host '      note: no pwsh.exe the job accounts can run (only a packaged Store/winget install); -Shell pwsh not checked' -ForegroundColor Yellow
        return
    }
    $r = Invoke-RemoteExecute -Session $s -Shell pwsh -Command "Write-Output ('h' + [char]0xE9 + 'llo ' + [char]0x2713)"
    Assert-Equal "$text`r`n" $r.StdOut 'pwsh'
}

Test-Case '-Env passes allowed variables (9.2, 13.3)' {
    $s = Connect-Listen
    $r = Invoke-RemoteExecute -Session $s -Shell cmd -Command 'echo %WRAP_ANSWER%' -Env @{ WRAP_ANSWER = '42' }
    Assert-Equal "42`r`n" $r.StdOut 'stdout'
}

Test-Case '-Stdin feeds an inline payload (9.2)' {
    $s = Connect-Listen
    $r = Invoke-RemoteExecute -Session $s -Shell cmd -Command 'findstr "^"' -Stdin "one`r`ntwo`r`n"
    Assert-Equal "one`r`ntwo`r`n" $r.StdOut 'echoed stdin'
}

Test-Case '-Stream delivers chunks as they arrive and still returns the result' {
    $s = Connect-Listen
    $chunks = New-Object System.Collections.Generic.List[object]
    $r = Invoke-RemoteExecute -Session $s -Shell cmd -Command 'for /l %i in (1,1,3) do @(echo line%i& ping -n 2 127.0.0.1 >nul)' -Stream { $chunks.Add($_) }
    Assert-True ($chunks.Count -ge 2) "several chunks (got $($chunks.Count))"
    Assert-Equal $r.StdOut (-join ($chunks | ForEach-Object Text)) 'chunks add up to StdOut'
    Assert-Equal "line1`r`nline2`r`nline3`r`n" $r.StdOut 'stdout'
}

Test-Case 'a timeout ends the job with reason timed_out (12.1)' {
    $s = Connect-Listen
    $r = Invoke-RemoteExecute -Session $s -Shell cmd -Command 'ping -n 30 127.0.0.1 >nul' -TimeoutSec 2
    Assert-Equal 'timed_out' $r.Reason 'reason'
}

Test-Case '-StdinStream, Send-RemoteInput and Wait-RemoteJob (9.3, 9.4)' {
    $s = Connect-Listen
    $job = Invoke-RemoteExecute -Session $s -Shell cmd -Command 'findstr "^"' -StdinStream
    Assert-True ($job.JobId -cmatch '^[0-9a-f]{32}$') 'job handle'
    $w = Send-RemoteInput -Session $s -JobId $job.JobId -Text 'first' -NewLine
    Assert-Equal 7 $w.BytesWritten 'bytes written'
    $w = Send-RemoteInput -Session $s -JobId $job.JobId -Text 'second' -NewLine -Close
    Assert-True $w.Closed 'stdin closed'
    $r = $job | Wait-RemoteJob -Session $s
    Assert-Equal "first`r`nsecond`r`n" $r.StdOut 'stdout'
    Assert-Equal 'exited' $r.Reason 'reason'
}

Test-Case 'Get-RemoteProcess and Stop-RemoteProcess -Id with the start-time guard (9.7, 9.8)' {
    $s = Connect-Listen
    $job = Invoke-RemoteExecute -Session $s -Shell cmd -Command 'ping -n 60 127.0.0.1 >nul' -NoWait
    $ping = $null
    $deadline = (Get-Date).AddSeconds(10)
    while (-not $ping -and (Get-Date) -lt $deadline) {
        $ping = Get-RemoteProcess -Session $s | Where-Object { $_.Name -ieq 'PING.EXE' } | Select-Object -First 1
        if (-not $ping) { Start-Sleep -Milliseconds 200 }
    }
    Assert-True ($null -ne $ping) 'ping.exe listed in the session'
    Assert-True ($ping.InSession) 'in_session'
    Assert-True ($ping.StartFt -gt 0) 'start_ft'
    $k = Stop-RemoteProcess -Session $s -Id $ping.Id
    Assert-True ($k.Killed -contains $ping.Id) "killed $($k.Killed -join ',')"
    $r = Wait-RemoteJob -Session $s -JobId $job.JobId
    Assert-True ($r.Reason -in 'exited', 'killed') "job ended ($($r.Reason))"
}

Test-Case 'Stop-RemoteProcess -JobId kills a running job (9.8)' {
    $s = Connect-Listen
    $job = Invoke-RemoteExecute -Session $s -Shell cmd -Command 'ping -n 60 127.0.0.1 >nul' -NoWait
    $k = $job | Stop-RemoteProcess -Session $s
    Assert-True ($k.Killed.Count -ge 1) 'something was killed'
    $r = Wait-RemoteJob -Session $s -JobId $job.JobId
    Assert-Equal 'killed' $r.Reason 'reason'
}

Test-Case 'a program outside the allowlist is policy_denied (13.5)' {
    $s = Connect-Listen
    $null = Assert-Throws ([WrapClient.WrapPolicyException]) {
        Invoke-RemoteExecute -Session $s -Program 'C:\Windows\System32\whoami.exe'
    } 'policy_denied'
}

# --- Resume (17.5) ----------------------------------------------------------------------------

Test-Case 'a dropped connection mid-execute resumes and re-attaches without duplicates (17.5, 11.3)' {
    $s = Connect-Listen
    $sid = $s.Sid
    $dropped = @{ Done = $false }
    $sess = $s.Session
    $r = Invoke-RemoteExecute -Session $s -Shell cmd -Command 'for /l %i in (1,1,4) do @(echo tick%i& ping -n 2 127.0.0.1 >nul)' -Stream {
        if (-not $dropped.Done) {
            $dropped.Done = $true
            $sess.Socket.Close()      # the transport dies under the call
        }
    }
    Assert-True $dropped.Done 'the connection was dropped'
    Assert-Equal "tick1`r`ntick2`r`ntick3`r`ntick4`r`n" $r.StdOut 'every line exactly once'
    Assert-Equal 'exited' $r.Reason 'reason'
    Assert-Equal $sid $s.Session.Sid 'same session after resume'
    Assert-True $s.Session.LastResumed 'hello said resumed:true'
}

Test-Case 'a dropped idle connection is resumed on the next call' {
    $s = Connect-Listen
    $s.Session.Socket.Close()
    Start-Sleep -Milliseconds 300
    $r = Invoke-RemoteExecute -Session $s -Shell cmd -Command 'echo again'
    Assert-Equal "again`r`n" $r.StdOut 'stdout'
}

# --- Files ------------------------------------------------------------------------------------

Test-Case 'Send-RemoteFile and Get-RemoteFile round-trip 3 MiB with SHA-256 (9.5, 9.6)' {
    $s = Connect-Listen
    $data = New-RandomBytes (3 * 1048576 + 12345)
    $local = Join-Path ([IO.Path]::GetTempPath()) "wrap-up-$([guid]::NewGuid()).bin"
    $back = "$local.back"
    [IO.File]::WriteAllBytes($local, $data)
    try {
        $remote = Join-Path $E.Files "big-$tag.bin"
        $w = Send-RemoteFile -Session $s -Path $local -Destination $remote -Mode Overwrite
        Assert-True $w.Committed 'committed'
        Assert-Equal ([int64]$data.Length) $w.BytesWritten 'bytes'
        Assert-Equal (Get-Sha256Hex $data) $w.Sha256 'sha256'
        $f = Get-RemoteFile -Session $s -Path $remote -Destination $back
        Assert-Equal ([int64]$data.Length) $f.Length 'downloaded length'
        Assert-Equal (Get-Sha256Hex $data) (Get-Sha256Hex ([IO.File]::ReadAllBytes($back))) 'downloaded content'
        Assert-True (-not (Test-Path "$back.wrap-part")) 'no part file left'
    } finally { Remove-Item $local, $back -ErrorAction SilentlyContinue }
}

Test-Case 'empty files, -AsBytes, CreateNew and Append (9.6)' {
    $s = Connect-Listen
    $empty = Join-Path ([IO.Path]::GetTempPath()) "wrap-empty-$([guid]::NewGuid()).txt"
    [IO.File]::WriteAllBytes($empty, [byte[]]@())
    $abc = Join-Path ([IO.Path]::GetTempPath()) "wrap-abc-$([guid]::NewGuid()).txt"
    [IO.File]::WriteAllText($abc, 'abc')
    try {
        $remote = Join-Path $E.Files "small-$tag-$([guid]::NewGuid()).txt"
        $w = Send-RemoteFile -Session $s -Path $empty -Destination $remote
        Assert-True $w.Committed 'empty committed'
        $back = Get-RemoteFile -Session $s -Path $remote -AsBytes
        Assert-True ($back -is [byte[]]) 'one byte[] comes back'
        Assert-Equal 0 $back.Length 'empty read back'
        $null = Assert-Throws ([WrapClient.WrapExistsException]) { Send-RemoteFile -Session $s -Path $abc -Destination $remote -Mode CreateNew } 'exists'
        $null = Send-RemoteFile -Session $s -Path $abc -Destination $remote -Mode Append
        $null = Send-RemoteFile -Session $s -Path $abc -Destination $remote -Mode Append
        $bytes = Get-RemoteFile -Session $s -Path $remote -AsBytes
        Assert-Equal 'abcabc' ([Text.Encoding]::ASCII.GetString($bytes)) 'appended content'
    } finally { Remove-Item $empty, $abc -ErrorAction SilentlyContinue }
}

Test-Case 'paths outside the roots and missing files map to typed exceptions (13.4, 17.4)' {
    $s = Connect-Listen
    $null = Assert-Throws ([WrapClient.WrapPolicyException]) { Get-RemoteFile -Session $s -Path 'C:\Windows\win.ini' -AsBytes } 'path_denied'
    $null = Assert-Throws ([WrapClient.WrapNotFoundException]) { Get-RemoteFile -Session $s -Path (Join-Path $E.Files 'missing.bin') -AsBytes } 'not_found'
    $local = Join-Path ([IO.Path]::GetTempPath()) "wrap-x-$([guid]::NewGuid()).txt"
    [IO.File]::WriteAllText($local, 'x')
    try {
        $null = Assert-Throws ([WrapClient.WrapPolicyException]) { Send-RemoteFile -Session $s -Path $local -Destination 'C:\Windows\wrap-test.txt' } 'path_denied'
    } finally { Remove-Item $local -ErrorAction SilentlyContinue }
}

# --- Relay mode (4.3, 14, 14.10) ---------------------------------------------------------------

Test-Case 'relay mode: TLS-in-TLS session through wrap-relay' {
    $s = $null
    $deadline = (Get-Date).AddSeconds(30)
    while (-not $s) {
        try {
            $s = Connect-WrapSession -Mode Relay -Host $E.HostUri -Relay $E.RelayAddr -RelayUri $E.RelayUri -Certificate $E.AgentPfx -TrustRoot $E.Trust
        } catch {
            # The relay-mode host may still be registering.
            if ((Get-Date) -gt $deadline) { throw }
            Start-Sleep -Milliseconds 500
        }
    }
    $script:Open += $s
    Assert-Equal 'Relay' $s.Mode 'mode'
    $r = Invoke-RemoteExecute -Session $s -Shell cmd -Command 'echo via relay'
    Assert-Equal "via relay`r`n" $r.StdOut 'stdout'
}

Test-Case 'relay mode: a relay presenting another name is rejected (5.6)' {
    $null = Assert-Throws ([WrapClient.WrapAuthException]) {
        Connect-WrapSession -Mode Relay -Host $E.HostUri -Relay $E.RelayAddr -RelayUri 'wrap://relay/other-01' -Certificate $E.AgentPfx -TrustRoot $E.Trust
    } 'auth_failed'
}

# --- Direct dial (4.2) -------------------------------------------------------------------------

Test-Case 'direct-dial: -Mode Wait accepts the host''s dial' {
    $s = Connect-WrapSession -Mode Wait -ListenPort $E.DialPort -Host $E.HostUri -Certificate $E.AgentPfx -TrustRoot $E.Trust -TimeoutSec 90
    $script:Open += $s
    Assert-Equal 'Wait' $s.Mode 'mode'
    $r = Invoke-RemoteExecute -Session $s -Shell cmd -Command 'echo dialled'
    Assert-Equal "dialled`r`n" $r.StdOut 'stdout'
}

Test-Case 'direct-dial: an agent other than the endpoint principal is refused (4.2, test 53)' {
    $null = Assert-Throws ([WrapClient.WrapAuthException]) {
        Connect-WrapSession -Mode Wait -ListenPort $E.DialPort -Host $E.HostUri -Certificate $E.IntruderPfx -TrustRoot $E.Trust -TimeoutSec 90
    }
}

Test-Case 'direct-dial: Start-WrapListener hands out a session' {
    $s = Start-WrapListener -ListenPort $E.DialPort -Host $E.HostUri -Certificate $E.AgentPfx -TrustRoot $E.Trust -Count 1 -TimeoutSec 90
    $script:Open += $s
    $r = Invoke-RemoteExecute -Session $s -Shell cmd -Command 'echo listener'
    Assert-Equal "listener`r`n" $r.StdOut 'stdout'
}

# --- Summary -----------------------------------------------------------------------------------
exit (Complete-TestRun $edition)
