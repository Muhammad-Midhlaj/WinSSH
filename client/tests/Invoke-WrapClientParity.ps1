<#
.SYNOPSIS
    wrap-client versus the WrapClient module against live dev hosts (PROTOCOL.md 20.2 tests 64, 65).

.DESCRIPTION
    Builds a New-WrapTestEnvironment.ps1 environment under -Root and checks, printing one line per
    check and exiting non-zero on any failure:

      * credentials both ways: a certificate paired by Request-WrapEnrollment (ECDSA and RSA) is used
        by `wrap-client --cert-thumbprint`; one enrolled by `wrap-client enroll --key-store cng`
        (ECDSA and RSA) is used by Connect-WrapSession -Certificate <thumbprint> on PowerShell 7 and
        on Windows PowerShell 5.1;
      * request bodies (17.7): the same execute calls (-Shell cmd with ^ & | < > ( ), quotes and
        %VAR%; -Shell powershell; -Program with arguments, environment, working directory, run-as,
        timeout and output cap; -RawCommandLine; -Stdin text in code page 850, in the host's code
        page and under -Shell cmd) through the module on both editions and through wrap-client:
        the host's ledger arg_digest (10.2: the canonical body, the op and the payload hash) of
        every request is identical, and equal to `wrap-client exec --dry-run`; exit codes and
        output are identical. -Shell pwsh is compared by digest only (dry-run against the module's
        own body builder) when pwsh.exe is not allowlisted (a Store install, see
        New-WrapTestEnvironment.ps1).

    Needs PowerShell 7, Windows PowerShell 5.1, and in -Bin: wrapd.exe, wrap-relay.exe,
    wrap-client.exe and examples\ledger-digest.exe (cargo build -p wrapd -p wrap-relay
    -p wrap-client --examples). It stops the listen host to read its ledger, and removes every
    certificate, CNG key and process it created.

.EXAMPLE
    pwsh client/tests/Invoke-WrapClientParity.ps1 -Root $env:TEMP\wrap-parity -Bin server\target\debug
#>
[CmdletBinding(DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Run')][string]$Root = (Join-Path ([System.IO.Path]::GetTempPath()) 'wrap-parity'),
    [Parameter(ParameterSetName = 'Run')][string]$Bin = (Join-Path $PSScriptRoot '..\..\server\target\debug'),
    # Internal: one edition's module calls (also run under Windows PowerShell 5.1).
    [Parameter(Mandatory, ParameterSetName = 'ModuleRun')][switch]$ModuleRun,
    [Parameter(Mandatory, ParameterSetName = 'ModuleRun')][string]$EnvJson,
    [Parameter(Mandatory, ParameterSetName = 'ModuleRun')][string]$Out
)
# This file is ASCII and Windows PowerShell 5.1 parses it (the -ModuleRun leg runs there).
$ErrorActionPreference = 'Stop'
$module = Join-Path $PSScriptRoot '..\WrapClient\WrapClient.psd1'

# The cases: the same call as an Invoke-RemoteExecute splat and as `wrap-client exec` arguments.
function Get-ParityCases([string]$Files) {
    $e = [string][char]0xE9; $u = [string][char]0xFC; $a = [string][char]0xE4
    $crlf = "`r`n"
    $cmdLine = 'echo "a&b|c<d>e(f)" & (echo par) | findstr "^p" & echo %OS%^&x & echo ^^done & set /a 6*7'
    $psLine = '$PSVersionTable.PSVersion.Major; "a&b" | Out-String; [string](6*7)'
    $pwshLine = '$x = 1; Write-Output "$x"'
    $cmdExe = 'C:\Windows\System32\cmd.exe'
    $stdin850 = $e + ' ' + $u + ' line' + $crlf + 'zweite ' + $a + $crlf
    $c = [ordered]@{}
    $c['shell-cmd'] = @{ Module = @{ Shell = 'cmd'; Command = $cmdLine }; Rust = @('--shell', 'cmd', '--', $cmdLine) }
    $c['shell-powershell'] = @{ Module = @{ Shell = 'powershell'; Command = $psLine }; Rust = @('--shell', 'powershell', '--', $psLine) }
    $c['shell-pwsh'] = @{ Module = @{ Shell = 'pwsh'; Command = $pwshLine }; Rust = @('--shell', 'pwsh', '--', $pwshLine); Pwsh = $true }
    $c['program-args'] = @{
        Module = @{ Program = $cmdExe; ArgumentList = @('/c', 'echo', 'x y', '"q"', 'back\slash\', '%WRAP_A%'); Env = @{ WRAP_B = '2'; WRAP_A = '1' }
            TimeoutSec = 30; WorkingDirectory = $Files; RunAs = 'restricted'; MaxOutputBytes = 100000; CodePage = 437 }
        Rust   = @('--program', $cmdExe, '--arg', '/c', '--arg', 'echo', '--arg', 'x y', '--arg', '"q"', '--arg', 'back\slash\', '--arg', '%WRAP_A%',
            '--env', 'WRAP_B=2', '--env', 'WRAP_A=1', '--exec-timeout', '30', '--cwd', $Files, '--run-as', 'restricted', '--max-output-bytes', '100000', '--codepage', '437')
    }
    $c['program-raw'] = @{
        Module = @{ Program = $cmdExe; RawCommandLine = '/c echo raw "x" & echo %WRAP_A%'; Env = @{ WRAP_A = '7' }; CodePage = 850 }
        Rust   = @('--program', $cmdExe, '--raw-cmdline', '/c echo raw "x" & echo %WRAP_A%', '--env', 'WRAP_A=7', '--codepage', '850')
    }
    $c['stdin-850'] = @{
        Module = @{ Program = $cmdExe; ArgumentList = @('/c', 'more'); Stdin = $stdin850; CodePage = 850 }
        Rust   = @('--program', $cmdExe, '--arg', '/c', '--arg', 'more', '--stdin-text', $stdin850, '--codepage', '850')
    }
    $c['stdin-hostcp'] = @{
        Module = @{ Program = $cmdExe; ArgumentList = @('/c', 'more'); Stdin = ($a + $crlf) }
        Rust   = @('--program', $cmdExe, '--arg', '/c', '--arg', 'more', '--stdin-text', ($a + $crlf))
        HostCp = $true
    }
    $c['stdin-shell'] = @{
        Module = @{ Shell = 'cmd'; Command = 'more'; Stdin = ($e + $crlf) }
        Rust   = @('--shell', 'cmd', '--stdin-text', ($e + $crlf), '--', 'more')
    }
    return $c
}

if ($ModuleRun) {
    # One edition: run the cases through the module and record job ids and results.
    # Not -Force: a loaded WrapClient cannot be removed (its OnRemove handler fails).
    if (-not (Get-Module WrapClient)) { Import-Module $module }
    $E = Get-Content -LiteralPath $EnvJson -Raw | ConvertFrom-Json
    $cases = Get-ParityCases -Files $E.Files
    $s = Connect-WrapSession -Host $E.ListenAddr -HostUri $E.HostUri -Certificate $E.AgentPfx -TrustRoot $E.Trust -Label 'parity'
    $result = [ordered]@{}
    try {
        foreach ($name in $cases.Keys) {
            $c = $cases[$name]
            if ($c.Pwsh -and -not $E.Pwsh) { continue }
            $p = $c.Module
            $r = Invoke-RemoteExecute @p -Session $s
            $result[$name] = [ordered]@{ job = [string]$r.JobId; exit = $r.ExitCode; reason = [string]$r.Reason; stdout = [string]$r.StdOut; stderr = [string]$r.StdErr }
        }
    } finally {
        Disconnect-WrapSession -Session $s
    }
    [System.IO.File]::WriteAllText($Out, ($result | ConvertTo-Json -Depth 5 -Compress), (New-Object System.Text.UTF8Encoding $false))
    return
}

if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'Invoke-WrapClientParity.ps1 runs under PowerShell 7 (it starts Windows PowerShell 5.1 itself)' }
$Bin = (Resolve-Path -LiteralPath $Bin).Path
$exe = Join-Path $Bin 'wrap-client.exe'
$digestExe = Join-Path $Bin 'examples\ledger-digest.exe'
foreach ($f in $exe, $digestExe) { if (-not (Test-Path -LiteralPath $f)) { throw "missing $f (cargo build -p wrap-client --examples)" } }
$ps51 = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$ps51ModulePath = "$env:USERPROFILE\Documents\WindowsPowerShell\Modules;C:\Program Files\WindowsPowerShell\Modules;$env:SystemRoot\system32\WindowsPowerShell\v1.0\Modules"
$results = [ordered]@{}
$thumbs = [System.Collections.Generic.List[string]]::new()
$keys = [System.Collections.Generic.List[string]]::new()

function Invoke-WrapClientExe([string[]]$Arguments) {
    # ArgumentList: each element arrives as one argv entry (no PowerShell native quoting rules).
    $psi = [System.Diagnostics.ProcessStartInfo]::new($exe)
    foreach ($x in $Arguments) { $psi.ArgumentList.Add($x) }
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.UseShellExecute = $false
    $psi.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $p = [System.Diagnostics.Process]::Start($psi)
    $errTask = $p.StandardError.ReadToEndAsync()
    $o = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    return [pscustomobject]@{ Code = $p.ExitCode; Out = $o; Err = $errTask.Result }
}

function Invoke-WindowsPowerShell([string]$Command) {
    $saved = $env:PSModulePath
    try {
        $env:PSModulePath = $ps51ModulePath
        return @(& $ps51 -NoProfile -ExecutionPolicy Bypass -Command $Command 2>&1 | ForEach-Object { "$_" })
    } finally { $env:PSModulePath = $saved }
}

try {
    & (Join-Path $PSScriptRoot 'New-WrapTestEnvironment.ps1') -Root $Root -Bin $Bin | Out-Null
    $envJson = Join-Path $Root 'env.json'
    $E = Get-Content -LiteralPath $envJson -Raw | ConvertFrom-Json
    $agentCrt = Join-Path $Root 'pki\leaves\ci-07.crt'
    $agentKey = Join-Path $Root 'pki\leaves\ci-07.key'
    $conn = @('--host', $E.ListenAddr, '--host-uri', $E.HostUri, '--trust-root', $E.Trust)
    if (-not (Get-Module WrapClient)) { Import-Module $module }

    function Approve([string]$Token) {
        # The token reaches `wrapd pair approve` on stdin, never on a command line.
        $o = $Token | & $E.Wrapd pair approve --ca-dir $E.CaDir --data-dir $E.ListenData --yes 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw "wrapd pair approve failed: $o" }
    }

    # ---- 65: credentials both ways ---------------------------------------------------------
    foreach ($alg in 'ECDSA', 'RSA') {
        $a = Request-WrapEnrollment -Host $E.ListenAddr -HostUri $E.HostUri -TrustRoot $E.Trust -Name "wrapcli-test-ps$($alg.ToLower())" `
            -KeyAlgorithm $alg -PollSeconds 1 -TimeoutSec 120 -PassThru -OnToken { param($Display, $Info) Approve $Display } `
            -OnKeyCreated { param($k) $keys.Add($k.KeyName) } 6>$null
        $thumbs.Add($a.Thumbprint)
        $r = Invoke-WrapClientExe (@('--json') + $conn + @('--cert-thumbprint', $a.Thumbprint, 'exec', '--shell', 'cmd', 'echo from-rust'))
        $v = $r.Out | ConvertFrom-Json
        $results["Request-WrapEnrollment ($alg) certificate used by wrap-client --cert-thumbprint"] = ($r.Code -eq 0 -and $v.ok -and $v.exit_code -eq 0 -and $v.stdout -eq "from-rust`r`n")
        if ($r.Code -ne 0) { Write-Host "  wrap-client: $($r.Out) $($r.Err)" }
    }
    $check = {
        param($Module, $HostAddr, $HostUri, $Trust, $Thumb)
        $ErrorActionPreference = 'Stop'
        if (-not (Get-Module WrapClient)) { Import-Module $Module }
        $s = Connect-WrapSession -Host $HostAddr -HostUri $HostUri -Certificate $Thumb -TrustRoot $Trust
        $x = Invoke-RemoteExecute -Shell cmd -Command 'echo from-module' -Session $s
        Disconnect-WrapSession -Session $s
        "$($x.ExitCode)|$($x.StdOut.Trim())"
    }
    foreach ($alg in 'ecdsa', 'rsa') {
        $keyName = "wrapcli-test-rs$alg-key"
        $keys.Add($keyName)
        $psi = [System.Diagnostics.ProcessStartInfo]::new($exe)
        foreach ($x in @('--json') + $conn + @('--timeout', '120', 'enroll', '--name', "wrapcli-test-rs$alg", '--key-store', 'cng', '--key-algorithm', $alg, '--key-name', $keyName, '--poll-seconds', '1')) {
            $psi.ArgumentList.Add($x)
        }
        $psi.RedirectStandardOutput = $true; $psi.UseShellExecute = $false
        $p = [System.Diagnostics.Process]::Start($psi)
        $ev = $p.StandardOutput.ReadLine() | ConvertFrom-Json
        Approve $ev.token
        $final = $p.StandardOutput.ReadToEnd(); $p.WaitForExit()
        $done = $final | ConvertFrom-Json
        if ($done.thumbprint) { $thumbs.Add($done.thumbprint) }
        $results["wrap-client enroll --key-store cng --key-algorithm $alg"] = ($p.ExitCode -eq 0 -and $done.ok)
        $o7 = & $check $module $E.ListenAddr $E.HostUri $E.Trust $done.thumbprint
        $results["wrap-client-enrolled ($alg) certificate used by Connect-WrapSession, PowerShell 7"] = ($o7 -eq '0|from-module')
        $o51 = Invoke-WindowsPowerShell "& { $check } '$module' '$($E.ListenAddr)' '$($E.HostUri)' '$($E.Trust)' '$($done.thumbprint)'"
        $results["wrap-client-enrolled ($alg) certificate used by Connect-WrapSession, Windows PowerShell 5.1"] = (($o51 | Select-Object -Last 1) -eq '0|from-module')
        if (($o51 | Select-Object -Last 1) -ne '0|from-module') { Write-Host "  5.1: $($o51 -join ' / ')" }
    }

    # ---- 64: request bodies -----------------------------------------------------------------
    $m7 = Join-Path $Root 'parity-module-7.json'
    $m51 = Join-Path $Root 'parity-module-51.json'
    & $PSCommandPath -ModuleRun -EnvJson $envJson -Out $m7
    $o = Invoke-WindowsPowerShell "& '$PSCommandPath' -ModuleRun -EnvJson '$envJson' -Out '$m51'"
    if (-not (Test-Path -LiteralPath $m51)) { throw "the Windows PowerShell 5.1 module run failed: $($o -join ' / ')" }
    $mod7 = Get-Content -LiteralPath $m7 -Raw | ConvertFrom-Json -AsHashtable
    $mod51 = Get-Content -LiteralPath $m51 -Raw | ConvertFrom-Json -AsHashtable
    $h = Invoke-WrapClientExe (@('--json') + $conn + @('--cert', $agentCrt, '--key', $agentKey, 'hello'))
    $hostCp = [string](($h.Out | ConvertFrom-Json).codepage)
    $cases = Get-ParityCases -Files $E.Files
    $rust = [ordered]@{}
    $dry = [ordered]@{}
    foreach ($name in $cases.Keys) {
        $c = $cases[$name]
        $extra = @(if ($c.HostCp) { '--codepage', $hostCp })
        $d = Invoke-WrapClientExe (@('--json', '--label', 'parity', 'exec', '--dry-run') + $c.Rust + $extra)
        $dry[$name] = ($d.Out | ConvertFrom-Json).arg_digest
        if ($c.Pwsh -and -not $E.Pwsh) { continue }
        $r = Invoke-WrapClientExe (@('--json', '--label', 'parity') + $conn + @('--cert', $agentCrt, '--key', $agentKey, 'exec') + $c.Rust)
        if ($r.Code -ne 0) { Write-Host "  wrap-client $name exit $($r.Code): $($r.Out) $($r.Err)" }
        $rust[$name] = $r.Out | ConvertFrom-Json -AsHashtable
    }
    # pwsh not allowlisted: compare the dry-run digest with the body the module's own builder
    # makes for the same call (Invoke-WrapExchange replaced inside the module scope).
    if (-not $E.Pwsh) {
        $mod = Get-Module WrapClient
        $captured = & $mod {
            param($Splat)
            $saved = ${function:script:Invoke-WrapExchange}
            try {
                ${function:script:Invoke-WrapExchange} = { param($Session, $Op, $Body, $Payload, $RequestId, $EventId, $OnRes, $OnEvt, $OnSend, $State)
                    if ($Op -eq 'execute') { $script:WrapParityCapture = @{ Body = $Body; Payload = $Payload } }
                    return $State }
                $fake = @{ State = 'alive'; HostCodepage = 437; Label = 'parity'; Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); Jobs = @{}; Cursors = @{}; InFlight = @{} }
                $null = Invoke-RemoteExecute @Splat -Session $fake
                $b = $script:WrapParityCapture
                $p = [byte[]]@(); if ($null -ne $b.Payload) { $p = [byte[]]$b.Payload }
                ($b.Body | ConvertTo-Json -Compress -Depth 10), [Convert]::ToBase64String($p)
            } finally { ${function:script:Invoke-WrapExchange} = $saved }
        } $cases['shell-pwsh'].Module
        # Canonical form for the comparison: keys sorted, null members dropped (10.2).
        function ConvertTo-Canonical($v) {
            if ($v -is [System.Collections.IDictionary]) {
                $o = [ordered]@{}
                foreach ($k in @($v.Keys | Sort-Object -CaseSensitive)) { if ($null -ne $v[$k]) { $o[$k] = ConvertTo-Canonical $v[$k] } }
                return $o
            }
            if ($v -is [System.Collections.IList]) { return , @(foreach ($x in $v) { ConvertTo-Canonical $x }) }
            return $v
        }
        $d = Invoke-WrapClientExe (@('--json', '--label', 'parity', 'exec', '--dry-run') + $cases['shell-pwsh'].Rust)
        $rv = $d.Out | ConvertFrom-Json -AsHashtable
        $mv = $captured[0] | ConvertFrom-Json -AsHashtable
        $same = (ConvertTo-Canonical $mv | ConvertTo-Json -Compress -Depth 10) -ceq (ConvertTo-Canonical $rv.body | ConvertTo-Json -Compress -Depth 10)
        $results['body shell-pwsh (module builder = wrap-client --dry-run; pwsh not allowlisted, not run)'] = ($same -and $captured[1] -ceq $rv.payload_base64)
        if (-not $same) { Write-Host "  module: $($captured[0])`n  wrap-client: $($rv.body | ConvertTo-Json -Compress)" }
    }

    # Stop the listen host and read a copy of its ledger.
    Get-CimInstance Win32_Process -Filter "Name='wrapd.exe'" |
        Where-Object { $_.CommandLine -and $_.CommandLine.Contains((Join-Path $Root 'host-listen\')) } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    Start-Sleep -Milliseconds 500
    $copy = Join-Path $Root 'ledger-copy'
    if (Test-Path -LiteralPath $copy) { Remove-Item -LiteralPath $copy -Recurse -Force }
    Copy-Item -LiteralPath (Join-Path $E.ListenData 'ledger') -Destination $copy -Recurse
    $ids = @(foreach ($name in $rust.Keys) { $mod7[$name].job; $mod51[$name].job; $rust[$name].job_id })
    $ledger = (& $digestExe $copy 'wrap://agent/ci-07' @ids) | ConvertFrom-Json -AsHashtable
    foreach ($name in $rust.Keys) {
        $l7 = $ledger[$mod7[$name].job]; $l51 = $ledger[$mod51[$name].job]; $lr = $ledger[$rust[$name].job_id]
        $sameDigest = $l7 -and $l51 -and $lr -and $l7.op -eq 'execute' -and
            ($l7.arg_digest -eq $lr.arg_digest) -and ($l51.arg_digest -eq $lr.arg_digest) -and ($lr.arg_digest -eq $dry[$name])
        $sameOut = ($mod7[$name].exit -eq $rust[$name].exit_code) -and ($mod51[$name].exit -eq $rust[$name].exit_code) -and
            ($mod7[$name].stdout -ceq $rust[$name].stdout) -and ($mod51[$name].stdout -ceq $rust[$name].stdout) -and
            ($mod7[$name].stderr -ceq $rust[$name].stderr) -and ($mod51[$name].stderr -ceq $rust[$name].stderr)
        $results["body $name (ledger arg_digest: module 7 = module 5.1 = wrap-client = dry-run $(if ($lr) { $lr.arg_digest.Substring(0, 12) }))"] = [bool]$sameDigest
        $results["result $name (exit code and output identical)"] = [bool]$sameOut
        if (-not $sameDigest) { Write-Host "  $name digests: 7=$($l7.arg_digest) 5.1=$($l51.arg_digest) wrap-client=$($lr.arg_digest) dry-run=$($dry[$name])" }
        if (-not $sameOut) { Write-Host "  $name module 7: $($mod7[$name] | ConvertTo-Json -Compress)`n  module 5.1: $($mod51[$name] | ConvertTo-Json -Compress)`n  wrap-client: $($rust[$name] | ConvertTo-Json -Compress)" }
    }
}
finally {
    foreach ($t in $thumbs | Where-Object { $_ }) {
        if (Test-Path -LiteralPath "Cert:\CurrentUser\My\$t") { Remove-Item -LiteralPath "Cert:\CurrentUser\My\$t" }
    }
    foreach ($k in $keys | Where-Object { $_ }) {
        if ([System.Security.Cryptography.CngKey]::Exists($k)) { [System.Security.Cryptography.CngKey]::Open($k).Delete() }
    }
    Get-CimInstance Win32_Process -Filter "Name='wrapd.exe' OR Name='wrap-relay.exe' OR Name='wrap-client.exe'" |
        Where-Object { $_.CommandLine -and $_.CommandLine.Contains($Root) } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}
$failed = 0
foreach ($r in $results.GetEnumerator()) {
    '{0}  {1}' -f $(if ($r.Value) { 'PASS' } else { $failed++; 'FAIL' }), $r.Key
}
$leftKeys = @($keys | Where-Object { [System.Security.Cryptography.CngKey]::Exists($_) }).Count
$leftCerts = @(Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -like '*wrapcli-test-*' }).Count
"$($results.Count) checks, $failed failed; left behind: $leftCerts certificates, $leftKeys keys"
if ($failed -or $leftKeys -or $leftCerts) { exit 1 }
