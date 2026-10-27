<#
    Assertions and the test runner shared by the WrapClient and host suites. Dot-source it into a
    test script that defines $Only (wildcard name filters, may be empty) before calling Test-Case.

    Plain assertions rather than Pester: the same files must run unchanged on Windows PowerShell
    5.1 (Pester 3) and PowerShell 7 (Pester 5), whose syntaxes differ.
#>

$script:Results = New-Object System.Collections.Generic.List[object]
$script:Open = @()

function Test-Case([string]$Name, [scriptblock]$Body) {
    if ($Only -and -not ($Only | Where-Object { $Name -like $_ })) { return }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        & $Body
        $script:Results.Add([pscustomobject]@{ Name = $Name; Ok = $true; Ms = $sw.ElapsedMilliseconds; Error = $null })
        Write-Host ("PASS  {0} ({1} ms)" -f $Name, $sw.ElapsedMilliseconds) -ForegroundColor Green
    } catch {
        $msg = "$($_.Exception.GetType().FullName): $($_.Exception.Message)`n$($_.ScriptStackTrace)"
        $script:Results.Add([pscustomobject]@{ Name = $Name; Ok = $false; Ms = $sw.ElapsedMilliseconds; Error = $msg })
        Write-Host ("FAIL  {0}`n      {1}" -f $Name, ($msg -replace "`n", "`n      ")) -ForegroundColor Red
    } finally {
        foreach ($s in @($script:Open)) { try { Disconnect-WrapSession -Session $s } catch { } }
        $script:Open = @()
    }
}

function Assert-Equal($Expected, $Actual, [string]$What = 'value') {
    if ($Expected -is [string] -or $Actual -is [string]) {
        if ([string]$Expected -cne [string]$Actual) {
            $cp = { param($t) (([string]$t).ToCharArray() | ForEach-Object { '{0:X4}' -f [int]$_ }) -join ' ' }
            throw "${What}: expected <$Expected>, got <$Actual>`n  expected U+ $(& $cp $Expected)`n  actual   U+ $(& $cp $Actual)"
        }
    } elseif ($Expected -ne $Actual) { throw "${What}: expected <$Expected>, got <$Actual>" }
}

function Assert-True([bool]$Condition, [string]$What) { if (-not $Condition) { throw "assertion failed: $What" } }

function Assert-Throws([type]$Type, [scriptblock]$Body, [string]$Code) {
    try { & $Body } catch {
        $ex = $_.Exception
        if (-not ($ex -is $Type)) { throw "expected $($Type.FullName), got $($ex.GetType().FullName): $($ex.Message)" }
        if ($Code -and $ex.Code -ne $Code) { throw "expected code $Code, got $($ex.Code): $($ex.Message)" }
        return $ex
    }
    throw "expected $($Type.FullName), nothing was thrown"
}

function Complete-TestRun([string]$Title) {
    <# Prints the summary line and returns the number of failures (the script's exit code). #>
    $failed = @($script:Results | Where-Object { -not $_.Ok })
    Write-Host ("{0}: {1} passed, {2} failed" -f $Title, ($script:Results.Count - $failed.Count), $failed.Count) -ForegroundColor $(if ($failed.Count) { 'Red' } else { 'Green' })
    return $failed.Count
}
