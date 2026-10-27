#requires -Version 7.2
<#
.SYNOPSIS
    Inside the wrap-host container (test/run-container.ps1) or the test VM (test/vm.ps1): the
    WrapClient suite against an installed service, then the host suite.

.DESCRIPTION
    Expects the staged test context at C:\wrap (bin, client, test). The exit code is the number of
    failures of both suites.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Container', 'VM')][string]$Environment,
    [ValidateSet('client', 'host', 'all')][string]$Suite = 'all',
    [ValidateSet('all', '5.1', '7')][string]$Runtime = 'all',
    [string[]]$Test
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$failures = 0
$only = @($Test | Where-Object { $_ } | ForEach-Object { $_ -split ',' })
if ($Suite -in 'client', 'all') {
    $p = @{ Bin = 'C:\wrap\bin'; ListenHost = 'Service'; Runtime = $Runtime }
    if ($only) { $p.Only = $only }
    & C:\wrap\client\tests\Invoke-ContainerTests.ps1 @p
    $failures += $LASTEXITCODE
}
if ($Suite -in 'host', 'all') {
    $p = @{ Environment = $Environment; Bin = 'C:\wrap\bin'; Runtime = $Runtime }
    if ($only) { $p.Test = $only }
    & C:\wrap\test\Invoke-HostSuite.ps1 @p
    $failures += $LASTEXITCODE
}
exit $failures
