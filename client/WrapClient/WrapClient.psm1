#requires -Version 5.1
<#
    WrapClient - the PowerShell client for WRAP v1 (PROTOCOL.md section 17).

    This root module:
      * turns on Set-StrictMode for the whole module,
      * compiles the exception hierarchy of 17.4 and the TLS callbacks of 5.6 (once per process),
      * computes the per-process TLS protocol selection of 5.11,
      * dot-sources every Private and Public function and exports the cmdlets.

    No global or script state is kept beyond what 17.1 permits: the process-wide TLS protocol
    value, the compiled types (including the readers' sockets, closed when PowerShell exits) and
    the default session. Everything that identifies a peer or belongs to a call lives in a
    per-connection session object (17.2).
#>

Set-StrictMode -Version Latest

# --- Compiled types (17.4, 5.6) --------------------------------------------------------------
# Real .NET types so callers can `catch [WrapClient.WrapPolicyException]` in any runspace. The
# guard keeps a module re-import from compiling them twice (Add-Type cannot replace a type).
if (-not ('WrapClient.ReaderThread' -as [type])) {
    Add-Type -TypeDefinition (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Private\WrapClient.cs') -Raw) -Language CSharp
}

# PowerShell 7 (.NET) ships the OEM code pages (437, 850, ...) only through this provider; the
# module decodes output in the code page the job declared (11.5). .NET Framework has them built in.
if ('System.Text.CodePagesEncodingProvider' -as [type]) {
    [System.Text.Encoding]::RegisterProvider([System.Text.CodePagesEncodingProvider]::Instance)
}

# --- Per-process TLS protocol selection (5.11) -----------------------------------------------
# Computed exactly once at import. It is the only process-wide TLS setting; every peer identity
# is per connection.
function Get-WrapTlsProtocols {
    [CmdletBinding()]
    param()
    $q = $false
    $quirk = $false
    try {
        # Pre-4.7 compatibility quirk: the system-default TLS versions switch is on.
        $has = [AppContext]::TryGetSwitch('Switch.System.Net.DontEnableSystemDefaultTlsVersions', [ref]$q)
        if ($has -and $q) { $quirk = $true }
    } catch { $quirk = $false }

    if (-not $quirk) {
        # OS default: let SChannel choose (TLS 1.3 where present, else 1.2).
        return [System.Security.Authentication.SslProtocols]::None
    }
    # Compatibility quirk: None throws ArgumentException before any I/O. Pin 1.2, and OR in 1.3
    # where the OS has it (Windows 11 / Server 2022+).
    $proto = [System.Security.Authentication.SslProtocols]::Tls12
    try {
        if ([Environment]::OSVersion.Version.Build -ge 20348 -and
            ([enum]::GetNames([System.Security.Authentication.SslProtocols]) -contains 'Tls13')) {
            $proto = $proto -bor [System.Security.Authentication.SslProtocols]::Tls13
        }
    } catch { }
    return $proto
}

$script:WrapTlsProtocols = Get-WrapTlsProtocols
$script:WrapClientId = "WrapClient/1.0 (PowerShell $($PSVersionTable.PSVersion))"
$script:WrapModulePath = Join-Path $PSScriptRoot 'WrapClient.psd1'
# The session the cmdlets use when -Session is omitted: the last one Connect-WrapSession opened.
$script:WrapDefaultSession = $null

# --- PowerShell exit -------------------------------------------------------------------------
# A script or WRAP Shell that ends without Disconnect-WrapSession would wait for its readers'
# reads to time out before PowerShell exits (see ReaderThread in Private\WrapClient.cs). On exit,
# close this runspace's open connections instead (no goodbye: the host sees a dropped
# connection, 17.5).
$script:WrapExitSubscription = Register-EngineEvent -SourceIdentifier PowerShell.Exiting -SupportEvent -Action {
    $null = [WrapClient.ReaderThread]::CloseAll([runspace]::DefaultRunspace.InstanceId)
}
$ExecutionContext.SessionState.Module.OnRemove = {
    Unregister-Event -SubscriptionId $script:WrapExitSubscription.Id -Force -ErrorAction SilentlyContinue
}

# --- Load functions --------------------------------------------------------------------------
$private = @(Get-ChildItem -Path (Join-Path $PSScriptRoot 'Private') -Filter '*.ps1' -ErrorAction SilentlyContinue)
$public  = @(Get-ChildItem -Path (Join-Path $PSScriptRoot 'Public')  -Filter '*.ps1' -ErrorAction SilentlyContinue)
foreach ($file in @($private + $public)) {
    . $file.FullName
}

Export-ModuleMember -Function $public.BaseName
