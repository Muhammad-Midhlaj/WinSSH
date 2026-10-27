function Get-WrapPolicy {
    <#
    .SYNOPSIS
        The policy and limits the host applies to this session, as hello reported them (9.1).
    #>
    [CmdletBinding()]
    param($Session)
    $s = Resolve-WrapSession -Session $Session
    $p = $s.Policy
    $l = $s.Limits
    return [pscustomobject]@{
        PSTypeName       = 'WrapClient.Policy'
        AllowedVerbs     = @(Get-WrapField -Object $p -Name 'allowed_verbs' | ForEach-Object { [string]$_ })
        ExecAllowlist    = @(Get-WrapField -Object $p -Name 'exec_allowlist' | ForEach-Object { [string]$_ })
        ReadRoots        = @(Get-WrapField -Object $p -Name 'read_roots' | ForEach-Object { [string]$_ })
        WriteRoots       = @(Get-WrapField -Object $p -Name 'write_roots' | ForEach-Object { [string]$_ })
        RunAsAllowed     = @(Get-WrapField -Object $p -Name 'run_as_allowed' | ForEach-Object { [string]$_ })
        DefaultRunAs     = Get-WrapString -Object $p -Name 'default_run_as'
        ElevationAllowed = Get-WrapBool -Object $p -Name 'elevation_allowed'
        Limits           = $l
        PolicyDigest     = $s.PolicyDigest
        ScratchDir       = $s.ScratchDir
        ServiceProfile   = $s.ServiceProfile
    }
}
