<#
    JSON hygiene (PROTOCOL.md 7.5, 17.1 rule 6).

    Serialise compact with depth 10 (ConvertTo-Json behaves the same on both editions for the
    plain hashtables, strings, Int64s, booleans and arrays the module sends). Parse with the
    compiled [WrapClient.Json] parser rather than ConvertFrom-Json, whose numeric types differ
    between the editions and which, on PowerShell 7 before 7.5, turns timestamp-looking strings
    into [datetime] irreversibly. One access helper still normalises PSCustomObject vs Hashtable
    and coerces strings with [string] and integers with [int64]/[uint64].
#>

function ConvertTo-WrapJson {
    <# Compact JSON, depth 10 (7.5 rule 9). #>
    param([Parameter(Mandatory)]$InputObject)
    return (ConvertTo-Json -InputObject $InputObject -Compress -Depth 10)
}

function ConvertFrom-WrapJson {
    <# Parse an envelope: objects as Hashtables, arrays as object[], strings stay strings. #>
    param([Parameter(Mandatory)][string]$Json)
    return [WrapClient.Json]::Parse($Json)
}

function Test-WrapField {
    <# $true if $Object carries member $Name (dictionary or PSCustomObject). #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $false }
    if ($Object -is [System.Collections.IDictionary]) { return $Object.Contains($Name) }
    return [bool]$Object.PSObject.Properties[$Name]
}

function Get-WrapField {
    <# Raw value of a field, or $null when absent. Normalises the two shapes. #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $null
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($prop) { return $prop.Value }
    return $null
}

function Get-WrapString {
    <# Field coerced to [string] (17.1 rule 6); $null stays $null. #>
    param($Object, [string]$Name)
    $v = Get-WrapField -Object $Object -Name $Name
    if ($null -eq $v) { return $null }
    return [string]$v
}

function Get-WrapInt64 {
    <# Field normalised to [int64]; $null stays $null. #>
    param($Object, [string]$Name)
    $v = Get-WrapField -Object $Object -Name $Name
    if ($null -eq $v) { return $null }
    return [int64]$v
}

function Get-WrapUInt64 {
    <# Field normalised to [uint64] (start_ft, 7.5 rule 3); $null stays $null. #>
    param($Object, [string]$Name)
    $v = Get-WrapField -Object $Object -Name $Name
    if ($null -eq $v) { return $null }
    return [uint64]$v
}

function Get-WrapBool {
    param($Object, [string]$Name, [bool]$Default = $false)
    $v = Get-WrapField -Object $Object -Name $Name
    if ($null -eq $v) { return $Default }
    return [bool]$v
}
