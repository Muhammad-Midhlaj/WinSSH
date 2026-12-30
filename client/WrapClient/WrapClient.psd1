@{
    RootModule           = 'WrapClient.psm1'
    ModuleVersion        = '1.0.0'
    GUID                 = '6b0f8d4e-3c1a-4f7e-9b52-2d7a1e5c9f30'
    Author               = 'Muhammad Midhlaj'
    CompanyName          = 'Muhammad Midhlaj'
    Copyright            = 'Copyright (C) 2026 Muhammad Midhlaj. Licensed under GPL-3.0-only.'
    Description          = 'PowerShell client for WRAP v1, the Windows Remote Agent Protocol: mutual-TLS sessions with wrapd hosts for remote execution, file transfer and process control.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @(
        'Connect-WrapSession'
        'Disconnect-WrapSession'
        'Get-RemoteFile'
        'Get-RemoteProcess'
        'Get-WrapPolicy'
        'Invoke-RemoteExecute'
        'Request-WrapEnrollment'
        'Send-RemoteFile'
        'Send-RemoteInput'
        'Start-WrapListener'
        'Stop-RemoteProcess'
        'Test-WrapSession'
        'Wait-RemoteJob'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags = @('WRAP', 'remote', 'agent', 'mTLS', 'Windows')
        }
    }
}
