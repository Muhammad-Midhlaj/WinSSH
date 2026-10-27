# escape=`
# The host test image of PROTOCOL.md 20.1: Server Core ltsc2022 with wrapd, wrap-relay, the
# WrapClient module and the test scripts, plus PowerShell 7 next to the built-in Windows
# PowerShell 5.1. Built by test/run-container.ps1 from a staged context (test/.state/context),
# laid out like the repository so the scripts find each other:
#
#   bin\                 wrapd.exe, wrap-relay.exe, wrap.man
#   client\WrapClient\   the module
#   client\tests\        the client test suite and its environment script
#   test\                pki.ps1 and the guest/container suite scripts
#
# Run with Hyper-V isolation on a host whose build differs from 20348 (the script does).
FROM mcr.microsoft.com/windows/servercore:ltsc2022

SHELL ["cmd", "/S", "/C"]

ARG PWSH_VERSION=7.4.6
RUN curl -fSL --output C:\pwsh.zip https://github.com/PowerShell/PowerShell/releases/download/v%PWSH_VERSION%/PowerShell-%PWSH_VERSION%-win-x64.zip `
 && mkdir C:\tools\pwsh `
 && tar -xf C:\pwsh.zip -C C:\tools\pwsh `
 && del /q C:\pwsh.zip `
 && setx /M PATH "%PATH%;C:\tools\pwsh" `
 && C:\tools\pwsh\pwsh.exe -NoLogo -NoProfile -Command "$PSVersionTable.PSVersion.ToString()"

COPY . C:\wrap\
WORKDIR C:\wrap
