# escape=`
# Windows build-and-test image for the WRAP server workspace.
#
# Server Core with Visual Studio 2022 Build Tools (MSVC, Windows SDK, CMake), NASM and stable Rust.
# Used to build and run wrapd and its tests when the developer machine cannot run freshly built
# unsigned executables (Smart App Control). Run with Hyper-V isolation on any host whose build
# differs from the image's (ltsc2022 = build 20348):
#
#   docker build --isolation=hyperv -m 8g -t wrap-winbuild test/windows-build
#   server/scripts/cargo-wincontainer.sh test -p wrapd
#
# This is also the base of the host test image described in PROTOCOL.md section 20.1.
FROM mcr.microsoft.com/windows/servercore:ltsc2022

SHELL ["cmd", "/S", "/C"]

# Visual Studio 2022 Build Tools: C++ workload with its recommended components (MSVC, Windows SDK,
# CMake). Exit code 3010 means "reboot required" and is success here.
RUN curl -fSL --output C:\vs_buildtools.exe https://aka.ms/vs/17/release/vs_buildtools.exe `
 && (start /w C:\vs_buildtools.exe --quiet --wait --norestart --nocache `
        --installPath "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools" `
        --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended `
     || IF "%ERRORLEVEL%"=="3010" EXIT 0) `
 && del /q C:\vs_buildtools.exe

# NASM for aws-lc-sys (the crypto backend under rustls).
ARG NASM_VERSION=2.16.03
RUN curl -fSL --output C:\nasm.zip https://www.nasm.us/pub/nasm/releasebuilds/%NASM_VERSION%/win64/nasm-%NASM_VERSION%-win64.zip `
 && mkdir C:\tools `
 && tar -xf C:\nasm.zip -C C:\tools `
 && move C:\tools\nasm-%NASM_VERSION% C:\tools\nasm `
 && del /q C:\nasm.zip

# Rust (stable, MSVC host) in a fixed location so PATH does not depend on the user profile.
ENV RUSTUP_HOME=C:\rust\rustup `
    CARGO_HOME=C:\rust\cargo
RUN curl -fSL --output C:\rustup-init.exe https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe `
 && C:\rustup-init.exe -y --no-modify-path --profile minimal --default-toolchain stable -c clippy -c rustfmt `
 && del /q C:\rustup-init.exe

RUN setx /M PATH "%PATH%;C:\rust\cargo\bin;C:\tools\nasm"

# PowerShell 7 (LTS) next to the built-in Windows PowerShell 5.1: the WrapClient tests run on both
# (PROTOCOL.md 1, 17).
ARG PWSH_VERSION=7.4.6
RUN curl -fSL --output C:\pwsh.zip https://github.com/PowerShell/PowerShell/releases/download/v%PWSH_VERSION%/PowerShell-%PWSH_VERSION%-win-x64.zip `
 && mkdir C:\tools\pwsh `
 && tar -xf C:\pwsh.zip -C C:\tools\pwsh `
 && del /q C:\pwsh.zip `
 && C:\tools\pwsh\pwsh.exe -NoLogo -NoProfile -Command "$PSVersionTable.PSVersion.ToString()"

ENV CARGO_TERM_COLOR=never `
    CARGO_TARGET_DIR=C:\target
WORKDIR C:\src\server
RUN rustc --version && cargo --version && nasm -v
