#!/usr/bin/env bash
# Builds wrapd and wrap-relay in the Windows build container, then runs the WrapClient tests on
# Windows PowerShell 5.1 and PowerShell 7 against real hosts in a fresh container.
#
#   client/tests/run-container-tests.sh                 # everything
#   client/tests/run-container-tests.sh 'relay*'        # only tests whose name matches
#
# Requires Docker Desktop in Windows-container mode and the wrap-winbuild image
# (test/windows-build/Dockerfile), like server/scripts/cargo-wincontainer.sh.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"$here/server/scripts/cargo-wincontainer.sh" build -p wrapd -p wrap-relay
repo="$(cygpath -w "$here")"
export MSYS_NO_PATHCONV=1
only=()
if [ "$#" -gt 0 ]; then only=(-Only "$(IFS=,; echo "$*")"); fi
exec docker run --rm --isolation=hyperv -m "${WRAP_WIN_MEMORY:-8g}" --cpus "${WRAP_WIN_CPUS:-8}" \
  -v "${repo}:C:\\src" \
  -v "${WRAP_WIN_TARGET_VOLUME:-wrap-win-target}:C:\\target" \
  "${WRAP_WIN_IMAGE:-wrap-winbuild}" \
  C:\\tools\\pwsh\\pwsh.exe -NoProfile -NonInteractive -File C:\\src\\client\\tests\\Invoke-ContainerTests.ps1 "${only[@]}"
