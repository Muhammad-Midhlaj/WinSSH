#!/usr/bin/env bash
# Run cargo for the WRAP workspace inside the Windows build container (Hyper-V isolation).
#
#   server/scripts/cargo-wincontainer.sh test -p wrapd
#   server/scripts/cargo-wincontainer.sh clippy -p wrapd --all-targets -- -D warnings
#
# Requires Docker Desktop in Windows-container mode and the image built from test/windows-build
# (default tag wrap-winbuild). The repository is bind-mounted at C:\src; the cargo registry and the
# target directory live in named volumes so repeated runs are fast. Set WRAP_WIN_TARGET_VOLUME to a
# unique name when several checkouts build at once. The container runs as
# ContainerAdministrator, which is what wrapd's --dev integration tests expect.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) repo="$(cygpath -w "$here")"; export MSYS_NO_PATHCONV=1 ;;
  *) echo "cargo-wincontainer.sh must run on Windows" >&2; exit 1 ;;
esac
image="${WRAP_WIN_IMAGE:-wrap-winbuild}"
memory="${WRAP_WIN_MEMORY:-8g}"
cpus="${WRAP_WIN_CPUS:-8}"
# One target volume per checkout (git worktree) so parallel builds do not share a cargo lock.
target_volume="${WRAP_WIN_TARGET_VOLUME:-wrap-win-target}"
exec docker run --rm --isolation=hyperv -m "$memory" --cpus "$cpus" \
  -v "${repo}:C:\\src" \
  -v wrap-win-registry:C:\\rust\\cargo\\registry \
  -v "${target_volume}:C:\\target" \
  "$image" cargo "$@"
