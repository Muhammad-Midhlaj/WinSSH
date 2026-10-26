#!/usr/bin/env bash
# Run cargo for the WRAP workspace inside a Linux container.
#
#   scripts/cargo-linux.sh test -p wrap-proto
#   scripts/cargo-linux.sh clippy -p wrap-relay -- -D warnings
#   WRAP_RUST_IMAGE=wrap-xbuild scripts/cargo-linux.sh check -p wrapd --target x86_64-pc-windows-gnu
#
# Use this on a Windows machine where Smart App Control blocks freshly built executables, or on any
# machine without a local Rust toolchain. Native Linux builds cover wrap-proto, wrap-relay and the
# platform-independent modules of wrapd; the wrap-xbuild image (scripts/Dockerfile.xbuild) adds the
# MinGW cross-compiler so wrapd can be type-checked and cross-built for x86_64-pc-windows-gnu. The
# shipped wrapd.exe is still built with MSVC on Windows.
#
# The cargo registry, the rustup toolchain directory and the Linux target directory live in named
# Docker volumes so repeated runs are fast. Set WRAP_TARGET_VOLUME to a unique name when several
# checkouts (git worktrees) build at the same time, so they do not share one cargo lock. Any
# --target named on the command line is installed into the rustup volume on first use.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) mount_src="$(cygpath -w "$here")"; export MSYS_NO_PATHCONV=1 ;;
  *) mount_src="$here" ;;
esac
image="${WRAP_RUST_IMAGE:-rust:1-bookworm}"
target_volume="${WRAP_TARGET_VOLUME:-wrap-target-linux}"
exec docker run --rm -t \
  -v "${mount_src}:/work" \
  -v wrap-cargo-registry:/usr/local/cargo/registry \
  -v wrap-rustup:/usr/local/rustup \
  -v "${target_volume}:/work/target-linux" \
  -w /work \
  -e CARGO_TARGET_DIR=/work/target-linux \
  -e CARGO_TERM_COLOR=never \
  "$image" sh -c '
    prev=""
    for a in "$@"; do
      case "$prev" in --target) rustup target list --installed | grep -qx "$a" || rustup target add "$a" >/dev/null ;; esac
      case "$a" in --target=*) t="${a#--target=}"; rustup target list --installed | grep -qx "$t" || rustup target add "$t" >/dev/null ;; esac
      prev="$a"
    done
    exec cargo "$@"' -- "$@"
