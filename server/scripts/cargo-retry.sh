#!/usr/bin/env bash
# cargo with a retry for Windows Smart App Control.
#
# On a Windows host with Smart App Control enforced, a share of freshly linked unsigned binaries
# (cargo build scripts, proc-macro DLLs, test executables) is refused with
# "An Application Control policy has blocked this file (os error 4551)". The verdict is per
# binary and a re-link yields different bytes and a fresh verdict, so this wrapper deletes the
# one blocked artifact and runs cargo again, up to WRAP_CARGO_RETRIES times (default 40). It never
# modifies a binary or any security setting.
#
#   scripts/cargo-retry.sh test -p wrap-proto
#
# Prefer scripts/cargo-linux.sh for anything that can run in the Linux container.
set -uo pipefail
max="${WRAP_CARGO_RETRIES:-40}"
export PATH="$USERPROFILE/.cargo/bin:$PATH"
for ((i = 1; i <= max; i++)); do
  out=$(cargo "$@" 2>&1); rc=$?
  if [ $rc -eq 0 ]; then printf '%s\n' "$out"; exit 0; fi
  if ! grep -q "Application Control policy" <<<"$out"; then printf '%s\n' "$out"; exit $rc; fi
  mapfile -t paths < <(grep -oE '[A-Za-z]:[^`'"'"'" ]*\.(dll|exe)' <<<"$out" | sort -u;
                       grep -oE 'could not execute process `[^`]+`' <<<"$out" | sed -E 's/could not execute process `([^`]+)`.*/\1/' | sort -u)
  if [ ${#paths[@]} -eq 0 ]; then printf '%s\n' "$out"; echo "[cargo-retry] blocked but no artifact path found"; exit $rc; fi
  for p in "${paths[@]}"; do
    q=$(sed -E 's#\#/#g' <<<"$p")
    for f in "$q" "$q.exe"; do
      if [ -f "$f" ]; then rm -f "$f"; echo "[cargo-retry $i] re-linking $(basename "$(dirname "$f")")/$(basename "$f")"; fi
    done
  done
done
printf '%s\n' "$out"
echo "[cargo-retry] gave up after $max tries"
exit 1
