#!/usr/bin/env bash
# Build-time installer for the Linux x86-64 backend and GitHub Actions.
set -euo pipefail
if [[ "$(uname -sm)" != "Linux x86_64" ]]; then
  echo "This installer requires Linux x86-64" >&2
  exit 1
fi
directory="${1:-$(cd "$(dirname "$0")/.." && pwd)/tools/opengrep}"
mkdir -p "$directory"
cd "$directory"
digest=37e93f4da5fd04a18c5c1febbdd12f7e98dfccd4d0c9cf2593bcb25eeb462da0
verify() {
  echo "$digest  $1" | sha256sum --check --status
}
if [[ ! -f opengrep ]] || ! verify opengrep; then
  temp=$(mktemp ./download.XXXXXXXX)
  trap 'rm -f "$temp"' EXIT
  curl -fsSL --retry 2 --max-time 180 \
    https://github.com/opengrep/opengrep/releases/download/v2.0.0/opengrep_linux_x86 -o "$temp"
  verify "$temp" || { echo "Opengrep checksum mismatch" >&2; exit 1; }
  mv "$temp" opengrep
fi
chmod +x opengrep
./opengrep --version
