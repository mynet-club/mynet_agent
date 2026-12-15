#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
check() {
  out=$(bash scripts/release-channel.sh "$1")
  grep -Fxq "channel=$2" <<<"$out"
  grep -Fxq "stable=$3" <<<"$out"
  grep -Fq "DefaultChannel=$2" <<<"$out"
  if [[ $3 == 0 ]]; then grep -Fq 'DefaultMode=notify' <<<"$out"; fi
}
check v0.5.0 stable 1
check v0.5.0-rc.10 beta 0
check v0.5.0-beta.2 beta 0
check v0.5.0-dev.1 dev 0
check v0.0.0-123abcd.456def dev 0
if bash scripts/release-channel.sh invalid; then exit 1; fi
echo "release channel tests passed"
