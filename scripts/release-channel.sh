#!/usr/bin/env bash
# Shared metadata for standalone Agent and OpenWrt SDK jobs.
set -euo pipefail
version=${1:?version required}
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)*(-[a-zA-Z0-9.-]+)?$ ]] || exit 1
case "$version" in
  *-dev*|v0.0.0-*) channel=dev ;;
  *-*) channel=beta ;;
  *) channel=stable ;;
esac
stable=0
flags="-X github.com/mynet-club/mynet_agent/mynet/upgrade.DefaultChannel=$channel"
if [[ $channel == stable ]]; then
  stable=1
else
  flags+=" -X github.com/mynet-club/mynet_agent/mynet/upgrade.DefaultMode=notify"
fi
printf 'channel=%s\nstable=%s\nflags=%s\n' "$channel" "$stable" "$flags"
