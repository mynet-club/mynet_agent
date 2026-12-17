#!/usr/bin/env bash
set -euo pipefail

output=$1
dist=$2
arch=$3
version=$4
ext=${5:-ipk}

case "$ext" in
    ipk)
        agent_pat='mynet-agent_*.ipk'
        luci_pat='luci-app-mynet_*.ipk'
        ;;
    apk)
        agent_pat='mynet-agent-*.apk'
        luci_pat='luci-app-mynet-*.apk'
        ;;
    *)
        printf 'Unsupported OpenWrt package extension: %s (expected ipk or apk)\n' "$ext" >&2
        exit 1
        ;;
esac

mapfile -d '' -t agent < <(find "$output" -type f -name "$agent_pat" -print0)
mapfile -d '' -t luci < <(find "$output" -type f -name "$luci_pat" -print0)

if (( ${#agent[@]} != 1 || ${#luci[@]} != 1 )); then
    printf 'Expected one mynet-agent and one luci-app-mynet %s, found %s and %s\n' \
        "$ext" "${#agent[@]}" "${#luci[@]}" >&2
    exit 1
fi

cp -v -- "${agent[0]}" "$dist/mynet-cli_openwrt_${arch}_${version}.${ext}"
cp -v -- "${luci[0]}" "$dist/luci_openwrt_all_${version}.${ext}"
