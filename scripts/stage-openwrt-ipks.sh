#!/usr/bin/env bash
set -euo pipefail

output=$1
dist=$2
arch=$3
version=$4

mapfile -d '' -t agent < <(find "$output" -type f -name 'mynet-agent_*.ipk' -print0)
mapfile -d '' -t luci < <(find "$output" -type f -name 'luci-app-mynet_*.ipk' -print0)

if (( ${#agent[@]} != 1 || ${#luci[@]} != 1 )); then
    printf 'Expected one mynet-agent and one luci-app-mynet ipk, found %s and %s\n' \
        "${#agent[@]}" "${#luci[@]}" >&2
    exit 1
fi

cp -v -- "${agent[0]}" "$dist/mynet_agent_openwrt_${arch}_${version}.ipk"
cp -v -- "${luci[0]}" "$dist/lua_openwrt_all_${version}.ipk"
