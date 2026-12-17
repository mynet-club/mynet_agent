#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch"/{sdk-cache,output/packages,output-apk/packages,dist,dist-apk}

printf 'old agent\n' > "$scratch/sdk-cache/mynet-agent_0.4.0-r1_x86_64.ipk"
printf 'old LuCI\n' > "$scratch/sdk-cache/luci-app-mynet_2.1.0-r1_all.ipk"
printf 'current agent\n' > "$scratch/output/packages/mynet-agent_0.5.0-r2_x86_64.ipk"
printf 'current LuCI\n' > "$scratch/output/luci-app-mynet_2.2.0-r2_all.ipk"
printf 'meta package\n' > "$scratch/output/mynet_2.2.0-r2_all.ipk"

stage() {
    bash "$script_dir/stage-openwrt-ipks.sh" "$scratch/output" "$scratch/dist" amd64 v0.0.0-test
}

stage
cmp "$scratch/output/packages/mynet-agent_0.5.0-r2_x86_64.ipk" \
    "$scratch/dist/mynet-cli_openwrt_amd64_v0.0.0-test.ipk"
cmp "$scratch/output/luci-app-mynet_2.2.0-r2_all.ipk" \
    "$scratch/dist/luci_openwrt_all_v0.0.0-test.ipk"
test "$(find "$scratch/dist" -type f | wc -l)" -eq 2

# OpenWrt 25.12 APK collection
printf 'current agent apk\n' > "$scratch/output-apk/packages/mynet-agent-0.5.0-r2.apk"
printf 'current LuCI apk\n' > "$scratch/output-apk/luci-app-mynet-2.2.0-r2.apk"
printf 'meta apk\n' > "$scratch/output-apk/mynet-2.2.0-r2.apk"

bash "$script_dir/stage-openwrt-ipks.sh" "$scratch/output-apk" "$scratch/dist-apk" amd64 v0.0.0-test apk
cmp "$scratch/output-apk/packages/mynet-agent-0.5.0-r2.apk" \
    "$scratch/dist-apk/mynet-cli_openwrt_amd64_v0.0.0-test.apk"
cmp "$scratch/output-apk/luci-app-mynet-2.2.0-r2.apk" \
    "$scratch/dist-apk/luci_openwrt_all_v0.0.0-test.apk"
test "$(find "$scratch/dist-apk" -type f | wc -l)" -eq 2

cp "$scratch/sdk-cache/mynet-agent_0.4.0-r1_x86_64.ipk" "$scratch/output/"
if stage; then
    echo 'Collector accepted duplicate agent packages' >&2
    exit 1
fi

rm "$scratch/output/mynet-agent_0.4.0-r1_x86_64.ipk" \
    "$scratch/output/luci-app-mynet_2.2.0-r2_all.ipk"
if stage; then
    echo 'Collector accepted a missing LuCI package' >&2
    exit 1
fi
