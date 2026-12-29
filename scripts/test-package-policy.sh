#!/bin/sh
set -eu
. "$(dirname "$0")/package-policy.sh"
for os in darwin windows linux; do
    flags=$(package_policy_flags mynet-agent beta "$os")
    case "$flags" in
        *'/upgrade.DefaultChannel=beta '*'/upgrade.DefaultMode=notify') ;;
        *) echo "Missing beta policy for $os" >&2; exit 1 ;;
    esac
    test -z "$(package_policy_flags mynet-agent stable "$os")"
    test -z "$(package_policy_flags mynet-updater beta "$os")"
done
test -z "$(package_policy_flags mynet-agent beta openwrt)"
echo 'Desktop package policy checks passed'
