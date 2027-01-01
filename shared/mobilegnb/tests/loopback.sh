#!/bin/sh
set -eu
cd "$(dirname "$0")"
g=${MYNET_GNB_ROOT:-../../../../mynet_gnb_main}
ios=${MYNET_IOS_ROOT:-../../../../mynet_ios}
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
# Rebuild against the same headers to avoid linking a stale host ABI.
MYNET_GNB_ROOT="$(cd "$g" && pwd)" MYNET_HOST_OUT="$t/lib" MYNET_HOST_OBJ="$t/obj" \
  bash "$ios/scripts/build_gnb_ios.sh" host
"${CC:-cc}" -std=gnu11 -Wall -Wextra -Werror -DGNB_IOS_BUILD=1 \
  -I"$g/src" -I"$g/libs" -I"$g/mynet/utc" -I"$g/mynet/integration" -I"$g/mynet/probe" \
  loopback.c ../endpoint.c "$t/lib/libgnb_ios.a" -o "$t/loopback"
"$t/loopback"
