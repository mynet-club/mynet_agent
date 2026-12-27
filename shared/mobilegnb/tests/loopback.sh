#!/bin/sh
set -eu
cd "$(dirname "$0")"
g=${MYNET_GNB_ROOT:-../../../../mynet_gnb}
ios=${MYNET_IOS_ROOT:-../../../../mynet_ios}
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
"${CC:-cc}" -std=gnu11 -Wall -Wextra -Werror -DGNB_IOS_BUILD=1 \
  -I"$g/src" -I"$g/libs" -I"$g/mynet/utc" -I"$g/mynet/integration" -I"$g/mynet/probe" \
  loopback.c ../endpoint.c "$ios/dist/host-check/libgnb_ios.a" -o "$t/loopback"
"$t/loopback"
