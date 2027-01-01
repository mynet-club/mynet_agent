#!/bin/sh
set -eu
cd "$(dirname "$0")"
g=${MYNET_GNB_ROOT:-../../../../mynet_gnb_main}
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
"${CC:-cc}" -std=gnu11 -Wall -Wextra -Werror -fsanitize=address,undefined \
  -I"$g/src" -I"$g/libs" -I"$g/mynet/utc" -I"$g/mynet/integration" -I"$g/mynet/probe" \
  endpoint_test.c "$g/src/gnb_payload16.c" -o "$t/endpoint"
"$t/endpoint"
"${CC:-cc}" -std=gnu11 -Wall -Wextra -Werror -fsanitize=address,undefined \
  traffic_test.c -o "$t/traffic"
"$t/traffic"
"${CC:-cc}" -std=gnu11 -Wall -Wextra -Werror -fsanitize=address,undefined \
  -I"$g/src" -I"$g/libs" -I"$g/mynet/utc" -I"$g/mynet/integration" -I"$g/mynet/probe" \
  handoff_test.c -o "$t/handoff"
"$t/handoff"
