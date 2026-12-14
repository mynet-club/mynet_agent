#!/bin/sh
# 本地 UTC 回归。默认仅检查源码，不清理共享缓存、不安装软件或切换本机加速状态。
set -eu
cd "$(dirname "$0")"
case "${1:-test}" in
  test|package) ;;
  status)
    base=${MYNET_LOCAL_API:-http://127.0.0.1:8096}
    for endpoint in status pairs; do
      result=$(curl -fsS --max-time 10 "$base/api/v1/utc/$endpoint")
      printf '%s\n' "$result" | jq .
    done
    exit 0 ;;
  *) echo "用法: sh test.sh [test|package|status]" >&2; exit 2 ;;
esac

set_mode=${1:-test}
set -- ./cmd/mynetd/... ./mynetd/localapi/... ./mynet/utc/...
go vet "$@"
go test -count=1 "$@"
if [ "$set_mode" = package ]; then
  make dist
  make -C ../mynet_desktop pack-pkg
fi
