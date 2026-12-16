#!/bin/sh
# Local developer build only. Run from mynet_agent with a prebuilt embed SPA.
set -eu
version=${1:?usage: build-paired-openwrt.sh VERSION OUTPUT_DIR [SPA_DIR]}
out=${2:?missing output dir}
spa=${3:-../mynet_gui/dist/spa}
case "$version" in ''|*[!0-9A-Za-z.+_-]*) exit 2;; esac
test ! -e mynetd/localapi/webui/gui
mkdir -p "$out/openwrt-amd64"
out=$(cd "$out" && pwd)
sh scripts/prepare-gui.sh "$spa" mynetd/localapi/webui/gui
trap 'rm -rf mynetd/localapi/webui/gui' EXIT
go run -tags embed scripts/check-embedded-ui.go
export CGO_ENABLED=0
mod=github.com/mynet-club/mynet_agent
stamp=local-$(git rev-parse --short HEAD)-$(date -u +%Y%m%dT%H%M%SZ)
flags="-s -w -X $mod/shared/utils.AppVersion=$version -X $mod/shared/utils.BuildStamp=$stamp -X $mod/mynet.Version=$version -X main.version=$version"
for name in mynet mynetd; do
    GOOS=linux GOARCH=amd64 go build -tags openwrt -ldflags "$flags" -o "$out/openwrt-amd64/$name" "./cmd/$name"
done
hash() { shasum -a 256 "$out/openwrt-amd64/$1" | awk '{print $1}'; }
pair="$version:$(hash mynet):$(hash mynetd)"
go build -ldflags "$flags" -o "$out/mynet" ./cmd/mynet
go build -tags embed -ldflags "$flags -X $mod/mynetd/localapi.openWrtBuild=$pair" -o "$out/mynetd" ./cmd/mynetd
(
    cd "$out"
    shasum -a 256 mynet mynetd openwrt-amd64/mynet openwrt-amd64/mynetd >SHA256SUMS
    shasum -a 256 -c SHA256SUMS
    ./mynet version
)
