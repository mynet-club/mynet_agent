#!/bin/sh
# Build the Rust archive for one target. stdout is exclusively the link directory.
set -eu
platform=${1:?platform}
arch=${2:?arch}
src=${XFER_SOURCE:-../mynet_xfer}
case "$platform/$arch" in
    darwin/arm64) target=aarch64-apple-darwin ;;
    darwin/amd64) target=x86_64-apple-darwin ;;
    linux/amd64) target=x86_64-unknown-linux-gnu ;;
    linux/arm64) target=aarch64-unknown-linux-gnu ;;
    windows/amd64) target=x86_64-pc-windows-gnu ;;
    *) echo "Unsupported Xfer target $platform/$arch" >&2; exit 1 ;;
esac
if [ "$platform" = windows ] && [ "$(uname -s)" != Linux ]; then
    echo "Windows Xfer requires the Linux build host" >&2
    exit 1
fi
cd "$src"
out=${XFER_TARGET_DIR:-"$PWD/target"}
case "$out" in /*) ;; *) echo 'XFER_TARGET_DIR must be absolute' >&2; exit 1 ;; esac
cargo build --locked --release --target-dir "$out" --target "$target" -p xfer-ffi >&2
test -s "$out/$target/release/libxfer_ffi.a"
printf '%s\n' "$out/$target/release"
