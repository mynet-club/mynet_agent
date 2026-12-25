#!/bin/sh
# Extract pinned Debian 11 development files without installing any host packages.
set -eu
sums=$(cd "$(dirname "$0")" && pwd)/xfer-glibc231.sha256
dest=${1:?provide a fresh sysroot directory}
mkdir "$dest"
cd "$dest"
while read -r hash deb; do
    case "$deb" in
        libc6*) pool=g/glibc ;;
        libgcc-10-dev*) pool=g/gcc-10 ;;
        linux-libc-dev*) pool=l/linux ;;
        *) exit 1 ;;
    esac
    if [ -n "${XFER_DEB_CACHE:-}" ]; then
        cp "$XFER_DEB_CACHE/$deb" "$deb"
    else
        curl -fsSL --retry 3 "https://deb.debian.org/debian/pool/main/$pool/$deb" -o "$deb"
    fi
    printf '%s  %s\n' "$hash" "$deb" | sha256sum -c -
    arch=${deb##*_}
    dpkg-deb -x "$deb" "${arch%.deb}"
done < "$sums"
# Absolute links would otherwise resolve against the build machine's /lib.
for arch in amd64 arm64; do
    for so in "$arch"/usr/lib/*-linux-gnu/*.so; do
        [ -L "$so" ] || continue
        target=$(readlink "$so")
        case "$target" in
            /lib/*) ln -sfn "../../..$target" "$so"; test -f "$so" ;;
        esac
    done
done
ln -sfn ../lib/x86_64-linux-gnu/ld-2.31.so amd64/lib64/ld-linux-x86-64.so.2
test -f amd64/lib64/ld-linux-x86-64.so.2
test -f arm64/lib/ld-linux-aarch64.so.1
