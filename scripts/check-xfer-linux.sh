#!/bin/sh
# Only the Linux desktop daemon uses the Rust engine and dynamic glibc.
set -eu
export LC_ALL=C
binary=${1:?provide mynetd}
case "${2:?provide arch}" in
    amd64) loader=/lib64/ld-linux-x86-64.so.2 ;;
    arm64) loader=/lib/ld-linux-aarch64.so.1 ;;
    *) exit 1 ;;
esac
fail() { echo "Xfer ABI check failed: $*" >&2; exit 1; }
readelf -lW "$binary" | grep -Fq "[Requesting program interpreter: $loader]" || fail "wrong or missing interpreter"
dynamic=$(readelf -dW "$binary")
case "$dynamic" in *RPATH*|*RUNPATH*) fail "embedded library search path" ;; esac
needed=$(printf '%s\n' "$dynamic" | sed -n 's/.*(NEEDED).*\[\([^]]*\)\].*/\1/p')
printf '%s\n' "$needed" | grep -qxF libc.so.6 || fail "dynamic glibc required"
for so in $needed; do
    case "$so" in
        libc.so.6|libm.so.6|libdl.so.2|libpthread.so.0|librt.so.1|"${loader##*/}") ;;
        *) fail "unexpected dependency $so" ;;
    esac
done
versions=$(readelf -VW "$binary" | awk '/Name: GLIBC_/ {for (i=1;i<=NF;i++) if ($i ~ /^GLIBC_/) print $i}' | sort -Vu)
test -n "$versions" || fail "no versioned glibc imports"
for version in $versions; do
    printf '%s\n' "$version" | grep -Eq '^GLIBC_2\.[0-9]+(\.[0-9]+)?$' || fail "$version"
done
highest=$(printf '%s\n' "$versions" | tail -1)
test "$(printf '%s\n' "$highest" GLIBC_2.31 | sort -V | tail -1)" = GLIBC_2.31 || fail "$highest exceeds 2.31"
echo "Xfer Linux $2: highest required symbol version $highest"
