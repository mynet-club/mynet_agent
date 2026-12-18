#!/bin/sh
# Run from the product repository root. PACKAGE_OUTPUT and PACKAGE_KEY_FILE
# may be absolute or relative to that repository. Every run stages fresh inputs.
set -eu
kind=${1:?usage: package-v2.sh mynet-agent|mynet-updater|gnb|utc-client|mynet-gui}
: "${VERSION:?set VERSION}" "${PACKAGE_OUTPUT:?set PACKAGE_OUTPUT}" "${PACKAGE_KEY_FILE:?set PACKAGE_KEY_FILE}"
repo=$(pwd -P)
tool_root=$(cd "$(dirname "$0")/.." && pwd -P)
stage=$(mktemp -d "${TMPDIR:-/tmp}/mynet-package-v2.XXXXXX")
embed_dir=
cleanup() {
    if [ -n "$embed_dir" ]; then
        rm -rf "$embed_dir"
        if [ -d "$stage/gui.previous" ]; then mv "$stage/gui.previous" "$embed_dir"; fi
    fi
    rm -rf "$stage"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

case $(uname -s) in Linux) native_os=linux ;; Darwin) native_os=darwin ;; *) native_os=unsupported ;; esac
case $(uname -m) in x86_64) native_arch=amd64 ;; aarch64|arm64) native_arch=arm64 ;; *) native_arch=$(uname -m) ;; esac
os=${PACKAGE_PLATFORM:-$native_os}
arch=${PACKAGE_ARCH:-$native_arch}
case "$os" in
    linux) default_libc=glibc ;; openwrt) default_libc=musl ;; darwin) default_libc=darwin ;;
    windows) default_libc=msvc ;; *) default_libc= ;;
esac
libc=${PACKAGE_LIBC:-$default_libc}
if [ "$os" = windows ] && [ "$native_os" != linux ]; then
    echo "Windows 产物在 Linux 编译机上构建" >&2
    exit 1
fi
version=${VERSION#v}
attempt=$(openssl rand -hex 8)
build_id="${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$os-$arch-$attempt"
commit=$(git rev-parse HEAD)
check_source() {
    [ "$(git rev-parse HEAD)" = "$commit" ] &&
        [ -z "$(git status --porcelain --untracked-files=no)" ] || {
        echo "源码提交有变化或包含未提交改动，无法签署该构建" >&2
        exit 1
    }
}

payload="$stage/payload"
mkdir -p "$payload/bin"
ext=
[ "$os" != windows ] || ext=.exe
set -- # product-specific packer options

case "$kind" in
    mynet-agent|mynet-updater)
        [ "$repo" = "$tool_root" ] || { echo "请从 mynet_agent 仓库运行" >&2; exit 1; }
        check_source
        goos=$os goarch=$arch goarm= tags=
        case "$arch" in
            mipsel) goarch=mipsle ;;
            mips64el) goarch=mips64le ;;
            armv7|armv7-hardfp|armv7-softfp) goarch=arm goarm=7 ;;
        esac
        [ "$os" != openwrt ] || goos=linux
        if [ "$kind" = mynet-agent ]; then
            programs="mynet mynetd"
            if [ "$os" = openwrt ]; then
                tags=openwrt
            else
                tags=embed
                if [ "${PACKAGE_RESCUE_ONLY:-0}" = 1 ]; then
                    [ "$os" = linux ] || { echo "独立救援构建当前仅支持 Linux" >&2; exit 1; }
                    tags=embed,mynet_rescue
                fi
                gui_repo=${GUI_SOURCE:-../mynet_gui}
                embed_dir=mynetd/localapi/webui/gui
                if [ -e "$embed_dir" ]; then mv "$embed_dir" "$stage/gui.previous"; fi
                if [ "$tags" != embed,mynet_rescue ]; then
                    gui_commit=$(git -C "$gui_repo" rev-parse HEAD)
                    gui_dist=${GUI_DIST:-$gui_repo/dist/spa}
                    sh scripts/prepare-gui.sh "$gui_dist" "$embed_dir"
                    go run -tags embed scripts/check-embedded-ui.go
                    set -- -gui-commit "$gui_commit"
                else
                    set -- -rescue-only
                fi
            fi
            mkdir -p "$payload/service"
            case "$os" in
                linux) cp mynet/units/mynetd.service "$payload/service/" ;;
                openwrt) cp mynet/units/openwrt_mynetd.init "$payload/service/" ;;
            esac
        else
            programs=mynet-updater
        fi
        module=github.com/mynet-club/mynet_agent
        for name in $programs; do
            GOOS="$goos" GOARCH="$goarch" GOARM="$goarm" CGO_ENABLED=0 go build -buildvcs=true -tags "$tags" \
                -ldflags "-s -w -X $module/shared/utils.AppVersion=$version -X $module/shared/utils.GnbBaseline=${GNB_BASELINE:-dev} -X $module/shared/utils.GnbPatchStack=${GNB_PATCHES:-dev} -X $module/shared/utils.BuildStamp=$build_id@$commit -X $module/mynet.Version=$version -X main.version=$version" \
                -o "$payload/bin/$name$ext" "./cmd/$name"
            go version -m "$payload/bin/$name$ext" >/dev/null
            if [ "$os" = linux ] || [ "$os" = openwrt ]; then
                if command -v readelf >/dev/null 2>&1; then
                    readelf -S "$payload/bin/$name$ext" >/dev/null
                fi
            fi
        done
        check_source
        ;;
    gnb)
        [ -f scripts/gnb-dist.sh ] || { echo "请从 mynet_gnb 仓库运行" >&2; exit 1; }
        gnb_os=$os
        [ "$os" != windows ] || gnb_os=mingw
        set --
        case "$os" in
            linux)
                if [ "$os" != "$native_os" ] || [ "$arch" != "$native_arch" ]; then
                    : "${PACKAGE_CC:?交叉构建 Linux GNB 需设置 PACKAGE_CC}"
                    set -- --make-var "CC=$PACKAGE_CC"
                    [ -z "${PACKAGE_STRIP:-}" ] || set -- "$@" --make-var "STRIP=$PACKAGE_STRIP"
                fi ;;
            darwin)
                [ "$os" = "$native_os" ] && [ "$arch" = "$native_arch" ] || {
                    echo "GNB $os/$arch 需要匹配的本机构建机" >&2; exit 1;
                } ;;
            windows)
                [ "$arch" = amd64 ] || { echo "Windows GNB 只支持 amd64" >&2; exit 1; }
                # Match mynet_gnb build_windows.yml for MinGW.
                export CFLAGS="${CFLAGS:-} -DSIGALRM=14"
                set -- --make-var "CC=${PACKAGE_CC:-x86_64-w64-mingw32-gcc}" \
                    --make-var "WINDRES=${PACKAGE_WINDRES:-x86_64-w64-mingw32-windres}" ;;
            openwrt)
                : "${PACKAGE_CC:?set PACKAGE_CC to the SDK C compiler}" "${PACKAGE_SDK_SERIES:?set PACKAGE_SDK_SERIES}"
                set -- --make-var "CC=$PACKAGE_CC"
                [ -z "${PACKAGE_LDFLAGS:-}" ] || set -- "$@" --make-var "LDFLAGS=$PACKAGE_LDFLAGS"
                [ -z "${PACKAGE_STRIP:-}" ] || set -- "$@" --make-var "STRIP=$PACKAGE_STRIP" ;;
            *) echo "不支持的 GNB 构建目标 $os/$arch" >&2; exit 1 ;;
        esac
        sh scripts/gnb-dist.sh --channel main --os "$gnb_os" --arch "$arch" \
            --sdk-series "${PACKAGE_SDK_SERIES:-}" --tag "v$version" --out "$stage/gnb" "$@"
        commit=$(sed -n 's/^release_source_commit=//p' "$stage/gnb/MANIFEST")
        for name in gnb gnb_ctl gnb_es gnb_crypto; do cp "$stage/gnb/$name$ext" "$payload/bin/"; done
        if [ "$os" = windows ]; then
            : "${WINTUN_DLL:?set WINTUN_DLL to a verified local copy}"
            sh "$tool_root/../mynet_desktop/scripts/fetch-wintun.sh" "$payload/bin" "$WINTUN_DLL"
        fi
        set -- -gnb-checksums "$stage/gnb/SHA256SUMS"
        ;;
    utc-client)
        [ -f apps/utcd/main.c ] || { echo "请从 mynet_utc 仓库运行" >&2; exit 1; }
        [ "$os" = "$native_os" ] && [ "$arch" = "$native_arch" ] || {
            echo "UTC 客户端小包需要匹配的本机构建机" >&2; exit 1;
        }
        check_source
        utc_platform=$os
        [ "$os" != darwin ] || utc_platform=macos
        make PLATFORM="$utc_platform" OBJ_DIR="$stage/obj" LIB_DIR="$stage/lib" BIN_DIR="$payload/bin" \
            "$payload/bin/utcd" "$payload/bin/utc-edge"
        check_source
        ;;
    mynet-gui)
        [ -f dev-tools/build-embed.mjs ] || { echo "请从 mynet_gui 仓库运行" >&2; exit 1; }
        check_source
        [ -d node_modules ] || { echo "请先安装 GUI 已锁定的构建依赖" >&2; exit 1; }
        mkdir "$stage/gui-src"
        git archive --format=tar -o "$stage/gui-source.tar" "$commit"
        tar -xf "$stage/gui-source.tar" -C "$stage/gui-src"
        ln -s "$repo/node_modules" "$stage/gui-src/node_modules"
        (cd "$stage/gui-src" && npm run build:embed)
        sh "$tool_root/scripts/prepare-gui.sh" "$stage/gui-src/dist/spa" "$payload/gui"
        ;;
    *) echo "未知分包：$kind" >&2; exit 1 ;;
esac

# The host tool must run on the build machine, regardless of package target.
(cd "$tool_root" && go build -o "$stage/mynet-pack" ./cmd/mynet-pack)
"$stage/mynet-pack" -package "$kind" -version "$version" -build-id "$build_id" -commit "$commit" \
    -os "$os" -arch "$arch" -libc "$libc" -sdk-series "${PACKAGE_SDK_SERIES:-}" -abi "${PACKAGE_ABI:-}" \
    -payload "$payload" -out "$PACKAGE_OUTPUT" -channel "${PACKAGE_CHANNEL:-beta}" -key-file "$PACKAGE_KEY_FILE" "$@"
