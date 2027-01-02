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

verify_binary_arch() {
    _file=$1
    _target_os=$2
    _target_arch=$3
    if ! command -v file >/dev/null 2>&1; then
        return 0
    fi
    _desc=$(file -b "$_file" 2>/dev/null || true)
    case "$_target_os/$_target_arch" in
        linux/amd64|openwrt/amd64)
            printf '%s' "$_desc" | grep -Eiq 'ELF.*(x86-64|x86_64|AMD64)' || {
                echo "二进制架构不匹配（期望 $_target_os/$_target_arch）: $_file => $_desc" >&2; exit 1;
            } ;;
        linux/arm64|openwrt/arm64)
            printf '%s' "$_desc" | grep -Eiq 'ELF.*(aarch64|ARM aarch64)' || {
                echo "二进制架构不匹配（期望 $_target_os/$_target_arch）: $_file => $_desc" >&2; exit 1;
            } ;;
        darwin/amd64)
            printf '%s' "$_desc" | grep -Eiq 'Mach-O.*x86_64' || {
                echo "二进制架构不匹配（期望 $_target_os/$_target_arch）: $_file => $_desc" >&2; exit 1;
            } ;;
        darwin/arm64)
            printf '%s' "$_desc" | grep -Eiq 'Mach-O.*arm64' || {
                echo "二进制架构不匹配（期望 $_target_os/$_target_arch）: $_file => $_desc" >&2; exit 1;
            } ;;
        windows/amd64)
            printf '%s' "$_desc" | grep -Eiq 'PE32\+.*(x86-64|AMD64)' || {
                echo "二进制架构不匹配（期望 $_target_os/$_target_arch）: $_file => $_desc" >&2; exit 1;
            } ;;
        windows/arm64)
            printf '%s' "$_desc" | grep -Eiq 'PE32\+.*(Aarch64|ARM64)' || {
                echo "二进制架构不匹配（期望 $_target_os/$_target_arch）: $_file => $_desc" >&2; exit 1;
            } ;;
    esac
}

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
                    # Exercise the embedded assets even when this host has an active generation.
                    mkdir "$stage/ui-check-root"
                    MYNET_INSTALL_ROOT="$(cd "$stage/ui-check-root" && pwd -P)" \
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
            actual_updater=$(awk -F'"' '/^const UpdaterVersionV2 = / {print $2}' mynet/upgrade/generation_v2.go)
            if [ -z "$actual_updater" ] || [ "$version" != "$actual_updater" ]; then
                echo "mynet-updater 版本 ($version) 与源码 UpdaterVersionV2 ($actual_updater) 不一致，禁止用 Bundle 版本覆盖独立组件版本" >&2
                exit 1
            fi
        fi
        module=github.com/mynet-club/mynet_agent
        . "$tool_root/scripts/package-policy.sh"
        policy_flags=$(package_policy_flags "$kind" "${PACKAGE_CHANNEL:-beta}" "$os")
        for name in $programs; do
            extra_ldflags=
            cgo=0
            build_tags=$tags
            if [ "$name" = mynetd ] && [ "$tags" = embed ]; then
                xfer_src=${XFER_SOURCE:-../mynet_xfer}
                check_xfer() {
                    test "$(git -C "$xfer_src" rev-parse HEAD)" = "${XFER_COMMIT:?set frozen XFER_COMMIT}" &&
                    test -z "$(git -C "$xfer_src" status --porcelain)" || {
                        echo "Xfer source differs from release input" >&2
                        exit 1
                    }
                }
                check_xfer
                actual_xfer=$(awk -F'"' '/^\[/ {pkg=($0=="[workspace.package]")} pkg && /^version *=/ {print $2; exit}' "$xfer_src/Cargo.toml")
                if [ -z "$actual_xfer" ] || [ "${XFER_VERSION:-$actual_xfer}" != "$actual_xfer" ]; then
                    echo "Xfer version differs from release input" >&2
                    exit 1
                fi
                export XFER_VERSION="$actual_xfer"
                case "$os/$arch" in
                    windows/amd64) CC=${XFER_CC:-x86_64-w64-mingw32-gcc} ;;
                    linux/arm64|linux/amd64)
                        : "${XFER_SYSROOT:?run scripts/prepare-xfer-glibc231.sh first}"
                        export XFER_LINUX_ARCH="$arch"
                        CC="$tool_root/scripts/xfer-linux-cc"
                        ;;
                    darwin/*)
                        export MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-13.0}
                        if [ "$native_os" = darwin ]; then
                            CC=${XFER_CC:-clang}
                        else
                            export PATH="/opt/osxcross/bin:$PATH"
                            export SDKROOT=${SDKROOT:-/opt/osxcross/SDK/MacOSX26.5.sdk}
                            cpu=x86_64
                            [ "$arch" != arm64 ] || cpu=aarch64
                            CC=${XFER_CC:-$cpu-apple-darwin25.5-clang}
                            export AR=${XFER_AR:-$cpu-apple-darwin25.5-ar}
                            export CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER="$CC"
                            export CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER="$CC"
                        fi
                        ;;
                esac
                export CC
                libdir=$(sh scripts/build-xfer.sh "$os" "$arch")
                export CGO_LDFLAGS="-L$libdir ${CGO_LDFLAGS:-}"
                check_xfer
                cgo=1
                build_tags="$tags,mynet_xfer"
                if [ "$os" = linux ]; then
                    # Keep pre-Xfer distro compatibility even when the builder has newer glibc.
                    build_tags="$build_tags,netgo,osusergo"
                    extra_ldflags="-linkmode=external"
                fi
            fi
            GOOS="$goos" GOARCH="$goarch" GOARM="$goarm" CGO_ENABLED=$cgo go build -buildvcs=true -tags "$build_tags" \
                -ldflags "-s -w $extra_ldflags $policy_flags -X $module/shared/utils.AppVersion=$version -X $module/shared/utils.GnbBaseline=${GNB_BASELINE:-dev} -X $module/shared/utils.GnbPatchStack=${GNB_PATCHES:-dev} -X $module/shared/utils.BuildStamp=$build_id@$commit -X $module/mynet.Version=$version -X main.version=$version" \
                -o "$payload/bin/$name$ext" "./cmd/$name"
            go version -m "$payload/bin/$name$ext" >/dev/null
            if [ "$os" = linux ] && [ "$cgo" = 1 ]; then
                sh scripts/check-xfer-linux.sh "$payload/bin/$name$ext" "$arch"
            fi
            if [ "$os" = linux ] || [ "$os" = openwrt ]; then
                if command -v readelf >/dev/null 2>&1; then
                    readelf -S "$payload/bin/$name$ext" >/dev/null
                fi
            fi
            verify_binary_arch "$payload/bin/$name$ext" "$os" "$arch"
        done
        check_source
        ;;
    gnb)
        [ -f scripts/gnb-dist.sh ] || { echo "请从 mynet_gnb 仓库运行" >&2; exit 1; }
        if [ -f version ]; then
            gnb_base=$(tr -d '[:space:]' < version)
            case "$version" in
                "$gnb_base"|"$gnb_base"-*) ;;
                *) echo "gnb 版本 ($version) 与源码 version ($gnb_base) 不一致，禁止用 Bundle 版本覆盖独立组件版本" >&2; exit 1 ;;
            esac
        fi
        gnb_os=$os
        [ "$os" != windows ] || gnb_os=mingw
        set --
        case "$os" in
            linux)
                if [ "$os" != "$native_os" ] || [ "$arch" != "$native_arch" ]; then
                    _gnb_cc=${PACKAGE_CC:-}
                    if [ -z "$_gnb_cc" ] && [ "$arch" = arm64 ] && command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
                        _gnb_cc=aarch64-linux-gnu-gcc
                    fi
                    [ -n "$_gnb_cc" ] || { echo "交叉构建 Linux GNB ($arch) 需设置 PACKAGE_CC" >&2; exit 1; }
                    set -- --make-var "CC=$_gnb_cc"
                    [ -z "${PACKAGE_STRIP:-}" ] || set -- "$@" --make-var "STRIP=$PACKAGE_STRIP"
                fi ;;
            darwin)
                case "$arch" in
                    amd64) _apple_arch=x86_64 ;;
                    arm64) _apple_arch=arm64 ;;
                    *) echo "Darwin GNB 仅支持 amd64/arm64，收到: $arch" >&2; exit 1 ;;
                esac
                if [ "$native_os" = darwin ]; then
                    if [ -n "${PACKAGE_CC:-}" ]; then
                        set -- --make-var "CC=$PACKAGE_CC"
                    elif [ "$arch" != "$native_arch" ]; then
                        set -- --make-var "CC=clang -arch $_apple_arch"
                    fi
                else
                    _gnb_cc=${PACKAGE_CC:-}
                    if [ -z "$_gnb_cc" ]; then
                        if [ "$arch" = arm64 ] && command -v oa64-clang >/dev/null 2>&1; then
                            _gnb_cc=oa64-clang
                        elif [ "$arch" = amd64 ] && command -v o64-clang >/dev/null 2>&1; then
                            _gnb_cc=o64-clang
                        fi
                    fi
                    [ -n "$_gnb_cc" ] || { echo "跨平台构建 Darwin GNB ($arch) 需设置 PACKAGE_CC（如 oa64-clang/o64-clang）" >&2; exit 1; }
                    set -- --make-var "CC=$_gnb_cc"
                    # Makefile.Darwin 硬编码调用 `strip`；Linux 宿主 GNU strip 无法识别 Mach-O，
                    # 为本轮 gnb-dist.sh 临时将对应 osxcross Mach-O strip 挂到 PATH 最前。
                    _darwin_strip=${PACKAGE_STRIP:-}
                    if [ -z "$_darwin_strip" ]; then
                        _cc_dir=$(dirname "$(command -v "$_gnb_cc")")
                        for _cand in "$_cc_dir/${_apple_arch}-apple-darwin"*-strip "$_cc_dir/"*-apple-darwin*-strip; do
                            if [ -x "$_cand" ]; then
                                _darwin_strip="$_cand"
                                break
                            fi
                        done
                    fi
                    if [ -n "$_darwin_strip" ]; then
                        mkdir -p "$stage/darwin-bin"
                        ln -sf "$_darwin_strip" "$stage/darwin-bin/strip"
                        _gnb_path="$stage/darwin-bin:$PATH"
                    fi
                fi
                [ -z "${PACKAGE_STRIP:-}" ] || set -- "$@" --make-var "STRIP=$PACKAGE_STRIP" ;;
            windows)
                case "$arch" in
                    amd64)
                        _win_cc=${PACKAGE_CC:-x86_64-w64-mingw32-gcc}
                        _win_windres=${PACKAGE_WINDRES:-x86_64-w64-mingw32-windres} ;;
                    arm64)
                        _win_cc=${PACKAGE_CC:-aarch64-w64-mingw32-gcc}
                        _win_windres=${PACKAGE_WINDRES:-aarch64-w64-mingw32-windres} ;;
                    *) echo "Windows GNB 仅支持 amd64/arm64，收到: $arch" >&2; exit 1 ;;
                esac
                # Match mynet_gnb build_windows.yml for MinGW.
                export CFLAGS="${CFLAGS:-} -DSIGALRM=14"
                set -- --make-var "CC=$_win_cc" --make-var "WINDRES=$_win_windres" ;;
            openwrt)
                : "${PACKAGE_CC:?set PACKAGE_CC to the SDK C compiler}" "${PACKAGE_SDK_SERIES:?set PACKAGE_SDK_SERIES}"
                set -- --make-var "CC=$PACKAGE_CC"
                [ -z "${PACKAGE_LDFLAGS:-}" ] || set -- "$@" --make-var "LDFLAGS=$PACKAGE_LDFLAGS"
                [ -z "${PACKAGE_STRIP:-}" ] || set -- "$@" --make-var "STRIP=$PACKAGE_STRIP" ;;
            *) echo "不支持的 GNB 构建目标 $os/$arch" >&2; exit 1 ;;
        esac
        case "$version" in
            1.7.0-beta|1.7.0-beta-rc.1|1.7.0-beta-rc.2|1.7.0-beta-rc.3|1.7.0-beta-rc.4|1.7.0-beta-rc.5)
                [ "${PACKAGE_CHANNEL:-beta}" = beta ] || { echo "GNB beta requires beta channel" >&2; exit 1; }
                source_channel=beta
                check_source
                sh scripts/release-sources.sh verify beta "v$version" ;;
            1.7.*) echo "GNB $version has no approved source route" >&2; exit 1 ;;
            *) source_channel=main ;;
        esac
        [ "$(sh scripts/release-sources.sh require "$source_channel" src_version)" = "$gnb_base" ] || {
            echo "GNB source pin does not match checkout version" >&2; exit 1;
        }
        PATH="${_gnb_path:-$PATH}" sh scripts/gnb-dist.sh --channel "$source_channel" --os "$gnb_os" --arch "$arch" \
            --sdk-series "${PACKAGE_SDK_SERIES:-}" --tag "v$version" --out "$stage/gnb" "$@"
        pinned_source=$(sh scripts/release-sources.sh require "$source_channel" release_source_commit)
        [ "$(sed -n 's/^channel=//p' "$stage/gnb/MANIFEST")" = "$source_channel" ] &&
            [ "$(sed -n 's/^release_source_commit=//p' "$stage/gnb/MANIFEST")" = "$pinned_source" ] || {
            echo "GNB manifest does not match selected source" >&2; exit 1;
        }
        if [ "$source_channel" = beta ]; then check_source; fi
        commit=$pinned_source
        for name in gnb gnb_ctl gnb_es gnb_crypto; do
            cp "$stage/gnb/$name$ext" "$payload/bin/"
        done
        verify_binary_arch "$payload/bin/gnb$ext" "$os" "$arch"
        if [ "$os" = windows ]; then
            : "${WINTUN_DLL:?set WINTUN_DLL to a verified local copy}"
            sh "$tool_root/../mynet_desktop/scripts/fetch-wintun.sh" "$payload/bin" "$WINTUN_DLL"
        fi
        set -- -gnb-checksums "$stage/gnb/SHA256SUMS"
        ;;
    utc-client)
        [ -f apps/utcd/main.c ] || { echo "请从 mynet_utc 仓库运行" >&2; exit 1; }
        if [ -f VERSION ]; then
            utc_base=$(tr -d '[:space:]' < VERSION)
            case "$version" in
                "$utc_base"|"$utc_base"-*) ;;
                *) echo "utc-client 版本 ($version) 与源码 VERSION ($utc_base) 不一致，禁止用 Bundle 版本覆盖独立组件版本" >&2; exit 1 ;;
            esac
        fi
        check_source
        utc_platform=$os
        [ "$os" != darwin ] || utc_platform=macos
        set -- PLATFORM="$utc_platform" OBJ_DIR="$stage/obj" LIB_DIR="$stage/lib" BIN_DIR="$payload/bin"
        _ssl_prefix=${PACKAGE_OPENSSL_PREFIX:-${OPENSSL_PREFIX:-}}
        case "$os" in
            linux)
                if [ "$os" != "$native_os" ] || [ "$arch" != "$native_arch" ]; then
                    _utc_cc=${PACKAGE_CC:-}
                    _utc_ar=${PACKAGE_AR:-}
                    if [ -z "$_utc_cc" ] && [ "$arch" = arm64 ] && command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
                        _utc_cc=aarch64-linux-gnu-gcc
                        [ -n "$_utc_ar" ] || _utc_ar=aarch64-linux-gnu-ar
                    fi
                    [ -n "$_utc_cc" ] || { echo "交叉构建 Linux utc-client ($arch) 需设置 PACKAGE_CC" >&2; exit 1; }
                    set -- "$@" "CC=$_utc_cc" DISABLE_LIBURING=1
                    [ -z "$_utc_ar" ] || set -- "$@" "AR=$_utc_ar"
                    if [ -z "$_ssl_prefix" ] && [ "$arch" = arm64 ] && [ -d /opt/openssl-linux-arm64 ]; then
                        _ssl_prefix=/opt/openssl-linux-arm64
                    fi
                fi
                # Linux 发行包默认动态链接（STATIC=0），避免静态链接导致体积膨胀（~9MB/二进制）。
                set -- "$@" "STATIC=${PACKAGE_STATIC:-0}"
                [ -z "$_ssl_prefix" ] || set -- "$@" "OPENSSL_PREFIX=$_ssl_prefix" ;;
            openwrt)
                : "${OPENWRT_SDK:?交叉构建 OpenWrt utc-client 需设置 OPENWRT_SDK}"
                case "$arch" in
                    amd64) _owrt_arch=x86_64 ;;
                    arm64) _owrt_arch=aarch64 ;;
                    *) echo "OpenWrt utc-client 仅支持 amd64/arm64，收到: $arch" >&2; exit 1 ;;
                esac
                if [ -z "$_ssl_prefix" ] && [ -d "/opt/openwrt-sdk/openssl/3.0.16/$_owrt_arch" ]; then
                    _ssl_prefix="/opt/openwrt-sdk/openssl/3.0.16/$_owrt_arch"
                fi
                [ -n "$_ssl_prefix" ] || { echo "交叉构建 OpenWrt utc-client 需设置 OPENSSL_PREFIX（或 PACKAGE_OPENSSL_PREFIX）" >&2; exit 1; }
                set -- "$@" "OPENWRT_SDK=$OPENWRT_SDK" "OPENWRT_ARCH=$_owrt_arch" "OPENSSL_PREFIX=$_ssl_prefix" ;;
            darwin)
                case "$arch" in
                    amd64) _apple_arch=x86_64 ;;
                    arm64) _apple_arch=arm64 ;;
                    *) echo "Darwin utc-client 仅支持 amd64/arm64，收到: $arch" >&2; exit 1 ;;
                esac
                if [ "$native_os" = darwin ]; then
                    if [ -n "${PACKAGE_CC:-}" ]; then
                        set -- "$@" "CC=$PACKAGE_CC"
                    fi
                    if [ "$arch" != "$native_arch" ]; then
                        set -- "$@" "MACOS_ARCH=$_apple_arch"
                    fi
                    [ -z "${PACKAGE_AR:-}" ] || set -- "$@" "AR=$PACKAGE_AR"
                else
                    _utc_cc=${PACKAGE_CC:-}
                    if [ -z "$_utc_cc" ]; then
                        if [ "$arch" = arm64 ] && command -v oa64-clang >/dev/null 2>&1; then
                            _utc_cc=oa64-clang
                        elif [ "$arch" = amd64 ] && command -v o64-clang >/dev/null 2>&1; then
                            _utc_cc=o64-clang
                        fi
                    fi
                    [ -n "$_utc_cc" ] || { echo "跨平台构建 Darwin utc-client ($arch) 需设置 PACKAGE_CC（如 oa64-clang/o64-clang）" >&2; exit 1; }
                    _utc_ar=${PACKAGE_AR:-}
                    if [ -z "$_utc_ar" ]; then
                        _cc_dir=$(dirname "$(command -v "$_utc_cc")")
                        for _cand in "$_cc_dir/${_apple_arch}-apple-darwin"*-ar; do
                            if [ -x "$_cand" ]; then
                                _utc_ar="$_cand"
                                break
                            fi
                        done
                    fi
                    set -- "$@" "CC=$_utc_cc"
                    [ -z "$_utc_ar" ] || set -- "$@" "AR=$_utc_ar"
                    if [ -z "$_ssl_prefix" ] && [ -d "/opt/openssl-darwin-$arch" ]; then
                        _ssl_prefix="/opt/openssl-darwin-$arch"
                    fi
                fi
                [ -z "$_ssl_prefix" ] || set -- "$@" "OPENSSL_PREFIX=$_ssl_prefix" ;;
            windows)
                case "$arch" in
                    amd64)
                        _win_cc=${PACKAGE_CC:-x86_64-w64-mingw32-gcc}
                        _win_ar=${PACKAGE_AR:-x86_64-w64-mingw32-ar}
                        if [ -z "$_ssl_prefix" ] && [ -d /opt/openssl-mingw64 ]; then
                            _ssl_prefix=/opt/openssl-mingw64
                        fi ;;
                    arm64)
                        _win_cc=${PACKAGE_CC:-aarch64-w64-mingw32-gcc}
                        _win_ar=${PACKAGE_AR:-aarch64-w64-mingw32-ar} ;;
                    *) echo "Windows utc-client 仅支持 amd64/arm64，收到: $arch" >&2; exit 1 ;;
                esac
                set -- "$@" "CC=$_win_cc" "AR=$_win_ar"
                [ -z "$_ssl_prefix" ] || set -- "$@" "OPENSSL_PREFIX=$_ssl_prefix" ;;
            *) echo "不支持的 utc-client 构建目标 $os/$arch" >&2; exit 1 ;;
        esac
        _jobs=$(nproc 2>/dev/null || echo 4)
        make -j"$_jobs" "$@" "$payload/bin/utcd$ext" "$payload/bin/utc-edge$ext"
        verify_binary_arch "$payload/bin/utcd$ext" "$os" "$arch"
        verify_binary_arch "$payload/bin/utc-edge$ext" "$os" "$arch"
        check_source
        set -- # clear make args before passing to mynet-pack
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
(cd "$tool_root" && env -u CC -u AR -u CGO_LDFLAGS CGO_ENABLED=0 go build -o "$stage/mynet-pack" ./cmd/mynet-pack)
"$stage/mynet-pack" -package "$kind" -version "$version" -build-id "$build_id" -commit "$commit" \
    -os "$os" -arch "$arch" -libc "$libc" -sdk-series "${PACKAGE_SDK_SERIES:-}" -abi "${PACKAGE_ABI:-}" \
    -payload "$payload" -out "$PACKAGE_OUTPUT" -channel "${PACKAGE_CHANNEL:-beta}" -key-file "$PACKAGE_KEY_FILE" "$@"
