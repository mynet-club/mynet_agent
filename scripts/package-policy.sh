# Keep beta Agent packages on the same defaults as native desktop installers.
# An explicit upgrade.json continues to take precedence at runtime.
package_policy_flags() {
    case "$1:$2:$3" in
        mynet-agent:beta:darwin|mynet-agent:beta:linux|mynet-agent:beta:windows)
            printf '%s\n' '-X github.com/mynet-club/mynet_agent/mynet/upgrade.DefaultChannel=beta -X github.com/mynet-club/mynet_agent/mynet/upgrade.DefaultMode=notify'
            ;;
    esac
}
