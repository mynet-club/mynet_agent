//go:build windows

package mynet

// Windows 系统 DNS 读写（D4）。
import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func runtimeOS() string { return runtime.GOOS }

func adapterRow(idx int) (*windows.MibIfRow2, error) {
	if idx <= 0 || uint64(idx) > 1<<32-1 {
		return nil, fmt.Errorf("invalid interface index %d", idx)
	}
	row := &windows.MibIfRow2{InterfaceIndex: uint32(idx)}
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, row); err != nil {
		return nil, fmt.Errorf("interface %d: %w", idx, err)
	}
	return row, nil
}

// HardwareInterface is bit 0 of MIB_IF_ROW2.InterfaceAndOperStatusFlags.
func listNetworkServices() ([]string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var services []string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		row, err := adapterRow(iface.Index)
		if err != nil {
			return nil, err
		}
		if row.OperStatus == windows.IfOperStatusUp && row.InterfaceAndOperStatusFlags&1 != 0 {
			services = append(services, strconv.Itoa(iface.Index))
		}
	}
	return services, nil
}

// Read only static NameServer. Effective DNS may include DHCP servers that
// must never be restored as static configuration.
func readSystemDNS(iface string) ([]string, string, error) {
	idx, err := resolveWindowsIfIndex(iface)
	if err != nil {
		return nil, "", err
	}
	id := strconv.Itoa(idx)
	row, err := adapterRow(idx)
	if err != nil {
		return nil, id, err
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\`+row.InterfaceGuid.String(), registry.QUERY_VALUE)
	if err != nil {
		return nil, id, err
	}
	defer key.Close()
	value, _, err := key.GetStringValue("NameServer")
	if errors.Is(err, registry.ErrNotExist) {
		return nil, id, nil
	}
	if err != nil {
		return nil, id, err
	}
	return strings.Fields(strings.ReplaceAll(value, ",", " ")), id, nil
}

// writeSystemDNS Windows：设置或 Reset。
func writeSystemDNS(iface string, servers []string) error {
	idx, err := resolveWindowsIfIndex(iface)
	if err != nil {
		return err
	}
	var cmd string
	if len(servers) == 0 {
		cmd = fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses", idx)
	} else {
		list := "'" + strings.Join(servers, "','") + "'"
		cmd = fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses %s", idx, list)
	}
	out, err := exec.Command("powershell", "-NoProfile", "-Command", cmd).CombinedOutput()
	if err != nil {
		return fmt.Errorf("Set-DnsClientServerAddress: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func resolveWindowsIfIndex(iface string) (int, error) {
	if n, err := strconv.Atoi(iface); err == nil && n > 0 {
		return n, nil
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return 0, err
	}
	for _, i := range interfaces {
		if iface != "" && strings.EqualFold(i.Name, iface) {
			return i.Index, nil
		}
		if iface == "" && i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
			return i.Index, nil
		}
	}
	return 0, fmt.Errorf("找不到网络接口 %q", iface)
}
