//go:build linux || darwin

package detector

import (
	"net"
	"runtime"
)

func interfaceNames() (map[int]string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	names := make(map[int]string, len(ifs))
	for _, i := range ifs {
		names[i.Index] = i.Name
	}
	return names, nil
}

func nativeInterfaces(kind func(string) string) ([]NetworkInterface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	result := make([]NetworkInterface, 0, len(ifs))
	for _, i := range ifs {
		n := NetworkInterface{Name: i.Name, MTU: i.MTU, MAC: i.HardwareAddr.String(), Type: kind(i.Name), State: "down"}
		if i.Flags&net.FlagUp != 0 {
			n.State = "up"
		}
		addrs, err := i.Addrs()
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			if ip, ok := addr.(*net.IPNet); ok && ip.IP.To4() != nil {
				value := ip.String()
				if runtime.GOOS == "darwin" {
					value = ip.IP.String()
				}
				n.IPs = append(n.IPs, value)
			}
		}
		result = append(result, n)
	}
	return result, nil
}
