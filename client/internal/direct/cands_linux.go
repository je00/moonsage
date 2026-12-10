package direct

import (
	"net/netip"
	"os"
)

func v6Flags() (map[netip.Addr]AddrInfo, error) {
	b, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return nil, err
	}
	return parseIfInet6(string(b)), nil
}
