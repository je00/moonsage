package direct

import (
	"context"
	"net/netip"
	"os/exec"
	"time"
)

func v6Flags() (map[netip.Addr]AddrInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/sbin/ifconfig").Output()
	if err != nil {
		return nil, err
	}
	return parseIfconfig(string(out)), nil
}
