package homelan

import (
	"context"
	"os/exec"
	"time"
)

// Observe 读默认网关（route -n get default）、网关在邻居表里的 MAC（arp -n）、那张网卡上的 IPv4 地址。不发包。
func Observe() (Obs, error) {
	run := func(name string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, name, args...).CombinedOutput()
	}
	return observeWith(run, ifaceIPv4)
}
