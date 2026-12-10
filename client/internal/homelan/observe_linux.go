package homelan

import (
	"errors"
	"os"
)

// Observe 读默认网关（/proc/net/route）、网关在邻居表里的 MAC（/proc/net/arp）、那张网卡上的 IPv4 地址。不发包。
func Observe() (Obs, error) {
	var o Obs
	rf, err := os.Open("/proc/net/route")
	if err != nil {
		return o, err
	}
	o.Iface, o.Gateway = parseRoute(rf)
	rf.Close()
	if !o.Gateway.IsValid() {
		return o, nil
	}
	o.Local = ifaceIPv4(o.Iface)
	af, err := os.Open("/proc/net/arp")
	if err != nil {
		return o, errors.New("读不了邻居表：" + err.Error())
	}
	defer af.Close()
	o.MAC = parseARP(af, o.Gateway, o.Iface)
	return o, nil
}
