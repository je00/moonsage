package daemon

import (
	"runtime"
	"testing"

	"moonsage/client/internal/awgemb"
	"moonsage/client/internal/awgext"
)

func TestNewDriver(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS driver selection")
	}
	c := Defaults()
	d, err := newDriver(c, func(string) {})
	if _, ok := d.(*awgext.Driver); err != nil || !ok {
		t.Fatalf("没有 awg_conf 应当用外挂驱动：%T %v", d, err)
	}
	c.Interface, c.AWGConf = "utun", "/etc/moonsage/awg.conf"
	d, err = newDriver(c, func(string) {})
	if e, ok := d.(*awgemb.Driver); err != nil || !ok || e.Iface != "utun" || e.Conf != "/etc/moonsage/awg.conf" || e.Net == nil {
		t.Fatalf("macOS 上有 awg_conf 应当用内嵌驱动：%T %v", d, err)
	}
}
