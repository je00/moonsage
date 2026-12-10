package homelan

import (
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"moonsage/client/internal/winipcfg"
)

var (
	modiphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpNetTable2 = modiphlpapi.NewProc("GetIpNetTable2")
	procFreeMibTable   = modiphlpapi.NewProc("FreeMibTable")
)

// Observe 读默认网关（GetIpForwardTable2，去掉隧道网卡上的，见 PickDefault）、网关在邻居表里的 MAC（GetIpNetTable2）、
// 那张网卡上的 IPv4 地址。不发包。
func Observe() (Obs, error) {
	var o Obs
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return o, err
	}
	var rs []WinRoute
	for i := range rows {
		r := &rows[i]
		if r.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		w := WinRoute{LUID: uint64(r.InterfaceLUID), Gateway: r.NextHop.Addr(), Metric: r.Metric}
		if ipif, err := r.InterfaceLUID.IPInterface(windows.AF_INET); err == nil {
			w.Metric += ipif.Metric
		}
		if ifr, err := r.InterfaceLUID.Interface(); err == nil {
			w.IfType = uint32(ifr.Type)
			w.Alias = ifr.Alias()
		}
		rs = append(rs, w)
	}
	best, ok := PickDefault(rs)
	if !ok {
		return o, nil
	}
	o.Iface, o.Gateway = best.Alias, best.Gateway
	o.Local = ifaceIPv4(o.Iface)
	b, err := netTable()
	if err != nil {
		return o, errors.New("读不了邻居表：" + err.Error())
	}
	o.MAC = MACFromNetTable(b, o.Gateway, best.LUID)
	return o, nil
}

// netTable 把 GetIpNetTable2 的表拷进 Go 内存（按条数算长度），释放系统那份。
func netTable() ([]byte, error) {
	var t unsafe.Pointer
	if r, _, _ := procGetIpNetTable2.Call(windows.AF_INET, uintptr(unsafe.Pointer(&t))); r != 0 {
		return nil, syscall.Errno(r)
	}
	defer procFreeMibTable.Call(uintptr(t))
	n := *(*uint32)(t)
	size := netTableHead + int(n)*netRow2Size
	return append([]byte(nil), unsafe.Slice((*byte)(t), size)...), nil
}
