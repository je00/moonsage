package daemon

import (
	"syscall"

	"golang.org/x/sys/windows"
)

var procDnsFlushResolverCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// hostsChanged：Windows 上解析是 DNS Client 服务代查、带缓存的，改完 hosts 刷一次（D6）。
func hostsChanged(log func(string)) func() {
	return func() {
		if r, _, e := procDnsFlushResolverCache.Call(); r == 0 {
			log("刷 DNS 缓存失败（" + e.(syscall.Errno).Error() + "），改过的名字要等缓存过期才生效")
		}
	}
}
