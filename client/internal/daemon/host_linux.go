package daemon

// hostsChanged：Linux 上改 /etc/hosts 立刻生效，不用刷缓存。
func hostsChanged(func(string)) func() { return nil }
