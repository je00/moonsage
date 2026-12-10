package daemon

import (
	"strings"

	"moonsage/client/internal/winpaths"
)

// fixedPathsProblem 是 Windows 上配置里不许改的那几项（审查低、复审 L6）：moonsaged 以 SYSTEM 起 wstunnel、往 hosts 写、在
// state_dir 里写档案和日志，这几处只认安装时的固定位置（l 算出来的），写别处就拒。Defaults() 在 Windows 上就是这几处；
// 原来是 unix 的路径，/usr/lib/moonsage/wstunnel 会落到 C:\usr\…，C:\ 下普通用户能建目录。不分大小写。返回空是合格。
func fixedPathsProblem(c Config, l winpaths.Layout) string {
	var bad []string
	for _, x := range []struct{ key, got, want string }{
		{"wstunnel", c.Wstunnel, l.Wstunnel()},
		{"state_dir", c.StateDir, l.State()},
		{"hosts_file", c.HostsFile, l.Hosts()},
	} {
		if !strings.EqualFold(strings.TrimRight(x.got, `\`), x.want) {
			bad = append(bad, x.key+" 是 "+x.got+"，只能是 "+x.want)
		}
	}
	// 复审 L6：AWG 配置（有私钥）只认 etc\awg 这一层，测试 CA（决定信谁）只认 etc 这一层：都在受保护的数据目录里，
	// 写到别处（别人改得了的地方）就拒。
	if !winpaths.DirectlyIn(c.AWGConf, l.AWGDir()) {
		bad = append(bad, "awg_conf 是 "+c.AWGConf+"，只能放在 "+l.AWGDir()+" 下")
	}
	if c.TestCAFile != "" && !winpaths.DirectlyIn(c.TestCAFile, l.Etc()) {
		bad = append(bad, "test_ca_file 是 "+c.TestCAFile+"，只能放在 "+l.Etc()+" 下")
	}
	return strings.Join(bad, "；")
}

// windowsDefaults 是 Windows 上的默认位置（安装写的配置也是这几处）。
func windowsDefaults(c *Config, l winpaths.Layout) {
	c.Wstunnel, c.StateDir, c.HostsFile = l.Wstunnel(), l.State(), l.Hosts()
	c.Socket, c.HooksDir = winpaths.Pipe, ""
}
