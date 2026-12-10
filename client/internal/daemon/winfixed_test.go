package daemon

import (
	"errors"
	"os"
	"strings"
	"testing"

	"moonsage/client/internal/winpaths"
)

// 审查低：Windows 上 wstunnel、state_dir、hosts_file 只认安装时的固定位置；默认值就是它们。
func TestFixedPaths(t *testing.T) {
	l := winpaths.Layout{ProgramData: `C:\ProgramData`, ProgramFiles: `C:\Program Files`, System: `C:\Windows\System32`}
	var c Config
	windowsDefaults(&c, l)
	c.AWGConf = l.AWGDir() + `\moonsage.conf` // 安装写的
	if why := fixedPathsProblem(c, l); why != "" {
		t.Fatalf("默认值本身不合格：%s", why)
	}
	if c.HooksDir != "" || c.Socket != winpaths.Pipe {
		t.Fatalf("Windows 上不跑钩子、控制口是管道：%+v", c)
	}
	ok := c
	ok.Wstunnel = strings.ToUpper(c.Wstunnel) // 不分大小写
	ok.TestCAFile = l.Etc() + `\test-ca.pem`  // 测试机：import 拷进 etc 的那份
	if why := fixedPathsProblem(ok, l); why != "" {
		t.Fatalf("大小写不同也该认：%s", why)
	}
	for key, bad := range map[string]func(*Config){
		"wstunnel":   func(c *Config) { c.Wstunnel = `C:\usr\lib\moonsage\wstunnel` },
		"state_dir":  func(c *Config) { c.StateDir = `C:\Users\x\state` },
		"hosts_file": func(c *Config) { c.HostsFile = `C:\Windows\System32\config\SAM` },
		// 复审 L6
		"awg_conf":           func(c *Config) { c.AWGConf = `C:\Users\Public\moonsage.conf` },
		"awg_conf 没写":        func(c *Config) { c.AWGConf = "" },
		"awg_conf 深一层":       func(c *Config) { c.AWGConf = l.AWGDir() + `\x\moonsage.conf` },
		"test_ca_file":       func(c *Config) { c.TestCAFile = `C:\z9\in\gcp-ca.pem` },
		"test_ca_file 在 awg": func(c *Config) { c.TestCAFile = l.AWGDir() + `\ca.pem` },
	} {
		x := c
		bad(&x)
		if why := fixedPathsProblem(x, l); !strings.Contains(why, strings.Fields(key)[0]) {
			t.Errorf("%s 改到别处没拒：%q", key, why)
		}
	}
}

// 复审前自查：Windows 上配置不在（或 etc 不在）不照默认值起；读到了就一定过 check（数据目录整棵树那一步）。
func TestLoadConfigMissing(t *testing.T) {
	missing := func(string) ([]byte, error) { return nil, &os.PathError{Op: "open", Path: "x", Err: os.ErrNotExist} }
	pass := func(Config) error { return nil }
	if _, err := loadConfig("x", missing, pass, false); err == nil || !strings.Contains(err.Error(), "不在") {
		t.Fatalf("Windows：配置不在应当报错，得 %v", err)
	}
	if _, err := loadConfig("x", missing, pass, true); err != nil {
		t.Fatalf("unix：配置不在全用默认，得 %v", err)
	}
	called := false
	read := func(string) ([]byte, error) { return []byte(`{}`), nil }
	if _, err := loadConfig("x", read, func(Config) error { called = true; return errors.New("数据目录不可信") }, false); err == nil || !called {
		t.Fatalf("读到配置以后要过 check：called=%v err=%v", called, err)
	}
}
