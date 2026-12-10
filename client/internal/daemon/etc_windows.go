package daemon

import (
	"errors"
	"io"

	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

// etcDir 是配置目录（%ProgramData%\MoonSage\etc，从系统取）。
func etcDir() string { return winpaths.Default().Etc() }

// allowFileOK：例外表正好在配置目录这一层；不分大小写，..、\\?\、UNC、正斜杠都不算（winpaths.DirectlyIn，WK4）。
func allowFileOK(p string) bool { return winpaths.DirectlyIn(p, etcDir()) }

// platformDefaults：Windows 上的默认位置是安装时的固定位置（审查低）。
func platformDefaults(c *Config) { windowsDefaults(c, winpaths.Default()) }

// defaultCoreNames 是认上网内核的默认名单（Windows 上不带 alpha 内核，方案 D8）。
var defaultCoreNames = []string{"verge-mihomo.exe"}

// readConfigFile 不跟链接地读配置；文件和它所在的目录都得只有 SYSTEM、管理员改得了（winsec.OpenTrusted，审查 B1）。
func readConfigFile(path string) ([]byte, error) {
	f, err := winsec.OpenTrusted(path)
	if err != nil {
		if errors.Is(err, winsec.ErrLink) {
			return nil, errors.New("配置 " + path + " 是链接，不读")
		}
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// checkPlatform：wstunnel、state_dir、hosts_file 只认固定位置；数据目录（etc、awg、state 和里面的每一项）整棵树
// 都得只有 SYSTEM、管理员改得了、没有链接（审查 B1：不然 moonsaged 会以 SYSTEM 用别人能改的档案、配置、程序）。
func checkPlatform(c Config) error {
	l := winpaths.Default()
	if why := fixedPathsProblem(c, l); why != "" {
		return errors.New("配置不对：" + why)
	}
	if why := winsec.CheckInstalledTree(l.Data()); why != "" {
		return errors.New("数据目录不可信，不起（" + why + "）：以管理员重跑安装包里的 moonsage-install.ps1")
	}
	return nil
}

// missingConfigOK：Windows 上配置不在不照默认值起（不然整棵树的核对被跳过）。
const missingConfigOK = false
