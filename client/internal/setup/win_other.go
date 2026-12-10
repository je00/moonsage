//go:build !windows

package setup

import "errors"

// realWinSys：只有 Windows 上有（测试里 Env.Win 换成假的）。
func realWinSys() (WinSys, error) { return nil, errors.New("只有 Windows 上有") }
