//go:build !windows

package daemon

// stopNet：只有 Windows 有退出时要撤的（WFP 转发层按 LUID 的放行）。
func stopNet(AWG, func(string)) {}
