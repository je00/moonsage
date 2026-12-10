//go:build !linux && !darwin && !windows

package homelan

import "errors"

// Observe 只在 Linux、macOS 上有。
func Observe() (Obs, error) {
	return Obs{}, errors.New("这个系统上还没做读默认网关（只在 Linux、macOS 上有）")
}
