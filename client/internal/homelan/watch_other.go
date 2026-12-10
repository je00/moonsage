//go:build !linux && !darwin && !windows

package homelan

import (
	"context"
	"errors"
)

// Watch 只在 Linux、macOS 上有。
func Watch(ctx context.Context, ch chan<- struct{}) error {
	return errors.New("只在 Linux、macOS 上有")
}
