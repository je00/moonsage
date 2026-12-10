//go:build !linux

package blackhole

import (
	"context"
	"errors"
)

// Watch 只在 Linux 上有。
func Watch(ctx context.Context, ch chan<- struct{}) error { return errors.New("只在 Linux 上有") }
