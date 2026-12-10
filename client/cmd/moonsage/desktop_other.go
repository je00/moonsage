//go:build !linux

package main

import (
	"context"
	"fmt"

	"moonsage/client/internal/setup"
)

// --offline、desktop-setup 只有 Linux 电脑版有（macOS 关断网保护照旧经 moonsaged；Windows 有 wfp-clear）。
var (
	doOffline = func(context.Context, *setup.Env) error {
		return fmt.Errorf("%w：--offline 只有 Linux 上有", setup.ErrUsage)
	}
	doDesktopSetup = func(_ context.Context, e *setup.Env, _ setup.DesktopLayout, _ setup.DesktopOpts) int {
		fmt.Fprintln(e.Out, "moonsage desktop-setup：只有 Linux 电脑版有")
		return 2
	}
	doDesktopCheck = func(_ context.Context, e *setup.Env, _ setup.DesktopLayout) int {
		fmt.Fprintln(e.Out, "moonsage desktop-setup：只有 Linux 电脑版有")
		return 2
	}
)
