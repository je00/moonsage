//go:build windows

// 从 wireguard-windows 6ece77b 的 tunnel/winipcfg 原样拷来（MIT，见 README.md），只加了 windows 的 build tag、把 types.go 拆成两份。

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package winipcfg

//go:generate go run golang.org/x/sys/windows/mkwinsyscall -output zwinipcfg_windows.go winipcfg.go
