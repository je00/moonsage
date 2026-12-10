//go:build unix

package devices

import "syscall"

// noFollow：读置顶、断线缓存不跟符号链接（主线 11-18 定：坏文件、链接都当空）。
const noFollow = syscall.O_NOFOLLOW
