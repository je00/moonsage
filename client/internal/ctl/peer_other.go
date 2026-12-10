//go:build !linux && !darwin && !windows

package ctl

import "net"

// peerUID 在别的系统上还没做：一律当读不出来（要特权的命令都拒）。
func peerUID(net.Conn) int { return -1 }
