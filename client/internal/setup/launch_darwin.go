package setup

import (
	"os"

	"golang.org/x/sys/unix"
)

func configStamp(info os.FileInfo) int64 { return info.ModTime().UnixNano() }

func launchPaths() (Paths, string) {
	p := DarwinPaths()
	if !exists(p.Plist()) && exists(macGuard) {
		return p, macTrial
	}
	return p, p.Plist()
}

func processStart(pid int) (int64, error) {
	proc, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, err
	}
	return proc.Proc.P_starttime.Nano(), nil
}
