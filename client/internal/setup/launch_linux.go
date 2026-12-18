package setup

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// ctime detects replacement even if the new file preserves the old mtime.
func configStamp(info os.FileInfo) int64 { return info.Sys().(*syscall.Stat_t).Ctim.Nano() }

func launchPaths() (Paths, string) {
	p := DefaultPaths()
	return p, p.Unit(UnitMain)
}

func processStart(pid int) (int64, error) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	// comm can contain spaces and right parentheses. Field 22 is starttime.
	line := string(stat)
	fields := strings.Fields(line[strings.LastIndexByte(line, ')')+1:])
	if len(fields) <= 19 {
		return 0, fmt.Errorf("进程 %d 的 stat 不完整", pid)
	}
	return strconv.ParseInt(fields[19], 10, 64)
}
