package setup

import (
	"os"

	"golang.org/x/sys/windows"
	"moonsage/client/internal/winpaths"
)

func configStamp(info os.FileInfo) int64 { return info.ModTime().UnixNano() }

func launchPaths() (Paths, string) { return WindowsPaths(winpaths.Default()), "" }

func processStart(pid int) (int64, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	var created, exit, kernel, user windows.Filetime
	err = windows.GetProcessTimes(h, &created, &exit, &kernel, &user)
	return created.Nanoseconds(), err
}
