package winpaths

import "golang.org/x/sys/windows"

// Default 是本机的三个根目录：从系统取（KnownFolder、GetSystemDirectory），不读环境变量（D1：环境变量谁都能改）。
// 取不到时退回出厂的位置。
func Default() Layout {
	l := Layout{ProgramData: `C:\ProgramData`, ProgramFiles: `C:\Program Files`, System: `C:\Windows\System32`}
	if p, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0); err == nil && p != "" {
		l.ProgramData = p
	}
	if p, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0); err == nil && p != "" {
		l.ProgramFiles = p
	}
	if p, err := windows.GetSystemDirectory(); err == nil && p != "" {
		l.System = p
	}
	return l
}
