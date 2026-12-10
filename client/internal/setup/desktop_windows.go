package setup

import "os"

// fileUID：Windows 上没有 desktop-setup（Linux 电脑版才有）。
func fileUID(os.FileInfo) int { return -1 }

// readRegular：Windows 上没有 desktop-setup，照普通读法。
func readRegular(path string, max int64) ([]byte, os.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	b, err := os.ReadFile(path)
	if int64(len(b)) > max {
		b = b[:max]
	}
	return b, fi, err
}

// Windows 上没有 desktop-setup（Linux 电脑版才有），/etc/moonsage 的权限（107）也无从谈起。
func checkEtc(string, int) ([]string, error)      { return nil, nil }
func tightenDir(string, int) (os.FileMode, error) { return 0, nil }
func openEtc(string, int) (bool, error)           { return false, nil }
func etcMode(string) (os.FileMode, error)         { return 0o711, nil }
func closeEtc(string) error                       { return nil }
func probeDesktop(path string) error              { _, err := os.Lstat(path); return err }
