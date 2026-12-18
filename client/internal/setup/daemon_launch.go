package setup

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
)

// Only the daemon can attest to what it loaded. Reopening the installed path
// during an upgrade could hash a replacement that has never run.
type daemonLaunch struct {
	PID                       int
	Started                   int64
	Args, Image, Config, Unit string
	ConfigTime                int64
	Desktop                   string
}

func launchRecord(p Paths, unit string) string {
	dir := p.State
	if unit == p.Unit(UnitMain) {
		dir = p.Run // systemd RuntimeDirectory, readable by desktop-setup --check
	}
	return filepath.Join(dir, "daemon-launch.json")
}

func launchArgs(args []string) string {
	b, _ := json.Marshal(args)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func daemonImage(p Paths, exe string) (string, error) {
	paths := []string{exe, p.Wstunnel()}
	if p.Win {
		for _, name := range []string{"wintun.dll", "vcruntime140.dll"} {
			paths = append(paths, filepath.Join(p.Lib, name))
		}
	}
	h := sha256.New()
	for _, path := range paths {
		sum, err := fileSum(path)
		if err != nil {
			return "", err
		}
		h.Write([]byte(sum))
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// RecordDaemonLaunch is best effort. Missing evidence forces a refresh, never
// a failed daemon start. Only record the fixed, installed desktop invocation.
func RecordDaemonLaunch(cfgPath, configSum, desktopSum string) error {
	p, unit := launchPaths()
	if configSum == "" || cfgPath != p.Config() || !slices.Equal(os.Args, []string{p.Sbin, "-config", p.Config()}) {
		return nil
	}
	exe, err := os.Executable()
	if err != nil || !sameFile(exe, p.Sbin) {
		return fmt.Errorf("无法核实运行中的 %s", p.Sbin)
	}
	if p.Win {
		ws, err := realWinSys()
		if err != nil {
			return err
		}
		pid, err := ws.InstalledPID(p)
		if err != nil || pid != os.Getpid() {
			return err
		}
	}
	if runtime.GOOS == "linux" {
		if os.Getenv("INVOCATION_ID") == "" || !exists(DefaultDesktopLayout().DesktopJSON) {
			return nil
		}
		exe = "/proc/self/exe"
	}
	return saveLaunch(p, unit, exe, configSum, desktopSum, os.Args)
}

func sameFile(a, b string) bool {
	x, err := os.Stat(a)
	y, err2 := os.Stat(b)
	return err == nil && err2 == nil && os.SameFile(x, y)
}

func desktopDigest(p Paths) (string, error) {
	b, _, err := readRegular(filepath.Join(p.Etc, "desktop.json"), 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

func saveLaunch(p Paths, unit, exe, configSum, desktopSum string, args []string) error {
	s := daemonLaunch{PID: os.Getpid(), Args: launchArgs(args), Config: configSum}
	var err error
	if s.Started, err = processStart(s.PID); err != nil {
		return err
	}
	if s.Image, err = daemonImage(p, exe); err != nil {
		return err
	}
	if unit != "" {
		if s.Unit, err = fileSum(unit); err != nil {
			return err
		}
	}
	mode := os.FileMode(0o600)
	if unit == p.Unit(UnitMain) {
		mode = 0o644
		info, err := os.Stat(p.Config())
		if err != nil {
			return err
		}
		s.ConfigTime = configStamp(info)
		s.Desktop = desktopSum
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeAtomic(launchRecord(p, unit), b, mode)
}

// A false first result means the service manager must reread the unit too.
func matchLaunch(p Paths, unit string, pid int) (bool, bool) {
	var s daemonLaunch
	b, _, err := readRegular(launchRecord(p, unit), 4096)
	if pid <= 0 || err != nil || json.Unmarshal(b, &s) != nil || s.PID != pid ||
		s.Args != launchArgs([]string{p.Sbin, "-config", p.Config()}) {
		return false, false
	}
	if start, err := processStart(pid); err != nil || start != s.Started {
		return false, false
	}
	if unit != "" {
		if sum, err := fileSum(unit); err != nil || sum != s.Unit {
			return false, false
		}
	}
	if sum, err := daemonImage(p, p.Sbin); err != nil || sum != s.Image {
		return true, false
	}
	if unit == p.Unit(UnitMain) {
		if now, err := desktopDigest(p); !errors.Is(err, os.ErrPermission) && (err != nil || now != s.Desktop) {
			return true, false
		}
	}
	sum, err := fileSum(p.Config())
	if unit == p.Unit(UnitMain) && errors.Is(err, os.ErrPermission) {
		// Ordinary desktop users cannot read the private config. A changed
		// timestamp requires the privileged setup to compare the actual bytes.
		info, statErr := os.Stat(p.Config())
		// With a legacy 0700 /etc/moonsage the read-only desktop check
		// reports "unknown" separately. Elevated setup always hashes the file.
		return true, errors.Is(statErr, os.ErrPermission) || statErr == nil && configStamp(info) == s.ConfigTime
	}
	return true, err == nil && sum == s.Config
}
