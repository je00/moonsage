package killswitch

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Cached 是一个名字上次 DoH 解析成的结果。
type Cached struct {
	Addrs []string  `json:"addrs"`
	At    time.Time `json:"at"`
}

// Disk 是断网保护存盘的状态（<state_dir>/killswitch.json，方案 D6）。加载规则只靠它和 awg_conf，不靠档案（N5）。
type Disk struct {
	Enabled     bool              `json:"enabled"`
	PausedUntil time.Time         `json:"paused_until,omitempty"` // 临时直连到点的时刻；零值是没在临时直连
	Cache       map[string]Cached `json:"cache,omitempty"`        // 名字 → 上次解析结果
	Tokens      []string          `json:"pf_tokens,omitempty"`    // 自己 pfctl -E 拿的令牌：关掉、卸载时还
}

// loadDisk 读状态文件。没有这个文件是关着；读不了、读不懂当开着（宁可断网，不外泄），corrupt 为 true。
func loadDisk(path string) (Disk, bool) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Disk{}, false
	}
	var d Disk
	if err != nil || json.Unmarshal(b, &d) != nil {
		return Disk{Enabled: true}, true
	}
	// 存下的解析结果再核一遍（审查低）：只收公网 IPv4，不合格的不进规则；一个都不剩的当没解析过（用初始地址）
	for name, c := range d.Cache {
		if c.Addrs = globalOnly(c.Addrs); len(c.Addrs) == 0 {
			delete(d.Cache, name)
		} else {
			d.Cache[name] = c
		}
	}
	return d, false
}

// saveDisk 原子地写状态文件（0600）。
func saveDisk(path string, d Disk) error {
	b, _ := json.MarshalIndent(d, "", "  ")
	return writeAtomic(path, append(b, '\n'), 0o600)
}

// writeAtomic 先写临时文件再改名：中途退出仍保留原文件，避免丢失 SSH 等直连例外。
// 临时文件名每次不同、用 O_EXCL 建（os.CreateTemp）：那个名字上已经有东西（包括链接）就建不成，不会顺着链接写到别处
// （O_CREAT|O_EXCL 本来就不跟链接，等于带了 O_NOFOLLOW；审查低）。
func writeAtomic(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// Tokens 是状态文件里记着的 pf 令牌（卸载时还，setup 用）。读不出来是空。
func Tokens(statePath string) []string {
	d, corrupt := loadDisk(statePath)
	if corrupt {
		return nil
	}
	return d.Tokens
}
