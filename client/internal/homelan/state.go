package homelan

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Local 是本机记下的回答（状态目录里的 home.json，0600）：重启后不再问、不重报。
type Local struct {
	// NotHome：用户答「不是家里」（或用 moonsage home no 标过）的网关 MAC → 什么时候标的。在它下面不判在家、不再问。
	NotHome map[string]time.Time `json:"not_home,omitempty"`
	// Reported：用户答「是」、已经报给面板的网关 MAC（7.6），等管理员确认后档案里的 gateway_mac 变成它。
	Reported map[string]Report `json:"reported,omitempty"`
}

// Report 是一次报网关。
type Report struct {
	Network string    `json:"network"`
	At      time.Time `json:"at"`
}

// LoadLocal 读本机记下的回答；没有、读不懂都从空的开始（读不懂只是会再问一次）。
func LoadLocal(path string) Local {
	var l Local
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &l)
	}
	if l.NotHome == nil {
		l.NotHome = map[string]time.Time{}
	}
	if l.Reported == nil {
		l.Reported = map[string]Report{}
	}
	return l
}

// Save 原子地存，0600。
func (l Local) Save(path string) error {
	if path == "" {
		return errors.New("没有状态目录")
	}
	b, _ := json.MarshalIndent(l, "", "  ")
	tmp, err := os.CreateTemp(filepath.Dir(path), ".home-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (l Local) clone() Local {
	c := Local{NotHome: map[string]time.Time{}, Reported: map[string]Report{}}
	for k, v := range l.NotHome {
		c.NotHome[k] = v
	}
	for k, v := range l.Reported {
		c.Reported[k] = v
	}
	return c
}
