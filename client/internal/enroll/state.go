package enroll

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"moonsage/client/internal/ctl"
)

// StateFile 是登记状态的文件名，放在 moonsaged 的状态目录里（macOS /var/db/moonsage，Linux /var/lib/moonsage）。
const StateFile = "enroll.json"

// 本机的 5 分钟（设计 7.4，主线 11-17 决定 4）：服务端的 5 分钟从批准那一刻算，批准前服务端不知道这台。
const (
	CodeTTL     = 5 * time.Minute  // 生成后 5 分钟二维码作废：不再回登记码
	GiveUpAfter = 10 * time.Minute // 再问 5 分钟接住晚批准的（第 4 分 59 秒批准的令牌活到第 9 分 59 秒），然后删钥匙
	OfflineTTL  = 30 * time.Minute
)

// Phase 是登记到哪了。
type Phase string

const (
	Waiting   Phase = "waiting"   // 等批准
	Expired   Phase = "expired"   // 10 分钟没批准，钥匙已删
	Cancelled Phase = "cancelled" // 用户撤销（moonsage enroll cancel），钥匙已删
	Failed    Phase = "failed"    // 批准了、取到的档案这台用不了（令牌已经用掉），钥匙已删
	BadReply  Phase = "bad_reply" // 前门回了 200、内容却不是登记档案（多半是前门域名填错、对着别的网站），没人批准过；钥匙已删
)

// VoidText 是作废的几种怎么跟人说（moonsaged 日志、moonsage status、跟着等、doctor 一个说法；原因在 Why 里，
// App 的文案照这几句）。
func VoidText(p Phase) string {
	switch p {
	case Failed:
		return "批准了，但这台电脑用不了这份配置"
	case BadReply:
		return "前门回的不是登记档案"
	case Cancelled:
		return "登记已撤销"
	}
	return "登记码已作废"
}

// State 是登记状态（enroll.json，root 0600，目录 0700）。时刻是墙上时间，重启后照它接着算。
type State struct {
	Schema   int       `json:"schema"`
	Phase    Phase     `json:"phase"`
	Name     string    `json:"name"`
	Front    string    `json:"front"`
	Panel    string    `json:"panel"`
	ConfPath string    `json:"conf_path"` // 取到档案后 AWG 配置写到哪（装的时候定：macOS /etc/moonsage/awg、Linux /etc/amnezia/amneziawg）
	Created  time.Time `json:"created"`
	// PublicKey 不是秘密：作废以后还留着，状态里照样显示指纹。
	PublicKey string `json:"public_key"`
	// 下面三样是秘密，作废、撤销、失败时清空。
	PrivateKey   string `json:"private_key,omitempty"`
	PresharedKey string `json:"preshared_key,omitempty"`
	Token        string `json:"profile_token,omitempty"`
	Why          string `json:"why,omitempty"`
}

// NewState 生成一份新的登记：钥匙、令牌，核设备名、前门、面板地址（核不过就拒）。
func NewState(r io.Reader, name, front, panel, confPath string, now time.Time) (*State, error) {
	for _, err := range []error{CheckName(name), CheckPanel(panel)} {
		if err != nil {
			return nil, err
		}
	}
	if front != "" {
		if err := CheckFront(front); err != nil {
			return nil, err
		}
	}
	k, err := NewKeys(r)
	if err != nil {
		return nil, err
	}
	tok, err := NewToken(r)
	if err != nil {
		return nil, err
	}
	return &State{Schema: 1, Phase: Waiting, Name: name, Front: front, Panel: panel, ConfPath: confPath, Created: now.UTC(),
		PublicKey: k.Public, PrivateKey: k.Private, PresharedKey: k.PSK, Token: tok}, nil
}

func (s *State) CodeExpires() time.Time {
	if s.Front == "" {
		return s.Created.Add(OfflineTTL)
	}
	return s.Created.Add(CodeTTL)
}
func (s *State) GiveUp() time.Time {
	if s.Front == "" {
		return s.CodeExpires()
	}
	return s.Created.Add(GiveUpAfter)
}
func (s *State) Fingerprint() string { return Fingerprint(s.PublicKey) }

// Code 是登记码；钥匙删了以后是空串。
func (s *State) Code() string {
	if s.Token == "" || s.PresharedKey == "" {
		return ""
	}
	return Code(s.Name, s.PublicKey, s.PresharedKey, s.Token)
}

// URL 是批准页链接；没配置面板或钥匙删了以后是空串。
func (s *State) URL() string {
	if c := s.Code(); c != "" {
		return ApproveURL(s.Panel, c)
	}
	return ""
}

// Wipe 删掉秘密（私钥、预共享密钥、令牌），记下到了哪一步、为什么。
func (s *State) Wipe(p Phase, why string) {
	s.Phase, s.Why = p, why
	s.PrivateKey, s.PresharedKey, s.Token = "", "", ""
}

// Status 是给控制口 status 的那一段：只有不秘密的。
func (s *State) Status(polled time.Time, pollErr string) *ctl.EnrollStatus {
	return &ctl.EnrollStatus{Phase: string(s.Phase), Name: s.Name, Fingerprint: s.Fingerprint(), Front: s.Front, Panel: s.Panel,
		Created: s.Created, CodeExpires: s.CodeExpires(), GiveUp: s.GiveUp(), Polled: polled, PollErr: pollErr, Why: s.Why}
}

// Pending：状态目录里有登记状态，moonsaged 要先走登记模式。
func Pending(stateDir string) bool {
	_, err := os.Stat(filepath.Join(stateDir, StateFile))
	return err == nil
}

// Load 读登记状态。没有文件时的错误认得出 os.IsNotExist。
func Load(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("登记状态 %s 读不懂：%w", path, err)
	}
	if s.Schema != 1 {
		return nil, fmt.Errorf("登记状态 %s 的版本 %d 不认识", path, s.Schema)
	}
	return &s, nil
}

// write 写临时文件、fsync、改名；目录 0700、文件 0600。调用方拿着锁。临时文件先删再新建（O_EXCL|O_NOFOLLOW）：
// 上次断电留下的、别人放的（符号链接）都不接着用、不跟过去写。
func write(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|noFollow, mode)
	if err != nil {
		return err
	}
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

func save(path string, s *State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return write(path, append(b, '\n'), 0o600)
}

// Tx 是拿着登记状态锁的那一段。命令（重来、撤销）和 moonsaged（读状态和档案、作废、登记成）都在这把锁里读、判、写，
// 谁也插不进谁中间：moonsaged 登记成了（删了登记状态）以后，命令读到的就是「没有登记状态」，不会再建一份新的。
// 锁文件（<状态文件>.lock）一直留着，不删：删了的话，拿着旧锁的和新建锁文件的各拿各的，锁不住；卸载时随状态目录一起删。
type Tx struct{ path string }

// Load 读登记状态（没有文件时的错误认得出 os.IsNotExist）。
func (tx *Tx) Load() (*State, error) { return Load(tx.path) }

// Save 写登记状态。
func (tx *Tx) Save(s *State) error { return save(tx.path, s) }

// Remove 删登记状态（登记成了）。
func (tx *Tx) Remove() error { return os.Remove(tx.path) }

// Locked 拿着登记状态的锁跑 f。
func Locked(path string, f func(tx *Tx) error) error {
	return withLock(path, func() error { return f(&Tx{path}) })
}

// Save 写登记状态（在锁里）。
func Save(path string, s *State) error {
	return Locked(path, func(tx *Tx) error { return tx.Save(s) })
}

// Update 在锁里读、改、写。
func Update(path string, f func(*State) error) error {
	return Locked(path, func(tx *Tx) error {
		s, err := tx.Load()
		if err != nil {
			return err
		}
		if err := f(s); err != nil {
			return err
		}
		return tx.Save(s)
	})
}

// errChanged：盘上的登记已经不是手上这一份了（命令重来或撤销了），手上的什么都不写。
var errChanged = errors.New("登记状态已经换了")
