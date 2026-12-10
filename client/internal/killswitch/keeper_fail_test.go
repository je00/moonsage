package killswitch

// Z8b 独立审查（主线 11-18）报的几样：pfctl 失败、卡住时照实报、不拖住 status；临时直连到点按墙上时间；
// 存不进盘、手写表不合格、存下的地址不合格都照实处理。

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"moonsage/client/internal/ctl"
)

var (
	off   = ctl.Request{Cmd: "killswitch", KS: "off", PeerUID: 0}
	turn  = ctl.Request{Cmd: "killswitch", KS: "on", PeerUID: 0}
	pause = ctl.Request{Cmd: "killswitch", KS: "pause", Minutes: 5, PeerUID: 0}
)

// 审查中1：关掉时撤不掉规则（pfctl 超时、失败）：照实报（规则还在、带手工撤的命令），0.5 秒那轮不重试，
// 5 秒那次核对再撤，撤成了才写没规则；关着时 anchor 里又冒出它的规则也撤掉。
func TestKeeperFlushFails(t *testing.T) {
	r := newRig(t, on)
	r.k.Start(k0)
	r.sys.flushErr = errors.New("pfctl 5s 没退（卡在内核里？），不等了")
	r.sys.take()
	resp := r.k.Handle(off, k0)
	ks := resp.Killswitch
	if resp.Err != "" || ks.State != ctl.KSOff || ks.Rules != ctl.KSRulesBlocked || !strings.Contains(resp.Msg, "没撤掉") ||
		!strings.Contains(ks.Error, "sudo pfctl -a com.apple/100.moonsage -F rules") {
		t.Fatalf("撤不掉要照实报：%+v %+v", resp, ks)
	}
	r.sys.take()
	r.k.Tick(k0.Add(500 * time.Millisecond))
	if got := r.sys.take(); got != "" {
		t.Fatalf("0.5 秒那轮不重试：%q", got)
	}
	r.k.Check(k0.Add(5 * time.Second))
	if got := r.sys.take(); got != "flush" || r.k.Status(k0).Error == "" {
		t.Fatalf("5 秒那次再撤，还撤不掉照旧报：%q %+v", got, r.k.Status(k0))
	}
	r.sys.flushErr = nil
	r.k.Check(k0.Add(10 * time.Second))
	if s := r.k.Status(k0); r.sys.take() != "flush" || r.sys.rules != "" || s.Rules != ctl.KSRulesNone || s.Error != "" {
		t.Fatalf("撤成了：%+v", s)
	}
	r.sys.rules = "block drop out all\nblock return out quick all" // 关着，anchor 里却又有它的规则
	r.k.Check(k0.Add(15 * time.Second))
	if r.sys.rules != "" || !r.logged("再撤一次") {
		t.Fatalf("关着时核对要撤掉：%q", r.sys.rules)
	}

	// 起来时（关着）撤不掉：status 不能写没规则
	r = newRig(t, "")
	r.sys.flushErr = errors.New("pfctl: DIOCBEGINADDRS: Device busy")
	r.k.Start(k0)
	if s := r.k.Status(k0); s.Rules != ctl.KSRulesBlocked || !strings.Contains(s.Error, "Device busy") {
		t.Fatalf("起来时撤不掉：%+v", s)
	}

	// 临时直连时撤不掉：照实报，0.5 秒那轮不重试
	r = newRig(t, on)
	r.k.Start(k0)
	r.sys.flushErr = errors.New("pfctl 超时")
	if ks := r.k.Handle(pause, k0).Killswitch; ks.State != ctl.KSPaused || !strings.Contains(ks.Error, "撤断网保护的规则失败") {
		t.Fatalf("临时直连撤不掉：%+v", ks)
	}
	r.sys.take()
	r.k.Tick(k0.Add(500 * time.Millisecond))
	if got := r.sys.take(); got != "" {
		t.Fatalf("临时直连时 0.5 秒那轮不重试：%q", got)
	}

	// 没撤掉时又开：pf 里是哪份说不准，整份重载一次（同一份规则也载），载成了错就清了
	r = newRig(t, on)
	r.k.Start(k0)
	r.sys.flushErr = errors.New("pfctl 超时")
	r.k.Handle(off, k0)
	r.sys.take()
	if ks := r.k.Handle(turn, k0).Killswitch; !strings.Contains(r.sys.take(), "load") || ks.Error != "" || ks.Rules != ctl.KSRulesBlocked {
		t.Fatalf("没撤掉时又开：%+v", ks)
	}
}

// 审查中2：临时直连的到点时刻不带单调钟读数。macOS 睡着时单调钟不走：pause 5 后合上盖子 6 分钟再醒，
// 墙上时间过了，单调钟只走了一点，带着单调读数比就还在直连。
func TestKeeperPauseEndsAfterSleep(t *testing.T) {
	r := newRig(t, on)
	now := time.Now() // 带单调钟读数，同 moonsaged 给的
	r.k.Start(now)
	r.k.Handle(pause, now)
	if u := r.k.Status(now).PausedUntil; u != u.Round(0) || u.IsZero() {
		t.Fatalf("到点时刻不能带单调钟读数：%v", u)
	}
	r.sys.take()
	r.k.Tick(slept(t, now, 6*time.Minute))
	if s := r.k.Status(now); s.State != ctl.KSOn || !strings.Contains(r.sys.rules, "block return out quick all") {
		t.Fatalf("醒来就该恢复：%+v", s)
	}
}

// slept 是「睡了 d 再醒」那一刻：墙上时间比 at 晚 d，单调钟读数还是 at 的。time 包不让造这种时刻，
// 这里直接改 time.Time 里的单调读数，改完自检：Go 改了内部表示就当场红，不会悄悄空过。
func slept(t *testing.T, at time.Time, d time.Duration) time.Time {
	t.Helper()
	w := at.Add(d)
	(*struct {
		wall uint64
		ext  int64
		loc  *time.Location
	})(unsafe.Pointer(&w)).ext -= int64(d)
	if !strings.Contains(at.String(), "m=") || w.Sub(at) != 0 || w.Round(0).Sub(at.Round(0)) != d {
		t.Fatalf("造不出睡眠时刻（time.Time 的内部表示变了？）：单调差 %v，墙上差 %v", w.Sub(at), w.Round(0).Sub(at.Round(0)))
	}
	return w
}

// 审查中3：存不进状态文件：这回照样生效，现状的 Error 照实写（命令行见了退 1）；下次存成了就清。
func TestKeeperSaveFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 不受目录权限挡，造不出存不进")
	}
	r := newRig(t, "")
	r.k.Start(k0)
	if err := os.Chmod(r.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(r.dir, 0o700) })
	ks := r.k.Handle(turn, k0).Killswitch
	if ks.State != ctl.KSOn || !strings.Contains(ks.Error, "存断网保护的状态失败") {
		t.Fatalf("存不进：%+v", ks)
	}
	os.Chmod(r.dir, 0o700)
	if ks := r.k.Handle(pause, k0).Killswitch; ks.Error != "" || r.disk().PausedUntil.IsZero() {
		t.Fatalf("存成了要清：%+v", ks)
	}
}

// hangSys 的 Load 卡住不回（同 pfctl 卡在内核里），放开才回。
type hangSys struct {
	*fakeSys
	entered chan struct{}
	gate    chan struct{}
}

func (h *hangSys) Load(in Input) error {
	h.entered <- struct{}{}
	<-h.gate
	return h.fakeSys.Load(in)
}

// 审查待核4：pfctl 卡着、开的那一下拿着锁在等它时，只看的那一问、status 照样马上答（读上一轮的快照）；放开以后照常办完。
func TestKeeperStatusWhilePFHangs(t *testing.T) {
	r := newRig(t, "")
	r.k.Start(k0)
	h := &hangSys{fakeSys: r.sys, entered: make(chan struct{}, 1), gate: make(chan struct{})}
	r.k.Sys = h
	var once sync.Once
	release := func() { once.Do(func() { close(h.gate) }) }
	done := make(chan ctl.Response, 1)
	go func() { done <- r.k.Handle(turn, k0) }()
	t.Cleanup(func() { release(); <-done })
	<-h.entered
	start := time.Now()
	look := r.k.Handle(user, k0)
	s := r.k.Status(k0)
	if el := time.Since(start); el > 100*time.Millisecond {
		t.Fatalf("status 被卡住的 pfctl 拖了 %v", el)
	}
	if look.Killswitch == nil || look.Killswitch.State != ctl.KSOff || s.State != ctl.KSOff {
		t.Fatalf("卡着的那一下还没办完，照上一轮的样子答：%+v %+v", look, s)
	}
	release()
	if resp := <-done; resp.Killswitch.State != ctl.KSOn || resp.Killswitch.Rules != ctl.KSRulesBlocked {
		t.Fatalf("放开以后办完：%+v", resp.Killswitch)
	}
	done <- ctl.Response{} // 给 Cleanup 的那次收
}

// 审查低：清状态表失败：照实报，0.5 秒那轮不重试，5 秒那次再清。
func TestKeeperFlushStatesRetry(t *testing.T) {
	r := newRig(t, on)
	r.sys.stErr = errors.New("pfctl: DIOCCLRSTATES: Device busy")
	r.k.Start(k0)
	if s := r.k.Status(k0); !strings.Contains(s.Error, "清 pf 状态表失败") {
		t.Fatalf("%+v", s)
	}
	r.sys.take()
	r.k.Tick(k0.Add(500 * time.Millisecond))
	if got := r.sys.take(); got != "" {
		t.Fatalf("0.5 秒那轮不重试：%q", got)
	}
	r.sys.stErr = nil
	r.k.Check(k0.Add(5 * time.Second))
	if got := r.sys.take(); !strings.Contains(got, "flush-states") || r.k.Status(k0).Error != "" {
		t.Fatalf("5 秒那次再清：%q %+v", got, r.k.Status(k0))
	}
}

// 审查低：手写表得是 root（跑 moonsaged 的那个）的普通文件、组和别人不能写，不跟链接；不合格当空表、报错，
// 也不许照它重写（会丢掉原来那些）；chmod 修好了就重读。
func TestKeeperAllowFilePerms(t *testing.T) {
	r := newRig(t, on)
	os.WriteFile(r.k.AllowPath, []byte("rescue.moonsage.test 2222 203.0.113.30\n"), 0o644)
	os.Chmod(r.k.AllowPath, 0o666)
	r.k.Start(k0)
	if s := r.k.Status(k0); !strings.Contains(s.Error, "组或别人能写") || strings.Contains(r.sys.rules, "2222") {
		t.Fatalf("别人能写的表当空表：%+v\n%s", s, r.sys.rules)
	}
	add := ctl.Request{Cmd: "killswitch", KS: "allow-add", PeerUID: 0, Allow: &ctl.KSAllow{Domain: "x.moonsage.test", Port: 443, Proto: "tcp"}}
	if resp := r.k.Handle(add, k0); resp.Err == "" {
		t.Fatal("不合格的表不许照它重写")
	}
	os.Chmod(r.k.AllowPath, 0o644)
	r.k.Check(k0.Add(5 * time.Second))
	if s := r.k.Status(k0); s.Error != "" || !strings.Contains(r.sys.rules, "port 2222") {
		t.Fatalf("chmod 修好了要重读：%+v", s)
	}
	real := filepath.Join(r.dir, "real.conf")
	os.WriteFile(real, []byte("rescue.moonsage.test 2222 203.0.113.30\n"), 0o644)
	os.Remove(r.k.AllowPath)
	os.Symlink(real, r.k.AllowPath)
	r.k.Check(k0.Add(10 * time.Second))
	if s := r.k.Status(k0); !strings.Contains(s.Error, "是个链接") || strings.Contains(r.sys.rules, "2222") {
		t.Fatalf("链接不跟：%+v", s)
	}
}

// 审查低：临时文件名每次不同、O_EXCL 建：旧的固定名字上放个链接也不会顺着写过去，写完不留临时文件。
func TestWriteAtomicNoFollow(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, []byte("原样"), 0o644)
	path := filepath.Join(dir, "killswitch.json")
	os.Symlink(victim, path+".tmp")
	if err := writeAtomic(path, []byte("新的"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "原样" {
		t.Fatalf("顺着链接写了：%q", b)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	names, _ := filepath.Glob(filepath.Join(dir, ".killswitch.json.*"))
	if len(names) != 0 {
		t.Fatalf("留了临时文件：%v", names)
	}
}

// 审查低：存下的解析结果、初始地址进规则前再核一遍，只收公网 IPv4；存下的一个不剩就用初始地址。
func TestKeeperCacheOnlyGlobal(t *testing.T) {
	r := newRig(t, `{"enabled":true,"cache":{
		"www.moonsage.test":{"addrs":["10.0.0.9","127.0.0.1","203.0.113.12"],"at":"2026-11-18T08:00:00Z"},
		"rescue.moonsage.test":{"addrs":["192.168.1.5"],"at":"2026-11-18T08:00:00Z"}}}`)
	r.k.Start(k0)
	r.k.SetAuto([]Entry{{Domain: "www.moonsage.test", Port: 443, Proto: "udp"},
		{Domain: "rescue.moonsage.test", Port: 2222, Proto: "tcp", Seeds: []string{"10.1.1.1", "203.0.113.30"}}})
	for _, bad := range []string{"10.0.0.9", "127.0.0.1", "192.168.1.5", "10.1.1.1"} {
		if strings.Contains(r.sys.rules, bad) {
			t.Fatalf("%s 进了规则：\n%s", bad, r.sys.rules)
		}
	}
	if !strings.Contains(r.sys.rules, "{ 203.0.113.12 }") || !strings.Contains(r.sys.rules, "{ 203.0.113.30 }") {
		t.Fatalf("规则：\n%s", r.sys.rules)
	}
}

// 顾问审（返工后）：关掉时还不掉 pf 令牌（pfctl 卡着时同名命令都会失败）：令牌留在状态文件里、照实报，5 秒那次再还；
// 「token invalid」当还过了。读不出 pf 开没开时不写成没开。
func TestKeeperReleaseRetry(t *testing.T) {
	r := newRig(t, `{"enabled":true,"pf_tokens":["tokA","tokB"]}`)
	r.k.Start(k0)
	r.sys.relErr = errors.New("pfctl 5s 没退（卡在内核里？），不等了")
	ks := r.k.Handle(off, k0).Killswitch
	if d := r.disk(); !reflect.DeepEqual(d.Tokens, []string{"tokA", "tokB"}) || !strings.Contains(ks.Error, "还 pf 令牌失败") {
		t.Fatalf("还不掉的令牌要留着：%+v %+v", d, ks)
	}
	r.sys.take()
	r.sys.relErr = nil
	r.k.Check(k0.Add(5 * time.Second))
	if got, d := r.sys.take(), r.disk(); !strings.Contains(got, "release tokA release tokB") || len(d.Tokens) != 0 || r.k.Status(k0).Error != "" {
		t.Fatalf("5 秒那次再还：%q %+v %+v", got, d, r.k.Status(k0))
	}
	r = newRig(t, `{"enabled":true,"pf_tokens":["old"]}`)
	r.k.Start(k0)
	r.sys.relErr = errors.New("pfctl: DIOCXEND: token invalid")
	if ks := r.k.Handle(off, k0).Killswitch; len(r.disk().Tokens) != 0 || ks.Error != "" {
		t.Fatalf("token invalid 当还过了：%+v", ks)
	}
}
