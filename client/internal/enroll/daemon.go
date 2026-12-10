package enroll

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"moonsage/client/internal/asadmin"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"moonsage/client/internal/awgconf"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/profile"
)

// PollEvery 是问前门的间隔（前门只限同时连接数、不限请求速率，一次登记最多问约 200 次）。
const PollEvery = 3 * time.Second

// Daemon 是 moonsaged 的登记模式：答控制口、照节拍问前门，取到档案就落盘、拼配置、删登记状态，然后返回，
// 由 cmd/moonsaged 转进平常的 daemon.Run（同一个进程，不靠重启）。登记状态每一拍、每一问都从盘上重读：
// 命令（moonsage enroll --new、cancel）改了，下一拍就照新的来。读状态和档案、作废、登记成都在登记状态的锁里，
// 先核盘上还是手上这一份再写（审查 11-17）：命令重来、撤销插不到中间。
type Daemon struct {
	StatePath   string
	ProfilePath string
	HTTP        *http.Client
	Every       time.Duration
	Now         func() time.Time
	Log         func(string)
	Logs        func(after uint64, n int) []ctl.LogLine
	Version     string
	Started     time.Time
	OnDone      func(node string) // 登记成了：节点名以档案为准（面板批准时能改名）

	mu        sync.Mutex
	token     string      // 下面几样是哪一份登记的（令牌）：换了登记就清零
	polled    time.Time   // 最近一次问前门
	pollErr   string      // 最近一次问前门出的错（还没批准不算）
	codeGone  bool        // 「二维码作废」那一行记过了
	completed atomic.Bool // 离线导入可以在控制口完成登记，下一拍转平常模式
}

func (d *Daemon) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Daemon) log(s string) {
	if d.Log != nil {
		d.Log(s)
	}
}

// track 换了一份登记（令牌变了）就清掉上一份的问前门记录。
func (d *Daemon) track(st *State) {
	if st.Token != "" && st.Token != d.token {
		d.token, d.polled, d.pollErr, d.codeGone = st.Token, time.Time{}, "", false
	}
}

// Step 走一拍。done=true 是登记成了（配置写好、登记状态删了）；err 是这一拍没做成的事（下一拍接着做）。
func (d *Daemon) Step(ctx context.Context) (bool, error) {
	if d.completed.Load() {
		return true, nil
	}
	st, body, err := d.snapshot()
	if err != nil {
		return false, err
	}
	d.mu.Lock()
	d.track(st)
	d.mu.Unlock()
	if st.Phase != Waiting || st.PrivateKey == "" {
		return false, nil
	}
	// 到点判断排在最前（审查 11-17）：不管取没取到档案、配置写没写成，10 分钟到了就删钥匙
	now := d.now()
	if !now.Before(st.GiveUp()) {
		why := "10 分钟没批准，登记码作废、钥匙已删"
		if body != nil {
			why = "10 分钟到了配置还没写成（档案取到了），钥匙已删"
		}
		if st.Front == "" {
			why = "30 分钟内没有完成离线导入，登记码作废、钥匙已删"
		}
		if d.void(st, Expired, why) == nil {
			d.log(why + "；要重来：" + asadmin.Cmd("enroll --new") + "（App 里点「重新生成」）")
		}
		return false, nil
	}
	// 档案已经落盘（上一拍写配置失败、或写到一半断了电）：一次性地址只给一次，不再问前门，接着拼
	if body != nil {
		return d.finish(st, body, false, false)
	}
	if st.Front == "" {
		return false, nil
	}
	d.mu.Lock()
	gone := !now.Before(st.CodeExpires()) && !d.codeGone
	d.codeGone = d.codeGone || gone
	d.mu.Unlock()
	if gone {
		d.log("二维码作废了（5 分钟）；再问 5 分钟前门，接住刚才批准的")
	}
	body, err = fetch(ctx, d.HTTP, st)
	if errors.Is(err, profile.ErrMAC) {
		why := err.Error() + "；核对服务器配对地址，钥匙已删"
		if d.void(st, BadReply, why) == nil {
			d.log(VoidText(BadReply) + "：" + why)
		}
		return false, nil
	}
	d.mu.Lock()
	first := d.polled.IsZero()
	d.polled = now
	old := d.pollErr
	d.pollErr = ""
	if err != nil && !errors.Is(err, errNotYet) {
		d.pollErr = err.Error()
	}
	cur := d.pollErr
	d.mu.Unlock()
	if first {
		d.log(fmt.Sprintf("等批准：设备 %s，公钥指纹 %s；每 %d 秒问一次前门 %s", st.Name, st.Fingerprint(), int(d.every()/time.Second), st.Front))
	}
	if cur != old {
		if cur != "" {
			d.log("问前门出错：" + cur)
		} else if old != "" {
			d.log("前门又问得通了")
		}
	}
	if err != nil {
		return false, nil
	}
	d.log("取到了档案")
	return d.finish(st, body, true, false)
}

// snapshot 在锁里读登记状态和取到了的档案：命令重来时先删档案、再写新状态，也在这把锁里，读不到一新一旧。
func (d *Daemon) snapshot() (*State, []byte, error) {
	var st *State
	var body []byte
	err := Locked(d.StatePath, func(tx *Tx) error {
		s, err := tx.Load()
		if err != nil {
			return err
		}
		st = s
		if b, err := os.ReadFile(d.ProfilePath); err == nil {
			body = b
		}
		return nil
	})
	return st, body, err
}

// own 在锁里核：盘上还是手上这一份（令牌对得上）、还在等批准。命令重来或撤销了就回 errChanged。
func own(tx *Tx, token string) (*State, error) {
	s, err := tx.Load()
	if err != nil {
		return nil, err
	}
	if s.Token != token || s.Phase != Waiting {
		return nil, errChanged
	}
	return s, nil
}

// void 作废手上这一份（到点、拼不成）：删钥匙、令牌，状态写原因；再删取到的档案、没写完的配置（登记没成，
// 它们只能是这一份的）。盘上已经换了一份（命令重来、撤销了）就什么都不动。
func (d *Daemon) void(st *State, p Phase, why string) error {
	return Locked(d.StatePath, func(tx *Tx) error {
		s, err := own(tx, st.Token)
		if err != nil {
			return err
		}
		s.Wipe(p, why)
		if err := tx.Save(s); err != nil {
			return err
		}
		os.Remove(d.ProfilePath)
		os.Remove(s.ConfPath)
		return nil
	})
}

func (d *Daemon) every() time.Duration {
	if d.Every > 0 {
		return d.Every
	}
	return PollEvery
}

// finish：核档案、拼配置，拼不成就作废（审查 11-17：拼不成是档案和这台对不上，重拼也一样）；拼成了在锁里核登记
// 没被换，再档案先落盘 → 写配置 → 删登记状态。命令重来、撤销了就什么都不写（旧私钥不进配置）。fresh 是刚从前门取到的。
func (d *Daemon) finish(st *State, body []byte, fresh, offlineImport bool) (bool, error) {
	phase, why := Failed, ""
	var conf []byte
	p, err := profile.Parse(body)
	if err != nil {
		// 解不开：真前门批准以后给的一定是档案，多半是前门填错、对着别的网站，没人批准过
		phase, why = BadReply, err.Error()+"；核对服务器配对地址，钥匙已删"
	} else if conf, err = Compose(st, p); err != nil {
		why = err.Error() + "；一次性令牌已经用掉，钥匙已删"
	}
	if err != nil {
		if offlineImport {
			return false, err
		}
		if d.void(st, phase, why) == nil {
			d.log(VoidText(phase) + "：" + why + "；要重来：" + asadmin.Cmd("enroll --new"))
		}
		return false, nil
	}
	err = Locked(d.StatePath, func(tx *Tx) error {
		cur, err := own(tx, st.Token)
		if err != nil {
			return err
		}
		if !d.now().Before(cur.GiveUp()) {
			return errors.New("登记已过期，请重新生成登记码")
		}
		if fresh {
			if exists(d.ProfilePath) {
				return errors.New("已收到档案，正在写配置；请看 moonsage status")
			}
			if err := write(d.ProfilePath, body, 0o600); err != nil {
				return fmt.Errorf("档案写不进 %s：%w", d.ProfilePath, err)
			}
		}
		if err := write(st.ConfPath, conf, 0o600); err != nil {
			return fmt.Errorf("AWG 配置写不进 %s：%w；下一拍接着写", st.ConfPath, err)
		}
		if err := tx.Remove(); err != nil {
			return err
		}
		d.completed.Store(true)
		return nil
	})
	if errors.Is(err, errChanged) {
		d.log("登记在拼配置时换了（重来或撤销），刚取到的这份作废")
		return false, err
	}
	if err != nil {
		d.log(err.Error())
		return false, err
	}
	if d.OnDone != nil {
		d.OnDone(p.Node)
	}
	d.log(fmt.Sprintf("登记成了：节点 %s，内网地址 %s；转成平常模式，连内网", p.Node, strings.SplitN(p.AWG.Address, "/", 2)[0]))
	return true, nil
}

// Compose 由档案和本机钥匙拼 AWG 配置：照面板浏览器生成器的写法（awgconf.Render），过一遍 Parse，
// Endpoint 换成本地中转口（同 import 合成的）。Address 的前缀用网段的（面板就是这么写的）。
func Compose(st *State, p *profile.Profile) ([]byte, error) {
	o, err := p.Obfuscation()
	if err != nil {
		return nil, err
	}
	if len(p.AWG.AllowedIPs) == 0 {
		return nil, errors.New("档案里没有内网网段")
	}
	_, nw, err := net.ParseCIDR(p.AWG.AllowedIPs[0])
	if err != nil {
		return nil, errors.New("档案里的内网网段无效")
	}
	ip := net.ParseIP(strings.SplitN(p.AWG.Address, "/", 2)[0])
	if ip == nil || !nw.Contains(ip) {
		return nil, errors.New("档案里的本机地址不在内网网段里")
	}
	ones, _ := nw.Mask.Size()
	main := p.AWG.Endpoints[0]
	text := awgconf.Render(awgconf.Panel{PrivateKey: st.PrivateKey, Address: fmt.Sprintf("%s/%d", ip, ones), MTU: p.AWG.MTU,
		Jc: o.Jc, Jmin: o.Jmin, Jmax: o.Jmax, S1: o.S1, S2: o.S2, S3: o.S3, S4: o.S4, H1: o.H1, H2: o.H2, H3: o.H3, H4: o.H4, I1: o.I1,
		PublicKey: p.AWG.ServerPublicKey, PresharedKey: st.PresharedKey,
		Endpoint: net.JoinHostPort(main.Host, fmt.Sprint(main.Port)), AllowedIPs: strings.Join(p.AWG.AllowedIPs, ", ")})
	c, err := awgconf.Parse(text)
	if err != nil {
		return nil, fmt.Errorf("拼出的配置不对：%w", err)
	}
	return c.WithEndpoint(awgconf.LocalRelay, []string{
		"moonsage enroll 在本机生成钥匙、经面板批准后由客户端档案拼出（设计 7.4），写法同面板浏览器生成的那份。",
		"Endpoint 是 moonsaged 的本地中转口：线路由 moonsaged 换（设计 4.5）。",
		"卸载：" + asadmin.Cmd("uninstall") + "。",
	}), nil
}

// errNotYet：前门回 404，还没批准（错令牌、到点、取过也都是 404，前门不说是哪种）。
var errNotYet = errors.New("还没批准")

// fetch 问一次前门。报错只带前门主机，不带地址（里面有令牌）。
func fetch(ctx context.Context, c *http.Client, st *State) ([]byte, error) {
	if c == nil {
		c = &http.Client{Timeout: 20 * time.Second}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	front := st.Front
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ProfileURL(front, st.Token), nil)
	if err != nil {
		return nil, fmt.Errorf("前门 %s 写得不对", front)
	}
	req.Header.Set("User-Agent", "moonsage")
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		var cv *tls.CertificateVerificationError
		var ua x509.UnknownAuthorityError
		var he x509.HostnameError
		if errors.As(err, &cv) || errors.As(err, &ua) || errors.As(err, &he) {
			return nil, fmt.Errorf("前门 %s 的证书核不过（%v）", front, err)
		}
		return nil, fmt.Errorf("前门 %s 连不上：%v", front, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		b, err := profile.ReadBody(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("前门 %s：读档案读到一半断了（%v）", front, err)
		}
		if err := profile.Verify(b, resp.Header.Get(profile.MACHeader), st.PresharedKey); err != nil {
			return nil, err
		}
		return b, nil
	case http.StatusNotFound:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, errNotYet
	}
	return nil, fmt.Errorf("前门 %s 回 %d", front, resp.StatusCode)
}

func (d *Daemon) importProfile(st *State, file []byte) ctl.Response {
	if st.Phase != Waiting || st.Front != "" || !d.now().Before(st.GiveUp()) {
		return ctl.Response{Err: "没有有效的离线登记，请先运行 " + asadmin.Cmd("enroll --offline")}
	}
	p, err := profile.ParseFile(file, st.PresharedKey)
	if err != nil {
		return ctl.Response{Err: err.Error()}
	}
	if p.ProfileURL != "" || p.ClashSubscription != "" {
		return ctl.Response{Err: "离线登记需要没有发布地址和订阅的档案文件"}
	}
	if _, err := d.finish(st, p.Raw(), true, true); err != nil {
		return ctl.Response{Err: err.Error()}
	}
	return ctl.Response{Msg: "已导入档案，正在连接内网。请删掉手头的档案文件"}
}

// Handle 答登记模式下控制口的一问。status、logs 照常；enroll 回登记到哪了，等批准、二维码没作废、还没取到档案时
// 带上登记码（主线 11-17：只在这段时间回；审查 11-17：档案落了盘，令牌就用掉了）；别的命令要等登记成了。
func (d *Daemon) Handle(req ctl.Request) ctl.Response {
	st, err := Load(d.StatePath)
	if err != nil {
		if os.IsNotExist(err) {
			return ctl.Response{Err: "登记刚成了，正在转成平常模式，过一秒再问"}
		}
		return ctl.Response{Err: err.Error()}
	}
	d.mu.Lock()
	d.track(st)
	es := st.Status(d.polled, d.pollErr)
	d.mu.Unlock()
	switch req.Cmd {
	case "status":
		return ctl.Response{Status: &ctl.Status{Version: d.Version, Started: d.Started, Phase: "enroll", Down: true, Enroll: es}}
	case "enroll":
		r := ctl.Response{Enroll: es}
		if st.Phase == Waiting && st.Code() != "" && d.now().Before(st.CodeExpires()) && !exists(d.ProfilePath) {
			r.Code = &ctl.EnrollCode{Code: st.Code(), URL: st.URL()}
		}
		return r
	case "import-enrollment-profile":
		if !req.FromRoot() {
			return ctl.Response{Err: "导入档案要管理员认证：" + asadmin.Cmd("enroll --profile <文件>")}
		}
		return d.importProfile(st, req.ProfileFile)
	case "logs":
		var out []ctl.LogLine
		if d.Logs != nil {
			out = d.Logs(req.After, req.N)
		}
		return ctl.Response{Logs: out}
	case "refresh-profile": // 89：登记模式下还没有档案
		return ctl.Response{Err: "还没登记、没有档案可刷：批准以后 moonsaged 自己去取"}
	}
	return ctl.Response{Err: "还没登记：先 " + asadmin.Cmd("enroll")}
}

// Run 开着控制口（l）一拍一拍地走，登记成了就关口返回 nil；ctx 取消时返回它的错。
func (d *Daemon) Run(ctx context.Context, l net.Listener) error {
	go ctl.Serve(l, d.Handle)
	defer l.Close()
	if d.Started.IsZero() {
		d.Started = d.now()
	}
	t := time.NewTicker(d.every())
	defer t.Stop()
	for {
		if done, _ := d.Step(ctx); done {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
