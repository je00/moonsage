package homelan

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"moonsage/client/internal/asadmin"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/profile"
)

// 时间表（设计 6.7）。
const (
	Every        = time.Minute      // 平时多久判一次（MAC 对上登记的才每次复核锚点）
	Confirm      = 5 * time.Second  // 进家确认、在家时瞬时故障复核的最短间隔
	RetryMAC     = 3 * time.Second  // 邻居表里还没有网关的 MAC：隔多久再看
	RetryMACMax  = 10               // 最多快看几次，之后照 Every
	AnswerAnchor = 3 * time.Second  // 用户答「是」时现核锚点最多等多久（控制口一问一答 10 秒，还要留给报网关）
	BoostFor     = 2 * time.Hour    // 报完网关后多久之内多刷档案
	BoostEvery   = 2 * time.Minute  // 那段时间里多久刷一次
	exitTimeout  = 10 * time.Second // 退出时撤家里那层最多等多久（不会真等：只写 hosts）
)

// Detector 是 moonsaged 里判在家的那一个（自己一个 goroutine，不进线路状态机）。字段在 Run 之前填好。
type Detector struct {
	Off     string                                                                       // 不空是关了（原因），总走 AWG
	Home    func() (*profile.Home, string)                                               // 档案的 home 段；读不懂时第二个是原因
	Observe func() (Obs, error)                                                          // 读默认网关和网关 MAC
	Verify  func(ctx context.Context, a profile.HomeAnchor, timeout time.Duration) error // 核锚点证书
	Apply   func(names map[string]string) error                                          // 在家交家里那层名字，出门交 nil
	Refresh func()                                                                       // 后台刷新一次档案
	// Fresh：起来以后刷成过档案（89）。没刷成过时手里是本机缓存，判「档案里没有在家直连」的说法要看得出是旧缓存；nil 当刷成过
	Fresh     func() bool
	Client    *http.Client // 报网关用；nil 用 report.NewClient()
	StatePath string       // 本机记下的回答（home.json）
	Log       func(string)
	Now       func() time.Time

	kick chan struct{}

	saveMu     sync.Mutex // home.json 一次只写一份，写的总是最新的
	mu         sync.Mutex
	local      Local
	loaded     bool
	memo       anchorMemo
	last       verdict
	status     ctl.HomeStatus
	logged     string // 上次记过的那句（同一件事不刷屏）
	streak     int    // 连着判成在家几次
	streakKey  string
	streakAt   time.Time // 第一次判成在家的时刻：第二次至少隔 Confirm（中间来了 Kick 也不提前算）
	applied    bool      // 家里那层交出去了
	appliedNet map[string]string
	applyErr   error
	recheckAt  time.Time // 已在家但没核成时的复核时刻，提前重判不往后推
	retries    int
	boostUntil time.Time
	nextBoost  time.Time
}

func (d *Detector) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Detector) log(s string) {
	if d.Log != nil {
		d.Log(s)
	}
}

func (d *Detector) kickCh() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.kick == nil {
		d.kick = make(chan struct{}, 1)
	}
	return d.kick
}

// Kicks 是 Kick 的通道（给 Watch：网络一变往里放一个）。
func (d *Detector) Kicks() chan<- struct{} { return d.kickCh() }

// Kick 让它马上判一次（网络变了、档案换了、用户答了）。
func (d *Detector) Kick() {
	select {
	case d.kickCh() <- struct{}{}:
	default:
	}
}

// Status 是现状（给 moonsage status、home、doctor）。
func (d *Detector) Status() *ctl.HomeStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.status
	return &s
}

func (d *Detector) loadLocal() Local {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.loaded {
		d.local, d.loaded = LoadLocal(d.StatePath), true
		var last time.Time
		for _, r := range d.local.Reported {
			if r.At.After(last) {
				last = r.At
			}
		}
		if u := last.Add(BoostFor); u.After(d.now()) { // 重启前报过、还在多刷的时段里：接着刷
			d.boostUntil, d.nextBoost = u, d.now()
		}
	}
	return d.local.clone()
}

func (d *Detector) saveLocal(l Local) error {
	d.mu.Lock()
	d.local = l.clone()
	d.mu.Unlock()
	return d.persist()
}

// persist 把手里最新的那份写进 home.json（判的时候删「已报」、用户答的时候记，两头写不会互相盖掉）。
func (d *Detector) persist() error {
	d.saveMu.Lock()
	defer d.saveMu.Unlock()
	d.mu.Lock()
	l := d.local.clone()
	d.mu.Unlock()
	return l.Save(d.StatePath)
}

// Run 判到 ctx 取消：起来马上判一次，之后每有 Kick 马上判，平时照 Step 定的时刻判。退出时撤掉家里那层：
// moonsaged 停了没人复核，家里地址不能留在 hosts 里（出门的地址照样能用，只是慢）。
func (d *Detector) Run(ctx context.Context) {
	kick := d.kickCh()
	defer d.leave()
	for {
		next := d.Step(ctx, d.now())
		t := time.NewTimer(next.Sub(d.now()))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-kick:
		case <-t.C:
		}
		t.Stop()
	}
}

func (d *Detector) leave() {
	d.mu.Lock()
	applied := d.applied
	d.applied, d.appliedNet = false, nil
	d.mu.Unlock()
	if applied {
		d.Apply(nil)
		d.log("moonsaged 退出：撤掉 hosts 里家里那一层")
	}
}

// Step 判一次，按结果切换，返回下次该判的时刻。
func (d *Detector) Step(ctx context.Context, now time.Time) time.Time {
	local := d.loadLocal()
	v := d.judge(local)
	prev := d.Status()
	if prev.State == ctl.HomeIn && (v.soft || v.checkAnchor) && v.changedGateway(prev) {
		v.soft = false
		v.why = "默认网关或网关 MAC 变了，重新核对当前网络"
		// 即使新网关也登记过，旧地址也不能留到新锚点握手结束。
		if v.checkAnchor {
			d.transition(v, now)
		}
	}
	if v.checkAnchor {
		v = d.judgeAnchor(ctx, local, v)
	}
	next := d.transition(v, now)
	home, _ := d.Home()
	d.mu.Lock()
	boost, save := d.boostStep(now, home)
	if !d.boostUntil.IsZero() && d.nextBoost.Before(next) {
		next = d.nextBoost
	}
	d.mu.Unlock()

	if save {
		d.persist()
	}
	if boost && d.Refresh != nil {
		d.Refresh()
	}
	return next
}

// transition 按这一次的判据切换，返回下次该判的时刻。
func (d *Detector) transition(v verdict, now time.Time) time.Time {
	done := d.now()
	next := now.Add(Every)
	d.mu.Lock()
	prev := d.status
	// 握手期间用户也可能答了「不是家里」。读锁内最新的标记，别沿用判之前的回答。
	if _, marked := d.local.NotHome[prev.MAC]; d.applied && marked && (v.soft || v.state == ctl.HomeIn) {
		v = verdict{state: ctl.HomeAway, obs: d.last.obs, net: d.last.net, why: "用户标过这个网络不是家里"}
	}
	hold, recovered := d.holdStep(v, done)
	if hold {
		// 保留上次核过的网络和 d.last，复核期间仍能答 home no。
		prev.Checked = done
		prev.Why = fmt.Sprintf("这次没核成（%s），先当还在家，%s 复核，仍没核成才切回在外", v.why, d.recheckAt.Local().Format("15:04:05"))
		d.status = prev
		next = d.recheckAt
		d.mu.Unlock()
		d.say("在家直连：" + prev.Why)
		return next
	}
	d.last = v
	st := ctl.HomeStatus{State: v.state, Why: v.why, Iface: v.obs.Iface, MAC: v.obs.MAC, Checked: done}
	if v.obs.Gateway.IsValid() {
		st.Gateway = v.obs.Gateway.String()
	}
	if v.net != nil {
		st.Network, st.Registered = v.net.Name, v.net.MAC()
	}
	if r, ok := d.local.Reported[v.obs.MAC]; ok && v.state == ctl.HomePending {
		st.Reported = r.At
	}
	if v.retry && d.retries < RetryMACMax {
		d.retries++
		next = now.Add(RetryMAC)
	} else if !v.retry {
		d.retries = 0
	}
	var apply map[string]string
	doApply, entered, left, changed := false, false, false, false
	if v.state == ctl.HomeIn {
		key := v.net.Name + "|" + v.obs.key()
		if d.streakKey != key {
			d.streak, d.streakKey, d.streakAt = 0, key, now
		}
		if d.streak == 0 || !now.Before(d.streakAt.Add(Confirm)) {
			d.streak++
		}
		switch {
		case d.applied || d.streak >= 2:
			entered = !d.applied
			apply = maps.Clone(v.net.Names)
			changed = !entered && !maps.Equal(apply, d.appliedNet)
			doApply = entered || changed || d.applyErr != nil
			d.applied, d.appliedNet = true, apply
			st.Names = len(apply)
		default:
			st.State, st.Confirming = ctl.HomeAway, true
			st.Why = "判成在家一次（" + v.why + "），" + fmt.Sprint(int(Confirm/time.Second)) + " 秒后再核一次，一致才切"
			next = d.streakAt.Add(Confirm)
		}
	} else {
		d.streak, d.streakKey = 0, ""
		if d.applied {
			left, doApply = true, true
			d.applied, d.appliedNet = false, nil
		}
	}
	if st.State == prev.State && !prev.Since.IsZero() {
		st.Since = prev.Since
	} else {
		st.Since = now
	}
	d.mu.Unlock()

	// 先改 hosts 再交出现状：status 说在家（或在外）时，hosts 已经是那个样子了
	var err error
	if doApply {
		err = d.Apply(apply)
		if err != nil {
			st.Why += "（改 hosts 失败：" + err.Error() + "）"
		}
	}
	d.mu.Lock()
	if doApply {
		d.applyErr = err
	}
	d.status = st
	d.mu.Unlock()
	if recovered {
		d.say("在家直连：又核上了，还在家")
	}
	switch {
	case entered:
		d.say(fmt.Sprintf("判成在家（%s，%s）：%d 个名字改走家里地址（%s）", v.net.Name, v.why, len(apply), names(apply)))
	case left:
		d.say("判成在外（" + v.why + "）：撤掉家里地址，名字回到档案里的地址或公网解析")
	case changed:
		d.say(fmt.Sprintf("在家（%s），档案里在家时改解析的名字变了：现在 %d 个（%s）", v.net.Name, len(apply), names(apply)))
	case st.State == ctl.HomeAsk:
		d.say(fmt.Sprintf("像是家里的网络「%s」（网关 %s）：%s。是家里的就运行 "+asadmin.Cmd("home yes")+"（把网关 MAC 报给面板，管理员确认后用上），不是就 "+asadmin.Cmd("home no")+"（以后不再问）",
			v.net.Name, st.Gateway, v.why))
	case st.State == ctl.HomeOff, st.State == ctl.HomeNone:
		d.say("在家直连：" + v.why)
	case !st.Confirming && st.State != ctl.HomeIn:
		d.say("在家直连：" + stateText(st.State) + "（" + v.why + "）")
	}
	return next
}

// holdStep 只在已确认在家时容忍瞬时故障。锚点超时本身就要 5 秒，间隔从判完算。
// Kick 提前重判时，核过就清零，明确离家就撤，仍没核成就按原定时刻复核。调用时持有 d.mu。
func (d *Detector) holdStep(v verdict, done time.Time) (hold, recovered bool) {
	if d.applied && v.soft {
		if d.recheckAt.IsZero() {
			d.recheckAt = done.Add(Confirm)
		}
		if done.Before(d.recheckAt) {
			return true, false
		}
	}
	recovered = !d.recheckAt.IsZero() && v.state == ctl.HomeIn
	d.recheckAt = time.Time{}
	return false, recovered
}

// boostStep：报完网关后的一段时间里到点就刷档案（refresh）；档案里登记的网关 MAC 已经是报过的那个了，那份就不用再记
// （save），也不用再多刷（调用时持有 d.mu）。
func (d *Detector) boostStep(now time.Time, h *profile.Home) (refresh, save bool) {
	if h != nil {
		for i := range h.Networks {
			if _, ok := d.local.Reported[h.Networks[i].MAC()]; ok {
				delete(d.local.Reported, h.Networks[i].MAC())
				d.boostUntil, save = time.Time{}, true
			}
		}
	}
	switch {
	case d.boostUntil.IsZero():
	case !now.Before(d.boostUntil):
		d.boostUntil = time.Time{}
	case !now.Before(d.nextBoost):
		d.nextBoost, refresh = now.Add(BoostEvery), true
	}
	return refresh, save
}

// say 记一行；和上次记的一样就不记（在外时每分钟判一次，原因没变不刷屏）。
func (d *Detector) say(s string) {
	d.mu.Lock()
	dup := s == d.logged
	d.logged = s
	d.mu.Unlock()
	if !dup {
		d.log(s)
	}
}

func stateText(s string) string {
	return map[string]string{ctl.HomeIn: "在家", ctl.HomeAway: "在外", ctl.HomeAsk: "等你确认", ctl.HomePending: "已报给面板、等确认"}[s]
}

func names(m map[string]string) string {
	var out []string
	for _, n := range slices.Sorted(maps.Keys(m)) {
		out = append(out, n+" → "+m[n])
	}
	if len(out) > 4 {
		return strings.Join(out[:4], "、") + " 等"
	}
	return strings.Join(out, "、")
}

// Answer 是用户的回答（moonsage home yes|no，经控制口）。mac 是用户看到的那个网关 MAC：看 status 和回答之间网络可能换了，
// 对不上现在的就不动。返回给人看的一句话。
func (d *Detector) Answer(ctx context.Context, yes bool, mac string) (string, error) {
	d.mu.Lock()
	cur := d.last
	d.mu.Unlock()
	local := d.loadLocal()
	if d.Off != "" {
		return "", errors.New(d.Off)
	}
	if cur.net == nil || cur.obs.MAC == "" {
		why := cur.why
		if why == "" {
			why = "还没判过"
		}
		return "", errors.New("现在不在登记的家里网络上（" + why + "），没什么可答的")
	}
	if m, err := NormalizeMAC(mac); mac != "" && (err != nil || m != cur.obs.MAC) {
		return "", fmt.Errorf("网络变了：现在网关的 MAC 是 %s，不是 %s；先看 moonsage home", cur.obs.MAC, mac)
	}
	mac, n := cur.obs.MAC, cur.net
	now := d.now()
	if !yes {
		local.NotHome[mac] = now
		delete(local.Reported, mac)
		if err := d.saveLocal(local); err != nil {
			return "", fmt.Errorf("记不下来：%v", err)
		}
		d.log(fmt.Sprintf("用户说网关 MAC %s 的网络不是家里：以后在它下面不判在家、不再问", mac))
		d.Kick()
		return fmt.Sprintf("记下了：网关 MAC %s 的这个网络不是家里，以后不判在家、不再问（改主意用 moonsage home yes）", mac), nil
	}
	_, marked := local.NotHome[mac]
	delete(local.NotHome, mac)
	if marked {
		if err := d.saveLocal(local); err != nil {
			return "", fmt.Errorf("记不下来：%v", err)
		}
	}
	if n.MAC() == mac {
		d.Kick()
		if marked {
			return "撤掉了「不是家里」的标记；这个网络的网关 MAC 已经登记了，马上重判", nil
		}
		return "这个网络的网关 MAC 已经登记了，不用再报", nil
	}
	err := d.Verify(ctx, n.Anchor, AnswerAnchor)
	d.mu.Lock()
	d.memo = anchorMemo{key: memoKey(cur.obs, n), err: err} // 现核的结果也算这个网络核过的
	d.mu.Unlock()
	if err != nil {
		d.Kick()
		return "", errors.New("锚点 " + anchorName(n.Anchor) + anchorWhy(err) + "，不报")
	}
	h, _ := d.Home()
	if h == nil {
		return "", errors.New("档案里已经没有在家直连了")
	}
	r, err := Register(ctx, d.Client, h.Register, Gateway{Network: n.Name, Gateway: n.Gateway, GatewayMAC: mac, AnchorVerified: true})
	if err != nil {
		d.log("报网关 MAC 没报上：" + err.Error())
		return "", err
	}
	local.Reported[mac] = Report{Network: n.Name, At: now}
	err = d.saveLocal(local)
	d.mu.Lock()
	d.boostUntil, d.nextBoost = now.Add(BoostFor), now.Add(BoostEvery)
	d.mu.Unlock()
	d.Kick()
	if !r.Pending {
		if d.Refresh != nil {
			d.Refresh()
		}
		d.log(fmt.Sprintf("报网关 MAC %s：面板上登记的已经是它，刷新档案", mac))
		return "面板上登记的已经是这个 MAC（本机的档案还没刷新），马上刷新档案", nil
	}
	d.log(fmt.Sprintf("用户确认网关 MAC %s 的网络是家里「%s」：已报给面板，等管理员确认", mac, n.Name))
	msg := fmt.Sprintf("已报给面板：等管理员在「内网节点 → 在家直连」页确认网关 MAC %s；确认后这台刷新档案就用上（接下来 %d 小时里每 %d 分钟刷一次档案）",
		mac, int(BoostFor/time.Hour), int(BoostEvery/time.Minute))
	if err != nil {
		msg += "。本机记不下「已报」（" + err.Error() + "），moonsaged 重启后会再问一次"
	}
	return msg, nil
}
