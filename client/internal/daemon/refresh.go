package daemon

import (
	"context"
	"fmt"
	"sync"
	"time"

	"moonsage/client/internal/asadmin"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/profile"
)

// RefreshGap 是两次手动刷档案至少隔多久：这期间再问回上一次的结果，不再去前门取（App 的刷新按钮连点）。
const RefreshGap = 5 * time.Second

// refreshWait 是一次手动刷新最多等多久：控制口一问一答 10 秒，留一点余量（同 handleHome）。前门 30 秒的那次超时管后台的。
var refreshWait = 9 * time.Second

// profileRefresher 答 refresh-profile（moonsage profile refresh、App 的刷新按钮，89）：马上从 profile_url 取一份。
// 只看不改本机状态以外的东西（取到新的才换，同 6 小时那次），所以和 status 一样 admin 组能问（App 不弹认证框）；
// 连点、几个一起问时 RefreshGap 内回上一次的结果，同一时刻只取一份（profile.Store 串着）。刷不到的也进节流
// （Z9e 独立审查低 6）：前门回错时没提权的管理员连着问，不会一秒取好几次、把家里出口一起限住。
type profileRefresher struct {
	store *profile.Store

	mu   sync.Mutex
	last time.Time    // 上一次手动刷完的时刻（成没成都记）
	resp ctl.Response // 上一次的回话（成了是 Msg，没成是 Err）
}

func (r *profileRefresher) importProfile(req ctl.Request) ctl.Response {
	if !req.FromRoot() {
		return ctl.Response{Err: "导入档案要管理员认证：" + asadmin.Cmd("profile import <文件>")}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), refreshWait)
	defer cancel()
	msg, err := r.store.Import(ctx, req.ProfileFile)
	if err != nil {
		return ctl.Response{Err: err.Error()}
	}
	r.last = time.Time{} // 导入可以换发布地址，下一次手动刷要向新地址取
	if msg == "" {
		msg = "档案已核验，和本机那份一样"
	}
	return ctl.Response{Msg: msg + "。请删掉手头的档案文件"}
}

func (r *profileRefresher) handle(now func() time.Time) ctl.Response {
	r.mu.Lock()
	defer r.mu.Unlock() // 一次只一个：后来的等前一个刷完，拿它的结果
	if !r.last.IsZero() && now().Sub(r.last) < RefreshGap && now().Sub(r.last) >= 0 {
		return r.resp
	}
	ctx, cancel := context.WithTimeout(context.Background(), refreshWait)
	defer cancel()
	msg, err := r.store.RefreshNow(ctx)
	if err != nil {
		r.last, r.resp = now(), ctl.Response{Err: fmt.Sprintf("档案刷新失败（%s），照用本机那份：%v", profile.HostOf(r.store.Get().ProfileURL), err)}
		return r.resp
	}
	if msg == "" {
		msg = "档案取到了，和本机那份一样"
	}
	r.last, r.resp = now(), ctl.Response{Msg: msg, ProfileVerified: msg != profile.OfflineRefresh}
	return r.resp
}
