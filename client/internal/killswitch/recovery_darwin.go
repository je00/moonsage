package killswitch

import (
	"time"

	"moonsage/client/internal/ctl"
)

// GuardRecovery 给开机换回任务用。此时还没有 moonsaged，先按存盘开关
// 加上只拦和救援例外，不等查默认路由、找内核或还原文件。令牌仍由原状态文件管理。
// 关着或还在临时直连时不碰现有规则，交给稍后启动的守护进程。
func (k *Keeper) GuardRecovery(now time.Time, auto []Entry) {
	k.lock()
	defer k.unlock()
	k.disk, _ = loadDisk(k.StatePath)
	k.expirePause(now)
	if k.mode() != ctl.KSOn {
		return
	}
	k.auto = auto
	k.readAllow(true)
	// 冷启动时 pf 可能尚未启用。先把规则装入 anchor，避免从启用到加载
	// 之间存在空窗。apply 还会核主锚点、持久化令牌，并在系统加载主规则后再装一次。
	if err := k.Sys.Load(k.input()); err != nil {
		k.log("开机预载断网保护失败，马上重试：" + err.Error())
	}
	k.apply(now, true)
}
