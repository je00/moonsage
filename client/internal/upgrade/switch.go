package upgrade

import (
	"fmt"
	"io"
)

type appSwitch struct {
	gui               bool
	stop, swap, start func() error
}

func (a appSwitch) run(out io.Writer) int {
	if a.gui {
		if err := a.stop(); err != nil {
			fmt.Fprintln(out, "App 交接失败，未换包：", err)
			return 1
		}
	}
	if err := a.swap(); err != nil {
		fmt.Fprintln(out, "App 原子交换失败：", err)
		if a.gui {
			if err := a.start(); err != nil {
				fmt.Fprintln(out, "旧 App 未能重新启动：", err)
				return 3
			}
		}
		return 1
	}
	if !a.gui {
		fmt.Fprintln(out, "没有图形登录，已换包，内核由特权服务管理")
		return 0
	}
	if err := a.start(); err == nil {
		fmt.Fprintln(out, "新 App 已接管")
		return 0
	} else {
		fmt.Fprintln(out, "新 App 未就绪，正在换回：", err)
	}
	// A stuck instance must not capture the old app's single-instance launch.
	for _, action := range []func() error{a.stop, a.swap, a.start} {
		if err := action(); err != nil {
			fmt.Fprintln(out, "App 换回未完成，需人工处理：", err)
			return 3
		}
	}
	fmt.Fprintln(out, "已换回旧 App 并确认接管")
	return 2
}
