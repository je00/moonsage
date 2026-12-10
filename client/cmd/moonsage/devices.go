package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/daemon"
	"moonsage/client/internal/devices"
	"moonsage/client/internal/profile"
	"moonsage/client/internal/setup"
)

const devicesUsage = `用法：
  moonsage devices [--json]           和本机有关的设备：方向、在线、端口实测、正在连、授权
  moonsage devices <名称> [--json]    这一台的三段路径（本机 → VPS → 对方 → 端口）和断在哪
  moonsage devices -pin <名称>        置顶（★，列表里排在端口不通、正在连之后）；-unpin 取消
                                    （记在 /var/lib/moonsage/pinned-devices.json，卸载时一起删）
`

// runDevices 是 moonsage devices（设计 6.6、7.5）。要读档案、ping，和 status 一样用 sudo。
func runDevices(args []string, out, errw io.Writer, paths setup.Paths, env func(sock string, cfg daemon.Config) devices.Env) int {
	fs := flag.NewFlagSet("moonsage devices", flag.ContinueOnError)
	fs.SetOutput(errw)
	fs.Usage = func() { fmt.Fprint(errw, devicesUsage) }
	sock := socket(fs)
	asJSON := fs.Bool("json", false, "输出 JSON")
	pin := fs.String("pin", "", "置顶这一台")
	unpin := fs.String("unpin", "", "取消置顶")
	config := fs.String("config", paths.Config(), "moonsaged 的配置（找档案、状态目录；同 moonsaged -config）")
	var names []string
	for rest := args; ; {
		if fs.Parse(rest) != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		names, rest = append(names, fs.Arg(0)), fs.Args()[1:]
	}
	if len(names) > 1 {
		fs.Usage()
		return 2
	}
	cfg, err := daemon.LoadConfig(*config)
	if err != nil {
		fmt.Fprintln(errw, "moonsage devices："+err.Error())
		return 1
	}
	// 置顶放在状态目录里：卸载时跟着整个目录删掉（/etc/moonsage 只在空的时候才删）
	pinsPath := filepath.Join(cfg.StateDir, "pinned-devices.json")
	if *pin != "" || *unpin != "" {
		pins, err := devices.LoadPins(pinsPath)
		if err != nil { // 坏了就从空的重写：里面只有排序用的名字
			fmt.Fprintln(errw, "moonsage devices："+err.Error()+"，从空的重写")
			pins = devices.Pins{}
		}
		pins[*pin], pins[*unpin] = true, false
		delete(pins, "")
		if err := devices.SavePins(pinsPath, pins); err != nil {
			fmt.Fprintln(errw, "moonsage devices："+err.Error())
			return 1
		}
		if *pin != "" {
			fmt.Fprintln(out, "已置顶："+*pin)
		} else {
			fmt.Fprintln(out, "已取消置顶："+*unpin)
		}
		return 0
	}
	e := env(*sock, cfg)
	e.PinsPath = pinsPath
	e.Warn = func(s string) { fmt.Fprintln(errw, "moonsage devices："+s) }
	only := ""
	if len(names) == 1 {
		only = names[0]
	}
	r, err := devices.Collect(context.Background(), e, only)
	if err != nil {
		fmt.Fprintln(errw, "moonsage devices："+explain(err, *sock))
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		enc.Encode(r.JSON(only))
		return 0
	}
	if only == "" {
		fmt.Fprint(out, r.List())
		return 0
	}
	hits := devices.Find(r.Entries, only)
	if len(hits) == 0 {
		if r.View == nil {
			fmt.Fprint(out, r.Banner())
			return 1
		}
		fmt.Fprintf(errw, "moonsage devices：没有叫 %s 的设备和本机有授权（面板上它和本机之间没有「我可访问 / 可访问我」）\n", only)
		return 1
	}
	if r.Line.Down {
		fmt.Fprint(out, r.Banner()+"\n")
	}
	var parts []string
	for _, h := range hits {
		parts = append(parts, r.Detail(h))
	}
	fmt.Fprint(out, strings.Join(parts, "\n"))
	return 0
}

// realDevicesEnv 是真的：控制口、本机档案、经隧道的 HTTP、原始套接字 ping、系统的连接表（Linux /proc，macOS netstat）。
func realDevicesEnv(sock string, cfg daemon.Config) devices.Env {
	return devices.Env{
		Status: func() (*ctl.Status, error) {
			resp, err := ctl.Call(sock, ctl.Request{Cmd: "status"})
			if err != nil {
				return nil, err
			}
			return resp.Status, nil
		},
		Profile: func() (devices.ProfileFacts, error) {
			p, err := profile.Load(cfg.ProfilePath())
			if err != nil {
				return devices.ProfileFacts{}, fmt.Errorf("读不了本机的档案：%w", err)
			}
			return devices.ProfileFacts{Report: p.Report, Networks: p.AWG.AllowedIPs}, nil
		},
		Fetch: func(ctx context.Context, url string) (*devices.View, error) {
			return devices.Fetch(ctx, devices.Client(), url)
		},
		Ping:      devices.ICMP(),
		Dial:      devices.DialTCP,
		Conns:     devices.SystemConnections,
		CachePath: filepath.Join(cfg.StateDir, "devices-cache.json"),
	}
}
