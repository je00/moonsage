package setup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"moonsage/client/internal/ctl"
)

// httpClient 是取档案的 HTTPS 客户端：给了测试 CA 就只信它（同 moonsaged 的 test_ca_file），没给用系统证书库。
func httpClient(testCA string) (*http.Client, error) {
	cl := &http.Client{Timeout: 30 * time.Second}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // 前门要直连：不走环境变量里的代理
	cl.Transport = tr
	if testCA == "" {
		return cl, nil
	}
	b, err := os.ReadFile(testCA)
	if err != nil {
		return nil, fmt.Errorf("测试 CA 读不了：%w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s 里没有 PEM 格式的证书", testCA)
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return cl, nil
}

// Connected 问控制口，等 moonsaged 连上：网卡读得到、握过手、没在断线。
func Connected(socket string) func(ctx context.Context, d time.Duration) (bool, string) {
	return waitConnected(socket, false)
}

// ConnectedSinceStart 同 Connected，可只认 moonsaged 这次起来以后的东西（NAS 的 switch、升级用，主线 11-17）：
// 中转口（UDP 或 TCP 那个）在它起来以后收到过 VPS 的回包、也发出去过。NAS 上 awg0 换上之前就在跑，
// 看门狗时期刚握过的手不能算：线路正好断着时会报成连上，W5 不回退，moonsaged 活着、心跳照跳，看守也不回退。
// 握手不要求晚于它起来：moonsaged 只把对端改到中转口（awg set），不重新握手，下一次握手要等到 120 秒一次的
// 换钥匙，比 switch 等的 90 秒还久；VPS 只回认得出的包，中转口收到回包就说明这条路真通了。
//
// poke 不是空的时候，没连上的每一轮往探测目标推一个包（真 dockerd 上查出）：没流量时 VPS 不往回发（NAS 的 keepalive 是
// 单向的），moonsaged 的探测要是落在「看握手」，中转口要等下一次换钥匙才收到东西。VPS 防火墙丢 ping 也不要紧，
// 它的 WireGuard 收到包 10 秒内会回一个 keepalive。
func ConnectedSinceStart(socket string, poke func(target string)) func(ctx context.Context, d time.Duration) (bool, string) {
	return waitConnected(socket, true, poke)
}

func waitConnected(socket string, sinceStart bool, poke ...func(string)) func(ctx context.Context, d time.Duration) (bool, string) {
	return func(ctx context.Context, d time.Duration) (bool, string) {
		end := time.Now().Add(d)
		last := "moonsaged 还没起来"
		for {
			if resp, err := ctl.Call(socket, ctl.Request{Cmd: "status"}); err == nil && resp.Status != nil {
				s := resp.Status
				hs := !s.Handshake.IsZero() && time.Since(s.Handshake) < 3*time.Minute
				path := "UDP " + s.UDPEntry
				if s.Path == "tcp" {
					path = "TCP 备用线路"
				}
				fresh := func(k *ctl.Socket) bool {
					return k != nil && k.RxBytes > 0 && k.TxBytes > 0 && !s.Started.IsZero() && k.LastRx.After(s.Started)
				}
				switch {
				case !s.AWGOK:
					last = "网卡 " + s.Iface + " 读不到"
				case !hs:
					last = "还没握手"
				case s.Down:
					last = "握过手，但探测口不通"
				case sinceStart && !fresh(s.RelayUDP) && !fresh(s.RelayTCP):
					last = "中转口在 moonsaged 起来以后还没收到 VPS 的回包（握手是之前的）"
					if len(poke) > 0 && poke[0] != nil && s.Target != "" {
						poke[0](s.Target)
					}
				default:
					note := ""
					if sinceStart {
						if s.Handshake.After(s.Started) {
							note = " · 握手在 moonsaged 起来以后"
						} else {
							note = " · 中转口收到了回包（握手还是起来之前那次，等 120 秒一次的换钥匙）"
						}
					}
					return true, fmt.Sprintf("%s · 节点 %s · 网卡 %s%s", path, s.Node, s.Iface, note)
				}
			}
			if time.Now().After(end) || ctx.Err() != nil {
				return false, last
			}
			time.Sleep(time.Second)
		}
	}
}

// Logs 问控制口要 moonsaged 最近 n 行日志，问不到就提示用什么命令看日志。
func Logs(socket string, n int) func() []string {
	return func() []string {
		resp, err := ctl.Call(socket, ctl.Request{Cmd: "logs", N: n})
		if err != nil {
			return []string{"（问不到 moonsaged：" + err.Error() + "；" + importLogHint(runtime.GOOS) + "）"}
		}
		var out []string
		for _, l := range resp.Logs {
			out = append(out, l.Time.Local().Format("15:04:05")+" "+l.Text)
		}
		return out
	}
}

func importLogHint(goos string) string {
	switch goos {
	case "linux":
		return "看 journalctl -u moonsage"
	case "darwin":
		state := DarwinPaths().State
		return "控制口恢复后看 moonsage logs；用 --keep 保留现场时，可直接看 " +
			filepath.Join(state, "moonsaged.log") + " 和 " + filepath.Join(state, "stderr.log")
	case "windows":
		return "控制口恢复后看 moonsage logs；也可在「事件查看器 → Windows 日志 → 应用程序」看来源 MoonSage 的事件"
	default:
		return "控制口恢复后看 moonsage logs"
	}
}
