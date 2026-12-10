package killswitch

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// linuxSys 是 Linux 电脑版的那一头（102，方案 E8）：nft 管规则（一张自己的表 inet moonsage，一个事务换），/proc、cgroup 认内核，
// ip 看出口。没有 pf 的令牌、锚点、状态表（不用 ct state）。
type linuxSys struct {
	mu   sync.Mutex
	want string // 上次加成的那份的 hash（Present 跟它比）；空是撤过了
}

// NewLinuxSys 是 Linux 上的 Sys。
func NewLinuxSys() Sys { return &linuxSys{} }

// nftLim：每条命令 5 秒到点停它（同 macOS 的 pfctl：卡住时不拖着锁）。
var nftLim = &limiter{Timeout: 5 * time.Second, Grace: time.Second}

func run(stdin string, name string, args ...string) ([]byte, error) {
	return nftLim.run(name, func(ctx context.Context) ([]byte, error) {
		c := exec.CommandContext(ctx, name, args...)
		c.WaitDelay = 500 * time.Millisecond
		if stdin != "" {
			c.Stdin = strings.NewReader(stdin)
		}
		return c.CombinedOutput()
	})
}

func nftErr(out []byte, err error) error {
	if err == nil {
		return nil
	}
	if s := strings.TrimSpace(string(out)); s != "" {
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[:i]
		}
		return fmt.Errorf("%w：%s", err, s)
	}
	return err
}

func (s *linuxSys) Render(in Input) string { return NFTRender(in) }

// Load：一个 nft -f、一个事务（先建、再删、再整张加）。失败时内核里的表原样留着（X2），want 不动。
func (s *linuxSys) Load(in Input) error {
	if err := nftErr(run(NFTScript(in), "nft", "-f", "-")); err != nil {
		return err
	}
	s.mu.Lock()
	s.want = NFTHash(in)
	s.mu.Unlock()
	return nil
}

func (s *linuxSys) Flush() error {
	if err := nftErr(run(nftDeleteScript, "nft", "-f", "-")); err != nil {
		return err
	}
	s.mu.Lock()
	s.want = ""
	s.mu.Unlock()
	return nil
}

// SetTable 只换打洞的集合（候选变了不重载整张表）：<direct> 分成 direct4、direct6，<direct_wan> 只收 IPv4。一个事务。
func (s *linuxSys) SetTable(name string, addrs []string) error {
	v4, v6 := family(addrs)
	sets := map[string][]string{"direct4": v4, "direct6": v6}
	order := []string{"direct4", "direct6"}
	if name == DirectWANTable {
		sets, order = map[string][]string{"direct_wan": v4}, []string{"direct_wan"}
	}
	var b strings.Builder
	for _, set := range order {
		b.WriteString("flush set inet " + NFTTable + " " + set + "\n")
		if len(sets[set]) > 0 {
			b.WriteString("add element inet " + NFTTable + " " + set + " { " + strings.Join(sets[set], ", ") + " }\n")
		}
	}
	return nftErr(run(b.String(), "nft", "-f", "-"))
}

func (s *linuxSys) FlushStates() error         { return nil }
func (s *linuxSys) PFEnabled() (bool, error)   { return true, nil }
func (s *linuxSys) EnablePF() (string, error)  { return "", nil }
func (s *linuxSys) ReleasePF(string) error     { return nil }
func (s *linuxSys) AnchorPoint() (bool, error) { return true, nil }
func (s *linuxSys) ReloadMain() error          { return nil }
func (s *linuxSys) Other() string              { return "" }

// Present：加载着时核内容（PresentNFT）；撤过以后是「还有没有这张表」。
func (s *linuxSys) Present() (bool, error) {
	s.mu.Lock()
	want := s.want
	s.mu.Unlock()
	out, err := run("", "nft", "-j", "list", "table", "inet", NFTTable)
	if err != nil {
		if strings.Contains(string(out), "No such file") {
			return false, nil
		}
		return false, nftErr(out, err)
	}
	if want == "" {
		return true, nil
	}
	return PresentNFT(out, want), nil
}

// Tunnels：此刻的 tun 网卡（mihomo 的 TUN、直连网卡）和主隧道；status 照它说出口是不是隧道。在进程里读，不起子进程。
func (s *linuxSys) Tunnels() ([]string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, i := range ifs {
		if _, err := os.Stat("/sys/class/net/" + i.Name + "/tun_flags"); err == nil || i.Name == AWGIface {
			out = append(out, i.Name)
		}
	}
	return out, nil
}

func (s *linuxSys) Procs([]string) []Proc { return nil } // 认内核走 CoreCgroups
func (s *linuxSys) Proc(int) (Proc, bool) { return Proc{}, false }

func (s *linuxSys) CoreCgroups(cgroups, names []string) []CoreCG {
	return CoreCgroups("/proc", "/sys/fs/cgroup", cgroups, names)
}

func (s *linuxSys) Self() *Cgroup { return SelfCgroup("/proc", "/sys/fs/cgroup") }

// Egress：发往 1.1.1.1 走哪张网卡（ip route get 走策略路由，mihomo 接管时是它的 TUN）。
func (s *linuxSys) Egress() string {
	out, err := run("", "ip", "-4", "route", "get", "1.1.1.1")
	if err != nil {
		return ""
	}
	return devOf(string(out))
}

// Physical：main 表的默认路由走的网卡（mihomo 的路由在自己的表里，main 里的默认路由是物理网卡）。
func (s *linuxSys) Physical() string {
	out, err := run("", "ip", "-4", "route", "show", "table", "main", "default")
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(out), "\n") {
		if d := devOf(l); d != "" && d != AWGIface {
			return d
		}
	}
	return ""
}

func devOf(s string) string {
	f := strings.Fields(s)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1]
		}
	}
	return ""
}
