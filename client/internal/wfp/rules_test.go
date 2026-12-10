package wfp

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "重写 testdata 下的金样本")

const (
	sid  = "S-1-5-80-1-2-3-4-5"
	sddl = "O:SYD:(A;;0x1;;;" + sid + ")"
	exe  = `C:\Program Files\MoonSage\service\moonsaged.exe`
	wst  = `C:\Program Files\MoonSage\service\wstunnel.exe`
)

func input(cidrs ...string) BaseInput {
	in := BaseInput{Apps: []string{exe, wst}, ServiceSID: sid, UserSDDL: sddl}
	for _, c := range cidrs {
		in.CIDRs = append(in.CIDRs, netip.MustParsePrefix(c))
	}
	return in
}

// 金样本（WK1 的 G、S 两组那一半）：改规则时 go test -run Golden -update 重写，读改动时看金样本的差。
func TestBaseGolden(t *testing.T) {
	for name, in := range map[string]BaseInput{
		"base-one-net.txt":     input("10.20.0.0/24"),
		"base-no-net.txt":      input(),
		"base-two-nets.txt":    input("10.20.0.7/24", "fd00:20::/64"),
		"base-with-tunnel.txt": func() BaseInput { in := input("10.20.0.0/24"); in.TunnelLUIDs = []uint64{0x35000000300000}; return in }(),
		// 主线 11-19：awg0 加 awg1（Z9d 打洞直连那张）两张都是「我们的 Wintun」
		"base-two-tunnels.txt": func() BaseInput {
			in := input("10.20.0.0/24")
			in.TunnelLUIDs = []uint64{0x35000000300000, 0x35000000400000}
			return in
		}(),
	} {
		fs, err := Base(in)
		if err != nil {
			t.Fatal(err)
		}
		got := Dump(fs)
		path := filepath.Join("testdata", name)
		if *update {
			os.MkdirAll("testdata", 0o755)
			os.WriteFile(path, []byte(got), 0o644)
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("没有金样本 %s（go test -run Golden -update 生成）：%v", path, err)
		}
		if got != string(want) {
			t.Errorf("%s 变了：\n得\n%s\n要\n%s", name, got, want)
		}
	}
}

// 不变量逐条核（金样本以外，改规则时不能悄悄丢的几样）。
func TestBaseInvariants(t *testing.T) {
	fs, err := Base(input("10.20.0.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	var g1, s1, fwd int
	for _, f := range fs {
		if !f.Persistent {
			t.Errorf("%s 不是 persistent（D5：G、S 两组开机就在）", f.Name)
		}
		has := map[Field]Cond{}
		for _, c := range f.Conds {
			has[c.Field] = c
		}
		switch {
		case strings.Contains(f.Name, "G2"): // 转发层按源地址那组，TestBaseG2 核
		case f.Layer == ForwardV4 || f.Layer == ForwardV6:
			fwd++
			if f.Action != Block || has[DestAddr].Prefix.String() != "10.20.0.0/24" || len(f.Conds) != 1 {
				t.Errorf("没有网卡 LUID 时转发层只该有一条按目的网段拦的：%+v", f)
			}
		case strings.Contains(f.Name, "G1"):
			g1++
			if f.Action != Block || f.Weight <= WeightS1 {
				t.Errorf("G1 要是拦、权重压过 S1：%+v", f)
			}
			if c, ok := has[InterfaceType]; !ok || c.Match != NotEqual || c.Num != IfTypeVirtual {
				t.Errorf("G1 要按「不是虚拟网卡」拦：%+v", f.Conds)
			}
			if c, ok := has[Flags]; !ok || c.Match != NoneSet || c.Num&FlagIsLoopback == 0 {
				t.Errorf("G1 要放过回环（连自己的隧道地址）：%+v", f.Conds)
			}
			if f.Layer.V6() {
				t.Errorf("IPv4 网段加到了 %s", f.Layer)
			}
		case strings.Contains(f.Name, "S1"):
			s1++
			if f.Action != PermitHard {
				t.Errorf("S1 要硬放行：%+v", f)
			}
			if c, ok := has[UserID]; !ok || c.SDDL != sddl {
				t.Errorf("S1 要核账户（W1）：%+v", f.Conds)
			}
		default:
			t.Errorf("多出来的规则 %s", f.Name)
		}
	}
	if g1 != 2 || s1 != 8 || fwd != 1 {
		t.Fatalf("G1 %d 条（要连接、接收两层）、S1 %d 条（要 2 个程序 × 4 层）、转发层 %d 条（要 1 条拦）", g1, s1, fwd)
	}
}

// 审查 M1：转发层按目的网段拦；知道我们那张 Wintun 的 LUID 时，转发到它的放过（权重更高、软放行）。
func TestBaseForward(t *testing.T) {
	in := input("10.20.0.0/24", "fd00:20::/64")
	in.TunnelLUIDs = []uint64{0x35000000300000}
	fs, err := Base(in)
	if err != nil {
		t.Fatal(err)
	}
	var permit, block []Filter
	for _, f := range fs {
		if f.Layer != ForwardV4 && f.Layer != ForwardV6 || strings.Contains(f.Name, "G2") {
			continue
		}
		if f.Action == Block {
			block = append(block, f)
		} else {
			permit = append(permit, f)
		}
	}
	if len(block) != 2 || len(permit) != 2 {
		t.Fatalf("拦 %d 条、放 %d 条（两个网段各一对）", len(block), len(permit))
	}
	for _, f := range permit {
		if f.Action != Permit || f.Weight <= WeightG1Fwd || !f.Persistent {
			t.Errorf("放行要软放行、权重压过拦的、persistent：%+v", f)
		}
		var luid uint64
		for _, c := range f.Conds {
			if c.Field == ForwardIface {
				luid = c.Num
			}
		}
		if luid != in.TunnelLUIDs[0] {
			t.Errorf("放行没按我们网卡的 LUID：%+v", f)
		}
	}
	for _, f := range block {
		if f.Layer.V6() != f.Conds[0].Prefix.Addr().Is6() {
			t.Errorf("IP 版本对不上：%+v", f)
		}
	}
}

func TestBaseRejects(t *testing.T) {
	if _, err := Base(BaseInput{CIDRs: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}}); err == nil {
		t.Error("没有程序、账户也出了规则")
	}
	in := input()
	in.UserSDDL = ""
	if _, err := Base(in); err == nil {
		t.Error("没有账户条件也出了自放行")
	}
	in = input()
	in.CIDRs = []netip.Prefix{{}}
	if _, err := Base(in); err == nil {
		t.Error("坏网段也出了规则")
	}
}

// Check 拦下三种不对的规则。
func TestCheck(t *testing.T) {
	bad := map[string]Filter{
		"按程序放行不核账户":       {Name: "x", Layer: ConnectV4, Action: PermitHard, Conds: []Cond{{Field: AppID, Path: exe}}},
		"同字段两个条件":         {Name: "x", Layer: ConnectV4, Action: Block, Conds: []Cond{{Field: AppID, Path: exe}, {Field: AppID, Path: wst}, {Field: UserID, SDDL: sddl}}},
		"v6 网段放在 v4 层":    {Name: "x", Layer: ConnectV4, Action: Block, Conds: []Cond{{Field: RemoteAddr, Prefix: netip.MustParsePrefix("fd00::/64")}}},
		"端口超出 16 位":       {Name: "x", Layer: ConnectV4, Action: Block, Conds: []Cond{{Field: RemotePort, Num: 65536}}},
		"协议号超出 8 位":       {Name: "x", Layer: ConnectV4, Action: Block, Conds: []Cond{{Field: Protocol, Num: 256}}},
		"本地端口和 ICMP 类型同栏": {Name: "x", Layer: ConnectV6, Action: Permit, Conds: []Cond{{Field: LocalPort, Num: 546}, {Field: IcmpType, Num: 135}}},
	}
	for why, f := range bad {
		if Check([]Filter{f}) == nil {
			t.Errorf("%s：Check 没拦", why)
		}
	}
	// 同一层两条同名（核对按层、权重、名字比，重名就分不出少了哪条）；不同层同名可以
	dup := Filter{Name: "x", Layer: ConnectV4, Action: Block}
	if Check([]Filter{dup, dup}) == nil {
		t.Error("同一层两条同名：Check 没拦")
	}
	other := dup
	other.Layer = ConnectV6
	if err := Check([]Filter{dup, other}); err != nil {
		t.Errorf("不同层同名不该拦：%v", err)
	}
	ok := Filter{Name: "x", Layer: ConnectV4, Action: Block, Conds: []Cond{{Field: AppID, Path: exe}}}
	if err := Check([]Filter{ok}); err != nil {
		t.Errorf("按程序拦不用核账户：%v", err)
	}
}

// Z9b（主线 11-19）：G2「隧道地址不从别的网卡出去」。awg0 开着弱主机发送时，绑隧道地址的套接字发往公网，包从物理网卡出去、
// 源地址是隧道地址；ALE 的网卡类型看的是源地址那张（awg0），只有转发层看得到真正出去的那张。每个网段：出口是我们的 Wintun
// （awg0、awg1）的放（15）、目的在局域网的放（13，下面的机器的回包）、其余拦（12）；拦的要压过 K 组转发层的放行（11、10）。
func TestBaseG2(t *testing.T) {
	in := input("10.20.0.0/24", "fd00:20::/64")
	in.TunnelLUIDs = []uint64{0x35000000300000, 0x35000000400000}
	fs, err := Base(in)
	if err != nil {
		t.Fatal(err)
	}
	type key struct {
		l Layer
		a Action
		w uint8
	}
	n := map[key]int{}
	for _, f := range fs {
		if !strings.Contains(f.Name, "G2") {
			continue
		}
		var src Cond
		for _, c := range f.Conds {
			if c.Field == SourceAddr {
				src = c
			}
		}
		if f.Layer != ForwardV4 && f.Layer != ForwardV6 || !f.Persistent || src.Match != Equal || src.Prefix.Addr().Is6() != f.Layer.V6() {
			t.Errorf("G2 要在转发层、persistent、按源网段：%+v", f)
		}
		if f.Action == PermitHard {
			t.Errorf("G2 不该硬放行：%+v", f)
		}
		n[key{f.Layer, f.Action, f.Weight}]++
	}
	want := map[key]int{
		{ForwardV4, Permit, WeightG2FwdTunnel}: 2, {ForwardV4, Permit, WeightG2FwdLAN}: len(LAN4), {ForwardV4, Block, WeightG2Fwd}: 1,
		{ForwardV6, Permit, WeightG2FwdTunnel}: 2, {ForwardV6, Permit, WeightG2FwdLAN}: len(LAN6), {ForwardV6, Block, WeightG2Fwd}: 1,
	}
	if fmt.Sprint(n) != fmt.Sprint(want) {
		t.Fatalf("G2 的条数：得 %v，要 %v", n, want)
	}
	// 先后：放行（15）> G1 按目的拦（14）> 局域网回包（13）> G2 拦（12）> K 组转发层的放行（11、10，在 killswitch 里核）
	if !(WeightG2FwdTunnel > WeightG1Fwd && WeightG1Fwd > WeightG2FwdLAN && WeightG2FwdLAN > WeightG2Fwd) {
		t.Error("转发层的先后不对")
	}
	// 没有 LUID（装的时候、网卡还没起）：只有局域网回包和拦，从哪张网卡出去都拦
	in.TunnelLUIDs = nil
	fs, _ = Base(in)
	for _, f := range fs {
		if strings.Contains(f.Name, "G2") && f.Weight == WeightG2FwdTunnel {
			t.Errorf("没有 LUID 还放行：%+v", f)
		}
	}
}

// 审查 L3：核对连条件一起比。同层、同权重、同名，条件变了指纹就变；说明里取回的指纹和加的时候一样。
func TestFilterKeyCoversConditions(t *testing.T) {
	a := Filter{Name: "MoonSage x", Layer: ConnectV4, Weight: 10, Action: Permit,
		Conds: []Cond{{Field: RemoteAddr, Match: Equal, Prefix: netip.MustParsePrefix("10.0.0.0/8")}}}
	b := a
	b.Conds = []Cond{{Field: RemoteAddr, Match: Equal, Prefix: netip.MustParsePrefix("0.0.0.0/0")}}
	c := a
	c.Action = PermitHard
	if a.Key() == b.Key() || a.Key() == c.Key() {
		t.Fatal("条件、动作变了 Key 没变")
	}
	if FingerprintOfDesc(a.Desc()) != a.Fingerprint() || FingerprintOfDesc("别人的说明") != "" {
		t.Fatal("说明里的指纹取不回")
	}
}

// 主线 11-19：转发层按网卡判的放行（G1 转发到我们网卡、G2 隧道地址从我们网卡出去）认「我们的一组 Wintun」；awg1 去掉以后
// 它的 LUID 不在任何规则里，拦的那几条一条不少；0、重复的不算。
func TestBaseTunnelSet(t *testing.T) {
	const awg0, awg1 = 0x35000000300000, 0x35000000400000
	in := input("10.20.0.0/24", "fd00:20::/64")
	in.TunnelLUIDs = []uint64{awg0, awg1, 0, awg1}
	both, err := Base(in)
	if err != nil {
		t.Fatal(err)
	}
	permits := func(fs []Filter, luid uint64) int {
		n := 0
		for _, f := range fs {
			for _, c := range f.Conds {
				if c.Field == ForwardIface && c.Num == luid {
					if f.Action != Permit {
						t.Errorf("按 LUID 的只该是放行：%+v", f)
					}
					n++
				}
			}
		}
		return n
	}
	// 每张网卡、每个网段：G1 一条、G2 一条
	if permits(both, awg0) != 4 || permits(both, awg1) != 4 {
		t.Fatalf("两张网卡各该有 4 条放行：awg0 %d、awg1 %d", permits(both, awg0), permits(both, awg1))
	}
	in.TunnelLUIDs = []uint64{awg0}
	one, _ := Base(in)
	if permits(one, awg1) != 0 || permits(one, awg0) != 4 {
		t.Fatalf("awg1 去掉以后还在放行里：%d", permits(one, awg1))
	}
	blocks := func(fs []Filter) int {
		n := 0
		for _, f := range fs {
			if f.Action == Block {
				n++
			}
		}
		return n
	}
	if blocks(one) != blocks(both) {
		t.Fatal("去掉 awg1 不该动拦的那几条")
	}
}

// 审查第二轮中 1：换规则按 Key 只删变了的、只加新的（仍是一个事务），没变的不动，不让已有连接因为白白重写而重新授权。
func TestPlanReplace(t *testing.T) {
	inst := func(fs []Filter, persistent bool, id0 uint64) []Installed {
		var out []Installed
		for i, f := range fs {
			out = append(out, Installed{ID: id0 + uint64(i), Persistent: persistent, Name: f.Name, Layer: f.Layer, Weight: f.Weight, Desc: f.Desc()})
		}
		return out
	}
	in := input("10.20.0.0/24")
	in.TunnelLUIDs = []uint64{0x35000000300000}
	one, _ := Base(in)
	in.TunnelLUIDs = []uint64{0x35000000300000, 0x35000000400000}
	two, _ := Base(in)
	got := inst(one, true, 100)
	if del, add := PlanReplace(got, true, one); len(del) != 0 || len(add) != 0 {
		t.Fatalf("一样的不该动：删 %v 加 %d 条", del, len(add))
	}
	// 加 awg1：只加转发层那几条，ALE 层一条不碰
	del, add := PlanReplace(got, true, two)
	if len(del) != 0 || len(add) != len(two)-len(one) {
		t.Fatalf("加 awg1：删 %v、加 %d 条（要加 %d）", del, len(add), len(two)-len(one))
	}
	for _, f := range add {
		if f.Layer != ForwardV4 && f.Layer != ForwardV6 {
			t.Errorf("加 awg1 动了 %s 层：%s", f.Layer, f.Name)
		}
	}
	// 去掉 awg1：只删它那几条
	del, add = PlanReplace(inst(two, true, 200), true, one)
	if len(add) != 0 || len(del) != len(two)-len(one) {
		t.Fatalf("去 awg1：删 %d 条、加 %d 条", len(del), len(add))
	}
	// 内容变了（同名、同层、同权重，只有条件的值不同，Key 里只有指纹变了）：删旧加新；多装了一条同 Key 的只留一条；
	// 另一种寿命的不碰（审查第三轮低 3：原来改的是权重，权重本来就在 Key 里，钉不住「比指纹」那一半）
	changed := append([]Filter(nil), one...)
	ci := -1
	for i, f := range changed {
		for j, c := range f.Conds {
			if ci < 0 && c.Prefix.IsValid() && c.Prefix.Addr().Is4() {
				changed[i].Conds = append([]Cond(nil), f.Conds...)
				changed[i].Conds[j].Prefix = netip.MustParsePrefix("10.21.0.0/24")
				ci = i
			}
		}
	}
	if ci < 0 || changed[ci].Name != one[ci].Name || changed[ci].Weight != one[ci].Weight || changed[ci].Layer != one[ci].Layer {
		t.Fatal("没找到带 IPv4 网段的那条")
	}
	dup := append(inst(one, true, 300), inst(one[ci:ci+1], true, 900)...)
	other := inst(one, false, 500)
	del, add = PlanReplace(append(append(dup, other...), Installed{ID: 999, Persistent: true, Name: "MoonSage 旧的"}), true, changed)
	want := map[uint64]bool{300 + uint64(ci): true, 900: true, 999: true}
	if len(del) != len(want) || len(add) != 1 {
		t.Fatalf("删 %v、加 %d 条", del, len(add))
	}
	for _, id := range del {
		if !want[id] {
			t.Errorf("不该删 %d", id)
		}
	}
	// 没变的那条装了两份：只删多出来的一份，什么都不加
	del, add = PlanReplace(append(inst(one, true, 600), inst(one[1:2], true, 950)...), true, one)
	if len(del) != 1 || len(add) != 0 || (del[0] != 601 && del[0] != 950) {
		t.Fatalf("重复的一份：删 %v、加 %d 条", del, len(add))
	}
}

// 审查第三轮低 2：加规则时解出来的 AppID 进指纹。卷号变了（系统给的设备路径变了）时 Key 跟着变，按 Key 换会重写那条；
// 没解（金样本、z9lab expect）时说法和以前一样。
func TestFingerprintResolvedAppID(t *testing.T) {
	fs, err := Base(input("10.20.0.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	var s1 Filter
	ai := -1
	for _, f := range fs {
		for j, c := range f.Conds {
			if c.Field == AppID && ai < 0 {
				s1, ai = f, j
			}
		}
	}
	if ai < 0 {
		t.Fatal("没有带 AppID 的规则")
	}
	with := func(b []byte) Filter {
		f := s1
		f.Conds = append([]Cond(nil), s1.Conds...)
		f.Conds[ai].appID = b
		return f
	}
	plain, vol1, vol2 := s1.Fingerprint(), with([]byte("\\device\\harddiskvolume3\\x")).Fingerprint(), with([]byte("\\device\\harddiskvolume4\\x")).Fingerprint()
	if plain == vol1 || vol1 == vol2 || plain == vol2 {
		t.Fatalf("解出来的 AppID 要进指纹：%s %s %s", plain, vol1, vol2)
	}
	if with(nil).Fingerprint() != plain || Dump([]Filter{with(nil)}) != Dump([]Filter{s1}) {
		t.Error("没解时说法要和以前一样")
	}
	old := with([]byte("\\device\\harddiskvolume3\\x"))
	got := []Installed{{ID: 7, Persistent: true, Name: old.Name, Layer: old.Layer, Weight: old.Weight, Desc: old.Desc()}}
	if del, add := PlanReplace(got, true, []Filter{with([]byte("\\device\\harddiskvolume4\\x"))}); len(del) != 1 || len(add) != 1 {
		t.Fatalf("卷号变了要删旧加新：删 %v、加 %d 条", del, len(add))
	}
	if del, add := PlanReplace(got, true, []Filter{old}); len(del) != 0 || len(add) != 0 {
		t.Fatalf("解出来一样的不该动：删 %v、加 %d 条", del, len(add))
	}
}
