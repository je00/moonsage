package killswitch

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
)

// 102 A1：Linux 断网保护的 nft 规则（方案 E8 那张表）。testdata/nft_full.nft 是手写的金样本，同一份（HASH 换成 64 个 0）在 Lima 7.0.0-38 的 nft 1.0.9 上
// 三个 cgroup 都在时用 nft -c 过了；同一个生成器出的整张表在那里真加载过（docs/client/实测/z102/、结果.md「102」）。

var testDoH = []string{"https://1.1.1.1/dns-query", "https://8.8.8.8:8443/resolve"}

var nftIn = Input{
	Core:        true,
	Cgroups:     []Cgroup{{Path: "system.slice/moonsage-service.service", ID: 6129}, {Path: "system.slice/clash-verge-service.service", ID: 7001}},
	Self:        &Cgroup{Path: "system.slice/moonsage.service", ID: 5000},
	AWG:         []string{"10.20.0.0/24"},
	Direct:      true,
	DirectAddrs: [2][]string{{"192.0.2.7", "2001:db8::7"}, {"198.51.100.9"}},
	Allow: []Allow{{Port: 443, Proto: "tcp", Addrs: []string{"203.0.113.5"}},
		{Port: 51820, Proto: "udp", Manual: true}},
	Extra: []string{"Mihomo", "moonsage-p2p"},
	DoH:   testDoH,
}

func TestNFTFullGolden(t *testing.T) {
	want, err := os.ReadFile("testdata/nft_full.nft")
	if err != nil {
		t.Fatal(err)
	}
	body := NFTRender(nftIn)
	sum := sha256.Sum256([]byte(body))
	w := strings.Replace(string(want), "HASH", hex.EncodeToString(sum[:]), 1)
	if got := NFTScript(nftIn); got != w {
		t.Fatalf("和金样本不一样：\n%s", got)
	}
}

// 事务的头两行：先建（不在也不错）、再删，再整张加（一个 nft -f、一个事务，审查一轮阻断 1）。
func TestNFTTransactionHead(t *testing.T) {
	s := NFTScript(nftIn)
	if !strings.HasPrefix(s, "table inet moonsage {}\ndelete table inet moonsage\ntable inet moonsage {\n") {
		t.Fatalf("头两行：\n%s", s[:80])
	}
}

// 比对用的文本（Render）：不含集合元素、不含 comment；集合里的地址换了文本不变（候选变了只换集合，不重载整张表）。
// 文本里写进 cgroup 的 id：服务一重启 id 就换，文本跟着变，0.5 秒那轮就重载。
func TestNFTRenderExcludesElements(t *testing.T) {
	a := nftIn
	a.DirectAddrs = [2][]string{{"192.0.2.99"}, nil}
	if NFTRender(a) != NFTRender(nftIn) {
		t.Fatal("打洞集合的元素不该进比对的文本")
	}
	if strings.Contains(NFTRender(nftIn), "192.0.2.7") || strings.Contains(NFTRender(nftIn), "comment \"moonsage sha256") {
		t.Fatal("文本里有集合元素或 hash")
	}
	b := nftIn
	b.Cgroups = []Cgroup{{Path: "system.slice/moonsage-service.service", ID: 6171}, nftIn.Cgroups[1]}
	if NFTRender(b) == NFTRender(nftIn) {
		t.Fatal("cgroup id 换了文本要变")
	}
	c := nftIn
	c.Self = &Cgroup{Path: "system.slice/moonsage.service", ID: 5001}
	if NFTRender(c) == NFTRender(nftIn) {
		t.Fatal("自己的 cgroup id 换了文本要变")
	}
	d := nftIn
	d.Allow = []Allow{{Port: 443, Proto: "tcp", Addrs: []string{"203.0.113.6"}}, nftIn.Allow[1]}
	if NFTRender(d) == NFTRender(nftIn) {
		t.Fatal("例外的地址换了文本要变（例外的集合元素进文本，同 pf 的 <allow_N>）")
	}
}

// level 一律等于路径段数（X10：写错照样加得上、一个包都不认）。
func TestNFTLevelIsDepth(t *testing.T) {
	in := nftIn
	in.Cgroups = []Cgroup{{Path: "system.slice/a.service", ID: 1}}
	in.Self = &Cgroup{Path: "system.slice/moonsage.service", ID: 2}
	re := regexp.MustCompile(`socket cgroupv2 level (\d+) "([^"]+)"`)
	for _, m := range re.FindAllStringSubmatch(NFTRender(in), -1) {
		if want := len(strings.Split(m[2], "/")); m[1] != itoa(want) {
			t.Errorf("%s 的 level 是 %s，段数是 %d", m[2], m[1], want)
		}
	}
}

// 第 5 条（DoH）只跟着第 4 条出；自己不在 system.slice/*.service 下（Self 为空）时第 5、9 条都不出。
func TestNFTDoHAndPunchNeedSelf(t *testing.T) {
	in := nftIn
	in.Cgroups, in.Core = nil, false
	if s := NFTRender(in); strings.Contains(s, "1.1.1.1") || !strings.Contains(s, "@direct4") {
		t.Fatalf("内核不在：不出 DoH，打洞照出：\n%s", s)
	}
	in = nftIn
	in.Self = nil
	s := NFTRender(in)
	if strings.Contains(s, "1.1.1.1") || strings.Contains(s, "udp sport 41000-41999") {
		t.Fatalf("自己不在 system.slice 下：不出第 5、9 条：\n%s", s)
	}
	if !strings.Contains(s, "set direct4") {
		t.Fatal("集合照样声明（SetTable 要往里换）")
	}
	// 第 9 条一律带自己的 cgroup（临时端口段盖住打洞那一段，X8）
	for _, l := range strings.Split(NFTRender(nftIn), "\n") {
		if strings.Contains(l, "41000-41999") && !strings.Contains(l, `socket cgroupv2 level 2 "system.slice/moonsage.service"`) {
			t.Errorf("打洞那条没核自己的 cgroup：%s", l)
		}
	}
}

// 先后（同 macOS 的 K1、K2）：回环、隧道 → 内网网段拦 → 内核 → DoH → DHCP、邻居发现 → 53 拦 → 局域网 → 打洞 → 例外 → 其余拦。
func TestNFTOrder(t *testing.T) {
	s := NFTRender(nftIn)
	out := s[strings.Index(s, "chain out"):strings.Index(s, "chain forward")]
	order := []string{`oif "lo" accept`, `meta oifkind "tun" accept`, `oifname "moonsage" accept`, "ip daddr @awg reject",
		`"system.slice/moonsage-service.service" accept`, "1.1.1.1", "udp sport 68", "nd-neighbor-solicit", "th dport 53 reject",
		"ip daddr { 10.0.0.0/8", "ip6 daddr { fe80::/10", "@direct4", "@direct_wan", "@allow4_0", "@allow6_1", "\t\treject\n\t}"}
	at := 0
	for _, o := range order {
		i := strings.Index(out[at:], o)
		if i < 0 {
			t.Fatalf("%q 不在 %q 之后：\n%s", o, out[:at], out)
		}
		at += i + len(o)
	}
}

// forward 链：不带按 cgroup 认的 4、5、9，不带邻居发现；例外照 output（只按地址）；以「其余拦」收尾。
func TestNFTForward(t *testing.T) {
	s := NFTRender(nftIn)
	fw := s[strings.Index(s, "chain forward"):]
	for _, bad := range []string{"cgroupv2", "nd-neighbor", "@direct", "1.1.1.1"} {
		if strings.Contains(fw, bad) {
			t.Errorf("forward 里有 %q：\n%s", bad, fw)
		}
	}
	for _, need := range []string{"hook forward", "@allow4_0 tcp dport 443 accept", "ip daddr @awg reject", "\t\treject\n\t}"} {
		if !strings.Contains(fw, need) {
			t.Errorf("forward 里没有 %q", need)
		}
	}
}

// 邻居发现那条（审查二轮中 4）：只放 135、136，跳数 255，只从以太网类网卡出。
func TestNFTNeighborRule(t *testing.T) {
	want := "meta oiftype ether icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept"
	if strings.Count(NFTRender(nftIn), want) != 1 {
		t.Fatal("邻居发现那条不对")
	}
}

// 集合分地址族：例外各一对 v4、v6；IPv6 的地址进 v6 那张；打洞的公网那张只收 IPv4；重复的只留一个（nft 一次加两个一样的会报错）。
func TestNFTSetsByFamily(t *testing.T) {
	in := nftIn
	in.Allow = []Allow{{Port: 443, Proto: "tcp", Addrs: []string{"203.0.113.5", "2001:db8::5", "203.0.113.5"}}}
	in.DirectAddrs = [2][]string{{"192.0.2.7", "192.0.2.7", "2001:db8::7"}, {"198.51.100.9", "2001:db8::9"}}
	s := NFTScript(in)
	for _, need := range []string{"set allow4_0 {\n\t\ttype ipv4_addr\n\t\telements = { 203.0.113.5 }\n\t}",
		"set allow6_0 {\n\t\ttype ipv6_addr\n\t\telements = { 2001:db8::5 }\n\t}",
		"set direct4 {\n\t\ttype ipv4_addr\n\t\telements = { 192.0.2.7 }\n\t}",
		"set direct_wan {\n\t\ttype ipv4_addr\n\t\telements = { 198.51.100.9 }\n\t}"} {
		if !strings.Contains(s, need) {
			t.Errorf("没有：\n%s\n全文：\n%s", need, s)
		}
	}
}

// 表的 comment 是比对文本的 sha256（Present 拿它和上次加成的那份比，审查二轮中 3）。
func TestNFTCommentHash(t *testing.T) {
	sum := sha256.Sum256([]byte(NFTRender(nftIn)))
	if NFTHash(nftIn) != hex.EncodeToString(sum[:]) || !strings.Contains(NFTScript(nftIn), `comment "moonsage sha256:`+NFTHash(nftIn)+`"`) {
		t.Fatal("comment 不是比对文本的 sha256")
	}
}

// 兜底两档按平台出（审查二轮低 1）：Linux 第一档去掉按 cgroup 认的 4、5、9，例外留着；第二档连例外也去掉。Windows 的不变。
func TestNFTTiers(t *testing.T) {
	t1 := LinuxPlatform.Tier(nftIn, 1)
	s1 := NFTRender(t1)
	if strings.Contains(s1, "cgroupv2") || !strings.Contains(s1, "@allow4_0 tcp dport 443 accept") || t1.Core {
		t.Fatalf("第一档：\n%s", s1)
	}
	s2 := NFTRender(LinuxPlatform.Tier(nftIn, 2))
	if strings.Contains(s2, "cgroupv2") || strings.Contains(s2, "@allow") {
		t.Fatalf("第二档：\n%s", s2)
	}
	for _, need := range []string{`oif "lo" accept`, `meta oifkind "tun" accept`, "ip daddr @awg reject", "nd-neighbor-solicit", "th dport 53 reject", "ip6 daddr { fe80::/10"} {
		if !strings.Contains(s2, need) {
			t.Errorf("第二档少了 %q", need)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(s2[:strings.Index(s2, "chain forward")]), "reject\n\t}") {
		t.Errorf("第二档不以其余拦收尾：\n%s", s2)
	}
	// Windows：第一档去掉内核程序和例外，第二档再去掉 K2（keeper_trace 的金样本另外钉着）
	w := tierInput(Input{CoreApps: []string{"x"}, Allow: []Allow{{Port: 1}}}, 1)
	if w.CoreApps != nil || w.Allow != nil || w.NoVirtual {
		t.Fatalf("Windows 第一档变了：%+v", w)
	}
}

// 没有内网网段（档案还没有）时不出第 3 条；没有打洞时不声明集合、不出第 9 条。
func TestNFTOptionalParts(t *testing.T) {
	in := nftIn
	in.AWG, in.Direct = nil, false
	s := NFTRender(in)
	if strings.Contains(s, "@awg") || strings.Contains(s, "set awg") || strings.Contains(s, "direct") {
		t.Fatalf("\n%s", s)
	}
}

// 审查一轮低 8：内网段重叠时 nft 报 conflicting intervals、三档全加不上。Go 里先并掉（去重、去掉被盖住的），集合带 auto-merge；
// 第二档照旧带第 3 条。
func TestNFTMergeAWG(t *testing.T) {
	got := mergeCIDRs([]string{"10.20.1.0/24", "10.20.0.0/16", "10.20.0.0/16", "192.168.7.0/24", "10.20.1.9/24", "坏的", "172.16.0.0/12"})
	if strings.Join(got, ",") != "10.20.0.0/16,192.168.7.0/24,172.16.0.0/12" {
		t.Fatalf("%v", got)
	}
	in := nftIn
	in.AWG = []string{"10.20.1.0/24", "10.20.0.0/16"}
	s := NFTRender(LinuxPlatform.Tier(in, 2))
	if !strings.Contains(s, "flags interval\n\t\tauto-merge\n\t\telements = { 10.20.0.0/16 }") || !strings.Contains(s, "ip daddr @awg reject") {
		t.Fatalf("\n%s", s)
	}
}
