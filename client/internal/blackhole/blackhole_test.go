package blackhole

import (
	"context"
	"strings"
	"testing"
)

func TestCIDRs(t *testing.T) {
	ok, skipped := CIDRs([]string{"10.20.0.0/24", "10.20.0.5/24", "0.0.0.0/0", "8.8.8.0/24", "fd00::/8", "192.168.0.0/16", "172.16.0.0/11", " 10.99.0.0/24 ", "x"})
	if strings.Join(ok, ",") != "10.20.0.0/24,10.99.0.0/24,192.168.0.0/16" {
		t.Errorf("ok %v", ok)
	}
	if strings.Join(skipped, ",") != "0.0.0.0/0,8.8.8.0/24,fd00::/8,172.16.0.0/11,x" {
		t.Errorf("skipped %v", skipped)
	}
}

type fakeIP struct {
	routes map[string]bool // 带记号的
	other  string          // 别人的黑洞路由（不带记号）
	cmds   []string
}

func (f *fakeIP) run(_ context.Context, name string, args ...string) ([]byte, error) {
	c := strings.Join(args, " ")
	f.cmds = append(f.cmds, c)
	switch {
	case strings.HasPrefix(c, "-4 route show"):
		var b strings.Builder
		b.WriteString(f.other)
		for r := range f.routes {
			b.WriteString("blackhole " + r + " metric 32004 \n")
		}
		return []byte(b.String()), nil
	case strings.HasPrefix(c, "-4 route replace blackhole "):
		f.routes[args[4]] = true
	case strings.HasPrefix(c, "-4 route del blackhole "):
		delete(f.routes, args[4])
	}
	return nil, nil
}

func TestSync(t *testing.T) {
	f := &fakeIP{routes: map[string]bool{"10.30.0.0/24": true}, other: "blackhole 10.40.0.0/24 proto static metric 100\nblackhole 10.50.0.0/24\n"}
	g := &Guard{Run: f.run}
	added, removed, err := g.Sync(context.Background(), []string{"10.20.0.0/24"})
	if err != nil || strings.Join(added, ",") != "10.20.0.0/24" || strings.Join(removed, ",") != "10.30.0.0/24" {
		t.Fatal(added, removed, err)
	}
	// 再来一次：什么都不做
	added, removed, _ = g.Sync(context.Background(), []string{"10.20.0.0/24"})
	if len(added)+len(removed) != 0 {
		t.Fatal(added, removed)
	}
	// 卸载：只删自己的，别人的（不带记号）不碰
	removed, _ = g.Clear(context.Background())
	if strings.Join(removed, ",") != "10.20.0.0/24" {
		t.Fatal(removed)
	}
	for _, c := range f.cmds {
		if strings.Contains(c, "10.40.0.0") || strings.Contains(c, "10.50.0.0") {
			t.Errorf("碰了别人的路由：%s", c)
		}
	}
}
