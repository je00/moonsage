package awgemb

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/tun"
)

// Z9e（方案 E6 第 4 条，审查 B2）：Net 会查地址（Windows 的 winnet）时，建设备之前先查隧道地址在不在别的网卡上：
// 在就不建网卡、不配 peer、不 Up（不先发出那次同钥匙的握手），回 *AddrBusyError，立读数 IfaceBusy；每次 Up 先清读数，
// 只在这一次 Up 回地址被占时再立。配地址时撞上「已存在」（Configure 回 *AddrBusyError）也立。别的错照旧、读数清掉。

// busyNet 是会查地址的假 Net：busy 是此刻配着这个地址的网卡；confErr 是 Configure 回的错。
type busyNet struct {
	fakeNet
	busy    []string
	asked   []string
	confErr error
}

func (b *busyNet) AddrBusy(addr netip.Addr, skip string) []string {
	b.asked = append(b.asked, addr.String()+" skip "+skip)
	return b.busy
}

func (b *busyNet) Configure(ctx context.Context, iface string, addr netip.Prefix, mtu int, routes []netip.Prefix) error {
	if b.confErr != nil {
		return b.confErr
	}
	return b.fakeNet.Configure(ctx, iface, addr, mtu, routes)
}

func busySetup(t *testing.T) (*Driver, *busyNet, *int) {
	d, _, _, _ := setup(t)
	bn := &busyNet{}
	d.Net = bn
	made := 0
	d.NewTUN = func(name string, mtu int) (tun.Device, error) {
		made++
		return nil, errors.New("测试：不该建网卡")
	}
	return d, bn, &made
}

func TestUpAddrBusyBeforeDevice(t *testing.T) {
	ctx := context.Background()
	d, bn, made := busySetup(t)
	bn.busy = []string{"awgA"}
	err := d.Up(ctx)
	var be *AddrBusyError
	if !errors.As(err, &be) {
		t.Fatalf("地址被占要回 *AddrBusyError：%v", err)
	}
	if *made != 0 {
		t.Fatalf("地址被占时不建网卡（不发握手）：建了 %d 次", *made)
	}
	if want := "10.99.0.2 被网卡 awgA 占着"; d.IfaceBusy() != want || be.Reading() != want {
		t.Fatalf("读数要是 %q：%q / %q", want, d.IfaceBusy(), be.Reading())
	}
	if !strings.Contains(err.Error(), "10.99.0.2") || !strings.Contains(err.Error(), "awgA") {
		t.Errorf("错要说地址和网卡：%v", err)
	}
	if got := strings.Join(bn.asked, "；"); got != "10.99.0.2 skip utun4" {
		t.Errorf("查的是隧道地址、跳过自己那张：%s", got)
	}
	// 先守住内网（G、S 两组照样换）再查
	if got := strings.Join(bn.logs, "；"); got != "guard [10.99.0.0/24]" {
		t.Errorf("忙着也先守住内网：%s", got)
	}
	// 同一句 Up 的路：Pull、Restart（网卡不在时走 Up）也一样
	for _, f := range []func(context.Context) error{d.Pull, d.Restart} {
		if err := f(ctx); !errors.As(err, &be) || *made != 0 {
			t.Fatalf("Pull、Restart 也先查：%v，建了 %d 次", err, *made)
		}
	}
}

func TestUpClearsIfaceBusy(t *testing.T) {
	ctx := context.Background()
	d, bn, made := busySetup(t)
	bn.busy = []string{"awgA", "awgB"}
	d.Up(ctx)
	if d.IfaceBusy() != "10.99.0.2 被网卡 awgA、awgB 占着" {
		t.Fatalf("两张网卡都写上：%q", d.IfaceBusy())
	}
	// 地址空了，Up 却因为别的错失败：读数清掉（不会一直挂着、一直不走梯子）
	bn.busy = nil
	if err := d.Up(ctx); err == nil || *made != 1 {
		t.Fatalf("地址空了就去建网卡：%v，建了 %d 次", err, *made)
	}
	if d.IfaceBusy() != "" {
		t.Fatalf("别的错不立读数：%q", d.IfaceBusy())
	}
}

func TestConfigureAddrBusy(t *testing.T) {
	ctx := context.Background()
	d, _, _, _ := setup(t)
	bn := &busyNet{confErr: fmt.Errorf("配地址 10.99.0.2/24：%w", &AddrBusyError{Addr: netip.MustParseAddr("10.99.0.2"), Ifaces: []string{"awgA"}})}
	d.Net = bn
	err := d.Up(ctx)
	var be *AddrBusyError
	if !errors.As(err, &be) {
		t.Fatalf("配地址撞上已存在也回 *AddrBusyError：%v", err)
	}
	if d.IfaceBusy() != "10.99.0.2 被网卡 awgA 占着" {
		t.Fatalf("读数：%q", d.IfaceBusy())
	}
	if _, rerr := d.Read(ctx); rerr == nil {
		t.Fatal("配不上地址时网卡要拆掉")
	}
	// 再起一次成了：读数清掉
	bn.confErr = nil
	if err := d.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if d.IfaceBusy() != "" {
		t.Fatalf("起成了要清掉读数：%q", d.IfaceBusy())
	}
	// 已经起着再 Up：读数照旧是空的
	if err := d.Up(ctx); err != nil || d.IfaceBusy() != "" {
		t.Fatalf("起着再 Up：%v %q", err, d.IfaceBusy())
	}
}

// 没有占着的网卡名（查完到配之间被抢、又查不到是谁）：说法照样成句。
func TestAddrBusyNoName(t *testing.T) {
	e := &AddrBusyError{Addr: netip.MustParseAddr("10.99.0.2")}
	if e.Reading() != "10.99.0.2 被别的网卡占着" {
		t.Errorf("%q", e.Reading())
	}
}

// Net 不会查地址（macOS 的 macnet）：不查，照旧建。
func TestUpWithoutAddrCheck(t *testing.T) {
	d, _, tuns, _ := setup(t)
	if err := d.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(*tuns) != 1 || d.IfaceBusy() != "" {
		t.Fatalf("照旧建一张、没有读数：%d %q", len(*tuns), d.IfaceBusy())
	}
}
