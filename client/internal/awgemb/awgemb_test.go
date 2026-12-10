package awgemb

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun"
	"github.com/amnezia-vpn/amneziawg-go/tun/tuntest"

	"moonsage/client/internal/awgconf"
	"moonsage/client/internal/macnet"
)

type keypair struct{ priv, pub []byte }

func newKey(t *testing.T) keypair {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keypair{k.Bytes(), k.PublicKey().Bytes()}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// fakeNet 记下配地址、加路由的调用（不碰本机网络）。
type fakeNet struct {
	mu   sync.Mutex
	logs []string
}

func (f *fakeNet) Configure(_ context.Context, iface string, addr netip.Prefix, mtu int, routes []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logs = append(f.logs, fmt.Sprintf("configure %s %s %d %v", iface, addr, mtu, routes))
	return nil
}

func (f *fakeNet) Guard(_ context.Context, routes []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logs = append(f.logs, fmt.Sprintf("guard %v", routes))
	return nil
}

func (f *fakeNet) Remove(_ context.Context, iface string, routes []netip.Prefix) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logs = append(f.logs, fmt.Sprintf("remove %s %v", iface, routes))
}

// vps 是测试里的「VPS」：一台用内存 TUN 的 amneziawg-go，只认设备那把公钥，听本机回环上的一个随机端口。
type vps struct {
	dev  *device.Device
	tun  *tuntest.ChannelTUN
	key  keypair
	port string
}

func newVPS(t *testing.T, client []byte, psk []byte) *vps {
	v := &vps{tun: tuntest.NewChannelTUN(), key: newKey(t)}
	v.dev = device.NewDevice(v.tun.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=0\nreplace_peers=true\npublic_key=%s\npreshared_key=%s\nallowed_ip=10.99.0.2/32\n",
		hex.EncodeToString(v.key.priv), hex.EncodeToString(client), hex.EncodeToString(psk))
	if err := v.dev.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err := v.dev.Up(); err != nil {
		t.Fatal(err)
	}
	out, _ := v.dev.IpcGet()
	for _, l := range strings.Split(out, "\n") {
		if p, ok := strings.CutPrefix(l, "listen_port="); ok {
			v.port = p
		}
	}
	t.Cleanup(v.dev.Close)
	return v
}

// setup：一台 VPS、一份设备的 AWG 配置（Endpoint 指向 VPS）、一个用内存 TUN 的 Driver。
func setup(t *testing.T) (*Driver, *vps, *[]*tuntest.ChannelTUN, *fakeNet) {
	client, psk := newKey(t), newKey(t).priv
	v := newVPS(t, client.pub, psk)
	conf := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.99.0.2/32
MTU = 1280

[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = 127.0.0.1:%s
AllowedIPs = 10.99.0.0/24
PersistentKeepalive = 25
`, b64(client.priv), b64(v.key.pub), b64(psk), v.port)
	path := filepath.Join(t.TempDir(), "awg.conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	var tuns []*tuntest.ChannelTUN
	fn := &fakeNet{}
	var logs []string
	d := &Driver{Iface: "utun4", Conf: path, Net: fn, Log: func(s string) { logs = append(logs, s) },
		NewTUN: func(string, int) (tun.Device, error) {
			c := tuntest.NewChannelTUN()
			tuns = append(tuns, c)
			return c.TUN(), nil
		}}
	t.Cleanup(func() { d.Down(context.Background()) })
	return d, v, &tuns, fn
}

// 设备往 VPS 发一个 ping，VPS 那头的 TUN 收到就说明握手成了、包过去了。
func pingThrough(t *testing.T, c *tuntest.ChannelTUN, v *vps) {
	t.Helper()
	pkt := tuntest.Ping(netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("10.99.0.2"))
	select {
	case c.Outbound <- pkt:
	case <-time.After(5 * time.Second):
		t.Fatal("设备的 TUN 收不进包")
	}
	// 握手请求被 VPS 丢掉时，设备 5 秒后重发（REKEY_TIMEOUT），所以等 12 秒
	select {
	case <-v.tun.Inbound:
	case <-time.After(12 * time.Second):
		t.Fatal("12 秒内 VPS 没收到包（没握上手）")
	}
}

// settle 隔开连着的两次重配：握手请求里的时间戳精度约 16 毫秒（tai64n 抹掉了低位），
// 十几毫秒内连发两次，VPS 把后一次当成重放丢掉。真机上重拉、重启之间隔着好几秒，碰不到。
func settle() { time.Sleep(50 * time.Millisecond) }

// 独立审查 11-17 阻断：moonsaged 起来第一件事只加黑洞，不建网卡（手动断开时重启也守住内网）。
func TestGuardOnly(t *testing.T) {
	ctx := context.Background()
	d, _, tuns, fn := setup(t)
	if err := d.Guard(ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fn.logs, "；"); got != "guard [10.99.0.0/24]" {
		t.Errorf("只加黑洞：%s", got)
	}
	if len(*tuns) != 0 {
		t.Errorf("不该建网卡：建了 %d 张", len(*tuns))
	}
}

// 配置里的 AWG 混淆参数原样进 UAPI；钥匙换成十六进制；出错不带钥匙
func TestBuild(t *testing.T) {
	k, p, s := newKey(t), newKey(t), newKey(t)
	conf := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.20.0.111/32
Jc = 4
Jmin = 40
Jmax = 70
S1 = 0
S2 = 0
S3 = 12
S4 = 7
H1 = 1-100
H2 = 200-300
H3 = 400-500
H4 = 600-700
I1 = <b 0xc000>

[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = 127.0.0.1:51900
AllowedIPs = 10.20.0.0/24
`, b64(k.priv), b64(p.pub), b64(s.priv))
	c, err := awgconf.Parse([]byte(conf))
	if err != nil {
		t.Fatal(err)
	}
	st, err := build(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"private_key=" + hex.EncodeToString(k.priv), "jc=4\n", "s3=12\n", "s4=7\n", "h1=1-100\n", "i1=<b 0xc000>\n",
		"public_key=" + hex.EncodeToString(p.pub), "endpoint=127.0.0.1:51900\n", "allowed_ip=10.20.0.0/24\n"} {
		if !strings.Contains(st.uapi, want) {
			t.Errorf("UAPI 里少了 %q", want)
		}
	}
	if strings.Contains(st.uapi, "persistent_keepalive") || st.mtu != DefaultMTU || st.addr.String() != "10.20.0.111/32" {
		t.Fatalf("%+v", st)
	}
	// 混淆参数要在 replace_peers 之前（设备级的键）
	if strings.Index(st.uapi, "jc=") > strings.Index(st.uapi, "replace_peers") {
		t.Fatal("jc 写到 peer 那段里了")
	}
	// 真设备认这份正文
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	if err := dev.IpcSet(st.uapi); err != nil {
		t.Fatalf("amneziawg-go 不认：%v", err)
	}
}

func TestParseGetSkipsOwnKey(t *testing.T) {
	out := "private_key=" + strings.Repeat("ab", 32) + "\nlisten_port=51000\npublic_key=" + strings.Repeat("01", 32) +
		"\nendpoint=127.0.0.1:51900\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=5\nrx_bytes=10\ntx_bytes=20\nerrno=0\n"
	r, err := parseGet(out)
	if err != nil {
		t.Fatal(err)
	}
	if r.Endpoint != "127.0.0.1:51900" || r.Rx != 10 || r.Tx != 20 || r.Handshake.Unix() != 1700000000 || strings.Contains(fmt.Sprint(r), "abab") {
		t.Fatalf("%+v", r)
	}
	if _, err := parseGet("private_key=00\nlisten_port=1\n"); err == nil {
		t.Fatal("没有 peer 应当报错")
	}
}

// K8（Z8b 方案 D9）：Guard 只看配置里的 AllowedIPs：钥匙坏了、对端写的是解析不了的名字，黑洞照样加。
func TestGuardOnlyNeedsAllowedIPs(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "moonsage.conf")
	os.WriteFile(conf, []byte("[Interface]\nPrivateKey = 坏的\nAddress = 10.99.0.7/32\n\n[Peer]\nPublicKey = 也坏\n"+
		"Endpoint = nowhere.invalid:51820\nAllowedIPs = 10.99.0.0/24\n"), 0o600)
	fn := &fakeNet{}
	d := &Driver{Iface: "utun4", Conf: conf, Net: fn}
	if err := d.Guard(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(fn.logs, "|") != "guard [10.99.0.0/24]" {
		t.Fatalf("%q", fn.logs)
	}
	os.Remove(conf)
	if err := d.Guard(context.Background()); err == nil {
		t.Fatal("配置读不了要回错")
	}
}

// Z8b 方案 D12：内网那一段被别人的路由占着时，Guard 不算失败、记下说明（status、doctor 报出来），换了说法才记一行。
func TestGuardTakenIsWarning(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "moonsage.conf")
	os.WriteFile(conf, []byte("[Peer]\nAllowedIPs = 10.99.0.0/24\n"), 0o600)
	var logs []string
	d := &Driver{Iface: "utun4", Conf: conf, Net: &takenNet{}, Log: func(s string) { logs = append(logs, s) }}
	for i := 0; i < 2; i++ {
		if err := d.Guard(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(d.GuardWarning(), "utun7") || len(logs) != 1 {
		t.Fatalf("%q %q", d.GuardWarning(), logs)
	}
}

type takenNet struct{ fakeNet }

func (*takenNet) Guard(_ context.Context, routes []netip.Prefix) error {
	return &macnet.Taken{Prefix: routes[0], Iface: "utun7"}
}
