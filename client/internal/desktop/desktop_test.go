package desktop

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 102 A15：/etc/moonsage/desktop.json（方案 E1）。格式写死；认不得的键忽略；core_cgroups 里形状不对的丢掉、记一行；
// 整份读不懂（坏 JSON、属主不对、组和别人可写、是链接）时当成有这个文件、名单照默认，Problem 给 doctor 报「!」。
// 题里的「root」是跑测试的这个用户（ReadAs 的 uid）。

func write(t *testing.T, body string, mode os.FileMode) string {
	p := filepath.Join(t.TempDir(), "desktop.json")
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, mode)
	return p
}

func TestReadGood(t *testing.T) {
	p := write(t, `{"version": 1, "core_cgroups": ["system.slice/moonsage-service.service"]}`, 0o644)
	got := ReadAs(p, os.Getuid())
	if !got.Present || got.Problem != "" || strings.Join(got.CoreCgroups, ",") != "system.slice/moonsage-service.service" {
		t.Fatalf("%+v", got)
	}
}

func TestReadMissing(t *testing.T) {
	got := ReadAs(filepath.Join(t.TempDir(), "desktop.json"), os.Getuid())
	if got.Present || got.Problem != "" || got.CoreCgroups != nil {
		t.Fatalf("没有这个文件就不是电脑版：%+v", got)
	}
}

// 认不得的键忽略、不报错（不学 moonsaged.json 的 DisallowUnknownFields：以后加字段，旧版照读）。
func TestReadUnknownKeys(t *testing.T) {
	p := write(t, `{"version": 1, "core_cgroups": ["system.slice/a.service"], "later": {"x": 1}}`, 0o644)
	if got := ReadAs(p, os.Getuid()); got.Problem != "" || len(got.CoreCgroups) != 1 {
		t.Fatalf("%+v", got)
	}
}

// 读不懂的四种：当成有、名单照默认（我们的加上 Verge 的）、Problem 不空。
func TestReadBad(t *testing.T) {
	cases := map[string]string{
		"坏 JSON": write(t, `{"version": 1, "core_cgroups": [`, 0o644),
		"组可写":    write(t, `{"version": 1, "core_cgroups": []}`, 0o664),
		"别人可写":   write(t, `{"version": 1, "core_cgroups": []}`, 0o646),
		"版本不认识":  write(t, `{"version": 2, "core_cgroups": []}`, 0o644),
	}
	for name, p := range cases {
		got := ReadAs(p, os.Getuid())
		if !got.Present || got.Problem == "" || strings.Join(got.CoreCgroups, ",") != strings.Join(Defaults, ",") {
			t.Errorf("%s：%+v", name, got)
		}
	}
	// 属主不对：拿一个不是自己的 uid 当 root
	p := write(t, `{"version": 1, "core_cgroups": []}`, 0o644)
	if got := ReadAs(p, os.Getuid()+1); !got.Present || !strings.Contains(got.Problem, "属主") {
		t.Errorf("属主不对：%+v", got)
	}
	// 链接：不跟
	real := write(t, `{"version": 1, "core_cgroups": ["system.slice/a.service"]}`, 0o644)
	link := filepath.Join(t.TempDir(), "desktop.json")
	os.Symlink(real, link)
	if got := ReadAs(link, os.Getuid()); !got.Present || got.Problem == "" {
		t.Errorf("链接：%+v", got)
	}
	if Defaults[0] != "system.slice/moonsage-service.service" || Defaults[1] != "system.slice/clash-verge-service.service" {
		t.Fatalf("默认名单：%v", Defaults)
	}
}

// 形状不对的那项丢掉、记进 Dropped，别的照用。
func TestReadDropsBadShape(t *testing.T) {
	p := write(t, `{"version": 1, "core_cgroups": ["system.slice/moonsage-service.service", "user.slice", "system.slice/../x.service", "system.slice/a b.service", "system.slice/ok@1.service"]}`, 0o644)
	got := ReadAs(p, os.Getuid())
	if got.Problem != "" || strings.Join(got.CoreCgroups, ",") != "system.slice/moonsage-service.service,system.slice/ok@1.service" || len(got.Dropped) != 3 {
		t.Fatalf("%+v", got)
	}
}

func TestServiceCgroup(t *testing.T) {
	for s, ok := range map[string]bool{
		"system.slice/moonsage-service.service": true, "system.slice/clash-verge-service.service": true,
		"system.slice/x.scope": false, "system.slice/a/b.service": false, "/system.slice/a.service": false,
		"system.slice/.service": false, "system.slice/...service": false, "user.slice/a.service": false, "system.slice/a\".service": false,
	} {
		if ServiceCgroup(s) != ok {
			t.Errorf("%q 要 %v", s, ok)
		}
	}
}

// desktop-setup 写的样子（E1 写死的格式），读回来一样；内容没变就不写（比的就是这串字节）。
func TestMarshal(t *testing.T) {
	b := Marshal([]string{"system.slice/moonsage-service.service", "system.slice/clash-verge-service.service"})
	want := "{\n  \"version\": 1,\n  \"core_cgroups\": [\n    \"system.slice/moonsage-service.service\",\n    \"system.slice/clash-verge-service.service\"\n  ]\n}\n"
	if string(b) != want {
		t.Fatalf("%q", b)
	}
	p := write(t, string(b), 0o644)
	if got := ReadAs(p, os.Getuid()); got.Problem != "" || len(got.CoreCgroups) != 2 {
		t.Fatalf("%+v", got)
	}
	if Path != "/etc/moonsage/desktop.json" {
		t.Fatal(Path)
	}
}

// 审查一轮低 2：desktop.json 是 FIFO 时读它的地方不挂住（open 带 O_NONBLOCK、fstat 核普通文件）。
func TestReadFIFODoesNotHang(t *testing.T) {
	p := filepath.Join(t.TempDir(), "desktop.json")
	if err := mkfifo(p); err != nil {
		t.Skip(err)
	}
	done := make(chan Info, 1)
	go func() { done <- ReadAs(p, os.Getuid()) }()
	select {
	case got := <-done:
		if !got.Present || got.Problem == "" {
			t.Fatalf("%+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("读 FIFO 卡住了")
	}
}
