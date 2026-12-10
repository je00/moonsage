package homelan

import "testing"

// 用例照服务端 tests/test_home_lan.py 的 test_mac_is_padded_lowercased_and_colon_separated：两边认的写法要一致。
func TestNormalizeMAC(t *testing.T) {
	const mac = "00:00:5e:00:53:01"
	for _, raw := range []string{
		"0:0:5e:0:53:1",     // macOS arp 省掉每段开头的 0
		"00-00-5E-00-53-01", // 连字符、大写
		"00005e005301",      // 12 位连写
		" 00:00:5E:00:53:01 ",
		"00:00:5e:00:53:01",
	} {
		if got, err := NormalizeMAC(raw); err != nil || got != mac {
			t.Errorf("%q → %q, %v；应该是 %s", raw, got, err, mac)
		}
	}
	if got, _ := NormalizeMAC("0:0:5e:0:53:2a"); got != "00:00:5e:00:53:2a" {
		t.Errorf("0:0:5e:0:53:2a → %q", got)
	}
	if got, _ := NormalizeMAC("2:0:5e:a:b:c"); got != "02:00:5e:0a:0b:0c" {
		t.Errorf("2:0:5e:a:b:c → %q", got)
	}
	for _, raw := range []string{
		"ff:ff:ff:ff:ff:ff", // 广播
		"01:00:5e:00:00:01", // 组播
		"0:0:0:0:0:0",       // 全零（邻居表里没解析出来）
		"00:00:5e:00:53",    // 少一段
		"00:00-5e:00:53:01", // 混着用
		"000:00:5e:00:53:01",
		"gg:00:5e:00:53:01",
		"",
	} {
		if got, err := NormalizeMAC(raw); err == nil {
			t.Errorf("%q 不该收，得到 %q", raw, got)
		}
	}
}
