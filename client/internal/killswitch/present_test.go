package killswitch

import (
	"testing"

	"moonsage/client/internal/wfp"
)

// 审查 L3：真机的核对比内容。加载着时少一条、多一条、指纹不同都不对；persistent 的不算；撤了以后看还有没有静态的。
func TestPresentStatic(t *testing.T) {
	fs, err := WFPRules(winIn())
	if err != nil {
		t.Fatal(err)
	}
	inst := func(fs []wfp.Filter) []wfp.Installed {
		var out []wfp.Installed
		for _, f := range fs {
			out = append(out, wfp.Installed{Name: f.Name, Layer: f.Layer, Weight: f.Weight, Persistent: f.Persistent, Desc: f.Desc()})
		}
		return out
	}
	want := keys(fs)
	got := inst(fs)
	if !presentStatic(got, want) {
		t.Fatal("一样的该认")
	}
	if presentStatic(got[1:], want) {
		t.Error("少一条该不认")
	}
	extra := append(inst(fs), wfp.Installed{Name: "MoonSage 别的", Layer: wfp.ConnectV4, Desc: "x"})
	if presentStatic(extra, want) {
		t.Error("多一条静态的该不认")
	}
	changed := inst(fs)
	changed[0].Desc = wfp.DescPrefix + " 000000000000"
	if presentStatic(changed, want) {
		t.Error("指纹不同（条件变了）该不认")
	}
	withG := append(inst(fs), wfp.Installed{Name: "MoonSage G1 x", Layer: wfp.ConnectV4, Persistent: true})
	if !presentStatic(withG, want) {
		t.Error("persistent 的不该算进来")
	}
	if presentStatic(withG[len(withG)-1:], nil) || !presentStatic(got, nil) {
		t.Error("撤了以后：没有静态的是 false、还有是 true")
	}
}
