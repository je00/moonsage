package doctor

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/enroll"
)

type countRand byte

func (s *countRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(*s)
		*s++
	}
	return len(p), nil
}

// Z8e 题 12、第一节 15：待登记时 doctor 报状态、设备名、指纹、前门、作废时刻、最近一次问前门的结果；
// 没有档案不算毛病；登记状态里的私钥、预共享密钥、令牌、登记码都不出现。
func TestReportPending(t *testing.T) {
	e := macEnv(t, macRun(false, false))
	p := e.Paths
	os.Remove(p.Conf())
	os.Remove(p.Profile())
	now := e.Now()
	r := countRand(3)
	st, err := enroll.NewState(&r, "new-mac", "www.moonsage.test", "http://10.20.0.1:9080", p.Conf(), now.Add(-2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := enroll.Save(p.EnrollState(), st); err != nil {
		t.Fatal(err)
	}
	e.Status = func() (*ctl.Status, error) {
		return &ctl.Status{Version: "test", Started: now.Add(-3 * time.Minute), Phase: "enroll", Down: true,
			Enroll: st.Status(now.Add(-time.Second), "前门 www.moonsage.test 连不上：i/o timeout")}, nil
	}
	e.Logs = func(int) ([]string, error) {
		return []string{"等批准：设备 new-mac，公钥指纹 " + st.Fingerprint()}, nil
	}
	out := Run(context.Background(), e)
	for _, want := range []string{"待登记", "new-mac", st.Fingerprint(), "www.moonsage.test", "连不上", "作废"} {
		if !strings.Contains(out, want) {
			t.Errorf("没报 %q：\n%s", want, out)
		}
	}
	if strings.Contains(out, "读不了档案") || strings.Contains(out, "✗ 档案") {
		t.Errorf("待登记时把没档案当毛病：\n%s", out)
	}
	for what, s := range map[string]string{"私钥": st.PrivateKey, "预共享密钥": st.PresharedKey, "令牌": st.Token, "登记码": st.Code()} {
		if strings.Contains(out, s) {
			t.Errorf("报告里有%s", what)
		}
	}
}

// 独立审查 11-17 中 1：批准了、档案拼不成这台的配置（failed）：doctor 照实说，不说成「登记码作废」。
func TestReportPendingUnusable(t *testing.T) {
	e := macEnv(t, macRun(false, false))
	p := e.Paths
	os.Remove(p.Conf())
	os.Remove(p.Profile())
	now := e.Now()
	r := countRand(3)
	st, _ := enroll.NewState(&r, "new-mac", "www.moonsage.test", "http://10.20.0.1:9080", p.Conf(), now.Add(-2*time.Minute))
	st.Wipe(enroll.Failed, "档案里的本机地址不在内网网段里；一次性令牌已经用掉，钥匙已删")
	if err := enroll.Save(p.EnrollState(), st); err != nil {
		t.Fatal(err)
	}
	e.Status = func() (*ctl.Status, error) {
		return &ctl.Status{Version: "test", Phase: "enroll", Down: true, Enroll: st.Status(time.Time{}, "")}, nil
	}
	out := Run(context.Background(), e)
	if !strings.Contains(out, "批准了，但这台电脑用不了这份配置：档案里的本机地址不在内网网段里") || strings.Contains(out, "登记码已作废") {
		t.Errorf("没照实说：\n%s", out)
	}
}
