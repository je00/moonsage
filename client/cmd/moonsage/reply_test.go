package main

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

// Z9c C5：App 用 UAC 起 moonsage.exe 时在最前面带 --reply <号>：照常印，印的话另存一份交给 save；uninstall 不存（卸完再往
// 数据目录里写就卸不干净）；号不对退 2、什么都不跑。
func TestRunWithReply(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	var saved []byte
	var savedID string
	save := func(i string, b []byte) error { savedID, saved = i, append([]byte(nil), b...); return nil }
	var out, errw bytes.Buffer
	code := runWithReply([]string{"--reply", id, "killswitch", "bogus"}, &out, &errw, save)
	if code == 0 || savedID != id || !strings.Contains(string(saved), errw.String()) || errw.Len() == 0 {
		t.Fatalf("code=%d id=%q saved=%q errw=%q", code, savedID, saved, errw.String())
	}
	saved, savedID = nil, ""
	if code := runWithReply([]string{"--reply", "../x", "status"}, &out, &errw, save); code != 2 || savedID != "" {
		t.Fatalf("号不对：code=%d saved=%q", code, savedID)
	}
	if code := runWithReply([]string{"--reply", id, "uninstall", "--bogus"}, &out, &errw, save); savedID != "" {
		t.Fatalf("uninstall 不该存回话：code=%d", code)
	}
	errw.Reset()
	runWithReply([]string{"--reply", id, "killswitch", "bogus"}, &out, &errw, func(string, []byte) error { return errors.New("磁盘满") })
	if !strings.Contains(errw.String(), "磁盘满") {
		t.Fatalf("存不成要说：%q", errw.String())
	}
	// 不带 --reply：照旧
	saved = nil
	runWithReply([]string{"killswitch", "bogus"}, &out, &errw, save)
	if saved != nil {
		t.Fatal("没带 --reply 不存")
	}
}

// 审查 L1：回话超过 replyMax 只留最后那段（失败原因在最后），短的原样。
func TestReplyTail(t *testing.T) {
	tail := []byte("最后一行：失败原因")
	b := append(bytes.Repeat([]byte("前面的"), replyMax), tail...)
	if got := replyTail(b); len(got) != replyMax || !bytes.HasSuffix(got, tail) {
		t.Fatalf("长 %d，结尾 %q", len(got), got[len(got)-len(tail):])
	}
	if got := replyTail([]byte("短")); string(got) != "短" {
		t.Fatalf("短的要原样：%q", got)
	}
}

// 第二轮审查低 3：enroll 不带 --front、uninstall 不带 --yes，带 --reply 时都退 2、不问话。标准输入换成字符设备（os.DevNull：
// /dev/null、NUL），没有 noStdin 时它会被 isTTY 当成终端去问话（enroll 印「前门域名」，uninstall 印确认、读到空就「没卸」退 1）。
func TestReplyNoPromptForEnrollUninstall(t *testing.T) {
	useTempInstall(t)
	dev, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if !isTTY(dev) {
		t.Skip(os.DevNull + " 在这台系统上不算字符设备，这道题测不出来")
	}
	old := os.Stdin
	os.Stdin = dev
	defer func() { os.Stdin = old }()
	const id = "0123456789abcdef0123456789abcdef"
	for _, args := range [][]string{{"enroll", "--name", "z9c-test", "--no-wait"}, {"uninstall"}} {
		var saved []byte
		var out, errw bytes.Buffer
		code := runWithReply(append([]string{"--reply", id}, args...), &out, &errw,
			func(_ string, b []byte) error { saved = b; return nil })
		all := out.String() + errw.String()
		if code != 2 || strings.Contains(all, "前门域名（") || strings.Contains(all, "输入 yes") {
			t.Errorf("%v：code=%d\n%s", args, code, all)
		}
		if args[0] == "enroll" && !strings.Contains(string(saved), "--front") {
			t.Errorf("enroll 缺 --front 要说清，进回话：%q", saved)
		}
	}
}

// 审查 L10：带 --reply 跑时不读标准输入（App 用隐藏窗口起，没人答话），import 缺 --link-file、--profile 退 2，
// 说明进回话；跑完放回。
func TestReplyDoesNotAsk(t *testing.T) {
	useTempInstall(t)
	const id = "0123456789abcdef0123456789abcdef"
	var saved []byte
	var out, errw bytes.Buffer
	code := runWithReply([]string{"--reply", id, "import", "--from", t.TempDir()}, &out, &errw,
		func(_ string, b []byte) error { saved = b; return nil })
	if code != 2 || !strings.Contains(string(saved), "--link-file") {
		t.Fatalf("code=%d 回话=%q", code, saved)
	}
	if noStdin {
		t.Fatal("跑完要把 noStdin 放回")
	}
}
