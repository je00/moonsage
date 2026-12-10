package main

import (
	"bytes"
	"fmt"
	"io"
	"sync"

	"moonsage/client/internal/winsec"
)

// replyMax：回话最多存这么多（doctor 这类很长的只留尾巴：失败原因在最后）。
const replyMax = 64 << 10

// noStdin：带 --reply 跑的时候不读标准输入（App 用隐藏窗口起，没人答话）：isTTY(os.Stdin) 当成否，要问话的命令缺参数就退 2（审查 L10）。
var noStdin bool

// runWithReply 认放在最前面的全局参数 --reply <号>（Z9c C5：App 用 UAC 起 moonsage.exe 时带，runas 拿不回输出）：
// 照常印，印的话另存一份，跑完交给 save（Windows 上写进数据目录下的 replies\<号>.txt，只给提权的那个用户读）。
// uninstall 不存：卸完再往数据目录里写就卸不干净，App 只看退出码。
func runWithReply(args []string, out, errw io.Writer, save func(id string, b []byte) error) int {
	if len(args) < 2 || args[0] != "--reply" {
		return run(args, out, errw)
	}
	id, rest := args[1], args[2:]
	if !winsec.ValidReplyID(id) {
		fmt.Fprintln(errw, "moonsage：--reply 要 32 个小写十六进制字符")
		return 2
	}
	noStdin = true
	defer func() { noStdin = false }()
	var buf lockedBuf
	code := run(rest, io.MultiWriter(out, &buf), io.MultiWriter(errw, &buf))
	if len(rest) > 0 && rest[0] == "uninstall" {
		return code
	}
	if err := save(id, replyTail(buf.Bytes())); err != nil {
		fmt.Fprintln(errw, "moonsage：存不了回话（App 看不到上面这些）："+err.Error())
	}
	return code
}

// replyTail：超过 replyMax 只留最后那段（失败原因在最后）。
func replyTail(b []byte) []byte {
	if len(b) > replyMax {
		return b[len(b)-replyMax:]
	}
	return b
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.b.Bytes()...)
}
