package daemon

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// LogLine 是一行日志。
type LogLine struct {
	Seq  uint64    `json:"seq"`
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

// Logger 是中文日志，一行一件事（同 v9：「2026-11-16 15:20:01 切到 TCP（…）」）：
// 打到标准输出（systemd、docker 收走），留最近 2000 行给 moonsage logs，再写一份文件（1 MB 轮换一次）。
type Logger struct {
	mu    sync.Mutex
	out   io.Writer
	path  string
	f     *os.File
	size  int64
	ring  []LogLine
	seq   uint64
	limit int64
	now   func() time.Time
}

// NewLogger：path 为空就不写文件。
func NewLogger(out io.Writer, path string) *Logger {
	l := &Logger{out: out, path: path, limit: 1 << 20, now: time.Now}
	if path != "" {
		l.open()
	}
	return l
}

func (l *Logger) open() {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	l.f = f
	if fi, err := f.Stat(); err == nil {
		l.size = fi.Size()
	}
}

// Log 记一行。
func (l *Logger) Log(text string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	l.seq++
	l.ring = append(l.ring, LogLine{Seq: l.seq, Time: t, Text: text})
	if len(l.ring) > 2000 {
		l.ring = append([]LogLine(nil), l.ring[len(l.ring)-2000:]...)
	}
	line := t.Format("2006-01-02 15:04:05") + " " + text + "\n"
	if l.out != nil {
		io.WriteString(l.out, line)
	}
	if l.f != nil {
		if l.size+int64(len(line)) > l.limit {
			l.f.Close()
			os.Rename(l.path, l.path+".1")
			l.f, l.size = nil, 0
			l.open()
		}
		if l.f != nil {
			n, _ := io.WriteString(l.f, line)
			l.size += int64(n)
		}
	}
}

// Logf 记一行（格式化）。
func (l *Logger) Logf(format string, a ...any) { l.Log(fmt.Sprintf(format, a...)) }

// After 是 seq 之后的日志，最多 n 行（取最后的 n 行）。
func (l *Logger) After(seq uint64, n int) []LogLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []LogLine
	for _, x := range l.ring {
		if x.Seq > seq {
			out = append(out, x)
		}
	}
	if n > 0 && len(out) > n {
		out = out[len(out)-n:]
	}
	return append([]LogLine(nil), out...)
}

// Close 关文件。
func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		l.f.Close()
		l.f = nil
	}
}
