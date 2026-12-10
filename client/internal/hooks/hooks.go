// Package hooks 是钩子目录（设计第四节「钩子」、8.2）：moonsaged 在几件事发生时，按名字顺序跑
// <钩子目录>/<事件>/ 下的可执行文件。例如切到 TCP 时发通知，
// 客户端只管按时调用，不管里面做什么。
//
// 规矩（照 run-parts）：
//   - 文件名只认字母、数字、下划线、减号（.bak、~ 结尾的备份、.dpkg-old 这些都跳过）；
//   - moonsaged 是 root 跑的，所以钩子文件和它所在的目录都得归 root（或 moonsaged 自己的用户）、别人不可写，否则跳过并记一行；
//   - 不拖主循环：事件排进一个队列，后台一个一个跑，每个最多 2 分钟，超时连同它起的子进程一起杀掉；
//     同一个事件还排着没开始时又来一次，只跑一次（用最新的变量）；
//   - 环境变量只有 PATH、LANG 和 MOONSAGE_*，不带档案里的任何秘密；
//   - 每跑一个记一行；只有 on-tick（每分钟一次）跑完没输出时不记。
package hooks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// 事件。
const (
	Up         = "on-up"          // moonsaged 起来后第一次通了
	Down       = "on-down"        // 判出断线
	Recovered  = "on-recovered"   // 断线恢复（MOONSAGE_DOWN_SECONDS 是断了多久）
	PathChange = "on-path-change" // 换了线路（MOONSAGE_PATH、MOONSAGE_WHY）
	Restart    = "on-restart"     // 重拉了网卡或重启了 AWG（MOONSAGE_ACTION 是 pull 或 restart）
	// Tick 是通着的时候每分钟一次（MOONSAGE_PATH）：不是线路事件，给要定期查的本机私事用（Z5：NAS 上 gitea、npm 还在不在听，
	// 每天查一次 npm 的腾讯云插件补丁；按天节流由钩子自己管）。
	Tick = "on-tick"
)

// Events 是所有事件。
var Events = []string{Up, Down, Recovered, PathChange, Restart, Tick}

// DefaultTimeout 是一个钩子最多跑多久。
const DefaultTimeout = 2 * time.Minute

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

type job struct {
	event string
	vars  map[string]string
}

// Runner 跑钩子。Dir 为空时什么都不跑。
type Runner struct {
	Dir     string
	Log     func(string)
	Timeout time.Duration
	Base    map[string]string // 每个钩子都带的固定变量
	Iface   func() string     // 钩子执行时使用的网卡名

	mu      sync.Mutex
	queue   []job
	running bool
	wg      sync.WaitGroup
}

// Fire 排一个事件。马上返回。
func (r *Runner) Fire(event string, vars map[string]string) {
	if r == nil || r.Dir == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.queue {
		if r.queue[i].event == event {
			r.queue[i].vars = vars
			return
		}
	}
	r.wg.Add(1)
	r.queue = append(r.queue, job{event, vars})
	if !r.running {
		r.running = true
		go r.work()
	}
}

// Wait 等排着的都跑完（测试、退出时用）。
func (r *Runner) Wait() { r.wg.Wait() }

func (r *Runner) work() {
	for {
		r.mu.Lock()
		if len(r.queue) == 0 {
			r.running = false
			r.mu.Unlock()
			return
		}
		j := r.queue[0]
		r.queue = r.queue[1:]
		r.mu.Unlock()
		r.runEvent(j)
		r.wg.Done()
	}
}

func (r *Runner) log(s string) {
	if r.Log != nil {
		r.Log(s)
	}
}

// Hook 是一个钩子文件和它能不能跑。
type Hook struct {
	Event, Name, Path string
	Problem           string // 空是能跑；不空是为什么跳过
}

// List 列出一个事件的钩子（按名字顺序）。目录不在返回空。
func List(dir, event string) []Hook {
	d := filepath.Join(dir, event)
	ents, err := os.ReadDir(d)
	if err != nil {
		return nil
	}
	dirProblem := unsafe(dir)
	if dirProblem == "" {
		dirProblem = unsafe(d)
	}
	var out []Hook
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, n := range names {
		if !nameRE.MatchString(n) {
			continue // 备份、隐藏文件：照 run-parts 不跑，也不吭声
		}
		h := Hook{Event: event, Name: n, Path: filepath.Join(d, n), Problem: dirProblem}
		fi, err := os.Lstat(h.Path)
		switch {
		case err != nil:
			h.Problem = err.Error()
		case fi.Mode()&os.ModeSymlink != 0:
			h.Problem = "是链接"
		case !fi.Mode().IsRegular():
			continue
		case fi.Mode().Perm()&0o111 == 0:
			h.Problem = "不可执行"
		case h.Problem == "":
			h.Problem = unsafe(h.Path)
		}
		out = append(out, h)
	}
	return out
}

func (r *Runner) runEvent(j job) {
	for _, h := range List(r.Dir, j.event) {
		if h.Problem != "" {
			r.log(fmt.Sprintf("钩子 %s/%s 没跑：%s", j.event, h.Name, h.Problem))
			continue
		}
		r.runOne(j, h)
	}
}

// tail 留输出的最后一段。
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 4096 {
		t.b = append([]byte(nil), t.b[len(t.b)-4096:]...)
	}
	return len(p), nil
}

func (t *tail) lastLine() string {
	lines := strings.Split(strings.TrimSpace(string(bytes.ToValidUTF8(t.b, nil))), "\n")
	l := strings.TrimSpace(lines[len(lines)-1])
	if r := []rune(l); len(r) > 200 {
		l = string(r[:200]) + "…"
	}
	return l
}

func (r *Runner) runOne(j job, h Hook) {
	to := r.Timeout
	if to <= 0 {
		to = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.Path)
	cmd.Dir = "/"
	path := "/usr/sbin:/usr/bin:/sbin:/bin"
	if runtime.GOOS != "darwin" {
		path = "/usr/local/sbin:/usr/local/bin:" + path
	}
	env := []string{"PATH=" + path, "LANG=C.UTF-8", "MOONSAGE_EVENT=" + j.event}
	keys := make([]string, 0, len(r.Base)+len(j.vars))
	vals := map[string]string{}
	for k, v := range r.Base {
		vals[k] = v
	}
	for k, v := range j.vars {
		vals[k] = v
	}
	if r.Iface != nil {
		vals["MOONSAGE_IFACE"] = r.Iface()
	}
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, k+"="+vals[k])
	}
	cmd.Env = env
	var out tail
	cmd.Stdout, cmd.Stderr = &out, &out
	ownGroup(cmd) // 超时时连它起的子进程一起杀
	cmd.WaitDelay = 5 * time.Second
	start := time.Now()
	err := cmd.Run()
	took := time.Since(start).Seconds()
	last := out.lastLine()
	if last != "" {
		last = "；最后一行：" + last
	}
	var ee *exec.ExitError
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		r.log(fmt.Sprintf("钩子 %s/%s 超时（%g 秒），杀掉了%s", j.event, h.Name, to.Seconds(), last))
	case errors.As(err, &ee):
		r.log(fmt.Sprintf("钩子 %s/%s 失败：退出码 %d，用时 %.1f 秒%s", j.event, h.Name, ee.ExitCode(), took, last))
	case err != nil:
		r.log(fmt.Sprintf("钩子 %s/%s 跑不起来：%v", j.event, h.Name, err))
	case j.event == Tick && last == "":
		// on-tick 每分钟一次：没事可做（没输出、退出码 0）就不记，不然一天几千行
	default:
		r.log(fmt.Sprintf("钩子 %s/%s 跑完，用时 %.1f 秒%s", j.event, h.Name, took, last))
	}
}
