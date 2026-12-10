// Package hostsfile 管 /etc/hosts 里 moonsaged 自己那一段（设计第九节「内网域名」、6.7）：
// 只动两行记号之间的内容，段外的字节一个不改；段为空时整段拿掉，拿掉是加上的严格逆操作，文件回到加之前一字不差。
//
// 一段由几层合成（Keeper）：第 0 层是档案下发的内网域名（出门时的地址，10.20），
// 以后 Z11 在家时再交一层「在家时改解析的名字」，高层盖低层，整段重写。谁都不往文件里追加行。
package hostsfile

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
)

const (
	// Begin、End 是段的记号。Begin 后面可以带「；原文件末尾没有换行」：拿掉这一段时把加段时补的那个换行一起拿掉。
	Begin   = "# BEGIN moonsage（moonsaged 维护这一段，别手改）"
	noEOL   = "；原文件末尾没有换行"
	End     = "# END moonsage"
	maxName = 253
)

var labelRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// ValidName：能写进 hosts 的名字（精确名字；*.x、+.x 这种通配 hosts 表达不了）。
func ValidName(n string) bool {
	if n == "" || len(n) > maxName {
		return false
	}
	for _, l := range strings.Split(n, ".") {
		if !labelRE.MatchString(l) {
			return false
		}
	}
	return true
}

// Entries 把名字到地址的表排成段里的行（按名字排序，一个名字一行）。名字或地址不合法的跳过，返回跳过了哪些。
func Entries(m map[string]string) (lines []string, skipped []string) {
	low := make(map[string]string, len(m)) // 名字不分大小写：统一小写再排
	for n, ip := range m {
		low[strings.ToLower(n)] = ip
	}
	names := make([]string, 0, len(low))
	for n := range low {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		ip := net.ParseIP(low[n])
		if !ValidName(n) || ip == nil {
			skipped = append(skipped, n)
			continue
		}
		lines = append(lines, ip.String()+" "+n)
	}
	return lines, skipped
}

// find 找段：返回段开始、结束（含 End 行和它的换行）的字节位置，没有段时 ok=false。
// 记号不成对、有两段都算坏了，返回错误，不动文件（宁可不写，不毁别人的内容）。
func find(b []byte) (start, end int, flagNoEOL bool, ok bool, err error) {
	start, end = -1, -1
	pos := 0
	for pos < len(b) {
		nl := bytes.IndexByte(b[pos:], '\n')
		lineEnd := len(b)
		next := len(b)
		if nl >= 0 {
			lineEnd = pos + nl
			next = lineEnd + 1
		}
		line := string(b[pos:lineEnd])
		switch {
		case strings.HasPrefix(line, "# BEGIN moonsage"):
			if start >= 0 {
				return 0, 0, false, false, errors.New("hosts 里有两段 moonsage")
			}
			start = pos
			flagNoEOL = strings.HasSuffix(line, noEOL)
		case line == End:
			if start < 0 || end >= 0 {
				return 0, 0, false, false, errors.New("hosts 里 moonsage 段的记号不成对")
			}
			end = next
		}
		pos = next
	}
	if start < 0 && end < 0 {
		return 0, 0, false, false, nil
	}
	if start < 0 || end < 0 {
		return 0, 0, false, false, errors.New("hosts 里 moonsage 段的记号不成对")
	}
	return start, end, flagNoEOL, true, nil
}

// Render 算出新内容：lines 为空就拿掉段；不空就替换段（原来没有段就加在文件末尾）。
func Render(old []byte, lines []string) ([]byte, error) {
	start, end, flag, ok, err := find(old)
	if err != nil {
		return nil, err
	}
	base := append([]byte(nil), old...) // 拿掉段以后的原文
	at := len(old)                      // 段在哪（没有段就加在末尾）
	if ok {
		base = append(append([]byte(nil), old[:start]...), old[end:]...)
		at = start
		if flag && at > 0 && at == len(base) && base[at-1] == '\n' {
			// 段在末尾、加段时补过一个换行：一起拿掉，回到原来末尾没有换行的样子
			base = base[:at-1]
			at--
		}
	}
	if len(lines) == 0 {
		return base, nil
	}
	head := base[:at]
	tail := base[at:]
	var sec bytes.Buffer
	begin := Begin
	if at > 0 && head[at-1] != '\n' {
		// 段只会加在末尾，原文末尾没有换行：补一个，并在记号里记下来
		head = append(append([]byte(nil), head...), '\n')
		begin += noEOL
	}
	sec.WriteString(begin + "\n")
	for _, l := range lines {
		sec.WriteString(l + "\n")
	}
	sec.WriteString(End + "\n")
	out := append(append(append([]byte(nil), head...), sec.Bytes()...), tail...)
	return out, nil
}

// Apply 把 lines 写进 path 的那一段；内容没变就不写。返回写没写。
// 先写同目录的临时文件再改名（权限、属主照原文件）；改名不行（容器里 /etc/hosts 是绑定挂载，EBUSY、EXDEV）就原地覆写。
func Apply(path string, lines []string) (bool, error) {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	old, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && len(lines) == 0 {
			return false, nil
		}
		return false, err
	}
	out, err := Render(old, lines)
	if err != nil {
		return false, err
	}
	if bytes.Equal(out, old) {
		return false, nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	if err := writeReplace(path, out, fi); err != nil {
		var le *os.LinkError
		if errors.As(err, &le) && (errors.Is(le.Err, syscall.EBUSY) || errors.Is(le.Err, syscall.EXDEV)) {
			return true, writeInPlace(path, out)
		}
		return false, err
	}
	return true, nil
}

func writeReplace(path string, b []byte, fi os.FileInfo) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".hosts-moonsage-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(fi.Mode().Perm()); err != nil {
		f.Close()
		return err
	}
	chown(f, fi)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func writeInPlace(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Read 读出段里现在的行（没有段返回空）。
func Read(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	start, end, _, ok, err := find(b)
	if err != nil || !ok {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(string(b[start:end]), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out = append(out, l)
	}
	return out, nil
}

// 层：高层盖低层。
const (
	LayerKillswitch = -1 // Z8b：断网保护直连例外的名字（前门、救援 SSH）→ 例外的地址；最低，同名时档案、在家那两层盖过它
	LayerProfile    = 0  // 档案下发的内网域名（出门时的地址）
	LayerHome       = 1  // Z11：在家时改解析的名字
)

// Keeper 是 moonsaged 手里的那一段：几层名字合成一张表，任何一层变了就整段重写。
// Path 为空时什么都不写（配置里 hosts_file 设成空）。
type Keeper struct {
	Path string
	Log  func(string)
	// Changed 在那一段真改了以后调（macOS 上刷 DNS 缓存，不刷的话改过的名字要等缓存过期才生效）；nil 不调
	Changed func()

	mu     sync.Mutex
	layers map[int]map[string]string
}

// Set 换掉一层（m 为空就是撤掉这一层），然后重写那一段。
func (k *Keeper) Set(layer int, m map[string]string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.layers == nil {
		k.layers = map[int]map[string]string{}
	}
	cp := make(map[string]string, len(m))
	for n, ip := range m {
		cp[strings.ToLower(n)] = ip
	}
	k.layers[layer] = cp
	return k.apply()
}

// Merged 是合成后的表。
func (k *Keeper) Merged() map[string]string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.merged()
}

func (k *Keeper) merged() map[string]string {
	ids := make([]int, 0, len(k.layers))
	for id := range k.layers {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	out := map[string]string{}
	for _, id := range ids {
		for n, ip := range k.layers[id] {
			out[n] = ip
		}
	}
	return out
}

func (k *Keeper) apply() error {
	if k.Path == "" {
		return nil
	}
	lines, skipped := Entries(k.merged())
	if len(skipped) > 0 && k.Log != nil {
		k.Log(fmt.Sprintf("这几个名字写不进 hosts（不是精确的域名，或地址不对），跳过：%s", strings.Join(skipped, "、")))
	}
	changed, err := Apply(k.Path, lines)
	if err != nil {
		if k.Log != nil {
			k.Log("改 " + k.Path + " 里 moonsage 那一段失败：" + err.Error())
		}
		return err
	}
	if changed && k.Changed != nil {
		k.Changed()
	}
	if changed && k.Log != nil {
		if len(lines) == 0 {
			k.Log("拿掉了 " + k.Path + " 里 moonsage 那一段")
		} else {
			k.Log(fmt.Sprintf("更新了 %s 里 moonsage 那一段（%d 个名字）", k.Path, len(lines)))
		}
	}
	return nil
}
