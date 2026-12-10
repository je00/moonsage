package killswitch

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// PresentNFT 核 nft -j list table inet moonsage 的输出（5 秒那次，审查二轮中 3）：表的 comment 里的 hash 是上次加成的那份
// （want，Load 成功时记下的；不跟此刻的渲染文本比——事务失败、旧表留着时那样比会每 5 秒都是假）；output、forward 两条链都在、
// 钩子和优先级对；两条链的最后一条都是「其余拦」（只有一个 reject、不带条件）。有一样不对就当不在，Keeper 整份重载。
// 这样 nft flush table、flush chain（链在、空了、默认 accept，等于全放）、别人拿第一档盖掉完整表，5 秒内都换回来。
func PresentNFT(js []byte, want string) bool {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(js, &doc) != nil {
		return false
	}
	type chain struct {
		Family, Table, Name, Hook string
		Prio                      int
	}
	type rule struct {
		Family, Table, Chain string
		Expr                 []map[string]json.RawMessage
	}
	var comment string
	chains := map[string]chain{}
	last := map[string][]map[string]json.RawMessage{}
	for _, o := range doc.Nftables {
		if raw, ok := o["table"]; ok {
			var t struct{ Family, Name, Comment string }
			if json.Unmarshal(raw, &t) == nil && t.Family == "inet" && t.Name == NFTTable {
				comment = t.Comment
			}
		}
		if raw, ok := o["chain"]; ok {
			var c chain
			if json.Unmarshal(raw, &c) == nil && c.Family == "inet" && c.Table == NFTTable {
				chains[c.Name] = c
			}
		}
		if raw, ok := o["rule"]; ok {
			var r rule
			if json.Unmarshal(raw, &r) == nil && r.Family == "inet" && r.Table == NFTTable {
				last[r.Chain] = r.Expr
			}
		}
	}
	if want == "" || comment != "moonsage sha256:"+want {
		return false
	}
	for name, hook := range map[string]string{"out": "output", "forward": "forward"} {
		c, ok := chains[name]
		if !ok || c.Hook != hook || c.Prio != 0 {
			return false
		}
		e := last[name]
		if len(e) != 1 {
			return false
		}
		if _, ok := e[0]["reject"]; !ok {
			return false
		}
	}
	return true
}

// NFTTable 的在不在：内核里有没有 inet moonsage 这张表。只有两种算「没有」：nft 说没这张表（No such file or directory），
// 或者根本没装 nft（服务器、NAS）。别的错（nft 卡住、超时、权限）是「说不清」，回错——不能当没表放过去（--offline 会以为
// 本来就关、prerm 就往下卸了）。
func NFTTablePresent(ctx context.Context, run Run) (bool, error) {
	out, err := run(ctx, "nft", "list", "table", "inet", NFTTable)
	switch {
	case err == nil:
		return strings.Contains(string(out), "table inet "+NFTTable), nil
	case strings.Contains(string(out)+err.Error(), "No such file or directory"),
		strings.Contains(err.Error(), "executable file not found"):
		return false, nil
	}
	return false, fmt.Errorf("看不出有没有 nft 表 inet %s：%v %s", NFTTable, err, strings.TrimSpace(string(out)))
}

// HasNFTTable：确定有这张表（说不清的也算没有；只给不改东西的地方看）。
func HasNFTTable(ctx context.Context, run Run) bool {
	ok, _ := NFTTablePresent(ctx, run)
	return ok
}

// TeardownNFT 撤 Linux 断网保护的表（output、forward 两条链一起）：表在才删，不在不算错；删不掉照实回。
// 只删自己那张，别人的表（ip filter、inet rdp_limit 这类）不碰。
func TeardownNFT(ctx context.Context, run Run) (problems []string) {
	if has, err := NFTTablePresent(ctx, run); err != nil {
		return []string{err.Error()}
	} else if !has {
		return nil
	}
	if out, err := run(ctx, "nft", "delete", "table", "inet", NFTTable); err != nil {
		return []string{"删 nft 表 inet " + NFTTable + "：" + err.Error() + " " + strings.TrimSpace(string(out))}
	}
	if has, err := NFTTablePresent(ctx, run); err != nil || has {
		return []string{"删了 nft 表 inet " + NFTTable + "，可核不了它没了（还在，或看不出）"}
	}
	return nil
}

// StateOn：断网保护的状态文件说开着（含临时直连）。没有文件是关；读不懂当开（宁可断网，同 loadDisk）。
func StateOn(statePath string) bool {
	d, corrupt := loadDisk(statePath)
	return corrupt || d.Enabled
}

// WriteOff 把状态文件写成关（--offline 用，同 off 写的样子：开关关、临时直连清掉；解析的缓存、令牌留着）。读不懂的整份换成关。原子写、0600。
func WriteOff(statePath string) error {
	d, corrupt := loadDisk(statePath)
	if corrupt {
		d = Disk{}
	}
	d.Enabled, d.PausedUntil = false, time.Time{}
	return saveDisk(statePath, d)
}

// ManualEntries 是手写例外表里的例外和它们此刻的地址（解析过的缓存优先，没有用表里写的初始地址）；开机单元的第一档用
// （状态文件里只有「名字→地址」的缓存，出不了自动例外，审查二轮低 6）。表不合格当空表，回错照实报。
func ManualEntries(allowPath, statePath string) ([]Allow, error) {
	es, _, err := readAllowFile(allowPath)
	if err != nil {
		return nil, err
	}
	d, _ := loadDisk(statePath)
	var out []Allow
	for _, e := range es {
		a, _ := e.addrs(d.Cache)
		out = append(out, Allow{Port: e.Port, Proto: e.Proto, Addrs: a, Manual: true})
	}
	return out, nil
}

// PausedUntil 是状态文件里临时直连到点的时刻（没在临时直连、读不懂是零值）。
func PausedUntil(statePath string) time.Time {
	d, corrupt := loadDisk(statePath)
	if corrupt {
		return time.Time{}
	}
	return d.PausedUntil
}
