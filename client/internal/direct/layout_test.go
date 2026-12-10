package direct

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// 结构测试（方案第八节、I2）：直连不碰 VPS 那条线，VPS 那条也不认识直连。
//   - machine（线路状态机）、relay（本地中转）不 import direct；
//   - direct 不 import machine、relay、awgext（awg0 的驱动）和 daemon（只经 Runner 的几个函数接进去）。
func TestLayout(t *testing.T) {
	imports := func(dir string) map[string][]string {
		out := map[string][]string{}
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, e.Name()), nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, im := range f.Imports {
				p, _ := strconv.Unquote(im.Path.Value)
				out[e.Name()] = append(out[e.Name()], p)
			}
		}
		return out
	}
	const base = "moonsage/client/internal/"
	for _, dir := range []string{"../machine", "../relay"} {
		for file, ims := range imports(dir) {
			for _, p := range ims {
				if p == base+"direct" {
					t.Errorf("%s/%s import 了 direct：VPS 那条线不认识直连（I2）", dir, file)
				}
			}
		}
	}
	for file, ims := range imports(".") {
		for _, p := range ims {
			for _, bad := range []string{"machine", "relay", "awgext", "daemon"} {
				if p == base+bad {
					t.Errorf("%s import 了 %s：直连不碰 awg0、中转、状态机（I2），也不反过来依赖 daemon", file, bad)
				}
			}
		}
	}
	// 收发层（Z13d，删除检验）：punch 只管套接字、令牌、验路，不认识名单、租期、路由，不 import 本仓库的别的包；
	// 除了 direct 和接线的 daemon，没人用它（打洞包只由它发，方案第八节）
	for file, ims := range imports("punch") {
		for _, p := range ims {
			if strings.HasPrefix(p, "moonsage/") {
				t.Errorf("punch/%s import 了 %s：收发层不认识直连的别的规矩", file, p)
			}
		}
	}
	ents, _ := os.ReadDir("..")
	for _, e := range ents {
		if !e.IsDir() || e.Name() == "direct" || e.Name() == "daemon" {
			continue
		}
		for file, ims := range imports(filepath.Join("..", e.Name())) {
			for _, p := range ims {
				if p == base+"direct/punch" {
					t.Errorf("%s/%s import 了 punch：打洞包只由直连发", e.Name(), file)
				}
			}
		}
	}
}
