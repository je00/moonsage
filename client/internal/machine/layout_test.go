package machine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// 结构测试（Z3b 按职责拆文件）：钉住拆完的样子，新代码违反就红。
//   - 每个文件不超过 800 行（架构门禁对新文件的上限）；
//   - 对外的东西（大写开头的类型、函数、方法、常量、变量）只在 types.go，外加 machine.go 里的 Step；
//   - run 的方法（状态机的逻辑）不放进 types.go。
func TestLayout(t *testing.T) {
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		if n := fset.File(f.Pos()).LineCount(); n > 800 {
			t.Errorf("%s 有 %d 行，超过 800 行：按职责再拆", name, n)
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				onRun := d.Recv != nil && recvName(d.Recv) == "run"
				if onRun && name == "types.go" {
					t.Errorf("types.go 里不放状态机的逻辑（run 的方法 %s）", d.Name.Name)
				}
				if d.Name.IsExported() && name != "types.go" && !(name == "machine.go" && d.Name.Name == "Step" && d.Recv == nil) {
					t.Errorf("%s 里的 %s 是对外的：对外的东西放 types.go（Step 在 machine.go）", name, d.Name.Name)
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					var ids []*ast.Ident
					switch s := s.(type) {
					case *ast.TypeSpec:
						ids = []*ast.Ident{s.Name}
					case *ast.ValueSpec:
						ids = s.Names
					}
					for _, id := range ids {
						if id.IsExported() && name != "types.go" {
							t.Errorf("%s 里的 %s 是对外的：对外的东西放 types.go", name, id.Name)
						}
					}
				}
			}
		}
	}
}

// recvName 是方法接收者的类型名（去掉 *）。
func recvName(fl *ast.FieldList) string {
	if len(fl.List) == 0 {
		return ""
	}
	t := fl.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}
