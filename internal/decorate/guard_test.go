package decorate

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The platform packages must not assemble displayed text themselves: whatever
// a pull request shows goes through mdsafe. This is a tripwire for the obvious
// ways of doing that, not a data flow analysis.

func TestGuardCatchesHandBuiltText(t *testing.T) {
	for _, bad := range []string{
		`var _ = output{Summary: "a " + f.Message}`,
		`var _ = output{Title: fmt.Sprintf("%s", f.Message)}`,
		`var _ = map[string]string{"content": summary + f.Message}`,
		`func _() { c.Content = fmt.Sprint(f.Message) }`,
		`func _() { description := "x" + name; use(description) }`,
		`func _() { message += f.Message }`,
		`var _ = status{Description: strings.Join(parts, " ")}`,
	} {
		if got := handBuilt(t, "bad.go", "package p\n"+bad); len(got) != 1 {
			t.Errorf("%s: %v", bad, got)
		}
	}
	for _, good := range []string{
		`var _ = output{Summary: summary, Title: "Quality gate passed"}`,
		`var _ = status{Description: mdsafe.Plain("n: "+strconv.Itoa(n), 256)}`,
		`func _() { title := mdsafe.Plain(a+" "+b, 255); url := base + "/x"; use(title, url) }`,
	} {
		if got := handBuilt(t, "good.go", "package p\n"+good); len(got) != 0 {
			t.Errorf("%s: %v", good, got)
		}
	}
}

func TestPlatformPackagesBuildNoTextByHand(t *testing.T) {
	for _, dir := range []string{"github", "azuredevops"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no files (%v)", dir, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			src, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, at := range handBuilt(t, file, string(src)) {
				t.Errorf("%s: displayed text built without mdsafe", at)
			}
		}
	}
}

// displayed are the field, key and variable names that hold text people see.
var displayed = map[string]bool{
	"summary": true, "text": true, "content": true, "message": true, "title": true, "description": true,
}

// handBuilt returns the places where such a name gets a value that was
// concatenated or formatted outside mdsafe.
func handBuilt(t *testing.T, name, src string) (found []string) {
	t.Helper()
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, name, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	check := func(target, value ast.Expr, concatenates bool) {
		var label string
		switch x := target.(type) {
		case *ast.Ident:
			label = x.Name
		case *ast.SelectorExpr:
			label = x.Sel.Name
		case *ast.BasicLit:
			label, _ = strconv.Unquote(x.Value)
		}
		if displayed[strings.ToLower(label)] && (concatenates || assembles(value)) {
			found = append(found, set.Position(value.Pos()).String())
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.KeyValueExpr:
			check(x.Key, x.Value, false)
		case *ast.AssignStmt:
			if len(x.Lhs) == len(x.Rhs) {
				for i := range x.Lhs {
					check(x.Lhs[i], x.Rhs[i], x.Tok == token.ADD_ASSIGN)
				}
			}
		}
		return true
	})
	return found
}

// assembles reports string building in e, not looking inside mdsafe calls.
func assembles(e ast.Expr) (yes bool) {
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BinaryExpr:
			yes = yes || x.Op == token.ADD
		case *ast.CallExpr:
			s, ok := x.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := s.X.(*ast.Ident)
			if !ok {
				return true
			}
			switch {
			case pkg.Name == "mdsafe":
				return false
			case pkg.Name == "fmt" && strings.HasPrefix(s.Sel.Name, "Sprint"),
				pkg.Name == "strings" && s.Sel.Name == "Join":
				yes = true
			}
		}
		return true
	})
	return yes
}
