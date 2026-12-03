package main

import (
	"fmt"
	"unsafe"

	sitter "github.com/tree-sitter/go-tree-sitter"
	java "github.com/tree-sitter/tree-sitter-java/bindings/go"
	js "github.com/tree-sitter/tree-sitter-javascript/bindings/go"
	ts "github.com/tree-sitter/tree-sitter-typescript/bindings/go"
	kt "github.com/tree-sitter-grammars/tree-sitter-kotlin/bindings/go"
)

func main() {
	cases := []struct {
		n   string
		l   unsafe.Pointer
		src string
	}{
		{"js", js.Language(), "function f(a){ if(a&&1){return 1} for(;;){} }"},
		{"ts", ts.LanguageTypescript(), "function f(a: number): number { if (a > 1 || a < 0) { return 1 } return 2 }"},
		{"java", java.Language(), "class A { int f(int a){ if(a>1){return 1;} while(true){} return 2; } }"},
		{"kotlin", kt.Language(), "fun f(a: Int): Int { if (a > 1 && a < 5) { return 1 }; return 2 }"},
	}
	for _, c := range cases {
		p := sitter.NewParser()
		p.SetLanguage(sitter.NewLanguage(c.l))
		t := p.Parse([]byte(c.src), nil)
		fmt.Println(c.n, "hasError=", t.RootNode().HasError(), t.RootNode().Kind())
	}
}
