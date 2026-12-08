package main

import (
	"fmt"
	"os"
	"sort"
	"time"

	sitter "github.com/tree-sitter/go-tree-sitter"
	cs "github.com/tree-sitter/tree-sitter-c-sharp/bindings/go"
	tsgo "github.com/tree-sitter/tree-sitter-go/bindings/go"
	py "github.com/tree-sitter/tree-sitter-python/bindings/go"
)

var decision = map[string]bool{
	"if_statement": true, "elif_clause": true, "for_statement": true, "for_in_statement": true,
	"foreach_statement": true, "while_statement": true, "expression_case": true, "type_case": true,
	"communication_case": true, "switch_section": true, "except_clause": true, "catch_clause": true,
	"&&": true, "||": true, "and": true, "or": true,
}

func walk(n *sitter.Node, tok, dec *int) {
	if n.ChildCount() == 0 {
		*tok++
	}
	if decision[n.Kind()] {
		*dec++
	}
	for i := uint(0); i < n.ChildCount(); i++ {
		walk(n.Child(i), tok, dec)
	}
}

func main() {
	langs := map[string]*sitter.Language{
		"go": sitter.NewLanguage(tsgo.Language()),
		"py": sitter.NewLanguage(py.Language()),
		"cs": sitter.NewLanguage(cs.Language()),
	}
	for _, ext := range []string{"go", "py", "cs"} {
		p := sitter.NewParser()
		p.SetLanguage(langs[ext])
		src, _ := os.ReadFile("samples/sample." + ext)
		t := p.Parse(src, nil)
		var tok, dec int
		walk(t.RootNode(), &tok, &dec)
		fmt.Printf("%s tokens=%d decisions=%d\n", ext, tok, dec)
		t.Close()
		big, _ := os.ReadFile("samples/big." + ext)
		{
			bt := p.Parse(big, nil)
			var bk, bd int
			walk(bt.RootNode(), &bk, &bd)
			fmt.Printf("%s big tokens=%d decisions=%d hasError=%v\n", ext, bk, bd, bt.RootNode().HasError())
			bt.Close()
		}
		var ds []time.Duration
		for i := 0; i < 5; i++ {
			s := time.Now()
			bt := p.Parse(big, nil)
			ds = append(ds, time.Since(s))
			bt.Close()
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		fmt.Printf("%s big parse median=%v\n", ext, ds[2])
		p.Close()
	}
}
