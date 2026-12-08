package main

import (
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/lewtec/wazero-tree-sitter/grammar"
	_ "github.com/lewtec/wazero-tree-sitter/grammar/c_sharp"
	_ "github.com/lewtec/wazero-tree-sitter/grammar/go"
	_ "github.com/lewtec/wazero-tree-sitter/grammar/java"
	_ "github.com/lewtec/wazero-tree-sitter/grammar/javascript"
	_ "github.com/lewtec/wazero-tree-sitter/grammar/kotlin"
	_ "github.com/lewtec/wazero-tree-sitter/grammar/python"
	_ "github.com/lewtec/wazero-tree-sitter/grammar/typescript"
)

var decision = map[string]bool{
	"if_statement": true, "elif_clause": true, "for_statement": true, "for_in_statement": true,
	"foreach_statement": true, "while_statement": true, "expression_case": true, "type_case": true,
	"communication_case": true, "switch_section": true, "except_clause": true, "catch_clause": true,
	"&&": true, "||": true, "and": true, "or": true,
}

func walk(n *grammar.Node, tok, dec *int) {
	if n.ChildCount() == 0 {
		*tok++
	}
	if decision[n.Type()] {
		*dec++
	}
	for i := uint32(0); i < n.ChildCount(); i++ {
		walk(n.Child(i), tok, dec)
	}
}

func main() {
	names := map[string]string{"go": "go", "py": "python", "cs": "c_sharp"}
	for _, k := range []string{"js", "typescript", "java", "kotlin"} {
		l, ok := grammar.Get(k)
		fmt.Println("lang", k, ok, l != nil)
	}
	for _, ext := range []string{"go", "py", "cs"} {
		l, ok := grammar.Get(names[ext])
		if !ok {
			fmt.Println("missing", ext)
			continue
		}
		p := grammar.NewParser()
		p.SetLanguage(l)
		src, _ := os.ReadFile("../samples/sample." + ext)
		t := p.ParseBytes(src)
		var tok, dec int
		walk(t.RootNode(), &tok, &dec)
		fmt.Printf("%s tokens=%d decisions=%d\n", ext, tok, dec)
		big, _ := os.ReadFile("../samples/big." + ext)
		var ds []time.Duration
		for i := 0; i < 5; i++ {
			s := time.Now()
			bt := p.ParseBytes(big)
			ds = append(ds, time.Since(s))
			if i == 0 {
				var bk, bd int
				walk(bt.RootNode(), &bk, &bd)
				fmt.Printf("%s big tokens=%d decisions=%d hasError=%v\n", ext, bk, bd, bt.RootNode().HasError())
			}
			bt.Delete()
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		fmt.Printf("%s big parse median=%v\n", ext, ds[2])
	}
}
