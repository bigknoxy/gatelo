package main

import (
	"fmt"
	"os"
	"sort"
	"time"

	ts "github.com/odvcencio/gotreesitter"
	cs "github.com/odvcencio/gotreesitter/grammars/c_sharp"
	golang "github.com/odvcencio/gotreesitter/grammars/go"
	java "github.com/odvcencio/gotreesitter/grammars/java"
	js "github.com/odvcencio/gotreesitter/grammars/javascript"
	kt "github.com/odvcencio/gotreesitter/grammars/kotlin"
	py "github.com/odvcencio/gotreesitter/grammars/python"
	tsx "github.com/odvcencio/gotreesitter/grammars/typescript"
)

var decision = map[string]bool{
	"if_statement": true, "elif_clause": true, "for_statement": true, "for_in_statement": true,
	"foreach_statement": true, "while_statement": true, "expression_case": true, "type_case": true,
	"communication_case": true, "switch_section": true, "except_clause": true, "catch_clause": true,
	"&&": true, "||": true, "and": true, "or": true,
}

func walk(n *ts.Node, l *ts.Language, tok, dec *int) {
	if n.ChildCount() == 0 {
		*tok++
	}
	if decision[n.Type(l)] {
		*dec++
	}
	for i := 0; i < n.ChildCount(); i++ {
		walk(n.Child(i), l, tok, dec)
	}
}

func main() {
	langs := map[string]*ts.Language{"go": golang.Language(), "py": py.Language(), "cs": cs.Language()}
	// reference the other four so they are linked into the binary
	extra := map[string]*ts.Language{"js": js.Language(), "ts": tsx.Language(), "java": java.Language(), "kotlin": kt.Language()}
	for _, ext := range []string{"go", "py", "cs"} {
		l := langs[ext]
		p := ts.NewParser(l)
		src, _ := os.ReadFile("samples/sample." + ext)
		t, err := p.Parse(src)
		if err != nil {
			fmt.Println(err)
			continue
		}
		var tok, dec int
		walk(t.RootNode(), l, &tok, &dec)
		fmt.Printf("%s tokens=%d decisions=%d\n", ext, tok, dec)
		big, _ := os.ReadFile("samples/big." + ext)
		if bt, err := p.Parse(big); err == nil {
			var bk, bd int
			walk(bt.RootNode(), l, &bk, &bd)
			fmt.Printf("%s big tokens=%d decisions=%d hasError=%v\n", ext, bk, bd, bt.RootNode().HasError())
		}
		var ds []time.Duration
		for i := 0; i < 5; i++ {
			s := time.Now()
			if _, err := p.Parse(big); err != nil {
				fmt.Println(err)
			}
			ds = append(ds, time.Since(s))
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		fmt.Printf("%s big parse median=%v\n", ext, ds[2])
	}
	for k, l := range extra {
		p := ts.NewParser(l)
		t, err := p.Parse([]byte("class A { }"))
		fmt.Println(k, "loaded", err, t != nil)
	}
}
