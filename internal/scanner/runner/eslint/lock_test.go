package eslint

import (
	"slices"
	"strings"
	"testing"

	"gatelo"
	"gatelo/internal/scanner/engines"
)

var lockPlatforms = []string{"linux/amd64", "linux/arm64", "darwin/arm64", "darwin/amd64", "windows/amd64"}

// TestLockESLintFileSetsValid: the committed lock pins ESLint for every
// platform as the same closure of npm tarballs with the embedded entry, and
// the node runtime it requires covers the same platforms.
func TestLockESLintFileSetsValid(t *testing.T) {
	lock, err := engines.ParseLock(gatelo.EnginesLock, engines.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var eslint, node *engines.Engine
	for i := range lock.Engines {
		if lock.Engines[i].Name == "eslint" {
			eslint = &lock.Engines[i]
		}
	}
	for i := range lock.Runtimes {
		if lock.Runtimes[i].Name == "node" {
			node = &lock.Runtimes[i]
		}
	}
	if eslint == nil || node == nil {
		t.Fatalf("lock lacks eslint (%v) or node (%v)", eslint != nil, node != nil)
	}
	if len(eslint.Requires) != 1 || eslint.Requires[0] != "node" {
		t.Errorf("eslint requires %v, want [node]", eslint.Requires)
	}
	if _, got, ok := engines.EmbeddedEntry("eslint-entry.cjs"); !ok || len(got) == 0 {
		t.Error("embedded entry eslint-entry.cjs is not registered")
	}
	runtimes := map[string]engines.Artifact{}
	for _, a := range node.Artifacts {
		runtimes[a.OS+"/"+a.Arch] = a
	}
	sets := map[string]engines.Artifact{}
	for _, a := range eslint.Artifacts {
		sets[a.OS+"/"+a.Arch] = a
	}
	var first []string
	for _, p := range lockPlatforms {
		r, ok := runtimes[p]
		if !ok {
			t.Errorf("node has no artifact for %s", p)
		} else if !strings.HasPrefix(r.Executable, "node-v") {
			t.Errorf("node %s: executable %q", p, r.Executable)
		}
		a, ok := sets[p]
		if !ok {
			t.Errorf("eslint has no file set for %s", p)
			continue
		}
		if a.Kind != "file-set" || a.Entry != "embedded:eslint-entry.cjs" {
			t.Errorf("%s: kind %q entry %q", p, a.Kind, a.Entry)
		}
		var dests []string
		names := map[string]bool{}
		for _, f := range a.Files {
			if f.Unpack != "npm" {
				t.Errorf("%s: %s is %q, want npm", p, f.Dest, f.Unpack)
			}
			if !strings.HasPrefix(f.URL, "https://registry.npmjs.org/") {
				t.Errorf("%s: %s is not from registry.npmjs.org", p, f.Dest)
			}
			dests = append(dests, f.Dest)
			names[f.Dest] = true
		}
		for _, n := range []string{"eslint", "@eslint/js", "typescript-eslint", "typescript"} {
			if !names[n] {
				t.Errorf("%s: no %s package", p, n)
			}
		}
		if first == nil {
			first = dests
		} else if !slices.Equal(first, dests) {
			t.Errorf("%s: closure differs from the first platform", p)
		}
	}
	if len(sets) != len(lockPlatforms) || len(runtimes) != len(lockPlatforms) {
		t.Errorf("unexpected platforms: %d file sets, %d runtimes", len(sets), len(runtimes))
	}
}
