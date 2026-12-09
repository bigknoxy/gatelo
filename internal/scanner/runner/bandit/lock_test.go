package bandit

import (
	"strings"
	"testing"

	"gatelo"
	"gatelo/internal/scanner/engines"
)

var lockPlatforms = []string{"linux/amd64", "linux/arm64", "darwin/arm64", "darwin/amd64", "windows/amd64"}

// TestLockBanditFileSetsValid: the committed lock pins bandit for every
// platform as a file set of wheels only (no sdist, which would run setup.py),
// with the embedded entry, and the python runtime it requires covers the same
// platforms.
func TestLockBanditFileSetsValid(t *testing.T) {
	lock, err := engines.ParseLock(gatelo.EnginesLock, engines.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var bandit, python *engines.Engine
	for i := range lock.Engines {
		if lock.Engines[i].Name == "bandit" {
			bandit = &lock.Engines[i]
		}
	}
	for i := range lock.Runtimes {
		if lock.Runtimes[i].Name == "python" {
			python = &lock.Runtimes[i]
		}
	}
	if bandit == nil || python == nil {
		t.Fatalf("lock lacks bandit (%v) or python (%v)", bandit != nil, python != nil)
	}
	if len(bandit.Requires) != 1 || bandit.Requires[0] != "python" {
		t.Errorf("bandit requires %v, want [python]", bandit.Requires)
	}
	if _, got, ok := engines.EmbeddedEntry("bandit-entry.py"); !ok || len(got) == 0 {
		t.Error("embedded entry bandit-entry.py is not registered")
	}
	runtimes := map[string]engines.Artifact{}
	for _, a := range python.Artifacts {
		runtimes[a.OS+"/"+a.Arch] = a
	}
	sets := map[string]engines.Artifact{}
	for _, a := range bandit.Artifacts {
		sets[a.OS+"/"+a.Arch] = a
	}
	for _, p := range lockPlatforms {
		r, ok := runtimes[p]
		if !ok {
			t.Errorf("python has no artifact for %s", p)
		} else if !strings.HasPrefix(r.Executable, "python/") || r.Archive != "tar.gz" {
			t.Errorf("python %s: archive %q executable %q", p, r.Archive, r.Executable)
		}
		a, ok := sets[p]
		if !ok {
			t.Errorf("bandit has no file set for %s", p)
			continue
		}
		if a.Kind != "file-set" || a.Entry != "embedded:bandit-entry.py" {
			t.Errorf("%s: kind %q entry %q", p, a.Kind, a.Entry)
		}
		names := map[string]bool{}
		for _, f := range a.Files {
			if f.Unpack != "wheel" || !strings.HasSuffix(f.Dest, ".whl") {
				t.Errorf("%s: %s is %q, want a wheel", p, f.Dest, f.Unpack)
			}
			if !strings.HasPrefix(f.URL, "https://files.pythonhosted.org/") {
				t.Errorf("%s: %s is not from files.pythonhosted.org", p, f.Dest)
			}
			names[strings.SplitN(f.Dest, "-", 2)[0]] = true
		}
		for _, n := range []string{"bandit", "pyyaml", "stevedore", "rich", "markdown_it_py", "mdurl", "pygments"} {
			if !names[n] {
				t.Errorf("%s: no %s wheel", p, n)
			}
		}
		if names["colorama"] != (strings.HasPrefix(p, "windows/")) {
			t.Errorf("%s: colorama present=%v", p, names["colorama"])
		}
	}
	if len(sets) != len(lockPlatforms) || len(runtimes) != len(lockPlatforms) {
		t.Errorf("unexpected platforms: %d file sets, %d runtimes", len(sets), len(runtimes))
	}
}
