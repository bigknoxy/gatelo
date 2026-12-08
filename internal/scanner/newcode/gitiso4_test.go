package newcode

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// A clone of a repository with branches Fix and fix packs both names.
func TestGitIsolationPackedCaseCollision(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir := newRepo(t)
	write(t, dir, "a.txt", "a\n")
	base := commit(t, dir, "base")
	write(t, dir, "a.txt", "a\nb\n")
	head := commit(t, dir, "head")
	var packed strings.Builder
	for _, name := range []string{
		"refs/heads/Fix", "refs/heads/clean", "refs/heads/fix",
		"refs/heads/s", "refs/heads/\u017f", // long s: equal under case folding only
		"refs/remotes/origin/Fix", "refs/remotes/origin/fix",
	} {
		packed.WriteString(base + " " + name + "\n")
	}
	write(t, dir, ".git/packed-refs", packed.String())

	for _, name := range []string{"HEAD", base} {
		res := compute(t, Options{Dir: dir, Base: name})
		if want := map[string]string{"HEAD": head, base: base}[name]; res.BaseSHA != want {
			t.Errorf("Base %q: resolved %s, want %s", name, res.BaseSHA, want)
		}
	}
	res := compute(t, Options{Dir: dir, Base: "clean", Head: "HEAD"})
	if res.BaseSHA != base || !reflect.DeepEqual(linesOf(res.Lines, "a.txt"), []int{2}) {
		t.Errorf("Base clean: %s %v", res.BaseSHA, res.Lines)
	}
	for _, name := range []string{"refs/heads/fix", "refs/heads/Fix", "fix", "origin/fix", "refs/heads/s", "refs/heads/\u017f"} {
		wantComputeError(t, Options{Dir: dir, Base: name}, "differ only by case")
	}
}

// Names that are not valid UTF-8 are told apart by their bytes. The store is
// read directly because some file systems refuse such names for loose refs.
func TestGitIsolationPackedNonUTF8Names(t *testing.T) {
	dir := t.TempDir()
	first, second := strings.Repeat("1", 40), strings.Repeat("2", 40)
	write(t, dir, "packed-refs", first+" refs/heads/\xe8\n"+second+" refs/heads/\xe9\n")
	store := refStore{repo: repository{gitDir: dir, commonDir: dir}}
	for name, want := range map[string]string{"refs/heads/\xe8": first, "refs/heads/\xe9": second} {
		if id, found, err := store.readPacked(name); err != nil || !found || id != want {
			t.Errorf("%q: got %q, %v, %v; want %s", name, id, found, err, want)
		}
	}
}

// The parent that is checked is the parent that is used, even if the link
// that TMPDIR names is changed after the check.
func TestGitIsolationScratchParentPinned(t *testing.T) {
	dir := t.TempDir()
	first, second := filepath.Join(dir, "first"), filepath.Join(dir, "second")
	for _, path := range []string{first, second} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "temp")
	if err := os.Symlink(first, link); err != nil {
		t.Skipf("symbolic links are unavailable: %v", err)
	}
	var checked, used string
	base, err := makeScratchDir(link, func(path string) error {
		checked = path
		if err := os.Remove(link); err != nil {
			return err
		}
		return os.Symlink(second, link)
	}, func(parent, pattern string) (string, error) {
		used = parent
		return os.MkdirTemp(parent, pattern)
	})
	if err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(first)
	if err != nil {
		t.Fatal(err)
	}
	if checked != want || used != checked || filepath.Dir(base) != checked {
		t.Fatalf("checked %q, used %q, created %q; want all in %q", checked, used, base, want)
	}
}

// hardLinks makes two names for one file and returns them in the order the
// directory lists them.
func hardLinks(t *testing.T) (dir string, order []string) {
	t.Helper()
	dir = t.TempDir()
	write(t, dir, "one", "x")
	if err := os.Link(filepath.Join(dir, "one"), filepath.Join(dir, "two")); err != nil {
		t.Skipf("hard links are unavailable: %v", err)
	}
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if order, err = f.Readdirnames(-1); err != nil || len(order) != 2 {
		t.Fatalf("listing: %q, %v", order, err)
	}
	return dir, order
}

func TestGitIsolationListedNameOrder(t *testing.T) {
	dir, order := hardLinks(t)
	// "./one" names the file but is no entry, so only identity can match.
	if got, err := listedName(dir, "./one", true, 10); err != nil || got != order[0] {
		t.Errorf("alias: got %q, %v; want the first listed, %q", got, err, order[0])
	}
	// The exact name wins over an alias listed before it.
	if got, err := listedName(dir, order[1], true, 10); err != nil || got != order[1] {
		t.Errorf("exact: got %q, %v; want %q", got, err, order[1])
	}
}

func TestGitIsolationPrefixSpelling(t *testing.T) {
	root := t.TempDir()
	write(t, root, "sub/a", "x")
	if _, err := os.Stat(filepath.Join(root, "SUB")); err != nil {
		t.Skip("the file system is case sensitive")
	}
	if got, err := prefixOf(root, []string{"SUB"}); err != nil || got != "sub/" {
		t.Fatalf("prefix: got %q, %v; want %q", got, err, "sub/")
	}
}
