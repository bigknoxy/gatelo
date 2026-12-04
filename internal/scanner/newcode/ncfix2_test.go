package newcode

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// The tests below build trees through the index, so that symlinks, submodule
// pointers and file names the file system cannot hold work everywhere.

type entry struct{ mode, path, content string }

func gitInput(t *testing.T, dir, input string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

// commitEntries commits a tree holding exactly entries. For mode 160000 the
// content is the commit ID of the submodule pointer.
func commitEntries(t *testing.T, dir string, entries []entry) string {
	t.Helper()
	git(t, dir, "read-tree", "--empty")
	var info strings.Builder
	for _, e := range entries {
		oid := e.content
		if e.mode != "160000" {
			oid = gitInput(t, dir, e.content, "hash-object", "-w", "--stdin")
		}
		info.WriteString(e.mode + " " + oid + "\t" + e.path + "\x00")
	}
	gitInput(t, dir, info.String(), "update-index", "--add", "-z", "--index-info")
	git(t, dir, "commit", "-q", "--allow-empty", "-m", "c")
	return git(t, dir, "rev-parse", "HEAD")
}

func file(path, content string) entry { return entry{"100644", path, content} }
func exe(path, content string) entry  { return entry{"100755", path, content} }
func link(path, target string) entry  { return entry{"120000", path, target} }
func submodule(path, digit string) entry {
	return entry{"160000", path, strings.Repeat(digit, 40)}
}

func lineRange(from, to int) []int {
	var out []int
	for i := from; i <= to; i++ {
		out = append(out, i)
	}
	return out
}

type shapeCase struct {
	name       string
	base, head []entry
	lines      map[string][]int // every expected path; nil value: present without lines
	deleted    []string
	renames    map[string]string
}

func shapeCases() []shapeCase {
	big := numbered(20, "line")
	one := func(es ...entry) []entry { return es }
	cases := []shapeCase{
		{name: "content change", base: one(file("f", "a\n")), head: one(file("f", "b\n")), lines: map[string][]int{"f": {1}}},
		{name: "deletion only", base: one(file("f", "a\nb\n")), head: one(file("f", "b\n")), lines: map[string][]int{"f": nil}},
		{name: "mode only", base: one(file("f", "a\n")), head: one(exe("f", "a\n")), lines: map[string][]int{"f": nil}},
		{name: "mode and content", base: one(file("f", "a\n")), head: one(exe("f", "b\n")), lines: map[string][]int{"f": {1}}},
		{name: "binary", base: one(file("f", "a\x00b\n")), head: one(file("f", "a\x00c\n")), lines: map[string][]int{"f": {1}}},
		{name: "new empty file", head: one(file("f", "")), lines: map[string][]int{"f": nil}},
		{name: "deleted empty file", base: one(file("f", "")), lines: map[string][]int{}, deleted: []string{"f"}},
		{name: "file emptied", base: one(file("f", "a\n")), head: one(file("f", "")), lines: map[string][]int{"f": nil}},
		{name: "empty file filled", base: one(file("f", "")), head: one(file("f", "a\n")), lines: map[string][]int{"f": {1}}},
		{name: "deleted file", base: one(file("f", "a\n")), lines: map[string][]int{}, deleted: []string{"f"}},
		{name: "pure rename", base: one(file("f", big)), head: one(file("g", big)),
			lines: map[string][]int{"g": nil}, renames: map[string]string{"f": "g"}},
		{name: "rename with edit", base: one(file("a b", big)), head: one(file("c d", big+"z\n")),
			lines: map[string][]int{"c d": {21}}, renames: map[string]string{"a b": "c d"}},
		{name: "rename with mode change", base: one(file("f", big)), head: one(exe("g", big)),
			lines: map[string][]int{"g": nil}, renames: map[string]string{"f": "g"}},
		{name: "empty file renamed", base: one(file("f", "")), head: one(file("g", "")),
			lines: map[string][]int{"g": nil}, renames: map[string]string{"f": "g"}},
		// -M without -C: a copy is reported as an addition.
		{name: "copy", base: one(file("f", big)), head: one(file("f", big), file("g", big)), lines: map[string][]int{"g": lineRange(1, 20)}},
		{name: "submodule pointer changed", base: one(submodule("sm", "1")), head: one(submodule("sm", "2")), lines: map[string][]int{}},
		{name: "submodule added", head: one(submodule("sm", "2")), lines: map[string][]int{}},
		{name: "submodule removed", base: one(submodule("sm", "1")), lines: map[string][]int{}},
		{name: "submodule to file", base: one(submodule("sm", "1")), head: one(file("sm", "x\n")), lines: map[string][]int{"sm": {1}}},
		{name: "file to submodule", base: one(file("sm", "x\n")), head: one(submodule("sm", "2")), lines: map[string][]int{"sm": {1}}},
		{name: "file to symlink", base: one(file("f", "a\n")), head: one(link("f", "tgt")), lines: map[string][]int{"f": {1}}},
		{name: "symlink to file", base: one(link("f", "tgt")), head: one(file("f", "tgt")), lines: map[string][]int{"f": {1}}},
		{name: "empty file to symlink", base: one(file("f", "")), head: one(link("f", "t")), lines: map[string][]int{"f": {1}}},
		{name: "directory to file", base: one(file("d/x", "a\n")), head: one(file("d", "b\n")),
			lines: map[string][]int{"d": {1}}, deleted: []string{"d/x"}},
		{name: "odd rename", base: one(file("o \"x\xff b", big)), head: one(file("n\tb/ y", big)),
			lines: map[string][]int{"n\tb/ y": nil}, renames: map[string]string{"o \"x\xff b": "n\tb/ y"}},
		{name: "odd rename with edit", base: one(file("plain", big)), head: one(file("q\"uote", big+"z\n")),
			lines: map[string][]int{"q\"uote": {21}}, renames: map[string]string{"plain": "q\"uote"}},
	}
	for _, p := range []string{"has space", "q\"uote", "back\\slash", "tab\there", "nl\nhere", "bad\xff\xfe",
		"x b/y", "a b/a b", "cr\rz", "del\x7f", "trail ", "späce"} {
		cases = append(cases,
			shapeCase{name: "content " + p, base: one(file(p, "a\n")), head: one(file(p, "b\n")), lines: map[string][]int{p: {1}}},
			shapeCase{name: "mode " + p, base: one(file(p, "a\n")), head: one(exe(p, "a\n")), lines: map[string][]int{p: nil}},
			shapeCase{name: "empty " + p, head: one(file(p, "")), lines: map[string][]int{p: nil}},
			shapeCase{name: "delete empty " + p, base: one(file(p, "")), lines: map[string][]int{}, deleted: []string{p}},
		)
	}
	return cases
}

// Every record shape git produces with the flags Compute uses is accounted for.
func TestComputeRecordShapes(t *testing.T) {
	needGit(t)
	for _, format := range []string{"sha1", "sha256"} {
		for _, tc := range shapeCases() {
			if format == "sha256" && (strings.HasPrefix(tc.name, "submodule") || tc.name == "file to submodule") {
				continue // the pointers above are SHA-1 sized
			}
			t.Run(format+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				git(t, dir, "init", "-q", "-b", "main", "--object-format="+format)
				// Settings that change how git writes records.
				git(t, dir, "config", "diff.submodule", "log")
				git(t, dir, "config", "core.abbrev", "4")
				git(t, dir, "config", "diff.renames", "copies")
				git(t, dir, "config", "core.protectHFS", "false")
				git(t, dir, "config", "core.protectNTFS", "false")
				base := commitEntries(t, dir, tc.base)
				head := commitEntries(t, dir, tc.head)
				res := compute(t, Options{Dir: dir, Base: base, Head: head})
				got := map[string][]int{}
				for p := range res.Lines {
					got[p] = linesOf(res.Lines, p)
				}
				if !reflect.DeepEqual(got, tc.lines) {
					t.Errorf("lines = %v, want %v", got, tc.lines)
				}
				if len(res.Deleted)+len(tc.deleted) > 0 && !reflect.DeepEqual(res.Deleted, tc.deleted) {
					t.Errorf("deleted = %q, want %q", res.Deleted, tc.deleted)
				}
				if len(res.Renames)+len(tc.renames) > 0 && !reflect.DeepEqual(res.Renames, tc.renames) {
					t.Errorf("renames = %q, want %q", res.Renames, tc.renames)
				}
			})
		}
	}
}

// fakeGitOutput behaves like git except that the command whose arguments
// contain marker prints output instead.
func fakeGitOutput(t *testing.T, marker, output string) string {
	t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not on PATH")
	}
	return fakeGitOutputOver(t, real, marker, output)
}

// fakeGitOutputOver is fakeGitOutput over the git program real, which may be
// another wrapper.
func fakeGitOutputOver(t *testing.T, real, marker, output string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell wrapper")
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "output")
	if err := os.WriteFile(data, []byte(output), 0o644); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "git-wrapper")
	body := "#!/bin/sh\ncase \"$*\" in\n*" + marker + "*) exec cat '" + data + "' ;;\nesac\nexec '" + real + "' \"$@\"\n"
	if err := writeExecutable(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return script
}

// Incomplete or unknown output from either diff is an error from Compute.
func TestComputeIncompleteOutputIsError(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir := newRepo(t)
	base := commitEntries(t, dir, []entry{file("a", "old\n"), file("t", "x\n")})
	head := commitEntries(t, dir, []entry{file("a", "new\n"), link("t", "y")})
	const (
		recA    = "diff --git a/a b/a\nindex 3367afd..3e75765 100644\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n-old\n+new\n"
		recDel  = "diff --git a/t b/t\ndeleted file mode 100644\nindex 587be6b..0000000\n--- a/t\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n"
		recNew  = "diff --git a/t b/t\nnew file mode 120000\nindex 0000000..e25f181\n--- /dev/null\n+++ b/t\n@@ -0,0 +1 @@\n+y\n\\ No newline at end of file\n"
		status  = "M\x00a\x00T\x00t\x00"
		patchOK = recA + recDel + recNew
	)
	compute(t, Options{Dir: dir, Base: base, Head: head, GitPath: fakeGitOutput(t, "--unified=0", patchOK)})
	compute(t, Options{Dir: dir, Base: base, Head: head, GitPath: fakeGitOutput(t, "--name-status", status)})

	for _, tc := range []struct{ name, marker, output string }{
		{"empty patch", "--unified=0", ""},
		{"patch cut at a file boundary", "--unified=0", recA},
		{"type change without its addition", "--unified=0", recA + recDel},
		{"type change without its deletion", "--unified=0", recA + recNew},
		{"record repeated", "--unified=0", recA + patchOK},
		{"record cut after its index line", "--unified=0", "diff --git a/a b/a\nindex 3367afd..3e75765 100644\n" + recDel + recNew},
		{"record cut after its first line", "--unified=0", patchOK + "diff --git a/z b/z\n"},
		{"missing final newline", "--unified=0", strings.TrimSuffix(recDel+recNew+recA, "\n")},
		{"empty name-status", "--name-status", ""},
		{"name-status lacks a path", "--name-status", "M\x00a\x00"},
		{"name-status has an extra path", "--name-status", status + "M\x00z\x00"},
		{"name-status unknown status", "--name-status", status + "X\x00z\x00"},
		{"name-status unterminated", "--name-status", strings.TrimSuffix(status, "\x00")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Compute(context.Background(), Options{Dir: dir, Base: base, Head: head,
				GitPath: fakeGitOutput(t, tc.marker, tc.output)})
			if err == nil {
				t.Fatalf("expected error, got lines %v", res.Lines)
			}
		})
	}
}

func TestCheckRecords(t *testing.T) {
	m := []fileChange{{kindModify, "f", "f"}}
	a := []fileChange{{kindAdd, "f", "f"}}
	r := []fileChange{{kindRename, "f", "g"}}
	const g = "diff --git a/f b/f\n"
	const content = "index 1111111..2222222 100644\n--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n"
	if _, records, err := parsePatch(strings.NewReader(g + content)); err != nil || checkRecords(records, m) != nil {
		t.Fatalf("valid record rejected: %v %v", err, checkRecords(records, m))
	}
	for _, tc := range []struct {
		name, patch string
		entries     []fileChange
	}{
		{"no record", "", m},
		{"no entry", g + content, nil},
		{"wrong kind", g + content, a},
		{"no diff line", "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n", m},
		{"binary", g + "index 1111111..2222222 100644\nBinary files a/f and b/f differ\n", m},
		{"binary patch", g + "index 1111111..2222222 100644\nGIT binary patch\nliteral 1\n", m},
		{"bare record", g, m},
		{"old mode only", g + "old mode 100644\n", m},
		{"changed content without hunk", g + "old mode 100644\nnew mode 100755\nindex 1111111..2222222\n", m},
		{"headers without hunk", g + "index 1111111..2222222 100644\n--- a/f\n+++ b/f\n", m},
		{"minus without plus", g + "index 1111111..2222222 100644\n--- a/f\n", m},
		{"hunk without index", g + "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n", m},
		{"other minus path", g + strings.Replace(content, "a/f", "a/x", 1), m},
		{"other plus path", g + strings.Replace(content, "b/f", "b/x", 1), m},
		{"other diff line", "diff --git a/x b/x\n" + content, m},
		{"new file cut after mode", g + "new file mode 100644\n", a},
		{"new nonempty file without hunk", g + "new file mode 100644\nindex 0000000..2222222\n", a},
		{"edited rename without hunk", "diff --git a/f b/g\nsimilarity index 90%\nrename from f\nrename to g\n", r},
		{"rename cut after similarity", "diff --git a/f b/g\nsimilarity index 100%\n", r},
		{"rename without similarity", "diff --git a/f b/g\nrename from f\nrename to g\n", r},
		{"rename with other diff line", "diff --git a/f b/x\nsimilarity index 100%\nrename from f\nrename to g\n", r},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, records, err := parsePatch(strings.NewReader(tc.patch))
			if err == nil {
				err = checkRecords(records, tc.entries)
			}
			if err == nil {
				t.Error("expected error")
			}
		})
	}
	_, records, err := parsePatch(strings.NewReader("diff --git a/f b/g\nsimilarity index 100%\ncopy from f\ncopy to g\n"))
	if err == nil {
		err = checkRecords(records, []fileChange{{kindCopy, "f", "g"}})
	}
	if err != nil {
		t.Errorf("copy record: %v", err)
	}
}

func TestParseNameStatusRejects(t *testing.T) {
	for _, bad := range []string{
		"U\x00file\x00", "X\x00file\x00", "B\x00file\x00", "Mgarbage\x00file\x00", "M100\x00file\x00",
		"m\x00file\x00", "R\x00a\x00b\x00", "C\x00a\x00b\x00", "Rxx\x00a\x00b\x00", "Rxxx\x00a\x00b\x00",
		"R1\x00a\x00b\x00", "R1000\x00a\x00b\x00", "R101\x00a\x00b\x00", "C-01\x00a\x00b\x00",
		"M\x00file", "M\x00a\x00D\x00b", "M\x00", "R100\x00a\x00", "R100\x00a\x00b", "M\x00a\x00\x00",
		"\x00", "M\x00a\x00garbage\x00",
	} {
		if ns, err := parseNameStatus([]byte(bad)); err == nil {
			t.Errorf("%q: expected error, got %+v", bad, ns)
		}
	}
}

func TestParseNameStatusUnusualPaths(t *testing.T) {
	const o, n = "o \"x\xff\tb\n", "n\\ b/\xfe y "
	for _, st := range []string{"R000", "R087", "R100", "C100"} {
		ns, err := parseNameStatus([]byte(st + "\x00" + o + "\x00" + n + "\x00M\x00after\x00"))
		if err != nil {
			t.Fatalf("%s: %v", st, err)
		}
		want := []fileChange{{recordKind(st[0]), o, n}, {kindModify, "after", "after"}}
		if !reflect.DeepEqual(ns.records, want) || !reflect.DeepEqual(ns.touched, []string{"after", n}) {
			t.Errorf("%s: %q %q", st, ns.records, ns.touched)
		}
		if got := ns.renames[o]; (st[0] == 'R') != (got == n) {
			t.Errorf("%s: renames %q", st, ns.renames)
		}
	}
}

func TestParseDiffAfterHunk(t *testing.T) {
	const hdr = "diff --git a/a b/a\n+++ b/a\n"
	const one = hdr + "@@ -0,0 +1 @@\n+x\n"
	for name, patch := range map[string]string{
		"removal after counts":          one + "--- extra\n",
		"file header after counts":      one + "+++ b/z\n",
		"empty line after counts":       one + "\n",
		"text after counts":             one + "junk\n",
		"index after counts":            one + "index 1..2\n",
		"text after marker":             one + noNewline + "\njunk\n",
		"unknown backslash line":        hdr + "@@ -0,0 +1,2 @@\n+x\n\\bogus\n+y\n",
		"unknown backslash after hunk":  one + "\\bogus\n",
		"altered marker":                one + noNewline + " \n",
		"marker twice":                  one + noNewline + "\n" + noNewline + "\n",
		"marker after hunk header":      hdr + "@@ -0,0 +1 @@\n" + noNewline + "\n+x\n",
		"marker after file header":      hdr + noNewline + "\n",
		"marker at start":               noNewline + "\n",
		"marker after next file record": one + "diff --git a/b b/b\n" + noNewline + "\n",
		"unknown header line":           "diff --git a/a b/a\nsurprise\n",
		"dissimilarity":                 "diff --git a/a b/a\ndissimilarity index 90%\n",
		"repeated index":                "diff --git a/a b/a\nindex 1..2\nindex 1..2\n",
		"minus without plus":            "diff --git a/a b/a\n--- a/a\n@@ -1 +1 @@\n",
		"submodule log":                 "Submodule sm 1111111...0000000 (submodule deleted)\n",
		"new side without b prefix":     "diff --git a/a b/a\n+++ a\n",
	} {
		if s, err := ParseDiff(strings.NewReader(patch)); err == nil {
			t.Errorf("%s: expected error, got %v", name, s)
		}
	}
	for name, patch := range map[string]string{
		"next hunk":   one + "@@ -2,0 +3 @@\n+y\n",
		"next record": one + "diff --git a/b b/b\n",
		"end":         one,
		"marker":      one + noNewline + "\n",
	} {
		if _, err := ParseDiff(strings.NewReader(patch)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// While counts remain open, a line that looks like a header is content.
func TestParseDiffHeaderLikeBody(t *testing.T) {
	const hdr = "diff --git a/a b/a\n--- a/a\n+++ b/a\n"
	for name, tc := range map[string]struct {
		patch string
		lines []int
	}{
		"removed and added file headers": {"+++ b/a\n@@ -1 +1 @@\n--- a/b\n+++ b/b\n", []int{1}},
		"removed comment":                {hdr + "@@ -1,2 +0,0 @@\n--- note\n--- \n", nil},
		"added header text":              {hdr + "@@ -0,0 +1,3 @@\n+++ /dev/null\n+@@ -1 +1 @@\n+diff --git a/z b/z\n", []int{1, 2, 3}},
	} {
		s := mustParse(t, tc.patch)
		if got := linesOf(s, "a"); !reflect.DeepEqual(got, tc.lines) || len(s) > 1 {
			t.Errorf("%s: %v", name, s)
		}
	}
}
