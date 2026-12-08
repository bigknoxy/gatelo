package newcode

import (
	"context"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// portableNames drops, on Windows only, the names that cannot be a Windows file
// name or be passed to git on its command line: control characters, the
// characters Windows reserves, and bytes that are not UTF-8 (a Windows command
// line is UTF-16). Git for Windows leaves such paths out of the index, so the
// test could not see them there. Elsewhere every name is kept.
func portableNames(names []string) []string {
	if runtime.GOOS != "windows" {
		return names
	}
	var out []string
	for _, n := range names {
		if utf8.ValidString(n) && !strings.ContainsAny(n, "\t\n\r\"*?:<>|") {
			out = append(out, n)
		}
	}
	return out
}

const modHead = "diff --git a/a b/a\nindex 1111111..2222222 100644\n--- a/a\n+++ b/a\n"

// The two inputs with which the reviewer showed that Compute failed open.
func TestReviewerInputs(t *testing.T) {
	// A patch cut after its first hunk is well formed, so only git's line
	// counts can show that it is incomplete.
	_, records, err := parsePatch(strings.NewReader(modHead + "@@ -1 +1 @@\n-old\n+new\n"))
	if err != nil {
		t.Fatal(err)
	}
	patch, err := countRecords(records)
	if err != nil {
		t.Fatal(err)
	}
	stat, err := parseNumstat([]byte("2\t2\ta\x00"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := matchCounts(patch, stat); err == nil || !strings.Contains(err.Error(), `"a"`) {
		t.Errorf("cut patch: error = %v, want one naming the file", err)
	}

	set, err := ParseDiff(strings.NewReader(modHead + "@@ -0,0 +0,0 @@\n"))
	if err == nil || !strings.Contains(err.Error(), `"a"`) {
		t.Errorf("zero hunk: lines %v, error = %v, want one naming the file", set, err)
	}
}

func TestParseDiffHunkContents(t *testing.T) {
	const del = "diff --git a/gone b/gone\ndeleted file mode 100644\nindex 1111111..0000000\n--- a/gone\n+++ /dev/null\n"
	for _, tc := range []struct{ name, patch, want string }{
		{"zero header", modHead + "@@ -0,0 +0,0 @@\n", `"a"`},
		{"zero header after a good hunk", modHead + "@@ -1 +1 @@\n-a\n+b\n@@ -5,0 +5,0 @@\n", ""},
		{"zero header with other starts", modHead + "@@ -7,0 +9,0 @@\n", `"a"`},
		{"zero header in a deletion", del + "@@ -0,0 +0,0 @@\n", `"gone"`},
		{"context only", modHead + "@@ -1 +1 @@\n same\n", `"a"`},
		{"context only before a good hunk", modHead + "@@ -1 +1 @@\n same\n@@ -5 +5 @@\n-a\n+b\n", `"a"`},
		// Hunk bodies must hold what the header states.
		{"old side short", modHead + "@@ -1,2 +1 @@\n-a\n+b\n", ""},
		{"new side short", modHead + "@@ -1 +1,2 @@\n-a\n+b\n", ""},
		{"old side long", modHead + "@@ -1 +1 @@\n-a\n-b\n+c\n", ""},
		{"new side long", modHead + "@@ -1 +1 @@\n-a\n+b\n+c\n", ""},
		{"short before the next hunk", modHead + "@@ -1,2 +1,2 @@\n-a\n+b\n@@ -5 +5 @@\n-c\n+d\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set, err := ParseDiff(strings.NewReader(tc.patch))
			if err == nil {
				t.Fatalf("expected error, got %v", set)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not name %s", err, tc.want)
			}
		})
	}
}

func TestPatchLineCounts(t *testing.T) {
	_, records, err := parsePatch(strings.NewReader(modHead +
		"@@ -1,2 +1 @@\n-a\n-+++ b\n+c\n\\ No newline at end of file\n@@ -9,0 +9,3 @@\n+d\n+--- e\n+\n"))
	if err != nil {
		t.Fatal(err)
	}
	if r := records[0]; r.added != 4 || r.removed != 2 {
		t.Errorf("added, removed = %d, %d; want 4, 2", r.added, r.removed)
	}
}

func TestParseNumstat(t *testing.T) {
	got, err := parseNumstat([]byte("1\t2\ta\x000\t0\t\x00old\x00new\x00-\t-\tbin\x0012\t0\tt\tab\nnl \"q\xff\x00" +
		"-\t-\t\x00x\x00y\x00"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]lineCount{
		"a":                 {added: 1, deleted: 2, oldPath: "a"},
		"new":               {oldPath: "old"},
		"bin":               {binary: true, oldPath: "bin"},
		"t\tab\nnl \"q\xff": {added: 12, oldPath: "t\tab\nnl \"q\xff"},
		"y":                 {binary: true, oldPath: "x"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %#v, want %#v", got, want)
	}
	if got, err := parseNumstat(nil); err != nil || len(got) != 0 {
		t.Errorf("empty output: %v, %v", got, err)
	}

	for _, tc := range []struct{ name, in string }{
		{"missing NUL", "1\t2\ta"},
		{"missing NUL on the last entry", "1\t2\ta\x001\t2\tb"},
		{"missing field", "1\ta\x00"},
		{"no tabs", "a\x00"},
		{"empty entry", "\x00"},
		{"extra field", "1\t2\ta\x00extra\x00"},
		{"extra count", "1\t2 3\ta\x00"},
		{"negative", "-1\t2\ta\x00"},
		{"plus sign", "+1\t2\ta\x00"},
		{"plus sign on deletions", "1\t+2\ta\x00"},
		{"leading space", " 1\t2\ta\x00"},
		{"trailing space", "1\t2 \ta\x00"},
		{"spaces for tabs", "1 2 a\x00"},
		{"empty count", "\t2\ta\x00"},
		{"hexadecimal", "0x1\t2\ta\x00"},
		{"one dash", "-\t2\ta\x00"},
		{"other dash", "2\t-\ta\x00"},
		{"empty path", "1\t2\t\x00"},
		{"duplicate path", "1\t2\ta\x001\t2\ta\x00"},
		{"duplicate rename target", "1\t2\ta\x000\t0\t\x00b\x00a\x00"},
		{"trailing bytes", "1\t2\ta\x00x"},
		{"trailing NUL", "1\t2\ta\x00\x00"},
		{"trailing newline", "1\t2\ta\x00\n"},
		{"huge number", "99999999999999999999999999\t2\ta\x00"},
		{"over the limit", "1\t" + strconv.Itoa(maxCount+1) + "\ta\x00"},
		{"rename without new path", "0\t0\t\x00old\x00"},
		{"rename with empty new path", "0\t0\t\x00old\x00\x00"},
		{"rename with empty old path", "0\t0\t\x00\x00new\x00"},
		{"rename without paths", "0\t0\t\x00"},
	} {
		if got, err := parseNumstat([]byte(tc.in)); err == nil {
			t.Errorf("%s: accepted %q as %v", tc.name, tc.in, got)
		}
	}
}

func TestMatchCounts(t *testing.T) {
	_, records, err := parsePatch(strings.NewReader(modHead + "@@ -1 +1,2 @@\n-a\n+b\n+c\n"))
	if err != nil {
		t.Fatal(err)
	}
	patch, err := countRecords(records)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, stat string
		ok         bool
	}{
		{"equal", "2\t1\ta\x00", true},
		{"added differs", "3\t1\ta\x00", false},
		{"removed differs", "2\t2\ta\x00", false},
		{"binary", "-\t-\ta\x00", false},
		{"no entry", "", false},
		{"other path", "2\t1\tb\x00", false},
		{"entry without record", "2\t1\ta\x000\t0\tb\x00", false},
		{"rename entry", "2\t1\t\x00z\x00a\x00", false},
	} {
		stat, err := parseNumstat([]byte(tc.stat))
		if err != nil {
			t.Fatal(err)
		}
		_, err = matchCounts(patch, stat)
		if (err == nil) != tc.ok {
			t.Errorf("%s: error = %v", tc.name, err)
		}
	}
	if _, err := countRecords(append(records, records[0])); err == nil {
		t.Error("repeated record accepted")
	}
}

// Compute fails when the patch, or the counts, are not the whole answer.
func TestComputePatchNumstatMismatchIsError(t *testing.T) {
	t.Parallel()
	needGit(t)
	const (
		hunk1 = "@@ -2 +2 @@\n-line2\n+two\n"
		hunk2 = "@@ -8 +8 @@\n-line8\n+eight\n"
		recB  = "diff --git a/b b/b\nindex 1111111..2222222 100644\n--- a/b\n+++ b/b\n@@ -1 +1 @@\n-x\n+y\n"
		full  = modHead + hunk1 + hunk2 + recB
		stat  = "2\t2\ta\x001\t1\tb\x00"
	)
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			dir := t.TempDir()
			git(t, dir, "init", "-q", "-b", "main", "--object-format="+format)
			a := numbered(10, "line")
			base := commitEntries(t, dir, []entry{file("a", a), file("b", "x\n")})
			changed := strings.Replace(strings.Replace(a, "line2\n", "two\n", 1), "line8\n", "eight\n", 1)
			head := commitEntries(t, dir, []entry{file("a", changed), file("b", "y\n")})
			opt := Options{Dir: dir, Base: base, Head: head}

			res := compute(t, opt)
			if got := linesOf(res.Lines, "a"); !reflect.DeepEqual(got, []int{2, 8}) {
				t.Fatalf("lines = %v", got)
			}
			for _, ok := range []struct{ marker, output string }{{"--unified=0", full}, {"--numstat", stat}} {
				opt.GitPath = fakeGitOutput(t, ok.marker, ok.output)
				compute(t, opt)
			}

			fails := func(name, want, marker, output string) {
				t.Helper()
				opt.GitPath = fakeGitOutput(t, marker, output)
				res, err := Compute(context.Background(), opt)
				if err == nil || res != nil {
					t.Errorf("%s: result %v, error %v", name, res, err)
				} else if !strings.Contains(err.Error(), want) {
					t.Errorf("%s: error %q lacks %q", name, err, want)
				}
			}
			fails("last hunk dropped", `incomplete patch for "a"`, "--unified=0", modHead+hunk1+recB)
			fails("first hunk dropped", `incomplete patch for "a"`, "--unified=0", modHead+hunk2+recB)
			fails("zero hunk", `"a"`, "--unified=0", modHead+"@@ -0,0 +0,0 @@\n"+recB)
			fails("file record dropped", "name-status", "--unified=0", modHead+hunk1+hunk2)
			fails("added count off by one", `"a"`, "--numstat", "3\t2\ta\x001\t1\tb\x00")
			fails("removed count off by one", `"a"`, "--numstat", "2\t3\ta\x001\t1\tb\x00")
			fails("count one lower", `"b"`, "--numstat", "2\t2\ta\x000\t1\tb\x00")
			fails("numstat entry missing", `"b"`, "--numstat", "2\t2\ta\x00")
			fails("numstat entry extra", `"c"`, "--numstat", stat+"0\t0\tc\x00")
			fails("numstat entry repeated", "twice", "--numstat", stat+"1\t1\tb\x00")
			fails("numstat binary", "binary", "--numstat", "-\t-\ta\x001\t1\tb\x00")
			fails("numstat empty", `"a"`, "--numstat", "")
			fails("numstat cut", "truncated", "--numstat", strings.TrimSuffix(stat, "\x00"))

			// A file record and its status both missing: only numstat is left.
			opt.GitPath = fakeGitOutput(t, "--name-status", "M\x00a\x00")
			opt.GitPath = fakeGitOutputOver(t, opt.GitPath, "--unified=0", modHead+hunk1+hunk2)
			if _, err := Compute(context.Background(), opt); err == nil || !strings.Contains(err.Error(), `numstat lists "b"`) {
				t.Errorf("record and status dropped: error = %v", err)
			}
		})
	}
}

// The sides of a type change are checked one by one: here the patch loses a
// line on each, so that the difference in length stays right.
func TestComputeTypeChangeSides(t *testing.T) {
	t.Parallel()
	needGit(t)
	const (
		delFull  = "diff --git a/t b/t\ndeleted file mode 120000\nindex 1111111..0000000\n--- a/t\n+++ /dev/null\n@@ -1 +0,0 @@\n-y\n\\ No newline at end of file\n"
		newFull  = "diff --git a/t b/t\nnew file mode 100644\nindex 0000000..2222222\n--- /dev/null\n+++ b/t\n@@ -0,0 +1 @@\n+x\n"
		delEmpty = "diff --git a/t b/t\ndeleted file mode 120000\nindex e69de29..0000000\n"
		newEmpty = "diff --git a/t b/t\nnew file mode 100644\nindex 0000000..e69de29\n"
	)
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			dir := t.TempDir()
			git(t, dir, "init", "-q", "-b", "main", "--object-format="+format)
			base := commitEntries(t, dir, []entry{link("t", "y")})
			head := commitEntries(t, dir, []entry{file("t", "x\n")})
			opt := Options{Dir: dir, Base: base, Head: head, GitPath: fakeGitOutput(t, "--unified=0", delFull+newFull)}
			compute(t, opt)
			for name, patch := range map[string]string{
				"both sides emptied": delEmpty + newEmpty,
				"addition emptied":   delFull + newEmpty,
				"deletion emptied":   delEmpty + newFull,
			} {
				opt.GitPath = fakeGitOutput(t, "--unified=0", patch)
				if res, err := Compute(context.Background(), opt); err == nil {
					t.Errorf("%s: accepted, lines %v", name, res.Lines)
				}
			}
		})
	}
}

// Type changes of paths that look like pathspecs or options, and more of them
// than one command line batch holds.
func TestComputeManyTypeChanges(t *testing.T) {
	t.Parallel()
	needGit(t)
	dir := newRepo(t)
	names := []string{"*", "?", "[a]", "a", ":(top)x", ":!a", "-x", "--", "tab\there", "nl\nhere", "bad\xff", "q\" '"}
	names = portableNames(names)
	for i := range 90 {
		names = append(names, strings.Repeat("n", 200)+strconv.Itoa(i))
	}
	var before, after []entry
	for i, n := range names {
		before = append(before, file(n, numbered(i%3+1, "l")))
		after = append(after, link(n, "target"))
	}
	base := commitEntries(t, dir, before)
	head := commitEntries(t, dir, after)
	res := compute(t, Options{Dir: dir, Base: base, Head: head})
	if len(res.Lines) != len(names) {
		t.Fatalf("%d paths, want %d", len(res.Lines), len(names))
	}
	for _, n := range names {
		if got := linesOf(res.Lines, n); !reflect.DeepEqual(got, []int{1}) {
			t.Errorf("%q: lines = %v", n, got)
		}
	}
}

// Two separated hunks in paths with unusual bytes pass the count check.
func TestComputeOddPathsCounted(t *testing.T) {
	t.Parallel()
	needGit(t)
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			dir := t.TempDir()
			git(t, dir, "init", "-q", "-b", "main", "--object-format="+format)
			names := []string{"has space", "tab\there", "nl\nhere", "q\"uote'", "bad\xff\xfe", "1\t2\t3", "-\t-\tx"}
			renameFrom, renameTo := "from\t\n\xff", "to \"\n\t\xfe"
			if runtime.GOOS == "windows" {
				names, renameFrom, renameTo = portableNames(names), "from x", "to y"
			}
			a := numbered(10, "line")
			changed := strings.Replace(strings.Replace(a, "line2\n", "two\n", 1), "line8\n", "eight\nmore\n", 1)
			var before, after []entry
			for _, n := range names {
				before = append(before, file(n, a))
				after = append(after, file(n, changed))
			}
			// A rename with an edit between unusual names.
			big := numbered(30, "keep")
			before = append(before, file(renameFrom, big))
			after = append(after, file(renameTo, big+"z\n"))
			base := commitEntries(t, dir, before)
			head := commitEntries(t, dir, after)
			res := compute(t, Options{Dir: dir, Base: base, Head: head})
			for _, n := range names {
				if got := linesOf(res.Lines, n); !reflect.DeepEqual(got, []int{2, 8, 9}) {
					t.Errorf("%q: lines = %v", n, got)
				}
			}
			if got := linesOf(res.Lines, renameTo); !reflect.DeepEqual(got, []int{31}) {
				t.Errorf("rename: lines = %v", got)
			}
		})
	}
}

// numstat ignores --text, so attributes and size limits that make git call a
// file binary are overridden.
func TestComputeCountsFilesGitCallsBinary(t *testing.T) {
	t.Parallel()
	needGit(t)
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			dir := t.TempDir()
			git(t, dir, "init", "-q", "-b", "main", "--object-format="+format)
			write(t, dir, ".gitattributes", "* binary\n")
			write(t, dir, "nulbyte", "a\x00\nb\n")
			write(t, dir, "txt", "a\nb\n")
			write(t, dir, "moved", numbered(30, "keep\x00"))
			base := commit(t, dir, "base")
			write(t, dir, "nulbyte", "a\x00\nc\n")
			write(t, dir, "txt", "a\nc\n")
			git(t, dir, "mv", "moved", "moved2")
			write(t, dir, "moved2", numbered(30, "keep\x00")+"z\n")
			head := commit(t, dir, "head")

			attrs := t.TempDir()
			write(t, attrs, "attributes", "* binary\n")
			git(t, dir, "config", "core.attributesFile", attrs+"/attributes")
			git(t, dir, "config", "core.bigFileThreshold", "1")
			git(t, dir, "config", "diff.default.binary", "true")

			for _, h := range []string{head, ""} {
				res := compute(t, Options{Dir: dir, Base: base, Head: h})
				for p, want := range map[string][]int{"nulbyte": {2}, "txt": {2}, "moved2": {31}} {
					if got := linesOf(res.Lines, p); !reflect.DeepEqual(got, want) {
						t.Errorf("head %q, %s: lines = %v, want %v", h, p, got, want)
					}
				}
			}

			// .git/info/attributes is not read by git.
			write(t, dir, ".git/info/attributes", "txt binary\nnulbyte -diff\n")
			for _, h := range []string{head, ""} {
				res := compute(t, Options{Dir: dir, Base: base, Head: h})
				for p, want := range map[string][]int{"nulbyte": {2}, "txt": {2}, "moved2": {31}} {
					if got := linesOf(res.Lines, p); !reflect.DeepEqual(got, want) {
						t.Errorf("info/attributes, head %q, %s: lines = %v, want %v", h, p, got, want)
					}
				}
			}
		})
	}
}
