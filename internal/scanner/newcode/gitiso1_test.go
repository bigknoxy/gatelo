package newcode

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// Git must never read the configuration of the analysed checkout.

var objectFormats = []string{"sha1", "sha256"}

func initRepo(t *testing.T, format string) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main", "--object-format="+format)
	return dir
}

// isoRepo commits changes of several kinds on top of a base commit and leaves
// an untracked file and an uncommitted edit in the working tree.
func isoRepo(t *testing.T, format string) (dir, base, head string) {
	t.Helper()
	dir = initRepo(t, format)
	write(t, dir, "a.txt", numbered(5, "line"))
	write(t, dir, "old.txt", numbered(10, "keep"))
	write(t, dir, "sub/b.txt", "b\n")
	write(t, dir, "wt.txt", "w\n")
	base = commit(t, dir, "base")
	write(t, dir, "a.txt", "line1\nCHANGED\nline3\nline4\nline5\nline6\n")
	git(t, dir, "mv", "old.txt", "renamed.txt")
	write(t, dir, "renamed.txt", strings.Replace(numbered(10, "keep"), "keep3\n", "EDITED\n", 1))
	write(t, dir, "späce dir/fü.txt", "u1\nu2\n")
	write(t, dir, "sub/b.txt", "b\nc\n")
	head = commit(t, dir, "head")
	write(t, dir, "wt.txt", "w\nuncommitted\n")
	write(t, dir, "sub/untracked.txt", "x\n")
	return dir, base, head
}

// bothModes computes in working-tree and in commit mode.
func bothModes(t *testing.T, dir, base, head string) []*Result {
	t.Helper()
	return []*Result{
		compute(t, Options{Dir: dir, Base: base}),
		compute(t, Options{Dir: dir, Base: base, Head: head}),
	}
}

func wantIsoLines(t *testing.T, results []*Result) {
	t.Helper()
	for i, res := range results {
		for p, want := range map[string][]int{
			"a.txt": {2, 6}, "renamed.txt": {3}, "späce dir/fü.txt": {1, 2},
		} {
			if got := linesOf(res.Lines, p); !reflect.DeepEqual(got, want) {
				t.Errorf("mode %d, %s: lines = %v, want %v", i, p, got, want)
			}
		}
		if !reflect.DeepEqual(res.Renames, map[string]string{"old.txt": "renamed.txt"}) {
			t.Errorf("mode %d: renames %v", i, res.Renames)
		}
	}
	wantWholeFileNew(t, results[0], "wt.txt")
	wantWholeFileNew(t, results[0], "sub/untracked.txt")
	if len(results[0].Lines) != 6 {
		t.Errorf("working tree lines: %v", results[0].Lines)
	}
}

// script writes a shell program that creates marker and then runs body.
func script(t *testing.T, path, marker, body string) {
	t.Helper()
	if err := writeExecutable(path, []byte("#!/bin/sh\n: >>'"+marker+"'\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func wantNoFile(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("%s exists: a program of the checkout ran (err %v)", path, err)
	}
}

// a. An include in the checkout's configuration is not followed.
func TestIsolationSentinelInclude(t *testing.T) {
	t.Parallel()
	needGit(t)
	for _, format := range objectFormats {
		t.Run(format, func(t *testing.T) {
			dir, base, head := isoRepo(t, format)
			outside := filepath.Join(t.TempDir(), "outside.config")
			git(t, dir, "config", "include.path", filepath.ToSlash(outside))
			if err := os.WriteFile(outside, []byte("[malformed\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("git", "-C", dir, "status").CombinedOutput(); err == nil {
				t.Fatalf("sentinel include does not break plain git:\n%s", out)
			}
			wantIsoLines(t, bothModes(t, dir, base, head))
		})
	}
}

// b. No key of the checkout's configuration changes the result or runs a
// program.
func TestIsolationIgnoresCheckoutConfig(t *testing.T) {
	t.Parallel()
	needGit(t)
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	for _, format := range objectFormats {
		t.Run(format, func(t *testing.T) {
			dir, base, head := isoRepo(t, format)
			tools := t.TempDir()
			marker := filepath.Join(tools, "marker")
			program := filepath.Join(tools, "program.sh")
			script(t, program, marker, "exit 0")
			hooks := filepath.Join(tools, "hooks")
			if err := os.Mkdir(hooks, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, h := range []string{"post-index-change", "reference-transaction", "fsmonitor-watchman"} {
				script(t, filepath.Join(hooks, h), marker, "exit 0")
			}
			attrs := filepath.Join(tools, "attributes")
			write(t, tools, "attributes", "* binary\n* -diff\n")
			clean := bothModes(t, dir, base, head)
			wantIsoLines(t, clean)

			config := filepath.Join(dir, ".git", "config")
			original := readFile(t, config)
			for _, kv := range [][2]string{
				{"diff.noprefix", "true"},
				{"diff.external", program},
				{"core.attributesFile", attrs},
				{"diff.orderFile", filepath.Join(tools, "no-such-order-file")},
				{"core.worktree", t.TempDir()},
				{"core.hooksPath", hooks},
				{"core.fsmonitor", program},
				{"diff.renames", "false"},
				{"diff.algorithm", "histogram"},
				{"core.quotepath", "on"},
			} {
				t.Run(kv[0], func(t *testing.T) {
					git(t, dir, "config", kv[0], kv[1])
					defer write(t, dir, ".git/config", original)
					got := bothModes(t, dir, base, head)
					for i := range got {
						if !reflect.DeepEqual(got[i], clean[i]) {
							t.Errorf("mode %d changed:\n%+v\n%+v", i, clean[i], got[i])
						}
					}
					wantNoFile(t, marker)
				})
			}
		})
	}
}

// c. .git/info/attributes is not read, and no ignore file of the checkout
// hides an untracked file.
func TestIsolationIgnoresInfoFiles(t *testing.T) {
	t.Parallel()
	needGit(t)
	for _, format := range objectFormats {
		t.Run(format, func(t *testing.T) {
			dir, base, head := isoRepo(t, format)
			clean := bothModes(t, dir, base, head)
			write(t, dir, ".git/info/attributes", "a.txt -diff\nrenamed.txt binary\n*.txt -diff\n")
			write(t, dir, ".git/info/exclude", "untracked.txt\n")
			if out := git(t, dir, "check-attr", "diff", "a.txt"); !strings.HasSuffix(out, "unset") {
				t.Fatalf("info/attributes not honoured by plain git: %s", out)
			}
			got := bothModes(t, dir, base, head)
			for i := range got {
				if !reflect.DeepEqual(got[i], clean[i]) {
					t.Errorf("mode %d changed:\n%+v\n%+v", i, clean[i], got[i])
				}
			}
			write(t, dir, "sub/.gitignore", "untracked.txt\n")
			wantWholeFileNew(t, compute(t, Options{Dir: dir, Base: base}), "sub/untracked.txt")
		})
	}
}

// d. A linked worktree, a relative gitdir file and a subdirectory work.
func TestIsolationLayouts(t *testing.T) {
	t.Parallel()
	needGit(t)
	for _, format := range objectFormats {
		t.Run(format, func(t *testing.T) {
			dir, base, head := isoRepo(t, format)
			check := func(t *testing.T, top string) {
				t.Helper()
				results := bothModes(t, top, base, head)
				wantIsoLines(t, results)
				if results[0].HeadSHA != head || results[0].Prefix != "" || !hasKey(results[0].KnownPaths, "sub/untracked.txt") {
					t.Errorf("top: head %s prefix %q known %v", results[0].HeadSHA, results[0].Prefix, results[0].KnownPaths)
				}
				sub := bothModes(t, filepath.Join(top, "sub"), base, head)
				wantIsoLines(t, sub)
				if sub[0].Prefix != "sub/" || sub[1].Prefix != "" {
					t.Errorf("prefixes %q %q", sub[0].Prefix, sub[1].Prefix)
				}
				if want := map[string]struct{}{"b.txt": {}, "untracked.txt": {}}; !reflect.DeepEqual(sub[0].KnownPaths, want) {
					t.Errorf("known paths %v", sub[0].KnownPaths)
				}
			}
			t.Run("main", func(t *testing.T) { check(t, dir) })
			t.Run("linked worktree", func(t *testing.T) {
				wt := filepath.Join(t.TempDir(), "wt")
				git(t, dir, "worktree", "add", "-q", "-b", "side", wt, head)
				write(t, wt, "wt.txt", "w\nuncommitted\n")
				write(t, wt, "sub/untracked.txt", "x\n")
				check(t, wt)
				// Its own HEAD, not that of the main worktree.
				git(t, wt, "checkout", "-q", "--detach", base)
				if res := compute(t, Options{Dir: wt, Base: base}); res.HeadSHA != base {
					t.Errorf("worktree HEAD %s, want %s", res.HeadSHA, base)
				}
			})
			t.Run("relative gitdir file", func(t *testing.T) {
				moved := filepath.Join(filepath.Dir(dir), "moved-"+format+".git")
				if err := os.Rename(filepath.Join(dir, ".git"), moved); err != nil {
					t.Fatal(err)
				}
				write(t, dir, ".git", "gitdir: ../"+filepath.Base(moved)+"\n")
				check(t, dir)
			})
		})
	}
}

func wantComputeError(t *testing.T, opt Options, parts ...string) {
	t.Helper()
	res, err := Compute(context.Background(), opt)
	if err == nil {
		t.Errorf("%+v: expected an error, got lines %v", opt, res.Lines)
		return
	}
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("%+v: error %q lacks %q", opt, err, p)
		}
	}
}

func TestIsolationRejectsLayouts(t *testing.T) {
	t.Parallel()
	needGit(t)
	t.Run("bare", func(t *testing.T) {
		dir := t.TempDir()
		git(t, dir, "init", "-q", "--bare")
		wantComputeError(t, Options{Dir: dir, Base: "HEAD"}, "not a git repository")
	})
	for name, breakIt := range map[string]func(t *testing.T, dir, moved string){
		"symlinked .git": func(t *testing.T, dir, moved string) {
			if err := os.Symlink(moved, filepath.Join(dir, ".git")); err != nil {
				t.Skip("symlinks unavailable:", err)
			}
		},
		"trailing garbage": func(t *testing.T, dir, moved string) {
			write(t, dir, ".git", "gitdir: "+moved+"\nmore\n")
		},
		"no prefix": func(t *testing.T, dir, moved string) {
			write(t, dir, ".git", moved+"\n")
		},
		"missing objects": func(t *testing.T, dir, moved string) {
			write(t, dir, ".git", "gitdir: "+moved+"\n")
			if err := os.Rename(filepath.Join(moved, "objects"), filepath.Join(moved, "gone")); err != nil {
				t.Fatal(err)
			}
		},
		"reftable": func(t *testing.T, dir, moved string) {
			write(t, dir, ".git", "gitdir: "+moved+"\n")
			write(t, moved, "reftable/tables.list", "")
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, base, _ := addedLineRepo(t)
			moved := filepath.Join(t.TempDir(), "moved.git")
			if err := os.Rename(filepath.Join(dir, ".git"), moved); err != nil {
				t.Fatal(err)
			}
			breakIt(t, dir, moved)
			wantComputeError(t, Options{Dir: dir, Base: base})
		})
	}
	t.Run("inside the git directory", func(t *testing.T) {
		dir, base, head := addedLineRepo(t)
		wantComputeError(t, Options{Dir: filepath.Join(dir, ".git", "refs"), Base: base, Head: head}, "not part of a working tree")
	})
}

// e. Accepted forms of Base and Head.
func TestIsolationResolvesRefs(t *testing.T) {
	t.Parallel()
	needGit(t)
	for _, format := range objectFormats {
		t.Run(format, func(t *testing.T) {
			dir := initRepo(t, format)
			write(t, dir, "a.go", "package a\n")
			base := commit(t, dir, "base")
			write(t, dir, "a.go", "package a\nconst k = 1\n")
			head := commit(t, dir, "add line")
			git(t, dir, "branch", "-q", "feature", base)
			git(t, dir, "branch", "-q", "tip", head)
			git(t, dir, "tag", "light", base)
			git(t, dir, "tag", "-a", "-m", "annotated", "annotated", base)
			git(t, dir, "update-ref", "refs/remotes/origin/main", base)
			git(t, dir, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
			git(t, dir, "symbolic-ref", "refs/heads/alias", "refs/heads/feature")

			accepted := func(t *testing.T) {
				for _, name := range []string{
					base, strings.ToUpper(base), "feature", "heads/feature", "refs/heads/feature",
					"light", "annotated", "refs/tags/annotated", "origin/main", "origin", "alias",
				} {
					res := compute(t, Options{Dir: dir, Base: name, Head: head})
					if res.BaseSHA != base || !reflect.DeepEqual(linesOf(res.Lines, "a.go"), []int{2}) {
						t.Errorf("Base %q: %s %v", name, res.BaseSHA, res.Lines)
					}
					res = compute(t, Options{Dir: dir, Base: base, Head: name})
					if res.HeadSHA != base {
						t.Errorf("Head %q: %s", name, res.HeadSHA)
					}
				}
				for _, name := range []string{"HEAD", "main", "tip"} {
					if res := compute(t, Options{Dir: dir, Base: base, Head: name}); res.HeadSHA != head {
						t.Errorf("Head %q: %s", name, res.HeadSHA)
					}
				}
				if res := compute(t, Options{Dir: dir, Base: "HEAD"}); res.BaseSHA != head || res.HeadSHA != head {
					t.Errorf("HEAD: %s %s", res.BaseSHA, res.HeadSHA)
				}
			}
			t.Run("loose", accepted)
			t.Run("packed", func(t *testing.T) {
				git(t, dir, "pack-refs", "--all")
				if _, err := os.Stat(filepath.Join(dir, ".git", "refs", "tags", "light")); !os.IsNotExist(err) {
					t.Fatal("refs were not packed:", err)
				}
				accepted(t)
			})
			t.Run("detached HEAD", func(t *testing.T) {
				git(t, dir, "checkout", "-q", "--detach", base)
				defer git(t, dir, "checkout", "-q", "main")
				if res := compute(t, Options{Dir: dir, Base: "HEAD"}); res.HeadSHA != base {
					t.Errorf("HEAD %s", res.HeadSHA)
				}
			})
			t.Run("revision syntax", func(t *testing.T) {
				for _, name := range []string{
					"HEAD~1", "main^", "main^{tree}", "main@{upstream}", "main@{0}", "main..tip",
					"x/../heads/main", "ma\x01in", "ma\x7fin", "main:a.go", "ma in", "mai?", "mai*",
					"m[a]in", `refs\heads\main`, "refs//heads/main", "main/", "/main", ".main",
					"refs/heads/.", "main.lock",
				} {
					wantComputeError(t, Options{Dir: dir, Base: name, Head: head}, "is not a ref name", "pass a full commit ID")
					wantComputeError(t, Options{Dir: dir, Base: base, Head: name}, "is not a ref name")
				}
			})
			t.Run("unknown names", func(t *testing.T) {
				for _, name := range []string{base[:8], base[:len(base)-1], "no-such-branch", "config", "refs/heads"} {
					wantComputeError(t, Options{Dir: dir, Base: name, Head: head}, "pass a full commit ID")
				}
			})
			t.Run("not a commit", func(t *testing.T) {
				wantComputeError(t, Options{Dir: dir, Base: git(t, dir, "rev-parse", head+"^{tree}"), Head: head}, "cannot resolve")
			})
			t.Run("symlinked ref leaves the git directory", func(t *testing.T) {
				outside := t.TempDir()
				write(t, outside, "ref", base+"\n")
				if err := os.Symlink(filepath.Join(outside, "ref"), filepath.Join(dir, ".git", "refs", "heads", "outside")); err != nil {
					t.Skip("symlinks unavailable:", err)
				}
				wantComputeError(t, Options{Dir: dir, Base: "outside", Head: head}, `cannot resolve "outside"`)
				if err := os.Symlink(outside, filepath.Join(dir, ".git", "refs", "away")); err != nil {
					t.Fatal(err)
				}
				wantComputeError(t, Options{Dir: dir, Base: "away/ref", Head: head}, `cannot resolve "away/ref"`)
			})
			t.Run("bad ref files", func(t *testing.T) {
				for name, content := range map[string]string{
					"loop1":     "ref: refs/heads/loop2\n",
					"loop2":     "ref: refs/heads/loop1\n",
					"escape":    "ref: refs/../../x\n",
					"notrefs":   "ref: config\n",
					"dangling":  "ref: refs/heads/nothing\n",
					"short":     base[:12] + "\n",
					"nonewline": base,
					"twolines":  base + "\n" + base + "\n",
					"large":     base + "\n" + strings.Repeat("x", maxRefFile),
				} {
					write(t, dir, ".git/refs/heads/"+name, content)
				}
				for name, part := range map[string]string{
					"loop1": "nested more than", "escape": "bad target", "notrefs": "bad target",
					"dangling": "does not exist", "short": "malformed ref file", "nonewline": "malformed ref file",
					"twolines": "malformed ref file", "large": "larger than",
				} {
					wantComputeError(t, Options{Dir: dir, Base: name, Head: head}, part)
				}
			})
			t.Run("unresolvable HEAD", func(t *testing.T) {
				write(t, dir, ".git/HEAD", "ref: refs/heads/unborn\n")
				wantComputeError(t, Options{Dir: dir, Base: base, Head: head}, `cannot resolve "HEAD"`)
			})
		})
	}
}

// f. Shallow clones.
func TestIsolationShallowClone(t *testing.T) {
	t.Parallel()
	needGit(t)
	for _, format := range objectFormats {
		t.Run(format, func(t *testing.T) {
			origin := initRepo(t, format)
			write(t, origin, "a.go", "package a\n")
			commit(t, origin, "root")
			write(t, origin, "b.go", "package a\n")
			fork := commit(t, origin, "fork")
			git(t, origin, "checkout", "-q", "-b", "side")
			write(t, origin, "side.go", "package a\n")
			side := commit(t, origin, "side")
			git(t, origin, "checkout", "-q", "main")
			write(t, origin, "a.go", "package a\nconst k = 1\n")
			head := commit(t, origin, "head")
			clone := func(t *testing.T, depth string) string {
				dir := filepath.Join(t.TempDir(), "clone")
				url := "file://" + filepath.ToSlash(origin)
				out, err := exec.Command("git", "clone", "-q", "--depth="+depth, "--no-single-branch", url, dir).CombinedOutput()
				if err != nil {
					t.Fatal(err, string(out))
				}
				if got := git(t, dir, "rev-parse", "--is-shallow-repository"); got != "true" {
					t.Fatal("clone is not shallow")
				}
				return dir
			}
			t.Run("merge base kept", func(t *testing.T) {
				dir := clone(t, "2")
				for _, h := range []string{head, ""} {
					res := compute(t, Options{Dir: dir, Base: "origin/side", Head: h})
					if res.BaseSHA != fork || !reflect.DeepEqual(linesOf(res.Lines, "a.go"), []int{2}) {
						t.Errorf("head %q: base %s (want %s, side %s) %v", h, res.BaseSHA, fork, side, res.Lines)
					}
				}
			})
			t.Run("merge base cut off", func(t *testing.T) {
				dir := clone(t, "1")
				wantComputeError(t, Options{Dir: dir, Base: "origin/side"}, "too shallow", "fetch")
			})
			t.Run("malformed shallow file", func(t *testing.T) {
				dir := clone(t, "2")
				good := readFile(t, filepath.Join(dir, ".git", "shallow"))
				for _, bad := range []string{"garbage\n", good + "abc\n", good + "\n", strings.TrimSuffix(good, "\n")} {
					write(t, dir, ".git/shallow", bad)
					wantComputeError(t, Options{Dir: dir, Base: "origin/side"}, "malformed shallow file")
				}
				outside := filepath.Join(t.TempDir(), "shallow")
				if err := os.WriteFile(outside, []byte(good), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Join(dir, ".git", "shallow")); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, filepath.Join(dir, ".git", "shallow")); err != nil {
					t.Skip("symlinks unavailable:", err)
				}
				wantComputeError(t, Options{Dir: dir, Base: "origin/side"}, "shallow file")
			})
		})
	}
}

// g. The caller's environment does not reach git.
func TestIsolationIgnoresEnvironment(t *testing.T) {
	needGit(t)
	for _, format := range objectFormats {
		t.Run(format, func(t *testing.T) {
			dir, base, head := isoRepo(t, format)
			clean := bothModes(t, dir, base, head)
			tools := t.TempDir()
			marker := filepath.Join(tools, "marker")
			external := filepath.Join(tools, "external.sh")
			script(t, external, marker, "exit 0")
			broken := filepath.Join(tools, "broken.config")
			write(t, tools, "broken.config", "[malformed\n")
			t.Setenv("GIT_DIR", filepath.Join(tools, "no-such-dir"))
			t.Setenv("GIT_CONFIG_GLOBAL", broken)
			t.Setenv("GIT_CONFIG_COUNT", "1")
			t.Setenv("GIT_CONFIG_KEY_0", "include.path")
			t.Setenv("GIT_CONFIG_VALUE_0", broken)
			t.Setenv("GIT_EXTERNAL_DIFF", external)
			got := bothModes(t, dir, base, head)
			for i := range got {
				if !reflect.DeepEqual(got[i], clean[i]) {
					t.Errorf("mode %d changed:\n%+v\n%+v", i, clean[i], got[i])
				}
			}
			wantNoFile(t, marker)
		})
	}
}

// h. The private directory is mode 0700, outside the checkout, and removed.
func TestIsolationRemovesPrivateDirectory(t *testing.T) {
	needGit(t)
	dir, base, head := isoRepo(t, "sha1")
	tmp := t.TempDir()
	seen := filepath.Join(t.TempDir(), "seen")
	var wrapper string
	if runtime.GOOS != "windows" {
		real, err := exec.LookPath("git")
		if err != nil {
			t.Fatal(err)
		}
		wrapper = filepath.Join(t.TempDir(), "git")
		body := "#!/bin/sh\nprintf '%s\\n' \"$1\" >>'" + seen + "'\nls -ld \"${1#--git-dir=}/..\" >>'" + seen + ".mode'\nexec '" + real + "' \"$@\"\n"
		if err := writeExecutable(wrapper, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(key, tmp)
	}
	empty := func(when string) {
		t.Helper()
		entries, err := os.ReadDir(tmp)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Errorf("%s: left behind: %v", when, entries)
		}
	}
	compute(t, Options{Dir: dir, Base: base, GitPath: wrapper})
	empty("success")
	compute(t, Options{Dir: dir, Base: base, Head: head})
	empty("success in commit mode")
	wantComputeError(t, Options{Dir: dir, Base: strings.Repeat("a", 40)}, "cannot resolve")
	empty("unknown object")
	write(t, dir, ".git/index", "not an index, but long enough to be read as one")
	wantComputeError(t, Options{Dir: dir, Base: base}, "unreadable index")
	empty("bad index")

	if wrapper != "" {
		resolved, err := filepath.EvalSymlinks(tmp)
		if err != nil {
			t.Fatal(err)
		}
		for _, arg := range strings.Split(strings.TrimSpace(readFile(t, seen)), "\n") {
			if !strings.HasPrefix(arg, "--git-dir="+resolved+string(filepath.Separator)) {
				t.Errorf("first argument of git: %q", arg)
			}
		}
		for _, line := range strings.Split(strings.TrimSpace(readFile(t, seen+".mode")), "\n") {
			if !strings.HasPrefix(line, "drwx------") {
				t.Errorf("private directory: %q", line)
			}
		}
	}

	// A temporary directory inside the checkout is refused and left empty.
	inside := filepath.Join(dir, "tmp")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(key, inside)
	}
	wantComputeError(t, Options{Dir: dir, Base: base, Head: head}, "TMPDIR")
	tmp = inside
	empty("temporary directory inside the checkout")
}

// Split and sparse indexes are refused, and every index version is read.
func TestIsolationIndexFormats(t *testing.T) {
	t.Parallel()
	needGit(t)
	for _, format := range objectFormats {
		hexLen := 40
		if format == "sha256" {
			hexLen = 64
		}
		for _, variant := range []string{"v2", "v3", "v4", "long names", "long names v4"} {
			t.Run(format+"/"+variant, func(t *testing.T) {
				dir := initRepo(t, format)
				for _, n := range []string{"a", "bb", "ccc", "dddd", "eeeee", "ffffff", "ggggggg", "hhhhhhhh", "iiiiiiiii"} {
					write(t, dir, n, n+"\n")
				}
				commit(t, dir, "base")
				if strings.HasPrefix(variant, "long") {
					blob := git(t, dir, "rev-parse", "HEAD:a")
					for _, extra := range []string{"", "x", "xx"} {
						long := "l/" + strings.Repeat(strings.Repeat("n", 199)+"/", 21) + "f" + extra
						git(t, dir, "update-index", "--add", "--cacheinfo", "100644,"+blob+","+long)
					}
				}
				switch {
				case variant == "v3":
					write(t, dir, "intent", "i\n")
					git(t, dir, "add", "-N", "intent")
					git(t, dir, "update-index", "--skip-worktree", "bb")
				case strings.HasSuffix(variant, "v4"):
					git(t, dir, "update-index", "--index-version=4")
				}
				index := filepath.Join(dir, ".git", "index")
				if err := checkIndex(index, hexLen); err != nil {
					t.Fatal(err)
				}
				version := readFile(t, index)[7]
				want := byte(2)
				if variant == "v3" {
					want = 3
				} else if strings.HasSuffix(variant, "v4") {
					want = 4
				}
				if version != want {
					t.Fatalf("index version %d, want %d", version, want)
				}
				git(t, dir, "update-index", "--split-index")
				if err := checkIndex(index, hexLen); err == nil || !strings.Contains(err.Error(), "split index") {
					t.Errorf("split index: %v", err)
				}
				wantComputeError(t, Options{Dir: dir, Base: "HEAD"}, "split index", "--no-split-index")
				// Commit mode does not read the index.
				compute(t, Options{Dir: dir, Base: "HEAD", Head: "HEAD"})
				git(t, dir, "update-index", "--no-split-index")
				if err := checkIndex(index, hexLen); err != nil {
					t.Errorf("after --no-split-index: %v", err)
				}
			})
		}
		t.Run(format+"/sparse", func(t *testing.T) {
			dir := initRepo(t, format)
			write(t, dir, "in/a", "a\n")
			write(t, dir, "out/b", "b\n")
			commit(t, dir, "base")
			git(t, dir, "sparse-checkout", "init", "--cone", "--sparse-index")
			git(t, dir, "sparse-checkout", "set", "--sparse-index", "in")
			wantComputeError(t, Options{Dir: dir, Base: "HEAD"}, "sparse index", "--no-sparse-index")
			git(t, dir, "sparse-checkout", "reapply", "--no-sparse-index")
			compute(t, Options{Dir: dir, Base: "HEAD"})
		})
	}
}

func TestIndexExtensionsRejectsTruncation(t *testing.T) {
	needGit(t)
	dir, _, _ := addedLineRepo(t)
	whole := readFile(t, filepath.Join(dir, ".git", "index"))
	for _, n := range []int{0, 11, 12, 40, 80} {
		cut := whole[:n]
		if s, err := indexExtensions(bufio.NewReader(strings.NewReader(cut)), int64(len(cut)), 20); err == nil {
			t.Errorf("%d bytes: %q without error", n, s)
		}
	}
	if err := checkIndex(filepath.Join(dir, "no-index"), 40); err != nil {
		t.Errorf("missing index: %v", err)
	}
}
