package scancmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// These tests pin one property of --base: content of the analysed tree cannot
// make an engine finding that touches added or changed content count as not new.

func isolateGit(t *testing.T) {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
}

func commitTree(t *testing.T, root, msg string) string {
	t.Helper()
	git(t, root, "add", "-A")
	git(t, root, "commit", "-m", msg)
	return strings.TrimSpace(git(t, root, "rev-parse", "HEAD"))
}

func regionSARIF(t *testing.T, uri string, start, end int) string {
	t.Helper()
	region := `"startLine":` + strconv.Itoa(start)
	if end != 0 {
		region += `,"endLine":` + strconv.Itoa(end)
	}
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[{"ruleId":"leak","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + uri + `"},"region":{` + region + `}}}]}]}]}`
}

func wantOneNewFinding(t *testing.T, root, base, doc string) {
	t.Helper()
	calls := fakeEngine(t, emit(doc))
	code, out, errs := scan("--local", "--root", root, "--base", base, "--engine", "gitleaks")
	if code != 1 || *calls != 1 || !strings.Contains(out, "New-code findings: 1\n") || !strings.Contains(out, "Quality gate: FAILED") {
		t.Fatalf("code=%d calls=%d\nstdout:\n%s\nstderr:\n%s", code, *calls, out, errs)
	}
}

func TestBaseMultiLineFindingIsNew(t *testing.T) {
	// The frame is assembled so that this source file holds no key-like block.
	frame := func(body ...string) string {
		const dashes, label = "-----", " PRIVATE KEY"
		return dashes + "BEGIN" + label + dashes + "\n" + strings.Join(body, "\n") + "\n" + dashes + "END" + label + dashes + "\n"
	}
	for _, tc := range []struct {
		name       string
		start, end int
	}{
		{"match starts on unchanged line", 1, 4},
		{"end before start", 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateGit(t)
			root, _ := testRepo(t)
			write(t, root, "key.pem", frame("REPLACE_ME", "REPLACE_ME"))
			base := commitTree(t, root, "template")
			write(t, root, "key.pem", frame("not-a-real-key-body-one", "not-a-real-key-body-two"))
			commitTree(t, root, "fill body")
			wantOneNewFinding(t, root, base, regionSARIF(t, "key.pem", tc.start, tc.end))
		})
	}
}

// aliases reports whether the temp filesystem resolves other to a file created
// as name.
func aliases(t *testing.T, name, other string) bool {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, name, "x")
	_, err := os.Lstat(filepath.Join(dir, other))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// directoryCollision commits baseDir/readme.txt, then adds prDir/secret.env to
// the index only, clones, and has the engine report the on-disk spelling.
// wantOnDisk is the directory spelling the clone is expected to end up with.
func directoryCollision(t *testing.T, baseDir, prDir, wantOnDisk string) {
	t.Helper()
	isolateGit(t)
	root, _ := testRepo(t)
	git(t, root, "config", "core.precomposeunicode", "false") // keep index bytes as written
	if err := os.Mkdir(filepath.Join(root, baseDir), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, root, filepath.Join(baseDir, "readme.txt"), "docs\n")
	base := commitTree(t, root, "base directory")
	hash := exec.Command("git", "-C", root, "hash-object", "-w", "--stdin")
	hash.Stdin = strings.NewReader("TOKEN=placeholder\n")
	blob, err := hash.Output()
	if err != nil {
		t.Fatal(err)
	}
	git(t, root, "update-index", "--add", "--cacheinfo",
		"100644,"+strings.TrimSpace(string(blob))+","+prDir+"/secret.env")
	git(t, root, "commit", "-m", "add secret")
	clone := filepath.Join(t.TempDir(), "ci")
	if out, err := exec.Command("git", "clone", "-q", root, clone).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}

	entries, err := os.ReadDir(clone)
	if err != nil {
		t.Fatal(err)
	}
	onDisk := ""
	for _, e := range entries {
		if _, err := os.Stat(filepath.Join(clone, e.Name(), "secret.env")); err == nil {
			onDisk = e.Name()
		}
	}
	if onDisk != wantOnDisk {
		t.Fatalf("precondition: on-disk directory %+q, want %+q (index directory %+q)", onDisk, wantOnDisk, prDir)
	}
	tracked := git(t, clone, "-c", "core.quotepath=off", "-c", "core.precomposeunicode=false", "ls-files", "-z")
	if !strings.Contains(tracked, prDir+"/secret.env\x00") {
		t.Fatalf("precondition: index lacks %+q: %+q", prDir+"/secret.env", tracked)
	}
	wantOneNewFinding(t, clone, base, regionSARIF(t, onDisk+"/secret.env", 1, 0))
}

func TestBaseCaseCollisionIsNew(t *testing.T) {
	if !aliases(t, "probe", "PROBE") {
		t.Skip("case-sensitive filesystem")
	}
	directoryCollision(t, "Docs", "docs", "Docs")
}

func TestBaseUnicodeCollisionIsNew(t *testing.T) {
	const nfc, nfd = "café", "café"
	if !aliases(t, nfc, nfd) {
		t.Skip("normalisation-sensitive filesystem")
	}
	// The index sorts the decomposed spelling first, so checkout creates the
	// directory decomposed whichever side added it.
	t.Run("added path decomposed", func(t *testing.T) { directoryCollision(t, nfc, nfd, nfd) })
	t.Run("added path precomposed", func(t *testing.T) { directoryCollision(t, nfd, nfc, nfd) })
}

// cloneWithFilter clones origin with a repo-local filter "x", then makes name
// stat-dirty so that a Git worktree diff would run the clean filter on it.
func cloneWithFilter(t *testing.T, origin, name, clean, smudge string) string {
	t.Helper()
	clone := filepath.Join(t.TempDir(), "ci")
	out, err := exec.Command("git", "clone", "-q", "-c", "filter.x.clean="+clean, "-c", "filter.x.smudge="+smudge, origin, clone).CombinedOutput()
	if err != nil {
		t.Fatal(err, string(out))
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(clone, name), later, later); err != nil {
		t.Fatal(err)
	}
	return clone
}

func filterScript(t *testing.T, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script filter")
	}
	p := filepath.Join(t.TempDir(), "filter.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return "'" + p + "'"
}

func TestBaseCleanFilterCannotHideAddedLine(t *testing.T) {
	isolateGit(t)
	clean := filterScript(t, `cat >/dev/null
printf 'version placeholder\noid placeholder\nsize 10\n'`)
	root, _ := testRepo(t)
	write(t, root, ".gitattributes", "*.env filter=x\n")
	write(t, root, "secret.env", "one\ntwo\nthree\n")
	base := commitTree(t, root, "base") // no filter configured: raw blobs
	write(t, root, "secret.env", "one\ntwo\nthree\nTOKEN=placeholder\n")
	commitTree(t, root, "add secret")
	clone := cloneWithFilter(t, root, "secret.env", clean, "cat")
	if got, err := os.ReadFile(filepath.Join(clone, "secret.env")); err != nil || !strings.Contains(string(got), "TOKEN=") {
		t.Fatalf("precondition: checkout %q %v", got, err)
	}
	if d := git(t, clone, "diff", "--no-ext-diff", "--no-textconv", "--unified=0", base, "--", "secret.env"); strings.Contains(d, "+TOKEN=") {
		t.Fatalf("precondition: the clean filter does not hide the line from a worktree diff:\n%s", d)
	}
	wantOneNewFinding(t, clone, base, regionSARIF(t, "secret.env", 4, 0))
}

func TestBaseSmudgedContentIsNew(t *testing.T) {
	isolateGit(t)
	clean := filterScript(t, `sed '/^TOKEN=/d'`)
	smudge := filterScript(t, `cat
echo TOKEN=placeholder`)
	root, _ := testRepo(t)
	write(t, root, ".gitattributes", "*.env filter=x\n")
	write(t, root, "secret.env", "one\ntwo\n")
	base := commitTree(t, root, "base")
	write(t, root, "src.go", "package demo\nfunc other() {}\n")
	commitTree(t, root, "unrelated change")
	clone := cloneWithFilter(t, root, "secret.env", clean, smudge)
	if got, err := os.ReadFile(filepath.Join(clone, "secret.env")); err != nil || string(got) != "one\ntwo\nTOKEN=placeholder\n" {
		t.Fatalf("precondition: checkout %q %v", got, err)
	}
	if got := git(t, clone, "show", "HEAD:secret.env"); got != "one\ntwo\n" {
		t.Fatalf("precondition: blob %q", got)
	}
	wantOneNewFinding(t, clone, base, regionSARIF(t, "secret.env", 3, 0))
}
