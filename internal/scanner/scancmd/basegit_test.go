package scancmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests pin the --base property for findings without a line and for Git
// state outside the analysed tree: an engine finding on added or changed
// content counts as new code.

// pathOnlySARIF is a single finding on uri with the given physicalLocation
// members after artifactLocation. Gitleaks reports a rule that matches a file
// by name or type (pkcs12-file) with every region field set to zero.
func pathOnlySARIF(uri, region string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gitleaks"}},"results":[{"ruleId":"pkcs12-file","message":{"text":"pkcs12-file has detected secret for file ` + uri + `."},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + uri + `"}` + region + `}}]}]}]}`
}

var pathOnlyRegions = []struct{ name, region string }{
	{"start line zero", `,"region":{"startLine":0,"startColumn":0,"endLine":0,"endColumn":0,"snippet":{"text":"REDACTED"}}`},
	{"missing region", ``},
	{"region without lines", `,"region":{"snippet":{"text":"REDACTED"}}`},
}

func runPathOnly(t *testing.T, root, base, uri string) {
	t.Helper()
	for _, tc := range pathOnlyRegions {
		t.Run(tc.name, func(t *testing.T) {
			wantOneNewFinding(t, root, base, pathOnlySARIF(uri, tc.region))
		})
	}
}

// pathOnlyRepo returns a repository whose base commit holds keep.pfx. The
// working tree also changes src.go, so the new-code set is never empty.
func pathOnlyRepo(t *testing.T) (string, string) {
	t.Helper()
	isolateGit(t)
	root, _ := testRepo(t)
	write(t, root, "keep.pfx", "0\x01base-bundle\n")
	return root, commitTree(t, root, "base with bundle")
}

func TestBasePathOnlyFindingOnCommittedAddIsNew(t *testing.T) {
	root, base := pathOnlyRepo(t)
	write(t, root, "prod.pfx", "0\x01added-bundle\n")
	commitTree(t, root, "add bundle")
	runPathOnly(t, root, base, "prod.pfx")
}

func TestBasePathOnlyFindingOnCommittedEmptyAddIsNew(t *testing.T) {
	root, base := pathOnlyRepo(t)
	write(t, root, "empty.pfx", "")
	commitTree(t, root, "add empty file")
	runPathOnly(t, root, base, "empty.pfx")
}

func TestBasePathOnlyFindingOnCommittedRenameIsNew(t *testing.T) {
	root, base := pathOnlyRepo(t)
	git(t, root, "mv", "keep.pfx", "prod.pfx")
	commitTree(t, root, "rename bundle")
	runPathOnly(t, root, base, "prod.pfx")
}

func TestBasePathOnlyFindingOnCommittedChangeIsNew(t *testing.T) {
	root, base := pathOnlyRepo(t)
	write(t, root, "keep.pfx", "0\x01base-bundle\nreal-key\n")
	commitTree(t, root, "change bundle")
	runPathOnly(t, root, base, "keep.pfx")
}

func TestBasePathOnlyFindingOnWorktreeChangeIsNew(t *testing.T) {
	root, base := pathOnlyRepo(t)
	write(t, root, "keep.pfx", "0\x01replaced-with-real-key\n")
	runPathOnly(t, root, base, "keep.pfx")
}

func TestBasePathOnlyFindingOnUntrackedFileIsNew(t *testing.T) {
	root, base := pathOnlyRepo(t)
	write(t, root, "local.pfx", "x\n")
	runPathOnly(t, root, base, "local.pfx")
}

func TestBasePathOnlyFindingOnUnchangedFileIsNotNew(t *testing.T) {
	root, base := pathOnlyRepo(t)
	for _, tc := range pathOnlyRegions {
		t.Run(tc.name, func(t *testing.T) {
			calls := fakeEngine(t, emit(pathOnlySARIF("keep.pfx", tc.region)))
			code, out, errs := scan("--local", "--root", root, "--base", base, "--engine", "gitleaks")
			if code != 0 || *calls != 1 || !strings.Contains(out, "New-code findings: 0\n") || !strings.Contains(out, "Quality gate: PASSED") {
				t.Fatalf("code=%d calls=%d\nstdout:\n%s\nstderr:\n%s", code, *calls, out, errs)
			}
		})
	}
}

// subdirRepo commits sub/a.go at base and an added line on top, and returns
// the repository, the subdirectory and the base.
func subdirRepo(t *testing.T) (string, string, string) {
	t.Helper()
	isolateGit(t)
	root, _ := testRepo(t)
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, root, "sub/a.go", "package sub\n")
	base := commitTree(t, root, "base")
	write(t, root, "sub/a.go", "package sub\nconst token = \"x\"\n")
	commitTree(t, root, "add line")
	return root, sub, base
}

func TestBaseSubdirectoryRootAddedLineIsNew(t *testing.T) {
	_, sub, base := subdirRepo(t)
	wantOneNewFinding(t, sub, base, regionSARIF(t, "a.go", 2, 0))
}

func TestBaseDiffRelativeCannotHideAddedLine(t *testing.T) {
	t.Run("repository config", func(t *testing.T) {
		root, sub, base := subdirRepo(t)
		git(t, root, "config", "diff.relative", "true")
		wantOneNewFinding(t, sub, base, regionSARIF(t, "a.go", 2, 0))
	})
	t.Run("global config", func(t *testing.T) {
		_, sub, base := subdirRepo(t)
		global := filepath.Join(t.TempDir(), "gitconfig")
		if err := os.WriteFile(global, []byte("[diff]\n\trelative = true\n\tnoprefix = true\n\tsrcPrefix = x/\n\tdstPrefix = y/\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GIT_CONFIG_GLOBAL", global)
		wantOneNewFinding(t, sub, base, regionSARIF(t, "a.go", 2, 0))
	})
	// diff.noprefix wins over srcPrefix and dstPrefix in git, so these two
	// are also tried without it.
	t.Run("global prefix config", func(t *testing.T) {
		_, sub, base := subdirRepo(t)
		global := filepath.Join(t.TempDir(), "gitconfig")
		if err := os.WriteFile(global, []byte("[diff]\n\trelative = true\n\tsrcPrefix = x/\n\tdstPrefix = y/\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GIT_CONFIG_GLOBAL", global)
		wantOneNewFinding(t, sub, base, regionSARIF(t, "a.go", 2, 0))
	})
}

func TestBaseReplaceRefCannotHideAddedLine(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replace func(t *testing.T, root, base, head string)
	}{
		{"base replaced by head", func(t *testing.T, root, base, head string) {
			git(t, root, "replace", base, head)
		}},
		{"base replaced by parentless copy of head", func(t *testing.T, root, base, head string) {
			fake := strings.TrimSpace(git(t, root, "commit-tree", head+"^{tree}", "-m", "fake"))
			git(t, root, "replace", base, fake)
		}},
		{"replace refs from the environment", func(t *testing.T, root, base, head string) {
			git(t, root, "update-ref", "refs/hidden/"+base, head)
			t.Setenv("GIT_REPLACE_REF_BASE", "refs/hidden/")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateGit(t)
			root, _ := testRepo(t)
			write(t, root, "a.go", "package demo\n")
			base := commitTree(t, root, "base")
			write(t, root, "a.go", "package demo\nconst token = \"x\"\n")
			head := commitTree(t, root, "add line")
			tc.replace(t, root, base, head)
			wantOneNewFinding(t, root, base, regionSARIF(t, "a.go", 2, 0))
		})
	}
}
