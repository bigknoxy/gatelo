//go:build unix

package newcode

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestGitIsolationScratchParentTrust(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
		want string
	}{
		{"private", 0o700, ""},
		{"group writable", 0o770, "set TMPDIR to a private directory"},
		{"other writable", 0o702, "set TMPDIR to a private directory"},
		{"sticky", 0o777 | os.ModeSticky, ""},
		{"input path", 0o700, "invalid temporary directory path"},
		{"resolved path", 0o700, "invalid temporary directory path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			name := "target"
			if tc.name == "resolved path" {
				name += "\n"
			}
			target := filepath.Join(dir, name)
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(target, tc.mode); err != nil {
				t.Fatal(err)
			}
			aliasName := "temp"
			if tc.name == "input path" {
				aliasName += "\n"
			}
			alias := filepath.Join(dir, aliasName)
			if err := os.Symlink(target, alias); err != nil {
				t.Fatal(err)
			}
			t.Setenv("TMPDIR", alias)
			p, err := newPrivateRepo(40, nil)
			if err == nil {
				defer func() {
					if err := p.remove(); err != nil {
						t.Error(err)
					}
				}()
			}
			if tc.want == "" && err != nil ||
				tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("wanted error containing %q, got %v", tc.want, err)
			}
		})
	}
}

type statWithUID struct {
	os.FileInfo
	stat syscall.Stat_t
}

func (i statWithUID) Sys() any { return &i.stat }

func TestGitIsolationScratchOwner(t *testing.T) {
	dir := t.TempDir()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	stat := *info.Sys().(*syscall.Stat_t)
	stat.Uid ^= 1
	foreign := statWithUID{info, stat}
	// Only the ownership predicate changes. Creating files as another user
	// would require elevated privileges on the test host.
	if scratchOwned(foreign) || !scratchOwned(info) {
		t.Fatal("expected ownership to require the effective uid")
	}
}

func TestGitIsolationNoFollowHEAD(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "actual", strings.Repeat("a", 40)+"\n")
	if err := os.Symlink("actual", filepath.Join(dir, "HEAD")); err != nil {
		t.Fatal(err)
	}
	store := refStore{repo: repository{gitDir: dir}}
	if id, err := store.resolve("HEAD"); err == nil {
		t.Fatalf("resolved a symbolic link as HEAD: %q", id)
	}
}

func TestGitIsolationGitExecutableTrust(t *testing.T) {
	for _, tc := range []struct {
		name   string
		file   os.FileMode
		parent os.FileMode
		want   string
	}{
		{"private", 0o700, 0o700, ""},
		{"file writable", 0o720, 0o700, "git"},
		{"parent writable", 0o700, 0o702, "bin"},
		{"parent group writable", 0o700, 0o770, "bin"},
		{"sticky parent", 0o700, 0o777 | os.ModeSticky, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			git := filepath.Join(dir, "bin", "git")
			write(t, dir, "bin/git", "#!/bin/sh\nexit 0\n")
			if err := os.Chmod(git, tc.file); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Dir(git), tc.parent); err != nil {
				t.Fatal(err)
			}
			got, err := resolveGit(git, t.TempDir())
			if tc.want == "" {
				real, realErr := filepath.EvalSymlinks(git)
				if err != nil || realErr != nil || got != real {
					t.Fatalf("expected trusted executable, got %q, %v (resolve: %v)", got, err, realErr)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want+"\"") ||
				!strings.Contains(err.Error(), "writable by group or other users") {
				t.Fatalf("expected rejection with the %s path, got %q, %v", tc.want, got, err)
			}
		})
	}
}

func TestGitIsolationGitSymlinkTarget(t *testing.T) {
	checkout := t.TempDir()
	git := filepath.Join(checkout, "git")
	if err := writeExecutable(git, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "git")
	if err := os.Symlink(git, alias); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveGit(alias, checkout); err == nil || !strings.Contains(err.Error(), "inside the scanned checkout") {
		t.Fatalf("expected rejection of checkout target, got %q, %v", got, err)
	}
}

// The permissions that count are those of the file a symbolic link leads to.
func TestGitIsolationGitSymlinkIntoWritableDirectory(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	git := filepath.Join(bin, "git")
	if err := writeExecutable(git, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(bin, 0o702); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "git")
	if err := os.Symlink(git, alias); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveGit(alias, t.TempDir()); err == nil || !strings.Contains(err.Error(), "writable by group or other users") {
		t.Fatalf("expected rejection of the target's directory, got %q, %v", got, err)
	}
}
