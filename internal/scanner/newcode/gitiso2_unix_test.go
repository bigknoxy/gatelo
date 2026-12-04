//go:build unix

package newcode

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestGitIsolationOutputLimit(t *testing.T) {
	dir := t.TempDir()
	git := filepath.Join(dir, "git")
	if err := writeExecutable(git, []byte("#!/bin/sh\nprintf '%05000d' 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := runner{git: git, dir: dir, repo: dir, env: []string{"LC_ALL=C"}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := r.run(ctx, "rev-parse")
	if !errors.Is(err, errGitOutputLimit) {
		t.Fatalf("expected output limit error, got %v", err)
	}
}

func TestGitIsolationMetadataFIFO(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"index", "HEAD", "refs/heads/fifo"} {
		t.Run(name, func(t *testing.T) {
			dir, base, _ := isoRepo(t, "sha1")
			path := filepath.Join(dir, ".git", filepath.FromSlash(name))
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
			if name == "refs/heads/fifo" {
				base = "fifo"
			}
			done := make(chan error, 1)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			go func() {
				_, err := Compute(ctx, Options{Dir: dir, Base: base})
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "not a regular file") {
					t.Fatalf("expected regular file error, got %v", err)
				}
			case <-ctx.Done():
				t.Fatal("Compute blocked opening a FIFO")
			}
		})
	}
}

func TestGitIsolationCheckoutExecutable(t *testing.T) {
	dir, base, head := isoRepo(t, "sha1")
	git := filepath.Join(dir, "git")
	if err := writeExecutable(git, []byte("#!/bin/sh\nexit 42\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	wantComputeError(t, Options{Dir: dir, Base: base, Head: head, GitPath: git}, "inside the scanned checkout")
}

func TestGitIsolationIndexSnapshot(t *testing.T) {
	t.Parallel()
	dir, base, _ := isoRepo(t, "sha1")
	wrapper := filepath.Join(t.TempDir(), "git")
	body := `#!/bin/sh
if [ -n "$GIT_INDEX_FILE" ]; then
	printf '%s' replaced > "$GIT_WORK_TREE/.git/index" || exit 1
fi
exec git "$@"
`
	if err := writeExecutable(wrapper, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	compute(t, Options{Dir: dir, Base: base, GitPath: wrapper})
	if got := readFile(t, filepath.Join(dir, ".git", "index")); got != "replaced" {
		t.Fatalf("wrapper did not replace the checkout index: %q", got)
	}
}
