package newcode

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGitIsolationCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	// Repository discovery would fail before any Git subprocess had a
	// chance to report the cancelled context.
	_, err := Compute(ctx, Options{Dir: filepath.Join(t.TempDir(), "absent"), Base: "main"})
	if !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
		t.Fatalf("expected prompt cancellation, got %v after %v", err, time.Since(start))
	}
}

func TestGitIsolationRefNames(t *testing.T) {
	for _, name := range []string{"a./b", "a.lock/b", ".a/b", "a..b", "a/", "a\x01b", "a\x7fb",
		"a b", "a~b", "a^b", "a:b", "a?b", "a*b", "a[b", `a\b`, "a@{b", "@"} {
		if err := checkRefName(name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	for _, name := range []string{"main", "feature/x", "release-1.2", "refs/heads/a.b"} {
		if err := checkRefName(name); err != nil {
			t.Errorf("rejected %q: %v", name, err)
		}
	}
}

func TestGitIsolationMissingHEAD(t *testing.T) {
	dir, base, head := isoRepo(t, "sha1")
	write(t, dir, ".git/refs/heads/HEAD", head+"\n")
	if err := os.Remove(filepath.Join(dir, ".git", "HEAD")); err != nil {
		t.Fatal(err)
	}
	wantComputeError(t, Options{Dir: dir, Base: base, Head: head}, "missing HEAD file")
}

func TestGitIsolationPackedRefs(t *testing.T) {
	dir, base, head := isoRepo(t, "sha1")
	ref := base + " refs/heads/packed\n"
	for _, tc := range []struct{ name, contents, message string }{
		{"malformed", ref + "invalid\n", "malformed packed-refs line"},
		{"duplicate", ref + ref, "duplicate packed-refs name"},
		{"stray peeled", "^" + base + "\n" + ref, "malformed packed-refs peeled line"},
		{"wrong width", ref + strings.Repeat("a", 64) + " refs/heads/wrong\n", "malformed packed-refs line"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(t, dir, ".git/packed-refs", tc.contents)
			wantComputeError(t, Options{Dir: dir, Base: "refs/heads/packed", Head: head}, tc.message)
		})
	}
}

func TestGitIsolationScratchPath(t *testing.T) {
	dir, base, head := isoRepo(t, "sha1")
	tmp := filepath.Join(t.TempDir(), "scratch\n")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		// Windows may forbid a newline in an actual directory name.
		if err := checkScratchPath(tmp); err == nil {
			t.Fatal("accepted a temporary path containing a newline")
		}
		return
	}
	for _, key := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(key, tmp)
	}
	wantComputeError(t, Options{Dir: dir, Base: base, Head: head}, "invalid temporary directory path")
}
