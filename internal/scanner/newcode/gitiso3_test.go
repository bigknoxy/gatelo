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

func TestGitIsolationLooseRefSpelling(t *testing.T) {
	const name = "refs/heads/main"
	packedID := strings.Repeat("a", 40)
	looseID := strings.Repeat("b", 40)
	for _, loose := range []string{"refs/heads/MAIN", "refs/HEADS/main", "REFS/heads/main"} {
		t.Run(loose, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, "packed-refs", packedID+" "+name+"\n")
			write(t, dir, loose, looseID+"\n")
			store := refStore{repo: repository{commonDir: dir}, hexLen: 40}
			id, err := store.resolve(name)
			switch _, statErr := os.Stat(filepath.Join(dir, filepath.FromSlash(name))); {
			case statErr == nil:
				t.Log("case-insensitive lookup")
				if err == nil || !strings.Contains(err.Error(), "differs only by case") ||
					!strings.Contains(err.Error(), "pass a full commit ID") {
					t.Fatalf("expected a case ambiguity error, got %q, %v", id, err)
				}
			case os.IsNotExist(statErr):
				t.Log("case-sensitive lookup")
				if err != nil || id != packedID {
					t.Fatalf("expected exact packed ref %s, got %q, %v", packedID, id, err)
				}
			default:
				t.Fatal(statErr)
			}
			if strings.HasPrefix(loose, "refs/") {
				id, err = store.resolve(loose)
				if err != nil || id != looseID {
					t.Fatalf("expected exact loose ref %s, got %q, %v", looseID, id, err)
				}
			} else if err := checkLooseRefSpelling(dir, loose); err != nil {
				t.Fatal(err)
			}
			if err := checkLooseRefSpelling(dir, name); err == nil {
				t.Fatal("accepted inexact component spelling")
			}
		})
	}
}

func TestGitIsolationPackedRefValidation(t *testing.T) {
	id := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name, contents, want string
		widthAfterLoad       int
	}{
		{"final newline", id + " refs/heads/main", "missing final newline", 0},
		{"width after load", id + " refs/heads/main\n", "wrong object ID length", 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, "packed-refs", tc.contents)
			store := refStore{repo: repository{commonDir: dir}}
			err := store.loadPacked()
			if tc.widthAfterLoad != 0 {
				if err != nil {
					t.Fatal(err)
				}
				store.hexLen = tc.widthAfterLoad
				err = store.loadPacked()
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
}

func TestGitIsolationBoundedDirectory(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "only", "")
	if got, err := listedName(dir, "only", false, 1); got != "only" || err != nil {
		t.Fatalf("expected exact spelling within the limit, got %q, %v", got, err)
	}
	if got, err := listedName(dir, "missing", false, 1); got != "" || err != nil {
		t.Fatalf("expected clean exhaustion at the limit, got %q, %v", got, err)
	}
	write(t, dir, "another", "")
	// A broken limit can loop forever, so this call has a deadline of its own.
	type listing struct {
		name string
		err  error
	}
	done := make(chan listing, 1)
	go func() {
		name, err := listedName(dir, "missing", false, 1)
		done <- listing{name, err}
	}()
	select {
	case got := <-done:
		if got.err == nil || !strings.Contains(got.err.Error(), "directory entry limit") {
			t.Fatalf("expected limit error, got %q, %v", got.name, got.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("listing beyond the entry limit did not return")
	}
}

func TestGitIsolationPrivateRepoInitError(t *testing.T) {
	initErr := errors.New("initialization failed")
	cleanupErr := errors.New("cleanup failed")
	got := privateRepoInitError(initErr, func() error { return cleanupErr })
	if !errors.Is(got, initErr) || !errors.Is(got, cleanupErr) {
		t.Fatalf("expected both errors, got %v", got)
	}
}

func TestGitIsolationScratchIdentity(t *testing.T) {
	dir := t.TempDir()
	other := t.TempDir()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	distinct, err := os.Stat(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkScratchIdentity(dir, info, info); err != nil {
		t.Fatal(err)
	}
	if err := checkScratchIdentity(dir, info, distinct); err == nil {
		t.Fatal("accepted a different directory at the resolved path")
	}
}

func TestGitIsolationByteBudgets(t *testing.T) {
	// Pin the configured budgets without making the test allocate them.
	if maxListingOutput != 64<<20 {
		t.Errorf("listing cap = %d, want 64 MiB", maxListingOutput)
	}
	if maxIndex != 128<<20 {
		t.Errorf("index cap = %d, want 128 MiB", maxIndex)
	}
}

func TestGitIsolationCancelsOnOutputLimit(t *testing.T) {
	canceled := false
	writer := capWriter{max: 2, onLimit: func() { canceled = true }}
	if _, err := writer.Write([]byte("abc")); !errors.Is(err, errGitOutputLimit) || !canceled {
		t.Fatalf("expected overflow to cancel, got %v, canceled = %t", err, canceled)
	}
}

func TestGitIsolationDefaultDeadline(t *testing.T) {
	before := time.Now()
	ctx, cancel := computeContext(context.Background())
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok || deadline.Before(before.Add(2*time.Minute)) || deadline.After(time.Now().Add(2*time.Minute)) {
		t.Fatalf("expected a two-minute deadline, got %v (set = %t)", deadline, ok)
	}

	parent, parentCancel := context.WithTimeout(context.Background(), time.Second)
	defer parentCancel()
	child, childCancel := computeContext(parent)
	defer childCancel()
	if want, _ := parent.Deadline(); child != parent {
		t.Fatalf("expected the caller's context with deadline %v", want)
	}
}
