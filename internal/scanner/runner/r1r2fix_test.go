package runner

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// budgetTree has 8 names: a and b in the root, three in each of those.
func budgetTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, p := range []string{"a/f1", "a/f2", "a/f3", "b/g1", "b/g2", "b/g3"} {
		r2Write(t, filepath.Join(root, filepath.FromSlash(p)))
	}
	return root
}

func TestAggregateNameBudget(t *testing.T) {
	// 8 names: "a", "b" and six of two bytes.
	const names, size = 8, 14
	for _, tc := range []struct {
		name  string
		limit *int
		exact int
		want  string
	}{
		{"count", &maxCachedNames, names, "directory entries"},
		{"bytes", &maxCachedNameBytes, size, "bytes of directory entry names"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := budgetTree(t)
			doc := r2Doc("", r2Result("a/f1"), r2Result("b/g1"))
			lower(t, tc.limit, tc.exact)
			if r := r2Run(t, fake{}, root, doc, Options{}); r.Status != StatusOK {
				t.Fatalf("at the limit: %+v", r)
			}
			*tc.limit = tc.exact - 1
			r := r2Run(t, fake{}, root, doc, Options{})
			if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, tc.want) {
				t.Fatalf("primary over the limit: %+v", r)
			}
			// Running over in a secondary location fails the run too.
			r = r2Run(t, fake{}, root, r2Doc("", r2Result("a/f1", "b/g1")), Options{})
			if r.Status != StatusFailed || r.Findings != nil || !strings.Contains(r.Reason, tc.want) {
				t.Fatalf("secondary over the limit: %+v", r)
			}
		})
	}
}

// The file is within the limit when its size is checked and beyond it by the
// time it is read.
func TestSARIFFileThatGrows(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(t.TempDir(), "out.sarif")
	doc := r2Doc("")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	old := maxSARIFBytes
	maxSARIFBytes = int64(len(doc))
	t.Cleanup(func() { maxSARIFBytes = old })
	if _, _, err := readSARIF(path, root, "fake", false); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	afterSARIFStat = func() {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(" "); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterSARIFStat = nil })
	findings, _, err := readSARIF(path, root, "fake", false)
	want := fmt.Sprintf("SARIF output exceeds the %d byte limit", len(doc))
	if err == nil || err.Error() != want || findings != nil {
		t.Fatalf("grown file: %v, want %q", err, want)
	}
}

type countingReader struct{ left, read int }

func (r *countingReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.left)
	r.left -= n
	r.read += n
	return n, nil
}

func TestReadLimitedStopsAfterTheLimit(t *testing.T) {
	r := &countingReader{left: 1 << 20}
	if _, err := readLimited(r, 100); !errors.Is(err, errSARIFTooLarge) {
		t.Fatalf("err %v", err)
	}
	if r.read != 101 {
		t.Fatalf("read %d bytes, want 101", r.read)
	}
	data, err := readLimited(&countingReader{left: 100}, 100)
	if err != nil || len(data) != 100 {
		t.Fatalf("at the limit: %d bytes, %v", len(data), err)
	}
}
