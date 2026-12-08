package runner

import (
	"errors"
	"strings"
	"testing"
)

type appliesAdapter struct {
	coverageAdapter
	ok     bool
	reason string
	err    error
}

func (a appliesAdapter) Applies(string) (bool, string, error) { return a.ok, a.reason, a.err }

func TestCheckAppliesSanitizesReasons(t *testing.T) {
	bad := "no go.mod\x1b[31m\u202e" + strings.Repeat("x", 500)
	for _, a := range []appliesAdapter{{reason: bad}, {err: errors.New(bad)}} {
		res, run := CheckApplies(a, t.TempDir())
		if run {
			t.Fatal("engine would run")
		}
		if strings.ContainsAny(res.Reason, "\x1b\u202e") || len([]rune(res.Reason)) > 220 {
			t.Errorf("reason not cleaned: %q", res.Reason)
		}
	}
}
