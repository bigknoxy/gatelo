package scancmd

import (
	"testing"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/runner"
)

func TestSarifEnginesCompleteness(t *testing.T) {
	engines := []runner.Result{
		{Engine: "ok", Version: "1", Status: runner.StatusOK},
		{Engine: "partial", Version: "2", Status: runner.StatusOK, Partial: true},
		{Engine: "deduped", Version: "3", Status: runner.StatusOK},
		{Engine: "imported", Version: "4", Status: runner.StatusOK},
		{Engine: "failed", Version: "5", Status: runner.StatusFailed},
	}
	got := sarifEngines(engines, []model.Finding{{EngineID: "deduped"}}, map[string]bool{"imported": true})
	want := map[string]bool{"ok": true, "partial": false, "deduped": false, "imported": false}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for id, c := range want {
		if e, ok := got[id]; !ok || e.Complete != c {
			t.Errorf("%s: %+v want complete=%v", id, e, c)
		}
	}
	if got["ok"].Version != "1" {
		t.Error("version lost")
	}
	if sarifEngines(nil, nil, nil) != nil {
		t.Error("no engines must give nil")
	}
}
