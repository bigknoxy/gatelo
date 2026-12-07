package reportcmd

import (
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/sarif"
	"gatelo/internal/tracker"
)

func gateloSARIF(engines string) string {
	return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"gatelo","rules":[]}},"properties":{"gatelo/engines":` + engines + `},"results":[
{"ruleId":"F401","level":"error","message":{"text":"unused"},"properties":{"gatelo/engineId":"ruff"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"},"region":{"startLine":1}}}]}
]}]}`
}

const closeGH = enabledGH + "  close_missing: true\n  max_close_per_run: 1\n"

func existingFor() []tracker.Item {
	return []tracker.Item{
		{ID: "21", Key: strings.Repeat("c", 64), State: "open", CreatedByBot: true, EngineID: "ruff"},
		{ID: "22", Key: strings.Repeat("d", 64), State: "open", CreatedByBot: true, EngineID: "other"},
		{ID: "23", Key: strings.Repeat("e", 64), State: "open", CreatedByBot: true},
	}
}

func closes(f *fake) (ids []string) {
	for _, c := range f.calls {
		if c.op == "close" {
			ids = append(ids, c.id)
		}
	}
	return
}

func TestEndToEndClose(t *testing.T) {
	s := write(t, "a.sarif", gateloSARIF(`{"ruff":{"version":"0.9","complete":true}}`))
	c := cfgFile(t, closeGH)
	f := &fake{items: existingFor()}
	var got BackendParams
	code, out, errs := run(t, []string{"--sarif", s, "--config", c}, ghEnv, factoryOf(f, &got))
	if code != 0 {
		t.Fatalf("code=%d %s %s", code, out, errs)
	}
	if ids := closes(f); len(ids) != 1 || ids[0] != "21" {
		t.Errorf("closes = %v (only the complete engine's item may close)", ids)
	}
	for _, c := range f.calls {
		if c.op == "close" && (!strings.Contains(c.body, "gatelo-engine:ruff") || !strings.Contains(c.body, "no longer detected")) {
			t.Errorf("close body: %q", c.body)
		}
	}
	if got.MaxCalls < 3*(got.Tracker.MaxClosePerRun) {
		t.Errorf("call budget excludes closes: %d", got.MaxCalls)
	}
}

func TestCloseNeedsCompleteEngine(t *testing.T) {
	c := cfgFile(t, closeGH)
	for name, doc := range map[string]string{
		"incomplete":  gateloSARIF(`{"ruff":{"version":"0.9","complete":false}}`),
		"no property": strings.Replace(gateloSARIF(`{}`), `"gatelo/engines":{},`, "", 1),
		"foreign":     sarifDoc,
	} {
		f := &fake{items: existingFor()}
		code, out, errs := run(t, []string{"--sarif", write(t, "a.sarif", doc), "--config", c}, ghEnv, factoryOf(f, nil))
		if code != 0 || len(closes(f)) != 0 {
			t.Errorf("%s: code=%d closes=%v %s %s", name, code, closes(f), out, errs)
		}
	}
}

func TestCloseDisabledByDefault(t *testing.T) {
	s := write(t, "a.sarif", gateloSARIF(`{"ruff":{"version":"0.9","complete":true}}`))
	f := &fake{items: existingFor()}
	run(t, []string{"--sarif", s, "--config", cfgFile(t, enabledGH)}, ghEnv, factoryOf(f, nil))
	if len(closes(f)) != 0 {
		t.Errorf("closed with close_missing off: %v", closes(f))
	}
}

func TestCloseFailureReported(t *testing.T) {
	s := write(t, "a.sarif", gateloSARIF(`{"ruff":{"version":"0.9","complete":true}}`))
	f := &fake{items: existingFor(), failKey: map[string]bool{"close:21": true}}
	code, out, _ := run(t, []string{"--sarif", s, "--config", cfgFile(t, closeGH)}, ghEnv, factoryOf(f, nil))
	if code != 2 || !strings.Contains(out, `"failed"`) {
		t.Errorf("code=%d out=%s", code, out)
	}
}

func TestMultiInputCompleteness(t *testing.T) {
	good := sarifInput{
		findings: []model.Finding{{EngineID: "a"}},
		engines:  map[string]sarif.EngineRun{"a": {Version: "1", Complete: true}, "b": {Version: "2", Complete: true}},
	}
	bad := sarifInput{engines: map[string]sarif.EngineRun{"a": {Complete: false}}}
	foreign := sarifInput{findings: []model.Finding{{EngineID: "b"}}}
	skipped := sarifInput{engines: map[string]sarif.EngineRun{"c": {Complete: true}}, skipped: []sarif.Skip{{}}}
	external := sarifInput{engines: map[string]sarif.EngineRun{"d": {Complete: true}}, external: true}

	if got := completeEngines([]sarifInput{good}, nil); got["a"] != "1" || got["b"] != "2" || len(got) != 2 {
		t.Errorf("good: %v", got)
	}
	if got := completeEngines([]sarifInput{good, bad}, nil); got["a"] != "" || got["b"] != "2" || len(got) != 1 {
		t.Errorf("one incomplete input must veto: %v", got)
	}
	if got := completeEngines([]sarifInput{good, foreign}, nil); len(got) != 1 || got["a"] != "1" {
		t.Errorf("foreign findings for b must veto b: %v", got)
	}
	if got := completeEngines([]sarifInput{skipped, external}, nil); got != nil {
		t.Errorf("skipped/external: %v", got)
	}
	if got := completeEngines([]sarifInput{good}, []string{"a"}); len(got) != 1 || got["b"] != "2" {
		t.Errorf("exclude: %v", got)
	}
}
