package decorate

import (
	"testing"

	"gatelo/internal/scanner/model"
)

func TestSecurityClassifier(t *testing.T) {
	sarifDoc := func(driver, ruleProps, resultProps string) string {
		return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"` + driver + `","rules":[{"id":"R","properties":{` + ruleProps + `}}]}},` +
			`"results":[{"ruleId":"R","level":"warning","message":{"text":"m"},"properties":{` + resultProps + `},` +
			`"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"},"region":{"startLine":1}}}]}]}]}`
	}
	cases := []struct {
		name, driver, rule, result string
		security, secret           bool
	}{
		{"plain lint", "ruff", ``, ``, false, false},
		{"gitleaks", "gitleaks", ``, ``, true, true},
		{"bandit", "bandit", ``, ``, true, false},
		{"gosec", "gosec", ``, ``, true, false},
		{"rule tag", "other", `"tags":["x","security"]`, ``, true, false},
		{"result tag", "other", ``, `"tags":["Security"]`, true, false},
		{"unrelated tag", "other", `"tags":["style"]`, ``, false, false},
		{"result score", "other", ``, `"security-severity":"2.0"`, true, false},
		{"rule score", "other", `"security-severity":5`, ``, true, false},
		{"zero score", "other", `"security-severity":"0.0"`, ``, true, false},
		{"gatelo engine property", "gatelo", ``, `"gatelo/engineId":"gitleaks"`, true, true},
		{"gatelo security property", "gatelo", ``, `"gatelo/security":"true"`, true, false},
		{"gatelo secret property", "gatelo", ``, `"gatelo/secret":"true"`, true, true},
		{"false cannot clear", "gosec", ``, `"gatelo/security":"false"`, true, false},
	}
	for _, c := range cases {
		r, err := Load(writeFile(t, "r.sarif", sarifDoc(c.driver, c.rule, c.result)), writeFile(t, "r.json", goodResult))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(r.Findings) != 1 {
			t.Fatalf("%s: %d findings", c.name, len(r.Findings))
		}
		f := r.Findings[0]
		if f.IsSecurity() != c.security || f.IsSecret() != c.secret {
			t.Errorf("%s: security=%v secret=%v, want %v %v", c.name, f.IsSecurity(), f.IsSecret(), c.security, c.secret)
		}
	}
}

func TestSplitByMode(t *testing.T) {
	r := newReport([]model.Finding{
		finding("ruff", "LINT", "a.py", model.SeverityMajor),
		finding("gosec", "G101", "b.go", model.SeverityMinor),
		finding("gitleaks", "token", "c.env", model.SeverityBlocker),
	})
	for _, c := range []struct {
		mode              Mode
		visible, withheld int
	}{
		{ShowDetails, 2, 1},
		{CountOnly, 1, 2},
		{"", 1, 2},
		{"SHOW", 1, 2},
	} {
		visible, withheld := r.Split(c.mode)
		n := 0
		for _, v := range withheld {
			n += v
		}
		if len(visible) != c.visible || n != c.withheld {
			t.Errorf("mode %q: visible %d withheld %d", c.mode, len(visible), n)
		}
		for _, f := range visible {
			if f.IsSecret() {
				t.Errorf("mode %q: secret finding visible", c.mode)
			}
		}
	}
}
