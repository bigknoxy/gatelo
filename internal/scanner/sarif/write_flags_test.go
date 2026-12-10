package sarif

import (
	"bytes"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

// The merged SARIF that scan writes has no rule tags, so what makes a finding
// security-relevant or a secret must survive on the result itself.
func TestSecurityAndNewCodeSurviveWrite(t *testing.T) {
	f := model.Finding{
		EngineID: "other", EngineRuleID: "R", Message: "m", Severity: model.SeverityMajor,
		Location: model.Location{Path: "a.py", StartLine: 1}, IsNewCode: true,
		Security: true, Secret: true,
	}
	var b bytes.Buffer
	if err := Write(&b, Tool{Name: "gatelo"}, []model.Finding{f}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "gatelo/newCode") {
		t.Error("new-code finding carries gatelo/newCode")
	}
	res, err := Parse(&b, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Findings[0]; !got.Security || !got.Secret {
		t.Errorf("security=%v secret=%v", got.Security, got.Secret)
	}

	f.IsNewCode = false
	b.Reset()
	if err := WriteRun(&b, Tool{Name: "gatelo"}, []model.Finding{f}, nil, nil, MarkOldCode()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"gatelo/newCode": "false"`) {
		t.Errorf("old-code finding not marked:\n%s", b.String())
	}
}
