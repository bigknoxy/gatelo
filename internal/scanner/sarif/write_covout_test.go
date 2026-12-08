package sarif

import (
	"bytes"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

// noCoverageLog is the output of Write for one finding, from before run
// properties existed.
const noCoverageLog = `{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "gatelo",
          "rules": [
            {
              "id": "R"
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "R",
          "level": "error",
          "message": {
            "text": "m"
          }
        }
      ]
    }
  ]
}
`

func TestWriteWithoutCoverageIsUnchanged(t *testing.T) {
	findings := []model.Finding{{EngineRuleID: "R", Severity: model.SeverityMajor, Message: "m"}}
	for name, cov := range map[string]map[string]Coverage{"nil": nil, "empty": {}} {
		var b bytes.Buffer
		if err := WriteWithCoverage(&b, Tool{Name: "gatelo"}, findings, cov); err != nil {
			t.Fatal(err)
		}
		if b.String() != noCoverageLog {
			t.Errorf("%s coverage:\n%s", name, b.String())
		}
	}
	var b bytes.Buffer
	if err := Write(&b, Tool{Name: "gatelo"}, findings); err != nil {
		t.Fatal(err)
	}
	if b.String() != noCoverageLog {
		t.Errorf("Write:\n%s", b.String())
	}
}

func TestWriteCoverageRunProperties(t *testing.T) {
	var b bytes.Buffer
	err := WriteWithCoverage(&b, Tool{Name: "gatelo"}, nil, map[string]Coverage{
		"two": {Skipped: 3, SkippedByReason: map[string]int{"z": 1, "a": 2}},
		"one": {Known: true, Analysed: 4, SkippedByReason: map[string]int{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `      "results": [],
      "properties": {
        "gatelo/coverage": {
          "one": {
            "known": true,
            "analysed": 4,
            "skipped": 0,
            "skippedByReason": {}
          },
          "two": {
            "known": false,
            "analysed": 0,
            "skipped": 3,
            "skippedByReason": {
              "a": 2,
              "z": 1
            }
          }
        }
      }
    }
`
	if !strings.Contains(b.String(), want) {
		t.Fatal(b.String())
	}
}
