package sarif

import (
	"strings"
	"testing"
)

// DroppedSecondaryLocations sums over results and runs, and ignores results
// that are themselves skipped.
func TestDroppedSecondaryLocations(t *testing.T) {
	loc := func(uri string) string {
		return `{"physicalLocation":{"artifactLocation":{"uri":"` + uri + `"}}}`
	}
	related := []string{loc("../escape"), loc("%zz"), loc("ok")}
	for range maxSecondaryLocs + 1 {
		related = append(related, loc("s"))
	}
	good := `{"ruleId":"R","message":{"text":"m"},"locations":[` + loc("f") + `],"relatedLocations":[` + strings.Join(related, ",") + `]}`
	skipped := `{"message":{"text":"m"},"relatedLocations":[` + loc("../escape") + `]}`
	run := `{"tool":{"driver":{"name":"x"}},"results":[` + good + `,` + skipped + `]}`
	res, err := Parse(strings.NewReader(`{"version":"2.1.0","runs":[`+run+`,`+run+`]}`), Options{})
	if err != nil {
		t.Fatal(err)
	}
	// Per run: two bad paths, then 52 good ones against a limit of 50.
	if len(res.Findings) != 2 || len(res.Skipped) != 2 || res.DroppedSecondaryLocations != 8 {
		t.Fatalf("findings %d skipped %d dropped %d", len(res.Findings), len(res.Skipped), res.DroppedSecondaryLocations)
	}
}
