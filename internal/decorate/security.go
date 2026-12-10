package decorate

import "gatelo/internal/scanner/model"

// Mode says how much of a security finding is shown.
type Mode string

const (
	// ShowDetails shows security findings like any other, except secrets.
	ShowDetails Mode = "show"
	// CountOnly reduces them to a total per severity.
	CountOnly Mode = "count"
)

// Split separates the findings whose details may be shown from the totals of
// those withheld. Secrets are always withheld, and any mode other than
// ShowDetails withholds every security finding.
func (r *Report) Split(mode Mode) (visible []model.Finding, withheld map[model.Severity]int) {
	withheld = map[model.Severity]int{}
	for _, f := range r.Findings {
		if f.IsSecret() || (mode != ShowDetails && f.IsSecurity()) {
			withheld[f.Severity]++
			continue
		}
		visible = append(visible, f)
	}
	return visible, withheld
}
