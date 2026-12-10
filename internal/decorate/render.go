package decorate

import (
	"cmp"
	"errors"
	"slices"
	"strconv"

	"gatelo/internal/decorate/mdsafe"
	"gatelo/internal/scanner/gate"
	"gatelo/internal/scanner/model"
	"gatelo/internal/version"
)

// Marker is the first line of an Azure DevOps summary, by which the next run
// finds its own comment.
const Marker = "<!-- gatelo:summary v1 -->"

// Largest summaries, in bytes: under what each platform accepts.
const (
	gfmLimit = 60000
	adoLimit = 64000
)

// SummaryOptions say how a summary is written.
type SummaryOptions struct {
	Dialect mdsafe.Dialect
	Mode    Mode
	// DroppedAnnotations is the number of findings that got no annotation
	// because their path cannot be sent.
	DroppedAnnotations int
	// OmittedAnnotations is the number left out by the annotation limit.
	OmittedAnnotations int
	// Limit overrides the size limit of the dialect when it is not zero.
	Limit int
}

var severities = []model.Severity{
	model.SeverityBlocker, model.SeverityCritical, model.SeverityMajor, model.SeverityMinor, model.SeverityInfo,
}

// Summary renders r as Markdown. Every value that came from a file goes through
// mdsafe, and an error means there is nothing that may be posted.
func Summary(r *Report, o SummaryOptions) (string, error) {
	limit := o.Limit
	if limit == 0 {
		limit = gfmLimit
		if o.Dialect == mdsafe.ADO {
			limit = adoLimit
		}
	}
	b, err := mdsafe.NewBuilder(limit, mdsafe.Bytes)
	if err != nil {
		return "", err
	}
	text := func(s string) mdsafe.Fragment { return mdsafe.Text(s, o.Dialect) }
	blank := func() { b.Line() }
	b.Footer(mdsafe.Trusted("Posted by gatelo "), text(version.Version))
	if o.Dialect == mdsafe.ADO {
		b.Line(mdsafe.Trusted(Marker))
	}
	switch r.Gate.Status {
	case gate.Passed:
		b.Line(mdsafe.Trusted("### Gatelo quality gate: passed"))
	case gate.Failed:
		b.Line(mdsafe.Trusted("### Gatelo quality gate: failed"))
	default:
		return "", errors.New("summary: unknown gate status")
	}

	if len(r.Gate.Conditions) > 0 {
		blank()
		b.Line(mdsafe.Trusted("| Result | Metric | Condition | Value | Detail |"))
		b.Line(mdsafe.Trusted("| --- | --- | --- | --- | --- |"))
		number := func(f float64) mdsafe.Fragment { return text(strconv.FormatFloat(f, 'f', -1, 64)) }
		cell := mdsafe.Trusted(" | ")
		for _, c := range r.Gate.Conditions {
			metric := c.Metric
			if c.MinSeverity != "" {
				metric += " (" + c.MinSeverity + " and above)"
			}
			b.Line(mdsafe.Trusted("| "), text(c.Status), cell, text(metric), cell,
				text("fails if "+c.Op), mdsafe.Trusted(" "), number(c.Threshold), cell,
				number(c.Value), cell, text(c.Detail), mdsafe.Trusted(" |"))
		}
	}

	blank()
	if len(r.Findings) == 0 {
		b.Line(mdsafe.Trusted("No findings in new code."))
	} else {
		b.Line(append([]mdsafe.Fragment{mdsafe.Trusted("Findings in new code: "), mdsafe.Int(len(r.Findings))},
			bySeverity(r.Counts)...)...)
	}
	if o.DroppedAnnotations > 0 {
		blank()
		b.Line(mdsafe.Trusted("Findings without an annotation (invalid file path): "), mdsafe.Int(o.DroppedAnnotations))
	}

	if o.OmittedAnnotations > 0 {
		blank()
		b.Line(mdsafe.Trusted("Findings without an annotation (over the annotation limit): "), mdsafe.Int(o.OmittedAnnotations))
	}

	visible, withheld := r.Split(o.Mode)
	if n := total(withheld); n > 0 {
		blank()
		b.Line(append([]mdsafe.Fragment{mdsafe.Trusted("Security findings withheld: "), mdsafe.Int(n)},
			bySeverity(withheld)...)...)
		b.Line(mdsafe.Trusted("Security finding details withheld; see the CI log or SARIF artifact."))
	}

	if len(visible) > 0 {
		SortBySeverity(visible)
		blank()
		b.Line(mdsafe.Trusted("| Severity | Rule | Location | Message |"))
		b.Line(mdsafe.Trusted("| --- | --- | --- | --- |"))
		cell := mdsafe.Trusted(" | ")
		for _, f := range visible {
			rule := f.CanonicalRuleID
			if rule == "" {
				rule = f.EngineID + " " + f.EngineRuleID
			}
			where := mdsafe.Path(f.Location.Path)
			if f.Location.Path == "" && f.Location.Logical != "" {
				where = text(f.Location.Logical)
			}
			line, number := mdsafe.Trusted(""), mdsafe.Trusted("")
			if f.Location.StartLine > 0 {
				line, number = mdsafe.Trusted(":"), mdsafe.Int(f.Location.StartLine)
			}
			b.Row(mdsafe.Trusted("| "), text(string(f.Severity)), cell, text(rule), cell,
				where, line, number, cell, text(f.Message), mdsafe.Trusted(" |"))
		}
	}
	s, _, err := b.Build()
	return s, err
}

// SortBySeverity puts the most severe findings first, then orders by place, so
// that what a size limit cuts is the least important.
func SortBySeverity(fs []model.Finding) {
	slices.SortStableFunc(fs, func(x, y model.Finding) int {
		return cmp.Or(cmp.Compare(y.Severity.Rank(), x.Severity.Rank()),
			cmp.Compare(x.Location.Path, y.Location.Path),
			cmp.Compare(x.Location.StartLine, y.Location.StartLine))
	})
}

func total(counts map[model.Severity]int) (n int) {
	for _, c := range counts {
		n += c
	}
	return n
}

// bySeverity writes " (blocker 1, minor 2)". Severities outside the known set
// are totalled as "other", so the parts always add up.
func bySeverity(counts map[model.Severity]int) []mdsafe.Fragment {
	var parts []mdsafe.Fragment
	other := total(counts)
	add := func(name mdsafe.Fragment, n int) {
		if n == 0 {
			return
		}
		sep := mdsafe.Trusted(", ")
		if len(parts) == 0 {
			sep = mdsafe.Trusted(" (")
		}
		parts = append(parts, sep, name, mdsafe.Trusted(" "), mdsafe.Int(n))
	}
	for _, s := range severities {
		add(mdsafe.Text(string(s), mdsafe.GFM), counts[s])
		other -= counts[s]
	}
	add(mdsafe.Trusted("other"), other)
	if len(parts) > 0 {
		parts = append(parts, mdsafe.Trusted(")"))
	}
	return parts
}
