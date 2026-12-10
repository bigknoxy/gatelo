package sarif

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"gatelo/internal/scanner/model"
)

// Tool describes the tool that is written into tool.driver.
type Tool struct {
	Name           string
	Version        string
	InformationURI string
}

// Result property keys that carry finding fields SARIF has no slot for.
const (
	propCanonicalRuleID = "gatelo/canonicalRuleId"
	propLineHash        = "gatelo/lineHash"
	propBlockHash       = "gatelo/blockHash"
	propEngineID        = "gatelo/engineId"
	propSecurity        = "gatelo/security"
	propSecret          = "gatelo/secret"
	// propNewCode is written, as "false", by MarkOldCode.
	propNewCode = "gatelo/newCode"
)

// propEngines is the run property that records, per engine, its version and
// whether it ran completely.
const propEngines = "gatelo/engines"

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

type outLog struct {
	Schema  string   `json:"$schema"`
	Version string   `json:"version"`
	Runs    []outRun `json:"runs"`
}

type outRun struct {
	Tool       outTool           `json:"tool"`
	Results    []outResult       `json:"results"`
	Properties *outRunProperties `json:"properties,omitempty"`
}

type outRunProperties struct {
	Coverage map[string]Coverage  `json:"gatelo/coverage,omitempty"`
	Engines  map[string]EngineRun `json:"gatelo/engines,omitempty"`
}

// EngineRun records what is known about one engine's run. Complete is true
// only when the engine ran without error over the whole scan root and the
// SARIF holds every one of its findings, not only those in new code. A
// consumer that closes tracker items for findings that are gone relies on it.
type EngineRun struct {
	Version  string `json:"version"`
	Complete bool   `json:"complete"`
}

// Coverage is what one engine reports about the files it analysed.
type Coverage struct {
	Known           bool           `json:"known"` // false: the analysed set is unknown
	Analysed        int            `json:"analysed"`
	Skipped         int            `json:"skipped"`
	SkippedByReason map[string]int `json:"skippedByReason"` // reasons must already be cleaned
}

type outTool struct {
	Driver outDriver `json:"driver"`
}

type outDriver struct {
	Name           string    `json:"name"`
	Version        string    `json:"version,omitempty"`
	InformationURI string    `json:"informationUri,omitempty"`
	Rules          []outRule `json:"rules"`
}

type outRule struct {
	ID string `json:"id"`
}

type outResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             mString           `json:"message"`
	Locations           []outLocation     `json:"locations,omitempty"`
	RelatedLocations    []outLocation     `json:"relatedLocations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Suppressions        []outSuppression  `json:"suppressions,omitempty"`
	Properties          map[string]string `json:"properties,omitempty"`
}

type outLocation struct {
	PhysicalLocation *outPhysical     `json:"physicalLocation,omitempty"`
	LogicalLocations []outLogicalName `json:"logicalLocations,omitempty"`
	Message          *mString         `json:"message,omitempty"`
}

type outLogicalName struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
}

type outPhysical struct {
	ArtifactLocation outArtifact `json:"artifactLocation"`
	Region           *outRegion  `json:"region,omitempty"`
}

type outArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type outRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
	EndLine     int `json:"endLine,omitempty"`
	EndColumn   int `json:"endColumn,omitempty"`
}

type outSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

// Option changes what WriteRun records.
type Option func(*writeOptions)

type writeOptions struct{ markOldCode bool }

// MarkOldCode gives every finding whose IsNewCode is false the result property
// "gatelo/newCode": "false". It is for callers that have set IsNewCode on all
// findings.
func MarkOldCode() Option { return func(o *writeOptions) { o.markOldCode = true } }

// Write emits findings as a deterministic SARIF 2.1.0 log with one run.
// Blocker and critical findings also carry a "security-severity" result
// property (9.5 and 8.0) so that Parse restores them; the SARIF level alone
// cannot tell them from major.
func Write(w io.Writer, tool Tool, findings []model.Finding) error {
	return WriteWithCoverage(w, tool, findings, nil)
}

// WriteWithCoverage is Write that also records coverage, keyed by engine name,
// in the run property "gatelo/coverage". With no coverage the run has no
// properties and the output is that of Write.
func WriteWithCoverage(w io.Writer, tool Tool, findings []model.Finding, coverage map[string]Coverage) error {
	return WriteRun(w, tool, findings, coverage, nil)
}

// WriteRun is WriteWithCoverage that also records, in the run property
// "gatelo/engines", the version and completeness of each engine, keyed by
// engine ID. Keys that are not normalised engine IDs are dropped. A finding
// whose engine differs from the tool name carries it in the result property
// "gatelo/engineId" so Parse can restore it.
func WriteRun(w io.Writer, tool Tool, findings []model.Finding, coverage map[string]Coverage, engines map[string]EngineRun, opts ...Option) error {
	var o writeOptions
	for _, opt := range opts {
		opt(&o)
	}
	if strings.TrimSpace(tool.Name) == "" {
		return errors.New("sarif: tool name is required")
	}
	fs := make([]model.Finding, len(findings))
	copy(fs, findings)
	model.SortFindings(fs)

	ruleSet := map[string]bool{}
	results := make([]outResult, 0, len(fs))
	for i := range fs {
		f := &fs[i]
		ruleSet[f.EngineRuleID] = true
		r := outResult{
			RuleID:              f.EngineRuleID,
			Level:               levelOf(f.Severity),
			Message:             mString{Text: f.Message},
			PartialFingerprints: f.Fingerprints,
		}
		switch f.Severity {
		case model.SeverityBlocker:
			r.Properties = map[string]string{"security-severity": "9.5"}
		case model.SeverityCritical:
			r.Properties = map[string]string{"security-severity": "8.0"}
		}
		security, secret, newCode := "", "", ""
		// Blocker and critical findings already carry "security-severity",
		// which Parse reads as security relevant.
		if f.Security && f.Severity != model.SeverityBlocker && f.Severity != model.SeverityCritical {
			security = "true"
		}
		if f.Secret {
			secret = "true"
		}
		if o.markOldCode && !f.IsNewCode {
			newCode = "false"
		}
		for k, v := range map[string]string{
			propSecurity:        security,
			propSecret:          secret,
			propNewCode:         newCode,
			propEngineID:        engineProp(tool.Name, f.EngineID),
			propCanonicalRuleID: f.CanonicalRuleID,
			propLineHash:        f.LineHash,
			propBlockHash:       f.BlockHash,
		} {
			if v == "" {
				continue
			}
			if r.Properties == nil {
				r.Properties = map[string]string{}
			}
			r.Properties[k] = v
		}
		if f.Location.Path != "" || f.Location.Logical != "" {
			r.Locations = []outLocation{toOutLocation(f.Location, "")}
		}
		for _, s := range f.SecondaryLocations {
			if s.Path != "" {
				r.RelatedLocations = append(r.RelatedLocations, toOutLocation(s.Location, s.Message))
			}
		}
		if f.Suppressed != nil {
			kind := "external"
			if f.Suppressed.Kind == "inline" {
				kind = "inSource"
			}
			r.Suppressions = []outSuppression{{Kind: kind, Justification: f.Suppressed.Reason}}
		}
		results = append(results, r)
	}
	ids := make([]string, 0, len(ruleSet))
	for id := range ruleSet {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rules := make([]outRule, len(ids))
	for i, id := range ids {
		rules[i] = outRule{ID: id}
	}

	log := outLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []outRun{{
			Tool: outTool{Driver: outDriver{
				Name:           tool.Name,
				Version:        tool.Version,
				InformationURI: tool.InformationURI,
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	valid := map[string]EngineRun{}
	for id, e := range engines {
		if validEngineID(id) {
			valid[id] = e
		}
	}
	if len(coverage) > 0 || len(valid) > 0 {
		props := &outRunProperties{Coverage: coverage}
		if len(valid) > 0 {
			props.Engines = valid
		}
		log.Runs[0].Properties = props
	}
	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

func levelOf(s model.Severity) string {
	switch s {
	case model.SeverityBlocker, model.SeverityCritical, model.SeverityMajor:
		return "error"
	case model.SeverityInfo:
		return "note"
	}
	return "warning"
}

func toOutLocation(l model.Location, msg string) outLocation {
	var out outLocation
	if l.Logical != "" {
		out.LogicalLocations = []outLogicalName{{FullyQualifiedName: l.Logical}}
	}
	if msg != "" {
		out.Message = &mString{Text: msg}
	}
	if l.Path == "" {
		return out
	}
	segs := strings.Split(l.Path, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	out.PhysicalLocation = &outPhysical{
		ArtifactLocation: outArtifact{URI: strings.Join(segs, "/"), URIBaseID: "%SRCROOT%"},
	}
	if l.StartLine > 0 {
		out.PhysicalLocation.Region = &outRegion{
			StartLine: l.StartLine, StartColumn: l.StartColumn,
			EndLine: l.EndLine, EndColumn: l.EndColumn,
		}
	}
	return out
}

var engineIDRe = regexp.MustCompile(`^[a-z0-9._-]+$`)

func validEngineID(id string) bool { return engineIDRe.MatchString(id) }

// engineProp returns the engine ID to store on a result, or "" when Parse
// derives it from the tool name anyway or the ID is not a normalised one.
func engineProp(toolName, engine string) string {
	if engine == "" || engine == engineFromName(toolName) || !validEngineID(engine) {
		return ""
	}
	return engine
}
