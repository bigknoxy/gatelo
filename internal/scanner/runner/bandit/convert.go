// Package bandit adapts Bandit to the engine runner.
//
// This file holds ConvertJSON, the pure core of Bandit's output conversion: it
// turns the JSON that "bandit -f json" writes into a SARIF 2.1.0 log. Bandit
// has no SARIF formatter, so the runner asks Bandit for JSON and converts it in
// Go (decision D3 in the bandit plan) before the normal SARIF path checks it,
// which keeps the line, rule and severity mapping unit-testable without the
// engine.
package bandit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
)

// schema is the SARIF 2.1.0 schema written into every log.
const schema = "https://json.schemastore.org/sarif-2.1.0.json"

// banditJSON is the subset of Bandit's JSON output the converter reads.
type banditJSON struct {
	Results *[]banditResult `json:"results"`
	Errors  []banditError   `json:"errors"`
}

type banditError struct {
	Filename string `json:"filename"`
	Reason   string `json:"reason"`
}

// banditResult is one entry of Bandit's results array.
type banditResult struct {
	TestID     string     `json:"test_id"`
	TestName   string     `json:"test_name"`
	Severity   string     `json:"issue_severity"`
	Confidence string     `json:"issue_confidence"`
	IssueText  string     `json:"issue_text"`
	Filename   string     `json:"filename"`
	Line       int        `json:"line_number"`
	ColOffset  *int       `json:"col_offset"`
	IssueCWE   *banditCWE `json:"issue_cwe"`
}

type banditCWE struct {
	ID   int    `json:"id"`
	Link string `json:"link"`
}

// ConvertJSON turns the JSON that "bandit -f json" writes into a SARIF 2.1.0
// log. root is the analysed directory: each result's filename is made relative
// to it and must stay inside it, so a finding can never name a file outside the
// scan. Malformed JSON, an unknown severity, or a result missing a required
// field is an error: a converter must never silently drop or invent a finding.
func ConvertJSON(raw []byte, root string) ([]byte, error) {
	return convertJSON(raw, root, nil)
}

// convertJSON is ConvertJSON that, when analysed is not nil, also requires every
// finding's file to be one of those slash paths relative to root.
func convertJSON(raw []byte, root string, analysed []string) ([]byte, error) {
	var doc banditJSON
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("bandit convert: malformed JSON: %w", err)
	}
	if len(doc.Errors) > 0 {
		first := doc.Errors[0]
		return nil, fmt.Errorf("bandit convert: incomplete scan: %d error(s); first: %s: %s",
			len(doc.Errors), stripControlChars(first.Filename), stripControlChars(first.Reason))
	}
	if doc.Results == nil {
		return nil, errors.New("bandit convert: missing results")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("bandit convert: root: %w", err)
	}

	var allowed map[string]bool
	if analysed != nil {
		allowed = make(map[string]bool, len(analysed))
		for _, a := range analysed {
			allowed[a] = true
		}
	}
	ruleSet := map[string]bool{}
	ruleNames := map[string]string{}
	results := make([]sarifResult, 0, len(*doc.Results))
	for i := range *doc.Results {
		r, err := convertResult(&(*doc.Results)[i], absRoot, allowed)
		if err != nil {
			return nil, err
		}
		ruleSet[r.RuleID] = true
		ruleNames[r.RuleID] = r.RuleName
		results = append(results, r)
	}
	rules := rulesFromSet(ruleSet)
	for i := range rules {
		rules[i].Name = ruleNames[rules[i].ID]
	}

	return marshalSARIF(sarifRun{
		Tool:    sarifTool{Driver: sarifDriver{Name: "bandit", Rules: rules}},
		Results: results,
	})
}

func stripControlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// convertResult maps one Bandit result to a SARIF result.
func convertResult(r *banditResult, absRoot string, allowed map[string]bool) (sarifResult, error) {
	if r.TestID == "" {
		return sarifResult{}, errors.New("bandit convert: result missing test_id")
	}
	if r.TestName == "" {
		return sarifResult{}, errors.New("bandit convert: result " + r.TestID + " missing test_name")
	}
	if r.IssueText == "" {
		return sarifResult{}, errors.New("bandit convert: result " + r.TestID + " missing issue_text")
	}
	if r.Confidence == "" {
		return sarifResult{}, errors.New("bandit convert: result " + r.TestID + " missing issue_confidence")
	}
	level, ok := severityLevel(r.Severity)
	if !ok {
		return sarifResult{}, fmt.Errorf("bandit convert: result %s has unknown severity %q", r.TestID, r.Severity)
	}
	uri, err := relativeURI(r.Filename, absRoot)
	if err != nil {
		return sarifResult{}, err
	}
	if allowed != nil && !allowed[uri] {
		return sarifResult{}, fmt.Errorf("bandit convert: result %s names %s, which was not analysed", r.TestID, stripControlChars(uri))
	}
	if r.Line < 1 {
		return sarifResult{}, fmt.Errorf("bandit convert: result %s has no line_number", r.TestID)
	}
	if r.ColOffset == nil {
		return sarifResult{}, fmt.Errorf("bandit convert: result %s missing col_offset", r.TestID)
	}
	if *r.ColOffset < 0 {
		return sarifResult{}, fmt.Errorf("bandit convert: result %s has a negative col_offset", r.TestID)
	}
	// Bandit's col_offset is 0-based; SARIF's startColumn is 1-based.
	startColumn := *r.ColOffset + 1
	properties := map[string]string{"confidence": r.Confidence}
	if r.IssueCWE != nil {
		properties["cweId"] = fmt.Sprintf("CWE-%d", r.IssueCWE.ID)
		if r.IssueCWE.Link != "" {
			properties["cweLink"] = r.IssueCWE.Link
		}
	}

	return sarifResult{
		RuleID:     r.TestID,
		Level:      level,
		Message:    sarifMessage{Text: messageText(r.TestID, r.IssueText)},
		Locations:  []sarifLocation{{Physical: &sarifPhysical{Artifact: sarifArtifact{URI: uri}, Region: &sarifRegion{StartLine: r.Line, StartColumn: startColumn}}}},
		Properties: properties,
		RuleName:   r.TestName,
	}, nil
}

// severityLevel maps Bandit's issue_severity to a SARIF level. Bandit reports
// HIGH, MEDIUM and LOW. An absent or unrecognised severity is an error, not a
// silent downgrade.
func severityLevel(severity string) (string, bool) {
	switch severity {
	case "HIGH":
		return "error", true
	case "MEDIUM":
		return "warning", true
	case "LOW":
		return "note", true
	}
	return "", false
}

// relativeURI makes a Bandit filename relative to the scan root using forward
// slashes, and reports an error when it resolves outside root.
func relativeURI(filename, absRoot string) (string, error) {
	if filename == "" {
		return "", errors.New("bandit convert: result missing filename")
	}
	abs := filename
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(absRoot, abs)
	}
	abs, err := filepath.Abs(abs)
	if err != nil {
		return "", fmt.Errorf("bandit convert: filename: %w", err)
	}
	rel, err := filepath.Rel(absRoot, abs)
	if err != nil {
		return "", fmt.Errorf("bandit convert: filename %s: %w", filename, err)
	}
	rel = filepath.ToSlash(rel)
	if rel == ".." || strings.HasPrefix(rel, ".."+"/") {
		return "", fmt.Errorf("bandit convert: %s is outside the scan root", filename)
	}
	if rel == "" || rel == "." {
		return "", fmt.Errorf("bandit convert: result %s names the scan root itself", filename)
	}
	return rel, nil
}

// --- SARIF 2.1.0 output ---

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

type sarifResult struct {
	RuleID     string            `json:"ruleId"`
	Level      string            `json:"level"`
	Message    sarifMessage      `json:"message"`
	Locations  []sarifLocation   `json:"locations,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
	RuleName   string            `json:"-"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	Physical *sarifPhysical `json:"physicalLocation,omitempty"`
}

type sarifPhysical struct {
	Artifact sarifArtifact `json:"artifactLocation"`
	Region   *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

// rulesFromSet returns the rule ids sorted, so the log is deterministic.
func rulesFromSet(set map[string]bool) []sarifRule {
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rules := make([]sarifRule, 0, len(ids))
	for _, id := range ids {
		rules = append(rules, sarifRule{ID: id})
	}
	return rules
}

// marshalSARIF writes one run as a deterministic, indented SARIF log with a
// trailing newline, matching the rest of the scanner's output.
func marshalSARIF(run sarifRun) ([]byte, error) {
	log := sarifLog{Schema: schema, Version: "2.1.0", Runs: []sarifRun{run}}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(&log); err != nil {
		return nil, fmt.Errorf("bandit convert: encode SARIF: %w", err)
	}
	return buf.Bytes(), nil
}

// secretTests are Bandit's hardcoded-password tests, whose issue_text quotes
// the secret itself.
var secretTests = map[string]bool{"B105": true, "B106": true, "B107": true}

// messageText keeps secrets out of the report: for the hardcoded-password tests
// it drops Bandit's text, which embeds the matched value, for a fixed message.
func messageText(testID, text string) string {
	if secretTests[testID] {
		return "Possible hardcoded password: REDACTED"
	}
	return text
}
