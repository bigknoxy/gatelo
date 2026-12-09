// Package eslint adapts ESLint to the engine runner.
//
// This file holds Convert, the pure core of ESLint's output conversion: it
// turns the JSON that the ESLint entry writes from lintFiles(...) into a SARIF
// 2.1.0 log. ESLint has no built-in SARIF formatter, so the runner asks ESLint
// for JSON and converts it in Go (decision D3 in the eslint plan) before the
// normal SARIF path checks it, which keeps the line, rule and severity mapping
// unit-testable without the engine.
package eslint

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

// securityRules are the ESLint rules that gatelo treats as high severity
// regardless of the severity number ESLint assigns, because their violations are
// security-relevant (dynamic code execution).
var securityRules = map[string]bool{
	"no-eval":         true,
	"no-implied-eval": true,
	"no-new-func":     true,
}

// eslintFile is one entry of ESLint's lintFiles() array: the result for one
// file.
type eslintFile struct {
	FilePath           string          `json:"filePath"`
	Messages           []eslintMessage `json:"messages"`
	SuppressedMessages []eslintMessage `json:"suppressedMessages"`
}

// eslintMessage is one ESLint message. ruleId is null for a fatal parse error.
type eslintMessage struct {
	RuleID    string `json:"ruleId"`
	Severity  int    `json:"severity"`
	Message   string `json:"message"`
	Line      int    `json:"line"`
	Column    int    `json:"column"`
	EndLine   *int   `json:"endLine"`
	EndColumn *int   `json:"endColumn"`
	Fatal     bool   `json:"fatal"`
}

// Convert turns the JSON that the ESLint entry's lintFiles(...) writes into a
// SARIF 2.1.0 log. root is the analysed directory: each file's absolute
// filePath is made relative to it and must stay inside it, so a finding can
// never name a file outside the scan. When analysed is not nil, every file
// must be one of its forward-slash paths, so a finding for an unanalysed file
// fails the run.
//
// A message whose severity is 2 becomes a SARIF "error" with a gatelo severity
// of "medium"; severity 1 becomes a "warning" with a gatelo severity of "low".
// The security rules no-eval, no-implied-eval and no-new-func always carry a
// gatelo severity of "high". A fatal message (a parse error) is skipped: the
// validator is what turns a parse error into a skipped file and a run failure,
// so the converter never invents a finding for one. Suppressed messages are not
// converted into findings: inline config is off, so a non-empty
// suppressedMessages is itself the failure the validator reports.
//
// Malformed JSON, a file outside root, a file not in analysed, a message with no
// ruleId, or an unrecognised severity is an error: a converter must never
// silently drop or invent a finding.
func Convert(raw []byte, root string, analysed map[string]bool) ([]byte, error) {
	if err := checkReport(raw); err != nil {
		return nil, fmt.Errorf("eslint convert: %w", err)
	}
	var files []eslintFile
	if err := json.Unmarshal(raw, &files); err != nil {
		return nil, fmt.Errorf("eslint convert: malformed JSON: %w", err)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("eslint convert: root: %w", err)
	}

	ruleSet := map[string]bool{}
	results := make([]sarifResult, 0)
	for i := range files {
		f := &files[i]
		uri, err := relativeURI(f.FilePath, absRoot)
		if err != nil {
			return nil, err
		}
		if analysed != nil && !analysed[uri] {
			return nil, fmt.Errorf("eslint convert: %s was not analysed", stripControlChars(uri))
		}
		for j := range f.Messages {
			if f.Messages[j].Fatal {
				continue // a parse error is handled by the validator, not the converter
			}
			r, err := convertMessage(f.Messages[j], uri)
			if err != nil {
				return nil, err
			}
			ruleSet[r.RuleID] = true
			results = append(results, r)
		}
	}

	rules := rulesFromSet(ruleSet)
	return marshalSARIF(sarifRun{
		Tool:    sarifTool{Driver: sarifDriver{Name: "eslint", Rules: rules}},
		Results: results,
	})
}

// convertMessage maps one ESLint message to a SARIF result. The uri (already
// relative to root) is supplied by Convert, which has validated it.
func convertMessage(m eslintMessage, uri string) (sarifResult, error) {
	if m.RuleID == "" {
		return sarifResult{}, errors.New("eslint convert: message has no ruleId")
	}
	level, ok := levelForSeverity(m.Severity)
	if !ok {
		return sarifResult{}, fmt.Errorf("eslint convert: message for %s has unknown severity %d", m.RuleID, m.Severity)
	}
	if m.Line < 1 {
		return sarifResult{}, fmt.Errorf("eslint convert: message for %s has no line", m.RuleID)
	}
	// ESLint columns are 1-based; a column of 0 is invalid.
	if m.Column < 1 {
		return sarifResult{}, fmt.Errorf("eslint convert: message for %s has an invalid column %d", m.RuleID, m.Column)
	}
	region := &sarifRegion{StartLine: m.Line, StartColumn: m.Column}
	if m.EndLine != nil && *m.EndLine >= 1 {
		region.EndLine = *m.EndLine
	}
	if m.EndColumn != nil && *m.EndColumn >= 1 {
		region.EndColumn = *m.EndColumn
	}
	return sarifResult{
		RuleID:     m.RuleID,
		Level:      level,
		Message:    sarifMessage{Text: m.Message},
		Locations:  []sarifLocation{{Physical: &sarifPhysical{Artifact: sarifArtifact{URI: uri}, Region: region}}},
		Properties: securityProperties(m.RuleID),
	}, nil
}

// levelForSeverity maps ESLint's numeric severity to a SARIF level. ESLint
// reports 1 (warning) and 2 (error); 0 (off) or any other value is an error, not
// a silent downgrade.
func levelForSeverity(severity int) (string, bool) {
	switch severity {
	case 2:
		return "error", true
	case 1:
		return "warning", true
	}
	return "", false
}

// securityProperties gives the security rules a "security-severity" of 8.0,
// which the SARIF parser maps to high regardless of level (sarif/write.go uses
// the same score). Other rules carry none, so their severity follows the level:
// "error" is medium and "warning" is low.
func securityProperties(ruleID string) map[string]string {
	if securityRules[ruleID] {
		return map[string]string{"security-severity": "8.0"}
	}
	return nil
}

// stripControlChars drops control characters from a path that appears in an
// error message, so untrusted bytes cannot inject newlines.
func stripControlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// relativeURI makes an ESLint filePath relative to the scan root using forward
// slashes, and reports an error when it resolves outside root.
func relativeURI(filename, absRoot string) (string, error) {
	if filename == "" {
		return "", errors.New("eslint convert: file missing filePath")
	}
	abs := filename
	// A rooted path without a drive letter is not absolute on Windows, but
	// filepath.Abs anchors it to the current drive, as the root was.
	rooted := strings.HasPrefix(abs, "/") || strings.HasPrefix(abs, string(filepath.Separator))
	if !filepath.IsAbs(abs) && !rooted {
		abs = filepath.Join(absRoot, abs)
	}
	abs, err := filepath.Abs(abs)
	if err != nil {
		return "", fmt.Errorf("eslint convert: filePath: %w", err)
	}
	rel, err := filepath.Rel(absRoot, abs)
	if err != nil {
		return "", fmt.Errorf("eslint convert: filePath %s: %w", filename, err)
	}
	rel = filepath.ToSlash(rel)
	if rel == ".." || strings.HasPrefix(rel, ".."+"/") {
		return "", fmt.Errorf("eslint convert: %s is outside the scan root", filename)
	}
	if rel == "" || rel == "." {
		return "", fmt.Errorf("eslint convert: filePath %s names the scan root itself", filename)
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
	ID string `json:"id"`
}

type sarifResult struct {
	RuleID     string            `json:"ruleId"`
	Level      string            `json:"level"`
	Message    sarifMessage      `json:"message"`
	Locations  []sarifLocation   `json:"locations,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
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
	EndLine     int `json:"endLine,omitempty"`
	EndColumn   int `json:"endColumn,omitempty"`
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
		return nil, fmt.Errorf("eslint convert: encode SARIF: %w", err)
	}
	return buf.Bytes(), nil
}
