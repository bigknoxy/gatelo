// Package config reads and validates the gatelo.yml project file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Limits.
const (
	MaxFileSize      = 1 << 20
	MaxConditions    = 50
	MaxGlobsPerList  = 100
	MaxGlobLen       = 500
	MaxBaseRefLength = 255
)

// Metric names.
const (
	MetricNewFindings     = "new_findings"
	MetricFindings        = "findings"
	MetricNewLineCoverage = "new_line_coverage"
	MetricLineCoverage    = "line_coverage"
)

// Condition is one quality gate condition. It FAILS when value <Op> Threshold.
type Condition struct {
	Metric      string  `yaml:"metric"`
	MinSeverity string  `yaml:"min_severity,omitempty"` // findings metrics only; never empty after validation
	Op          string  `yaml:"op"`                     // "gt" or "lt"
	Threshold   float64 `yaml:"threshold"`
}

// Config is a validated gatelo.yml.
type Config struct {
	Version        int
	Project        string
	Exclude        []string // sources.exclude
	NewBase        string   // new_code.base
	Coverage       []string // coverage.reports
	Sarif          []string // sarif.import
	Gate           []Condition
	CanonicalRules map[string]string // dedup.canonical_rules
	Precedence     []string          // dedup.precedence
}

// DefaultGate returns the gate that applies when gatelo.yml has no gate key.
func DefaultGate() []Condition {
	return []Condition{
		{Metric: MetricNewFindings, MinSeverity: "major", Op: "gt", Threshold: 0},
		{Metric: MetricNewLineCoverage, Op: "lt", Threshold: 80},
	}
}

// Default is what applies when there is no gatelo.yml.
func Default() *Config {
	return &Config{Version: 1, Gate: DefaultGate()}
}

// engineID matches the engine IDs the SARIF importer derives from
// tool.driver.name: lower case, with other characters replaced by "-".
var engineID = regexp.MustCompile(`^[a-z0-9._-]+$`)

type rawCondition struct {
	Metric      string   `yaml:"metric"`
	MinSeverity *string  `yaml:"min_severity"`
	Op          string   `yaml:"op"`
	Threshold   *float64 `yaml:"threshold"`
}

type rawConfig struct {
	Version *int   `yaml:"version"`
	Project string `yaml:"project"`
	Sources struct {
		Exclude []string `yaml:"exclude"`
	} `yaml:"sources"`
	NewCode struct {
		Base string `yaml:"base"`
	} `yaml:"new_code"`
	Coverage struct {
		Reports []string `yaml:"reports"`
	} `yaml:"coverage"`
	Sarif struct {
		Import []string `yaml:"import"`
	} `yaml:"sarif"`
	Gate *struct {
		Conditions *[]rawCondition `yaml:"conditions"`
	} `yaml:"gate"`
	Dedup struct {
		CanonicalRules map[string]string `yaml:"canonical_rules"`
		Precedence     []string          `yaml:"precedence"`
	} `yaml:"dedup"`
}

// Load reads and validates the file at path (at most 1 MiB).
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("%s: file is larger than %d bytes", path, MaxFileSize)
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Parse validates gatelo.yml content. Unknown keys, aliases, anchors and
// multiple YAML documents are errors.
func Parse(data []byte) (*Config, error) {
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("file is larger than %d bytes", MaxFileSize)
	}
	// First pass: structure only. Decoding into a Node does not expand aliases.
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("empty file: version is required")
		}
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, fmt.Errorf("invalid YAML: %w", err)
		}
		return nil, errors.New("more than one YAML document")
	}
	if err := rejectAliases(&root); err != nil {
		return nil, err
	}

	// Second pass: strict decode.
	var raw rawConfig
	sd := yaml.NewDecoder(bytes.NewReader(data))
	sd.KnownFields(true)
	if err := sd.Decode(&raw); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	return build(&raw)
}

func rejectAliases(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode {
		return fmt.Errorf("line %d: YAML aliases are not allowed", n.Line)
	}
	if n.Anchor != "" {
		return fmt.Errorf("line %d: YAML anchors are not allowed", n.Line)
	}
	for _, c := range n.Content {
		if err := rejectAliases(c); err != nil {
			return err
		}
	}
	return nil
}

var projectRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

func build(r *rawConfig) (*Config, error) {
	if r.Version == nil {
		return nil, errors.New("version: required")
	}
	if *r.Version != 1 {
		return nil, fmt.Errorf("version: must be 1, got %d", *r.Version)
	}
	c := &Config{Version: 1, Project: r.Project, NewBase: r.NewCode.Base}
	if r.Project != "" && !projectRe.MatchString(r.Project) {
		return nil, errors.New("project: must match [A-Za-z0-9._-]{1,100}")
	}
	if err := checkRef(c.NewBase); err != nil {
		return nil, fmt.Errorf("new_code.base: %w", err)
	}
	lists := []struct {
		field string
		in    []string
		out   *[]string
	}{
		{"sources.exclude", r.Sources.Exclude, &c.Exclude},
		{"coverage.reports", r.Coverage.Reports, &c.Coverage},
		{"sarif.import", r.Sarif.Import, &c.Sarif},
	}
	for _, l := range lists {
		if err := checkGlobs(l.field, l.in); err != nil {
			return nil, err
		}
		*l.out = l.in
	}
	c.CanonicalRules = r.Dedup.CanonicalRules
	c.Precedence = r.Dedup.Precedence
	for k, v := range c.CanonicalRules {
		if k == "" {
			return nil, errors.New("dedup.canonical_rules: key must not be empty")
		}
		engine, rule, ok := strings.Cut(k, "/")
		if !ok || engine == "" || rule == "" {
			return nil, fmt.Errorf("dedup.canonical_rules[%q]: key must have the form \"engine/rule\"", k)
		}
		if !engineID.MatchString(engine) {
			return nil, fmt.Errorf("dedup.canonical_rules[%q]: engine %q must be a normalised engine ID (lower case; letters, digits, '.', '_' and '-')", k, engine)
		}
		if strings.TrimSpace(rule) != rule || strings.TrimSpace(v) != v {
			return nil, fmt.Errorf("dedup.canonical_rules[%q]: rule ID and value must not have leading or trailing white space", k)
		}
		if v == "" {
			return nil, fmt.Errorf("dedup.canonical_rules[%q]: value must not be empty", k)
		}
	}
	seenEngines := map[string]bool{}
	for i, engine := range c.Precedence {
		field := fmt.Sprintf("dedup.precedence[%d]", i)
		if engine == "" {
			return nil, fmt.Errorf("%s: must not be empty", field)
		}
		if !engineID.MatchString(engine) {
			return nil, fmt.Errorf("%s: engine %q must be a normalised engine ID (lower case; letters, digits, '.', '_' and '-')", field, engine)
		}
		if seenEngines[engine] {
			return nil, fmt.Errorf("%s: duplicate engine %q", field, engine)
		}
		seenEngines[engine] = true
	}
	if r.Gate == nil || r.Gate.Conditions == nil {
		c.Gate = DefaultGate()
		return c, nil
	}
	conds, err := buildConditions(*r.Gate.Conditions)
	if err != nil {
		return nil, err
	}
	c.Gate = conds
	return c, nil
}

func checkRef(s string) error {
	if s == "" {
		return nil
	}
	if len(s) > MaxBaseRefLength {
		return fmt.Errorf("must be at most %d bytes", MaxBaseRefLength)
	}
	if s[0] == '-' {
		return errors.New(`must not start with "-"`)
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == utf8.RuneError {
			return errors.New("must not contain whitespace, control or invalid characters")
		}
	}
	return nil
}

func checkGlobs(field string, globs []string) error {
	if len(globs) > MaxGlobsPerList {
		return fmt.Errorf("%s: at most %d globs", field, MaxGlobsPerList)
	}
	for i, g := range globs {
		f := fmt.Sprintf("%s[%d]", field, i)
		n := utf8.RuneCountInString(g)
		switch {
		case n < 1 || n > MaxGlobLen:
			return fmt.Errorf("%s: length must be 1..%d characters", f, MaxGlobLen)
		case strings.ContainsRune(g, 0):
			return fmt.Errorf("%s: must not contain NUL", f)
		case strings.Contains(g, `\`):
			return fmt.Errorf("%s: must not contain a backslash", f)
		case strings.HasPrefix(g, "/"):
			return fmt.Errorf("%s: must not be absolute", f)
		}
		for _, seg := range strings.Split(g, "/") {
			if seg == ".." {
				return fmt.Errorf(`%s: must not contain a ".." segment`, f)
			}
		}
		if _, err := Match(g, ""); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
	}
	return nil
}

var severities = map[string]bool{"blocker": true, "critical": true, "major": true, "minor": true, "info": true}

func buildConditions(in []rawCondition) ([]Condition, error) {
	if len(in) > MaxConditions {
		return nil, fmt.Errorf("gate.conditions: at most %d conditions", MaxConditions)
	}
	out := make([]Condition, 0, len(in))
	seen := map[[2]string]int{}
	for i, rc := range in {
		f := fmt.Sprintf("gate.conditions[%d]", i)
		cond := Condition{Metric: rc.Metric, Op: rc.Op}
		isFindings := false
		switch rc.Metric {
		case MetricFindings, MetricNewFindings:
			isFindings = true
		case MetricLineCoverage, MetricNewLineCoverage:
		default:
			return nil, fmt.Errorf("%s.metric: must be one of new_findings, findings, new_line_coverage, line_coverage", f)
		}
		if rc.MinSeverity != nil {
			if !isFindings {
				return nil, fmt.Errorf("%s.min_severity: not allowed for coverage metric %q", f, rc.Metric)
			}
			if !severities[*rc.MinSeverity] {
				return nil, fmt.Errorf("%s.min_severity: must be one of blocker, critical, major, minor, info", f)
			}
			cond.MinSeverity = *rc.MinSeverity
		} else if isFindings {
			cond.MinSeverity = "info"
		}
		if rc.Op != "gt" && rc.Op != "lt" {
			return nil, fmt.Errorf(`%s.op: must be "gt" or "lt"`, f)
		}
		if isFindings && rc.Op != "gt" {
			return nil, fmt.Errorf(`%s.op: must be "gt" for findings metrics`, f)
		}
		if !isFindings && rc.Op != "lt" {
			return nil, fmt.Errorf(`%s.op: must be "lt" for coverage metrics`, f)
		}
		if rc.Threshold == nil {
			return nil, fmt.Errorf("%s.threshold: required", f)
		}
		t := *rc.Threshold
		if isFindings {
			if !(t >= 0) || math.IsInf(t, 0) || t != math.Trunc(t) {
				return nil, fmt.Errorf("%s.threshold: must be an integer >= 0", f)
			}
		} else if !(t >= 0 && t <= 100) {
			return nil, fmt.Errorf("%s.threshold: must be between 0 and 100", f)
		}
		cond.Threshold = t
		key := [2]string{cond.Metric, cond.MinSeverity}
		if j, dup := seen[key]; dup {
			return nil, fmt.Errorf("%s: duplicate of gate.conditions[%d] (metric %s%s)", f, j, cond.Metric, sevSuffix(cond.MinSeverity))
		}
		seen[key] = i
		out = append(out, cond)
	}
	return out, nil
}

func sevSuffix(s string) string {
	if s == "" {
		return ""
	}
	return ", min_severity " + strconv.Quote(s)
}
