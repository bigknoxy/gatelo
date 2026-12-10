// Package config reads and validates the gatelo.yml project file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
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
	OnNoData    string  `yaml:"on_no_data,omitempty"` // coverage metrics only: "pass" (default, also when empty) or "fail"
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
	Tracker        Tracker           // tracker.*
	Fix            Fix               // fix.*
	Decoration     Decoration        // decoration.*
}

// Decoration is the validated decoration block used by `gatelo decorate`.
type Decoration struct {
	// SecurityDetails is "show", "count", or empty when the file says nothing.
	SecurityDetails string
}

// Fix is the validated fix block used by `gatelo fix`.
type Fix struct {
	Classes     []string      // fix classes allowed; empty means all known classes
	MaxFiles    int           // files one patch may touch
	MaxLines    int           // added plus removed lines one patch may have
	TestCommand []string      // argv run in the worktree after the engines; empty skips
	TestTimeout time.Duration // limit for TestCommand
	LLM         LLM           // fix.llm: the opt-in LLM patch fallback
}

// LLM is the validated fix.llm block. The API key is never part of it: it is
// read from the environment variable named by APIKeyEnv.
type LLM struct {
	Enabled             bool
	Endpoint            string // https URL; its host is the only host contacted
	Deployment          string // Azure deployment name, or the model for the openai style
	APIStyle            string // LLMStyleAzure or LLMStyleOpenAI
	APIVersion          string // Azure api-version query value
	APIKeyEnv           string // name of the environment variable holding the key
	MaxRequests         int    // requests per run
	MaxPromptTokens     int    // estimated (chars/4) prompt tokens per request
	MaxCompletionTokens int
	Timeout             time.Duration
	// RunTests lets fix.test_command run on a tree patched by the model.
	// Off by default: the endpoint's output would otherwise be executed in
	// CI, so the endpoint becomes a code-execution trust boundary.
	RunTests bool
}

// LLM API styles and defaults.
const (
	LLMStyleAzure           = "azure"
	LLMStyleOpenAI          = "openai"
	DefaultLLMKeyEnv        = "GATELO_LLM_API_KEY"
	DefaultLLMAPIVersion    = "2024-10-21"
	DefaultLLMMaxRequests   = 5
	DefaultLLMMaxPrompt     = 6000
	DefaultLLMMaxCompletion = 2000
	DefaultLLMTimeout       = 60 * time.Second
	MaxLLMRequests          = 100
	MaxLLMTokens            = 200000
	MaxLLMTimeout           = 10 * time.Minute
)

// Fix limits and the classes gatelo knows.
const (
	DefaultFixMaxFiles    = 20
	DefaultFixMaxLines    = 500
	MaxFixCap             = 10000
	DefaultFixTestTimeout = 10 * time.Minute
	MaxFixTestTimeout     = 2 * time.Hour
)

// FixClasses are the fix classes `gatelo fix` implements.
var FixClasses = []string{"ruff", "npm-audit", "llm"}

// DefaultFix returns the fix settings that apply when the block is absent.
func DefaultFix() Fix {
	return Fix{MaxFiles: DefaultFixMaxFiles, MaxLines: DefaultFixMaxLines, TestTimeout: DefaultFixTestTimeout,
		LLM: LLM{APIStyle: LLMStyleAzure, APIVersion: DefaultLLMAPIVersion, APIKeyEnv: DefaultLLMKeyEnv, MaxRequests: DefaultLLMMaxRequests,
			MaxPromptTokens: DefaultLLMMaxPrompt, MaxCompletionTokens: DefaultLLMMaxCompletion, Timeout: DefaultLLMTimeout}}
}

// Tracker kinds and grouping modes.
const (
	KindADO          = "ado"
	KindGitHub       = "github"
	GroupRootCause   = "root_cause"
	GroupFinding     = "finding"
	MaxTrackerCap    = 10000
	MaxTrackerListN  = 50
	MaxTrackerStrLen = 200
)

// Tracker is the validated tracker block used by `gatelo report`.
type Tracker struct {
	Enabled        bool
	Kind           string // "", "ado" or "github"; never empty when Enabled
	Branches       []string
	GroupBy        string
	MaxNewPerRun   int
	MaxOpen        int
	CloseMissing   bool // close items whose finding is gone, for engines that ran completely
	MaxClosePerRun int  // closes per run; the rest wait for the next run
	ExcludeEngines []string
	ADO            TrackerADO
	GitHub         TrackerGitHub
}

// TrackerADO holds Azure DevOps settings.
type TrackerADO struct {
	AreaPath     string
	WorkItemType string
	Tags         []string
	CloseState   string // state set when closing a work item
}

// TrackerGitHub holds GitHub settings.
type TrackerGitHub struct {
	Labels []string
}

// DefaultTracker returns the tracker settings that apply when the block is
// absent or a key is omitted. The tracker is disabled (dry run).
func DefaultTracker() Tracker {
	return Tracker{
		Branches:       []string{"main"},
		GroupBy:        GroupRootCause,
		MaxNewPerRun:   10,
		MaxOpen:        50,
		MaxClosePerRun: 10,
		ADO:            TrackerADO{WorkItemType: "Bug", Tags: []string{"gatelo"}, CloseState: "Closed"},
		GitHub:         TrackerGitHub{Labels: []string{"gatelo"}},
	}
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
	return &Config{Version: 1, Gate: DefaultGate(), Tracker: DefaultTracker(), Fix: DefaultFix()}
}

// engineID matches the engine IDs the SARIF importer derives from
// tool.driver.name: lower case, with other characters replaced by "-".
var engineID = regexp.MustCompile(`^[a-z0-9._-]+$`)

type rawCondition struct {
	Metric      string   `yaml:"metric"`
	MinSeverity *string  `yaml:"min_severity"`
	Op          string   `yaml:"op"`
	Threshold   *float64 `yaml:"threshold"`
	OnNoData    *string  `yaml:"on_no_data"`
}

type rawTracker struct {
	Enabled        bool      `yaml:"enabled"`
	Kind           string    `yaml:"kind"`
	Branches       *[]string `yaml:"branches"`
	GroupBy        string    `yaml:"group_by"`
	MaxNewPerRun   *int      `yaml:"max_new_per_run"`
	MaxOpen        *int      `yaml:"max_open"`
	CloseMissing   bool      `yaml:"close_missing"`
	MaxClosePerRun *int      `yaml:"max_close_per_run"`
	ExcludeEngines []string  `yaml:"exclude_engines"`
	ADO            struct {
		AreaPath     string    `yaml:"area_path"`
		WorkItemType string    `yaml:"work_item_type"`
		Tags         *[]string `yaml:"tags"`
		CloseState   string    `yaml:"close_state"`
	} `yaml:"ado"`
	GitHub struct {
		Labels *[]string `yaml:"labels"`
	} `yaml:"github"`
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
	Tracker    rawTracker `yaml:"tracker"`
	Decoration struct {
		SecurityDetails *string `yaml:"security_details"`
	} `yaml:"decoration"`
	Fix struct {
		Classes     []string `yaml:"classes"`
		MaxFiles    *int     `yaml:"max_files"`
		MaxLines    *int     `yaml:"max_lines"`
		TestCommand []string `yaml:"test_command"`
		TestTimeout string   `yaml:"test_timeout"`
		LLM         rawLLM   `yaml:"llm"`
	} `yaml:"fix"`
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
	if v := r.Decoration.SecurityDetails; v != nil {
		if *v != "show" && *v != "count" {
			return nil, fmt.Errorf("decoration.security_details: must be \"show\" or \"count\", got %q", *v)
		}
		c.Decoration.SecurityDetails = *v
	}
	tr, err := buildTracker(&r.Tracker)
	if err != nil {
		return nil, err
	}
	c.Tracker = tr
	fx, err := buildFix(&r.Fix)
	if err != nil {
		return nil, err
	}
	c.Fix = fx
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

func buildFix(r *struct {
	Classes     []string `yaml:"classes"`
	MaxFiles    *int     `yaml:"max_files"`
	MaxLines    *int     `yaml:"max_lines"`
	TestCommand []string `yaml:"test_command"`
	TestTimeout string   `yaml:"test_timeout"`
	LLM         rawLLM   `yaml:"llm"`
}) (Fix, error) {
	f := DefaultFix()
	seen := map[string]bool{}
	if err := checkStrings("fix.classes", r.Classes, func(s string) error {
		if !slices.Contains(FixClasses, s) {
			return fmt.Errorf("unknown fix class %q (known: %s)", s, strings.Join(FixClasses, ", "))
		}
		if seen[s] {
			return fmt.Errorf("duplicate class %q", s)
		}
		seen[s] = true
		return nil
	}); err != nil {
		return f, err
	}
	f.Classes = r.Classes
	for _, cp := range []struct {
		field string
		in    *int
		out   *int
	}{{"fix.max_files", r.MaxFiles, &f.MaxFiles}, {"fix.max_lines", r.MaxLines, &f.MaxLines}} {
		if cp.in == nil {
			continue
		}
		if *cp.in < 1 || *cp.in > MaxFixCap {
			return f, fmt.Errorf("%s: must be between 1 and %d", cp.field, MaxFixCap)
		}
		*cp.out = *cp.in
	}
	if err := checkStrings("fix.test_command", r.TestCommand, func(s string) error {
		if strings.ContainsRune(s, 0) {
			return errors.New("must not contain a NUL byte")
		}
		return nil
	}); err != nil {
		return f, err
	}
	f.TestCommand = r.TestCommand
	if r.TestTimeout != "" {
		d, err := time.ParseDuration(r.TestTimeout)
		if err != nil || d <= 0 || d > MaxFixTestTimeout {
			return f, fmt.Errorf("fix.test_timeout: must be a duration above 0 and at most %s, such as 10m", MaxFixTestTimeout)
		}
		f.TestTimeout = d
	}
	l, err := buildLLM(&r.LLM, f.LLM)
	if err != nil {
		return f, err
	}
	f.LLM = l
	return f, nil
}

type rawLLM struct {
	Enabled             bool   `yaml:"enabled"`
	Endpoint            string `yaml:"endpoint"`
	Deployment          string `yaml:"deployment"`
	Model               string `yaml:"model"`
	APIStyle            string `yaml:"api_style"`
	APIVersion          string `yaml:"api_version"`
	APIKeyEnv           string `yaml:"api_key_env"`
	MaxRequests         *int   `yaml:"max_requests_per_run"`
	MaxPromptTokens     *int   `yaml:"max_prompt_tokens"`
	MaxCompletionTokens *int   `yaml:"max_completion_tokens"`
	Timeout             string `yaml:"timeout"`
	RunTests            bool   `yaml:"run_tests"`
}

var (
	llmNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}$`)
	llmVerRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$`)
)

// buildLLM validates fix.llm. Nothing is required while it is disabled, but a
// present endpoint must still be https so a typo cannot hide until enabling.
func buildLLM(r *rawLLM, d LLM) (LLM, error) {
	l := d
	l.Enabled, l.RunTests = r.Enabled, r.RunTests
	if r.Endpoint != "" {
		u, err := url.Parse(r.Endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
			(u.Path != "" && u.Path != "/") || strings.ContainsAny(r.Endpoint, " \t\r\n") {
			return l, errors.New("fix.llm.endpoint: must be an https URL with a host and no credentials, path or query, such as https://myres.openai.azure.com")
		}
		l.Endpoint = "https://" + strings.ToLower(u.Host)
	}
	switch r.APIStyle {
	case "":
	case LLMStyleAzure, LLMStyleOpenAI:
		l.APIStyle = r.APIStyle
	default:
		return l, errors.New(`fix.llm.api_style: must be "azure" or "openai"`)
	}
	l.Deployment = r.Deployment
	if r.Deployment == "" {
		l.Deployment = r.Model
	} else if r.Model != "" && r.Model != r.Deployment {
		return l, errors.New("fix.llm: set deployment or model, not both with different values")
	}
	if l.Deployment != "" && !llmNameRe.MatchString(l.Deployment) {
		return l, errors.New("fix.llm.deployment: letters, digits and . _ : / - only, at most 80 characters")
	}
	if r.APIVersion != "" {
		if !llmVerRe.MatchString(r.APIVersion) {
			return l, errors.New("fix.llm.api_version: letters, digits and . _ - only")
		}
		l.APIVersion = r.APIVersion
	}
	// The repository config cannot choose which environment variable is sent
	// as the key: naming SYSTEM_ACCESSTOKEN or GITHUB_TOKEN would send that
	// credential to the endpoint.
	if r.APIKeyEnv != "" && r.APIKeyEnv != DefaultLLMKeyEnv {
		return l, fmt.Errorf("fix.llm.api_key_env: the key is always read from %s; remove this field", DefaultLLMKeyEnv)
	}
	for _, cp := range []struct {
		field string
		in    *int
		out   *int
		max   int
	}{{"fix.llm.max_requests_per_run", r.MaxRequests, &l.MaxRequests, MaxLLMRequests},
		{"fix.llm.max_prompt_tokens", r.MaxPromptTokens, &l.MaxPromptTokens, MaxLLMTokens},
		{"fix.llm.max_completion_tokens", r.MaxCompletionTokens, &l.MaxCompletionTokens, MaxLLMTokens}} {
		if cp.in == nil {
			continue
		}
		if *cp.in < 1 || *cp.in > cp.max {
			return l, fmt.Errorf("%s: must be between 1 and %d", cp.field, cp.max)
		}
		*cp.out = *cp.in
	}
	if r.Timeout != "" {
		t, err := time.ParseDuration(r.Timeout)
		if err != nil || t <= 0 || t > MaxLLMTimeout {
			return l, fmt.Errorf("fix.llm.timeout: must be a duration above 0 and at most %s, such as 60s", MaxLLMTimeout)
		}
		l.Timeout = t
	}
	if l.Enabled {
		if l.Endpoint == "" {
			return l, errors.New("fix.llm.endpoint: required when fix.llm.enabled is true")
		}
		if l.Deployment == "" {
			return l, errors.New("fix.llm.deployment (or model): required when fix.llm.enabled is true")
		}
	}
	return l, nil
}

func buildTracker(r *rawTracker) (Tracker, error) {
	t := DefaultTracker()
	t.Enabled = r.Enabled
	switch r.Kind {
	case "", KindADO, KindGitHub:
		t.Kind = r.Kind
	default:
		return t, errors.New(`tracker.kind: must be "ado" or "github"`)
	}
	if t.Enabled && t.Kind == "" {
		return t, errors.New("tracker.kind: required when tracker.enabled is true")
	}
	switch r.GroupBy {
	case "":
	case GroupRootCause, GroupFinding:
		t.GroupBy = r.GroupBy
	default:
		return t, errors.New(`tracker.group_by: must be "root_cause" or "finding"`)
	}
	t.CloseMissing = r.CloseMissing
	caps := []struct {
		field string
		in    *int
		out   *int
	}{
		{"tracker.max_new_per_run", r.MaxNewPerRun, &t.MaxNewPerRun},
		{"tracker.max_open", r.MaxOpen, &t.MaxOpen},
		{"tracker.max_close_per_run", r.MaxClosePerRun, &t.MaxClosePerRun},
	}
	for _, cp := range caps {
		if cp.in == nil {
			continue
		}
		if *cp.in < 0 || *cp.in > MaxTrackerCap {
			return t, fmt.Errorf("%s: must be between 0 and %d", cp.field, MaxTrackerCap)
		}
		*cp.out = *cp.in
	}
	if r.Branches != nil {
		if err := checkStrings("tracker.branches", *r.Branches, checkRef); err != nil {
			return t, err
		}
		t.Branches = *r.Branches
	}
	if err := checkStrings("tracker.exclude_engines", r.ExcludeEngines, func(s string) error {
		if !engineID.MatchString(s) {
			return errors.New("must be a normalised engine ID (lower case; letters, digits, '.', '_' and '-')")
		}
		return nil
	}); err != nil {
		return t, err
	}
	t.ExcludeEngines = r.ExcludeEngines
	if err := checkLine("tracker.ado.area_path", r.ADO.AreaPath); err != nil {
		return t, err
	}
	t.ADO.AreaPath = r.ADO.AreaPath
	if r.ADO.WorkItemType != "" {
		if err := checkLine("tracker.ado.work_item_type", r.ADO.WorkItemType); err != nil {
			return t, err
		}
		t.ADO.WorkItemType = r.ADO.WorkItemType
	}
	if r.ADO.CloseState != "" {
		if err := checkLine("tracker.ado.close_state", r.ADO.CloseState); err != nil {
			return t, err
		}
		t.ADO.CloseState = r.ADO.CloseState
	}
	if r.ADO.Tags != nil {
		if err := checkStrings("tracker.ado.tags", *r.ADO.Tags, func(s string) error { return checkLine("", s) }); err != nil {
			return t, err
		}
		t.ADO.Tags = *r.ADO.Tags
	}
	if r.GitHub.Labels != nil {
		if err := checkStrings("tracker.github.labels", *r.GitHub.Labels, func(s string) error { return checkLine("", s) }); err != nil {
			return t, err
		}
		t.GitHub.Labels = *r.GitHub.Labels
	}
	return t, nil
}

// checkLine requires a single-line string without control characters.
func checkLine(field, s string) error {
	pre := ""
	if field != "" {
		pre = field + ": "
	}
	if utf8.RuneCountInString(s) > MaxTrackerStrLen {
		return fmt.Errorf("%sat most %d characters", pre, MaxTrackerStrLen)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%smust be valid UTF-8", pre)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("%smust not contain control characters", pre)
		}
	}
	return nil
}

func checkStrings(field string, in []string, check func(string) error) error {
	if len(in) > MaxTrackerListN {
		return fmt.Errorf("%s: at most %d entries", field, MaxTrackerListN)
	}
	for i, s := range in {
		if s == "" {
			return fmt.Errorf("%s[%d]: must not be empty", field, i)
		}
		if err := check(s); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}
	}
	return nil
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
		if rc.OnNoData != nil {
			if isFindings {
				return nil, fmt.Errorf("%s.on_no_data: not allowed for findings metric %q", f, rc.Metric)
			}
			if *rc.OnNoData != "pass" && *rc.OnNoData != "fail" {
				return nil, fmt.Errorf(`%s.on_no_data: must be "pass" or "fail"`, f)
			}
			cond.OnNoData = *rc.OnNoData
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
