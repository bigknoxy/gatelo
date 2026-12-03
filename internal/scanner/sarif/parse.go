package sarif

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"path"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"

	"gatelo/internal/scanner/model"
)

const (
	defaultMaxBytes  = 64 << 20
	maxMessageBytes  = 8192
	maxSecondaryLocs = 50
	maxRegionValue   = 10_000_000
)

// Options controls Parse.
type Options struct {
	Root     string // absolute path of the repo root; used to make file URIs repo-relative. May be "".
	EngineID string // if set, overrides the engine id taken from tool.driver.name
	MaxBytes int64  // input size limit; 0 means 64 MiB
	// RawPaths is for producers that write plain file paths instead of URI
	// references. Schemes, percent escapes, and whitespace are kept literally.
	// All other path checks still apply.
	RawPaths bool
}

// Skip describes one result that was dropped.
type Skip struct {
	Run, Index int
	Reason     string
}

// Result is the outcome of Parse.
type Result struct {
	Findings []model.Finding
	Skipped  []Skip
}

// --- SARIF wire types (only what we read) ---

type sarifLog struct {
	Version string `json:"version"`
	Runs    []run  `json:"runs"`
}

type run struct {
	Tool struct {
		Driver driver `json:"driver"`
	} `json:"tool"`
	Results            []result               `json:"results"`
	Artifacts          []artifact             `json:"artifacts"`
	OriginalURIBaseIDs map[string]artifactLoc `json:"originalUriBaseIds"`

	rawPaths bool // copied from Options.RawPaths
}

type driver struct {
	Name                 string             `json:"name"`
	Rules                []rule             `json:"rules"`
	GlobalMessageStrings map[string]mString `json:"globalMessageStrings"`
}

type rule struct {
	ID                   string `json:"id"`
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	ShortDescription mString                    `json:"shortDescription"`
	MessageStrings   map[string]mString         `json:"messageStrings"`
	Properties       map[string]json.RawMessage `json:"properties"`
}

type mString struct {
	Text string `json:"text"`
}

type message struct {
	Text      string   `json:"text"`
	ID        string   `json:"id"`
	Arguments []string `json:"arguments"`
}

type ruleRef struct {
	ID    string `json:"id"`
	Index *int   `json:"index"`
}

type result struct {
	RuleID              string                     `json:"ruleId"`
	RuleIndex           *int                       `json:"ruleIndex"`
	Rule                *ruleRef                   `json:"rule"`
	Kind                string                     `json:"kind"`
	Level               string                     `json:"level"`
	Message             message                    `json:"message"`
	Locations           []location                 `json:"locations"`
	RelatedLocations    []location                 `json:"relatedLocations"`
	PartialFingerprints map[string]string          `json:"partialFingerprints"`
	Fingerprints        map[string]string          `json:"fingerprints"`
	Suppressions        []suppression              `json:"suppressions"`
	Properties          map[string]json.RawMessage `json:"properties"`
}

type suppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

type location struct {
	PhysicalLocation *physicalLocation `json:"physicalLocation"`
	Message          mString           `json:"message"`
}

type physicalLocation struct {
	ArtifactLocation *artifactLoc `json:"artifactLocation"`
	Region           *region      `json:"region"`
}

type artifactLoc struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
	Index     *int   `json:"index"`
}

type artifact struct {
	Location *artifactLoc `json:"location"`
}

type region struct {
	StartLine   lenientInt `json:"startLine"`
	StartColumn lenientInt `json:"startColumn"`
	EndLine     lenientInt `json:"endLine"`
	EndColumn   lenientInt `json:"endColumn"`
}

// lenientInt decodes any JSON value without failing. Anything that is not an
// integer in [1, maxRegionValue] becomes 0, which means "missing".
type lenientInt int

func (l *lenientInt) UnmarshalJSON(b []byte) error {
	*l = 0
	s := strings.TrimSpace(string(b))
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		f, ferr := strconv.ParseFloat(s, 64)
		if ferr != nil || math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || f > maxRegionValue {
			return nil
		}
		n = int64(f)
	}
	if n >= 1 && n <= maxRegionValue {
		*l = lenientInt(n)
	}
	return nil
}

// Parse reads a SARIF 2.1.0 log and returns its findings, sorted.
func Parse(r io.Reader, opt Options) (*Result, error) {
	limit := opt.MaxBytes
	if limit <= 0 {
		limit = defaultMaxBytes
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("sarif: read: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("sarif: input exceeds the %d byte limit", limit)
	}
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		return nil, fmt.Errorf("sarif: invalid JSON: %w", err)
	}
	if log.Version == "" {
		return nil, errors.New("sarif: missing \"version\" (want \"2.1.0\")")
	}
	if log.Version != "2.1.0" {
		return nil, fmt.Errorf("sarif: unsupported version %q (want \"2.1.0\")", log.Version)
	}
	res := &Result{Findings: []model.Finding{}}
	root := normRoot(opt.Root, opt.RawPaths)
	for ri := range log.Runs {
		rn := &log.Runs[ri]
		rn.rawPaths = opt.RawPaths
		engine := opt.EngineID
		if engine == "" {
			engine = engineFromName(rn.Tool.Driver.Name)
			if engine == "" {
				return nil, fmt.Errorf("sarif: run %d: tool.driver.name is empty and no engine id was given", ri)
			}
		}
		for i := range rn.Results {
			f, reason := convert(rn, &rn.Results[i], engine, root)
			if reason != "" {
				res.Skipped = append(res.Skipped, Skip{Run: ri, Index: i, Reason: reason})
				continue
			}
			res.Findings = append(res.Findings, f)
		}
	}
	model.SortFindings(res.Findings)
	return res, nil
}

var badEngineChars = regexp.MustCompile(`[^a-z0-9._-]+`)

func engineFromName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	return badEngineChars.ReplaceAllString(strings.ToLower(name), "-")
}

func convert(rn *run, r *result, engine, root string) (model.Finding, string) {
	var f model.Finding
	if r.Kind != "" && r.Kind != "fail" {
		return f, fmt.Sprintf("result kind %q is not a failure", r.Kind)
	}
	rl := findRule(rn, r)
	ruleID := r.RuleID
	if ruleID == "" && r.Rule != nil {
		ruleID = r.Rule.ID
	}
	if ruleID == "" && rl != nil {
		ruleID = rl.ID
	}
	if ruleID == "" {
		return f, "no rule id"
	}

	if len(r.Locations) == 0 {
		return f, "no location"
	}
	loc, err := convertLocation(rn, &r.Locations[0], root)
	if err != nil {
		return f, "location: " + err.Error()
	}

	f = model.Finding{
		EngineID:     engine,
		EngineRuleID: ruleID,
		Location:     loc,
		Message:      buildMessage(rn, r, rl, ruleID),
		Severity:     severityOf(r, rl),
	}

	if len(r.PartialFingerprints) > 0 || len(r.Fingerprints) > 0 {
		f.Fingerprints = make(map[string]string, len(r.PartialFingerprints)+len(r.Fingerprints))
		for k, v := range r.Fingerprints {
			f.Fingerprints[k] = v
		}
		for k, v := range r.PartialFingerprints {
			f.Fingerprints[k] = v
		}
	}

	// A suppression counts only when it is in effect: status "accepted", or no
	// status (SARIF 2.1.0 section 3.35.3 makes "accepted" the default). A
	// "rejected" or "underReview" suppression leaves the finding active.
	for _, s := range r.Suppressions {
		if s.Status != "" && s.Status != "accepted" {
			continue
		}
		kind := "engine"
		if s.Kind == "inSource" {
			kind = "inline"
		}
		f.Suppressed = &model.Suppression{Kind: kind, Reason: truncate(s.Justification)}
		break
	}

	for i := range r.RelatedLocations {
		if len(f.SecondaryLocations) >= maxSecondaryLocs {
			break
		}
		l, err := convertLocation(rn, &r.RelatedLocations[i], root)
		if err != nil {
			continue
		}
		f.SecondaryLocations = append(f.SecondaryLocations, model.SecondaryLocation{
			Location: l,
			Message:  truncate(strings.TrimSpace(r.RelatedLocations[i].Message.Text)),
		})
	}
	return f, ""
}

func findRule(rn *run, r *result) *rule {
	rules := rn.Tool.Driver.Rules
	id := r.RuleID
	idx := -1
	if r.RuleIndex != nil {
		idx = *r.RuleIndex
	}
	if r.Rule != nil {
		if id == "" {
			id = r.Rule.ID
		}
		if idx < 0 && r.Rule.Index != nil {
			idx = *r.Rule.Index
		}
	}
	if idx >= 0 && idx < len(rules) && (id == "" || rules[idx].ID == id) {
		return &rules[idx]
	}
	if id != "" {
		for i := range rules {
			if rules[i].ID == id {
				return &rules[i]
			}
		}
	}
	return nil
}

func severityOf(r *result, rl *rule) model.Severity {
	if s, ok := securitySeverity(r.Properties); ok {
		return s
	}
	level := r.Level
	if level == "" && rl != nil {
		level = rl.DefaultConfiguration.Level
	}
	if rl != nil {
		if s, ok := securitySeverity(rl.Properties); ok {
			return s
		}
	}
	switch level {
	case "error":
		return model.SeverityMajor
	case "note", "none":
		return model.SeverityInfo
	}
	return model.SeverityMinor
}

// securitySeverity reads the GitHub "security-severity" property (0-10).
func securitySeverity(props map[string]json.RawMessage) (model.Severity, bool) {
	raw, ok := props["security-severity"]
	if !ok {
		return "", false
	}
	var v float64
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		f, err := strconv.ParseFloat(strings.TrimSpace(str), 64)
		if err != nil {
			return "", false
		}
		v = f
	} else if err := json.Unmarshal(raw, &v); err != nil {
		return "", false
	}
	switch {
	case v >= 9.0:
		return model.SeverityBlocker, true
	case v >= 7.0:
		return model.SeverityCritical, true
	case v >= 4.0:
		return model.SeverityMajor, true
	case v > 0:
		return model.SeverityMinor, true
	}
	return "", false
}

var placeholder = regexp.MustCompile(`\{(\d+)\}`)

func buildMessage(rn *run, r *result, rl *rule, ruleID string) string {
	text := r.Message.Text
	if text == "" && r.Message.ID != "" {
		var tpl string
		if rl != nil {
			tpl = rl.MessageStrings[r.Message.ID].Text
		}
		if tpl == "" {
			tpl = rn.Tool.Driver.GlobalMessageStrings[r.Message.ID].Text
		}
		text = expand(tpl, r.Message.Arguments)
	}
	text = strings.TrimSpace(text)
	if text == "" && rl != nil {
		text = strings.TrimSpace(rl.ShortDescription.Text)
	}
	if text == "" {
		text = ruleID
	}
	return truncate(text)
}

// expand replaces the {n} placeholders of tpl with args. It stops as soon as
// the output reaches maxMessageBytes, so a template with many placeholders
// and a large argument cannot produce more than about two messages of work.
func expand(tpl string, args []string) string {
	var sb strings.Builder
	put := func(s string) bool {
		if room := maxMessageBytes - sb.Len(); len(s) > room {
			s = s[:room]
		}
		sb.WriteString(s)
		return sb.Len() < maxMessageBytes
	}
	rest := tpl
	for {
		loc := placeholder.FindStringIndex(rest)
		if loc == nil {
			put(rest)
			break
		}
		if !put(rest[:loc[0]]) {
			break
		}
		m := rest[loc[0]:loc[1]]
		if n, err := strconv.Atoi(m[1 : len(m)-1]); err == nil && n < len(args) {
			m = args[n]
		}
		if !put(m) {
			break
		}
		rest = rest[loc[1]:]
	}
	return strings.ToValidUTF8(sb.String(), "")
}

// truncate cuts s to maxMessageBytes without splitting a UTF-8 sequence.
func truncate(s string) string {
	if len(s) <= maxMessageBytes {
		return s
	}
	cut := maxMessageBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func convertLocation(rn *run, l *location, root string) (model.Location, error) {
	var out model.Location
	if l.PhysicalLocation == nil {
		return out, errors.New("no physicalLocation")
	}
	p, err := resolveURI(rn, l.PhysicalLocation.ArtifactLocation, root)
	if err != nil {
		return out, err
	}
	out.Path = p
	if rg := l.PhysicalLocation.Region; rg != nil && rg.StartLine >= 1 {
		out.StartLine = int(rg.StartLine)
		out.StartColumn = int(rg.StartColumn)
		out.EndLine = int(rg.EndLine)
		out.EndColumn = int(rg.EndColumn)
		if out.EndLine < out.StartLine {
			out.EndLine = out.StartLine
		}
	}
	return out, nil
}

// --- paths ---

var schemeRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]+):`)

func hasDrive(p string) bool {
	if len(p) < 2 || p[1] != ':' {
		return false
	}
	c := p[0] | 0x20
	return c >= 'a' && c <= 'z'
}

func isAbs(p string, rawPaths bool) bool {
	return strings.HasPrefix(p, "/") || (usesWindowsPaths(rawPaths) && hasDrive(p))
}

func usesWindowsPaths(rawPaths bool) bool { return !rawPaths || runtime.GOOS == "windows" }

// uriToPath turns a SARIF URI reference or a literal file path into a
// slash-separated path string. The result may still be absolute or contain "..".
func uriToPath(raw string, literal bool) (string, error) {
	dec := raw
	if !literal {
		s := strings.TrimSpace(raw)
		if m := schemeRe.FindStringSubmatch(s); m != nil {
			if !strings.EqualFold(m[1], "file") {
				return "", fmt.Errorf("unsupported URI scheme %q", m[1])
			}
			s = s[len(m[0]):]
			if strings.HasPrefix(s, "//") {
				host, rest, hasSlash := strings.Cut(s[2:], "/")
				if host != "" && !strings.EqualFold(host, "localhost") {
					return "", errors.New("UNC or remote file URI")
				}
				s = rest
				if hasSlash {
					s = "/" + s
				}
			}
		}
		var err error
		if dec, err = url.PathUnescape(s); err != nil {
			return "", fmt.Errorf("bad percent-encoding: %w", err)
		}
	}
	if usesWindowsPaths(literal) {
		dec = strings.ReplaceAll(dec, `\`, "/")
	}
	for i := 0; i < len(dec); i++ {
		if dec[i] < 0x20 || dec[i] == 0x7f {
			return "", errors.New("control character in path")
		}
	}
	if !literal && len(dec) >= 3 && dec[0] == '/' && hasDrive(dec[1:]) && (len(dec) == 3 || dec[3] == '/') {
		dec = dec[1:]
	}
	return dec, nil
}

func joinPath(base, p string) string {
	if base == "" {
		return p
	}
	return strings.TrimRight(base, "/") + "/" + p
}

func resolveBase(rn *run, id string, seen map[string]bool) (string, error) {
	e, ok := rn.OriginalURIBaseIDs[id]
	if !ok {
		return "", nil // unresolved ids are ignored: the path stays relative to the root
	}
	if seen[id] {
		return "", fmt.Errorf("uriBaseId cycle at %q", id)
	}
	seen[id] = true
	s := ""
	if e.URI != "" {
		var err error
		if s, err = uriToPath(e.URI, rn.rawPaths); err != nil {
			return "", err
		}
	}
	if !isAbs(s, rn.rawPaths) && e.URIBaseID != "" {
		b, err := resolveBase(rn, e.URIBaseID, seen)
		if err != nil {
			return "", err
		}
		s = joinPath(b, s)
	}
	return s, nil
}

func resolveURI(rn *run, al *artifactLoc, root string) (string, error) {
	if al == nil {
		return "", errors.New("no artifactLocation")
	}
	uri, ubi := al.URI, al.URIBaseID
	if uri == "" && al.Index != nil && *al.Index >= 0 && *al.Index < len(rn.Artifacts) {
		if a := rn.Artifacts[*al.Index].Location; a != nil {
			uri, ubi = a.URI, a.URIBaseID
		}
	}
	if uri == "" || (!rn.rawPaths && strings.TrimSpace(uri) == "") {
		return "", errors.New("no uri")
	}
	p, err := uriToPath(uri, rn.rawPaths)
	if err != nil {
		return "", err
	}
	if !isAbs(p, rn.rawPaths) && ubi != "" {
		b, err := resolveBase(rn, ubi, map[string]bool{})
		if err != nil {
			return "", err
		}
		p = joinPath(b, p)
	}
	return makeRelative(p, root, rn.rawPaths)
}

func normRoot(root string, rawPaths bool) string {
	if !rawPaths {
		root = strings.TrimSpace(root)
	}
	if usesWindowsPaths(rawPaths) {
		root = strings.ReplaceAll(root, `\`, "/")
	}
	if root == "" {
		return ""
	}
	return path.Clean(root)
}

// makeRelative returns a clean repo-relative path or an error. It is the
// path-traversal defence for both URI references and literal paths.
func makeRelative(p, root string, rawPaths bool) (string, error) {
	if strings.HasPrefix(p, "//") {
		return "", errors.New("UNC path")
	}
	rel := ""
	if isAbs(p, rawPaths) {
		if root == "" {
			return "", errors.New("absolute path and no repo root given")
		}
		p = path.Clean(p)
		prefix := root
		if !strings.HasSuffix(prefix, "/") {
			prefix += "/"
		}
		if len(p) < len(prefix) {
			return "", errors.New("path is outside the repo root")
		}
		head := p[:len(prefix)]
		if head != prefix && !(usesWindowsPaths(rawPaths) && hasDrive(prefix) && strings.EqualFold(head, prefix)) {
			return "", errors.New("path is outside the repo root")
		}
		rel = p[len(prefix):]
	} else {
		rel = path.Clean(p)
	}
	switch {
	case rel == "" || rel == "." || rel == ".." || strings.HasPrefix(rel, "../"):
		return "", errors.New("path is empty or escapes the repo root")
	case isAbs(rel, rawPaths):
		return "", errors.New("path is not repo-relative")
	}
	return rel, nil
}
