package sarif

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"path"
	"reflect"
	"regexp"
	"runtime"
	"sort"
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
	// maxNotificationItems limits, per Parse call, the number of notifications
	// plus notification locations read from all invocations. It limits the
	// count only. Exceeding it fails the parse: silently dropping an error
	// notification could hide a failed run.
	maxNotificationItems = 10_000
	// maxNotificationPaths bounds the paths kept from one notification.
	maxNotificationPaths = 50
	// maxInvocations bounds the invocations of one run.
	maxInvocations = 1000
	// maxPathBytes bounds, in bytes, every URI, base URI, uriBaseId that is
	// looked up, and joined or resolved path. Exceeding it fails the whole
	// parse, even for one result; the error names the run and the result.
	maxPathBytes = 4096
	// maxRuleIDBytes bounds ruleId, rule.id and each rule descriptor id. It is
	// checked in checkValues, before any conversion.
	maxRuleIDBytes = 1024
	// maxRuleIDRetries bounds how many shortened ids findRule tries after the
	// exact id ("A/b/c" then "A/b" then "A").
	maxRuleIDRetries = 8
	// maxEchoBytes bounds the input text repeated in an error or skip reason.
	maxEchoBytes = 200
	echoMarker   = "...[truncated]"
)

var errPathTooLong = fmt.Errorf("URI or path exceeds the %d byte limit", maxPathBytes)

// clip cuts input text that is about to be echoed in an error or skip reason.
func clip(s string) string {
	if len(s) <= maxEchoBytes {
		return s
	}
	cut := maxEchoBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + echoMarker
}

// clipJSON clips the input text that encoding/json copies into a type error,
// for example an over-long number literal.
func clipJSON(err error) error {
	var te *json.UnmarshalTypeError
	if !errors.As(err, &te) {
		return err
	}
	c := *te
	c.Value, c.Field = clip(c.Value), clip(c.Field)
	return &c
}

// Options controls Parse.
type Options struct {
	Root     string // absolute path of the repo root; used to make file URIs repo-relative. May be "".
	EngineID string // if set, overrides the engine id taken from tool.driver.name
	MaxBytes int64  // input size limit; 0 means 64 MiB
	// RawPaths is for producers that write plain file paths instead of URI
	// references. Schemes, percent escapes, and whitespace are kept literally.
	// All other path checks still apply.
	RawPaths bool
	// LocalPaths is for output produced on this machine. A backslash is a path
	// separator only when runtime.GOOS is "windows"; elsewhere it is a literal
	// character. Drive-letter paths are absolute only on Windows. When false
	// (the default) the historical rules apply.
	LocalPaths bool
	// Invocations turns on reading runs[].invocations, which fills
	// Result.Notifications and Result.ExecutionFailed and can fail the parse.
	// It is meant to be set by the engine runner. When false (the default) the
	// invocations key is ignored entirely.
	Invocations bool
	// RootBaseIDs lists the uriBaseId values that mean "relative to Root"
	// when originalUriBaseIds has no entry for them. Any other id without an
	// entry makes its path invalid. When nil the list is %SRCROOT%, SRCROOT,
	// ROOTPATH and PROJECTROOT; an empty non-nil list allows none.
	RootBaseIDs []string
}

// Skip describes one result that was dropped.
type Skip struct {
	Run, Index int
	Reason     string
}

// Notification is a tool notification from an invocation's
// toolExecutionNotifications or toolConfigurationNotifications. The parser only
// reports it; whether it fails a run is the caller's decision.
type Notification struct {
	// Level is "none", "note", "warning" or "error"; "warning" when absent or
	// null. Any other value fails the parse.
	// INFERRED: "warning" is the SARIF 2.1.0 default for notification level,
	// taken from memory of the spec; the section was not checked offline.
	Level   string
	Message string   // message.text, truncated to maxMessageBytes
	Paths   []string // repo-relative, validated like finding paths
}

// Origin is the engine-reported detail behind one finding. Origins[i]
// describes Findings[i].
//
// The maps are read-only. They are not copies: all findings of one rule share
// the same RuleProperties map, so a write would change other origins.
type Origin struct {
	Level, RuleLevel           string
	Properties, RuleProperties map[string]json.RawMessage // result and rule property bags; nil when empty
}

// Result is the outcome of Parse.
type Result struct {
	// Findings are sorted. Origins is index-aligned with Findings, so
	// len(Origins) == len(Findings) always.
	Findings []model.Finding
	Origins  []Origin
	Skipped  []Skip
	// Notifications are in input order, across all runs and invocations.
	// Empty unless Options.Invocations is set.
	Notifications []Notification
	// ExecutionFailed is true when any invocation has executionSuccessful false.
	// It only reports; the parser does not decide that a run failed. Always
	// false unless Options.Invocations is set.
	ExecutionFailed bool
	// DroppedSecondaryLocations counts the relatedLocations entries of the
	// returned findings that did not become secondary locations, across all
	// runs: those that could not be converted (for example a path that
	// escapes the root) and those past the per-finding limit. Entries past the
	// limit are counted without being examined.
	DroppedSecondaryLocations int
}

// --- SARIF wire types (only what we read) ---

type sarifLog struct {
	Version string `json:"version"`
	Runs    []run  `json:"runs"`
}

type run struct {
	Tool struct {
		Driver     driver      `json:"driver"`
		Extensions []extension `json:"extensions"`
	} `json:"tool"`
	Results            []result               `json:"results"`
	Artifacts          []artifact             `json:"artifacts"`
	OriginalURIBaseIDs map[string]artifactLoc `json:"originalUriBaseIds"`
	// Invocations is not decoded; with Options.Invocations it is walked. It
	// is listed so that the key may not repeat.
	Invocations skipJSON `json:"invocations"`

	rawPaths    bool                  // copied from Options.RawPaths
	localPaths  bool                  // copied from Options.LocalPaths
	bases       map[string]baseResult // resolveBase cache
	rootBases   map[string]bool       // ids that need no originalUriBaseIds entry
	ruleByID    ruleIDIndex           // driver: rule id index; built on first use
	extRuleByID []ruleIDIndex         // per extension, as ruleByID; built on first use
	comps       *componentIndex       // guid and name index over driver and extensions; built on first use
	ruleSteps   int                   // rules examined by id lookups
}

// failFlag decodes executionSuccessful. Null is ignored; any other
// non-boolean is an error.
type failFlag bool

func (f *failFlag) UnmarshalJSON(b []byte) error {
	switch string(b) {
	case "false":
		*f = true
	case "true", "null":
	default:
		return errors.New("executionSuccessful is not a boolean")
	}
	return nil
}

// wireInvocation lists the keys read from an invocation. Its values are
// walked, so that nothing is copied before the limits apply.
type wireInvocation struct {
	ExecutionSuccessful            skipJSON `json:"executionSuccessful"`
	ToolExecutionNotifications     skipJSON `json:"toolExecutionNotifications"`
	ToolConfigurationNotifications skipJSON `json:"toolConfigurationNotifications"`
}

// wireNotification holds the decoded parts of a notification. Its locations
// are walked one at a time instead, under the item budget.
type wireNotification struct {
	Level     *string  `json:"level"`
	Message   mString  `json:"message"`
	Locations skipJSON `json:"locations"`
}

// skipJSON accepts any value and keeps nothing.
type skipJSON struct{}

func (*skipJSON) UnmarshalJSON([]byte) error { return nil }

// readProperties lists the keys the parser reads from a property bag.
type readProperties struct {
	SecuritySeverity json.RawMessage `json:"security-severity"`
}

// The objects the parser reads, none of which may repeat a key it reads.
var (
	logShape          = shapeOf(reflect.TypeOf(sarifLog{}))
	invocationShape   = shapeOf(reflect.TypeOf(wireInvocation{}))
	notificationShape = shapeOf(reflect.TypeOf(wireNotification{}))
	locationShape     = shapeOf(reflect.TypeOf(location{}))
)

type driver struct {
	Name                 string             `json:"name"`
	GUID                 string             `json:"guid"`
	Rules                []rule             `json:"rules"`
	GlobalMessageStrings map[string]mString `json:"globalMessageStrings"`
}

// extension is one tool.extensions entry. Its rules are looked up by a result
// whose rule reference names it through toolComponent.
type extension struct {
	Name  string `json:"name"`
	GUID  string `json:"guid"`
	Rules []rule `json:"rules"`
}

type rule struct {
	ID                   string                     `json:"id"`
	DefaultConfiguration ruleConfig                 `json:"defaultConfiguration"`
	ShortDescription     mString                    `json:"shortDescription"`
	MessageStrings       map[string]mString         `json:"messageStrings"`
	Properties           map[string]json.RawMessage `json:"properties"`
}

type ruleConfig struct {
	Level levelValue `json:"level"`
}

// levelValue is the level of a result or of a rule's default configuration.
// Decoding never fails, so that checkValues can say where a bad value is.
// Absent and null leave both fields empty.
type levelValue struct {
	text    string // one of the SARIF levels, or ""
	invalid string // the raw value when it is anything else
}

func (l *levelValue) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil || !isLevel(s) {
		*l = levelValue{invalid: clip(string(b))}
		return nil
	}
	*l = levelValue{text: s}
	return nil
}

func isLevel(s string) bool {
	switch s {
	case "none", "note", "warning", "error":
		return true
	}
	return false
}

// checkValues rejects a level or security-severity that cannot be read, in any
// rule or result of the run, whether or not it ends up in a finding.
func checkValues(rn *run) error {
	for i := range rn.Tool.Driver.Rules {
		if err := checkRule(&rn.Tool.Driver.Rules[i]); err != nil {
			return fmt.Errorf("rule %d: %w", i, err)
		}
	}
	for e := range rn.Tool.Extensions {
		for i := range rn.Tool.Extensions[e].Rules {
			if err := checkRule(&rn.Tool.Extensions[e].Rules[i]); err != nil {
				return fmt.Errorf("extension %d rule %d: %w", e, i, err)
			}
		}
	}
	for i := range rn.Results {
		r := &rn.Results[i]
		if len(r.RuleID) > maxRuleIDBytes || (r.Rule != nil && len(r.Rule.ID) > maxRuleIDBytes) {
			return fmt.Errorf("result %d: rule id is longer than %d bytes", i, maxRuleIDBytes)
		}
		if bad := r.Level.invalid; bad != "" {
			return fmt.Errorf("result %d: invalid level %s", i, bad)
		}
		if _, _, err := securityScore(r.Properties); err != nil {
			return fmt.Errorf("result %d: properties: %w", i, err)
		}
	}
	return nil
}

// checkRule rejects a rule's level or security-severity that cannot be read.
func checkRule(rl *rule) error {
	if len(rl.ID) > maxRuleIDBytes {
		return fmt.Errorf("rule id is longer than %d bytes", maxRuleIDBytes)
	}
	if bad := rl.DefaultConfiguration.Level.invalid; bad != "" {
		return fmt.Errorf("defaultConfiguration: invalid level %s", bad)
	}
	if _, _, err := securityScore(rl.Properties); err != nil {
		return fmt.Errorf("properties: %w", err)
	}
	return nil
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
	ID            string            `json:"id"`
	Index         *int              `json:"index"`
	ToolComponent *toolComponentRef `json:"toolComponent"`
}

// toolComponentRef names the tool component (the driver, or an extension)
// whose rules hold the rule of a result.
//
// Name and GUID are pointers so that absent, null and empty differ: an empty
// string fails the parse, and null counts as absent.
type toolComponentRef struct {
	Name  *string `json:"name"`
	GUID  *string `json:"guid"`
	Index *int    `json:"index"`
}

// strOf is the value of an optional string field, "" when absent.
func strOf(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

type result struct {
	RuleID              string                     `json:"ruleId"`
	RuleIndex           *int                       `json:"ruleIndex"`
	Rule                *ruleRef                   `json:"rule"`
	Kind                string                     `json:"kind"`
	Level               levelValue                 `json:"level"`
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
	err = json.Unmarshal(data, &log)
	// Anything but a syntax error means data is valid JSON. Repeated keys are
	// reported first: after one, a type error may be about either value.
	var syntax *json.SyntaxError
	if !errors.As(err, &syntax) {
		if repeated := uniqueKeys(data, logShape); repeated != nil {
			return nil, fmt.Errorf("sarif: %w", repeated)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("sarif: invalid JSON: %w", clipJSON(err))
	}
	if log.Version == "" {
		return nil, errors.New("sarif: missing \"version\" (want \"2.1.0\")")
	}
	if log.Version != "2.1.0" {
		return nil, fmt.Errorf("sarif: unsupported version %q (want \"2.1.0\")", clip(log.Version))
	}
	var invocations [][]byte
	if opt.Invocations {
		if invocations, err = invocationValues(data); err != nil {
			return nil, fmt.Errorf("sarif: %w", err)
		}
	}
	res := &Result{Findings: []model.Finding{}, Origins: []Origin{}}
	win := windowsForm(opt.RawPaths, opt.LocalPaths, runtime.GOOS)
	root := normRoot(opt.Root, opt.RawPaths, win)
	budget := maxNotificationItems
	ids := opt.RootBaseIDs
	if ids == nil {
		ids = []string{"%SRCROOT%", "SRCROOT", "ROOTPATH", "PROJECTROOT"}
	}
	rootBases := make(map[string]bool, len(ids))
	for _, id := range ids {
		rootBases[id] = true
	}
	for ri := range log.Runs {
		rn := &log.Runs[ri]
		rn.rawPaths = opt.RawPaths
		rn.localPaths = opt.LocalPaths
		rn.rootBases = rootBases
		engine := opt.EngineID
		if engine == "" {
			engine = engineFromName(rn.Tool.Driver.Name)
			if engine == "" {
				return nil, fmt.Errorf("sarif: run %d: tool.driver.name is empty and no engine id was given", ri)
			}
		}
		if err := checkValues(rn); err != nil {
			return nil, fmt.Errorf("sarif: run %d: %w", ri, err)
		}
		if ri < len(invocations) {
			if err := readInvocations(rn, invocations[ri], root, &budget, res); err != nil {
				return nil, fmt.Errorf("sarif: run %d: %w", ri, err)
			}
		}
		for i := range rn.Results {
			f, rl, reason, err := convert(rn, &rn.Results[i], engine, root, &res.DroppedSecondaryLocations)
			if err != nil {
				return nil, fmt.Errorf("sarif: run %d: result %d: %w", ri, i, err)
			}
			if reason != "" {
				res.Skipped = append(res.Skipped, Skip{Run: ri, Index: i, Reason: reason})
				continue
			}
			res.Findings = append(res.Findings, f)
			res.Origins = append(res.Origins, originOf(&rn.Results[i], rl))
		}
	}
	sortAligned(res.Findings, res.Origins)
	return res, nil
}

// invocationValues returns, per run index, the invocations value of each run
// in data (nil if none), as subslices of data. data must be valid JSON without
// repeated keys.
func invocationValues(data []byte) ([][]byte, error) {
	var out [][]byte
	err := walk(data, '{', func(key, runs []byte) error {
		if !keyIs(key, "runs") {
			return nil
		}
		return walk(runs, '[', func(_, rn []byte) error {
			var value []byte
			err := walk(rn, '{', func(key, val []byte) error {
				if keyIs(key, "invocations") {
					value = val
				}
				return nil
			})
			out = append(out, value)
			return err
		})
	})
	return out, err
}

// readInvocations adds the failure flag and notifications of one run to res.
// list is the run's invocations value. Each limit is applied before the item
// it counts is decoded.
func readInvocations(rn *run, list []byte, root string, budget *int, res *Result) error {
	index := 0
	err := walk(list, '[', func(_, inv []byte) error {
		if index >= maxInvocations {
			return fmt.Errorf("more than %d invocations in one run", maxInvocations)
		}
		if err := readInvocation(rn, inv, root, budget, res); err != nil {
			return fmt.Errorf("invocation %d: %w", index, err)
		}
		index++
		return nil
	})
	if err != nil {
		return fmt.Errorf("invocations: %w", err)
	}
	return nil
}

// readInvocation reads one invocation. Execution notifications are listed
// before configuration notifications.
func readInvocation(rn *run, inv []byte, root string, budget *int, res *Result) error {
	if err := uniqueKeys(inv, invocationShape); err != nil {
		return err
	}
	for pass, array := range []string{"toolExecutionNotifications", "toolConfigurationNotifications"} {
		err := walk(inv, '{', func(key, val []byte) error {
			if pass == 0 && keyIs(key, "executionSuccessful") {
				var failed failFlag
				if err := failed.UnmarshalJSON(val); err != nil {
					return err
				}
				if failed {
					res.ExecutionFailed = true
				}
			}
			if !keyIs(key, array) {
				return nil
			}
			ns, err := readNotifications(rn, val, root, budget)
			if err != nil {
				return fmt.Errorf("%s: %w", array, err)
			}
			res.Notifications = append(res.Notifications, ns...)
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// originOf records the engine-reported level and property bags of one result
// and of its rule (nil if none). The maps are the decoded ones, not copies:
// copying a rule's bag for every finding would multiply memory by the result
// count.
func originOf(r *result, rl *rule) Origin {
	o := Origin{Level: r.Level.text, Properties: nonEmpty(r.Properties)}
	if rl != nil {
		o.RuleLevel = rl.DefaultConfiguration.Level.text
		o.RuleProperties = nonEmpty(rl.Properties)
	}
	return o
}

func nonEmpty(m map[string]json.RawMessage) map[string]json.RawMessage {
	if len(m) == 0 {
		return nil
	}
	return m
}

// sortAligned sorts fs with the same order as model.SortFindings and applies
// the same permutation to os, so Origins[i] keeps describing Findings[i].
// findingLess must stay in step with model.SortFindings; the tests check it.
func sortAligned(fs []model.Finding, os []Origin) {
	idx := make([]int, len(fs))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return findingLess(fs[idx[a]], fs[idx[b]]) })
	nf := make([]model.Finding, len(fs))
	no := make([]Origin, len(os))
	for k, i := range idx {
		nf[k] = fs[i]
		no[k] = os[i]
	}
	copy(fs, nf)
	copy(os, no)
}

func findingLess(a, b model.Finding) bool {
	switch {
	case a.Location.Path != b.Location.Path:
		return a.Location.Path < b.Location.Path
	case a.Location.StartLine != b.Location.StartLine:
		return a.Location.StartLine < b.Location.StartLine
	case a.Location.StartColumn != b.Location.StartColumn:
		return a.Location.StartColumn < b.Location.StartColumn
	case a.EngineID != b.EngineID:
		return a.EngineID < b.EngineID
	case a.EngineRuleID != b.EngineRuleID:
		return a.EngineRuleID < b.EngineRuleID
	}
	return a.Message < b.Message
}

// spend takes one item from the per-Parse notification budget.
func spend(budget *int) error {
	if *budget <= 0 {
		return fmt.Errorf("more than %d notifications and notification locations", maxNotificationItems)
	}
	*budget--
	return nil
}

// readNotifications decodes one toolExecutionNotifications or
// toolConfigurationNotifications array. Each notification and each of its
// locations costs one unit of budget. A location without a physical artifact
// carries no path and is skipped; a location whose path is invalid fails.
func readNotifications(rn *run, raw []byte, root string, budget *int) ([]Notification, error) {
	var out []Notification
	index := -1
	err := walk(raw, '[', func(_, elem []byte) error {
		index++
		if err := spend(budget); err != nil {
			return err
		}
		n, err := readNotification(rn, elem, root, budget)
		if err != nil {
			return fmt.Errorf("notification %d: %w", index, err)
		}
		out = append(out, n)
		return nil
	})
	return out, err
}

// readNotification decodes one notification and its locations.
func readNotification(rn *run, elem []byte, root string, budget *int) (Notification, error) {
	var none Notification
	if err := uniqueKeys(elem, notificationShape); err != nil {
		return none, err
	}
	var w wireNotification
	if err := json.Unmarshal(elem, &w); err != nil {
		return none, clipJSON(err)
	}
	n := Notification{Level: "warning", Message: truncate(strings.TrimSpace(w.Message.Text))}
	if w.Level != nil {
		if !isLevel(*w.Level) {
			return none, fmt.Errorf("invalid level %q", clip(*w.Level))
		}
		n.Level = *w.Level
	}
	var locations []byte
	if err := walk(elem, '{', func(key, val []byte) error {
		if keyIs(key, "locations") {
			locations = val
		}
		return nil
	}); err != nil {
		return none, err
	}
	err := walk(locations, '[', func(_, elem []byte) error {
		if err := spend(budget); err != nil {
			return err
		}
		if err := uniqueKeys(elem, locationShape); err != nil {
			return fmt.Errorf("location: %w", err)
		}
		var l location
		if err := json.Unmarshal(elem, &l); err != nil {
			return clipJSON(err)
		}
		if l.PhysicalLocation == nil || l.PhysicalLocation.ArtifactLocation == nil {
			return nil
		}
		if len(n.Paths) >= maxNotificationPaths {
			return fmt.Errorf("more than %d paths in one notification", maxNotificationPaths)
		}
		p, err := resolveURI(rn, l.PhysicalLocation.ArtifactLocation, root)
		if err != nil {
			return fmt.Errorf("path: %w", err)
		}
		n.Paths = append(n.Paths, p)
		return nil
	})
	if err != nil {
		return none, err
	}
	return n, nil
}

var badEngineChars = regexp.MustCompile(`[^a-z0-9._-]+`)

func engineFromName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	return badEngineChars.ReplaceAllString(strings.ToLower(name), "-")
}

// convert turns one result into a finding and returns the rule it matched, if
// any. A non-empty reason means the result is skipped; an error fails the parse.
// Related locations left out of a returned finding are added to dropped.
func convert(rn *run, r *result, engine, root string, dropped *int) (model.Finding, *rule, string, error) {
	var f model.Finding
	skip := func(reason string) (model.Finding, *rule, string, error) {
		return model.Finding{}, nil, reason, nil
	}
	if err := checkReference(rn, r); err != nil {
		return f, nil, "", err
	}
	if r.Kind != "" && r.Kind != "fail" {
		return skip(fmt.Sprintf("result kind %q is not a failure", clip(r.Kind)))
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
		return skip("no rule id")
	}

	if len(r.Locations) == 0 {
		return skip("no location")
	}
	loc, err := convertLocation(rn, &r.Locations[0], root)
	if errors.Is(err, errPathTooLong) {
		return f, nil, "", fmt.Errorf("location: %w", err)
	}
	if err != nil {
		return skip("location: " + err.Error())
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
			*dropped += len(r.RelatedLocations) - i
			break
		}
		l, err := convertLocation(rn, &r.RelatedLocations[i], root)
		if errors.Is(err, errPathTooLong) {
			return f, nil, "", fmt.Errorf("related location: %w", err)
		}
		if err != nil {
			*dropped++
			continue
		}
		f.SecondaryLocations = append(f.SecondaryLocations, model.SecondaryLocation{
			Location: l,
			Message:  truncate(strings.TrimSpace(r.RelatedLocations[i].Message.Text)),
		})
	}
	return f, rl, "", nil
}

// componentOf returns the tool component that a result's rule reference names:
// -1 for the driver, else the position in tool.extensions. A result without a
// toolComponent names the driver. A toolComponent index of -1 or more names an
// extension (-1 means no index); an index past the end fails, and so does one
// below -1. When an index names an extension, a guid or name given alongside it
// must equal that extension's. Otherwise a guid, if given, must match exactly
// one component (the driver or one extension), and a miss fails; with no guid,
// the name must match exactly one component. A toolComponent with no usable
// index, guid or name fails: it does not name the driver.
func componentOf(rn *run, r *result) (int, error) {
	if r.Rule == nil || r.Rule.ToolComponent == nil {
		return -1, nil
	}
	tc := r.Rule.ToolComponent
	if tc.Index != nil && *tc.Index < -1 {
		return 0, fmt.Errorf("rule toolComponent index %d is below -1", *tc.Index)
	}
	if tc.GUID != nil && *tc.GUID == "" {
		return 0, errors.New("rule toolComponent guid is empty")
	}
	if tc.Name != nil && *tc.Name == "" {
		return 0, errors.New("rule toolComponent name is empty")
	}
	guid, name := strOf(tc.GUID), strOf(tc.Name)
	if tc.Index != nil && *tc.Index >= 0 {
		i := *tc.Index
		if i >= len(rn.Tool.Extensions) {
			return 0, fmt.Errorf("rule toolComponent index %d is out of range (%d extensions)", i, len(rn.Tool.Extensions))
		}
		e := &rn.Tool.Extensions[i]
		if guid != "" && e.GUID != guid {
			return 0, fmt.Errorf("rule toolComponent index %d has guid %q, not %q", i, clip(e.GUID), clip(guid))
		}
		if name != "" && e.Name != name {
			return 0, fmt.Errorf("rule toolComponent index %d has name %q, not %q", i, clip(e.Name), clip(name))
		}
		return i, nil
	}
	if guid == "" && name == "" {
		return 0, errors.New("rule toolComponent names no tool component: it needs an index, guid or name")
	}
	ci := rn.components()
	if guid != "" {
		// A guid is authoritative: it is never replaced by a name.
		hits := ci.byGUID[guid]
		switch len(hits) {
		case 0:
			return 0, fmt.Errorf("rule toolComponent guid %q matches no tool component", clip(guid))
		case 1:
			if name != "" {
				if got := rn.componentName(hits[0]); got != name {
					return 0, fmt.Errorf("rule toolComponent guid %q names component %q, not name %q", clip(guid), clip(got), clip(name))
				}
			}
			return hits[0], nil
		}
		return 0, fmt.Errorf("rule toolComponent guid %q matches %d tool components", clip(guid), len(hits))
	}
	hits := ci.byName[name]
	switch len(hits) {
	case 0:
		return 0, fmt.Errorf("rule toolComponent name %q matches no tool component", clip(name))
	case 1:
		return hits[0], nil
	}
	return 0, fmt.Errorf("rule toolComponent name %q matches %d tool components", clip(name), len(hits))
}

// componentIndex maps each guid and each name to the tool components that have
// it: -1 is the driver, i is extension i.
type componentIndex struct {
	byGUID map[string][]int
	byName map[string][]int
}

// components returns the guid and name index, built on first use so that each
// lookup costs no scan of the extensions.
func (rn *run) components() *componentIndex {
	if rn.comps != nil {
		return rn.comps
	}
	ci := &componentIndex{byGUID: map[string][]int{}, byName: map[string][]int{}}
	add := func(i int, name, guid string) {
		ci.byGUID[guid] = append(ci.byGUID[guid], i)
		ci.byName[name] = append(ci.byName[name], i)
	}
	add(-1, rn.Tool.Driver.Name, rn.Tool.Driver.GUID)
	for i := range rn.Tool.Extensions {
		add(i, rn.Tool.Extensions[i].Name, rn.Tool.Extensions[i].GUID)
	}
	rn.comps = ci
	return ci
}

// componentName is the name of component i: the driver for -1, else extension i.
func (rn *run) componentName(i int) string {
	if i < 0 {
		return rn.Tool.Driver.Name
	}
	return rn.Tool.Extensions[i].Name
}

// refID is the rule id a result names: ruleId, else rule.id.
func refID(r *result) string {
	if r.RuleID != "" {
		return r.RuleID
	}
	if r.Rule != nil {
		return r.Rule.ID
	}
	return ""
}

// refIndex is the rule index a result names: ruleIndex, else rule.index. It is
// -1 when there is none, or when it is negative.
func refIndex(r *result) int {
	idx := -1
	if r.RuleIndex != nil {
		idx = *r.RuleIndex
	}
	if idx < 0 && r.Rule != nil && r.Rule.Index != nil {
		idx = *r.Rule.Index
	}
	return idx
}

// checkReference fails a result whose rule references are contradictory or
// malformed. It never picks one side. It fails when:
//   - ruleId and rule.id are both set and differ, or ruleIndex and rule.index
//     are both set (and not -1) and differ;
//   - an index (ruleIndex or rule.index) is below -1, or names no rule in the
//     selected component (an explicit index past the end is an error; this is a
//     deliberate compatibility choice: an index is explicit, so a bad one is not
//     replaced by the id);
//   - the rule at the index has another id, and the result's id is not that id
//     followed by "/" (a SARIF hierarchical id) with no empty segment; or the
//     result's id is such a child while a rule with exactly that id also exists
//     in the component (the exact rule wins, so the reference is ambiguous).
//
// An id with no rule of its own is not an error here: the finding then has no
// rule metadata.
func checkReference(rn *run, r *result) error {
	if r.RuleID != "" && r.Rule != nil && r.Rule.ID != "" && r.RuleID != r.Rule.ID {
		return fmt.Errorf("ruleId %q and rule id %q differ", clip(r.RuleID), clip(r.Rule.ID))
	}
	if r.RuleIndex != nil && r.Rule != nil && r.Rule.Index != nil && *r.RuleIndex >= 0 && *r.Rule.Index >= 0 && *r.RuleIndex != *r.Rule.Index {
		return fmt.Errorf("ruleIndex %d and rule index %d differ", *r.RuleIndex, *r.Rule.Index)
	}
	comp, err := componentOf(rn, r)
	if err != nil {
		return err
	}
	rules, byID := rn.ruleSet(comp)
	for _, p := range explicitIndexes(r) {
		if *p < -1 {
			return fmt.Errorf("rule index %d is below -1", *p)
		}
		if *p >= len(rules) {
			return fmt.Errorf("rule index %d is out of range (%d rules)", *p, len(rules))
		}
	}
	idx, id := refIndex(r), refID(r)
	if idx < 0 && id != "" {
		exactCount := rn.countRuleID(byID, rules, id)
		if exactCount > 1 {
			return fmt.Errorf("rule id %q names %d rules; a rule index is required", clip(id), exactCount)
		}
		if exactCount == 0 && !hasEmptySegment(id) {
			for n := 0; n < maxRuleIDRetries; n++ {
				cut := strings.LastIndex(id, "/")
				if cut < 0 {
					break
				}
				removed := id[cut+1:]
				id = id[:cut]
				if id == "" || removed == "" {
					break
				}
				count := rn.countRuleID(byID, rules, id)
				if count > 1 {
					return fmt.Errorf("rule id %q names %d rules; a rule index is required", clip(id), count)
				}
				if count == 1 {
					break // findRule stops here too; shorter ids are not consulted
				}
			}
		}
	}
	id = refID(r)
	if idx >= 0 && idx < len(rules) && id != "" {
		at := rules[idx].ID
		if id != at {
			if hasEmptySegment(id) || !strings.HasPrefix(id, at+"/") {
				return fmt.Errorf("rule index %d is rule %q, not rule %q", idx, clip(at), clip(id))
			}
			if _, ok := rn.indexRules(byID, rules, id); ok {
				return fmt.Errorf("rule index %d is rule %q, but rule %q exists", idx, clip(at), clip(id))
			}
		}
	}
	return nil
}

// explicitIndexes returns the rule indexes the result sets (ruleIndex and
// rule.index), each one that is present.
func explicitIndexes(r *result) []*int {
	var out []*int
	if r.RuleIndex != nil {
		out = append(out, r.RuleIndex)
	}
	if r.Rule != nil && r.Rule.Index != nil {
		out = append(out, r.Rule.Index)
	}
	return out
}

// hasEmptySegment reports whether a hierarchical id has an empty segment: it
// starts or ends with "/", or contains "//". Such an id is looked up exactly,
// with no retry and no prefix match.
func hasEmptySegment(id string) bool {
	return strings.HasPrefix(id, "/") || strings.HasSuffix(id, "/") || strings.Contains(id, "//")
}

// ruleSet returns the rules of component comp (-1 is the driver) and the
// position of each id in them, built once per run.
type ruleIDIndex struct {
	first  map[string]int
	counts map[string]int
}

func (rn *run) ruleSet(comp int) ([]rule, *ruleIDIndex) {
	if comp < 0 {
		return rn.Tool.Driver.Rules, &rn.ruleByID
	}
	if rn.extRuleByID == nil {
		rn.extRuleByID = make([]ruleIDIndex, len(rn.Tool.Extensions))
	}
	return rn.Tool.Extensions[comp].Rules, &rn.extRuleByID[comp]
}

// findRule returns the rule a result names: in the driver, or in the extension
// its rule reference names (see componentOf). A rule index in range names that
// rule (checkReference has already rejected an invalid index). Otherwise the
// exact id names the first rule with it. A missing id with no empty segment is
// retried with the id cut at its last "/", up to maxRuleIDRetries times, so
// "A/b/c" tries "A/b", then "A". It returns nil when there is none, or when the
// references are invalid; convert reports the latter.
func findRule(rn *run, r *result) *rule {
	if checkReference(rn, r) != nil {
		return nil
	}
	comp, _ := componentOf(rn, r)
	rules, byID := rn.ruleSet(comp)
	if idx := refIndex(r); idx >= 0 && idx < len(rules) {
		return &rules[idx]
	}
	id := refID(r)
	if id == "" {
		return nil
	}
	if i, ok := byID.first[id]; ok {
		return &rules[i]
	}
	if hasEmptySegment(id) {
		return nil
	}
	for n := 0; n < maxRuleIDRetries; n++ {
		cut := strings.LastIndex(id, "/")
		if cut < 0 {
			break
		}
		removed := id[cut+1:]
		id = id[:cut]
		if id == "" || removed == "" {
			break
		}
		if i, ok := byID.first[id]; ok {
			return &rules[i]
		}
	}
	return nil
}

// indexRules returns the position of the first rule with the given id. The
// index for a tool component is built once per run, in *cache, so lookups do
// not scan the rules again.
func (rn *run) indexRules(cache *ruleIDIndex, rules []rule, id string) (int, bool) {
	if cache.first == nil {
		cache.first = make(map[string]int, len(rules))
		cache.counts = make(map[string]int, len(rules))
		for i := range rules {
			rn.ruleSteps++
			cache.counts[rules[i].ID]++
			if _, ok := cache.first[rules[i].ID]; !ok {
				cache.first[rules[i].ID] = i
			}
		}
	}
	rn.ruleSteps++
	i, ok := cache.first[id]
	return i, ok
}

func (rn *run) countRuleID(cache *ruleIDIndex, rules []rule, id string) int {
	rn.indexRules(cache, rules, id)
	return cache.counts[id]
}

// severityOf returns the highest of three candidates: the severity of the
// effective level (the result's, else the rule's default, else "warning"), the
// severity of the result's security-severity, and the severity of the rule's
// security-severity. No candidate lowers the outcome.
func severityOf(r *result, rl *rule) model.Severity {
	level := r.Level.text
	if level == "" && rl != nil {
		level = rl.DefaultConfiguration.Level.text
	}
	s := model.SeverityMinor
	switch level {
	case "error":
		s = model.SeverityMajor
	case "note", "none":
		s = model.SeverityInfo
	}
	if sec, ok := securitySeverity(r.Properties); ok && sec.Rank() > s.Rank() {
		s = sec
	}
	if rl != nil {
		if sec, ok := securitySeverity(rl.Properties); ok && sec.Rank() > s.Rank() {
			s = sec
		}
	}
	return s
}

// securityScore reads the GitHub "security-severity" property: a number, or a
// string holding one, from 0 to 10. Any other value present is an error.
func securityScore(props map[string]json.RawMessage) (float64, bool, error) {
	raw, ok := props["security-severity"]
	if !ok {
		return 0, false, nil
	}
	bad := func() (float64, bool, error) {
		return 0, false, fmt.Errorf("invalid security-severity %s (want a number from 0 to 10)", clip(string(raw)))
	}
	if string(raw) == "null" {
		return bad()
	}
	var v float64
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		if v, err = strconv.ParseFloat(strings.TrimSpace(str), 64); err != nil {
			return bad()
		}
	} else if err := json.Unmarshal(raw, &v); err != nil {
		return bad()
	}
	if !(v >= 0 && v <= 10) { // written so that NaN is rejected
		return bad()
	}
	return v, true, nil
}

// securitySeverity maps a security-severity above 0 to a severity. Invalid
// values have been rejected by checkValues.
func securitySeverity(props map[string]json.RawMessage) (model.Severity, bool) {
	v, ok, err := securityScore(props)
	if !ok || err != nil {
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

// windowsForm reports whether, under these options on goos, a backslash is a
// separator and drive-letter paths are absolute. Production passes
// runtime.GOOS; tests pass other values to reach the Windows branch on any OS.
func windowsForm(rawPaths, localPaths bool, goos string) bool {
	if localPaths {
		return goos == "windows"
	}
	return !rawPaths || goos == "windows"
}

func (rn *run) win() bool { return windowsForm(rn.rawPaths, rn.localPaths, runtime.GOOS) }

func isAbs(p string, win bool) bool {
	return strings.HasPrefix(p, "/") || (win && hasDrive(p))
}

// uriToPath turns a SARIF URI reference or a literal file path into a
// slash-separated path string. The result may still be absolute or contain "..".
// literal means RawPaths: no scheme or percent decoding. win means backslash
// is a separator.
func uriToPath(raw string, literal, win bool) (string, error) {
	if len(raw) > maxPathBytes {
		return "", errPathTooLong
	}
	dec := raw
	if !literal {
		s := strings.TrimSpace(raw)
		if m := schemeRe.FindStringSubmatch(s); m != nil {
			if !strings.EqualFold(m[1], "file") {
				return "", fmt.Errorf("unsupported URI scheme %q", clip(m[1]))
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
	if win {
		dec = strings.ReplaceAll(dec, `\`, "/")
	}
	for i := 0; i < len(dec); i++ {
		if dec[i] < 0x20 || dec[i] == 0x7f {
			return "", errors.New("control character in path")
		}
	}
	// "/C:/x" means the drive path "C:/x" only where drive paths are absolute.
	// Elsewhere stripping the slash would make an absolute path relative.
	if win && !literal && len(dec) >= 3 && dec[0] == '/' && hasDrive(dec[1:]) && (len(dec) == 3 || dec[3] == '/') {
		dec = dec[1:]
	}
	return dec, nil
}

// joinPath joins base and p, refusing a result longer than maxPathBytes.
func joinPath(base, p string) (string, error) {
	if base != "" {
		p = strings.TrimRight(base, "/") + "/" + p
	}
	if len(p) > maxPathBytes {
		return "", errPathTooLong
	}
	return p, nil
}

type baseResult struct {
	path string
	err  error
}

// resolveBase resolves one uriBaseId. Each known id is resolved once per run;
// the result, or the error, is cached.
func resolveBase(rn *run, id string, seen map[string]bool) (string, error) {
	if len(id) > maxPathBytes {
		return "", fmt.Errorf("uriBaseId: %w", errPathTooLong)
	}
	if c, ok := rn.bases[id]; ok {
		return c.path, c.err
	}
	e, ok := rn.OriginalURIBaseIDs[id]
	// An entry with neither a uri nor a further uriBaseId names nothing, so
	// the id is unresolved: root-relative only if it is allow-listed.
	if !ok || (e.URI == "" && e.URIBaseID == "") {
		if rn.rootBases[id] {
			return "", nil // the path stays relative to the root
		}
		if ok {
			return "", fmt.Errorf("uriBaseId %q has an empty originalUriBaseIds entry and is not a known scan-root id", clip(id))
		}
		return "", fmt.Errorf("uriBaseId %q has no originalUriBaseIds entry and is not a known scan-root id", clip(id))
	}
	if seen[id] {
		return "", fmt.Errorf("uriBaseId cycle at %q", clip(id))
	}
	seen[id] = true
	s, err := resolveEntry(rn, e, seen)
	if rn.bases == nil {
		rn.bases = map[string]baseResult{}
	}
	rn.bases[id] = baseResult{s, err}
	return s, err
}

func resolveEntry(rn *run, e artifactLoc, seen map[string]bool) (string, error) {
	s := ""
	if e.URI != "" {
		var err error
		if s, err = uriToPath(e.URI, rn.rawPaths, rn.win()); err != nil {
			return "", err
		}
	}
	if !isAbs(s, rn.win()) && e.URIBaseID != "" {
		b, err := resolveBase(rn, e.URIBaseID, seen)
		if err != nil {
			return "", err
		}
		return joinPath(b, s)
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
	// Checked before anything scans the whole string.
	if len(uri) > maxPathBytes {
		return "", errPathTooLong
	}
	if uri == "" || (!rn.rawPaths && strings.TrimSpace(uri) == "") {
		return "", errors.New("no uri")
	}
	p, err := uriToPath(uri, rn.rawPaths, rn.win())
	if err != nil {
		return "", err
	}
	if !isAbs(p, rn.win()) && ubi != "" {
		b, err := resolveBase(rn, ubi, map[string]bool{})
		if err != nil {
			return "", err
		}
		if p, err = joinPath(b, p); err != nil {
			return "", err
		}
	}
	return makeRelative(p, root, rn.win())
}

func normRoot(root string, rawPaths, win bool) string {
	if !rawPaths {
		root = strings.TrimSpace(root)
	}
	if win {
		root = strings.ReplaceAll(root, `\`, "/")
	}
	if root == "" {
		return ""
	}
	return path.Clean(root)
}

// makeRelative returns a clean repo-relative path or an error. It is the
// path-traversal defence for both URI references and literal paths.
func makeRelative(p, root string, win bool) (string, error) {
	if strings.HasPrefix(p, "//") {
		return "", errors.New("UNC path")
	}
	rel := ""
	if isAbs(p, win) {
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
		if head != prefix && !(win && hasDrive(prefix) && strings.EqualFold(head, prefix)) {
			return "", errors.New("path is outside the repo root")
		}
		rel = p[len(prefix):]
	} else {
		rel = path.Clean(p)
	}
	switch {
	case rel == "" || rel == "." || rel == ".." || strings.HasPrefix(rel, "../"):
		return "", errors.New("path is empty or escapes the repo root")
	case isAbs(rel, win):
		return "", errors.New("path is not repo-relative")
	}
	return rel, nil
}
