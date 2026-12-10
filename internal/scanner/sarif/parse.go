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
	"unicode"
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

const maxBaseLinks = 32

var errBaseChain = fmt.Errorf("uriBaseId chain is longer than %d", maxBaseLinks)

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
	// references. Schemes and percent escapes are kept literally.
	// All other path checks still apply.
	RawPaths bool
	// LocalPaths is for output produced on this machine. A backslash is a path
	// separator only when runtime.GOOS is "windows"; elsewhere it is a literal
	// character. Drive-letter paths are absolute only on Windows. When false
	// (the default) the historical rules apply.
	LocalPaths bool
	// Invocations turns on reading runs[].invocations, which fills
	// Result.Notifications and Result.ExecutionFailed and can fail the parse.
	// It is meant to be set by the engine runner. When false (the default) only
	// ruleConfigurationOverrides is read from invocations.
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
	Failure    bool // result describes a failure
}

// Notification is a tool notification from an invocation's
// toolExecutionNotifications or toolConfigurationNotifications. The parser only
// reports it; whether it fails a run is the caller's decision.
type Notification struct {
	Level   string
	Message string   // message.text, truncated to maxMessageBytes
	Paths   []string // repo-relative, validated like finding paths; error level only
	// DescriptorID is descriptor.id, truncated to maxRuleIDBytes. It is read
	// for non-error notifications only.
	DescriptorID string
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
	RunCount int // number of validated runs
	// Findings are sorted. Origins is index-aligned with Findings, so
	// len(Origins) == len(Findings) always.
	Findings []model.Finding
	Origins  []Origin
	Skipped  []Skip
	// Error notifications are in input order across all runs and invocations.
	// Empty unless Options.Invocations is set.
	Notifications []Notification
	// OtherNotifications are the warning, note and none notifications, in the
	// same order. Their locations are not read, their Message and DescriptorID
	// have control and format characters removed, and a field that cannot be
	// read is left empty; they never fail the parse. At most
	// maxNotificationItems are kept. Empty unless Options.Invocations is set.
	OtherNotifications []Notification
	// OtherNotificationsOverflow is true when notifications past that limit
	// were not kept, so OtherNotifications is incomplete. A caller that relies
	// on them must treat the run as failed.
	OtherNotificationsOverflow bool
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
	// ExternalResults is true when a run refers to results held in an external
	// property file. Those results are not read, so the findings are incomplete.
	ExternalResults bool
	// Engines is what runs written by gatelo itself (tool.driver.name
	// "gatelo") record in the run property "gatelo/engines", keyed by engine
	// ID. An engine in several runs is complete only if every run says so.
	// Nil for foreign SARIF or when the property is absent or malformed: an
	// engine that is not listed must be treated as incomplete.
	Engines map[string]EngineRun
}

// --- SARIF wire types (only what we read) ---

type sarifLog struct {
	Version string `json:"version"`
	Runs    []*run `json:"runs"`
}

type tool struct {
	Driver     *driver     `json:"driver"`
	Extensions []extension `json:"extensions"`
}

type run struct {
	Tool               *tool                  `json:"tool"`
	Results            []result               `json:"results"`
	Artifacts          []artifact             `json:"artifacts"`
	OriginalURIBaseIDs map[string]artifactLoc `json:"originalUriBaseIds"`
	// Invocations is not decoded; with Options.Invocations it is walked. It
	// is listed so that the key may not repeat.
	Invocations skipJSON `json:"invocations"`

	ExternalPropertyFileReferences externalRefs `json:"externalPropertyFileReferences"`

	Properties map[string]json.RawMessage `json:"properties"`

	overrides   overrides             // levels raised by rule configuration overrides
	rawPaths    bool                  // copied from Options.RawPaths
	localPaths  bool                  // copied from Options.LocalPaths
	bases       map[string]baseResult // resolveBase cache
	rootBases   map[string]bool       // ids that need no originalUriBaseIds entry
	ruleByID    ruleIDIndex           // driver: rule id index; built on first use
	extRuleByID []ruleIDIndex         // per extension, as ruleByID; built on first use
	comps       *componentIndex       // guid and name index over driver and extensions; built on first use
	ruleSteps   int                   // rules examined by id lookups
}

// externalRefs lists what is read of a run's externalPropertyFileReferences.
type externalRefs struct {
	Results []skipJSON `json:"results"`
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
	RuleConfigurationOverrides     skipJSON `json:"ruleConfigurationOverrides"`
}

// wireNotification holds the decoded parts of a notification. Its locations
// are walked one at a time instead, under the item budget.
type wireNotificationLevel struct {
	Level *string `json:"level"`
}

type wireNotification struct {
	Level     skipJSON `json:"level"`
	Message   mString  `json:"message"`
	Locations skipJSON `json:"locations"`
}

// wireOtherNotification holds the decoded parts of a non-error notification.
type wireOtherNotification struct {
	Level      skipJSON `json:"level"`
	Message    mString  `json:"message"`
	Descriptor struct {
		ID string `json:"id"`
	} `json:"descriptor"`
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
	logShape               = shapeOf(reflect.TypeOf(sarifLog{}))
	invocationShape        = shapeOf(reflect.TypeOf(wireInvocation{}))
	notificationLevelShape = shapeOf(reflect.TypeOf(wireNotificationLevel{}))
	notificationShape      = shapeOf(reflect.TypeOf(wireNotification{}))
	locationShape          = shapeOf(reflect.TypeOf(location{}))
	otherNotificationShape = shapeOf(reflect.TypeOf(wireOtherNotification{}))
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
	GUID                 string                     `json:"guid"`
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

// kindValue is the kind of a result. Decoding never fails: a result with a bad
// kind is skipped as a failure. Absent and null leave both fields empty.
type kindValue struct {
	text    string // one of the SARIF kinds, or ""
	invalid string // the raw value when it is anything else
}

func (k *kindValue) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil || !isKind(s) {
		*k = kindValue{invalid: clip(string(b))}
		return nil
	}
	*k = kindValue{text: s}
	return nil
}

func isKind(s string) bool {
	switch s {
	case "pass", "open", "informational", "notApplicable", "review", "fail":
		return true
	}
	return false
}

// isFailingKind reports whether the kind is "fail", which is also the default.
func (k kindValue) isFailingKind() bool { return k.text == "" || k.text == "fail" }

// checkValues rejects a level or security-severity that cannot be read, in any
// rule or result of the run, whether or not it ends up in a finding.
func checkValues(rn *run, root string) error {
	for i, a := range rn.Artifacts {
		if _, err := checkedArtifact(rn, a.Location, root); err != nil {
			return fmt.Errorf("artifact %d: %w", i, err)
		}
	}
	var firstBase string
	var baseErr error
	for id, loc := range rn.OriginalURIBaseIDs {
		if _, err := checkedArtifact(rn, &loc, root); err != nil && (baseErr == nil || id < firstBase) {
			firstBase, baseErr = id, err
		}
	}
	if baseErr != nil {
		return fmt.Errorf("originalUriBaseIds entry %q: %w", clip(firstBase), baseErr)
	}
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
		for j := range r.Suppressions {
			s := &r.Suppressions[j]
			if s.Kind != "inSource" && s.Kind != "external" {
				return fmt.Errorf("result %d: suppression %d: invalid kind", i, j)
			}
			if s.Status != nil {
				if err := json.Unmarshal(s.Status, &s.status); err != nil ||
					(s.status != "accepted" && s.status != "underReview" && s.status != "rejected") {
					return fmt.Errorf("result %d: suppression %d: invalid status", i, j)
				}
			}
		}
		for _, locations := range [][]location{r.Locations, r.RelatedLocations} {
			for _, loc := range locations {
				if loc.PhysicalLocation != nil {
					if _, err := checkedArtifact(rn, loc.PhysicalLocation.ArtifactLocation, root); err != nil {
						return fmt.Errorf("result %d: %w", i, err)
					}
				}
			}
		}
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
	GUID          *string           `json:"guid"`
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
	Kind                kindValue                  `json:"kind"`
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
	Kind          string          `json:"kind"`
	Status        json.RawMessage `json:"status"`
	status        string
	Justification string `json:"justification"`
}

type location struct {
	PhysicalLocation *physicalLocation `json:"physicalLocation"`
	LogicalLocations []logicalLocation `json:"logicalLocations"`
	Message          mString           `json:"message"`
}

// logicalLocation reads only names. A name of the wrong type reads as empty.
type logicalLocation struct {
	FullyQualifiedName lenientStr `json:"fullyQualifiedName"`
	Name               lenientStr `json:"name"`
}

// lenientStr decodes any JSON value without failing; a non-string is "".
type lenientStr string

func (s *lenientStr) UnmarshalJSON(b []byte) error {
	var v string
	if json.Unmarshal(b, &v) == nil {
		*s = lenientStr(v)
	}
	return nil
}

// logicalName returns the first logical location's fully qualified name, else
// its name, else "". Run-level logicalLocations referenced by index are not
// read.
func logicalName(l *location) string {
	if len(l.LogicalLocations) == 0 {
		return ""
	}
	ll := l.LogicalLocations[0]
	if ll.FullyQualifiedName != "" {
		return truncate(strings.TrimSpace(string(ll.FullyQualifiedName)))
	}
	return truncate(strings.TrimSpace(string(ll.Name)))
}

type physicalLocation struct {
	ArtifactLocation *artifactLoc `json:"artifactLocation"`
	Region           *region      `json:"region"`
}

type artifactLoc struct {
	URI       *string `json:"uri"`
	URIBaseID string  `json:"uriBaseId"`
	Index     *int    `json:"index"`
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
	invocations, err := invocationValues(data)
	if err != nil {
		return nil, fmt.Errorf("sarif: %w", err)
	}
	res := &Result{Findings: []model.Finding{}, Origins: []Origin{}}
	win := windowsForm(opt.RawPaths, opt.LocalPaths, runtime.GOOS)
	root := normRoot(opt.Root, win)
	var messageBytes int64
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
		rn := log.Runs[ri]
		if rn == nil || rn.Tool == nil || rn.Tool.Driver == nil {
			return nil, fmt.Errorf("sarif: run %d: expected run with a tool.driver object", ri)
		}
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
		own := engineFromName(rn.Tool.Driver.Name) == "gatelo" && opt.EngineID == ""
		if own {
			readEngines(rn, res)
		}
		if err := checkValues(rn, root); err != nil {
			return nil, fmt.Errorf("sarif: run %d: %w", ri, err)
		}
		if ri < len(invocations) {
			if opt.Invocations {
				if err := readInvocations(rn, invocations[ri], root, &budget, res); err != nil {
					return nil, fmt.Errorf("sarif: run %d: %w", ri, err)
				}
			}
			if err := readOverrides(rn, invocations[ri]); err != nil {
				return nil, fmt.Errorf("sarif: run %d: invocations: %w", ri, err)
			}
		}
		if len(rn.ExternalPropertyFileReferences.Results) > 0 {
			res.ExternalResults = true
		}
		for i := range rn.Results {
			f, rl, failure, reason, err := convert(rn, &rn.Results[i], resultEngine(rn, &rn.Results[i], engine, own), root, &res.DroppedSecondaryLocations)
			if err != nil {
				return nil, fmt.Errorf("sarif: run %d: result %d: %w", ri, i, err)
			}
			if reason != "" {
				res.Skipped = append(res.Skipped, Skip{Run: ri, Index: i, Reason: reason, Failure: failure})
				continue
			}
			messageBytes += int64(len(f.Message))
			for _, secondary := range f.SecondaryLocations {
				messageBytes += int64(len(secondary.Message))
			}
			if messageBytes > limit {
				return nil, fmt.Errorf("sarif: rendered messages exceed %d bytes", limit)
			}
			res.Findings = append(res.Findings, f)
			res.Origins = append(res.Origins, originOf(&rn.Results[i], rl))
		}
	}
	res.RunCount = len(log.Runs)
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
			ns, err := readNotifications(rn, val, root, budget, res)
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
// toolConfigurationNotifications array. Each error notification and each of
// its locations costs one unit of budget. A location without a physical
// artifact carries no path. A location whose path is invalid fails.
func readNotifications(rn *run, raw []byte, root string, budget *int, res *Result) ([]Notification, error) {
	var out []Notification
	index := -1
	err := walk(raw, '[', func(_, elem []byte) error {
		index++
		n, err := readNotification(rn, elem, root, budget)
		if err != nil {
			return fmt.Errorf("notification %d: %w", index, err)
		}
		if n.Level == "error" {
			out = append(out, n)
		} else {
			keepOtherNotification(res, n.Level, elem)
		}
		return nil
	})
	return out, err
}

// readNotification decodes one notification and its locations.
func readNotification(rn *run, elem []byte, root string, budget *int) (Notification, error) {
	var none Notification
	if err := uniqueKeys(elem, notificationLevelShape); err != nil {
		return none, err
	}
	var level wireNotificationLevel
	if err := json.Unmarshal(elem, &level); err != nil {
		return none, clipJSON(err)
	}
	n := Notification{Level: "warning"}
	if level.Level != nil {
		n.Level = *level.Level
	}
	if !isLevel(n.Level) {
		return none, fmt.Errorf("invalid level %q", clip(n.Level))
	}
	if n.Level != "error" {
		return n, nil
	}
	if err := spend(budget); err != nil {
		return none, err
	}
	if err := uniqueKeys(elem, notificationShape); err != nil {
		return none, err
	}
	var w wireNotification
	if err := json.Unmarshal(elem, &w); err != nil {
		return none, clipJSON(err)
	}
	n.Message = truncate(strings.TrimSpace(w.Message.Text))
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

// keepOtherNotification adds one non-error notification to res, up to the
// limit. It reads no locations and cannot fail: a field of the wrong type is
// left empty, and so are both fields when a key that is read repeats.
func keepOtherNotification(res *Result, level string, elem []byte) {
	if len(res.OtherNotifications) >= maxNotificationItems {
		res.OtherNotificationsOverflow = true
		return
	}
	var w wireOtherNotification
	if uniqueKeys(elem, otherNotificationShape) == nil {
		// Unmarshal goes on past a value of the wrong type, so the error
		// only says that some field stayed empty.
		_ = json.Unmarshal(elem, &w)
	}
	res.OtherNotifications = append(res.OtherNotifications, Notification{
		Level:        level,
		Message:      cleanText(truncate(w.Message.Text), true),
		DescriptorID: cleanText(clipBytes(w.Descriptor.ID, maxRuleIDBytes), false),
	})
}

// cleanText removes control and format characters and line separators,
// keeping newline and tab if multiline, and trims space. The result is a copy,
// so it does not keep a longer input alive.
func cleanText(s string, multiline bool) string {
	s = strings.Map(func(r rune) rune {
		if multiline && (r == '\n' || r == '\t') {
			return r
		}
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, s)
	return strings.Clone(strings.TrimSpace(s))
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
// any, and its failure classification. A reason means it was skipped. An
// error fails the parse.
// Related locations left out of a returned finding are added to dropped.
func convert(rn *run, r *result, engine, root string, dropped *int) (model.Finding, *rule, bool, string, error) {
	var f model.Finding
	if err := checkReference(rn, r); err != nil {
		return f, nil, false, "", err
	}
	rl := findRule(rn, r)
	severity, hasSecuritySeverity := severityOf(r, rl)
	raised := rn.raisedLevel(r, rl)
	if s := levelSeverity(raised); raised != "" && s.Rank() > severity.Rank() {
		severity = s
	}
	failure := isFailure(r, rl, raised, hasSecuritySeverity)
	skip := func(reason string) (model.Finding, *rule, bool, string, error) {
		return model.Finding{}, rl, failure, reason, nil
	}
	if bad := r.Kind.invalid; bad != "" {
		failure = true
		return skip("invalid result kind " + bad)
	}
	// A kind other than "fail" with level "none" is settled without the rule.
	if rn.ruleBeyondRetryLimit(r) && (r.Kind.isFailingKind() || r.Level.text != "none") {
		failure = true
		return skip(fmt.Sprintf("rule id %q is nested too deeply to resolve its rule", clip(refID(r))))
	}
	// Keep informational findings with an omitted kind when importable.
	if !r.Kind.isFailingKind() {
		if failure {
			return skip(fmt.Sprintf("result kind %q with a level other than \"none\" is invalid", r.Kind.text))
		}
		return skip(fmt.Sprintf("result kind %q is not a failure", r.Kind.text))
	}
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
	if errors.Is(err, errPathTooLong) || errors.Is(err, errBaseChain) {
		return f, nil, false, "", fmt.Errorf("location: %w", err)
	}
	if err != nil {
		return skip("location: " + err.Error())
	}

	f = model.Finding{
		EngineID:     engine,
		EngineRuleID: ruleID,
		Location:     loc,
		Message:      buildMessage(rn, r, rl, ruleID),
		Severity:     severity,
	}

	f.CanonicalRuleID = stringProp(r.Properties, propCanonicalRuleID)
	f.LineHash = stringProp(r.Properties, propLineHash)
	f.BlockHash = stringProp(r.Properties, propBlockHash)
	// A property can only raise sensitivity: "false" clears nothing.
	f.Secret = stringProp(r.Properties, propSecret) == "true"
	f.Security = hasSecuritySeverity || labelledSecurity(r, rl) || stringProp(r.Properties, propSecurity) == "true"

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
		if s.status != "" && s.status != "accepted" {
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
		if errors.Is(err, errPathTooLong) || errors.Is(err, errBaseChain) {
			return f, nil, false, "", fmt.Errorf("related location: %w", err)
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
	return f, rl, failure, "", nil
}

// labelledSecurity reports whether the result or its rule carries the tag
// "security" or a "security-severity" property of any value.
func labelledSecurity(r *result, rl *rule) bool {
	bags := []map[string]json.RawMessage{r.Properties}
	if rl != nil {
		bags = append(bags, rl.Properties)
	}
	for _, props := range bags {
		if _, ok := props["security-severity"]; ok {
			return true
		}
		var tags []string
		if raw, ok := props["tags"]; ok && json.Unmarshal(raw, &tags) == nil {
			for _, t := range tags {
				if strings.EqualFold(t, "security") {
					return true
				}
			}
		}
	}
	return false
}

// stringProp returns the property as a string, or "" when it is absent or not
// a JSON string.
func stringProp(props map[string]json.RawMessage, key string) string {
	var s string
	if raw, ok := props[key]; ok && json.Unmarshal(raw, &s) == nil {
		return strings.Clone(s)
	}
	return ""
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
//     in the component (the exact rule wins, so the reference is ambiguous);
//   - rule.guid is empty, matches no rule or several, or names a rule other than
//     an explicit index. The rule the guid names is then held to the same id
//     check as an indexed rule.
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
	guidAt, err := rn.guidRuleIndex(byID, rules, r)
	if err != nil {
		return err
	}
	idx, id := refIndex(r), refID(r)
	if guidAt >= 0 {
		if idx >= 0 && idx != guidAt {
			return fmt.Errorf("rule guid names rule %d, but rule index is %d", guidAt, idx)
		}
		idx = guidAt
	}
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
	guids  map[string][]int // built on first use by guidRuleIndex
}

// guidRuleIndex returns the position of the rule that the result's rule.guid
// names among rules, or -1 when it names no guid. A guid is authoritative: one
// that matches no rule, or more than one, is an error.
func (rn *run) guidRuleIndex(cache *ruleIDIndex, rules []rule, r *result) (int, error) {
	if r.Rule == nil || r.Rule.GUID == nil {
		return -1, nil
	}
	guid := *r.Rule.GUID
	if guid == "" {
		return -1, errors.New("rule guid is empty")
	}
	if cache.guids == nil {
		cache.guids = make(map[string][]int, len(rules))
		for i := range rules {
			if g := rules[i].GUID; g != "" {
				cache.guids[g] = append(cache.guids[g], i)
			}
		}
	}
	switch hits := cache.guids[guid]; len(hits) {
	case 0:
		return -1, fmt.Errorf("rule guid %q matches no rule", clip(guid))
	case 1:
		return hits[0], nil
	default:
		return -1, fmt.Errorf("rule guid %q matches %d rules", clip(guid), len(hits))
	}
}

// ruleBeyondRetryLimit reports whether the id lookup for r gave up at
// maxRuleIDRetries with shorter ids still untried, so that the rule, and with it
// its level and security-severity, is unknown. A component without rules has
// nothing to lose.
func (rn *run) ruleBeyondRetryLimit(r *result) bool {
	if findRule(rn, r) != nil {
		return false
	}
	comp, err := componentOf(rn, r)
	if err != nil {
		return false
	}
	rules, _ := rn.ruleSet(comp)
	id := refID(r)
	return len(rules) > 0 && !hasEmptySegment(id) && strings.Count(id, "/") > maxRuleIDRetries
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
// its rule reference names (see componentOf). A rule.guid names its rule.
// Otherwise a rule index in range names that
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
	if i, _ := rn.guidRuleIndex(byID, rules, r); i >= 0 {
		return &rules[i]
	}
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

// isFailure classifies a result before checking whether it can be imported.
// raised is the result of raisedLevel. A kind other than "fail" requires level
// "none"; such a result is a failure only when it breaks that rule, whatever
// its security-severity.
func isFailure(r *result, rl *rule, raised string, hasSecuritySeverity bool) bool {
	level := effectiveLevel(r, rl)
	switch r.Kind.text {
	case "fail":
		return true
	case "":
		return level != "none" || raised != "" || hasSecuritySeverity
	}
	return (level != "" && level != "none") || raised != ""
}

// levelSeverity is the severity of a level; "" means "warning".
func levelSeverity(level string) model.Severity {
	switch level {
	case "error":
		return model.SeverityMajor
	case "note", "none":
		return model.SeverityInfo
	}
	return model.SeverityMinor
}

func effectiveLevel(r *result, rl *rule) string {
	level := r.Level.text
	if level == "" && rl != nil {
		level = rl.DefaultConfiguration.Level.text
	}
	return level
}

// severityOf returns the highest of three candidates: the severity of the
// effective level (the result's, else the rule's default, else "warning"), the
// severity of the result's security-severity, and the severity of the rule's
// security-severity. The boolean reports whether either score mapped to a severity.
func severityOf(r *result, rl *rule) (model.Severity, bool) {
	s := levelSeverity(effectiveLevel(r, rl))
	sec, resultScore := securitySeverity(r.Properties)
	if resultScore && sec.Rank() > s.Rank() {
		s = sec
	}
	ruleScore := false
	if rl != nil {
		sec, ruleScore = securitySeverity(rl.Properties)
		if ruleScore && sec.Rank() > s.Rank() {
			s = sec
		}
	}
	return s, resultScore || ruleScore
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
func truncate(s string) string { return clipBytes(s, maxMessageBytes) }

// clipBytes cuts s to max bytes without splitting a UTF-8 sequence.
func clipBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func convertLocation(rn *run, l *location, root string) (model.Location, error) {
	var out model.Location
	out.Logical = logicalName(l)
	if l.PhysicalLocation == nil {
		if out.Logical != "" {
			return out, nil
		}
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
	if strings.TrimSpace(raw) != raw {
		return "", errors.New("leading or trailing whitespace in URI")
	}
	dec := raw
	if !literal {
		s := raw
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
	path  string
	links int
}

// resolveBase resolves one uriBaseId. Each known id is resolved once per run;
// successful resolutions record their link count for subsequent lookups.
func resolveBase(rn *run, id string, seen map[string]bool, links *int) (string, error) {
	if len(id) > maxPathBytes {
		return "", fmt.Errorf("uriBaseId: %w", errPathTooLong)
	}
	if c, ok := rn.bases[id]; ok {
		*links += c.links
		if *links > maxBaseLinks {
			return "", errBaseChain
		}
		return c.path, nil
	}
	e, ok := rn.OriginalURIBaseIDs[id]
	// An entry with neither a uri nor a further uriBaseId names nothing, so
	// the id is unresolved: root-relative only if it is allow-listed.
	if !ok || (strOf(e.URI) == "" && e.URIBaseID == "") {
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
	start := *links
	s, err := resolveEntry(rn, e, seen, links)
	if err != nil {
		return "", err
	}
	if rn.bases == nil {
		rn.bases = map[string]baseResult{}
	}
	rn.bases[id] = baseResult{s, *links - start}
	return s, nil
}

func resolveEntry(rn *run, e artifactLoc, seen map[string]bool, links *int) (string, error) {
	s := ""
	if uri := strOf(e.URI); uri != "" {
		var err error
		if s, err = uriToPath(uri, rn.rawPaths, rn.win()); err != nil {
			return "", err
		}
	}
	if !isAbs(s, rn.win()) && e.URIBaseID != "" {
		if *links >= maxBaseLinks {
			return "", errBaseChain
		}
		*links++
		b, err := resolveBase(rn, e.URIBaseID, seen, links)
		if err != nil {
			return "", err
		}
		return joinPath(b, s)
	}
	return s, nil
}

func indexedArtifact(rn *run, al *artifactLoc) (*artifactLoc, error) {
	if al == nil || al.Index == nil || *al.Index == -1 {
		return nil, nil
	}
	if *al.Index < 0 || *al.Index >= len(rn.Artifacts) {
		return nil, errors.New("artifact index out of range")
	}
	return rn.Artifacts[*al.Index].Location, nil
}

// checkedArtifact validates both representations before any location can
// be dropped. Compare normalized identities using the same path rules as
// findings, including base resolution and repo-relative normalization.
func checkedArtifact(rn *run, al *artifactLoc, root string) (*artifactLoc, error) {
	a, err := indexedArtifact(rn, al)
	if err != nil || a == nil || a.URI == nil {
		if err == nil && a != nil && al.URI == nil && al.URIBaseID != "" && al.URIBaseID != a.URIBaseID {
			return nil, errors.New("artifact index and URI disagree: inline uriBaseId differs from an artifact without a uri")
		}
		return a, err
	}
	if al.URI == nil {
		// An inline base without a uri must lead where the artifact's does.
		if al.URIBaseID == "" || al.URIBaseID == a.URIBaseID {
			return a, nil
		}
		al = &artifactLoc{URI: a.URI, URIBaseID: al.URIBaseID}
	} else if *al.URI == *a.URI && al.URIBaseID == a.URIBaseID {
		// The same reference twice cannot disagree, even if it cannot be
		// resolved; the location that uses it is judged on its own.
		return a, nil
	}
	inline, err := artifactPath(rn, al)
	if err != nil {
		return nil, fmt.Errorf("artifact index and URI disagree: inline location: %w", err)
	}
	indexed, err := artifactPath(rn, a)
	if err != nil {
		return nil, fmt.Errorf("artifact index and URI disagree: indexed location: %w", err)
	}
	if artifactIdentity(inline, root, rn.win()) != artifactIdentity(indexed, root, rn.win()) {
		return nil, errors.New("artifact index and URI disagree")
	}
	return a, nil
}

func artifactIdentity(p, root string, win bool) string {
	if rel, err := makeRelative(p, root, win); err == nil {
		return rel
	}
	// A base may identify the root itself. Leave containment checks to
	// the location that ultimately uses it.
	if strings.HasPrefix(p, "//") {
		return "/" + path.Clean(p)
	}
	return path.Clean(p)
}

func artifactPath(rn *run, al *artifactLoc) (string, error) {
	if strOf(al.URI) == "" {
		return "", errors.New("no uri")
	}
	links := -1 // the location itself is not a base entry
	return resolveEntry(rn, *al, map[string]bool{}, &links)
}

func resolveURI(rn *run, al *artifactLoc, root string) (string, error) {
	if al == nil {
		return "", errors.New("no artifactLocation")
	}
	a, err := checkedArtifact(rn, al, root)
	if err != nil {
		return "", err
	}
	if strOf(al.URI) == "" && a != nil {
		al = a
	}
	p, err := artifactPath(rn, al)
	if err != nil {
		return "", err
	}
	return makeRelative(p, root, rn.win())
}

func normRoot(root string, win bool) string {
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

// readEngines merges the "gatelo/engines" property of a gatelo-written run
// into res.Engines. An entry that is malformed, has a non-normalised key or a
// complete value other than the JSON boolean true counts as incomplete.
func readEngines(rn *run, res *Result) {
	raw, ok := rn.Properties[propEngines]
	if !ok {
		return
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return
	}
	for id, v := range m {
		if !validEngineID(id) {
			continue
		}
		var e struct {
			Version  string `json:"version"`
			Complete *bool  `json:"complete"`
		}
		complete := json.Unmarshal(v, &e) == nil && e.Complete != nil && *e.Complete
		if res.Engines == nil {
			res.Engines = map[string]EngineRun{}
		}
		prev, seen := res.Engines[id]
		if seen {
			prev.Complete = prev.Complete && complete
			res.Engines[id] = prev
			continue
		}
		res.Engines[id] = EngineRun{Version: strings.Clone(e.Version), Complete: complete}
	}
}

// resultEngine returns the engine of a result: for a gatelo-written run the
// "gatelo/engineId" property when it is a normalised ID, else engine.
func resultEngine(rn *run, r *result, engine string, own bool) string {
	if !own {
		return engine
	}
	if id := stringProp(r.Properties, propEngineID); validEngineID(id) {
		return id
	}
	return engine
}
