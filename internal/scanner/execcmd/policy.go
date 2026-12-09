package execcmd

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Everything in this file answers one question: could a rule of the pinned
// analyzer set have been silent for a reason other than clean code? Any yes
// fails the run.

// analyzerFailureIDs are the diagnostics that mean an analyzer did not load or
// did not finish: the analysis is incomplete.
var analyzerFailureIDs = map[string]bool{
	"AD0001": true, "AD0002": true, "CS8032": true, "CS8034": true, "CS8040": true, "CS9057": true,
}

// ruleCategories are the NetAnalyzers categories; "style" belongs to IDE rules.
var ruleCategories = map[string]bool{
	"design": true, "documentation": true, "globalization": true, "interoperability": true,
	"maintainability": true, "naming": true, "performance": true, "reliability": true,
	"security": true, "usage": true, "singlefile": true,
}

// inRuleSet reports whether silencing id would hide part of the analysis.
func inRuleSet(id string) bool {
	id = strings.ToUpper(strings.TrimSpace(id))
	return reCA.MatchString(id) || analyzerFailureIDs[id]
}

var (
	reCA       = regexp.MustCompile(`^CA[0-9]{4}$`)
	reDiag     = regexp.MustCompile(`^dotnet_diagnostic\.(.+)\.severity$`)
	reAnalyzer = regexp.MustCompile(`^dotnet_analyzer_diagnostic\.(?:category-([^.]+)\.)?severity$`)
	// The SDK's own configuration for AnalysisMode=All, which gatelo requests.
	reSDKDefault = regexp.MustCompile(`^analysislevel_[0-9]+_all(_warnaserror)?\.globalconfig$`)
)

// requiredRules are the ids the injected globalconfig enables by name.
var requiredRules = func() []string {
	data, err := msbuildFS.ReadFile("msbuild/gatelo.globalconfig")
	if err != nil {
		panic(err) // embedded at build time
	}
	lines, err := parseConfig(data)
	if err != nil {
		panic(err)
	}
	var out []string
	for _, l := range lines {
		if m := reDiag.FindStringSubmatch(l.key); m != nil && !isSilencing(l.val) {
			out = append(out, strings.ToUpper(m[1]))
		}
	}
	return out
}()

// RequiredRules returns the rules every compile must have loaded and enabled.
func RequiredRules() []string { return slices.Clone(requiredRules) }

func isSilencing(v string) bool { return v == "none" || v == "silent" || v == "refactoring" }

type configLine struct {
	n        int
	key, val string // lower case
}

// parseConfig reads analyzer-config text the way the compiler does: any BOM
// dropped, keys case-insensitive, "=" or ":" as separator.
func parseConfig(data []byte) ([]configLine, error) {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("unsupported encoding (use UTF-8)")
	}
	var out []configLine
	for i, raw := range strings.FieldsFunc(string(data), func(r rune) bool { return r == '\n' }) {
		line := strings.TrimSpace(strings.ReplaceAll(raw, "\ufeff", ""))
		if line == "" || line[0] == '#' || line[0] == ';' || line[0] == '[' {
			continue
		}
		at := strings.IndexAny(line, "=:")
		if at < 0 {
			continue
		}
		val := line[at+1:]
		if c := strings.IndexAny(val, "#;"); c >= 0 {
			val = val[:c]
		}
		out = append(out, configLine{n: i + 1,
			key: strings.ToLower(strings.TrimSpace(line[:at])),
			val: strings.ToLower(strings.TrimSpace(val))})
	}
	return out, nil
}

// silencingLines returns, for each line that turns analysis off, what it turns
// off. rule is the CA id when the line names a single rule.
func silencingLines(lines []configLine, report func(n int, what, rule string)) {
	for _, l := range lines {
		if l.key == "generated_code" && l.val == "true" {
			report(l.n, "generated_code = true", "")
			continue
		}
		if !isSilencing(l.val) {
			continue
		}
		if m := reDiag.FindStringSubmatch(l.key); m != nil {
			if inRuleSet(m[1]) {
				id := strings.ToUpper(m[1])
				report(l.n, id+" = "+l.val, id)
			}
		} else if m := reAnalyzer.FindStringSubmatch(l.key); m != nil {
			if m[1] == "" || ruleCategories[m[1]] {
				report(l.n, l.key+" = "+l.val, "")
			}
		}
	}
}

// sdkShipped reports whether file is the SDK's own AnalysisMode=All
// configuration. An SDK path overlapping the repository is never trusted.
func sdkShipped(file, sdksPath, root string) bool {
	if sdksPath == "" || !reSDKDefault.MatchString(strings.ToLower(filepath.Base(file))) {
		return false
	}
	s, r := resolve(sdksPath), resolve(root)
	return !within(s, r) && !within(r, s) && within(s, resolve(file))
}

// checkConfigs inspects every analyzer-config file the compiler was given. It
// returns the offences and the rules the SDK's own defaults turn off.
func checkConfigs(root string, m *manifest) (offences []string, sdkOff map[string]bool) {
	sdkOff = map[string]bool{}
	for _, f := range m.EditorConfig {
		data, err := os.ReadFile(f)
		var lines []configLine
		if err == nil {
			lines, err = parseConfig(data)
		}
		if err != nil {
			offences = append(offences, fmt.Sprintf("analyzer config %s cannot be checked: %v", filepath.Base(f), err))
			continue
		}
		shipped := sdkShipped(f, m.SDKsPath, root)
		silencingLines(lines, func(n int, what, rule string) {
			if shipped && rule != "" {
				sdkOff[rule] = true
				return
			}
			offences = append(offences, fmt.Sprintf("%s:%d: %s", path.Base(filepath.ToSlash(f)), n, what))
		})
	}
	return offences, sdkOff
}

func checkRuleset(file string) []string {
	if file == "" {
		return nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return []string{"ruleset cannot be read: " + err.Error()}
	}
	var out []string
	dec := xml.NewDecoder(bytes.NewReader(data))
	elements := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return []string{"ruleset does not parse: " + err.Error()}
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		elements++
		attr := map[string]string{}
		for _, a := range el.Attr {
			attr[a.Name.Local] = a.Value
		}
		action := strings.ToLower(attr["Action"])
		silent := action == "none" || action == "hidden"
		switch el.Name.Local {
		case "Include":
			out = append(out, "ruleset includes another ruleset, which gatelo does not follow")
		case "IncludeAll":
			if silent {
				out = append(out, "ruleset IncludeAll Action="+attr["Action"])
			}
		case "Rule":
			if silent && inRuleSet(attr["Id"]) {
				out = append(out, "ruleset sets "+strings.ToUpper(attr["Id"])+" to "+attr["Action"])
			}
		}
	}
	if elements == 0 {
		out = append(out, "ruleset is empty or not XML")
	}
	return out
}

// checkSettings inspects the effective MSBuild properties of one compile.
func checkSettings(m *manifest) []string {
	var out []string
	if strings.TrimSpace(m.WarningLevel) == "0" {
		out = append(out, "WarningLevel=0 suppresses analyzer diagnostics")
	}
	for _, v := range []string{m.AnalysisLevel, m.EffectiveAnalysisLevel, m.AnalysisMode} {
		l := strings.ToLower(v)
		if strings.Contains(l, "none") || strings.Contains(l, "disabled") {
			out = append(out, "AnalysisLevel/AnalysisMode "+v+" turns analyzer rules off")
		}
	}
	for _, field := range m.NoWarn {
		for _, id := range strings.FieldsFunc(field, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
			if inRuleSet(id) {
				out = append(out, "NoWarn contains "+strings.ToUpper(id))
			}
		}
	}
	return out
}

// checkNotifications validates a notification list. Errors and analyzer load
// failures end the run; anything else is returned to be shown.
func checkNotifications(v any, present bool) ([]string, error) {
	if !present {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("malformed notification list")
	}
	var notes []string
	for _, e := range list {
		n := asMap(e)
		if n == nil {
			return nil, errors.New("malformed notification")
		}
		level, _ := n["level"].(string)
		if level == "" {
			level = "warning"
		}
		id, _ := asMap(n["descriptor"])["id"].(string)
		text, _ := asMap(n["message"])["text"].(string)
		note := strings.TrimSpace(level + " " + id + " " + text)
		if strings.EqualFold(level, "error") || analyzerFailureIDs[strings.ToUpper(id)] {
			return nil, fmt.Errorf("compiler notification: %s", note)
		}
		notes = append(notes, note)
	}
	return notes, nil
}

// checkRun verifies the SARIF run of one compile: every invocation succeeded,
// no analyzer failed, the required rules were loaded and enabled, and no CA rule
// was switched off.
func checkRun(run map[string]any, sdkOff map[string]bool) (notes []string, err error) {
	disabled := map[string]bool{}
	enabledBy := map[string]bool{} // rules an invocation configures on
	if raw, present := run["invocations"]; present {
		invs, ok := raw.([]any)
		if !ok || len(invs) == 0 {
			return nil, errors.New("malformed invocations")
		}
		for _, e := range invs {
			inv := asMap(e)
			if ok, isBool := inv["executionSuccessful"].(bool); !isBool || !ok {
				return nil, errors.New("an invocation does not report executionSuccessful=true")
			}
			for _, field := range []string{"toolExecutionNotifications", "toolConfigurationNotifications"} {
				v, present := inv[field]
				n, err := checkNotifications(v, present)
				if err != nil {
					return nil, err
				}
				notes = append(notes, n...)
			}
			for _, o := range asSlice(inv["ruleConfigurationOverrides"]) {
				id, _ := asMap(asMap(o)["descriptor"])["id"].(string)
				cfg := asMap(asMap(o)["configuration"])
				enabled, isBool := cfg["enabled"].(bool)
				level, _ := cfg["level"].(string)
				if off := isBool && !enabled || level == "none"; !off {
					enabledBy[strings.ToUpper(id)] = true
				} else if inRuleSet(id) &&
					(!sdkOff[strings.ToUpper(id)] || slices.Contains(requiredRules, strings.ToUpper(id))) {
					disabled[strings.ToUpper(id)] = true
				}
			}
		}
	}
	for _, r := range asSlice(run["results"]) {
		res := asMap(r)
		if id, _ := res["ruleId"].(string); analyzerFailureIDs[strings.ToUpper(id)] {
			text, _ := asMap(res["message"])["text"].(string)
			return nil, fmt.Errorf("analysis is incomplete: %s %s", id, text)
		}
	}
	rules := map[string]map[string]any{}
	loaded := false
	for _, r := range asSlice(asMap(asMap(run["tool"])["driver"])["rules"]) {
		if id, _ := asMap(r)["id"].(string); reCA.MatchString(id) {
			loaded = true
			rules[id] = asMap(r)
		}
	}
	if !loaded {
		return nil, errors.New("analysis is incomplete: no CA rule was loaded by the compiler")
	}
	var missing []string
	for _, id := range requiredRules {
		r, ok := rules[id]
		if !ok {
			missing = append(missing, id)
			continue
		}
		on, isBool := asMap(r["defaultConfiguration"])["enabled"].(bool)
		if isBool && !on && !enabledBy[id] {
			disabled[id] = true
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("analysis is incomplete: required rules not loaded: %s", strings.Join(missing, ", "))
	}
	if len(disabled) > 0 {
		return nil, fmt.Errorf("analysis is incomplete: rules disabled: %s", strings.Join(sortedKeys(disabled), ", "))
	}
	return notes, nil
}
