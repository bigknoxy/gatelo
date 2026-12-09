package execcmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// BundleVersion is the bundle.json schema version.
const BundleVersion = 2

// Names of the two assemblies of the NetAnalyzers package, in the order the
// pins are given.
var netAnalyzerNames = []string{"Microsoft.CodeAnalysis.NetAnalyzers.dll", "Microsoft.CodeAnalysis.CSharp.NetAnalyzers.dll"}

// Bundle is the evidence summary written next to merged.sarif. The roslyn
// adapter re-verifies every digest in it before trusting the SARIF.
type Bundle struct {
	Version         int               `json:"version"`
	SDKVersion      string            `json:"sdkVersion"`
	AnalyzerVersion string            `json:"analyzerVersion"`
	SDKAnalyzers    bool              `json:"sdkAnalyzers"`
	AnalyzerSHA256  map[string]string `json:"analyzerSha256"`
	Projects        int               `json:"projects"`
	Analysed        []string          `json:"analysed"`
	Uncovered       []string          `json:"uncovered"`
	SuppressedCount int               `json:"suppressedCount"`
	Dropped         map[string]int    `json:"dropped"`
	RepoNoWarn      []string          `json:"repoNoWarn"`
	Notifications   []string          `json:"notifications"`
	Sources         map[string]string `json:"sources"` // every *.cs file in the inventory
	Configs         map[string]string `json:"configs"` // analyzer configuration in the repository
	InjectionSHA256 string            `json:"injectionSha256"`
	SARIFSHA256     string            `json:"sarifSha256"`
	Network         string            `json:"network"`
}

// CollectOptions configure Collect.
type CollectOptions struct {
	Root            string
	Out             string
	Start           time.Time // when the build began; SARIF older than this is stale
	BuildExit       int
	SDKAnalyzers    bool
	AnalyzerVersion string
	PinnedSHA256    []string // digests of netAnalyzerNames; required unless SDKAnalyzers
}

var skipDirs = map[string]bool{"bin": true, "obj": true, ".git": true, "node_modules": true, ".gatelo": true}

// uriToRel converts a SARIF artifact URI (or a plain path) to a
// root-relative slash path. It reports false for anything outside root.
func uriToRel(uri, root string) (string, bool) {
	p := uri
	isDrive := func(s string) bool { return len(s) >= 2 && s[1] == ':' }
	if strings.HasPrefix(strings.ToLower(p), "file://") {
		d, err := url.PathUnescape(p[len("file://"):])
		if err != nil {
			return "", false
		}
		p = d
		if len(p) >= 10 && strings.EqualFold(p[:10], "localhost/") {
			p = p[9:]
		} else if p != "" && p[0] != '/' && !isDrive(p) {
			p = "//" + p // the authority names a UNC server
		}
	}
	norm := func(s string) string {
		s = strings.ReplaceAll(s, `\`, "/")
		if len(s) >= 3 && s[0] == '/' && s[2] == ':' {
			s = s[1:]
		}
		return s
	}
	p, r := norm(p), norm(root)
	if !strings.HasPrefix(p, "/") && !isDrive(p) {
		c := path.Clean(p)
		if c == "." || c == ".." || strings.HasPrefix(c, "../") {
			return "", false
		}
		return c, true
	}
	if strings.HasPrefix(p, "//") {
		p = "/" + path.Clean(p[1:])
	} else {
		p = path.Clean(p)
	}
	r = strings.TrimRight(r, "/")
	cmpP, cmpR := p, r
	if isWindowsPath(r) {
		cmpP, cmpR = strings.ToLower(p), strings.ToLower(r)
	}
	if r == "" || !strings.HasPrefix(cmpP, cmpR+"/") {
		return "", false
	}
	rel := p[len(r)+1:]
	if rel == "" {
		return "", false
	}
	return rel, true
}

// isWindowsPath reports a drive or UNC path, which compare case-insensitively.
func isWindowsPath(p string) bool {
	p = strings.ReplaceAll(p, `\`, "/")
	return len(p) >= 2 && p[1] == ':' || strings.HasPrefix(p, "//")
}

// canon maps compiler paths to root-relative paths spelled as the inventory
// spells them.
type canon struct {
	roots []string
	fold  map[string]string // lower case -> inventory spelling, Windows roots only
}

func newCanon(root string, inventory []string) canon {
	c := canon{roots: []string{root}}
	if r, err := filepath.EvalSymlinks(root); err == nil && r != root {
		c.roots = append(c.roots, r)
	}
	if isWindowsPath(root) {
		c.fold = map[string]string{}
		for _, f := range inventory {
			c.fold[strings.ToLower(f)] = f
		}
	}
	return c
}

func (c canon) rel(uri string) (string, bool) {
	for _, r := range c.roots {
		if rel, ok := uriToRel(uri, r); ok {
			if f, found := c.fold[strings.ToLower(rel)]; found {
				rel = f
			}
			return rel, true
		}
	}
	return "", false
}

// buildOutput reports whether rel lies under the project's own base output
// paths. A path that holds the project directory is not an output directory.
func (c canon) buildOutput(rel string, m *manifest) bool {
	lower := func(s string) string {
		if c.fold != nil {
			return strings.ToLower(s)
		}
		return s
	}
	project, inRoot := c.rel(m.Project)
	if !inRoot {
		project = ""
	}
	for _, out := range m.OutputPaths {
		dir, ok := c.rel(out)
		if !ok {
			continue // outside the root, or the root itself
		}
		prefix := lower(dir) + "/"
		if !strings.HasPrefix(lower(project), prefix) && strings.HasPrefix(lower(rel), prefix) {
			return true
		}
	}
	return false
}

func isFalse(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "false") }

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type unit struct {
	key   string
	m     *manifest
	run   map[string]any
	notes []string
}

// checkAnalyzers verifies that both NetAnalyzers assemblies were given to the
// compiler and, unless the SDK's are in use, that each is the pinned file.
func checkAnalyzers(o CollectOptions, m *manifest) (map[string]string, error) {
	if !o.SDKAnalyzers && len(o.PinnedSHA256) != len(netAnalyzerNames) {
		return nil, errors.New("no pinned analyzer digests to verify against")
	}
	hashes := map[string]string{}
	for i, name := range netAnalyzerNames {
		found := false
		for _, p := range m.Analyzer {
			if !strings.EqualFold(path.Base(strings.ReplaceAll(p, `\`, "/")), name) {
				continue
			}
			found = true
			if o.SDKAnalyzers {
				continue
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return nil, fmt.Errorf("analyzer %s cannot be verified: %w", p, err)
			}
			if h := hashBytes(data); !strings.EqualFold(h, o.PinnedSHA256[i]) {
				return nil, fmt.Errorf("analyzer %s is not the pinned assembly (sha256 %s)", p, h)
			}
			hashes[name] = strings.ToLower(o.PinnedSHA256[i])
		}
		if !found {
			return nil, fmt.Errorf("%s was not among the analyzers that ran", name)
		}
	}
	return hashes, nil
}

// evidenceFiles lists one evidence subdirectory, keyed by compile key.
func evidenceFiles(out, sub, ext string) (map[string]bool, error) {
	dir := filepath.Join(out, sub)
	if err := CheckEvidenceDir(dir); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	keys := map[string]bool{}
	for _, e := range ents {
		if !e.Type().IsRegular() {
			return nil, fmt.Errorf("%s: %w", filepath.Join(dir, e.Name()), ErrNotRegular)
		}
		key, ok := strings.CutSuffix(e.Name(), ext)
		if !ok {
			return nil, fmt.Errorf("unexpected file in evidence directory: %s", filepath.Join(sub, e.Name()))
		}
		keys[key] = true
	}
	return keys, nil
}

// startedKeys returns the compiles that began, refusing any manifest or SARIF
// that no compile announced.
func startedKeys(out string) ([]string, error) {
	if err := CheckEvidenceDir(out); err != nil {
		return nil, err
	}
	started, err := evidenceFiles(out, "started", ".txt")
	if err != nil {
		return nil, err
	}
	for sub, ext := range map[string]string{"manifest": ".txt", "sarif": ".sarif"} {
		keys, err := evidenceFiles(out, sub, ext)
		if err != nil {
			return nil, err
		}
		for _, k := range sortedKeys(keys) {
			if !started[k] {
				return nil, fmt.Errorf("%s/%s%s belongs to no started compile", sub, k, ext)
			}
		}
	}
	return sortedKeys(started), nil
}

// Collect verifies the evidence an instrumented build left in Out and writes
// merged.sarif and bundle.json. Every doubt is an error: a build that cannot
// prove it ran the analyzers over the sources produces no evidence.
func Collect(o CollectOptions) (*Bundle, error) {
	if o.BuildExit != 0 {
		return nil, fmt.Errorf("build exited %d: no analysis evidence is trusted from a failed build", o.BuildExit)
	}
	root, err := filepath.Abs(o.Root)
	if err != nil {
		return nil, err
	}
	keys, err := startedKeys(o.Out)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("no project was compiled: the build ran no C# compile (up-to-date, wrong target, or no .NET project); no evidence produced")
	}

	b := &Bundle{Version: BundleVersion, AnalyzerVersion: o.AnalyzerVersion, SDKAnalyzers: o.SDKAnalyzers,
		Projects: len(keys), Dropped: map[string]int{}, Network: "not blocked", InjectionSHA256: InjectionDigest(),
		AnalyzerSHA256: map[string]string{}, Analysed: []string{}, Uncovered: []string{}, RepoNoWarn: []string{},
		Notifications: []string{}, Configs: map[string]string{}}

	var units []unit
	seenCompile := map[string]bool{}
	for _, key := range keys {
		u, err := loadUnit(o, root, key, b.AnalyzerSHA256)
		if err != nil {
			return nil, err
		}
		id := u.m.Project + "|" + u.m.TFM
		if seenCompile[id] {
			return nil, fmt.Errorf("project %s (%s) was recorded twice", u.m.Project, u.m.TFM)
		}
		seenCompile[id] = true
		units = append(units, *u)
	}

	inv, err := Inventory(root)
	if err != nil {
		return nil, err
	}
	if b.Sources, err = HashSources(root, inv); err != nil {
		return nil, err
	}
	c := newCanon(root, inv)

	compiled := map[string]bool{}
	nowarn := map[string]bool{}
	notes := map[string]bool{}
	var configPaths []string
	for _, u := range units {
		if b.SDKVersion == "" {
			b.SDKVersion = u.m.SDKVersion
		}
		hashed := map[string]string{}
		for p, h := range u.m.Hashes {
			if rel, ok := c.rel(p); ok {
				hashed[rel] = h
			}
		}
		for _, f := range u.m.Compile {
			rel, ok := c.rel(f)
			if !ok {
				continue // a result there cannot be mapped and fails the run
			}
			if b.Sources[rel] == "" {
				if !c.buildOutput(rel, u.m) {
					return nil, fmt.Errorf("project %s compiles %s, which is neither in the source inventory nor in the project's build output: "+
						"gatelo does not look in bin, obj, node_modules, .git, .gatelo or symlinked directories", u.m.Project, rel)
				}
				continue
			}
			if !strings.EqualFold(hashed[rel], b.Sources[rel]) {
				return nil, fmt.Errorf("project %s: %s changed after it was compiled (or its compile-time digest is missing)", u.m.Project, rel)
			}
			compiled[rel] = true
		}
		for _, n := range u.m.RepoNoWarn {
			// 1701 and 1702 are the SDK's own default NoWarn, not the repo's choice.
			if n != "1701" && n != "1702" {
				nowarn[n] = true
			}
		}
		for _, n := range u.notes {
			notes[n] = true
		}
		configPaths = append(configPaths, u.m.EditorConfig...)
		if u.m.Ruleset != "" {
			configPaths = append(configPaths, u.m.Ruleset)
		}
	}
	b.RepoNoWarn = append(b.RepoNoWarn, sortedKeys(nowarn)...)
	b.Notifications = append(b.Notifications, sortedKeys(notes)...)

	cfgs, err := ConfigFiles(root)
	if err != nil {
		return nil, err
	}
	for _, p := range configPaths {
		if rel, ok := c.rel(p); ok && !inSkippedDir(rel) {
			cfgs = append(cfgs, rel)
		}
	}
	if b.Configs, err = HashSources(root, cfgs); err != nil {
		return nil, err
	}

	for _, f := range inv {
		if compiled[f] {
			b.Analysed = append(b.Analysed, f)
		} else {
			b.Uncovered = append(b.Uncovered, f)
		}
	}

	m := &merger{root: root, c: c, analysed: compiled, b: b,
		rules: map[string]map[string]any{}, seen: map[string]bool{}, results: []any{}}
	for _, u := range units {
		if err := m.add(u.run); err != nil {
			return nil, fmt.Errorf("project %s: %w", u.m.Project, err)
		}
	}

	ids := make([]string, 0, len(m.rules))
	for id := range m.rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ruleList := make([]any, 0, len(ids))
	for _, id := range ids {
		ruleList = append(ruleList, m.rules[id])
	}
	merged := map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "roslyn", "version": o.AnalyzerVersion, "rules": ruleList}},
			"invocations": []any{map[string]any{"executionSuccessful": true}},
			"results":     m.results,
		}},
	}
	data, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	b.SARIFSHA256 = hashBytes(data)
	bj, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeNew(filepath.Join(o.Out, "merged.sarif"), data); err != nil {
		return nil, err
	}
	if err := writeNew(filepath.Join(o.Out, "bundle.json"), bj); err != nil {
		return nil, err
	}
	return b, nil
}

func loadUnit(o CollectOptions, root, key string, analyzers map[string]string) (*unit, error) {
	sdata, err := ReadEvidence(filepath.Join(o.Out, "started", key+".txt"))
	if err != nil {
		return nil, err
	}
	began, err := parseManifest(string(sdata))
	if err != nil {
		return nil, fmt.Errorf("started marker %s: %w", key, err)
	}
	mdata, err := ReadEvidence(filepath.Join(o.Out, "manifest", key+".txt"))
	if err != nil {
		return nil, fmt.Errorf("project %s started compiling but left no manifest: %w", began.Project, err)
	}
	m, err := parseManifest(string(mdata))
	if err != nil {
		return nil, fmt.Errorf("project %s: %w", key, err)
	}
	if began.Project == "" || began.TFM == "" || began.Project != m.Project || began.TFM != m.TFM {
		return nil, fmt.Errorf("compile %s: started marker (%s, %s) does not match its manifest (%s, %s)",
			key, began.Project, began.TFM, m.Project, m.TFM)
	}
	fail := func(err error) (*unit, error) {
		return nil, fmt.Errorf("project %s (%s): %w", m.Project, m.TFM, err)
	}
	if isFalse(m.RunAnalyzers) || isFalse(m.RunAnalyzersDuringBuild) {
		return fail(fmt.Errorf("analyzers were disabled (RunAnalyzers=%s RunAnalyzersDuringBuild=%s)",
			m.RunAnalyzers, m.RunAnalyzersDuringBuild))
	}
	hashes, err := checkAnalyzers(o, m)
	if err != nil {
		return fail(err)
	}
	for k, v := range hashes {
		analyzers[k] = v
	}
	sp := filepath.Join(o.Out, "sarif", key+".sarif")
	data, err := ReadEvidence(sp)
	if err != nil {
		return fail(fmt.Errorf("started compiling but wrote no SARIF: %w", err))
	}
	st, err := os.Lstat(sp)
	if err != nil {
		return fail(err)
	}
	if st.ModTime().Before(o.Start) {
		return fail(fmt.Errorf("SARIF %s predates this build (stale)", sp))
	}
	logPath := m.ErrorLog
	if i := strings.LastIndex(logPath, ",version="); i >= 0 {
		logPath = logPath[:i]
	}
	if used, err := os.Stat(logPath); err != nil || !os.SameFile(used, st) {
		return fail(fmt.Errorf("the compiler's ErrorLog %q is not the SARIF gatelo asked for", m.ErrorLog))
	}
	var doc struct {
		Runs []map[string]any `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fail(fmt.Errorf("SARIF does not parse: %w", err))
	}
	if len(doc.Runs) != 1 {
		return fail(fmt.Errorf("SARIF has %d runs, want exactly 1", len(doc.Runs)))
	}
	offences, sdkOff := checkConfigs(root, m)
	offences = append(offences, checkRuleset(m.Ruleset)...)
	offences = append(offences, checkSettings(m)...)
	if len(offences) > 0 {
		return fail(fmt.Errorf("analysis is incomplete: %s", strings.Join(offences, "; ")))
	}
	notes, err := checkRun(doc.Runs[0], sdkOff)
	if err != nil {
		return fail(err)
	}
	return &unit{key: key, m: m, run: doc.Runs[0], notes: notes}, nil
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }

type merger struct {
	root     string
	c        canon
	analysed map[string]bool
	b        *Bundle
	rules    map[string]map[string]any
	seen     map[string]bool
	results  []any
}

func artifact(location any) map[string]any {
	return asMap(asMap(asMap(location)["physicalLocation"])["artifactLocation"])
}

// primary rewrites the primary locations to root-relative paths. keep is false
// for generated code and other files outside the source inventory. A location
// that cannot be placed in the repository is an error: dropping it could hide a
// real finding.
func (m *merger) primary(res map[string]any) (keep bool, err error) {
	keep = true
	for _, l := range asSlice(res["locations"]) {
		art := artifact(l)
		uri, _ := art["uri"].(string)
		rel, ok := m.c.rel(uri)
		if ok && !m.analysed[rel] {
			keep = false
			if !inSkippedDir(rel) {
				_, serr := os.Stat(filepath.Join(m.root, filepath.FromSlash(rel)))
				ok = serr == nil
			}
		}
		if !ok {
			rule, _ := res["ruleId"].(string)
			return false, fmt.Errorf("cannot map the primary location %q of a %s result into the repository", uri, rule)
		}
		art["uri"] = rel
		delete(art, "uriBaseId")
	}
	return keep, nil
}

// related keeps the secondary locations that lie in the repository.
func (m *merger) related(res map[string]any) {
	locs := asSlice(res["relatedLocations"])
	if locs == nil {
		return
	}
	kept := []any{}
	for _, l := range locs {
		if art := artifact(l); art != nil {
			uri, _ := art["uri"].(string)
			rel, ok := m.c.rel(uri)
			if !ok {
				m.b.Dropped["related-outside-root"]++
				continue
			}
			art["uri"] = rel
			delete(art, "uriBaseId")
		}
		kept = append(kept, l)
	}
	res["relatedLocations"] = kept
}

func (m *merger) add(run map[string]any) error {
	for _, r := range asSlice(asMap(asMap(run["tool"])["driver"])["rules"]) {
		if rule := asMap(r); rule != nil {
			if id, _ := rule["id"].(string); id != "" {
				if _, dup := m.rules[id]; !dup {
					m.rules[id] = rule
				}
			}
		}
	}
	for _, r := range asSlice(run["results"]) {
		res := asMap(r)
		if res == nil {
			return errors.New("malformed result")
		}
		keep, err := m.primary(res)
		if err != nil {
			return err
		}
		if !keep {
			m.b.Dropped["not-in-inventory"]++
			continue
		}
		m.related(res)
		delete(res, "ruleIndex")
		key := dedupKey(res)
		if m.seen[key] {
			continue
		}
		m.seen[key] = true
		if len(asSlice(res["suppressions"])) > 0 {
			m.b.SuppressedCount++
		}
		m.results = append(m.results, res)
	}
	return nil
}

func asSlice(v any) []any { s, _ := v.([]any); return s }

func dedupKey(res map[string]any) string {
	var loc any
	if l := asSlice(res["locations"]); len(l) > 0 {
		loc = asMap(l[0])["physicalLocation"]
	}
	lb, _ := json.Marshal(loc)
	msg, _ := asMap(res["message"])["text"].(string)
	rule, _ := res["ruleId"].(string)
	return rule + "\x00" + string(lb) + "\x00" + msg
}
