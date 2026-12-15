// Package gosec adapts gosec to the engine runner.
package gosec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gatelo/internal/scanner/model"
	"gatelo/internal/scanner/runner"
	"gatelo/internal/scanner/runner/golang"
	"gatelo/internal/scanner/sarif"
)

// Adapter runs gosec over the module at the tree root. The flags match the
// version pinned in engines.lock and must be rechecked on a bump (see the
// spike notes in golang/testdata/spike).
//
// The analysed tree must not configure the scan: no -conf is passed, and
// -nosec makes gosec ignore "#nosec" comments (despite its name, spike Q5).
// -no-fail makes the exit status independent of findings. -exclude-generated=false
// keeps generated files in scope.
//
// "-stdout -verbose json" makes gosec write its JSON report to stdout as well
// as the SARIF to -out. SARIF keeps no trace of a package that failed to load,
// the JSON report does ("Golang errors") and counts the files it visited
// ("Stats"), which Validate checks.
type Adapter struct {
	// Exclude is sources.exclude: nested modules it matches are skipped
	// rather than refused.
	Exclude []string
}

var (
	_ runner.Adapter              = Adapter{}
	_ runner.Applicability        = Adapter{}
	_ runner.Preparer             = Adapter{}
	_ runner.EnvProvider          = Adapter{}
	_ runner.StderrChecker        = Adapter{}
	_ runner.StdoutReporter       = Adapter{}
	_ runner.Validator            = Adapter{}
	_ runner.EngineSeverityMapper = Adapter{}
	_ runner.CoverageReporter     = Adapter{}
)

// Name is the engines.lock name.
func (Adapter) Name() string { return "gosec" }

// Argv builds the command line. The working directory is root.
func (a Adapter) Argv(exe, root, out string) []string {
	argv := []string{exe, "-fmt", "sarif", "-out", out, "-stdout", "-verbose", "json", "-no-fail", "-tests", "-nosec", "-exclude-generated=false"}
	// gosec walks directories itself and, unlike go list, does not stop at a
	// nested module, so modules excluded by sources.exclude are named here.
	_, skip, err := golang.CheckLayout(root, a.Exclude)
	if err != nil {
		// Fail closed: exclude everything, so gosec visits no files and
		// Validate rejects the run against the inventory.
		return append(argv, "-exclude-dir=.", "./...")
	}
	for _, d := range skip {
		argv = append(argv, "-exclude-dir="+excludeDirPattern(d))
	}
	return append(argv, "./...")
}

// Stdout: the JSON report is captured for Validate.
func (Adapter) Stdout() runner.StdoutMode { return runner.StdoutCapture }

// Succeeded accepts only 0: with -no-fail any other status is an error.
func (Adapter) Succeeded(code int) bool { return code == 0 }

// Applies reports whether the tree has a Go file.
func (Adapter) Applies(root string) (bool, string, error) { return golang.Applies(root) }

// Prepare checks the module layout and records the inventory.
func (a Adapter) Prepare(root, dir string) ([]string, error) {
	return nil, golang.Prepare(root, dir, a.Exclude)
}

// Env is the hermetic Go environment.
func (Adapter) Env(in runner.EnvInput) ([]string, error) { return golang.Env(in) }

// Preflight cross-checks Go's loaded file set against the shared inventory.
func (Adapter) Preflight(ctx context.Context, root string, in runner.EnvInput) error {
	return golang.VerifyInventory(ctx, root, in)
}

// Coverage reports the inventory Prepare recorded.
func (Adapter) Coverage(v runner.Validation) (runner.Coverage, error) { return golang.Coverage(v) }

// report is the part of gosec's JSON report Validate reads.
type report struct {
	GolangErrors map[string][]struct {
		Line   int    `json:"line"`
		Column int    `json:"column"`
		Error  string `json:"error"`
	} `json:"Golang errors"`
	Stats *struct {
		Files int `json:"files"`
	} `json:"Stats"`
}

// Validate fails the run when the JSON report shows a package that did not
// load, or fewer files visited than the inventory lists as analysed. With
// -tests gosec visits a package's files once per test variant, so the count can
// exceed the inventory but never legitimately fall short of it.
func (Adapter) Validate(v runner.Validation) ([]string, error) {
	var rep report
	if err := json.Unmarshal(v.Stdout, &rep); err != nil || rep.Stats == nil {
		return nil, errors.New("gosec report on stdout is missing or not the expected JSON")
	}
	if len(rep.GolangErrors) > 0 {
		paths := make([]string, 0, len(rep.GolangErrors))
		for p := range rep.GolangErrors {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		path := paths[0]
		msg := "(no message)"
		if errs := rep.GolangErrors[path]; len(errs) > 0 {
			msg = errs[0].Error
		}
		shown := path
		if rel, err := filepath.Rel(v.Root, path); err == nil && !strings.HasPrefix(rel, "..") {
			shown = filepath.ToSlash(rel)
		}
		if hint := golang.ClassifyLoadError(msg); hint != "" {
			msg += " (" + hint + ")"
		}
		return nil, fmt.Errorf("gosec could not load %s: %s", shown, msg)
	}
	cov, err := golang.Coverage(v)
	if err != nil {
		return nil, err
	}
	if rep.Stats.Files < len(cov.Analysed) {
		return nil, fmt.Errorf("gosec visited %d files, but the tree has %d Go files to analyse", rep.Stats.Files, len(cov.Analysed))
	}
	return nil, nil
}

// CheckStderrLine fails the run when gosec could not load or type-check a
// package. gosec reports that only on stderr (spike Q4), exits 0 and leaves no
// trace in its SARIF, so the package would be silently unanalysed.
func (Adapter) CheckStderrLine(line string) error {
	if !golang.StderrLoadError(line) {
		return nil
	}
	line = strings.TrimSpace(line)
	if hint := golang.ClassifyLoadError(line); hint != "" {
		return fmt.Errorf("gosec could not load a package: %s (%s)", line, hint)
	}
	return errors.New("gosec could not load a package: " + line)
}

// EngineSeverity maps gosec's own severity and confidence, which its SARIF
// keeps only in the rule's properties (tags carry "HIGH", "MEDIUM" or "LOW"
// severity; precision carries the confidence). The SARIF level is lossy: it is
// "error" for high severity and "warning" for the rest, and drops confidence.
//
// Severity is the base; low confidence lowers it one step, because the rule is
// then likely a false positive, and high or medium confidence in a high
// severity rule raises it to critical:
//
//	HIGH   with HIGH or MEDIUM confidence -> critical;  with LOW -> major
//	MEDIUM with HIGH                      -> major;     otherwise -> minor
//	LOW    with LOW                       -> info;      otherwise -> minor
//
// A rule that is missing either property fails the run rather than guessing.
func (Adapter) EngineSeverity(_ model.Finding, o sarif.Origin) (model.Severity, error) {
	sev, err := ruleSeverity(o.RuleProperties)
	if err != nil {
		return "", err
	}
	var conf string
	if raw, ok := o.RuleProperties["precision"]; ok {
		_ = json.Unmarshal(raw, &conf)
	}
	conf = strings.ToUpper(conf)
	if conf != "HIGH" && conf != "MEDIUM" && conf != "LOW" {
		return "", fmt.Errorf("gosec rule has no usable confidence (precision %q)", conf)
	}
	switch sev {
	case "HIGH":
		if conf == "LOW" {
			return model.SeverityMajor, nil
		}
		return model.SeverityCritical, nil
	case "MEDIUM":
		if conf == "HIGH" {
			return model.SeverityMajor, nil
		}
		return model.SeverityMinor, nil
	}
	if conf == "LOW" {
		return model.SeverityInfo, nil
	}
	return model.SeverityMinor, nil
}

// ruleSeverity reads the severity from the rule's tags: gosec writes
// ["security", "<SEVERITY>"].
func ruleSeverity(props map[string]json.RawMessage) (string, error) {
	var tags []string
	if raw, ok := props["tags"]; ok {
		_ = json.Unmarshal(raw, &tags)
	}
	found := ""
	for _, t := range tags {
		switch t {
		case "HIGH", "MEDIUM", "LOW":
			if found != "" {
				return "", errors.New("gosec rule has several severity tags")
			}
			found = t
		}
	}
	if found == "" {
		return "", errors.New("gosec rule has no severity tag")
	}
	return found, nil
}

// excludeDirPattern anchors one repo-relative directory for gosec, which
// compiles each -exclude-dir value into an unanchored regular expression and
// matches it against package directories relative to the root (spikes/ts,
// or ./spikes/ts). Without anchors spikes/ts would also drop spikes/ts2.
func excludeDirPattern(dir string) string {
	return `^(\./)?` + regexp.QuoteMeta(dir) + `(/|$)`
}
