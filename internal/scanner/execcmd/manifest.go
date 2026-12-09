package execcmd

import (
	"fmt"
	"strings"
)

// manifest is what the injected MSBuild targets recorded about one project x
// target framework. The format is one key=value per line: MSBuild writes it
// directly and no JSON escaping is involved.
type manifest struct {
	Project                 string
	TFM                     string
	ErrorLog                string
	OriginalErrorLog        string
	AnalysisLevel           string
	EffectiveAnalysisLevel  string
	RunAnalyzers            string
	RunAnalyzersDuringBuild string
	WarningLevel            string
	NoWarn                  []string
	RepoNoWarn              []string
	SDKVersion              string
	Compile                 []string
	Analyzer                []string
	AnalysisMode            string
	SDKsPath                string
	Ruleset                 string
	OutputPaths             []string          // BaseIntermediateOutputPath, BaseOutputPath
	EditorConfig            []string          // analyzer-config files the compiler received
	Hashes                  map[string]string // source path -> SHA-256 at compile time
}

func splitPipe(v string) []string {
	var out []string
	for _, s := range strings.Split(v, "|") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// parseManifest reads the key=value text. Scalar keys keep their last value;
// compile, analyzer, editorconfig and hash repeat. An unknown key is ignored so a newer targets
// file does not break an older collector; a line without "=" is an error.
func parseManifest(text string) (*manifest, error) {
	m := &manifest{}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("manifest line %d has no '=': %q", i+1, line)
		}
		switch k {
		case "project":
			m.Project = v
		case "tfm":
			m.TFM = v
		case "errorlog":
			m.ErrorLog = v
		case "original-errorlog":
			m.OriginalErrorLog = v
		case "analysislevel":
			m.AnalysisLevel = v
		case "effectiveanalysislevel":
			m.EffectiveAnalysisLevel = v
		case "runanalyzers":
			m.RunAnalyzers = v
		case "runanalyzersduringbuild":
			m.RunAnalyzersDuringBuild = v
		case "warninglevel":
			m.WarningLevel = v
		case "nowarn":
			m.NoWarn = splitPipe(v)
		case "repo-nowarn":
			m.RepoNoWarn = splitPipe(v)
		case "analysismode":
			m.AnalysisMode = v
		case "sdkspath":
			m.SDKsPath = v
		case "ruleset":
			m.Ruleset = v
		case "baseintermediateoutputpath", "baseoutputpath":
			if v != "" {
				m.OutputPaths = append(m.OutputPaths, v)
			}
		case "editorconfig":
			if v != "" {
				m.EditorConfig = append(m.EditorConfig, v)
			}
		case "hash":
			if h, p, ok := strings.Cut(v, "|"); ok {
				if m.Hashes == nil {
					m.Hashes = map[string]string{}
				}
				m.Hashes[p] = h
			}
		case "sdkversion":
			m.SDKVersion = v
		case "compile":
			if v != "" {
				m.Compile = append(m.Compile, v)
			}
		case "analyzer":
			if v != "" {
				m.Analyzer = append(m.Analyzer, v)
			}
		}
	}
	return m, nil
}
