package fixcmd

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gatelo/internal/tracker"
)

// Body caps in bytes. Azure DevOps limits a pull request description to
// 4000 characters; GitHub to 65536.
const (
	maxPRBodyGitHub = 60000
	maxPRBodyADO    = 4000
	maxKeysListed   = 25
)

var (
	hashRe      = regexp.MustCompile(`^[0-9a-f]{12}$`)
	classNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)
	hexKeyRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// secretClass reports whether a class name stands for a secret engine.
// Secret findings are never a fix class: a PR must not carry or imply secret
// material.
func secretClass(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "gitleaks") || strings.Contains(n, "secret") || strings.Contains(n, "trufflehog")
}

// keyHash is the short hash of a class's sorted finding keys; it names the
// branch and the PR marker, so the same findings map to the same PR.
func keyHash(keys []string) string {
	ks := append([]string{}, keys...)
	sort.Strings(ks)
	h := sha256.Sum256([]byte(strings.Join(ks, "\n")))
	return hex.EncodeToString(h[:])[:12]
}

func branchName(class, hash string) string { return "gatelo/fix-" + class + "-" + hash }

func prMarker(class, hash string) string { return "<!-- gatelo-fix:" + class + ":" + hash + " -->" }

// prRecord is the audit record of one fix PR.
type prRecord struct {
	Class    string
	Hash     string
	Keys     []string
	Engines  map[string]string // engine ID -> pinned version
	BaseSHA  string
	Base     string
	Branch   string
	Tests    string
	TestCmd  []string
	Stats    Stats
	Version  string
	RunURL   string
	RunID    string
	Platform string
	LLM      []LLMAttempt
	LLMHost  string
}

// renderPR builds the PR title and markdown body. Every value is escaped
// with the tracker's rules; the marker survives truncation.
func renderPR(rec prRecord) (title, body string, err error) {
	if !classNameRe.MatchString(rec.Class) || !hashRe.MatchString(rec.Hash) {
		return "", "", fmt.Errorf("invalid class or hash")
	}
	limit := maxPRBodyGitHub
	if rec.Platform == tracker.PlatformADO {
		limit = maxPRBodyADO
	}
	esc := tracker.EscapeMarkdown
	title = tracker.RenderTitleText(fmt.Sprintf("gatelo: fix %d %s finding(s)", len(rec.Keys), rec.Class))

	var b []string
	add := func(s string) { b = append(b, s) }
	add("Automated fix opened by gatelo as a draft. It does not merge, approve or enable auto-merge; a human reviews and merges.")
	if len(rec.LLM) > 0 {
		add("**LLM-GENERATED PATCH: needs human review.** A language model wrote this change; passing verification does not mean it is correct or safe. Review every line before merging.")
		for _, a := range rec.LLM {
			line := "**LLM request**: file " + esc(a.File) + ", model " + esc(a.Model) + ", deployment " + esc(a.Deployment) +
				", endpoint " + esc(rec.LLMHost) + ", outcome " + esc(a.Outcome) + ", prompt sha256 `" + hexOnly(a.PromptSHA256) +
				"`, response sha256 `" + hexOnly(a.ResponseSHA256) + "`"
			if a.Usage != nil {
				line += fmt.Sprintf(", tokens %d prompt + %d completion", a.Usage.PromptTokens, a.Usage.CompletionTokens)
			}
			if a.Outcome != LLMApplied {
				line += " (skipped: not part of this patch; its findings stay open): " + esc(a.Reason)
			}
			add(line)
		}
	}
	add("**Class**: " + esc(rec.Class))
	add("**Fixer**: " + esc(rec.Class) + engineVersions(rec.Engines, esc))
	if rec.BaseSHA != "" {
		add("**Verified against commit**: " + esc(rec.BaseSHA))
	}
	add("**Verification**: every targeted finding is gone and no new finding appeared, re-scanned with the same pinned engines")
	tests := rec.Tests
	if len(rec.TestCmd) > 0 {
		tests += " (" + strings.Join(rec.TestCmd, " ") + ")"
	}
	add("**Test command**: " + esc(tests))
	add("**Diff**: " + strconv.Itoa(rec.Stats.Files) + " file(s), +" + strconv.Itoa(rec.Stats.Added) + " -" + strconv.Itoa(rec.Stats.Deleted))
	add("**Gatelo version**: " + esc(rec.Version))
	if run := tracker.SafeHTTPSURL(rec.RunURL); run != "" {
		label := esc(rec.RunID)
		if label == "" {
			label = "run"
		}
		add("**Run**: [" + label + "](" + run + ")")
	} else if rec.RunID != "" {
		add("**Run**: " + esc(rec.RunID))
	}
	keys := append([]string{}, rec.Keys...)
	sort.Strings(keys)
	var kl []string
	for i, k := range keys {
		if i >= maxKeysListed {
			kl = append(kl, "- and "+strconv.Itoa(len(keys)-maxKeysListed)+" more")
			break
		}
		if hexKeyRe.MatchString(k) {
			kl = append(kl, "- `"+k+"`")
		} else {
			kl = append(kl, "- "+esc(k))
		}
	}
	add("**Finding keys fixed** (" + strconv.Itoa(len(keys)) + "):\n" + strings.Join(kl, "\n"))

	marker := prMarker(rec.Class, rec.Hash)
	content := tracker.CutLines(strings.Join(b, "\n\n"), limit-len(marker)-2)
	if content == "" {
		return title, marker, nil
	}
	return title, content + "\n\n" + marker, nil
}

func engineVersions(m map[string]string, esc func(string) string) string {
	if len(m) == 0 {
		return ""
	}
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var parts []string
	for _, id := range ids {
		v := m[id]
		if v == "" {
			v = "unknown"
		}
		parts = append(parts, esc(id)+" "+esc(v))
	}
	return "; engines: " + strings.Join(parts, ", ")
}

// hexOnly keeps a hash printable in code spans: anything but hex is dropped.
func hexOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			return r
		}
		return -1
	}, s)
}
