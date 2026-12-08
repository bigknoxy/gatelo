package llm

import (
	"math"
	"regexp"
	"strings"
)

// Redacted replaces every secret-looking span.
const Redacted = "[REDACTED]"

var redactPatterns = []*regexp.Regexp{
	// PEM private key blocks, whole or cut off by the excerpt window.
	regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)`),
	// Well-known token shapes.
	regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
	regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{30,}\b`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`),
	// user:password@ in a URL.
	regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@`),
}

// An assignment whose name looks like a credential: the value goes.
var assignRe = regexp.MustCompile(`(?i)((?:pass(?:word|wd)?|pwd?|secret|token|api[_-]?key|apikey|auth|credential|private[_-]?key|access[_-]?key|client[_-]?secret|bearer)[A-Za-z0-9_.-]*["']?\s*[:=]\s*["']?)([^\s"',;)]{4,})`)

var tokenRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{24,}`)

// Redact removes anything that looks like a secret from s: private key
// blocks, known token shapes, credential assignments, URL passwords,
// high-entropy strings, and every literal in extra (for example the values of
// credential-named environment variables). It is deliberately conservative:
// a false positive costs a patch that fails to apply, a miss leaks a secret.
// The second result is the number of replacements.
func Redact(s string, extra ...string) (string, int) {
	n := 0
	for _, e := range extra {
		if len(e) >= 6 {
			if c := strings.Count(s, e); c > 0 {
				n += c
				s = strings.ReplaceAll(s, e, Redacted)
			}
		}
	}
	for _, re := range redactPatterns {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			n++
			if i := strings.Index(m, "://"); i >= 0 && strings.Contains(m, "@") && !strings.HasPrefix(m, "-----") {
				return m[:i+3] + Redacted + "@"
			}
			return Redacted
		})
	}
	s = assignRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := assignRe.FindStringSubmatch(m)
		if sub[2] == Redacted || strings.HasPrefix(sub[2], "[REDACTED") {
			return m
		}
		n++
		return sub[1] + Redacted
	})
	s = tokenRe.ReplaceAllStringFunc(s, func(m string) string {
		if entropy(m) >= 3.9 && hasMixedClasses(m) {
			n++
			return Redacted
		}
		return m
	})
	return s, n
}

func entropy(s string) float64 {
	freq := map[rune]float64{}
	for _, r := range s {
		freq[r]++
	}
	l := float64(len([]rune(s)))
	h := 0.0
	for _, c := range freq {
		p := c / l
		h -= p * math.Log2(p)
	}
	return h
}

// hasMixedClasses keeps long identifiers made of one character class (paths,
// snake_case names) from being treated as keys.
func hasMixedClasses(s string) bool {
	var lower, upper, digit bool
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		}
	}
	k := 0
	for _, b := range []bool{lower, upper, digit} {
		if b {
			k++
		}
	}
	return k >= 2
}
