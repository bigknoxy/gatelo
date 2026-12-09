package golang

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// modToken is one lexical element of a go.mod line. text is unquoted for quoted
// and raw strings; quoted marks those, so that a quoted "=>" or "(" is not
// taken for the punctuation.
type modToken struct {
	text   string
	quoted bool
}

// isPunct reports whether t is the unquoted punctuation s.
func (t modToken) isPunct(s string) bool { return !t.quoted && t.text == s }

// tokenizeLine splits one go.mod (or vendor/modules.txt) line the way Go's
// modfile lexer does: space separates tokens; "(" and ")" are tokens of their
// own; a double-quoted string (with Go escapes) or a backquoted raw string is
// one token whatever it holds; "//" starts a comment only outside a string.
// An unterminated or malformed string is an error, so that a line whose
// meaning is unclear is never read as harmless.
func tokenizeLine(line string) ([]modToken, error) {
	var toks []modToken
	for i := 0; i < len(line); {
		c := line[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case strings.HasPrefix(line[i:], "//"):
			return toks, nil
		case strings.HasPrefix(line[i:], "=>"):
			toks = append(toks, modToken{text: "=>"})
			i += 2
		case c == '(' || c == ')':
			toks = append(toks, modToken{text: string(c)})
			i++
		case c == '`':
			end := strings.IndexByte(line[i+1:], '`')
			if end < 0 {
				return nil, errors.New("unterminated raw string")
			}
			toks = append(toks, modToken{text: line[i+1 : i+1+end], quoted: true})
			i += end + 2
		case c == '"':
			j := i + 1
			for j < len(line) && line[j] != '"' {
				if line[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(line) {
				return nil, errors.New("unterminated quoted string")
			}
			text, err := strconv.Unquote(line[i : j+1])
			if err != nil {
				return nil, fmt.Errorf("malformed quoted string %s", line[i:j+1])
			}
			toks = append(toks, modToken{text: text, quoted: true})
			i = j + 1
		default:
			j := i
			for j < len(line) && !strings.ContainsRune(" \t\r\n()\"`", rune(line[j])) && !strings.HasPrefix(line[j:], "//") && !strings.HasPrefix(line[j:], "=>") {
				j++
			}
			toks = append(toks, modToken{text: line[i:j]})
			i = j
		}
	}
	return toks, nil
}

// localReplacement returns the directory a replace's right-hand side names,
// or "" when it is a versioned module replacement. A replacement with no
// version after "=>" is a directory (go.mod semantics), however spelled or
// quoted. toks is the part of the line after the "replace" keyword.
func localReplacement(toks []modToken) string {
	for i, t := range toks {
		if t.isPunct("=>") {
			if len(toks)-i-1 == 1 {
				return toks[i+1].text
			}
			return ""
		}
	}
	return ""
}

// checkLocalReplacements refuses any go.mod replace directive that names a
// directory. A replacement directory can lie outside the scanned tree and be
// read by the engines.
func checkLocalReplacements(mod string) error {
	inBlock := false
	for _, line := range strings.Split(mod, "\n") {
		toks, err := tokenizeLine(line)
		if err != nil {
			return fmt.Errorf("go.mod: %w", err)
		}
		if len(toks) == 0 {
			continue
		}
		if inBlock {
			if toks[0].isPunct(")") {
				inBlock = false
				continue
			}
			if dir := localReplacement(toks); dir != "" {
				return localReplaceError(dir)
			}
			continue
		}
		if !toks[0].isPunct("replace") {
			continue
		}
		if len(toks) >= 2 && toks[1].isPunct("(") {
			inBlock = true
			continue
		}
		if dir := localReplacement(toks[1:]); dir != "" {
			return localReplaceError(dir)
		}
	}
	return nil
}

func localReplaceError(dir string) error {
	return fmt.Errorf("go.mod replace to a local path unsupported: %s", dir)
}

// checkVendorReplacementLines applies the same rule to the "=>" lines of
// vendor/modules.txt.
func checkVendorReplacementLines(modules string) error {
	for _, line := range strings.Split(modules, "\n") {
		if !strings.Contains(line, "=>") {
			continue
		}
		toks, err := tokenizeLine(line)
		if err != nil {
			return fmt.Errorf("vendor/modules.txt: %w", err)
		}
		if dir := localReplacement(toks); dir != "" {
			return localReplaceError(dir)
		}
	}
	return nil
}
