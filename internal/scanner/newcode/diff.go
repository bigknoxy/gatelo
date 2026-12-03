// Package newcode computes the "new code" line set of a checkout: the lines
// added or changed relative to a base commit.
package newcode

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"

	"gatelo/internal/scanner/model"
)

const maxCount = 1 << 30

// ParseDiff reads `git diff --unified=0` patch text and returns the
// added/changed lines of the new side of each file. It performs no I/O besides
// reading r. Lines of any length are accepted.
func ParseDiff(r io.Reader) (model.LineSet, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	set := model.LineSet{}

	var (
		cur            string // new path of the current file ("" = none / deleted)
		oldRem, newRem int    // body lines still expected in the current hunk
		newLine        int    // next new-side line number
		lineNo         int
	)
	for {
		raw, err := br.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return nil, fmt.Errorf("newcode: reading diff: %w", err)
		}
		if len(raw) == 0 {
			break
		}
		lineNo++
		text := raw
		if text[len(text)-1] == '\n' {
			text = text[:len(text)-1]
		}

		if oldRem > 0 || newRem > 0 {
			c := byte(' ') // an empty line is a context line stripped of its space
			if len(text) > 0 {
				c = text[0]
			}
			inHunk := true
			switch c {
			case '+':
				if newRem > 0 {
					if cur != "" {
						set.Add(cur, newLine)
					}
					newLine++
					newRem--
				} else {
					inHunk = false
				}
			case '-':
				if oldRem > 0 {
					oldRem--
				} else {
					inHunk = false
				}
			case ' ':
				if oldRem > 0 && newRem > 0 {
					oldRem--
					newRem--
					newLine++
				} else {
					inHunk = false
				}
			case '\\': // "\ No newline at end of file"
			default:
				inHunk = false
			}
			if inHunk {
				if err == io.EOF {
					break
				}
				continue
			}
			oldRem, newRem = 0, 0
		}

		switch {
		case hasPrefix(text, "diff --git "):
			cur = ""
		case hasPrefix(text, "+++ "):
			p, perr := parseNewPath(string(text[4:]))
			if perr != nil {
				return nil, fmt.Errorf("newcode: line %d: %w", lineNo, perr)
			}
			cur = p
		case hasPrefix(text, "@@"):
			o, n, start, herr := parseHunkHeader(string(text))
			if herr != nil {
				return nil, fmt.Errorf("newcode: line %d: %w", lineNo, herr)
			}
			oldRem, newRem, newLine = o, n, start
		}
		if err == io.EOF {
			break
		}
	}
	return set, nil
}

func hasPrefix(b []byte, p string) bool {
	return len(b) >= len(p) && string(b[:len(p)]) == p
}

// parseNewPath extracts the repo-relative new path from the text after "+++ ".
// It returns "" for /dev/null.
func parseNewPath(s string) (string, error) {
	var p string
	if strings.HasPrefix(s, `"`) {
		u, err := unquoteC(s)
		if err != nil {
			return "", err
		}
		p = u
	} else {
		// git appends a tab to paths containing spaces.
		p = strings.TrimSuffix(s, "\t")
	}
	if p == "/dev/null" {
		return "", nil
	}
	p = strings.TrimPrefix(p, "b/")
	if err := checkPath(p); err != nil {
		return "", err
	}
	return p, nil
}

// checkPath rejects paths that are empty, absolute, contain NUL or have a ".."
// segment.
func checkPath(p string) error {
	if p == "" {
		return errors.New("empty path")
	}
	if strings.ContainsRune(p, 0) {
		return fmt.Errorf("path %q contains NUL", p)
	}
	if strings.HasPrefix(p, "/") || (runtime.GOOS == "windows" && strings.HasPrefix(p, `\`)) {
		return fmt.Errorf("absolute path %q", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("path %q contains a .. segment", p)
		}
	}
	return nil
}

// unquoteC decodes a git C-style quoted path (including the quotes). A single
// trailing tab after the closing quote is tolerated.
func unquoteC(s string) (string, error) {
	s = strings.TrimSuffix(s, "\t")
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", fmt.Errorf("malformed quoted path %s", s)
	}
	in := s[1 : len(s)-1]
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); i++ {
		c := in[i]
		if c == '"' {
			return "", fmt.Errorf("unescaped quote in path %s", s)
		}
		if c != '\\' {
			out = append(out, c)
			continue
		}
		i++
		if i >= len(in) {
			return "", fmt.Errorf("dangling escape in path %s", s)
		}
		switch e := in[i]; e {
		case 'a':
			out = append(out, 7)
		case 'b':
			out = append(out, 8)
		case 'f':
			out = append(out, 12)
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'v':
			out = append(out, 11)
		case '\\', '"':
			out = append(out, e)
		case '0', '1', '2', '3':
			if i+2 >= len(in) {
				return "", fmt.Errorf("short octal escape in path %s", s)
			}
			v := 0
			for k := 0; k < 3; k++ {
				d := in[i+k]
				if d < '0' || d > '7' {
					return "", fmt.Errorf("bad octal escape in path %s", s)
				}
				v = v*8 + int(d-'0')
			}
			out = append(out, byte(v))
			i += 2
		default:
			return "", fmt.Errorf("unknown escape \\%c in path %s", e, s)
		}
	}
	return string(out), nil
}

// parseHunkHeader parses "@@ -a[,b] +c[,d] @@ text".
func parseHunkHeader(s string) (oldN, newN, newStart int, err error) {
	f := strings.SplitN(s, " ", 5)
	if len(f) < 4 || f[0] != "@@" || f[3] != "@@" {
		return 0, 0, 0, fmt.Errorf("malformed hunk header %q", trunc(s))
	}
	_, oldN, err = parseRange(f[1], '-')
	if err != nil {
		return 0, 0, 0, fmt.Errorf("malformed hunk header %q: %w", trunc(s), err)
	}
	newStart, newN, err = parseRange(f[2], '+')
	if err != nil {
		return 0, 0, 0, fmt.Errorf("malformed hunk header %q: %w", trunc(s), err)
	}
	if newN > 0 && newStart < 1 {
		return 0, 0, 0, fmt.Errorf("malformed hunk header %q: line number 0", trunc(s))
	}
	return oldN, newN, newStart, nil
}

func parseRange(tok string, sign byte) (start, count int, err error) {
	if tok == "" || tok[0] != sign {
		return 0, 0, fmt.Errorf("missing %q range", string(sign))
	}
	a, b, hasCount := strings.Cut(tok[1:], ",")
	start, err = parseNum(a)
	if err != nil {
		return 0, 0, err
	}
	count = 1
	if hasCount {
		count, err = parseNum(b)
		if err != nil {
			return 0, 0, err
		}
	}
	return start, count, nil
}

func parseNum(s string) (int, error) {
	if s == "" {
		return 0, errors.New("empty number")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("bad number %q", trunc(s))
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n > maxCount {
		return 0, fmt.Errorf("number %q out of range", trunc(s))
	}
	return n, nil
}

func trunc(s string) string {
	if len(s) > 100 {
		return s[:100] + "..."
	}
	return s
}
