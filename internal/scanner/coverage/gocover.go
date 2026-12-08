package coverage

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// parseGoCover reads one or more concatenated Go cover profiles.
//
// Every line from a block's start line to its end line is coverable and gets
// the maximum count of the blocks that touch it. A line is therefore covered
// if any block on it is covered. This over-counts lines shared by a covered
// and an uncovered block (for example "if x { a() } else { b() }" on one
// line). Repeated profiles for the same block also take the maximum.
func parseGoCover(r io.Reader, b *builder, opt Options) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	n := 0
	sawMode := false
	for sc.Scan() {
		n++
		line := sc.Text()
		if n == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		line = strings.TrimRight(line, " \t\r")
		if line == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "mode:"); ok {
			switch strings.TrimSpace(rest) {
			case "set", "count", "atomic":
			default:
				return fmt.Errorf("gocover: line %d: unknown mode %q", n, strings.TrimSpace(rest))
			}
			sawMode = true
			continue
		}
		if !sawMode {
			return fmt.Errorf("gocover: line %d: expected a \"mode:\" line first", n)
		}
		name, sl, el, count, err := parseGoBlock(line)
		if err != nil {
			return fmt.Errorf("gocover: line %d: %w", n, err)
		}
		if err := b.spend(sl, el); err != nil {
			return fmt.Errorf("gocover: line %d: %w", n, err)
		}
		repoPath, ok := mapGoName(b, opt, name)
		if !ok {
			continue
		}
		fc := b.cov[repoPath]
		if fc == nil {
			fc = newFile(repoPath)
			b.cov[repoPath] = fc
		}
		for l := max(sl, 1); l <= min(el, maxLineNumber); l++ {
			if cur, seen := fc.Lines[l]; !seen || count > cur {
				fc.Lines[l] = count
			}
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return fmt.Errorf("gocover: line %d: line too long", n+1)
		}
		if errors.Is(err, errTooLarge) {
			return nil
		}
		return fmt.Errorf("gocover: %w", err)
	}
	if !sawMode {
		return errors.New("gocover: no \"mode:\" line")
	}
	return nil
}

func mapGoName(b *builder, opt Options, name string) (string, bool) {
	n := strings.ReplaceAll(name, "\\", "/")
	if opt.GoModule != "" {
		rest, ok := strings.CutPrefix(n, opt.GoModule+"/")
		if !ok {
			b.skipped[name] = struct{}{}
			return "", false
		}
		// A file below the module must stay below the module directory.
		rest = path.Clean(rest)
		if rest == ".." || strings.HasPrefix(rest, "../") {
			b.skipped[name] = struct{}{}
			return "", false
		}
		n = path.Join(strings.ReplaceAll(opt.GoModDir, "\\", "/"), rest)
	}
	p, ok := normalizePath(b.root, n)
	if !ok {
		b.skipped[name] = struct{}{}
	}
	return p, ok
}

// parseGoBlock parses "name.go:sl.sc,el.ec numStmts count".
func parseGoBlock(line string) (name string, sl, el, count int, err error) {
	i := strings.LastIndex(line, ":")
	if i <= 0 {
		return "", 0, 0, 0, errors.New("expected name:start.col,end.col stmts count")
	}
	name = line[:i]
	f := strings.Fields(line[i+1:])
	if len(f) != 3 {
		return "", 0, 0, 0, errors.New("expected name:start.col,end.col stmts count")
	}
	from, to, ok := strings.Cut(f[0], ",")
	if !ok {
		return "", 0, 0, 0, fmt.Errorf("invalid range %q", f[0])
	}
	if sl, err = goPos(from); err != nil {
		return "", 0, 0, 0, err
	}
	if el, err = goPos(to); err != nil {
		return "", 0, 0, 0, err
	}
	if el < sl {
		return "", 0, 0, 0, fmt.Errorf("block ends before it starts: %q", f[0])
	}
	if el-sl > maxSpan {
		return "", 0, 0, 0, fmt.Errorf("block spans more than %d lines", maxSpan)
	}
	if _, err = parseCount(f[1]); err != nil {
		return "", 0, 0, 0, fmt.Errorf("statement count: %w", err)
	}
	if count, err = parseCount(f[2]); err != nil {
		return "", 0, 0, 0, fmt.Errorf("hit count: %w", err)
	}
	return name, sl, el, count, nil
}

// goPos parses "line.col" and returns the line.
func goPos(s string) (int, error) {
	l, c, ok := strings.Cut(s, ".")
	if !ok {
		return 0, fmt.Errorf("invalid position %q", s)
	}
	if _, err := parseCount(c); err != nil {
		return 0, fmt.Errorf("invalid position %q", s)
	}
	v, err := parseLineNo(l)
	if err != nil {
		return 0, fmt.Errorf("invalid position %q", s)
	}
	return v, nil
}
