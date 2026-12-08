package coverage

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"gatelo/internal/scanner/model"
)

// parseLCOV reads an LCOV tracefile. TN, FN*, LF/LH/BRF/BRH and unknown
// records are ignored. A file that appears in several records is merged.
func parseLCOV(r io.Reader, b *builder) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	var (
		p   string
		rec *model.FileCoverage
		n   int
	)
	flush := func() {
		if rec != nil {
			Merge(b.cov, model.Coverage{p: rec})
			rec = nil
		}
	}
	for sc.Scan() {
		n++
		line := sc.Text()
		if n == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		line = strings.TrimRight(line, " \t\r")
		switch {
		case strings.HasPrefix(line, "SF:"):
			flush()
			if rp, ok := b.resolve(line[3:]); ok {
				p, rec = rp, newFile(rp)
			}
		case line == "end_of_record":
			flush()
		case strings.HasPrefix(line, "DA:"):
			ln, hits, err := parseDA(line[3:])
			if err != nil {
				return fmt.Errorf("lcov: line %d: %w", n, err)
			}
			if rec != nil && validLine(ln) {
				rec.Lines[ln] = satAdd(rec.Lines[ln], hits)
			}
		case strings.HasPrefix(line, "BRDA:"):
			ln, taken, err := parseBRDA(line[5:])
			if err != nil {
				return fmt.Errorf("lcov: line %d: %w", n, err)
			}
			if rec != nil && validLine(ln) {
				if rec.Branches == nil {
					rec.Branches = map[int]model.BranchCount{}
				}
				bc := rec.Branches[ln]
				bc.Total++
				if taken {
					bc.Covered++
				}
				rec.Branches[ln] = bc
			}
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return fmt.Errorf("lcov: line %d: line too long", n+1)
		}
		if errors.Is(err, errTooLarge) {
			return nil // reported by Parse
		}
		return fmt.Errorf("lcov: %w", err)
	}
	flush()
	return nil
}

func parseDA(s string) (line, hits int, err error) {
	f := strings.Split(s, ",")
	if len(f) < 2 {
		return 0, 0, errors.New("DA record needs <line>,<hits>")
	}
	if line, err = parseLineNo(strings.TrimSpace(f[0])); err != nil {
		return 0, 0, err
	}
	if hits, err = parseCount(strings.TrimSpace(f[1])); err != nil {
		return 0, 0, fmt.Errorf("DA hit count: %w", err)
	}
	return line, hits, nil
}

func parseBRDA(s string) (line int, taken bool, err error) {
	f := strings.Split(s, ",")
	if len(f) < 4 {
		return 0, false, errors.New("BRDA record needs <line>,<block>,<branch>,<taken>")
	}
	if line, err = parseLineNo(strings.TrimSpace(f[0])); err != nil {
		return 0, false, err
	}
	t := strings.TrimSpace(f[3])
	if t == "-" {
		return line, false, nil
	}
	c, err := parseCount(t)
	if err != nil {
		return 0, false, fmt.Errorf("BRDA taken count: %w", err)
	}
	return line, c > 0, nil
}
