// Package coverage imports test coverage reports (LCOV, Cobertura XML,
// OpenCover XML and Go cover profiles) into model.Coverage. Every key of the
// result is a clean repo-relative path with "/" separators; names that cannot
// be mapped inside the repository root are reported in Report.Skipped and are
// never imported.
package coverage

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"

	"gatelo/internal/scanner/model"
)

// Format names a coverage report format.
type Format string

// The supported formats.
const (
	FormatLCOV      Format = "lcov"
	FormatCobertura Format = "cobertura"
	FormatOpenCover Format = "opencover"
	FormatGoCover   Format = "gocover"
)

const (
	defaultMaxBytes = 256 << 20
	maxLineNumber   = 10_000_000
	// maxSpan bounds how many lines one block or sequence point may cover. A
	// larger span is treated as malformed input so a tiny hostile report
	// cannot make the importer allocate millions of map entries.
	maxSpan = 50_000
	// maxTotalSpan bounds the sum of the spans of all blocks and sequence
	// points in one report. maxSpan alone does not stop a report with many
	// wide blocks from costing far more work and memory than its size.
	maxTotalSpan = 20_000_000
	// maxHits is the saturation value for hit counts, so sums never overflow.
	maxHits = math.MaxInt32
	// sniffBytes is how much of a report Detect and ParseFile look at.
	sniffBytes = 4096
)

// Options configures a parse.
type Options struct {
	// Root is the absolute repository root. Required.
	Root string
	// GoModule is the Go module path, used to map Go cover profile names to
	// repository paths. When empty, profile names are used as paths as they are.
	GoModule string
	// GoModDir is the repo-relative directory holding go.mod ("" = root).
	GoModDir string
	// MaxBytes is the per-report size limit; 0 means 256 MiB.
	MaxBytes int64
}

// Report is the result of importing one report.
type Report struct {
	Coverage model.Coverage
	// Skipped lists the file names in the report that could not be mapped into
	// the repository, sorted and deduplicated.
	Skipped []string
}

// Detect sniffs the format from the first bytes of a report (at most 4 KiB are
// looked at).
func Detect(head []byte) (Format, bool) {
	if len(head) > sniffBytes {
		head = head[:sniffBytes]
	}
	head = bytes.TrimPrefix(head, []byte("\xef\xbb\xbf"))
	if bytes.HasPrefix(head, []byte("mode: ")) {
		return FormatGoCover, true
	}
	trimmed := bytes.TrimLeft(head, " \t\r\n")
	if bytes.HasPrefix(trimmed, []byte("<")) {
		return detectXML(trimmed)
	}
	for _, line := range bytes.Split(head, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("TN:")) || bytes.HasPrefix(line, []byte("SF:")) {
			return FormatLCOV, true
		}
	}
	return "", false
}

// detectXML skips the declaration, comments and DOCTYPE in front of the root
// element and names the format from the root element.
func detectXML(b []byte) (Format, bool) {
	for {
		b = bytes.TrimLeft(b, " \t\r\n")
		switch {
		case bytes.HasPrefix(b, []byte("<?")):
			i := bytes.Index(b, []byte("?>"))
			if i < 0 {
				return "", false
			}
			b = b[i+2:]
		case bytes.HasPrefix(b, []byte("<!--")):
			i := bytes.Index(b[4:], []byte("-->"))
			if i < 0 {
				return "", false
			}
			b = b[4+i+3:]
		case bytes.HasPrefix(b, []byte("<!DOCTYPE")):
			depth := 0
			end := -1
			for i, c := range b {
				if c == '[' {
					depth++
				} else if c == ']' {
					depth--
				} else if c == '>' && depth <= 0 {
					end = i
					break
				}
			}
			if end < 0 {
				return "", false
			}
			b = b[end+1:]
		case bytes.HasPrefix(b, []byte("<CoverageSession")) && endsName(b[len("<CoverageSession"):]):
			return FormatOpenCover, true
		case bytes.HasPrefix(b, []byte("<coverage")) && endsName(b[len("<coverage"):]):
			return FormatCobertura, true
		default:
			return "", false
		}
	}
}

func endsName(rest []byte) bool {
	if len(rest) == 0 {
		return true
	}
	switch rest[0] {
	case ' ', '\t', '\r', '\n', '>', '/':
		return true
	}
	return false
}

// ParseFile reads the report at path, detects its format and parses it.
func ParseFile(path string, opt Options) (*Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("coverage: %w", err)
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 64*1024)
	head, err := br.Peek(sniffBytes)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		return nil, fmt.Errorf("coverage: reading %s: %w", path, err)
	}
	format, ok := Detect(head)
	if !ok {
		return nil, fmt.Errorf("coverage: cannot detect the format of %s", path)
	}
	return Parse(br, format, opt)
}

// Parse reads one report of the given format.
func Parse(r io.Reader, f Format, opt Options) (*Report, error) {
	if opt.Root == "" {
		return nil, errors.New("coverage: Options.Root is required")
	}
	limit := opt.MaxBytes
	if limit <= 0 {
		limit = defaultMaxBytes
	}
	lim := &limiter{r: r, max: limit}
	b := &builder{root: opt.Root, cov: model.Coverage{}, skipped: map[string]struct{}{}}
	var err error
	switch f {
	case FormatLCOV:
		err = parseLCOV(lim, b)
	case FormatGoCover:
		err = parseGoCover(lim, b, opt)
	case FormatCobertura:
		err = parseCobertura(lim, b)
	case FormatOpenCover:
		err = parseOpenCover(lim, b)
	default:
		return nil, fmt.Errorf("coverage: unknown format %q", string(f))
	}
	if lim.exceeded {
		return nil, fmt.Errorf("%s: report is larger than %d bytes", f, limit)
	}
	if err != nil {
		return nil, err
	}
	skipped := make([]string, 0, len(b.skipped))
	for s := range b.skipped {
		skipped = append(skipped, s)
	}
	sort.Strings(skipped)
	return &Report{Coverage: b.cov, Skipped: skipped}, nil
}

var errTooLarge = errors.New("report too large")

// limiter fails reads once more than max bytes have been delivered.
type limiter struct {
	r        io.Reader
	max, n   int64
	exceeded bool
}

func (l *limiter) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.n += int64(n)
	if l.n > l.max {
		l.exceeded = true
		return 0, errTooLarge
	}
	return n, err
}

// builder accumulates a report's coverage and the names it had to skip.
type builder struct {
	root    string
	cov     model.Coverage
	skipped map[string]struct{}
	span    int // lines charged by spend so far
}

// spend charges the lines sl..el against the report's total span budget. It
// must be called before the lines are expanded into map entries.
func (b *builder) spend(sl, el int) error {
	if el >= sl {
		b.span += el - sl + 1
	}
	if b.span > maxTotalSpan {
		return fmt.Errorf("blocks span more than %d lines in total", maxTotalSpan)
	}
	return nil
}

// resolve maps a report file name to a repo-relative path. A name that cannot
// be mapped is recorded as skipped.
func (b *builder) resolve(name string) (string, bool) {
	p, ok := normalizePath(b.root, name)
	if !ok {
		b.skipped[name] = struct{}{}
	}
	return p, ok
}

func hasDrive(s string) bool {
	return len(s) >= 2 && s[1] == ':' && (s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z')
}

// normalizePath turns name into a clean repo-relative path with "/"
// separators. Absolute names (POSIX or Windows drive forms) must lie inside
// root. Names that end up empty, outside root or starting with ".." are
// rejected. The check is lexical; the file system is not consulted.
func normalizePath(root, name string) (string, bool) {
	if name == "" || strings.ContainsRune(name, 0) {
		return "", false
	}
	n := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(n, "/") || hasDrive(n) {
		r := path.Clean(strings.ReplaceAll(root, "\\", "/"))
		if hasDrive(r) {
			r = strings.ToUpper(r[:1]) + r[1:]
		}
		if hasDrive(n) {
			n = strings.ToUpper(n[:1]) + n[1:]
		}
		n = path.Clean(n)
		prefix := strings.TrimRight(r, "/") + "/"
		if !strings.HasPrefix(n, prefix) {
			return "", false
		}
		n = n[len(prefix):]
	}
	n = path.Clean(n)
	if n == "." || n == ".." || strings.HasPrefix(n, "../") || strings.HasPrefix(n, "/") {
		return "", false
	}
	return n, true
}

func validLine(n int) bool { return n >= 1 && n <= maxLineNumber }

func newFile(p string) *model.FileCoverage {
	return &model.FileCoverage{Path: p, Lines: map[int]int{}}
}

func satAdd(a, b int) int {
	s := a + b
	if s > maxHits || s < 0 {
		return maxHits
	}
	return s
}

// parseCount parses a non-negative decimal integer, saturating at maxHits.
func parseCount(s string) (int, error) {
	if s == "" {
		return 0, errors.New("empty number")
	}
	v := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid number %q", s)
		}
		v = satAdd(v*10, int(c-'0'))
	}
	return v, nil
}

// parseLineNo parses a signed line number. Values that overflow saturate and
// fall outside the valid range, so the caller ignores them.
func parseLineNo(s string) (int, error) {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0, fmt.Errorf("invalid line number %q", s)
	}
	if v > math.MaxInt32 {
		v = math.MaxInt32
	}
	if v < math.MinInt32 {
		v = math.MinInt32
	}
	return int(v), nil
}

// setBranchMax records the branches of a line, keeping the larger counts.
func setBranchMax(fc *model.FileCoverage, line, total, covered int) {
	if fc.Branches == nil {
		fc.Branches = map[int]model.BranchCount{}
	}
	fc.Branches[line] = mergeBranch(fc.Branches[line], model.BranchCount{Total: total, Covered: covered})
}

func mergeBranch(a, b model.BranchCount) model.BranchCount {
	t := max(a.Total, b.Total)
	c := min(max(a.Covered, b.Covered), t)
	return model.BranchCount{Total: t, Covered: c}
}

// Merge adds src into dst. Line hits are summed. For branches the larger Total
// is kept, and the larger Covered, capped at Total. Files of src that dst does
// not have are copied.
func Merge(dst model.Coverage, src model.Coverage) {
	for p, sf := range src {
		if sf == nil {
			continue
		}
		df := dst[p]
		if df == nil {
			df = newFile(sf.Path)
			if df.Path == "" {
				df.Path = p
			}
			dst[p] = df
		}
		if df.Lines == nil {
			df.Lines = map[int]int{}
		}
		for l, h := range sf.Lines {
			df.Lines[l] = satAdd(df.Lines[l], h)
		}
		for l, bc := range sf.Branches {
			if df.Branches == nil {
				df.Branches = map[int]model.BranchCount{}
			}
			df.Branches[l] = mergeBranch(df.Branches[l], bc)
		}
	}
}

// Totals are line and branch totals.
type Totals struct {
	Lines, CoveredLines, Branches, CoveredBranches int
}

// Sum totals the coverage. A nil only counts every line; otherwise only the
// lines in the set count.
func Sum(c model.Coverage, only model.LineSet) Totals {
	var t Totals
	for p, fc := range c {
		if fc == nil {
			continue
		}
		for l, h := range fc.Lines {
			if only != nil && !only.Has(p, l) {
				continue
			}
			t.Lines++
			if h > 0 {
				t.CoveredLines++
			}
		}
		for l, bc := range fc.Branches {
			if only != nil && !only.Has(p, l) {
				continue
			}
			t.Branches += bc.Total
			t.CoveredBranches += bc.Covered
		}
	}
	return t
}
