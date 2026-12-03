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
//
// The parser is strict: a hunk must consume exactly its declared old and new
// line counts, and what follows it must be another hunk, another file record or
// the end of input. Outside hunks only the lines git emits in a file record are
// accepted. While counts remain open, a line is hunk content even if its text
// looks like a header.
func ParseDiff(r io.Reader) (model.LineSet, error) {
	set, _, err := parsePatch(r)
	return set, err
}

// parsePatch is ParseDiff that also returns every file record it saw, including
// records without a hunk. checkRecords decides whether they are complete.
func parsePatch(r io.Reader) (model.LineSet, []*patchRecord, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	p := &diffParser{set: model.LineSet{}}
	for {
		raw, err := br.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return nil, nil, fmt.Errorf("newcode: reading diff: %w", err)
		}
		if len(raw) == 0 {
			break
		}
		text := raw
		if text[len(text)-1] == '\n' {
			text = text[:len(text)-1]
		}
		if err := p.line(text); err != nil {
			return nil, nil, err
		}
		if err == io.EOF {
			break
		}
	}
	if err := p.hunkEnd(); err != nil {
		return nil, nil, err
	}
	return p.set, p.records, nil
}

// patchRecord holds what the patch said about one file. String fields are the
// text after the line's keyword; "" means the line was not seen (git never
// emits these keywords without a value).
type patchRecord struct {
	line                 int    // line number of the record's first line
	header               string // text after "diff --git "; "" if the record lacks that line
	oldMode, newMode     string
	newFile, deletedFile string // mode of "new file mode" / "deleted file mode"
	similarity           string
	renameFrom, renameTo string
	copyFrom, copyTo     string
	index                string
	minus, plus          string // text after "--- " / "+++ "
	hunks                int
	added, removed       int // body lines of all hunks
	binary               bool
}

// parserState is the position of the parser within a file record.
type parserState int

const (
	inHeader   parserState = iota // start of input, or among a record's header lines
	afterMinus                    // after "---"
	afterPlus                     // after "+++"
	inHunk                        // inside or directly after a hunk
	inBinary                      // inside "GIT binary patch" data
)

const noNewline = `\ No newline at end of file`

// diffParser holds the state of parsePatch between lines.
type diffParser struct {
	set     model.LineSet
	records []*patchRecord
	rec     *patchRecord // current record; nil before the first
	state   parserState
	lineNo  int
	cur     string // new path of the current file ("" = deleted or none)
	oldRem  int    // old-side body lines still expected in the current hunk
	newRem  int    // new-side body lines still expected in the current hunk
	newLine int    // next new-side line number
	body    bool   // the previous line was a hunk body line
	changed bool   // the current hunk has an added or removed line
}

func (p *diffParser) errf(format string, args ...any) error {
	return fmt.Errorf("newcode: line %d: %s", p.lineNo, fmt.Sprintf(format, args...))
}

// hunkEnd reports an error if the current hunk has not consumed its declared
// counts. It is called at end of input.
func (p *diffParser) hunkEnd() error {
	if p.oldRem != 0 || p.newRem != 0 {
		return fmt.Errorf("newcode: hunk ended early: %d old and %d new line(s) missing", p.oldRem, p.newRem)
	}
	return nil
}

func (p *diffParser) newRecord(header string) {
	p.rec = &patchRecord{line: p.lineNo, header: header}
	p.records = append(p.records, p.rec)
	p.state, p.cur = inHeader, ""
}

// record returns the current record, starting one without a "diff --git" line
// if there is none; checkRecords rejects such a record.
func (p *diffParser) record() *patchRecord {
	if p.rec == nil {
		p.newRecord("")
	}
	return p.rec
}

func (p *diffParser) line(text []byte) error {
	p.lineNo++
	if len(text) > 0 && text[0] == '\\' {
		if !p.body || string(text) != noNewline {
			return p.errf("unexpected %q line", trunc(string(text)))
		}
		p.body = false
		return nil
	}
	if p.oldRem > 0 || p.newRem > 0 {
		return p.bodyLine(text)
	}
	p.body = false
	if hasPrefix(text, "diff --git ") {
		p.newRecord(string(text[len("diff --git "):]))
		return nil
	}
	switch p.state {
	case inBinary:
		return nil // checkRecords rejects binary records
	case inHeader:
		return p.headerLine(text)
	case afterMinus:
		if hasPrefix(text, "+++ ") {
			return p.plusLine(text)
		}
	case afterPlus, inHunk:
		if hasPrefix(text, "@@") {
			return p.hunkHeader(text)
		}
	}
	return p.errf("unexpected line %q", trunc(string(text)))
}

// headerLine consumes a line among the header lines of a record.
func (p *diffParser) headerLine(text []byte) error {
	switch {
	case hasPrefix(text, "+++ "):
		return p.plusLine(text)
	case hasPrefix(text, "--- "):
		p.record().minus = string(text[4:])
		p.state = afterMinus
		return nil
	case hasPrefix(text, "@@"):
		return p.errf("hunk without a new-side file header")
	case hasPrefix(text, "Binary files "):
		p.record().binary = true
		return nil
	case string(text) == "GIT binary patch":
		p.record().binary = true
		p.state = inBinary
		return nil
	}
	r := p.record()
	for _, f := range []struct {
		keyword string
		field   *string
	}{
		{"old mode ", &r.oldMode},
		{"new mode ", &r.newMode},
		{"new file mode ", &r.newFile},
		{"deleted file mode ", &r.deletedFile},
		{"similarity index ", &r.similarity},
		{"rename from ", &r.renameFrom},
		{"rename to ", &r.renameTo},
		{"copy from ", &r.copyFrom},
		{"copy to ", &r.copyTo},
		{"index ", &r.index},
	} {
		if hasPrefix(text, f.keyword) {
			if *f.field != "" || len(text) == len(f.keyword) {
				return p.errf("repeated or empty %q line", strings.TrimSpace(f.keyword))
			}
			*f.field = string(text[len(f.keyword):])
			return nil
		}
	}
	return p.errf("unexpected line %q", trunc(string(text)))
}

func (p *diffParser) plusLine(text []byte) error {
	path, err := parseNewPath(string(text[4:]))
	if err != nil {
		return p.errf("%v", err)
	}
	p.record().plus = string(text[4:])
	p.cur, p.state = path, afterPlus
	return nil
}

func (p *diffParser) hunkHeader(text []byte) error {
	o, n, start, err := parseHunkHeader(string(text))
	if err != nil {
		return p.errf("%v", err)
	}
	if n > 0 && p.cur == "" {
		return p.errf("hunk adds lines to a file with no new-side path")
	}
	if o == 0 && n == 0 {
		return p.errf("hunk of %q with no old and no new line", p.fileName())
	}
	p.rec.hunks++
	p.state, p.changed = inHunk, false
	p.oldRem, p.newRem, p.newLine = o, n, start
	return nil
}

// fileName names the current file in errors: its new path, or for a deletion
// the text of its "---" line.
func (p *diffParser) fileName() string {
	if p.cur != "" || p.rec == nil {
		return trunc(p.cur)
	}
	return trunc(strings.TrimPrefix(p.rec.minus, "a/"))
}

// bodyLine consumes one line of a hunk whose counts are not yet consumed.
func (p *diffParser) bodyLine(text []byte) error {
	c := byte(' ') // an empty line is a context line stripped of its space
	if len(text) > 0 {
		c = text[0]
	}
	switch c {
	case '+':
		if p.newRem == 0 {
			return p.errf("unexpected added line inside hunk")
		}
		if p.cur != "" {
			p.set.Add(p.cur, p.newLine)
		}
		p.newLine++
		p.newRem--
		p.rec.added++
		p.changed = true
	case '-':
		if p.oldRem == 0 {
			return p.errf("unexpected removed line inside hunk")
		}
		p.oldRem--
		p.rec.removed++
		p.changed = true
	case ' ':
		if p.oldRem == 0 || p.newRem == 0 {
			return p.errf("unexpected context line inside hunk")
		}
		p.oldRem--
		p.newRem--
		p.newLine++
	default:
		// A header or other line arrived while the counts were still open:
		// the hunk ended early, or the line is not valid hunk content.
		return p.errf("hunk ended early or has an unexpected line: %d old and %d new line(s) missing", p.oldRem, p.newRem)
	}
	p.body = true
	if p.oldRem == 0 && p.newRem == 0 && !p.changed {
		return p.errf("hunk of %q with no added and no removed line", p.fileName())
	}
	return nil
}

// recordKind is the kind of change a file record or a name-status entry names.
type recordKind byte

const (
	kindAdd    recordKind = 'A'
	kindDelete recordKind = 'D'
	kindModify recordKind = 'M'
	kindRename recordKind = 'R'
	kindCopy   recordKind = 'C'
)

// fileChange identifies one file record. oldPath equals newPath except for
// renames and copies.
type fileChange struct {
	kind             recordKind
	oldPath, newPath string
}

// Object IDs of the empty blob.
const (
	emptyBlobSHA1   = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
	emptyBlobSHA256 = "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813"
)

func isEmptyBlob(abbrev string) bool {
	return abbrev != "" && (strings.HasPrefix(emptyBlobSHA1, abbrev) || strings.HasPrefix(emptyBlobSHA256, abbrev))
}

func isZeroID(abbrev string) bool {
	return abbrev != "" && strings.Trim(abbrev, "0") == ""
}

// change checks that a record is complete and consistent, as git writes it,
// and returns what it describes. A record may lack hunks only for a mode
// change, a rename or copy without content change, or the addition or deletion
// of an empty file.
func (r *patchRecord) change() (fileChange, error) {
	var none fileChange
	if r.header == "" {
		return none, errors.New(`no "diff --git" line`)
	}
	if r.binary {
		return none, errors.New("binary record, which has no line information")
	}
	c := fileChange{kind: kindModify}
	kinds := 0
	if r.newFile != "" {
		c.kind = kindAdd
		kinds++
	}
	if r.deletedFile != "" {
		c.kind = kindDelete
		kinds++
	}
	if r.renameFrom != "" || r.renameTo != "" {
		c.kind = kindRename
		kinds++
	}
	if r.copyFrom != "" || r.copyTo != "" {
		c.kind = kindCopy
		kinds++
	}
	if kinds > 1 {
		return none, errors.New("conflicting header lines")
	}
	if (r.oldMode == "") != (r.newMode == "") || (r.oldMode != "" && (c.kind == kindAdd || c.kind == kindDelete)) {
		return none, errors.New("incomplete or conflicting mode lines")
	}

	moved := c.kind == kindRename || c.kind == kindCopy
	if moved {
		from, to := r.renameFrom, r.renameTo
		if c.kind == kindCopy {
			from, to = r.copyFrom, r.copyTo
		}
		var err error
		if c.oldPath, err = headerPath(from); err != nil {
			return none, err
		}
		if c.newPath, err = headerPath(to); err != nil {
			return none, err
		}
		if r.similarity == "" {
			return none, errors.New("rename or copy without a similarity line")
		}
	} else {
		if r.similarity != "" {
			return none, errors.New("similarity line without rename or copy")
		}
		p, err := symmetricPath(r.header)
		if err != nil {
			return none, err
		}
		c.oldPath, c.newPath = p, p
	}
	if !headerNames(r.header, c.oldPath, c.newPath) {
		return none, errors.New(`"diff --git" line does not match the record's paths`)
	}

	var oldID, newID string
	if r.index != "" {
		ids, _, _ := strings.Cut(r.index, " ")
		var ok bool
		oldID, newID, ok = strings.Cut(ids, "..")
		if !ok || oldID == "" || newID == "" {
			return none, errors.New("malformed index line")
		}
	}

	if r.minus != "" || r.plus != "" {
		if r.minus == "" || r.plus == "" || r.hunks == 0 || r.index == "" {
			return none, errors.New("incomplete content change")
		}
		if err := fileHeader(r.minus, "a/", c.oldPath, c.kind == kindAdd); err != nil {
			return none, err
		}
		if err := fileHeader(r.plus, "b/", c.newPath, c.kind == kindDelete); err != nil {
			return none, err
		}
		return c, nil
	}

	var explained bool
	switch c.kind {
	case kindAdd:
		explained = isZeroID(oldID) && isEmptyBlob(newID)
	case kindDelete:
		explained = isEmptyBlob(oldID) && isZeroID(newID)
	case kindModify:
		explained = r.index == "" && r.oldMode != ""
	case kindRename, kindCopy:
		explained = r.index == "" && r.similarity == "100%"
	}
	if !explained {
		return none, errors.New("record without a hunk where its content changed")
	}
	return c, nil
}

// fileHeader checks the text of a "---" or "+++" line.
func fileHeader(text, prefix, path string, null bool) error {
	if null {
		if text != "/dev/null" {
			return fmt.Errorf("file header %q, want /dev/null", trunc(text))
		}
		return nil
	}
	got, err := headerPath(strings.TrimSuffix(text, "\t"))
	if err != nil {
		return err
	}
	if got != prefix+path {
		return fmt.Errorf("file header %q does not name %q", trunc(text), path)
	}
	return nil
}

// headerPath decodes a path as written on a header line, quoted or not.
func headerPath(s string) (string, error) {
	if strings.HasPrefix(s, `"`) {
		u, err := unquoteC(s)
		if err != nil {
			return "", err
		}
		s = u
	}
	if err := checkPath(s); err != nil {
		return "", err
	}
	return s, nil
}

// cutName removes the name want, quoted or not, from the start of s.
func cutName(s, want string) (string, bool) {
	if !strings.HasPrefix(s, `"`) {
		return strings.CutPrefix(s, want)
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			u, err := unquoteC(s[:i+1])
			return s[i+1:], err == nil && u == want
		}
	}
	return s, false
}

// headerNames reports whether the text of a "diff --git" line names exactly
// a/oldPath and b/newPath.
func headerNames(header, oldPath, newPath string) bool {
	rest, ok := cutName(header, "a/"+oldPath)
	if !ok {
		return false
	}
	rest, ok = strings.CutPrefix(rest, " ")
	if !ok {
		return false
	}
	rest, ok = cutName(rest, "b/"+newPath)
	return ok && rest == ""
}

// symmetricPath extracts P from a "diff --git" line naming a/P and b/P. Only
// such a line can be split without other information, because unquoted names
// may contain spaces.
func symmetricPath(header string) (string, error) {
	var p string
	if strings.HasPrefix(header, `"`) {
		for i := 1; i < len(header); i++ {
			if header[i] == '\\' {
				i++
			} else if header[i] == '"' {
				u, err := unquoteC(header[:i+1])
				if err != nil {
					return "", err
				}
				p = strings.TrimPrefix(u, "a/")
				break
			}
		}
	} else if n := len(header) - len("a/ b/"); n > 0 && n%2 == 0 {
		p = header[2 : 2+n/2]
	}
	if err := checkPath(p); err != nil || !headerNames(header, p, p) {
		return "", fmt.Errorf(`cannot read one path from "diff --git %s"`, trunc(header))
	}
	return p, nil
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
	p, ok := strings.CutPrefix(p, "b/")
	if !ok {
		return "", fmt.Errorf("new-side path %q lacks the b/ prefix", trunc(p))
	}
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
