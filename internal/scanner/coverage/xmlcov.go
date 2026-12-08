package coverage

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"gatelo/internal/scanner/model"
)

// Entity safety: encoding/xml never expands DOCTYPE-declared entities. The
// DOCTYPE comes back as an opaque Directive token, Decoder.Entity is left nil,
// and any "&name;" reference to a custom entity is a syntax error. An entity
// expansion ("billion laughs") bomb therefore cannot grow memory; the input
// size is additionally bounded by Options.MaxBytes.

const maxXMLDepth = 512

func newDecoder(r io.Reader) *xml.Decoder {
	d := xml.NewDecoder(r)
	// Reports are ASCII/UTF-8 in practice; accept any declared charset and
	// read the bytes as they are rather than failing on "ISO-8859-1" etc.
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	return d
}

func attr(se xml.StartElement, name string) (string, bool) {
	for _, a := range se.Attr {
		if a.Name.Local == name {
			return a.Value, true
		}
	}
	return "", false
}

func xmlErr(format Format, d *xml.Decoder, err error) error {
	if errors.Is(err, errTooLarge) {
		return nil
	}
	line, _ := d.InputPos()
	return fmt.Errorf("%s: line %d: %w", format, line, err)
}

func xmlFail(format Format, d *xml.Decoder, msg string, args ...any) error {
	line, _ := d.InputPos()
	return fmt.Errorf("%s: line %d: %s", format, line, fmt.Sprintf(msg, args...))
}

func parseCobertura(r io.Reader, b *builder) error {
	const format = FormatCobertura
	d := newDecoder(r)
	var (
		stack   []string
		sources []string
		inSrc   bool
		srcText strings.Builder
		curOK   bool
		cur     *model.FileCoverage
		sawRoot bool
	)
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, errTooLarge) {
				return nil
			}
			return xmlErr(format, d, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) >= maxXMLDepth {
				return xmlFail(format, d, "elements nested deeper than %d", maxXMLDepth)
			}
			if len(stack) == 0 {
				if t.Name.Local != "coverage" {
					return xmlFail(format, d, "root element is <%s>, expected <coverage>", t.Name.Local)
				}
				sawRoot = true
			}
			stack = append(stack, t.Name.Local)
			switch t.Name.Local {
			case "source":
				inSrc = true
				srcText.Reset()
			case "class":
				cur, curOK = nil, false
				fn, _ := attr(t, "filename")
				if p, ok := resolveCoberturaFile(b, sources, fn); ok {
					cur, curOK = b.cov[p], true
					if cur == nil {
						cur = newFile(p)
						b.cov[p] = cur
					}
				}
			case "line":
				n := len(stack)
				if n < 3 || stack[n-2] != "lines" || stack[n-3] != "class" {
					break // lines nested in <methods> repeat the class lines
				}
				if err := coberturaLine(format, d, t, cur, curOK); err != nil {
					return err
				}
			}
		case xml.CharData:
			if inSrc {
				srcText.Write(t)
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			switch t.Name.Local {
			case "source":
				if s := strings.TrimSpace(srcText.String()); s != "" {
					sources = append(sources, s)
				}
				inSrc = false
			case "class":
				cur, curOK = nil, false
			}
		}
	}
	if !sawRoot {
		return xmlFail(format, d, "no <coverage> element")
	}
	return nil
}

func coberturaLine(format Format, d *xml.Decoder, t xml.StartElement, cur *model.FileCoverage, ok bool) error {
	num, _ := attr(t, "number")
	ln, err := parseLineNo(num)
	if err != nil {
		return xmlFail(format, d, "<line number>: %v", err)
	}
	hitsS, _ := attr(t, "hits")
	hits, err := parseCount(hitsS)
	if err != nil {
		return xmlFail(format, d, "<line hits>: %v", err)
	}
	var covered, total int
	hasBranch := false
	if br, _ := attr(t, "branch"); strings.EqualFold(br, "true") {
		if cc, has := attr(t, "condition-coverage"); has {
			if covered, total, err = parseConditionCoverage(cc); err != nil {
				return xmlFail(format, d, "<line condition-coverage>: %v", err)
			}
			hasBranch = true
		}
	}
	if !ok || !validLine(ln) {
		return nil
	}
	cur.Lines[ln] = satAdd(cur.Lines[ln], hits)
	if hasBranch {
		setBranchMax(cur, ln, total, covered)
	}
	return nil
}

// parseConditionCoverage parses "50% (1/2)".
func parseConditionCoverage(s string) (covered, total int, err error) {
	i, j := strings.Index(s, "("), strings.Index(s, ")")
	if i < 0 || j < i {
		return 0, 0, fmt.Errorf("invalid condition-coverage %q", s)
	}
	c, t, ok := strings.Cut(s[i+1:j], "/")
	if !ok {
		return 0, 0, fmt.Errorf("invalid condition-coverage %q", s)
	}
	if covered, err = parseCount(strings.TrimSpace(c)); err != nil {
		return 0, 0, fmt.Errorf("invalid condition-coverage %q", s)
	}
	if total, err = parseCount(strings.TrimSpace(t)); err != nil {
		return 0, 0, fmt.Errorf("invalid condition-coverage %q", s)
	}
	return min(covered, total), total, nil
}

// resolveCoberturaFile maps a class filename to a repo path. The filename is
// tried under each <source> in turn and the first existing file inside Root
// wins; otherwise the filename is taken relative to Root. Absolute filenames
// are mapped directly.
func resolveCoberturaFile(b *builder, sources []string, filename string) (string, bool) {
	fn := strings.ReplaceAll(filename, "\\", "/")
	if strings.HasPrefix(fn, "/") || hasDrive(fn) {
		return b.resolve(filename)
	}
	for _, s := range sources {
		cand, ok := normalizePath(b.root, path.Join(strings.ReplaceAll(s, "\\", "/"), fn))
		if !ok {
			continue
		}
		if st, err := os.Stat(filepath.Join(b.root, filepath.FromSlash(cand))); err == nil && st.Mode().IsRegular() {
			return cand, true
		}
	}
	return b.resolve(filename)
}

type ocPoint struct {
	uid        string
	sl, el, vc int
	branch     bool
}

func parseOpenCover(r io.Reader, b *builder) error {
	const format = FormatOpenCover
	d := newDecoder(r)
	var (
		depth   int
		sawRoot bool
		files   = map[string]string{}
		points  []ocPoint
		fileRef string
	)
	flush := func() {
		cov := model.Coverage{}
		for _, p := range points {
			rp, ok := files[p.uid]
			if !ok {
				continue
			}
			fc := cov[rp]
			if fc == nil {
				fc = newFile(rp)
				cov[rp] = fc
			}
			if p.branch {
				if !validLine(p.sl) {
					continue
				}
				if fc.Branches == nil {
					fc.Branches = map[int]model.BranchCount{}
				}
				bc := fc.Branches[p.sl]
				bc.Total++
				if p.vc > 0 {
					bc.Covered++
				}
				fc.Branches[p.sl] = bc
				continue
			}
			for l := max(p.sl, 1); l <= min(p.el, maxLineNumber); l++ {
				if cur, seen := fc.Lines[l]; !seen || p.vc > cur {
					fc.Lines[l] = p.vc
				}
			}
		}
		Merge(b.cov, cov)
		files = map[string]string{}
		points = nil
	}
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, errTooLarge) {
				return nil
			}
			return xmlErr(format, d, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth >= maxXMLDepth {
				return xmlFail(format, d, "elements nested deeper than %d", maxXMLDepth)
			}
			if depth == 0 {
				if t.Name.Local != "CoverageSession" {
					return xmlFail(format, d, "root element is <%s>, expected <CoverageSession>", t.Name.Local)
				}
				sawRoot = true
			}
			depth++
			switch t.Name.Local {
			case "Module":
				flush()
			case "File":
				uid, _ := attr(t, "uid")
				full, has := attr(t, "fullPath")
				if has {
					if rp, ok := b.resolve(full); ok {
						files[uid] = rp
					}
				}
			case "Method":
				fileRef = ""
			case "FileRef":
				fileRef, _ = attr(t, "uid")
			case "SequencePoint", "BranchPoint":
				p, err := openCoverPoint(t, fileRef)
				if err != nil {
					return xmlFail(format, d, "<%s>: %v", t.Name.Local, err)
				}
				if !p.branch {
					if err := b.spend(p.sl, p.el); err != nil {
						return xmlFail(format, d, "<%s>: %v", t.Name.Local, err)
					}
				}
				points = append(points, p)
			}
		case xml.EndElement:
			depth--
			if t.Name.Local == "Module" {
				flush()
			}
		}
	}
	if !sawRoot {
		return xmlFail(format, d, "no <CoverageSession> element")
	}
	flush()
	return nil
}

func openCoverPoint(t xml.StartElement, fileRef string) (ocPoint, error) {
	var p ocPoint
	p.branch = t.Name.Local == "BranchPoint"
	vc, has := attr(t, "vc")
	if !has {
		return p, errors.New("missing vc")
	}
	var err error
	if p.vc, err = parseCount(vc); err != nil {
		return p, fmt.Errorf("vc: %w", err)
	}
	sl, has := attr(t, "sl")
	if !has {
		return p, errors.New("missing sl")
	}
	if p.sl, err = parseLineNo(sl); err != nil {
		return p, err
	}
	p.el = p.sl
	if el, has := attr(t, "el"); has && !p.branch {
		if p.el, err = parseLineNo(el); err != nil {
			return p, err
		}
		if p.el < p.sl {
			p.el = p.sl
		}
	}
	if p.el-p.sl > maxSpan {
		return p, fmt.Errorf("point spans more than %d lines", maxSpan)
	}
	p.uid, _ = attr(t, "fileid")
	if p.uid == "" {
		p.uid = fileRef
	}
	return p, nil
}
