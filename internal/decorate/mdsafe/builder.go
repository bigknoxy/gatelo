package mdsafe

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf16"
)

// LenUnit is the unit a size limit is counted in.
type LenUnit int

// Units.
const (
	UTF16 LenUnit = iota // UTF-16 code units
	Bytes                // UTF-8 bytes, never less than the UTF-16 count
)

func measure(s string, u LenUnit) int {
	if u == Bytes {
		return len(s)
	}
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// constant is unexported, so another package can only pass an untyped string
// constant to Trusted, never a string it built or read.
type constant string

// Trusted is Markdown written in the program itself.
func Trusted(s constant) Fragment { return Fragment{string(s)} }

// Int is a number.
func Int(n int) Fragment { return Fragment{strconv.Itoa(n)} }

func notice(n int) string { return "\n_…" + strconv.Itoa(n) + " more findings not shown._\n" }

// reserved is the room kept for the longest notice.
func reserved(u LenUnit) int { return measure(notice(int(^uint(0)>>1)), u) }

var errTooLong = errors.New("mdsafe: required content exceeds the size limit")

// Builder assembles a document that never exceeds its limit. It adds whole
// lines only, so nothing is cut inside an escape or a code span.
type Builder struct {
	unit    LenUnit
	room    int // what is left for content, the notice already taken off
	body    strings.Builder
	footer  string
	omitted int
	err     error
}

// NewBuilder returns a Builder for at most limit units.
func NewBuilder(limit int, unit LenUnit) (*Builder, error) {
	if limit < reserved(unit) {
		return nil, errors.New("mdsafe: size limit is smaller than the truncation notice")
	}
	return &Builder{unit: unit, room: limit - reserved(unit)}, nil
}

func (b *Builder) take(s string) bool {
	n := measure(s, b.unit)
	if n > b.room {
		return false
	}
	b.room -= n
	return true
}

func join(parts []Fragment) string {
	var s strings.Builder
	for _, p := range parts {
		s.WriteString(p.s)
	}
	s.WriteByte('\n')
	return s.String()
}

// Footer sets the closing line. Call it first, so that rows leave room for it.
func (b *Builder) Footer(parts ...Fragment) {
	s := "\n" + join(parts)
	if !b.take(s) {
		b.err = errTooLong
		return
	}
	b.footer = s
}

// Line adds a line the document cannot do without; Build fails if it does not fit.
func (b *Builder) Line(parts ...Fragment) {
	s := join(parts)
	if !b.take(s) {
		b.err = errTooLong
		return
	}
	b.body.WriteString(s)
}

// Row adds one finding. A row that does not fit is counted instead, and so is
// every row after it.
func (b *Builder) Row(parts ...Fragment) bool {
	s := join(parts)
	if b.omitted > 0 || !b.take(s) {
		b.omitted++
		return false
	}
	b.body.WriteString(s)
	return true
}

// Build returns the document and the number of rows left out.
func (b *Builder) Build() (string, int, error) {
	if b.err != nil {
		return "", 0, b.err
	}
	s := b.body.String()
	if b.omitted > 0 {
		s += notice(b.omitted)
	}
	return s + b.footer, b.omitted, nil
}
