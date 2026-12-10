package mdsafe

import "unicode/utf16"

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
