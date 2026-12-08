package sarif

// A minimal walker over JSON that encoding/json has already validated. It
// returns subslices of its input and so never copies a value. It must not be
// given unvalidated input.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"unicode/utf8"
)

var (
	errRepeatedKey = errors.New("repeated key")
	errNotArray    = errors.New("expected an array")
	errNotObject   = errors.New("expected an object")
)

func skipSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}

// stringEnd returns the index after the string that starts at b[i].
func stringEnd(b []byte, i int) int {
	for i++; b[i] != '"'; i++ {
		if b[i] == '\\' {
			i++
		}
	}
	return i + 1
}

// valueEnd returns the index after the value that starts at b[i].
func valueEnd(b []byte, i int) int {
	switch b[i] {
	case '"':
		return stringEnd(b, i)
	case '{', '[':
		for depth := 0; ; {
			switch b[i] {
			case '"':
				i = stringEnd(b, i)
				continue
			case '{', '[':
				depth++
			case '}', ']':
				if depth--; depth == 0 {
					return i + 1
				}
			}
			i++
		}
	}
	for i < len(b) && !bytes.ContainsRune([]byte(",}] \t\r\n"), rune(b[i])) {
		i++
	}
	return i
}

// walk calls fn once per member of the object (open '{') or element of the
// array (open '[') in b, with a nil key for elements. A missing or null value
// has none; any other kind of value is an error.
func walk(b []byte, open byte, fn func(key, val []byte) error) error {
	i := skipSpace(b, 0)
	if i == len(b) || b[i] == 'n' {
		return nil
	}
	if b[i] != open {
		if open == '[' {
			return errNotArray
		}
		return errNotObject
	}
	for i = skipSpace(b, i+1); b[i] != '}' && b[i] != ']'; {
		var key []byte
		if open == '{' {
			end := stringEnd(b, i)
			key = b[i:end]
			i = skipSpace(b, skipSpace(b, end)+1) // past ':'
		}
		end := valueEnd(b, i)
		if err := fn(key, b[i:end]); err != nil {
			return err
		}
		if i = skipSpace(b, end); b[i] == ',' {
			i = skipSpace(b, i+1)
		}
	}
	return nil
}

// keyIs reports whether the quoted JSON string key matches name the way
// encoding/json matches object keys: without regard to case.
func keyIs(key []byte, name string) bool {
	return strings.EqualFold(string(keyName(key)), name)
}

// shape describes the objects the parser reads values from, so that none of
// them can hold two keys that encoding/json would merge, silently letting the
// last one win. A nil shape is a value whose keys are never read.
type shape struct {
	kind byte // '{' struct, 'm' map read by exact key, '[' array

	keys   []string // struct: the keys read, matched without regard to case
	fields []*shape // struct: the shape of each key's value
	elem   *shape   // array and map: the shape of each value
	index  string   // array: if set, errors name the element as "<index> <n>"
}

// indexedArrays are the arrays whose element index is named in errors.
var indexedArrays = map[string]string{"runs": "run", "results": "result", "rules": "rule"}

// shapeOf derives the shape of what decoding into t reads, from the json tags.
// A property bag is a map, but only the keys of readProperties are read from
// it. t must not be recursive.
func shapeOf(t reflect.Type) *shape {
	if t == reflect.TypeOf(map[string]json.RawMessage(nil)) {
		t = reflect.TypeOf(readProperties{})
	}
	switch t.Kind() {
	case reflect.Pointer:
		return shapeOf(t.Elem())
	case reflect.Slice:
		if elem := shapeOf(t.Elem()); elem != nil {
			return &shape{kind: '[', elem: elem}
		}
	case reflect.Map:
		return &shape{kind: 'm', elem: shapeOf(t.Elem())}
	case reflect.Struct:
		s := &shape{kind: '{'}
		for i := 0; i < t.NumField(); i++ {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if name == "" {
				continue
			}
			child := shapeOf(t.Field(i).Type)
			if child != nil && child.kind == '[' {
				child.index = indexedArrays[name]
			}
			s.keys = append(s.keys, name)
			s.fields = append(s.fields, child)
		}
		if len(s.keys) > 64 {
			panic("sarif: more than 64 keys in " + t.Name())
		}
		if len(s.keys) > 0 {
			return s
		}
	}
	return nil
}

// atIndex marks an error that already names an array index, so that the
// objects around that array add nothing to it.
type atIndex struct{ err error }

func (e *atIndex) Error() string { return e.err.Error() }
func (e *atIndex) Unwrap() error { return e.err }

// uniqueKeys fails if an object in b that s describes holds a repeated key. b
// must be valid JSON. A value of an unexpected kind is left for the decoder to
// judge.
func uniqueKeys(b []byte, s *shape) error {
	i := skipSpace(b, 0)
	if i == len(b) {
		return nil
	}
	_, err := s.check(b, i)
	return err
}

// check checks the value that starts at b[i] and returns the index after it.
// It looks at each byte once, apart from the keys.
func (s *shape) check(b []byte, i int) (int, error) {
	if s == nil || (b[i] != '{' && b[i] != '[') || (b[i] == '[') != (s.kind == '[') {
		return valueEnd(b, i), nil
	}
	var seen uint64                   // struct: bit per key of s.keys
	var seenExact map[string]struct{} // map
	n := 0
	for i = skipSpace(b, i+1); b[i] != '}' && b[i] != ']'; n++ {
		child, label := s.elem, ""
		if s.kind != '[' {
			end := stringEnd(b, i)
			name := keyName(b[i:end])
			i = skipSpace(b, skipSpace(b, end)+1) // past ':'
			if s.kind == 'm' {
				if _, ok := seenExact[string(name)]; ok {
					return 0, fmt.Errorf("%w %q", errRepeatedKey, clip(string(name)))
				}
				if seenExact == nil {
					seenExact = map[string]struct{}{}
				}
				seenExact[string(name)] = struct{}{}
			} else {
				child = nil
				for j, key := range s.keys {
					if !strings.EqualFold(string(name), key) {
						continue
					}
					if seen&(1<<j) != 0 {
						return 0, fmt.Errorf("%w %q (keys match without regard to case)", errRepeatedKey, key)
					}
					seen |= 1 << j
					child, label = s.fields[j], key
					break
				}
			}
		}
		end, err := child.check(b, i)
		if err != nil {
			if s.index != "" {
				return 0, &atIndex{fmt.Errorf("%s %d: %w", s.index, n, err)}
			}
			var named *atIndex
			if label == "" || errors.As(err, &named) {
				return 0, err
			}
			if child.kind == '[' {
				label = strings.TrimSuffix(label, "s")
			}
			return 0, fmt.Errorf("%s: %w", label, err)
		}
		if i = skipSpace(b, end); b[i] == ',' {
			i = skipSpace(b, i+1)
		}
	}
	return i + 1, nil
}

// keyName returns the name that the quoted JSON string key stands for, as
// encoding/json reads it.
func keyName(key []byte) []byte {
	inner := key[1 : len(key)-1]
	if bytes.IndexByte(inner, '\\') < 0 && utf8.Valid(inner) {
		return inner
	}
	var s string
	if json.Unmarshal(key, &s) != nil {
		return inner
	}
	return []byte(s)
}
