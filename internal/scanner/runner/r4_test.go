//go:build !windows

package runner

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gatelo/internal/scanner/model"
)

// r4Hook is a test adapter. A nil function means the hook does nothing.
type r4Hook struct {
	fake
	validate func(Validation) ([]string, error)
	stderr   func(string) error
}

func (a r4Hook) Validate(v Validation) ([]string, error) {
	if a.validate == nil {
		return nil, nil
	}
	return a.validate(v)
}

func (a r4Hook) CheckStderrLine(line string) error {
	if a.stderr == nil {
		return nil
	}
	return a.stderr(line)
}

const r4Padding = "padding padding padding padding padding padding padding padding padding"

func TestR4ValidatorErrorFailsWithSanitisedReason(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	a := r4Hook{validate: func(Validation) ([]string, error) {
		return nil, errors.New("bad\x1b[31m\nsecond line")
	}}
	r := r2Run(t, a, root, r2Doc("", r2Result("f.txt")), Options{})
	if r.Status != StatusFailed || r.Findings != nil {
		t.Fatalf("%+v", r)
	}
	if !strings.HasPrefix(r.Reason, "validation: ") || strings.ContainsAny(r.Reason, "\x1b\n") || !strings.Contains(r.Reason, "second line") {
		t.Fatalf("reason %q", r.Reason)
	}
}

func TestR4ValidatorSeesSuppressedFindings(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	suppressed := strings.Replace(r2Result("f.txt"), `{"ruleId"`, `{"suppressions":[{"kind":"inSource","justification":"why"}],"ruleId"`, 1)
	doc := r2Doc("", suppressed)
	var got Validation
	var calls int
	a := r4Hook{validate: func(v Validation) ([]string, error) {
		calls++
		got = v
		return nil, nil
	}}
	r := r2Run(t, a, root, doc, Options{})
	if r.Status != StatusOK || calls != 1 {
		t.Fatalf("%+v calls=%d", r, calls)
	}
	if len(got.Findings) != 1 || got.Findings[0].Suppressed == nil {
		t.Fatalf("validator findings %+v", got.Findings)
	}
	// Validation.Root is root with symlinks resolved.
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	if got.Root != real || got.Dir == "" || got.Dir == real {
		t.Errorf("root %q dir %q", got.Root, got.Dir)
	}
	// The runner clears it afterwards.
	if len(r.Findings) != 1 || r.Findings[0].Suppressed != nil {
		t.Errorf("result findings: %+v", r.Findings)
	}
}

func TestR4ValidatorCannotChangeFindings(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	doc := r2Doc("", r2Result("f.txt"))
	baseline := r2Run(t, fake{}, root, doc, Options{})
	if baseline.Status != StatusOK || len(baseline.Findings) != 1 {
		t.Fatalf("%+v", baseline)
	}
	a := r4Hook{validate: func(v Validation) ([]string, error) {
		v.Findings[0].Suppressed = &model.Suppression{Kind: "hidden"}
		v.Findings = v.Findings[:0]
		return nil, nil
	}}
	r := r2Run(t, a, root, doc, Options{})
	if r.Status != StatusOK || !reflect.DeepEqual(r.Findings, baseline.Findings) {
		t.Fatalf("%+v", r)
	}
}

func TestR4CloneFindingsCopiesEveryReferenceField(t *testing.T) {
	originalValue := reflect.New(reflect.TypeOf(model.Finding{})).Elem()
	populateFindingReferences(t, originalValue, "Finding")
	original := []model.Finding{originalValue.Interface().(model.Finding)}
	cloned := cloneFindings(original)
	assertNoSharedFindingReferences(t, reflect.ValueOf(original), reflect.ValueOf(cloned), "Finding")
}

func populateFindingReferences(t *testing.T, value reflect.Value, path string) {
	t.Helper()
	switch value.Kind() {
	case reflect.Pointer:
		value.Set(reflect.New(value.Type().Elem()))
		populateFindingReferences(t, value.Elem(), path+"*")
	case reflect.Slice:
		value.Set(reflect.MakeSlice(value.Type(), 1, 1))
		populateFindingReferences(t, value.Index(0), path+"[0]")
	case reflect.Map:
		key := reflect.New(value.Type().Key()).Elem()
		populateFindingReferences(t, key, path+"[key]")
		item := reflect.New(value.Type().Elem()).Elem()
		populateFindingReferences(t, item, path+"[value]")
		value.Set(reflect.MakeMap(value.Type()))
		value.SetMapIndex(key, item)
	case reflect.Struct:
		for i := 0; i < value.NumField(); i++ {
			field := value.Type().Field(i)
			if !field.IsExported() {
				if findingTypeHasReferences(field.Type) {
					t.Fatalf("add copying support for unexported reference field %s.%s", path, field.Name)
				}
				continue
			}
			populateFindingReferences(t, value.Field(i), path+"."+field.Name)
		}
	case reflect.Interface, reflect.Chan, reflect.Func, reflect.UnsafePointer:
		t.Fatalf("add reference population and copying support for %s field %s", value.Kind(), path)
	case reflect.Array:
		for i := 0; i < value.Len(); i++ {
			populateFindingReferences(t, value.Index(i), fmt.Sprintf("%s[%d]", path, i))
		}
	}
}

func findingTypeHasReferences(typ reflect.Type) bool {
	switch typ.Kind() {
	case reflect.Interface, reflect.Pointer, reflect.Map, reflect.Slice, reflect.Chan, reflect.Func, reflect.UnsafePointer:
		return true
	case reflect.Array:
		return findingTypeHasReferences(typ.Elem())
	case reflect.Struct:
		for i := 0; i < typ.NumField(); i++ {
			if findingTypeHasReferences(typ.Field(i).Type) {
				return true
			}
		}
	}
	return false
}

func assertNoSharedFindingReferences(t *testing.T, original, cloned reflect.Value, path string) {
	t.Helper()
	if original.Type() != cloned.Type() {
		t.Fatalf("%s type changed from %s to %s", path, original.Type(), cloned.Type())
	}
	switch original.Kind() {
	case reflect.Interface, reflect.Pointer, reflect.Map, reflect.Slice:
		if original.IsNil() {
			return
		}
		if cloned.IsNil() {
			t.Fatalf("%s reference was not copied", path)
		}
		if original.Kind() != reflect.Interface && original.UnsafePointer() == cloned.UnsafePointer() {
			t.Fatalf("%s reference was shared", path)
		}
		if original.Kind() == reflect.Interface {
			assertNoSharedFindingReferences(t, original.Elem(), cloned.Elem(), path+".element")
		} else if original.Kind() == reflect.Pointer {
			assertNoSharedFindingReferences(t, original.Elem(), cloned.Elem(), path+"*")
		} else if original.Kind() == reflect.Map {
			iter := original.MapRange()
			for iter.Next() {
				assertNoSharedFindingReferences(t, iter.Value(), cloned.MapIndex(iter.Key()), path+"[value]")
			}
		} else {
			for i := 0; i < original.Len(); i++ {
				assertNoSharedFindingReferences(t, original.Index(i), cloned.Index(i), fmt.Sprintf("%s[%d]", path, i))
			}
		}
	case reflect.Struct:
		for i := 0; i < original.NumField(); i++ {
			assertNoSharedFindingReferences(t, original.Field(i), cloned.Field(i), path+"."+original.Type().Field(i).Name)
		}
	case reflect.Array:
		for i := 0; i < original.Len(); i++ {
			assertNoSharedFindingReferences(t, original.Index(i), cloned.Index(i), fmt.Sprintf("%s[%d]", path, i))
		}
	}
}

func TestR4ValidatorCannotMutateNestedFindingData(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	result := strings.Replace(r2Result("f.txt"), `"ruleId"`, `"partialFingerprints":{"p":"old"},"relatedLocations":[{"physicalLocation":{"artifactLocation":{"uri":"f.txt"}},"message":{"text":"secondary"}}],"suppressions":[{"kind":"inSource","justification":"reason"}],"ruleId"`, 1)
	doc := r2Doc("", result)
	baseline := r2Run(t, fake{}, root, doc, Options{})
	if baseline.Status != StatusOK || len(baseline.Findings) != 1 {
		t.Fatalf("baseline %+v", baseline)
	}
	a := r4Hook{validate: func(v Validation) ([]string, error) {
		f := &v.Findings[0]
		f.Fingerprints["p"] = "changed"
		f.Fingerprints["new"] = "inserted"
		f.SecondaryLocations[0].Message = "changed"
		f.SecondaryLocations[0].Path = "changed/path"
		f.Suppressed.Kind = "changed"
		f.Suppressed.Reason = "changed"
		return nil, nil
	}}
	r := r2Run(t, a, root, doc, Options{})
	if r.Status != StatusOK || !reflect.DeepEqual(r.Findings, baseline.Findings) {
		t.Fatalf("mutating validator changed result\n got: %+v\nwant: %+v", r.Findings, baseline.Findings)
	}
}

func TestR4ValidatorWarningsAreSanitised(t *testing.T) {
	root := t.TempDir()
	r2Write(t, filepath.Join(root, "f.txt"))
	a := r4Hook{validate: func(Validation) ([]string, error) {
		return []string{"note\x1b[2J"}, nil
	}}
	r := r2Run(t, a, root, r2Doc("", r2Result("f.txt")), Options{})
	if r.Status != StatusOK || len(r.Findings) != 1 {
		t.Fatalf("%+v", r)
	}
	if len(r.Warnings) != 1 || strings.ContainsRune(r.Warnings[0], 0x1b) || !strings.HasPrefix(r.Warnings[0], "note") {
		t.Fatalf("warnings %q", r.Warnings)
	}
}

func TestR4ValidatorNotCalledWithoutValidSARIF(t *testing.T) {
	root := t.TempDir()
	var calls int
	a := r4Hook{validate: func(Validation) ([]string, error) {
		calls++
		return nil, nil
	}}
	r := r2Run(t, a, root, "{nope", Options{})
	if r.Status != StatusFailed || calls != 0 {
		t.Fatalf("%+v calls=%d", r, calls)
	}
}

// Output past the 8 KiB tail is still checked, and the matching line is not in
// the retained tail, so only line-by-line checking can catch it.
func TestR4StderrPatternBeyondTail(t *testing.T) {
	var matched []string
	check := func(line string) error {
		if strings.Contains(line, "BAD-MARK") {
			matched = append(matched, line)
			return errors.New("matched BAD-MARK")
		}
		return nil
	}
	body := "yes '" + r4Padding + "' | head -n 1700 >&2\n" +
		"echo BAD-MARK >&2\n" +
		"yes '" + r4Padding + "' | head -n 400 >&2\n" +
		emit(emptySARIF)
	root := t.TempDir()
	r := Run(context.Background(), r4Hook{stderr: check}, script(t, body), root, Options{})
	if r.Status != StatusFailed || !strings.Contains(r.Reason, "matched BAD-MARK") {
		t.Fatalf("%+v", r)
	}
	if strings.Contains(r.StderrTail, "BAD-MARK") || len(matched) != 1 {
		t.Fatalf("tail %q matched %q", r.StderrTail, matched)
	}
	clean := strings.ReplaceAll(body, "echo BAD-MARK", "echo fine")
	if r := Run(context.Background(), r4Hook{stderr: check}, script(t, clean), root, Options{}); r.Status != StatusOK {
		t.Fatalf("clean run: %+v", r)
	}
}

func TestR4StderrEveryLineInOrder(t *testing.T) {
	var lines []string
	check := func(line string) error {
		lines = append(lines, line)
		return nil
	}
	body := "printf 'one\\ntwo\\nthree' >&2\n" + emit(emptySARIF)
	r := Run(context.Background(), r4Hook{stderr: check}, script(t, body), t.TempDir(), Options{})
	if r.Status != StatusOK || !reflect.DeepEqual(lines, []string{"one", "two", "three"}) {
		t.Fatalf("%+v lines %q", r, lines)
	}
	if !strings.Contains(r.StderrTail, "three") {
		t.Errorf("tail %q", r.StderrTail)
	}
}

func TestR4StderrOverlongLine(t *testing.T) {
	t.Run("prefix checked", func(t *testing.T) {
		var first int
		check := func(line string) error {
			if first == 0 {
				first = len(line)
			}
			if strings.HasPrefix(line, "BAD-START") {
				return errors.New("prefix matched")
			}
			return nil
		}
		body := "printf 'BAD-START' >&2\nyes x | head -c 200000 | tr -d '\\n' >&2\n" + emit(emptySARIF)
		r := Run(context.Background(), r4Hook{stderr: check}, script(t, body), t.TempDir(), Options{})
		if r.Status != StatusFailed || !strings.Contains(r.Reason, "prefix matched") {
			t.Fatalf("%+v", r)
		}
		if first != maxStderrLine {
			t.Errorf("checked prefix length %d want %d", first, maxStderrLine)
		}
	})
	t.Run("rest discarded", func(t *testing.T) {
		var seen bool
		check := func(line string) error {
			seen = seen || strings.Contains(line, "TAILMARK")
			return nil
		}
		body := "yes x | head -c 200000 | tr -d '\\n' >&2\nprintf 'TAILMARK\\n' >&2\n" + emit(emptySARIF)
		r := Run(context.Background(), r4Hook{stderr: check}, script(t, body), t.TempDir(), Options{})
		if r.Status != StatusOK || seen {
			t.Fatalf("%+v seen=%v", r, seen)
		}
	})
}

func TestR4StderrLastLineWithoutNewline(t *testing.T) {
	check := func(line string) error {
		if strings.HasPrefix(line, "BAD-LAST") {
			return errors.New("last line matched")
		}
		return nil
	}
	body := "printf 'ok\\nBAD-LAST' >&2\n" + emit(emptySARIF)
	r := Run(context.Background(), r4Hook{stderr: check}, script(t, body), t.TempDir(), Options{})
	if r.Status != StatusFailed || !strings.Contains(r.Reason, "last line matched") {
		t.Fatalf("%+v", r)
	}
}

// A checker failure is reported ahead of exit-code handling, so it wins over
// a successful exit and over a failing one.
func TestR4StderrCheckerFailureWinsOverExit(t *testing.T) {
	check := func(line string) error {
		if strings.Contains(line, "BAD") {
			return errors.New("matched BAD")
		}
		return nil
	}
	for _, code := range []string{"0", "3", "1"} {
		t.Run("exit "+code, func(t *testing.T) {
			root := t.TempDir()
			r2Write(t, filepath.Join(root, "f.txt"))
			body := "echo BAD >&2\n" + emit(oneSARIF) + "\nexit " + code
			r := Run(context.Background(), r4Hook{stderr: check}, script(t, body), root, Options{})
			if r.Status != StatusFailed || r.Findings != nil || !strings.HasPrefix(r.Reason, "engine stderr: ") || !strings.Contains(r.Reason, "matched BAD") {
				t.Fatalf("%+v", r)
			}
		})
	}
}

func TestR4LineCheckerSplitting(t *testing.T) {
	long := strings.Repeat("a", maxStderrLine)
	cases := []struct {
		name   string
		writes []string
		want   []string
	}{
		{"split across writes", []string{"ab", "c\nd", "\n"}, []string{"abc", "d"}},
		{"empty lines", []string{"\n\nx\n"}, []string{"", "", "x"}},
		{"exact cap", []string{long + "\n"}, []string{long}},
		{"one past cap", []string{long + "z\nq\n"}, []string{long, "q"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			l := newLineChecker(r4Stderr(func(s string) error {
				got = append(got, s)
				return nil
			}))
			for _, w := range tc.writes {
				if n, err := l.Write([]byte(w)); err != nil || n != len(w) {
					t.Fatalf("write %d %v", n, err)
				}
			}
			if err := l.finish(); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %d lines, want %d", len(got), len(tc.want))
			}
		})
	}
}

func TestR4LineCheckerBoundaries(t *testing.T) {
	t.Run("CRLF keeps CR", func(t *testing.T) {
		var got []string
		l := newLineChecker(r4Stderr(func(line string) error { got = append(got, line); return nil }))
		_, _ = l.Write([]byte("line\r\n"))
		if err := l.finish(); err != nil || !reflect.DeepEqual(got, []string{"line\r"}) {
			t.Fatalf("lines %q, error %v", got, err)
		}
	})
	t.Run("multibyte rune may be cut", func(t *testing.T) {
		want := strings.Repeat("a", maxStderrLine-1) + string([]byte{0xe2})
		input := append([]byte(strings.Repeat("a", maxStderrLine-1)), []byte("€tail\n")...)
		var got []string
		l := newLineChecker(r4Stderr(func(line string) error { got = append(got, line); return nil }))
		_, _ = l.Write(input)
		if err := l.finish(); err != nil || !reflect.DeepEqual(got, []string{want}) {
			t.Fatalf("got length %d bytes %x, error %v", len(got), []byte(got[0]), err)
		}
	})
	t.Run("no lines after error", func(t *testing.T) {
		var got []string
		l := newLineChecker(r4Stderr(func(line string) error {
			got = append(got, line)
			if line == "first" {
				return errors.New("stop")
			}
			return nil
		}))
		_, _ = l.Write([]byte("first\nsecond\n"))
		if err := l.finish(); err == nil || !reflect.DeepEqual(got, []string{"first"}) {
			t.Fatalf("lines %q, error %v", got, err)
		}
	})
}

// r4Stderr adapts a function to StderrChecker for the splitter unit tests.
type r4Stderr func(string) error

func (f r4Stderr) CheckStderrLine(line string) error { return f(line) }
