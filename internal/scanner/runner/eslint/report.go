package eslint

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// maxReportDepth bounds JSON nesting in a report; ESLint's own is far shallower.
const maxReportDepth = 32

// checkReport enforces the report's shape before anything reads it. Go's
// decoder keeps the last of two equal keys and matches keys without regard to
// case, so a report could show Validate one value and Convert another. Here a
// repeated key, in any case or escape, fails; and every result must carry
// "messages" and "suppressedMessages" as explicit arrays, because a missing or
// null array decodes like an empty one and would pass for "nothing found".
func checkReport(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := noDuplicateKeys(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the report")
	}
	var results []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &results); err != nil {
		return fmt.Errorf("the report is not an array of objects: %s", safeText(err.Error()))
	}
	for _, r := range results {
		for _, key := range []string{"messages", "suppressedMessages"} {
			if !isArray(r[key]) {
				return fmt.Errorf("a result has no %q array", key)
			}
		}
	}
	return nil
}

func isArray(b json.RawMessage) bool {
	b = bytes.TrimSpace(b)
	return len(b) > 0 && b[0] == '['
}

// noDuplicateKeys consumes one JSON value from dec and fails on a repeated
// object key, compared case-insensitively as Go's decoder matches fields.
func noDuplicateKeys(dec *json.Decoder, depth int) error {
	if depth > maxReportDepth {
		return errors.New("the report is nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("the report is not valid JSON: %s", safeText(err.Error()))
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return fmt.Errorf("the report is not valid JSON: %s", safeText(err.Error()))
			}
			key, _ := kt.(string)
			folded := strings.ToLower(key)
			if seen[folded] {
				return fmt.Errorf("the report repeats the key %q", safeText(key))
			}
			seen[folded] = true
			if err := noDuplicateKeys(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := noDuplicateKeys(dec, depth+1); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil { // the closing delimiter
		return fmt.Errorf("the report is not valid JSON: %s", safeText(err.Error()))
	}
	return nil
}
