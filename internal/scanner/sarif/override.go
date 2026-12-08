package sarif

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
)

// maxRuleOverrides bounds the rule configuration overrides of one run.
const maxRuleOverrides = 10000

// wireOverride lists what is read of a ruleConfigurationOverrides entry.
type wireOverride struct {
	Descriptor    *ruleRef   `json:"descriptor"`
	Configuration ruleConfig `json:"configuration"`
}

var overrideShape = shapeOf(reflect.TypeOf(wireOverride{}))

// overrides holds the highest level that the overrides of a run set, by rule,
// and by id for a descriptor that has no rule of exactly that id.
type overrides struct {
	byRule map[*rule]string
	byID   map[string]string
}

func levelRank(level string) int {
	switch level {
	case "note":
		return 1
	case "warning":
		return 2
	case "error":
		return 3
	}
	return 0
}

func higherLevel(a, b string) string {
	if levelRank(b) > levelRank(a) {
		return b
	}
	return a
}

// readOverrides collects the ruleConfigurationOverrides of a run's invocations.
// list is the run's invocations value, which is read with or without
// Options.Invocations, because an override can make a result a failure. Which
// invocation produced a result is not considered: the highest level applies. A
// value that is not an array of objects holds no override.
func readOverrides(rn *run, list []byte) error {
	count := 0
	return walkIf(list, '[', func(_, inv []byte) error {
		var value []byte
		seen := false
		if err := walkIf(inv, '{', func(key, val []byte) error {
			if !keyIs(key, "ruleConfigurationOverrides") {
				return nil
			}
			if seen {
				return fmt.Errorf("%w %q", errRepeatedKey, "ruleConfigurationOverrides")
			}
			seen, value = true, val
			return nil
		}); err != nil {
			return err
		}
		return walk(value, '[', func(_, elem []byte) error {
			if count >= maxRuleOverrides {
				return fmt.Errorf("more than %d rule configuration overrides in one run", maxRuleOverrides)
			}
			if err := readOverride(rn, elem); err != nil {
				return fmt.Errorf("rule configuration override %d: %w", count, err)
			}
			count++
			return nil
		})
	})
}

// walkIf is walk for a value that is ignored when it is of another kind.
func walkIf(b []byte, open byte, fn func(key, val []byte) error) error {
	if i := skipSpace(b, 0); i == len(b) || b[i] != open {
		return nil
	}
	return walk(b, open, fn)
}

func readOverride(rn *run, elem []byte) error {
	if err := uniqueKeys(elem, overrideShape); err != nil {
		return err
	}
	var o wireOverride
	if err := json.Unmarshal(elem, &o); err != nil {
		return clipJSON(err)
	}
	level := o.Configuration.Level
	if level.invalid != "" {
		return fmt.Errorf("configuration: invalid level %s", level.invalid)
	}
	if levelRank(level.text) == 0 {
		return nil // cannot raise anything
	}
	if o.Descriptor == nil {
		return errors.New("no descriptor")
	}
	ref := &result{Rule: o.Descriptor}
	if len(o.Descriptor.ID) > maxRuleIDBytes {
		return fmt.Errorf("rule id is longer than %d bytes", maxRuleIDBytes)
	}
	if err := checkReference(rn, ref); err != nil {
		return fmt.Errorf("descriptor: %w", err)
	}
	rl, id := findRule(rn, ref), o.Descriptor.ID
	switch {
	case rl != nil && (id == "" || id == rl.ID):
		if rn.overrides.byRule == nil {
			rn.overrides.byRule = map[*rule]string{}
		}
		rn.overrides.byRule[rl] = higherLevel(rn.overrides.byRule[rl], level.text)
	case id != "":
		if rn.overrides.byID == nil {
			rn.overrides.byID = map[string]string{}
		}
		rn.overrides.byID[id] = higherLevel(rn.overrides.byID[id], level.text)
	default:
		return errors.New("descriptor names no rule")
	}
	return nil
}

// raisedLevel returns the level that an override gives r when it is higher than
// what r would have without it, else "". A level on the result itself wins over
// any override. Without a default level a failing result is a "warning" and any
// other result is "none".
func (rn *run) raisedLevel(r *result, rl *rule) string {
	if r.Level.text != "" {
		return ""
	}
	best := ""
	if rl != nil {
		best = rn.overrides.byRule[rl]
	}
	if id := refID(r); id != "" {
		best = higherLevel(best, rn.overrides.byID[id])
	}
	base := ""
	if rl != nil {
		base = rl.DefaultConfiguration.Level.text
	}
	if base == "" && r.Kind.isFailingKind() {
		base = "warning"
	}
	if levelRank(best) <= levelRank(base) {
		return ""
	}
	return best
}
