package tracker

import (
	"sort"
	"time"

	"gatelo/internal/scanner/config"
)

// Item states.
const (
	StateOpen   = "open"
	StateClosed = "closed"
)

// Plan operations.
const (
	OpCreate  = "create"
	OpUpdate  = "update"
	OpReopen  = "reopen"
	OpClose   = "close"
	OpSummary = "summary"
	OpSkip    = "skip"
)

// Item is an existing tracker item.
type Item struct {
	ID           string    `json:"id"`
	Key          string    `json:"key"`
	State        string    `json:"state"` // StateOpen or StateClosed
	CreatedByBot bool      `json:"created_by_bot"`
	Created      time.Time `json:"created"`
	Count        int       `json:"count"`
	// EngineID is the engine named by the item's gatelo-engine marker; empty
	// when the item has none or the marker is ambiguous. Such an item is never
	// closed because its key is missing.
	EngineID string `json:"engine_id,omitempty"`
}

// OverflowEntry names a group left out of a run by a cap.
type OverflowEntry struct {
	Key   string `json:"key"`
	Title string `json:"title"`
}

// Action is one planned tracker change. Group is set for create, update and
// reopen. A summary action carries Overflow and OverflowCount instead.
type Action struct {
	Op            string          `json:"op"`
	Key           string          `json:"key,omitempty"`
	ItemID        string          `json:"item_id,omitempty"`
	Group         *Group          `json:"group,omitempty"`
	Reason        string          `json:"reason,omitempty"`
	OverflowCount int             `json:"overflow_count,omitempty"`
	Overflow      []OverflowEntry `json:"overflow,omitempty"`
}

var opOrder = map[string]int{OpCreate: 0, OpReopen: 1, OpUpdate: 2, OpClose: 3, OpSummary: 4, OpSkip: 5}

// Plan diffs the desired groups against the existing tracker items. It is
// pure and deterministic: the result does not depend on input order.
//
// Rules:
//   - Items with CreatedByBot=false are untrusted and ignored entirely.
//   - Among trusted items sharing a key, the oldest (Created, then ID) is
//     acted on; the rest are ignored.
//   - A desired key with an open item yields an update only when the count
//     changed; an unchanged item yields no action at all.
//   - A desired key with a closed item is reopened. Reopens are not capped but
//     count towards the open total.
//   - A new key is created in severity-desc, key order while fewer than
//     MaxNewPerRun were created and open bot items stay below MaxOpen. A cap
//     of zero or less allows no creates. The overflow becomes one summary
//     action listing every overflow key and title.
//   - Nothing is closed; see PlanWith.
func Plan(desired []Group, existing []Item, cfg config.Tracker) []Action {
	return PlanWith(desired, existing, cfg, nil)
}

// CompleteEngines maps the ID of each engine that provably ran completely in
// this run to its version. An engine that is absent is incomplete.
type CompleteEngines map[string]string

// PlanWith is Plan that can also close items. With cfg.CloseMissing set, the
// trusted (oldest) item of a key is closed when all of these hold:
//   - it is open and no desired group has its key;
//   - it is not the summary item (handled below);
//   - its EngineID is non-empty and in complete.
//
// At most cfg.MaxClosePerRun items are closed, in key order; the rest wait
// for a later run. The summary item is closed when it is open and nothing
// overflowed this run; it does not count against the cap. Duplicates of a
// key, untrusted items and items without an engine marker are never closed.
// Whether a closed item is reopened later is decided by the normal rule: a
// desired key with a closed item is reopened.
func PlanWith(desired []Group, existing []Item, cfg config.Tracker, complete CompleteEngines) []Action {
	// Oldest trusted item per key.
	byKey := map[string]Item{}
	for _, it := range existing {
		if !it.CreatedByBot {
			continue
		}
		if cur, ok := byKey[it.Key]; !ok || olderItem(it, cur) {
			byKey[it.Key] = it
		}
	}
	open := 0
	for _, it := range byKey {
		if it.State == StateOpen {
			open++
		}
	}

	ds := make([]Group, len(desired))
	copy(ds, desired)
	sort.SliceStable(ds, func(i, j int) bool {
		if ri, rj := ds[i].Severity.Rank(), ds[j].Severity.Rank(); ri != rj {
			return ri > rj
		}
		return ds[i].Key < ds[j].Key
	})

	out := []Action{}
	var over []OverflowEntry
	created := 0
	seen := map[string]bool{}
	for i := range ds {
		g := ds[i]
		if seen[g.Key] {
			continue
		}
		seen[g.Key] = true
		it, ok := byKey[g.Key]
		switch {
		case ok && it.State == StateOpen:
			if it.Count != g.Count {
				out = append(out, Action{Op: OpUpdate, Key: g.Key, ItemID: it.ID, Group: &g, Reason: "count changed"})
			}
		case ok:
			open++
			out = append(out, Action{Op: OpReopen, Key: g.Key, ItemID: it.ID, Group: &g, Reason: "key returned"})
		default:
			if created < cfg.MaxNewPerRun && open < cfg.MaxOpen {
				created++
				open++
				out = append(out, Action{Op: OpCreate, Key: g.Key, Group: &g, Reason: "new key"})
			} else {
				over = append(over, OverflowEntry{Key: g.Key, Title: g.Title})
			}
		}
	}
	if len(over) > 0 {
		out = append(out, Action{Op: OpSummary, Reason: "create cap reached", OverflowCount: len(over), Overflow: over})
	}
	if cfg.CloseMissing {
		out = append(out, closeActions(byKey, seen, complete, cfg.MaxClosePerRun, len(over) > 0)...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if oi, oj := opOrder[out[i].Op], opOrder[out[j].Op]; oi != oj {
			return oi < oj
		}
		return false // keep severity-desc, key order within an op
	})
	return out
}

func olderItem(a, b Item) bool {
	if !a.Created.Equal(b.Created) {
		return a.Created.Before(b.Created)
	}
	return a.ID < b.ID
}

// closeActions lists the close actions: items of byKey whose key is not in
// desired and whose engine is complete, then the summary item.
func closeActions(byKey map[string]Item, desired map[string]bool, complete CompleteEngines, limit int, overflow bool) []Action {
	var out []Action
	var keys []string
	for k, it := range byKey {
		if k == SummaryKey || it.State != StateOpen || desired[k] || it.EngineID == "" {
			continue
		}
		if _, ok := complete[it.EngineID]; ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(out) >= limit {
			break
		}
		it := byKey[k]
		out = append(out, Action{Op: OpClose, Key: k, ItemID: it.ID,
			Reason: "no longer detected; engine " + it.EngineID + " " + cleanVersion(complete[it.EngineID]) + " ran completely"})
	}
	if sm, ok := byKey[SummaryKey]; ok && sm.State == StateOpen && !overflow {
		out = append(out, Action{Op: OpClose, Key: SummaryKey, ItemID: sm.ID, Reason: "no groups over the create cap"})
	}
	return out
}

// cleanVersion keeps a version that is short and made of safe characters and
// returns "unknown" otherwise; it ends up in tracker text.
func cleanVersion(v string) string {
	if v == "" || len(v) > 64 {
		return "unknown"
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '+' || r == '_') {
			return "unknown"
		}
	}
	return v
}
