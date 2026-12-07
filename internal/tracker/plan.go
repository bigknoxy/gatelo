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

var opOrder = map[string]int{OpCreate: 0, OpReopen: 1, OpUpdate: 2, OpSummary: 3, OpSkip: 4}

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
//   - Nothing is ever closed.
//
// TODO(#16): close items whose key is missing once close_missing exists
// (phase 2, needs per-engine completeness). cfg.CloseMissing is ignored.
func Plan(desired []Group, existing []Item, cfg config.Tracker) []Action {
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
