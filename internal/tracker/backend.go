package tracker

import "context"

// SummaryKey is the reserved key of the one summary item that carries the
// groups over max_new_per_run. It is 64 hex digits so Render accepts it, and
// no real Key can collide with it in practice.
const SummaryKey = "0000000000000000000000000000000000000000000000000000000000000000"

// Backend is a tracker (GitHub issues, Azure DevOps work items). List returns
// every item carrying gatelo's label or tag, with CreatedByBot set only for
// items created by the configured bot identity; the caller trusts nothing
// else. Items whose marker is missing or ambiguous are omitted.
type Backend interface {
	List(ctx context.Context) ([]Item, error)
	Create(ctx context.Context, key, title, body string) (id string, err error)
	Update(ctx context.Context, id, title, body string) error
	Reopen(ctx context.Context, id, title, body string) error
	// Close closes an item and replaces its body. An empty title leaves the
	// title unchanged.
	Close(ctx context.Context, id, title, body string) error
}
