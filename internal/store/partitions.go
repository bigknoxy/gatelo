package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// partitionMonthsAhead is how many months beyond the current one get partitions.
const partitionMonthsAhead = 6

// timePartitioned lists the RANGE-by-time tables kept supplied with partitions.
var timePartitioned = []string{"measures", "audit_events"}

// overflowCountLimit bounds the default-partition row count query.
const overflowCountLimit = 10000

// PartitionReport is the result of EnsurePartitions.
type PartitionReport struct {
	// Created is the number of monthly partitions created by this call.
	Created int
	// Overflow maps a table to the (capped) number of rows sitting in its DEFAULT
	// partition. Rows there mean data arrived outside the partitioned window.
	Overflow map[string]int64
}

// Warnings is the number of tables whose DEFAULT partition holds rows.
func (r PartitionReport) Warnings() int { return len(r.Overflow) }

// EnsurePartitions creates monthly partitions for measures and audit_events from
// the current month through partitionMonthsAhead months ahead. It is idempotent
// and safe to call from several servers at once. Call it after Migrate on every
// start.
func EnsurePartitions(ctx context.Context, pool *pgxpool.Pool) (PartitionReport, error) {
	rep := PartitionReport{Overflow: map[string]int64{}}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return rep, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	for _, tbl := range timePartitioned {
		var n int
		if err := tx.QueryRow(ctx, "SELECT gatelo_ensure_monthly_partitions($1::regclass, $2)", tbl, partitionMonthsAhead).Scan(&n); err != nil {
			return rep, fmt.Errorf("ensure partitions for %s: %w", tbl, err)
		}
		rep.Created += n
		var rows int64
		// tbl comes from the fixed list above.
		q := fmt.Sprintf("SELECT count(*) FROM (SELECT 1 FROM %s_default LIMIT %d) s", tbl, overflowCountLimit)
		if err := tx.QueryRow(ctx, q).Scan(&rows); err != nil {
			return rep, fmt.Errorf("count %s_default: %w", tbl, err)
		}
		if rows > 0 {
			rep.Overflow[tbl] = rows
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return rep, err
	}
	return rep, nil
}
