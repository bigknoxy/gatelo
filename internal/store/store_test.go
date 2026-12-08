package store

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// testPool returns a pool on a freshly reset public schema, or skips. It refuses
// to run against a database whose name does not contain "test" because it drops
// the public schema.
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("GATELO_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("GATELO_TEST_DATABASE_URL not set; skipping PostgreSQL integration test")
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkTestDatabase(cfg.ConnConfig.Database); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, "DROP SCHEMA public CASCADE; CREATE SCHEMA public"); err != nil {
		t.Fatal(err)
	}
	return pool
}

func checkTestDatabase(name string) error {
	if !strings.Contains(strings.ToLower(name), "test") {
		return fmt.Errorf("refusing to reset database %q: name must contain \"test\"", name)
	}
	return nil
}

func TestCheckTestDatabase(t *testing.T) {
	for name, ok := range map[string]bool{"gatelo_test": true, "TestDB": true, "postgres": false, "gatelo": false, "": false} {
		if got := checkTestDatabase(name) == nil; got != ok {
			t.Errorf("checkTestDatabase(%q) ok=%v want %v", name, got, ok)
		}
	}
}

func migrated(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	pool := testPool(t)
	ctx := context.Background()
	if _, err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return ctx, pool
}

func TestMigrateTwiceIsNoop(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	first, err := Migrate(ctx, pool)
	if err != nil || len(first) == 0 {
		t.Fatalf("first: %v %v", first, err)
	}
	second, err := Migrate(ctx, pool)
	if err != nil || len(second) != 0 {
		t.Fatalf("second run applied %v (err %v), want none", second, err)
	}
	var n int
	_ = pool.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&n)
	if n != len(first) {
		t.Errorf("schema_migrations rows=%d want %d", n, len(first))
	}
}

func TestConcurrentMigrate(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := Migrate(ctx, pool); errs <- err }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestSchema(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	if _, err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"organizations", "devops_instances", "repositories", "projects", "branches",
		"pull_requests", "analyses", "rules", "quality_profiles", "profile_rules", "quality_gates",
		"gate_conditions", "issues", "issue_changes", "measures", "file_measures", "components_sbom",
		"vulnerabilities", "portfolios", "portfolio_members", "users", "groups", "permissions", "tokens",
		"audit_events", "webhooks", "jobs"} {
		var ok bool
		if err := pool.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", tbl).Scan(&ok); err != nil || !ok {
			t.Errorf("table %s missing", tbl)
		}
	}
	for _, tbl := range []string{"issues", "issue_changes", "measures", "audit_events"} {
		var partitioned bool
		err := pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_partitioned_table WHERE partrelid = $1::regclass)", tbl).Scan(&partitioned)
		if err != nil || !partitioned {
			t.Errorf("%s not partitioned", tbl)
		}
	}
}
