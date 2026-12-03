package store

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func mfs(files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for k, v := range files {
		m[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return m
}

func run(ctx context.Context, pool *pgxpool.Pool, fsys fstest.MapFS) ([]string, error) {
	return migrateFS(ctx, pool, fsys, ".", migrateOptions{LockWait: 2 * time.Second})
}

// lockIsFree reports whether the migration advisory lock can be taken right now.
func lockIsFree(t *testing.T, pool *pgxpool.Pool) bool {
	t.Helper()
	ctx := context.Background()
	c, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	var got bool
	if err := c.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", advisoryLockKey).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got {
		_, _ = c.Exec(ctx, "SELECT pg_advisory_unlock($1)", advisoryLockKey)
	}
	return got
}

func tableExists(t *testing.T, pool *pgxpool.Pool, name string) bool {
	t.Helper()
	var ok bool
	if err := pool.QueryRow(context.Background(), "SELECT to_regclass($1) IS NOT NULL", name).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestMigrateFailureRollsBackAndUnlocks(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	fsys := mfs(map[string]string{
		"0001_a.sql":   "CREATE TABLE a (id int);",
		"0002_bad.sql": "CREATE TABLE b (id int); INSERT INTO does_not_exist VALUES (1);",
	})
	applied, err := run(ctx, pool, fsys)
	if err == nil {
		t.Fatal("expected failure")
	}
	if len(applied) != 1 || applied[0] != "0001_a" {
		t.Errorf("applied=%v", applied)
	}
	if tableExists(t, pool, "b") {
		t.Error("failed migration left table b behind")
	}
	var n int
	_ = pool.QueryRow(ctx, "SELECT count(*) FROM schema_migrations WHERE version='0002_bad'").Scan(&n)
	if n != 0 {
		t.Error("failed migration left a schema_migrations row")
	}
	if !lockIsFree(t, pool) {
		t.Error("advisory lock still held after failure")
	}
}

func TestMigrateReportsAdvisoryUnlockFailure(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	wantUnlockErr := errors.New("simulated connection closed before unlock")
	fsys := mfs(map[string]string{
		"0001_a.sql": "CREATE TABLE a (id int);",
	})
	got, err := migrateFS(ctx, pool, fsys, ".", migrateOptions{
		LockWait: 2 * time.Second,
		unlock: func(context.Context, *pgxpool.Conn, int64) (bool, error) {
			return false, wantUnlockErr
		},
	})
	if !errors.Is(err, wantUnlockErr) {
		t.Fatalf("err=%v, want advisory unlock failure", err)
	}
	if len(got) != 1 || got[0] != "0001_a" {
		t.Fatalf("applied=%v, want completed migration", got)
	}
	if !strings.Contains(err.Error(), "advisory unlock (connection discarded)") {
		t.Fatalf("err=%v, want advisory unlock context", err)
	}
	// The migration body and version row commit together before unlock failure.
	if !tableExists(t, pool, "a") {
		t.Fatal("committed migration table missing")
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM schema_migrations WHERE version='0001_a'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("migration version rows=%d, want 1", n)
	}
	// The unlock never ran, so only discarding the connection can have freed
	// the lock. A second run must get it at once.
	if _, err := migrateFS(ctx, pool, fsys, ".", migrateOptions{LockWait: 500 * time.Millisecond}); err != nil {
		t.Fatalf("lock still held after the connection was discarded: %v", err)
	}
}

func TestMigrateOrderingAndIgnoredFiles(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	fsys := mfs(map[string]string{
		"0002_second.sql": "INSERT INTO log VALUES ('second');",
		"0001_first.sql":  "CREATE TABLE log (v text); INSERT INTO log VALUES ('first');",
		"0003_x.txt":      "THIS IS NOT SQL",
		"README.md":       "ignored",
		"sub/0009_y.sql":  "THIS IS A NESTED FILE",
	})
	applied, err := run(ctx, pool, fsys)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 2 || applied[0] != "0001_first" || applied[1] != "0002_second" {
		t.Fatalf("applied=%v", applied)
	}
	var first string
	_ = pool.QueryRow(ctx, "SELECT v FROM log ORDER BY ctid LIMIT 1").Scan(&first)
	if first != "first" {
		t.Errorf("first row %q", first)
	}
}

func TestMigrateChecksumDrift(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	if _, err := run(ctx, pool, mfs(map[string]string{"0001_a.sql": "CREATE TABLE a (id int);"})); err != nil {
		t.Fatal(err)
	}
	_, err := run(ctx, pool, mfs(map[string]string{"0001_a.sql": "CREATE TABLE a (id int, extra int);"}))
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("err=%v, want ErrChecksumMismatch", err)
	}
	if !lockIsFree(t, pool) {
		t.Error("lock held after drift error")
	}
	var sum string
	_ = pool.QueryRow(ctx, "SELECT checksum FROM schema_migrations").Scan(&sum)
	if len(sum) != 64 {
		t.Errorf("checksum %q is not a hex sha256", sum)
	}
}

func TestMigrateUnknownVersion(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	both := mfs(map[string]string{"0001_a.sql": "CREATE TABLE a (id int);", "0002_b.sql": "CREATE TABLE b (id int);"})
	if _, err := run(ctx, pool, both); err != nil {
		t.Fatal(err)
	}
	_, err := run(ctx, pool, mfs(map[string]string{"0001_a.sql": "CREATE TABLE a (id int);"}))
	if !errors.Is(err, ErrUnknownVersion) {
		t.Fatalf("err=%v, want ErrUnknownVersion", err)
	}
}

func TestMigrateDuplicateVersionPrefix(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	_, err := run(ctx, pool, mfs(map[string]string{"0001_a.sql": "CREATE TABLE a (id int);", "0001_b.sql": "CREATE TABLE b (id int);"}))
	if !errors.Is(err, ErrDuplicateVersion) {
		t.Fatalf("err=%v, want ErrDuplicateVersion", err)
	}
	if tableExists(t, pool, "a") || tableExists(t, pool, "schema_migrations") {
		t.Error("duplicate versions must be rejected before touching the database")
	}
}

func TestMigrateLockTimeout(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	holder, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	if _, err := holder.Exec(ctx, "SELECT pg_advisory_lock($1)", advisoryLockKey); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = holder.Exec(ctx, "SELECT pg_advisory_unlock($1)", advisoryLockKey) }()
	start := time.Now()
	_, err = migrateFS(ctx, pool, mfs(map[string]string{"0001_a.sql": "CREATE TABLE a (id int);"}), ".", migrateOptions{LockWait: 300 * time.Millisecond})
	if !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("err=%v, want ErrLockTimeout", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("wait was not bounded: %v", time.Since(start))
	}
	// Context cancellation also ends the wait.
	cctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if _, err = migrateFS(cctx, pool, mfs(nil), ".", migrateOptions{LockWait: time.Minute}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ctx cancel: %v", err)
	}
}

func TestMigrateConcurrentAppliesEachOnce(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	fsys := mfs(map[string]string{
		"0001_a.sql": "CREATE TABLE counter (n int); INSERT INTO counter VALUES (1);",
		"0002_b.sql": "UPDATE counter SET n = n + 1;",
	})
	var wg sync.WaitGroup
	var mu sync.Mutex
	total := 0
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			applied, err := run(ctx, pool, fsys)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			total += len(applied)
			mu.Unlock()
		}()
	}
	wg.Wait()
	var n, rows int
	_ = pool.QueryRow(ctx, "SELECT n FROM counter").Scan(&n)
	_ = pool.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&rows)
	if total != 2 || n != 2 || rows != 2 {
		t.Errorf("applied total=%d counter=%d rows=%d, want 2/2/2", total, n, rows)
	}
}
