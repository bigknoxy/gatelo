// Package store holds database migrations and the PostgreSQL job queue.
package store

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// advisoryLockKey serialises concurrent migrators (arbitrary constant).
const advisoryLockKey int64 = 0x7175626500000001

// defaultLockWait bounds how long Migrate waits for another migrator.
const defaultLockWait = 60 * time.Second

var (
	// ErrChecksumMismatch means an applied migration file was edited after it ran.
	ErrChecksumMismatch = errors.New("migration checksum mismatch")
	// ErrUnknownVersion means the database has a migration this binary does not contain
	// (the binary is older than the database).
	ErrUnknownVersion = errors.New("database has unknown migration version")
	// ErrDuplicateVersion means two migration files share a version prefix.
	ErrDuplicateVersion = errors.New("duplicate migration version")
	// ErrLockTimeout means the migration lock could not be acquired in time.
	ErrLockTimeout = errors.New("timed out waiting for migration lock")
)

type migrateOptions struct {
	LockWait time.Duration                                             // 0 = defaultLockWait
	unlock   func(context.Context, *pgxpool.Conn, int64) (bool, error) // tests only; nil = pg_advisory_unlock
}

type migration struct {
	version  string // file name without .sql
	body     string
	checksum string // hex sha256 of body
}

// Migrate applies all pending forward-only migrations. It is safe to call
// concurrently and repeatedly; applied migrations are skipped. It fails if an
// applied migration's file changed, or if the database holds a version this
// binary does not know. It returns the versions applied by this call.
func Migrate(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	return migrateFS(ctx, pool, migrationsFS, "migrations", migrateOptions{})
}

func loadMigrations(fsys fs.FS, dir string) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	prefixes := map[string]string{}
	var out []migration
	for _, name := range names {
		version := strings.TrimSuffix(name, ".sql")
		prefix, _, _ := strings.Cut(version, "_")
		if other, dup := prefixes[prefix]; dup {
			return nil, fmt.Errorf("%w %q: %s and %s", ErrDuplicateVersion, prefix, other, name)
		}
		prefixes[prefix] = name
		body, err := fs.ReadFile(fsys, path.Join(dir, name))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(body)
		out = append(out, migration{version: version, body: string(body), checksum: hex.EncodeToString(sum[:])})
	}
	return out, nil
}

func migrateFS(ctx context.Context, pool *pgxpool.Pool, fsys fs.FS, dir string, opts migrateOptions) (applied []string, err error) {
	migs, err := loadMigrations(fsys, dir)
	if err != nil {
		return nil, err
	}
	wait := opts.LockWait
	if wait <= 0 {
		wait = defaultLockWait
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("acquire connection: %w", err)
	}
	released := false
	defer func() {
		if !released {
			conn.Release()
		}
	}()

	if err := acquireLock(ctx, conn.Conn(), wait); err != nil {
		if !errors.Is(err, ErrLockTimeout) {
			// The lock query may have succeeded on the server before the
			// error reached us, so the lock state is unknown: discard the
			// connection instead of returning it to the pool.
			released = true
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = conn.Hijack().Close(cctx)
		}
		return nil, err
	}
	defer func() {
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		unlock := opts.unlock
		if unlock == nil {
			unlock = func(ctx context.Context, conn *pgxpool.Conn, key int64) (bool, error) {
				var ok bool
				err := conn.QueryRow(ctx, "SELECT pg_advisory_unlock($1)", key).Scan(&ok)
				return ok, err
			}
		}
		ok, uerr := unlock(uctx, conn, advisoryLockKey)
		if uerr == nil && ok {
			return
		}
		// The lock may still be held by this session: never hand the connection
		// back to the pool. Closing it releases session-level advisory locks.
		released = true
		_ = conn.Hijack().Close(uctx)
		if uerr == nil {
			uerr = errors.New("lock was not held")
		}
		err = errors.Join(err, fmt.Errorf("advisory unlock (connection discarded): %w", uerr))
	}()

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version text PRIMARY KEY,
		applied_at timestamptz NOT NULL DEFAULT now(),
		checksum text NOT NULL)`); err != nil {
		return nil, fmt.Errorf("create schema_migrations: %w", err)
	}

	known := make(map[string]string, len(migs))
	for _, m := range migs {
		known[m.version] = m.checksum
	}
	rows, err := conn.Query(ctx, "SELECT version, checksum FROM schema_migrations ORDER BY version")
	if err != nil {
		return nil, err
	}
	done := map[string]bool{}
	for rows.Next() {
		var v, sum string
		if err := rows.Scan(&v, &sum); err != nil {
			rows.Close()
			return nil, err
		}
		want, ok := known[v]
		switch {
		case !ok:
			rows.Close()
			return nil, fmt.Errorf("%w %q: this binary is older than the database", ErrUnknownVersion, v)
		case want != sum:
			rows.Close()
			return nil, fmt.Errorf("%w for %s: applied %s, file is %s (applied migrations must never be edited; add a new one)",
				ErrChecksumMismatch, v, sum, want)
		}
		done[v] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for _, m := range migs {
		if done[m.version] {
			continue
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return applied, err
		}
		// Exec without arguments uses the simple protocol, so multi-statement files work.
		if _, err := tx.Exec(ctx, m.body); err != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
			return applied, fmt.Errorf("migration %s: %w", m.version, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)", m.version, m.checksum); err != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
			return applied, err
		}
		if err := tx.Commit(ctx); err != nil {
			return applied, err
		}
		applied = append(applied, m.version)
	}
	return applied, nil
}

// acquireLock polls pg_try_advisory_lock until it succeeds, wait elapses or ctx ends.
func acquireLock(ctx context.Context, c *pgx.Conn, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		var got bool
		if err := c.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", advisoryLockKey).Scan(&got); err != nil {
			return fmt.Errorf("advisory lock: %w", err)
		}
		if got {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w after %s: another migration run is in progress", ErrLockTimeout, wait)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for migration lock: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}
