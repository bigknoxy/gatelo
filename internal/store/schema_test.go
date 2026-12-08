package store

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type fixture struct{ org, repo, project, branch int64 }

func seed(t *testing.T, ctx context.Context, pool *pgxpool.Pool, key string) fixture {
	t.Helper()
	var f fixture
	must := func(sql string, args ...any) int64 {
		var id int64
		if err := pool.QueryRow(ctx, sql, args...).Scan(&id); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return id
	}
	f.org = must("INSERT INTO organizations (key, name) VALUES ($1, $1) RETURNING id", key)
	f.repo = must("INSERT INTO repositories (organization_id, platform_id, name, scm_host) VALUES ($1, $2, 'r', 'github.com') RETURNING id", f.org, key)
	f.project = must("INSERT INTO projects (repository_id, key, name) VALUES ($1, 'p', 'p') RETURNING id", f.repo)
	f.branch = must("INSERT INTO branches (project_id, name, is_default) VALUES ($1, 'main', true) RETURNING id", f.project)
	return f
}

func sqlState(err error) string {
	if pe, ok := err.(*pgconn.PgError); ok {
		return pe.Code
	}
	return ""
}

func expectCode(t *testing.T, err error, code, what string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted, want SQLSTATE %s", what, code)
	} else if got := sqlState(err); got != code {
		t.Errorf("%s: SQLSTATE %q (%v), want %s", what, got, err, code)
	}
}

func TestSchemaPartitioning(t *testing.T) {
	ctx, pool := migrated(t)
	count := func(q string) int {
		var n int
		if err := pool.QueryRow(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, tbl := range []string{"issues", "issue_changes"} {
		if n := count("SELECT count(*) FROM pg_inherits WHERE inhparent='" + tbl + "'::regclass"); n != 16 {
			t.Errorf("%s has %d partitions, want 16", tbl, n)
		}
		if n := count("SELECT count(*) FROM pg_partitioned_table WHERE partrelid='" + tbl + "'::regclass AND partstrat='h'"); n != 1 {
			t.Errorf("%s is not HASH partitioned", tbl)
		}
		if n := count("SELECT count(*) FROM pg_class WHERE relname='" + tbl + "_default'"); n != 0 {
			t.Errorf("%s still has a default partition", tbl)
		}
	}
	for _, tbl := range []string{"measures", "audit_events"} {
		if n := count("SELECT count(*) FROM pg_partitioned_table WHERE partrelid='" + tbl + "'::regclass AND partstrat='r'"); n != 1 {
			t.Errorf("%s is not RANGE partitioned", tbl)
		}
	}
	if n := count("SELECT count(*) FROM pg_extension WHERE extname='pg_trgm'"); n != 0 {
		t.Error("pg_trgm should not be installed")
	}
	if n := count("SELECT count(*) FROM information_schema.columns WHERE table_name='webhooks' AND column_name='secret_ciphertext'"); n != 1 {
		t.Error("webhooks.secret_ciphertext missing")
	}
	if n := count("SELECT count(*) FROM information_schema.columns WHERE table_name='webhooks' AND column_name='secret_hash'"); n != 0 {
		t.Error("webhooks.secret_hash still present")
	}
}

func TestIssueUniquenessAndCascade(t *testing.T) {
	ctx, pool := migrated(t)
	f := seed(t, ctx, pool, "o1")
	ins := "INSERT INTO issues (project_id, branch_id, rule_key, fingerprint) VALUES ($1,$2,'r',$3)"
	if _, err := pool.Exec(ctx, ins, f.project, f.branch, "fp"); err != nil {
		t.Fatal(err)
	}
	_, err := pool.Exec(ctx, ins, f.project, f.branch, "fp")
	expectCode(t, err, "23505", "duplicate (project, branch, fingerprint)")
	if _, err := pool.Exec(ctx, ins, f.project, f.branch, "other"); err != nil {
		t.Errorf("different fingerprint: %v", err)
	}
	// Same fingerprint on another branch is a different issue.
	var b2 int64
	_ = pool.QueryRow(ctx, "INSERT INTO branches (project_id, name) VALUES ($1,'dev') RETURNING id", f.project).Scan(&b2)
	if _, err := pool.Exec(ctx, ins, f.project, b2, "fp"); err != nil {
		t.Errorf("same fingerprint, other branch: %v", err)
	}
	// NULL branch would defeat uniqueness; it must be rejected.
	_, err = pool.Exec(ctx, "INSERT INTO issues (project_id, rule_key, fingerprint) VALUES ($1,'r','x')", f.project)
	expectCode(t, err, "23502", "NULL branch_id")

	var issueID int64
	_ = pool.QueryRow(ctx, "SELECT id FROM issues WHERE project_id=$1 AND fingerprint='fp' AND branch_id=$2", f.project, f.branch).Scan(&issueID)
	if _, err := pool.Exec(ctx, "INSERT INTO issue_changes (project_id, issue_id, change) VALUES ($1,$2,'{}')", f.project, issueID); err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, "INSERT INTO issue_changes (project_id, issue_id, change) VALUES ($1,999999,'{}')", f.project)
	expectCode(t, err, "23503", "change for a missing issue")

	if _, err := pool.Exec(ctx, "DELETE FROM projects WHERE id=$1", f.project); err != nil {
		t.Fatal(err)
	}
	var issues, changes int
	_ = pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM issues), (SELECT count(*) FROM issue_changes)").Scan(&issues, &changes)
	if issues != 0 || changes != 0 {
		t.Errorf("after project delete: %d issues, %d issue_changes remain", issues, changes)
	}
}

func TestProjectPathScope(t *testing.T) {
	ctx, pool := migrated(t)
	f := seed(t, ctx, pool, "o1") // project 'p' has path_scope ''
	add := func(key, scope string) error {
		_, err := pool.Exec(ctx, "INSERT INTO projects (repository_id, key, name, path_scope) VALUES ($1,$2,$2,$3)", f.repo, key, scope)
		return err
	}
	if err := add("a", "services/a"); err != nil {
		t.Errorf("services/a: %v", err)
	}
	if err := add("b", "services/b"); err != nil {
		t.Errorf("services/b: %v", err)
	}
	expectCode(t, add("dup", "services/a"), "23505", "duplicate path_scope in one repository")
	for i, bad := range []string{"/abs", "trailing/", "a/../b", "..", "../x", "x/..", `a\b`, "a//b"} {
		expectCode(t, add("bad"+string(rune('a'+i)), bad), "23514", "path_scope "+bad)
	}
	for i, ok := range []string{"a..b", "..hidden", "dir/.hidden", "x.y/z"} {
		if err := add("ok"+string(rune('a'+i)), ok); err != nil {
			t.Errorf("path_scope %q rejected: %v", ok, err)
		}
	}
}

func TestHostsLowercase(t *testing.T) {
	ctx, pool := migrated(t)
	f := seed(t, ctx, pool, "o1")
	_, err := pool.Exec(ctx, "INSERT INTO repositories (organization_id, platform_id, name, scm_host) VALUES ($1,'x','x','GitHub.com')", f.org)
	expectCode(t, err, "23514", "upper-case scm_host")
	_, err = pool.Exec(ctx, "INSERT INTO repositories (organization_id, platform_id, name, scm_host, ci_host) VALUES ($1,'y','y','github.com','Dev.Azure.com')", f.org)
	expectCode(t, err, "23514", "upper-case ci_host")
	if _, err := pool.Exec(ctx, "INSERT INTO repositories (organization_id, platform_id, name, scm_host) VALUES ($1,'z','z','github.com')", f.org); err != nil {
		t.Errorf("null ci_host: %v", err)
	}
}

func TestDefaultsAreUnique(t *testing.T) {
	ctx, pool := migrated(t)
	f := seed(t, ctx, pool, "o1")
	g := seed(t, ctx, pool, "o2")
	_, err := pool.Exec(ctx, "INSERT INTO branches (project_id, name, is_default) VALUES ($1,'second',true)", f.project)
	expectCode(t, err, "23505", "second default branch")
	// seed already gave g.project its own default: one default per project, not global.
	if _, err := pool.Exec(ctx, "INSERT INTO branches (project_id, name, is_default) VALUES ($1,'other',false)", g.project); err != nil {
		t.Errorf("non-default branch: %v", err)
	}

	gate := "INSERT INTO quality_gates (organization_id, name, is_default) VALUES ($1,$2,$3)"
	if _, err := pool.Exec(ctx, gate, f.org, "g1", true); err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, gate, f.org, "g2", true)
	expectCode(t, err, "23505", "second default gate in org")
	_, err = pool.Exec(ctx, gate, f.org, "g1", false)
	expectCode(t, err, "23505", "gate name reused in org")
	if _, err := pool.Exec(ctx, gate, g.org, "g1", true); err != nil {
		t.Errorf("same gate name and default in another org: %v", err)
	}

	prof := "INSERT INTO quality_profiles (organization_id, name, language, is_default) VALUES ($1,$2,$3,$4)"
	if _, err := pool.Exec(ctx, prof, f.org, "p1", "go", true); err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx, prof, f.org, "p2", "go", true)
	expectCode(t, err, "23505", "second default profile for language")
	if _, err := pool.Exec(ctx, prof, f.org, "p2", "java", true); err != nil {
		t.Errorf("default profile for other language: %v", err)
	}
	if _, err := pool.Exec(ctx, prof, g.org, "p1", "go", true); err != nil {
		t.Errorf("default profile in other org: %v", err)
	}

	hook := "INSERT INTO webhooks (organization_id, url, secret_ciphertext) VALUES ($1,'http://x','\\x00')"
	if _, err := pool.Exec(ctx, hook, f.org); err != nil {
		t.Errorf("webhook: %v", err)
	}
	_, err = pool.Exec(ctx, "INSERT INTO webhooks (url) VALUES ('http://x')")
	expectCode(t, err, "23502", "webhook without organization")
}

func TestUserIdentityCaseInsensitive(t *testing.T) {
	ctx, pool := migrated(t)
	if _, err := pool.Exec(ctx, "INSERT INTO users (login, email) VALUES ('Alice','A@x.com')"); err != nil {
		t.Fatal(err)
	}
	_, err := pool.Exec(ctx, "INSERT INTO users (login) VALUES ('alice')")
	expectCode(t, err, "23505", "login differing in case")
	_, err = pool.Exec(ctx, "INSERT INTO users (login, email) VALUES ('bob','a@X.com')")
	expectCode(t, err, "23505", "email differing in case")
	for _, l := range []string{"carol", "dave"} {
		if _, err := pool.Exec(ctx, "INSERT INTO users (login) VALUES ($1)", l); err != nil {
			t.Errorf("users without email: %v", err)
		}
	}
}

func TestPermissionsUnique(t *testing.T) {
	ctx, pool := migrated(t)
	f := seed(t, ctx, pool, "o1")
	var uid, gid int64
	_ = pool.QueryRow(ctx, "INSERT INTO users (login) VALUES ('u') RETURNING id").Scan(&uid)
	_ = pool.QueryRow(ctx, "INSERT INTO groups (name) VALUES ('g') RETURNING id").Scan(&gid)
	ins := "INSERT INTO permissions (user_id, group_id, project_id, permission) VALUES ($1,$2,$3,$4)"
	var nilID *int64
	var pid *int64 = &f.project
	// Global (NULL project) duplicates must be rejected too.
	if _, err := pool.Exec(ctx, ins, uid, nilID, nilID, "admin"); err != nil {
		t.Fatal(err)
	}
	_, err := pool.Exec(ctx, ins, uid, nilID, nilID, "admin")
	expectCode(t, err, "23505", "duplicate global user permission")
	if _, err := pool.Exec(ctx, ins, uid, nilID, pid, "admin"); err != nil {
		t.Errorf("project-scoped: %v", err)
	}
	_, err = pool.Exec(ctx, ins, uid, nilID, pid, "admin")
	expectCode(t, err, "23505", "duplicate project user permission")
	if _, err := pool.Exec(ctx, ins, nilID, gid, nilID, "admin"); err != nil {
		t.Errorf("group permission: %v", err)
	}
	_, err = pool.Exec(ctx, ins, nilID, gid, nilID, "admin")
	expectCode(t, err, "23505", "duplicate group permission")
	_, err = pool.Exec(ctx, ins, uid, gid, nilID, "x")
	expectCode(t, err, "23514", "both user and group")
	_, err = pool.Exec(ctx, ins, nilID, nilID, nilID, "x")
	expectCode(t, err, "23514", "neither user nor group")
}

// Every foreign-key column must be the leading column of some index.
func TestForeignKeysIndexed(t *testing.T) {
	ctx, pool := migrated(t)
	rows, err := pool.Query(ctx, `
		SELECT c.conrelid::regclass::text, c.conname FROM pg_constraint c
		JOIN pg_class r ON r.oid = c.conrelid
		WHERE c.contype='f' AND r.relispartition = false
		  AND NOT EXISTS (
			SELECT 1 FROM pg_index i
			WHERE i.indrelid = c.conrelid
			  AND (i.indkey::int2[])[0:array_length(c.conkey,1)-1] = c.conkey)
		ORDER BY 1,2`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var missing []string
	for rows.Next() {
		var tbl, name string
		_ = rows.Scan(&tbl, &name)
		missing = append(missing, tbl+"."+name)
	}
	if len(missing) > 0 {
		t.Errorf("foreign keys without a covering index: %s", strings.Join(missing, ", "))
	}
}
