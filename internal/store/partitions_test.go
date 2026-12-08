package store

import (
	"testing"
	"time"
)

func TestEnsurePartitions(t *testing.T) {
	ctx, pool := migrated(t)
	month := time.Now().UTC().Format("2006_01")

	// Migration already created the monthly partitions, so a second run is a no-op.
	for i := 0; i < 2; i++ {
		rep, err := EnsurePartitions(ctx, pool)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Created != 0 || rep.Warnings() != 0 {
			t.Fatalf("run %d: %+v, want nothing created and no warnings", i, rep)
		}
	}

	var measuresPart, auditPart string
	if err := pool.QueryRow(ctx, "INSERT INTO measures (project_id, analysis_id, metric) VALUES (1,1,'m') RETURNING tableoid::regclass::text").Scan(&measuresPart); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "INSERT INTO audit_events (action) VALUES ('a') RETURNING tableoid::regclass::text").Scan(&auditPart); err != nil {
		t.Fatal(err)
	}
	if measuresPart != "measures_"+month || auditPart != "audit_events_"+month {
		t.Errorf("rows landed in %s and %s, want monthly partitions for %s", measuresPart, auditPart, month)
	}

	// Dropping a future partition is repaired (and reported as created).
	if _, err := pool.Exec(ctx, "DROP TABLE measures_"+time.Now().UTC().AddDate(0, 2, 0).Format("2006_01")); err != nil {
		t.Fatal(err)
	}
	rep, err := EnsurePartitions(ctx, pool)
	if err != nil || rep.Created != 1 {
		t.Fatalf("repair: %+v %v", rep, err)
	}

	// A row far in the future lands in DEFAULT and is reported.
	var part string
	if err := pool.QueryRow(ctx, "INSERT INTO measures (recorded_at, project_id, analysis_id, metric) VALUES (now() + interval '10 years',1,1,'m') RETURNING tableoid::regclass::text").Scan(&part); err != nil {
		t.Fatal(err)
	}
	if part != "measures_default" {
		t.Fatalf("far-future row in %s, want measures_default", part)
	}
	rep, err = EnsurePartitions(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Warnings() != 1 || rep.Overflow["measures"] != 1 {
		t.Errorf("report %+v, want one overflow warning for measures", rep)
	}
}

func TestEnsurePartitionsSkipsMonthBlockedByDefaultRows(t *testing.T) {
	ctx, pool := migrated(t)
	// Park a row in DEFAULT for a month that has no partition yet, then ask for it.
	if _, err := pool.Exec(ctx, "DROP TABLE audit_events_"+time.Now().UTC().AddDate(0, 3, 0).Format("2006_01")); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO audit_events (occurred_at, action) VALUES (now() + interval '3 months','late')"); err != nil {
		t.Fatal(err)
	}
	rep, err := EnsurePartitions(ctx, pool)
	if err != nil {
		t.Fatalf("a blocked month must warn, not fail startup: %v", err)
	}
	if rep.Overflow["audit_events"] != 1 {
		t.Errorf("report %+v, want overflow for audit_events", rep)
	}
}
