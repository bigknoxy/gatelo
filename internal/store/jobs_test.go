package store

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const lease = time.Minute

func jobState(t *testing.T, pool *pgxpool.Pool, id int64) (status string, attempts int, lastErr *string, lockedBy *string) {
	t.Helper()
	err := pool.QueryRow(context.Background(),
		"SELECT status, attempts, last_error, locked_by FROM jobs WHERE id=$1", id).Scan(&status, &attempts, &lastErr, &lockedBy)
	if err != nil {
		t.Fatal(err)
	}
	return
}

func expire(t *testing.T, pool *pgxpool.Pool, id int64) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		"UPDATE jobs SET locked_at = now() - interval '1 hour' WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
}

func TestQueueLifecycle(t *testing.T) {
	ctx, pool := migrated(t)
	q := NewQueue(pool)
	if _, err := q.Claim(ctx, "w", lease); !errors.Is(err, ErrNoJob) {
		t.Fatalf("empty claim: %v", err)
	}
	id, err := q.Enqueue(ctx, "ingest", []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	j, err := q.Claim(ctx, "w", lease)
	if err != nil || j.ID != id || j.Attempts != 1 || j.Kind != "ingest" || string(j.Payload) != `{"a": 1}` {
		t.Fatalf("claim: %+v %v", j, err)
	}
	if err := q.Complete(ctx, id, "w", j.Attempts); err != nil {
		t.Fatal(err)
	}
	if err := q.Complete(ctx, id, "w", j.Attempts); !errors.Is(err, ErrLostLease) {
		t.Errorf("completing a done job: %v, want ErrLostLease", err)
	}
	if st, _, _, by := jobState(t, pool, id); st != "done" || by != nil {
		t.Errorf("status=%s locked_by=%v", st, by)
	}
}

func TestFailRequeuesWithBackoffThenFails(t *testing.T) {
	ctx, pool := migrated(t)
	q := NewQueue(pool)
	id, _ := q.Enqueue(ctx, "x", nil)
	if _, err := pool.Exec(ctx, "UPDATE jobs SET max_attempts=2 WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	j, err := q.Claim(ctx, "w", lease)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Fail(ctx, id, "w", j.Attempts, errors.New("boom")); err != nil {
		t.Fatal(err)
	}
	if st, _, _, _ := jobState(t, pool, id); st != "queued" {
		t.Fatalf("after first fail status=%s", st)
	}
	// run_at must be in the future: attempt 1 backs off 1-2s (base 2s, jitter 50-100%).
	var secs float64
	if err := pool.QueryRow(ctx, "SELECT extract(epoch FROM run_at - now()) FROM jobs WHERE id=$1", id).Scan(&secs); err != nil {
		t.Fatal(err)
	}
	if secs < 0.3 || secs > 2.1 {
		t.Errorf("run_at is %.2fs in the future, want within (0.3, 2.1)", secs)
	}
	// Not overwriting run_at: an immediate claim must find nothing.
	if _, err := q.Claim(ctx, "w", lease); !errors.Is(err, ErrNoJob) {
		t.Fatalf("claim right after fail: %v, want ErrNoJob", err)
	}
	if _, err := pool.Exec(ctx, "UPDATE jobs SET run_at=now() WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	j, err = q.Claim(ctx, "w", lease)
	if err != nil || j.Attempts != 2 {
		t.Fatalf("second claim: %+v %v", j, err)
	}
	if err := q.Fail(ctx, id, "w", j.Attempts, errors.New("boom2")); err != nil {
		t.Fatal(err)
	}
	st, _, lastErr, _ := jobState(t, pool, id)
	if st != "failed" || lastErr == nil || *lastErr != "boom2" {
		t.Errorf("status=%s err=%v", st, lastErr)
	}
}

func TestFutureRunAtNotClaimed(t *testing.T) {
	ctx, pool := migrated(t)
	q := NewQueue(pool)
	id, _ := q.Enqueue(ctx, "x", nil)
	if _, err := pool.Exec(ctx, "UPDATE jobs SET run_at = now() + interval '1 hour' WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Claim(ctx, "w", lease); !errors.Is(err, ErrNoJob) {
		t.Fatalf("future job claimed: %v", err)
	}
}

func TestClaimOrderByRunAtThenID(t *testing.T) {
	ctx, pool := migrated(t)
	q := NewQueue(pool)
	a, _ := q.Enqueue(ctx, "x", nil) // later run_at
	b, _ := q.Enqueue(ctx, "x", nil) // earliest
	c, _ := q.Enqueue(ctx, "x", nil) // same run_at as d, lower id
	d, _ := q.Enqueue(ctx, "x", nil)
	for id, off := range map[int64]string{a: "10 minutes", b: "30 minutes", c: "20 minutes", d: "20 minutes"} {
		if _, err := pool.Exec(ctx, "UPDATE jobs SET run_at = now() - $2::interval WHERE id=$1", id, off); err != nil {
			t.Fatal(err)
		}
	}
	// c and d must share run_at exactly.
	if _, err := pool.Exec(ctx, "UPDATE jobs SET run_at=(SELECT run_at FROM jobs WHERE id=$1) WHERE id=$2", c, d); err != nil {
		t.Fatal(err)
	}
	var got []int64
	for range 4 {
		j, err := q.Claim(ctx, "w", lease)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, j.ID)
	}
	want := []int64{b, c, d, a}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order %v want %v", got, want)
		}
	}
}

func TestClaimKindFilter(t *testing.T) {
	ctx, pool := migrated(t)
	q := NewQueue(pool)
	_, _ = q.Enqueue(ctx, "a", nil)
	idB, _ := q.Enqueue(ctx, "b", nil)
	if _, err := q.Claim(ctx, "w", lease, "c"); !errors.Is(err, ErrNoJob) {
		t.Fatalf("unrelated kind: %v", err)
	}
	j, err := q.Claim(ctx, "w", lease, "c", "b")
	if err != nil || j.ID != idB {
		t.Fatalf("kind filter: %+v %v", j, err)
	}
	j, err = q.Claim(ctx, "w", lease) // no filter: anything
	if err != nil || j.Kind != "a" {
		t.Fatalf("unfiltered: %+v %v", j, err)
	}
}

func TestStaleRunningJobReclaimed(t *testing.T) {
	ctx, pool := migrated(t)
	q := NewQueue(pool)
	id, _ := q.Enqueue(ctx, "x", nil)
	first, _ := q.Claim(ctx, "dead", lease)
	// Lease not expired: not claimable.
	if _, err := q.Claim(ctx, "live", lease); !errors.Is(err, ErrNoJob) {
		t.Fatalf("live lease reclaimed: %v", err)
	}
	expire(t, pool, id)
	j, err := q.Claim(ctx, "live", lease)
	if err != nil || j.ID != id || j.Attempts != first.Attempts+1 {
		t.Fatalf("reclaim: %+v %v", j, err)
	}
	if st, n, _, by := jobState(t, pool, id); st != "running" || n != 2 || by == nil || *by != "live" {
		t.Errorf("state %s %d %v", st, n, by)
	}
}

func TestReclaimPastMaxAttemptsFails(t *testing.T) {
	ctx, pool := migrated(t)
	q := NewQueue(pool)
	id, _ := q.Enqueue(ctx, "x", nil)
	_, _ = pool.Exec(ctx, "UPDATE jobs SET max_attempts=1 WHERE id=$1", id)
	j, _ := q.Claim(ctx, "dead", lease)
	expire(t, pool, id)
	if _, err := q.Claim(ctx, "live", lease); !errors.Is(err, ErrNoJob) {
		t.Fatalf("exhausted job claimed: %v", err)
	}
	st, n, lastErr, by := jobState(t, pool, id)
	if st != "failed" || n != 1 || by != nil || lastErr == nil || !strings.Contains(*lastErr, "lease") {
		t.Errorf("state %s %d err=%v by=%v", st, n, lastErr, by)
	}
	if err := q.Complete(ctx, id, "dead", j.Attempts); !errors.Is(err, ErrLostLease) {
		t.Errorf("complete after lease failure: %v", err)
	}
}

func TestStaleWorkerFenced(t *testing.T) {
	ctx, pool := migrated(t)
	q := NewQueue(pool)
	id, _ := q.Enqueue(ctx, "x", nil)
	old, _ := q.Claim(ctx, "old", lease)
	expire(t, pool, id)
	cur, err := q.Claim(ctx, "new", lease)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Complete(ctx, id, "old", old.Attempts); !errors.Is(err, ErrLostLease) {
		t.Errorf("stale Complete: %v", err)
	}
	if err := q.Fail(ctx, id, "old", old.Attempts, errors.New("late")); !errors.Is(err, ErrLostLease) {
		t.Errorf("stale Fail: %v", err)
	}
	if err := q.Heartbeat(ctx, id, "old", old.Attempts); !errors.Is(err, ErrLostLease) {
		t.Errorf("stale Heartbeat: %v", err)
	}
	// Same worker name, stale attempt number, is also fenced.
	if err := q.Complete(ctx, id, "new", old.Attempts); !errors.Is(err, ErrLostLease) {
		t.Errorf("stale attempt Complete: %v", err)
	}
	st, n, lastErr, by := jobState(t, pool, id)
	if st != "running" || n != 2 || by == nil || *by != "new" || lastErr != nil {
		t.Fatalf("stale worker changed state: %s %d %v %v", st, n, lastErr, by)
	}
	if err := q.Complete(ctx, id, "new", cur.Attempts); err != nil {
		t.Errorf("current worker Complete: %v", err)
	}
}

func TestHeartbeatExtendsLease(t *testing.T) {
	ctx, pool := migrated(t)
	q := NewQueue(pool)
	id, _ := q.Enqueue(ctx, "x", nil)
	j, _ := q.Claim(ctx, "w", lease)
	expire(t, pool, id)
	if err := q.Heartbeat(ctx, id, "w", j.Attempts); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Claim(ctx, "other", lease); !errors.Is(err, ErrNoJob) {
		t.Fatalf("heartbeated job reclaimed: %v", err)
	}
}

func TestLastErrorTruncated(t *testing.T) {
	ctx, pool := migrated(t)
	q := NewQueue(pool)
	id, _ := q.Enqueue(ctx, "x", nil)
	j, _ := q.Claim(ctx, "w", lease)
	msg := strings.Repeat("é", 20000) + "\x00bad\xff"
	if err := q.Fail(ctx, id, "w", j.Attempts, errors.New(msg)); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = pool.QueryRow(ctx, "SELECT octet_length(last_error) FROM jobs WHERE id=$1", id).Scan(&n)
	if n == 0 || n > MaxLastError {
		t.Errorf("last_error bytes=%d, want 1..%d", n, MaxLastError)
	}
}

func TestBackoffBoundedAndNoOverflow(t *testing.T) {
	for _, attempts := range []int{-5, 0, 1, 2, 5, 10, 63, 64, 1000, 1 << 30} {
		for _, jitter := range []func(int64) int64{func(int64) int64 { return 0 }, func(n int64) int64 { return n - 1 }} {
			d := backoff(attempts, jitter)
			if d <= 0 || d > MaxBackoff {
				t.Errorf("backoff(%d)=%v out of (0, %v]", attempts, d, MaxBackoff)
			}
		}
	}
	if d := backoff(1<<30, func(n int64) int64 { return n - 1 }); d != MaxBackoff {
		t.Errorf("huge attempts should hit the cap, got %v", d)
	}
	if backoff(2, func(int64) int64 { return 0 }) >= backoff(6, func(int64) int64 { return 0 }) {
		t.Error("backoff must grow with attempts")
	}
}

func TestConcurrentClaimersNeverShareJob(t *testing.T) {
	ctx, pool := migrated(t)
	q := NewQueue(pool)
	const jobs, workers = 200, 8
	for i := 0; i < jobs; i++ {
		if _, err := q.Enqueue(ctx, "k", nil); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	seen := map[int64]int{}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				j, err := q.Claim(ctx, "worker", lease)
				if errors.Is(err, ErrNoJob) {
					return
				}
				if err != nil {
					t.Error(err)
					return
				}
				if j.Attempts != 1 {
					t.Errorf("job %d attempts=%d", j.ID, j.Attempts)
				}
				mu.Lock()
				seen[j.ID]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(seen) != jobs {
		t.Errorf("claimed %d distinct jobs, want %d", len(seen), jobs)
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("job %d claimed %d times", id, n)
		}
	}
	var running, bad int
	_ = pool.QueryRow(ctx, "SELECT count(*) FILTER (WHERE status='running'), count(*) FILTER (WHERE status='running' AND attempts<>1) FROM jobs").Scan(&running, &bad)
	if running != jobs || bad != 0 {
		t.Errorf("running=%d (want %d), attempts!=1: %d", running, jobs, bad)
	}
}
