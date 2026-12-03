package store

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// MaxLastError is the most bytes of an error message kept in jobs.last_error.
	MaxLastError = 8 << 10
	// MaxBackoff caps the delay before a failed job is retried.
	MaxBackoff = 15 * time.Minute

	backoffBase = 2 * time.Second
)

// Job is a unit of queued work. Attempts is the fencing token: pass it, with the
// worker name, to Heartbeat, Complete and Fail.
type Job struct {
	ID          int64
	Kind        string
	Payload     []byte
	Attempts    int
	MaxAttempts int
}

var (
	// ErrNoJob is returned by Claim when nothing is runnable.
	ErrNoJob = errors.New("no job available")
	// ErrLostLease is returned when the caller no longer owns the job: it was
	// reclaimed by another worker, failed by lease expiry, or already finished.
	// Nothing was changed.
	ErrLostLease = errors.New("job lease lost")
)

// Queue is a PostgreSQL-backed job queue using FOR UPDATE SKIP LOCKED.
type Queue struct{ pool *pgxpool.Pool }

// NewQueue returns a queue over pool.
func NewQueue(pool *pgxpool.Pool) *Queue { return &Queue{pool: pool} }

// Enqueue adds a job; payload must be valid JSON (nil becomes {}).
func (q *Queue) Enqueue(ctx context.Context, kind string, payload []byte) (int64, error) {
	if payload == nil {
		payload = []byte("{}")
	}
	var id int64
	err := q.pool.QueryRow(ctx,
		`INSERT INTO jobs (kind, payload) VALUES ($1, $2::jsonb) RETURNING id`, kind, string(payload)).Scan(&id)
	return id, err
}

// Claim atomically takes the oldest runnable job (ordered by run_at, then id),
// marking it running with a lease and incrementing attempts. A running job whose
// lease has expired (locked_at + lease) is runnable again; if it already used
// max_attempts it is marked failed instead. kinds optionally restricts the job
// kinds claimed. Returns ErrNoJob when nothing is runnable. The worker must call
// Heartbeat more often than lease while it works.
func (q *Queue) Claim(ctx context.Context, worker string, lease time.Duration, kinds ...string) (*Job, error) {
	if lease <= 0 {
		return nil, errors.New("claim: lease must be positive")
	}
	var kindFilter []string
	if len(kinds) > 0 {
		kindFilter = kinds
	}
	// Exhausted jobs whose worker died would otherwise sit 'running' forever.
	if _, err := q.pool.Exec(ctx, `
		UPDATE jobs SET status='failed', finished_at=now(), locked_at=NULL, locked_by=NULL,
		  last_error=left(coalesce(last_error || E'\n', ''), $1) || 'lease expired after final attempt'
		WHERE id IN (
			SELECT id FROM jobs
			WHERE status='running' AND attempts >= max_attempts
			  AND locked_at + lease_ms * interval '1 millisecond' <= now()
			FOR UPDATE SKIP LOCKED)`, MaxLastError/5); err != nil {
		return nil, fmt.Errorf("fail exhausted jobs: %w", err)
	}
	j := &Job{}
	var payload string
	err := q.pool.QueryRow(ctx, `
		UPDATE jobs SET status='running', attempts=attempts+1, locked_at=now(), locked_by=$1, lease_ms=$2
		WHERE id = (
			SELECT id FROM jobs
			WHERE ($3::text[] IS NULL OR kind = ANY($3))
			  AND ((status='queued' AND run_at <= now())
			    OR (status='running' AND attempts < max_attempts
			        AND locked_at + lease_ms * interval '1 millisecond' <= now()))
			ORDER BY run_at, id
			FOR UPDATE SKIP LOCKED
			LIMIT 1)
		RETURNING id, kind, payload::text, attempts, max_attempts`,
		worker, lease.Milliseconds(), kindFilter).
		Scan(&j.ID, &j.Kind, &payload, &j.Attempts, &j.MaxAttempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoJob
	}
	if err != nil {
		return nil, err
	}
	j.Payload = []byte(payload)
	return j, nil
}

// Heartbeat extends the lease of a job the caller still owns.
func (q *Queue) Heartbeat(ctx context.Context, id int64, worker string, attempt int) error {
	return q.fenced(ctx, id, `UPDATE jobs SET locked_at=now()
		WHERE id=$1 AND status='running' AND locked_by=$2 AND attempts=$3`, worker, attempt)
}

// Complete marks a running job done. It returns ErrLostLease if the caller no
// longer owns the job.
func (q *Queue) Complete(ctx context.Context, id int64, worker string, attempt int) error {
	return q.fenced(ctx, id, `UPDATE jobs SET status='done', finished_at=now(), locked_at=NULL, locked_by=NULL
		WHERE id=$1 AND status='running' AND locked_by=$2 AND attempts=$3`, worker, attempt)
}

// Fail records an error. The job is requeued with capped exponential backoff and
// jitter until max_attempts is reached, after which it becomes failed. It returns
// ErrLostLease if the caller no longer owns the job.
func (q *Queue) Fail(ctx context.Context, id int64, worker string, attempt int, cause error) error {
	msg := ""
	if cause != nil {
		msg = truncateError(cause.Error())
	}
	delay := backoff(attempt, rand.Int64N)
	return q.fenced(ctx, id, `
		UPDATE jobs SET
		  last_error=$4, locked_at=NULL, locked_by=NULL,
		  status = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'queued' END,
		  finished_at = CASE WHEN attempts >= max_attempts THEN now() ELSE NULL END,
		  run_at = CASE WHEN attempts >= max_attempts THEN run_at
		                ELSE now() + make_interval(secs => $5::float8) END
		WHERE id=$1 AND status='running' AND locked_by=$2 AND attempts=$3`,
		worker, attempt, msg, delay.Seconds())
}

func (q *Queue) fenced(ctx context.Context, id int64, sql, worker string, attempt int, extra ...any) error {
	args := append([]any{id, worker, attempt}, extra...)
	tag, err := q.pool.Exec(ctx, sql, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("job %d (worker %q, attempt %d): %w", id, worker, attempt, ErrLostLease)
	}
	return nil
}

// backoff returns the retry delay after the given attempt: base*2^(attempt-1), capped
// at MaxBackoff, then jittered into [d/2, d]. jitter(n) must return a value in
// [0, n). The shift is bounded so it cannot overflow.
func backoff(attempts int, jitter func(int64) int64) time.Duration {
	exp := min(max(attempts-1, 0), 20)
	d := min(backoffBase<<exp, MaxBackoff)
	half := int64(d / 2)
	return time.Duration(half + jitter(half+1))
}

// truncateError keeps msg within MaxLastError bytes of valid UTF-8 without NULs
// (PostgreSQL text rejects both).
func truncateError(msg string) string {
	msg = strings.ToValidUTF8(strings.ReplaceAll(msg, "\x00", ""), "�")
	if len(msg) <= MaxLastError {
		return msg
	}
	cut := MaxLastError
	for cut > 0 && !isRuneStart(msg[cut]) {
		cut--
	}
	return msg[:cut]
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }
