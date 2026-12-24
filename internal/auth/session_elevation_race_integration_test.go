package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// elevationLockTrace calls beforeLock once, just before the elevation query
// that locks the session row is sent, with the backend that will wait for it.
type elevationLockTrace struct {
	once       sync.Once
	beforeLock func(backend uint32)
}

func (trace *elevationLockTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "oidc_identity_id IS NOT NULL") && strings.HasSuffix(strings.TrimSpace(data.SQL), "FOR UPDATE") {
		trace.once.Do(func() { trace.beforeLock(conn.PgConn().PID()) })
	}
	return ctx
}
func (*elevationLockTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// commitHoldTrace holds a competitor that has written the session row at its
// commit, so its row lock is held until release closes.
type commitHoldTrace struct {
	once          sync.Once
	wrote         bool
	held, release chan struct{}
}

func (trace *commitHoldTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "UPDATE sessions SET") {
		trace.wrote = true
	}
	if trace.wrote && strings.EqualFold(data.SQL, "commit") {
		trace.once.Do(func() {
			close(trace.held)
			select {
			case <-trace.release:
			case <-ctx.Done():
			}
		})
	}
	return ctx
}
func (*commitHoldTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func elevationTracedPool(ctx context.Context, t *testing.T, h *testdb.Harness, tracer pgx.QueryTracer) *pgxpool.Pool {
	t.Helper()
	config := h.ApplicationPool().Config().Copy()
	config.MaxConns = 1
	config.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// End now judges the window by database time read after it holds the session
// row. Each competitor begins after End now's transaction has begun, commits
// while End now waits for the row, and so writes a time later than any End now
// could have read before the wait.
func TestEndSessionElevationJudgesTheWindowAfterItsRowLock(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		// competitor writes the session row in one transaction on pool.
		competitor func(context.Context, *pgxpool.Pool, OIDCGeneralSessionV1) error
		wantErr    error
		wantAudits int
	}{
		{
			name: "behind another End now",
			competitor: func(ctx context.Context, pool *pgxpool.Pool, minted OIDCGeneralSessionV1) error {
				_, err := NewStore(pool).EndSessionElevation(ctx, minted.Credentials.SessionToken, minted.Credentials.CSRFToken)
				return err
			},
			wantAudits: 1,
		},
		{
			name: "behind a step-up",
			competitor: func(ctx context.Context, pool *pgxpool.Pool, minted OIDCGeneralSessionV1) error {
				return storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
					session := uuid.MustParse(minted.Session.ID)
					var identity uuid.UUID
					var generation int64
					if err := tx.QueryRow(ctx, `SELECT oidc_identity_id, proof_generation FROM sessions WHERE id = $1`, session).Scan(&identity, &generation); err != nil {
						return err
					}
					now, err := storepkg.DatabaseNow(ctx, tx)
					if err != nil {
						return err
					}
					return RecordIdentityProviderStepUpTx(ctx, tx, uuid.MustParse(minted.Session.UserID), session, identity, generation, now)
				})
			},
			wantAudits: 1,
		},
		{
			name: "behind the session's expiry",
			competitor: func(ctx context.Context, pool *pgxpool.Pool, minted OIDCGeneralSessionV1) error {
				return storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
					_, err := tx.Exec(ctx, `UPDATE sessions SET idle_expires_at = clock_timestamp() WHERE id = $1`, minted.Session.ID)
					return err
				})
			},
			wantErr: ErrSessionUnavailable,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			h := startSSOSessionSchema(t)
			minted := firstSSOOwner(t, h)
			session := uuid.MustParse(minted.Session.ID)

			hold := &commitHoldTrace{held: make(chan struct{}), release: make(chan struct{})}
			competitorPool := elevationTracedPool(ctx, t, h, hold)
			competitor := make(chan error, 1)
			waited := make(chan error, 1)
			fired := false
			trace := &elevationLockTrace{beforeLock: func(backend uint32) {
				fired = true
				finished := make(chan struct{})
				go func() {
					defer close(finished)
					competitor <- test.competitor(ctx, competitorPool, minted)
				}()
				select {
				case <-hold.held:
				case <-finished: // it failed before its commit and holds nothing
					waited <- errors.New("the competitor never held the session row")
					return
				case <-ctx.Done():
				}
				go func() {
					defer close(hold.release)
					waited <- waitForRowLockWaiter(ctx, h, backend)
				}()
			}}
			ended, err := NewStore(elevationTracedPool(ctx, t, h, trace)).EndSessionElevation(ctx, minted.Credentials.SessionToken, minted.Credentials.CSRFToken)
			if !fired {
				t.Fatalf("End now never reached its session row lock: %v", err)
			}
			if competitorErr := <-competitor; competitorErr != nil {
				t.Fatalf("competitor: %v", competitorErr)
			}
			if waitErr := <-waited; waitErr != nil {
				t.Fatalf("End now did not wait for the session row: %v", waitErr)
			}
			if !errors.Is(err, test.wantErr) || ended.ElevatedUntil != nil {
				t.Fatalf("End now = %#v, %v; want a closed window, %v", ended, err, test.wantErr)
			}
			if n := elevationEndedAudits(t, h, session); n != test.wantAudits {
				t.Fatalf("audits = %d, want %d", n, test.wantAudits)
			}
			if test.wantErr != nil {
				return
			}
			after, err := NewStore(h.ApplicationPool()).SessionElevation(ctx, minted.Credentials.SessionToken, minted.Credentials.CSRFToken)
			if err != nil || after.ElevatedUntil != nil {
				t.Fatalf("window after End now = %#v, %v; want closed", after, err)
			}
		})
	}
}

// waitForRowLockWaiter returns once backend is blocked by another backend.
func waitForRowLockWaiter(ctx context.Context, h *testdb.Harness, backend uint32) error {
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1::bigint::integer)) > 0`, int64(backend)).Scan(&blocked); err != nil {
			return err
		}
		if blocked {
			return nil
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return fmt.Errorf("backend %d never waited: %w", backend, ctx.Err())
		}
	}
}
