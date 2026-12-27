package retention

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type runtimeQueryKey struct{}

// Trace only observes actual driver results and optionally pauses AFTER a
// successful user-row lock. It does not supply rows or authority decisions.
type runtimeAuthorityTrace struct {
	pauseUser bool
	paused    chan struct{}
	release   chan struct{}
	once      sync.Once
	mu        sync.Mutex
	states    []string
}

func (tr *runtimeAuthorityTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, runtimeQueryKey{}, strings.Join(strings.Fields(d.SQL), " "))
}
func (tr *runtimeAuthorityTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	var pgErr *pgconn.PgError
	if errors.As(d.Err, &pgErr) {
		tr.mu.Lock()
		tr.states = append(tr.states, pgErr.Code)
		tr.mu.Unlock()
	}
	if sql, _ := ctx.Value(runtimeQueryKey{}).(string); tr.pauseUser && d.Err == nil && sql == "SELECT id FROM users WHERE id=$1 FOR UPDATE" {
		tr.once.Do(func() {
			close(tr.paused)
			select {
			case <-tr.release:
			case <-ctx.Done():
			}
		})
	}
}
func (tr *runtimeAuthorityTrace) deadlocked() bool {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for _, state := range tr.states {
		if state == "40P01" {
			return true
		}
	}
	return false
}

type runtimeRaceFixture struct {
	ctx                                context.Context
	cancel                             context.CancelFunc
	h                                  *testdb.Harness
	user, session, owner, ownerSession uuid.UUID
	request                            RuntimePolicyUpdateRequest
}

func newRuntimeRaceFixture(t *testing.T) *runtimeRaceFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	service := NewRuntimePolicyService(h.ApplicationPool(), &recordingRuntimePolicyAppender{})
	if err := service.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	user, session := seedRuntimePolicyOwner(ctx, t, h, "admin", true)
	owner, ownerSession := seedRuntimePolicyOwner(ctx, t, h, "owner", true)
	p := ProtocolRuntimePolicy()
	request, err := NewRuntimePolicyUpdateRequest(user.String(), session.String(), 1, "runtime-lock-order-proof", RuntimePolicySelection{RawEvidenceRetentionDays: p.RawEvidenceRetentionDays, HistoryRetentionDays: p.HistoryRetentionDays, MaintenanceCadenceSeconds: p.MaintenanceCadenceSeconds, MaintenanceBatchSize: p.MaintenanceBatchSize})
	if err != nil {
		t.Fatal(err)
	}
	return &runtimeRaceFixture{ctx: ctx, cancel: cancel, h: h, user: user, session: session, owner: owner, ownerSession: ownerSession, request: request}
}
func (f *runtimeRaceFixture) pool(t *testing.T, tr *runtimeAuthorityTrace) (*pgxpool.Pool, int) {
	t.Helper()
	cfg := f.h.ApplicationPool().Config()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	cfg.ConnConfig.Tracer = tr
	pool, err := pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.cancel(); pool.Close() })
	var pid int
	if err := pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pool, pid
}
func runtimeWaitForBlocker(t *testing.T, f *runtimeRaceFixture, waiter, holder int) {
	t.Helper()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var blocked bool
		if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT $2=ANY(pg_blocking_pids($1))`, waiter, holder).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			t.Logf("exact retention backend %d blocked by %d", waiter, holder)
			return
		}
		select {
		case <-tick.C:
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		}
	}
}
func runtimeAwait(t *testing.T, f *runtimeRaceFixture, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
		return f.ctx.Err()
	}
}

// Run on the tied accepted user-first auth overlay. Public Read/Preview/Update
// and access.Disable own their real transactions. The old fresh join retains
// session->user while reads/lifecycle hold user->session: actual 40P01 is traced
// before public error classification can hide it as an unavailable/forbidden.
func TestRuntimeRetentionReadFreshUpdateAndLifecycleUseUserFirstOrder(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"read", "preview", "lifecycle"} {
		t.Run(operation, func(t *testing.T) {
			f := newRuntimeRaceFixture(t)
			readTrace := &runtimeAuthorityTrace{pauseUser: operation != "lifecycle", paused: make(chan struct{}), release: make(chan struct{})}
			writeTrace := &runtimeAuthorityTrace{}
			reader, readerPID := f.pool(t, readTrace)
			writer, writerPID := f.pool(t, writeTrace)
			readService := NewRuntimePolicyService(reader, &recordingRuntimePolicyAppender{})
			writeService := NewRuntimePolicyService(writer, &recordingRuntimePolicyAppender{})
			readDone, writeDone := make(chan error, 1), make(chan error, 1)
			if operation == "lifecycle" {
				if _, err := f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION pause_retention_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared(1975301); RETURN NEW; END $$; CREATE TRIGGER pause_retention_lifecycle BEFORE UPDATE ON users FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state) EXECUTE FUNCTION pause_retention_lifecycle()`); err != nil {
					t.Fatal(err)
				}
				gate, err := f.h.AdminPool().Acquire(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer gate.Release()
				if _, err := gate.Exec(f.ctx, `SELECT pg_advisory_lock(1975301)`); err != nil {
					t.Fatal(err)
				}
				defer func() { _, _ = gate.Exec(f.ctx, `SELECT pg_advisory_unlock(1975301)`) }()
				lifecycle := access.NewService(reader, audit.NewPostgresAppender())
				go func() {
					readDone <- lifecycle.ChangeLifecycle(f.ctx, auth.Session{UserID: f.owner.String(), ID: f.ownerSession.String(), Scope: authz.GeneralSession}, f.user.String(), access.Disable)
				}()
				runtimeWaitForBlocker(t, f, readerPID, int(gate.Conn().PgConn().PID()))
				go func() { _, err := writeService.Update(f.ctx, f.request); writeDone <- err }()
				runtimeWaitForBlocker(t, f, writerPID, readerPID)
				if _, err := gate.Exec(f.ctx, `SELECT pg_advisory_unlock(1975301)`); err != nil {
					t.Fatal(err)
				}
			} else {
				go func() {
					var err error
					if operation == "read" {
						_, err = readService.ReadForOwner(f.ctx, f.user.String(), f.session.String())
					} else {
						_, err = readService.PreviewForOwner(f.ctx, f.user.String(), f.session.String())
					}
					readDone <- err
				}()
				select {
				case <-readTrace.paused:
				case <-f.ctx.Done():
					t.Fatal(f.ctx.Err())
				}
				go func() { _, err := writeService.Update(f.ctx, f.request); writeDone <- err }()
				runtimeWaitForBlocker(t, f, writerPID, readerPID)
				close(readTrace.release)
			}
			readErr, writeErr := runtimeAwait(t, f, readDone), runtimeAwait(t, f, writeDone)
			if readTrace.deadlocked() || writeTrace.deadlocked() {
				t.Errorf("actual retention %s cycle SQLSTATE 40P01: reader=%d writer=%d read=%v write=%v", operation, readerPID, writerPID, readErr, writeErr)
			}
			if readErr != nil {
				t.Errorf("real %s caller: %v", operation, readErr)
			}
			if operation == "lifecycle" {
				if !errors.Is(writeErr, ErrRuntimePolicyForbidden) {
					t.Errorf("write after lifecycle: %v", writeErr)
				}
			} else if writeErr != nil {
				t.Errorf("fresh update: %v", writeErr)
			}
		})
	}
}

func TestRuntimeRetentionRechecksFreshnessAndExpiryAfterSessionWait(t *testing.T) {
	for _, kind := range []string{"freshness", "idle-expiry"} {
		t.Run(kind, func(t *testing.T) {
			f := newRuntimeRaceFixture(t)
			var now time.Time
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			crossing := now.Add(time.Second)
			freshAt := crossing.Add(-authz.FreshnessWindow)
			if kind == "freshness" {
				if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET fresh_at=$2 WHERE id=$1`, f.session, freshAt); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET idle_expires_at=$2 WHERE id=$1`, f.session, crossing); err != nil {
					t.Fatal(err)
				}
			}
			holder, err := f.h.ApplicationPool().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = holder.Rollback(f.ctx) }()
			var holderPID int
			if err := holder.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&holderPID); err != nil {
				t.Fatal(err)
			}
			var held uuid.UUID
			if err := holder.QueryRow(f.ctx, `SELECT id FROM sessions WHERE id=$1 FOR UPDATE`, f.session).Scan(&held); err != nil {
				t.Fatal(err)
			}
			pool, writerPID := f.pool(t, &runtimeAuthorityTrace{})
			service := NewRuntimePolicyService(pool, &recordingRuntimePolicyAppender{})
			done := make(chan error, 1)
			go func() { _, err := service.Update(f.ctx, f.request); done <- err }()
			runtimeWaitForBlocker(t, f, writerPID, holderPID)
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for {
				var crossed bool
				if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT clock_timestamp()>$1`, crossing).Scan(&crossed); err != nil {
					t.Fatal(err)
				}
				if crossed {
					break
				}
				select {
				case <-tick.C:
				case <-f.ctx.Done():
					t.Fatal(f.ctx.Err())
				}
			}
			if err := holder.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			// Retention writes are routine since owner decision P4 (#1550): a
			// sign-in proof that ages past the window during the wait does not
			// refuse the write; the session's idle expiry still does. (Until P4
			// the freshness crossing was refused too.)
			wantErr, wantRevision := error(ErrRuntimePolicyForbidden), int64(1)
			if kind == "freshness" {
				wantErr, wantRevision = nil, 2
			}
			if err := runtimeAwait(t, f, done); !errors.Is(err, wantErr) {
				t.Fatalf("%s after exact session wait: %v, want %v", kind, err, wantErr)
			}
			var revision int64
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT revision FROM retention_runtime_policy`).Scan(&revision); err != nil || revision != wantRevision {
				t.Fatalf("%s wrote revision %d, want %d: %v", kind, revision, wantRevision, err)
			}
		})
	}
}
