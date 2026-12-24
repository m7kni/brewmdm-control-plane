package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type catalogueTransport func(*http.Request) (*http.Response, error)

func (f catalogueTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

var catalogueProcess = config.Config{MDM: &config.MDMConfig{}}

func catalogueFixture(t *testing.T) (context.Context, *testdb.Harness, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)
	h := startLedgerSchemaHarness(t)
	raw, err := os.ReadFile("../../internal/mdm/softwareupdate/testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	return ctx, h, raw
}
func catalogueResponse(r *http.Request, raw []byte) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), Request: r}
}
func catalogueSQL(ctx context.Context, t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}
func catalogueAwait(ctx context.Context, t *testing.T, condition func() bool) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if condition() {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
}
func catalogueDue(ctx context.Context, t *testing.T, h *testdb.Harness) {
	t.Helper()
	catalogueSQL(ctx, t, h.AdminPool(), `UPDATE mdm_software_update_catalogue_state SET last_attempt_at=statement_timestamp()-interval '25 hours',next_attempt_at=statement_timestamp()-interval '1 hour'`)
}
func catalogueConcrete(t *testing.T, pool *pgxpool.Pool, transport http.RoundTripper, logger *slog.Logger) *mdmCatalogueRunner {
	t.Helper()
	s, err := newMDMCatalogueRuntime(catalogueProcess, pool, transport, logger)
	if err != nil {
		t.Fatal(err)
	}
	return s.(*mdmCatalogueRunner)
}
func catalogueStart(ctx context.Context, t *testing.T, run func(context.Context) error) (context.CancelFunc, <-chan struct{}, *error) {
	t.Helper()
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var err error
	go func() { defer close(done); err = run(runCtx) }()
	t.Cleanup(func() {
		cancel()
		<-done // blockers are released by later-registered cleanup before join
	})
	return cancel, done, &err
}
func catalogueReadback(ctx context.Context, t *testing.T, h *testdb.Harness, raw []byte) uuid.UUID {
	t.Helper()
	var body, digest []byte
	var id uuid.UUID
	var success, received time.Time
	var source string
	var status int
	err := h.ApplicationPool().QueryRow(ctx, `SELECT s.id,s.body,s.body_sha256,s.fetched_at,c.last_success_at,s.source_url,s.response_status FROM mdm_software_update_catalogue_state c JOIN mdm_software_update_catalogue_snapshots s ON s.id=c.current_snapshot_id WHERE c.singleton`).Scan(&id, &body, &digest, &received, &success, &source, &status)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(raw)
	if !bytes.Equal(body, raw) || !bytes.Equal(digest, want[:]) || !success.Equal(received) || source != softwareupdate.CatalogueURL || status != 200 {
		t.Fatal("exact recorded body/digest/receipt/origin not persisted")
	}
	return id
}

// The original RED used the compilable legacy constructor/supervisor here,
// with an isolated deny-by-default default transport. It failed on no request.
// GREEN calls precisely the final handoff used by runServer, not a fake Poller.
func TestMDMCatalogueProductionStartup(t *testing.T) {
	if os.Getenv("BREWMDM_CATALOGUE_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		// #nosec G204 -- os.Executable identifies this trusted running test binary;
		// fixed argv selects only the isolated offline fixture test, no shell/user input.
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestMDMCatalogueProductionStartup$", "-test.timeout=110s")
		cmd.Env = append(os.Environ(), "BREWMDM_CATALOGUE_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("startup child: %v\n%s", err, out)
		}
		return
	}
	ctx, h, raw := catalogueFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	// Register release after the worker cleanup below so failure unwinds edges first.
	var calls atomic.Int32
	transport := catalogueTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.String() != softwareupdate.CatalogueURL {
			t.Error("origin/method changed")
		}
		calls.Add(1)
		close(entered)
		select {
		case <-release:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		return catalogueResponse(r, raw), nil
	})
	http.DefaultTransport = transport
	maintenance, err := newMDMMaintenanceRuntime(catalogueProcess, h.ApplicationPool(), audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Hold the concrete MDM sweep until catalogue HTTP is entered, then witness
	// durable expired-command parking before the catalogue edge is released.
	enrolment := uuid.New()
	catalogueSQL(ctx, t, h.ApplicationPool(), `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version) VALUES('catalogue-concurrency','macOS','27.0')`)
	catalogueSQL(ctx, t, h.ApplicationPool(), `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,'catalogue-concurrency','catalogue-concurrency','device',true,'com.example.test','magic','aa',1)`, enrolment)
	if err := mdmcommand.NewPostgresQueue(h.ApplicationPool()).Enqueue(ctx, commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: enrolment, UUID: "catalogue-expired", RequestType: "DeviceInformation", Raw: []byte("test-command"), ExpiresAt: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	legacy := catalogueServiceFunc(func(c context.Context) error {
		select {
		case <-entered:
		case <-c.Done():
			return nil
		}
		return maintenance.Run(c)
	})
	stop, done, result := catalogueStart(ctx, t, func(c context.Context) error {
		return runSupervisedMDMServices(c, catalogueProcess, h.ApplicationPool(), http.DefaultTransport, nil, newBlockingHTTPServer(), combinedServiceRunner{services: []serviceRunner{legacy}}, idleServiceRunner{}, idleServiceRunner{})
	})
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("production runtime never requested startup catalogue")
	}
	catalogueAwait(ctx, t, func() bool {
		var n int
		err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1 AND state='parked' AND park_reason='expired'`, enrolment).Scan(&n)
		return err == nil && n == 1
	})
	releaseOnce.Do(func() { close(release) })
	catalogueAwait(ctx, t, func() bool {
		var n int
		err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_software_update_catalogue_snapshots`).Scan(&n)
		return err == nil && n == 1
	})
	catalogueReadback(ctx, t, h, raw)
	stop()
	<-done
	if *result != nil {
		t.Fatal(*result)
	}
	// A fresh concrete runtime executes a synchronous tick, not a Run cancelled
	// before it could reach PollIfDue. Durable state alone suppresses HTTP.
	catalogueConcrete(t, h.ApplicationPool(), transport, nil).poll(ctx)
	if calls.Load() != 1 {
		t.Fatalf("restart repolled: %d", calls.Load())
	}
}

type catalogueServiceFunc func(context.Context) error

func (f catalogueServiceFunc) Run(c context.Context) error { return f(c) }

func TestMDMCatalogueMinuteAndFailureReservation(t *testing.T) {
	ctx, h, raw := catalogueFixture(t)
	var calls atomic.Int32
	first := make(chan struct{})
	second := make(chan struct{})
	transport := catalogueTransport(func(r *http.Request) (*http.Response, error) {
		n := calls.Add(1)
		if n == 1 {
			close(first)
			return catalogueResponse(r, raw), nil
		}
		if n == 2 {
			close(second)
		}
		return nil, errors.New("sensitive-error https://sensitive-url.invalid sensitive-body")
	})
	var logs catalogueLogBuffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	runner := catalogueConcrete(t, h.ApplicationPool(), transport, logger)
	stop, done, result := catalogueStart(ctx, t, runner.Run)
	select {
	case <-first:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	catalogueAwait(ctx, t, func() bool {
		var n int
		_ = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_software_update_catalogue_snapshots`).Scan(&n)
		return n == 1
	})
	original := catalogueReadback(ctx, t, h, raw)
	// Concurrent real runtimes serialize on the existing state row and cannot
	// reach the process edge inside the committed slot.
	var concurrent sync.WaitGroup
	for range 2 {
		restarted := catalogueConcrete(t, h.ApplicationPool(), transport, logger)
		concurrent.Go(func() { restarted.poll(ctx) })
	}
	concurrent.Wait()
	if calls.Load() != 1 {
		t.Fatal("concurrent runtime repolled")
	}
	catalogueDue(ctx, t, h)
	// No accelerated ticker or deadline: this is the actual shared minute path.
	select {
	case <-second:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	catalogueAwait(ctx, t, func() bool {
		var code *string
		err := h.ApplicationPool().QueryRow(ctx, `SELECT last_error_code FROM mdm_software_update_catalogue_state WHERE singleton`).Scan(&code)
		return err == nil && code != nil && *code == "transport"
	})
	// The durable failure commits inside PollIfDue, before Run logs it. A stop
	// between the two suppresses the warning as cancellation, so wait for the
	// warning itself before stopping.
	catalogueAwait(ctx, t, func() bool { return logs.Count("MDM catalogue poll skipped") == 1 })
	stop()
	<-done
	if *result != nil {
		t.Fatal(*result)
	}
	if catalogueReadback(ctx, t, h, raw) != original {
		t.Fatal("failure replaced success")
	}
	catalogueConcrete(t, h.ApplicationPool(), transport, logger).poll(ctx)
	if calls.Load() != 2 {
		t.Fatal("failed slot repolled on restart")
	}
	text := logs.String()
	if !bytes.Contains([]byte(text), []byte("MDM catalogue poll skipped")) || bytes.Contains([]byte(text), []byte("sensitive")) {
		t.Fatalf("failure not fixed/private: %s", text)
	}
	// ErrorCode with nil Go error is independently a nonfatal fixed warning.
	catalogueDue(ctx, t, h)
	malformed := catalogueTransport(func(r *http.Request) (*http.Response, error) {
		return catalogueResponse(r, []byte(`{"sensitive-body":"sensitive-url"}`)), nil
	})
	catalogueConcrete(t, h.ApplicationPool(), malformed, logger).poll(ctx)
	if logs.Count("MDM catalogue poll skipped") != 2 {
		t.Fatal("PollResult.ErrorCode did not emit one warning")
	}
	if bytes.Contains([]byte(logs.String()), []byte("sensitive")) {
		t.Fatal("catalogue body leaked")
	}
}

// slog can be called from the supervisor diagnostic and service concurrently.
type catalogueLogBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *catalogueLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *catalogueLogBuffer) String() string     { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }
func (b *catalogueLogBuffer) Count(s string) int { return bytes.Count([]byte(b.String()), []byte(s)) }

func TestMDMCatalogueIdleAndConstructorRefusal(t *testing.T) {
	var calls atomic.Int32
	transport := catalogueTransport(func(*http.Request) (*http.Response, error) { calls.Add(1); return nil, errors.New("must not call") })
	s, err := newMDMCatalogueRuntime(config.Config{}, nil, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if err := runSupervisedMDMServices(ctx, config.Config{}, nil, nil, nil, newBlockingHTTPServer(), idleServiceRunner{}, idleServiceRunner{}, idleServiceRunner{}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatal("default-off made HTTP")
	}
	// A borrowed but intentionally uninitialized pool is safe at construction:
	// constructor performs no PG/HTTP work and starts no goroutine.
	if _, err := newMDMCatalogueRuntime(catalogueProcess, new(pgxpool.Pool), transport, nil); err != nil {
		t.Fatal(err)
	}
	for _, args := range []struct {
		pool      *pgxpool.Pool
		transport http.RoundTripper
	}{{nil, transport}, {new(pgxpool.Pool), nil}} {
		if _, err := newMDMCatalogueRuntime(catalogueProcess, args.pool, args.transport, nil); err == nil {
			t.Fatal("enabled dependency accepted")
		}
	}
}

// Observe the real stock-driver backend and CleanupDone, without changing its
// context watcher, transaction behavior, or deadlines.
type catalogueQueryKey struct{}
type catalogueQueryTrace struct{ failures chan error }

func (trace *catalogueQueryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, catalogueQueryKey{}, bytes.Contains([]byte(data.SQL), []byte("mdm_software_update_catalogue_state")))
}
func (trace *catalogueQueryTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if selected, _ := ctx.Value(catalogueQueryKey{}).(bool); selected && data.Err != nil {
		trace.failures <- data.Err
	}
}
func catalogueObservedPool(ctx context.Context, t *testing.T, h *testdb.Harness) (*pgxpool.Pool, string, func() int, *catalogueQueryTrace) {
	t.Helper()
	cfg := h.ApplicationPool().Config()
	name := "catalogue-" + uuid.NewString()
	cfg.ConnConfig.RuntimeParams["application_name"] = name
	trace := &catalogueQueryTrace{failures: make(chan error, 16)}
	cfg.ConnConfig.Tracer = trace
	var mu sync.Mutex
	var connections []*pgconn.PgConn
	prior := cfg.AfterConnect
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		if prior != nil {
			if err := prior(ctx, c); err != nil {
				return err
			}
		}
		mu.Lock()
		connections = append(connections, c.PgConn())
		mu.Unlock()
		return nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range connections {
			select {
			case <-c.CleanupDone():
			case <-ctx.Done():
				t.Error("stock pgconn cleanup did not finish")
			}
		}
		if pool.Stat().AcquiredConns() != 0 {
			t.Error("test borrower survived")
		}
	})
	return pool, name, func() int {
		mu.Lock()
		defer mu.Unlock()
		closed := 0
		for _, c := range connections {
			if c.IsClosed() {
				closed++
				select {
				case <-c.CleanupDone():
				case <-ctx.Done():
					t.Fatal("cancelled stock pgconn cleanup did not finish")
				}
			}
		}
		return closed
	}, trace
}
func catalogueBlock(ctx context.Context, t *testing.T, h *testdb.Harness) (pgx.Tx, int) {
	t.Helper()
	tx, err := h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { catalogueRollback(tx) })
	var pid int
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid() FROM mdm_software_update_catalogue_state WHERE singleton FOR UPDATE`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return tx, pid
}
func catalogueRollback(tx pgx.Tx) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = tx.Rollback(ctx)
}
func catalogueWaitLock(ctx context.Context, t *testing.T, h *testdb.Harness, name string, blocker int) {
	t.Helper()
	catalogueAwait(ctx, t, func() bool {
		var waiting bool
		err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity a WHERE application_name=$1 AND wait_event_type='Lock' AND $2::int=ANY(pg_blocking_pids(a.pid)) AND query LIKE '%mdm_software_update_catalogue_state%')`, name, blocker).Scan(&waiting)
		return err == nil && waiting
	})
}
func catalogueLockWitness(ctx context.Context, t *testing.T, h *testdb.Harness) {
	t.Helper()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT singleton FROM mdm_software_update_catalogue_state WHERE singleton FOR UPDATE NOWAIT`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
func TestMDMCatalogueSupervisedPGCancellation(t *testing.T) {
	for _, mode := range []string{"initial", "completion-release", "completion-exhaustion"} {
		t.Run(mode, func(t *testing.T) {
			ctx, h, _ := catalogueFixture(t)
			pool, name, cleanupClosed, trace := catalogueObservedPool(ctx, t, h)
			var logs catalogueLogBuffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			entered, cancelled := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			transport := catalogueTransport(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				close(entered)
				<-r.Context().Done()
				close(cancelled)
				return nil, r.Context().Err()
			})
			var blocker pgx.Tx
			var pid int
			if mode == "initial" {
				blocker, pid = catalogueBlock(ctx, t, h)
			}
			stop, done, result := catalogueStart(ctx, t, func(c context.Context) error {
				return runSupervisedMDMServices(c, catalogueProcess, pool, transport, logger, newBlockingHTTPServer(), idleServiceRunner{}, idleServiceRunner{}, idleServiceRunner{})
			})
			// This cleanup is later than the worker cleanup: release locks BEFORE join,
			// even if any assertion fails. Never strand the detached completion.
			t.Cleanup(func() {
				stop()
				if blocker != nil {
					catalogueRollback(blocker)
				}
			})
			var reserved, reservedNext time.Time
			var initialFailure error
			cancelAt := time.Now()
			if mode == "initial" {
				catalogueWaitLock(ctx, t, h, name, pid)
				stop()
				// pgx applies the cancellation from a context.AfterFunc goroutine.
				// Hold the row lock until the Poller's locked query has failed: a
				// rollback that lands first lets that query succeed instead.
				select {
				case initialFailure = <-trace.failures:
				case <-ctx.Done():
					t.Fatal("no actual failed Poller query observed")
				}
			} else {
				select {
				case <-entered:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				if err := h.AdminPool().QueryRow(ctx, `SELECT last_attempt_at,next_attempt_at FROM mdm_software_update_catalogue_state WHERE singleton`).Scan(&reserved, &reservedNext); err != nil {
					t.Fatal(err)
				}
				blocker, pid = catalogueBlock(ctx, t, h)
				cancelAt = time.Now()
				stop()
				select {
				case <-cancelled:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				catalogueWaitLock(ctx, t, h, name, pid)
				select {
				case <-done:
					t.Fatal("supervisor returned while real completion lock waited")
				default:
				}
			}
			if mode != "completion-exhaustion" {
				if err := blocker.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if *result != nil {
				t.Fatal(*result)
			}
			// Exhaustion holds the real completion lock through the unchanged 30s
			// deadline. Worker completion here cannot be a released-gate proxy.
			if mode == "completion-exhaustion" {
				if time.Since(cancelAt) < 30*time.Second {
					t.Fatal("completion returned before the unchanged 30s exhaustion")
				}
				if err := blocker.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "initial" || mode == "completion-exhaustion" {
				failure, want := initialFailure, context.Canceled
				if mode == "completion-exhaustion" {
					want = context.DeadlineExceeded
					select {
					case failure = <-trace.failures:
					case <-ctx.Done():
						t.Fatal("no actual failed Poller query observed")
					}
				}
				if !errors.Is(failure, want) {
					t.Fatalf("stock query failure did not reflect expected cancellation/deadline: %v", failure)
				}
			}
			if logs.String() != "" {
				t.Fatal("service cancellation emitted a routine poll warning")
			}
			closed := cleanupClosed()
			if mode == "completion-exhaustion" && closed == 0 {
				t.Fatal("no real cancelled pgconn cleanup witness captured")
			}
			// CleanupDone witnesses local physical cleanup; independently wait for
			// the server to observe that socket close and abort the transaction.
			catalogueAwait(ctx, t, func() bool {
				var n int
				err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND application_name=$1 AND xact_start IS NOT NULL`, name).Scan(&n)
				return err == nil && n == 0
			})
			t.Logf("%s joined; stock closed-connection CleanupDone witnesses=%d; no server transaction remains", mode, closed)
			catalogueLockWitness(ctx, t, h)
			var attempt, next *time.Time
			var code *string
			var snapshots int
			if err := pool.QueryRow(ctx, `SELECT last_attempt_at,next_attempt_at,last_error_code,(SELECT count(*) FROM mdm_software_update_catalogue_snapshots) FROM mdm_software_update_catalogue_state WHERE singleton`).Scan(&attempt, &next, &code, &snapshots); err != nil {
				t.Fatal(err)
			}
			if snapshots != 0 {
				t.Fatal("cancelled attempt created success")
			}
			if mode == "initial" {
				if calls.Load() != 0 || attempt != nil || next != nil {
					t.Fatal("initial cancellation reserved or reached HTTP")
				}
			} else {
				if calls.Load() != 1 || attempt == nil || next == nil || !attempt.Equal(reserved) || !next.Equal(reservedNext) || next.Sub(*attempt) != 24*time.Hour {
					t.Fatal("cancellation lost durable interval")
				}
				if mode == "completion-release" && (code == nil || *code != "transport") {
					t.Fatal("released completion did not persist failure")
				}
				if mode == "completion-exhaustion" && code != nil {
					t.Fatal("exhausted completion unexpectedly wrote state")
				}
				// Must actually execute the fresh runtime's synchronous PG tick.
				catalogueConcrete(t, pool, transport, nil).poll(ctx)
				if calls.Load() != 1 {
					t.Fatal("cancelled slot repolled")
				}
			}
		})
	}
}
