package adesync

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The existing retry assertions now use durable PostgreSQL history rather than
// an observation-only memory store. This also checks exact per-attempt serial
// partitions: every receipt must belong to the registered set and attempt.
func assignmentService(t *testing.T, wire transport) (*Service, func() []map[string]string) {
	t.Helper()
	h, store := database(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	b := Binding{"synthetic-server", "v1"}
	tx, err := store.BeginSync(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close(ctx)
	if err = tx.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if err = tx.Apply(ctx, []ade.Device{{SerialNumber: "A"}, {SerialNumber: "B"}, {SerialNumber: "C"}, {SerialNumber: "D"}}, fixtureNow); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx, Cursor{"SEED", fixtureNow}); err != nil {
		t.Fatal(err)
	}
	if err = store.PutDefinedProfile(ctx, b, "profile", Target{"macos", 27, 0}, ade.ProfileDefinition{ProfileName: "Retry fixture"}); err != nil {
		t.Fatal(err)
	}
	service, err := New(wireClient(t, wire), store, b, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	history := func() []map[string]string {
		t.Helper()
		rows, err := h.ApplicationPool().Query(ctx, `SELECT i.attempt,i.serials,r.serial_number,r.state FROM mdm_ade_assignment_intents i JOIN mdm_ade_bridge_assignment_receipts r USING(intent_id) ORDER BY i.command_order,r.serial_number`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var history []map[string]string
		for rows.Next() {
			var attempt int
			var serials []string
			var serial, state string
			if err = rows.Scan(&attempt, &serials, &serial, &state); err != nil {
				t.Fatal(err)
			}
			if attempt > len(history) {
				history = append(history, map[string]string{})
			}
			if attempt != len(history) || !slices.Contains(serials, serial) {
				t.Fatal("receipt escaped exact retry intent")
			}
			if attempt > 1 && !slices.Equal(serials, []string{"A"}) {
				t.Fatal("retry intent contains terminal serials")
			}
			history[attempt-1][serial] = state
		}
		if err = rows.Err(); err != nil {
			t.Fatal(err)
		}
		return history
	}
	return service, history
}

func TestAssignmentIntentRequiredForProviderWork(t *testing.T) {
	calls := 0
	s := service(t, &memoryStore{profiles: map[string]ade.ProfileDefinition{"profile": {}}}, func(*http.Request) (*http.Response, error) {
		calls++
		return reply(200, `{"profile_uuid":"profile","devices":{"A":"SUCCESS"}}`), nil
	})
	if _, err := s.Assign(t.Context(), "profile", []string{"A"}); !errors.Is(err, ErrUnavailable) || calls != 0 {
		t.Fatalf("observation-only store sent provider work: %d %v", calls, err)
	}
}

// These fixtures cross Service.Assign, the real ADE client/decoder and real
// PostgreSQL. Only the provider transport is substituted, never the DB store.
type intentFixture struct {
	h         *testdb.Harness
	store     *PostgresStore
	service   *Service
	ctx       context.Context
	binding   Binding
	pid       int
	transport func(*http.Request) (*http.Response, error)
}

func newIntentFixture(t *testing.T) *intentFixture {
	t.Helper()
	h, _ := database(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	config := h.ApplicationPool().Config()
	config.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	store, err := NewPostgresStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	f := &intentFixture{h: h, store: store, ctx: ctx, binding: Binding{"server", "v1"}}
	if err = pool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&f.pid); err != nil {
		t.Fatal(err)
	}
	f.transport = func(*http.Request) (*http.Response, error) {
		return reply(200, `{"profile_uuid":"profile","devices":{"A":"SUCCESS"}}`), nil
	}
	f.service, err = New(wireClient(t, func(r *http.Request) (*http.Response, error) { return f.transport(r) }), store, f.binding, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	f.readback(t, f.binding, "profile", "A", "B")
	for _, profile := range []string{"profile", "other"} {
		if err = store.PutDefinedProfile(ctx, f.binding, profile, Target{"macos", 27, 0}, ade.ProfileDefinition{ProfileName: "Intent fixture"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = f.service.Assign(ctx, "profile", []string{"A"}); err != nil {
		t.Fatal(err)
	}
	f.readback(t, f.binding, "profile", "A", "B")
	f.assertRead(t, f.binding, "A", "profile", true)
	return f
}
func (f *intentFixture) readback(t *testing.T, b Binding, profile string, serials ...string) {
	t.Helper()
	tx, err := f.store.BeginSync(f.ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close(f.ctx)
	if err = tx.Reset(f.ctx); err != nil {
		t.Fatal(err)
	}
	status := ade.ProfileStatus("assigned")
	var devices []ade.Device
	for _, serial := range serials {
		devices = append(devices, ade.Device{SerialNumber: serial, ProfileUUID: &profile, ProfileStatus: &status})
	}
	if err = tx.Apply(f.ctx, devices, fixtureNow); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx, Cursor{"READBACK", fixtureNow}); err != nil {
		t.Fatal(err)
	}
}
func (f *intentFixture) assertRead(t *testing.T, b Binding, serial, profile string, want bool) {
	t.Helper()
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	_, err = ReadBridgeAssignment(f.ctx, tx, b, serial, profile)
	if want && err != nil {
		t.Fatalf("qualified assignment refused: %v", err)
	}
	if !want && !errors.Is(err, ErrBridgeAssignmentUnproven) {
		t.Fatalf("old assignment still qualifies after uncertain external effect: %v", err)
	}
}

func TestAssignmentIntentLostSave(t *testing.T) {
	t.Parallel()
	f := newIntentFixture(t)
	var blocker pgx.Tx
	provider := make(chan struct{})
	f.transport = func(*http.Request) (*http.Response, error) {
		var err error
		blocker, err = f.h.ApplicationPool().Begin(f.ctx)
		if err != nil {
			return nil, err
		}
		if _, err = blocker.Exec(f.ctx, `SELECT server_id FROM mdm_ade_sync_state WHERE server_id='server' FOR UPDATE`); err != nil {
			return nil, err
		}
		close(provider)
		return reply(200, `{"profile_uuid":"other","devices":{"A":"SUCCESS"}}`), nil
	}
	work, cancel := context.WithTimeout(f.ctx, 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := f.service.Assign(work, "other", []string{"A"}); done <- err }()
	select {
	case <-provider:
	case <-work.Done():
		t.Fatal("provider did not execute")
	}
	defer func() {
		if blocker != nil {
			_ = blocker.Rollback(f.ctx)
		}
	}()
	waitRegistrationLock(f.ctx, t, f.h.AdminPool(), f.pid)
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("save wait: %v", err)
		}
	case <-f.ctx.Done():
		t.Fatal("assignment did not stop")
	}
	if err := blocker.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	t.Log("provider B SUCCESS decoded; actual PostgreSQL state/save wait exhausted original caller deadline")
	f.assertRead(t, f.binding, "A", "profile", false)
}

func TestAssignmentIntentRetainsReaderFence(t *testing.T) {
	t.Parallel()
	f := newIntentFixture(t)
	var calls atomic.Int32
	f.transport = func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return reply(200, `{"profile_uuid":"other","devices":{"A":"SUCCESS"}}`), nil
	}
	reader, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Rollback(f.ctx) }()
	before, err := ReadBridgeAssignment(f.ctx, reader, f.binding, "A", "profile")
	if err != nil {
		t.Fatal(err)
	}
	work, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := f.service.Assign(work, "other", []string{"A"}); done <- err }()
	waitRegistrationLock(f.ctx, t, f.h.AdminPool(), f.pid)
	if calls.Load() != 0 {
		t.Fatal("provider work escaped held qualified-reader SHARE fence")
	}
	after, err := ReadBridgeAssignment(f.ctx, reader, f.binding, "A", "profile")
	if err != nil || before.ReceiptID != after.ReceiptID {
		t.Fatal("qualified receipt changed behind held reader")
	}
	if err = reader.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-f.ctx.Done():
		t.Fatal("writer did not proceed after release")
	}
	if calls.Load() != 1 {
		t.Fatal("provider not called exactly once after reader release")
	}
	f.assertRead(t, f.binding, "A", "profile", false)
}

func TestAssignmentIntentUnknownsNeverClear(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"missing", "unknown", "provider-error", "deadline", "save-error"} {
		t.Run(mode, func(t *testing.T) {
			f := newIntentFixture(t)
			if mode == "save-error" {
				// A real database failure on the second serial must roll back the
				// completion and first serial's receipt/projection together.
				if _, err := f.h.MigrationPool().Exec(f.ctx, `ALTER TABLE mdm_ade_bridge_assignment_receipts ADD CONSTRAINT fixture_second_serial_failure CHECK (profile_uuid<>'other' OR serial_number<>'B')`); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			work, cancel := context.WithTimeout(f.ctx, 250*time.Millisecond)
			defer cancel()
			f.transport = func(r *http.Request) (*http.Response, error) {
				calls++
				switch mode {
				case "missing":
					return reply(200, `{"profile_uuid":"other","devices":{"A":"SUCCESS"}}`), nil
				case "unknown":
					return reply(200, `{"profile_uuid":"other","devices":{"A":"SUCCESS","B":"FUTURE-STATE"}}`), nil
				case "provider-error":
					return reply(500, `{}`), nil
				case "save-error":
					return reply(200, `{"profile_uuid":"other","devices":{"A":"SUCCESS","B":"SUCCESS"}}`), nil
				default:
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
			}
			if _, err := f.service.Assign(work, "other", []string{"A", "B"}); err == nil {
				t.Fatal("uncertain result accepted")
			}
			if calls != 1 {
				t.Fatal("uncertain result retried")
			}
			var unknown, completed int
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*),count(c.intent_id) FROM mdm_ade_assignment_intents i LEFT JOIN mdm_ade_assignment_completions c USING(intent_id) WHERE i.profile_uuid='other'`).Scan(&unknown, &completed); err != nil || unknown != 1 || completed != 0 {
				t.Fatalf("partial completion or lost intent: %d/%d %v", unknown, completed, err)
			}
			f.assertRead(t, f.binding, "A", "profile", false)
			// Later matching success and fresh readback resolve only their own intents.
			// Neither a later version nor artificial age can recover this unknown set.
			for _, version := range []string{"v1", "v2"} {
				f.service.binding = Binding{"server", version}
				f.transport = func(*http.Request) (*http.Response, error) {
					return reply(200, `{"profile_uuid":"profile","devices":{"A":"SUCCESS","B":"SUCCESS"}}`), nil
				}
				if _, err := f.service.Assign(f.ctx, "profile", []string{"A", "B"}); err != nil {
					t.Fatal(err)
				}
				f.readback(t, f.service.binding, "profile", "A", "B")
				f.assertRead(t, f.service.binding, "A", "profile", false)
				f.assertRead(t, f.service.binding, "B", "profile", false)
			}
			if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_ade_assignment_intents SET registered_at=clock_timestamp()-interval '30 days' WHERE profile_uuid='other'`); err != nil {
				t.Fatal(err)
			}
			f.assertRead(t, f.service.binding, "A", "profile", false)
			f.assertRead(t, f.service.binding, "B", "profile", false)
		})
	}
}

func TestAssignmentIntentExactHandleAndSerialPartition(t *testing.T) {
	t.Parallel()
	f := newIntentFixture(t)
	// Establish B independently so an unknown on A must not globally poison B.
	f.transport = func(*http.Request) (*http.Response, error) {
		return reply(200, `{"profile_uuid":"profile","devices":{"B":"SUCCESS"}}`), nil
	}
	if _, err := f.service.Assign(f.ctx, "profile", []string{"B"}); err != nil {
		t.Fatal(err)
	}
	f.readback(t, f.binding, "profile", "A", "B")
	intent, err := f.store.registerAssignment(f.ctx, f.binding, "other", []string{"A"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	f.assertRead(t, f.binding, "A", "profile", false)
	f.assertRead(t, f.binding, "B", "profile", true)
	result := ade.AssignmentResponse{ProfileUUID: "other", Devices: map[string]string{"A": "SUCCESS"}}
	for _, field := range []string{"id", "server", "version", "profile", "serials", "attempt", "empty"} {
		wrong := intent
		switch field {
		case "id":
			wrong.id = "00000000-0000-0000-0000-000000000001"
		case "server":
			wrong.binding.ServerID = "foreign"
		case "version":
			wrong.binding.CredentialVersion = "v2"
		case "profile":
			wrong.profile = "profile"
		case "serials":
			wrong.serials = []string{"B"}
		case "attempt":
			wrong.attempt = 2
		case "empty":
			wrong = assignmentIntent{}
		}
		if err = f.store.completeAssignment(f.ctx, wrong, result); err == nil {
			t.Fatalf("wrong %s handle accepted", field)
		}
	}
	if err = f.store.completeAssignment(f.ctx, intent, ade.AssignmentResponse{ProfileUUID: "other", Devices: map[string]string{"A": "SUCCESS", "B": "SUCCESS"}}); err == nil {
		t.Fatal("extra serial accepted")
	}
	f.assertRead(t, f.binding, "A", "profile", false)
	if err = f.store.completeAssignment(f.ctx, intent, result); err != nil {
		t.Fatal(err)
	}
	f.readback(t, f.binding, "other", "A", "B")
	f.assertRead(t, f.binding, "A", "other", true)
	// A legacy observation is not backfilled into a qualifying intent and cannot
	// borrow an earlier successful command's identity.
	if err = f.store.SaveAssignment(f.ctx, f.binding, "profile", map[string]string{"A": "SUCCESS"}, 1); err != nil {
		t.Fatal(err)
	}
	f.readback(t, f.binding, "profile", "A", "B")
	f.assertRead(t, f.binding, "A", "profile", false)
	for _, table := range []string{"mdm_ade_assignment_intents", "mdm_ade_assignment_completions"} {
		if _, err = f.h.ApplicationPool().Exec(f.ctx, "DELETE FROM "+table); err == nil {
			t.Fatal("application deleted intent/completion")
		}
		if _, err = f.h.DeliveryPool().Exec(f.ctx, "SELECT * FROM "+table); err == nil {
			t.Fatal("delivery read intent/completion")
		}
	}
}

func TestAssignmentIntentLateResponsesAndCrossVersionContradictions(t *testing.T) {
	t.Parallel()
	for _, laterProfile := range []string{"other", "profile"} {
		t.Run(laterProfile, func(t *testing.T) {
			f := newIntentFixture(t)
			entered, release := make(chan struct{}), make(chan struct{})
			f.transport = func(r *http.Request) (*http.Response, error) {
				close(entered)
				select {
				case <-release:
					return reply(200, `{"profile_uuid":"profile","devices":{"A":"SUCCESS"}}`), nil
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			}
			work, cancel := context.WithTimeout(f.ctx, 10*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := f.service.Assign(work, "profile", []string{"A"}); done <- err }()
			select {
			case <-entered:
			case <-work.Done():
				t.Fatal("first provider request missing")
			}
			// A second production service completes a later command while the first
			// provider response is still outstanding. Both calls use the same server
			// fence but neither may hold it across provider work.
			later, err := New(wireClient(t, func(*http.Request) (*http.Response, error) {
				return reply(200, `{"profile_uuid":"`+laterProfile+`","devices":{"A":"SUCCESS"}}`), nil
			}), f.store, Binding{"server", "v2"}, "https://control.example.invalid")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = later.Assign(f.ctx, laterProfile, []string{"A"}); err != nil {
				t.Fatal(err)
			}
			close(release)
			select {
			case err = <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-work.Done():
				t.Fatal("late response did not finish")
			}
			f.readback(t, f.binding, "profile", "A", "B")
			f.assertRead(t, f.binding, "A", "profile", false)
			f.readback(t, later.binding, laterProfile, "A", "B")
			// Conflicting overlapping commands cannot establish provider execution
			// order from response arrival. The late earlier contradiction also
			// prevents using the newer command until a fresh nonoverlapping success.
			f.assertRead(t, later.binding, "A", laterProfile, laterProfile == "profile")
			// A strictly newer, same-version success can supersede known commands,
			// never an unresolved one. Earlier late arrival is not the ordering source.
			f.transport = func(*http.Request) (*http.Response, error) {
				return reply(200, `{"profile_uuid":"profile","devices":{"A":"SUCCESS"}}`), nil
			}
			if _, err = f.service.Assign(f.ctx, "profile", []string{"A"}); err != nil {
				t.Fatal(err)
			}
			f.readback(t, f.binding, "profile", "A", "B")
			f.assertRead(t, f.binding, "A", "profile", true)
		})
	}
}

// Drop only the PostgreSQL CommandComplete(COMMIT) acknowledgement, AFTER the
// real database committed. No store/transaction callback or manufactured DB
// result participates: the production pgx connection sees a broken wire.
type lostCommitAckConn struct {
	net.Conn
	readMu  sync.Mutex // Owns reader and pending, not the underlying connection.
	reader  *bufio.Reader
	pending []byte
	armed   *atomic.Bool
	drops   *atomic.Int32
}

func (c *lostCommitAckConn) Read(p []byte) (int, error) {
	// pgx's cleanup drain can overlap a background read. Close and deadlines
	// must still be able to interrupt a blocked read without taking readMu.
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.pending) == 0 {
		header := make([]byte, 5)
		if _, err := io.ReadFull(c.reader, header); err != nil {
			return 0, err
		}
		size := int(binary.BigEndian.Uint32(header[1:])) - 4
		if size < 0 || size > 16<<20 {
			return 0, errors.New("invalid PostgreSQL fixture frame")
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(c.reader, body); err != nil {
			return 0, err
		}
		if header[0] == 'C' && string(body) == "COMMIT\x00" && c.armed.CompareAndSwap(true, false) {
			c.drops.Add(1)
			_ = c.Close()
			return 0, io.ErrUnexpectedEOF
		}
		c.pending = append(header, body...)
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}
func TestAssignmentIntentLostCommitAcknowledgement(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"registration", "completion"} {
		t.Run(phase, func(t *testing.T) {
			f := newIntentFixture(t)
			var armed atomic.Bool
			var drops atomic.Int32
			config := f.h.ApplicationPool().Config()
			config.MaxConns = 1
			config.ConnConfig.TLSConfig = nil
			config.ConnConfig.Fallbacks = nil
			config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return &lostCommitAckConn{Conn: conn, reader: bufio.NewReader(conn), armed: &armed, drops: &drops}, nil
			}
			pool, err := pgxpool.NewWithConfig(f.ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			store, err := NewPostgresStore(pool)
			if err != nil {
				t.Fatal(err)
			}
			f.service.store = store
			calls := 0
			f.transport = func(*http.Request) (*http.Response, error) {
				calls++
				armed.Store(true)
				return reply(200, `{"profile_uuid":"profile","devices":{"A":"SUCCESS"}}`), nil
			}
			armed.Store(phase == "registration")
			if _, err = f.service.Assign(f.ctx, "profile", []string{"A"}); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("lost ack result: %v", err)
			}
			if drops.Load() != 1 {
				t.Fatal("did not drop actual COMMIT acknowledgement")
			}
			var intents, completions int
			if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*),count(c.intent_id) FROM mdm_ade_assignment_intents i LEFT JOIN mdm_ade_assignment_completions c USING(intent_id)`).Scan(&intents, &completions); err != nil || intents != 2 {
				t.Fatalf("committed intent missing: %d %v", intents, err)
			}
			f.readback(t, f.binding, "profile", "A", "B")
			if phase == "registration" {
				if calls != 0 || completions != 1 {
					t.Fatalf("unconfirmed registration sent provider work: calls=%d completions=%d", calls, completions)
				}
				f.assertRead(t, f.binding, "A", "profile", false)
			} else {
				if calls != 1 || completions != 2 {
					t.Fatalf("known completion not durable: calls=%d completions=%d", calls, completions)
				}
				f.assertRead(t, f.binding, "A", "profile", true)
			}
		})
	}
}
