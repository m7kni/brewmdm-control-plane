package destructive_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/iosdestructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
)

const staleSQL = "clock_timestamp()-interval '25 hours'"

func (x *harness) informationQueries(t *testing.T, enrolment uuid.UUID) int {
	t.Helper()
	var count int
	if err := x.app.QueryRow(context.Background(), `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='DeviceInformation'`, enrolment).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func (x *harness) storedNote(t *testing.T, commandUUID uuid.UUID) string {
	t.Helper()
	var raw []byte
	if err := x.app.QueryRow(context.Background(), `SELECT response_json FROM mdm_remote_operation_receipts WHERE convert_from(response_json,'UTF8')::jsonb->>'commandUuid'=$1`, commandUUID.String()).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var stored struct {
		OSFactNote string `json:"osFactNote"`
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	return stored.OSFactNote
}

func (x *harness) assertPreflightOSFact(t *testing.T, enrolment uuid.UUID, want iosdestructive.OSFact) {
	t.Helper()
	ctx := t.Context()
	tx, err := x.app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	got, err := iosdestructive.ReadPreflight(ctx, tx, iosdestructive.CommandDeviceLock, enrolment)
	if err != nil || got.OSFact != want {
		t.Fatalf("preflight OS fact=%q, want %q; err=%v", got.OSFact, want, err)
	}
}

// A polling read stalled on the pool must end with the wait, not outlive it:
// the request carries no deadline of its own.
func TestDestructiveOSFactWaitBoundsStalledReads(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	enrolment, channel := x.enrol(t, iPhone)
	x.observeOS(t, channel, staleSQL)
	patient := destructive.NewService(x.app, audit.NewPostgresAppender(), x.factory)
	patient.SetOSFactWaitForTest(600 * time.Millisecond)
	poolSize := int(x.app.Config().MaxConns)
	held := make([]*pgxpool.Conn, 0, poolSize)
	defer func() {
		for _, conn := range held {
			conn.Release()
		}
	}()
	for len(held) < poolSize {
		acquireCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		conn, err := x.app.Acquire(acquireCtx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, conn)
	}
	done := make(chan struct{})
	started := time.Now()
	go func() {
		defer close(done)
		patient.AwaitOSFactForTest(context.Background(), enrolment)
	}()
	select {
	case <-done:
		if elapsed := time.Since(started); elapsed >= 5*time.Second {
			t.Fatalf("wait ended after %s", elapsed)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("a stalled polling read held the refresh wait past its bound")
	}
}

// An observation stamped by an application host whose clock runs ahead of
// PostgreSQL must not read back as dated in the future.
func TestDestructiveOSObservationNeverOutrunsDatabaseClock(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := t.Context()
	enrolment, channel := x.enrol(t, iPhone)
	var version string
	var generation uuid.UUID
	if err := x.app.QueryRow(ctx, `SELECT os_version,authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&version, &generation); err != nil {
		t.Fatal(err)
	}
	if _, err := x.h.MigrationPool().Exec(ctx, `DELETE FROM mdm_device_os_observations WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	tx, err := x.app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	ahead := time.Now().UTC().Add(10 * time.Minute)
	if err = validationtarget.RecordOSObservation(ctx, tx, channel, version, generation, "device_information", uuid.New(), ahead); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	fact, err := iosdestructive.ReadOSFact(ctx, x.app, enrolment)
	if err != nil || fact != iosdestructive.OSFactFresh {
		t.Fatalf("observation stamped ahead of the database clock reads %q, err=%v", fact, err)
	}
}

func TestDestructiveOSFactFreshness(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	ctx := t.Context()
	session := x.session(t, "owner")
	service := destructive.NewService(x.app, audit.NewPostgresAppender(), x.factory)
	service.SetOSFactWaitForTest(400 * time.Millisecond)

	t.Run("fresh fact queues at once with no refresh and no note", func(t *testing.T) {
		enrolment, _ := x.enrol(t, iPhone)
		receipt, err := service.Enqueue(ctx, session, enrolment, request(destructive.CommandDeviceLock, enrolment), key())
		if err != nil {
			t.Fatal(err)
		}
		if receipt.OSFactNote != "" || x.storedNote(t, receipt.CommandUUID) != "" || x.informationQueries(t, enrolment) != 0 {
			t.Fatalf("receipt=%+v queries=%d", receipt, x.informationQueries(t, enrolment))
		}
	})

	for _, tc := range []struct {
		fact iosdestructive.OSFact
		at   string
	}{
		{iosdestructive.OSFactStale, staleSQL},
		{iosdestructive.OSFactFuture, "clock_timestamp()+interval '1 hour'"},
	} {
		t.Run(string(tc.fact)+" fact refreshes once, then Lock and Erase go ahead with a note", func(t *testing.T) {
			enrolment, channel := x.enrol(t, iPhone)
			x.observeOS(t, channel, tc.at)
			x.assertPreflightOSFact(t, enrolment, tc.fact)
			for _, command := range []string{destructive.CommandDeviceLock, destructive.CommandEraseDevice} {
				idempotency := key()
				receipt, err := service.Enqueue(ctx, session, enrolment, request(command, enrolment), idempotency)
				if err != nil {
					t.Fatalf("%s refused on an unfresh fact: %v", command, err)
				}
				if receipt.OSFactNote != iosdestructive.OSFactStaleAtSend || x.storedNote(t, receipt.CommandUUID) != iosdestructive.OSFactStaleAtSend {
					t.Fatalf("%s note = %q", command, receipt.OSFactNote)
				}
				wire, err := json.Marshal(receipt)
				if err != nil {
					t.Fatal(err)
				}
				var body map[string]any
				if err = json.Unmarshal(wire, &body); err != nil {
					t.Fatal(err)
				}
				if _, leaked := body["osFactNote"]; leaked || len(body) != 5 {
					t.Fatalf("response body changed: %s", wire)
				}
				replay, err := service.Enqueue(ctx, session, enrolment, request(command, enrolment), idempotency)
				if err != nil || replay.CommandUUID != receipt.CommandUUID || replay.OSFactNote != receipt.OSFactNote {
					t.Fatalf("replay = %+v, %v", replay, err)
				}
			}
			if got := x.informationQueries(t, enrolment); got != 1 {
				t.Fatalf("DeviceInformation queries = %d, want 1", got)
			}
		})
	}

	t.Run("missing and changed-generation facts count as unknown", func(t *testing.T) {
		missing, channel := x.enrol(t, iPhone)
		x.exec(t, `DELETE FROM mdm_device_os_observations WHERE device_channel_id=$1`, channel)
		changed, other := x.enrol(t, iPhone)
		x.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, other)
		for _, enrolment := range []uuid.UUID{missing, changed} {
			x.assertPreflightOSFact(t, enrolment, iosdestructive.OSFactUnknown)
			receipt, err := service.Enqueue(ctx, session, enrolment, request(destructive.CommandEraseDevice, enrolment), key())
			if err != nil || receipt.OSFactNote != iosdestructive.OSFactStaleAtSend {
				t.Fatalf("receipt=%+v err=%v", receipt, err)
			}
		}
	})

	t.Run("an answer during the default wait queues the command without a note", func(t *testing.T) {
		patient := destructive.NewService(x.app, audit.NewPostgresAppender(), x.factory)
		enrolment, channel := x.enrol(t, iPhone)
		x.observeOS(t, channel, staleSQL)
		answered := make(chan struct{})
		go func() {
			defer close(answered)
			deadline := time.Now().Add(10 * time.Second)
			for time.Now().Before(deadline) {
				var queued int
				if err := x.app.QueryRow(context.Background(), `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&queued); err == nil && queued > 0 {
					_, _ = x.h.MigrationPool().Exec(context.Background(), `UPDATE mdm_device_os_observations SET observed_at=clock_timestamp() WHERE device_channel_id=$1`, channel)
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
		}()
		started := time.Now()
		receipt, err := patient.Enqueue(ctx, session, enrolment, request(destructive.CommandDeviceLock, enrolment), key())
		<-answered
		if err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(started); elapsed >= 20*time.Second {
			t.Fatalf("waited %s for an answered refresh", elapsed)
		}
		if receipt.OSFactNote != "" {
			t.Fatalf("note = %q after a fresh answer", receipt.OSFactNote)
		}
		x.assertPreflightOSFact(t, enrolment, iosdestructive.OSFactFresh)
	})

	t.Run("a refresh that proves the command unsupported refuses it", func(t *testing.T) {
		patient := destructive.NewService(x.app, audit.NewPostgresAppender(), x.factory)
		patient.SetOSFactWaitForTest(30 * time.Second)
		enrolment, channel := x.enrol(t, iPhone)
		x.observeOS(t, channel, staleSQL)
		answered := make(chan struct{})
		go func() {
			defer close(answered)
			deadline := time.Now().Add(10 * time.Second)
			for time.Now().Before(deadline) {
				var queries int
				if err := x.app.QueryRow(context.Background(), `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='DeviceInformation'`, enrolment).Scan(&queries); err == nil && queries > 0 {
					_, _ = x.h.MigrationPool().Exec(context.Background(), `WITH device AS (UPDATE mdm_devices SET os_version='3.0' WHERE device_channel_id=$1 RETURNING device_channel_id)
 UPDATE mdm_device_os_observations o SET os_version='3.0',observed_at=clock_timestamp() FROM device WHERE o.device_channel_id=device.device_channel_id`, channel)
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
		}()
		_, err := patient.Enqueue(ctx, session, enrolment, request(destructive.CommandDeviceLock, enrolment), key())
		<-answered
		if !errors.Is(err, destructive.ErrIneligible) || !errors.Is(err, &iosdestructive.Refusal{Code: iosdestructive.CodeCommandUnavailable}) {
			t.Fatalf("fresh unsupported answer: %v", err)
		}
		var effects int
		if err = x.app.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='DeviceLock') +
 (SELECT count(*) FROM audit_events WHERE event_type='mdm.destructive-command.requested' AND subject_id=$1)`, enrolment).Scan(&effects); err != nil || effects != 0 {
			t.Fatalf("refused Lock wrote %d queue or requested-audit rows, err=%v", effects, err)
		}
	})

	t.Run("a dropped request still queues the Lock", func(t *testing.T) {
		patient := destructive.NewService(x.app, audit.NewPostgresAppender(), x.factory)
		patient.SetOSFactWaitForTest(30 * time.Second)
		enrolment, channel := x.enrol(t, iPhone)
		x.observeOS(t, channel, staleSQL)
		dropped, cancel := context.WithCancel(ctx)
		time.AfterFunc(500*time.Millisecond, cancel)
		defer cancel()
		receipt, err := patient.Enqueue(dropped, session, enrolment, request(destructive.CommandDeviceLock, enrolment), key())
		if err != nil || receipt.OSFactNote != iosdestructive.OSFactStaleAtSend {
			t.Fatalf("receipt=%+v err=%v", receipt, err)
		}
	})

	t.Run("a request dropped before the refresh is set up still queues the Lock", func(t *testing.T) {
		enrolment, channel := x.enrol(t, iPhone)
		x.observeOS(t, channel, staleSQL)
		dropped, cancel := context.WithCancel(ctx)
		cancel()
		for _, command := range []string{destructive.CommandDeviceLock, destructive.CommandEraseDevice} {
			receipt, err := service.Enqueue(dropped, session, enrolment, request(command, enrolment), key())
			if err != nil || receipt.OSFactNote != iosdestructive.OSFactStaleAtSend {
				t.Fatalf("%s: receipt=%+v err=%v", command, receipt, err)
			}
		}
	})

	t.Run("a device that cannot answer is not waited for", func(t *testing.T) {
		patient := destructive.NewService(x.app, audit.NewPostgresAppender(), x.factory)
		patient.SetOSFactWaitForTest(30 * time.Second)
		noQuery := iPhone
		noQuery.rights = 8191 &^ 16
		enrolment, channel := x.enrol(t, noQuery)
		x.observeOS(t, channel, staleSQL)
		started := time.Now()
		receipt, err := patient.Enqueue(ctx, session, enrolment, request(destructive.CommandDeviceLock, enrolment), key())
		if err != nil || receipt.OSFactNote != iosdestructive.OSFactStaleAtSend || x.informationQueries(t, enrolment) != 0 {
			t.Fatalf("receipt=%+v err=%v", receipt, err)
		}
		if elapsed := time.Since(started); elapsed >= 10*time.Second {
			t.Fatalf("waited %s with no possible answer", elapsed)
		}
	})

	t.Run("only a fresh fact refuses on version", func(t *testing.T) {
		old := iPhone
		old.version = "3.0"
		enrolment, channel := x.enrol(t, old)
		_, err := service.Enqueue(ctx, session, enrolment, request(destructive.CommandDeviceLock, enrolment), key())
		if !errors.Is(err, destructive.ErrIneligible) {
			t.Fatalf("fresh below-floor fact: %v", err)
		}
		x.observeOS(t, channel, staleSQL)
		receipt, err := service.Enqueue(ctx, session, enrolment, request(destructive.CommandDeviceLock, enrolment), key())
		if err != nil || receipt.OSFactNote != iosdestructive.OSFactStaleAtSend {
			t.Fatalf("stale below-floor fact: receipt=%+v err=%v", receipt, err)
		}
	})

	t.Run("ClearPasscode neither waits nor carries the note", func(t *testing.T) {
		patient := destructive.NewService(x.app, audit.NewPostgresAppender(), x.factory)
		patient.SetOSFactWaitForTest(30 * time.Second)
		enrolment, channel := x.enrol(t, iPhone)
		x.observeOS(t, channel, staleSQL)
		receipt, err := patient.Enqueue(ctx, session, enrolment, request(destructive.CommandClearPasscode, enrolment), key())
		if err != nil || receipt.OSFactNote != "" || x.informationQueries(t, enrolment) != 0 {
			t.Fatalf("receipt=%+v err=%v", receipt, err)
		}
	})
}
