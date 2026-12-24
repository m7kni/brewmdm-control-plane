package activationlock_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

func TestRevealBurstActualProducer(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "ios")
	ctx := context.Background()
	if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	f.deliver(t, mdmcommand.NewPostgresQueue(f.h.ApplicationPool()).WithActivationLockCustody(f.manager), bypassSentinel)
	service := f.service()
	owner := revealUser{session: f.owner}
	threshold := int(accesscontrol.AccessControlV1SensitiveRevealBurstThreshold)
	// List itemCount, including a large list, and detail are NOT reveals.
	for _, count := range []int{0, threshold * threshold} {
		entry, err := audit.NewEndpointSecretMetadataList(f.owner.UserID, count)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.WithTx(ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error { return audit.NewPostgresAppender().Append(ctx, tx, entry) }); err != nil {
			t.Fatal(err)
		}
	}
	entry, err := audit.NewEndpointSecretMetadataDetail(f.owner.UserID, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WithTx(ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error { return audit.NewPostgresAppender().Append(ctx, tx, entry) }); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= threshold+1; i++ {
		got, err := f.reveal(t, service, owner, "device_recovery")
		if err != nil || got.BypassCode != bypassSentinel {
			t.Fatalf("reveal failed (value omitted): %v", err)
		}
		want := 0
		if i >= threshold {
			want = 1
		}
		if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.reveal.burst'`); n != want {
			t.Fatalf("after %d facts: alarms=%d want=%d", i, n, want)
		}
	}
	// A distinct actor cannot inherit the first actor's rolling count or suppression.
	admin := f.addUser(t, "admin")
	for i := 1; i <= threshold; i++ {
		if got, err := f.reveal(t, service, admin, "device_recovery"); err != nil || got.BypassCode != bypassSentinel {
			t.Fatalf("second actor reveal failed (value omitted): %v", err)
		}
		want := 1
		if i == threshold {
			want = 2
		}
		if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.reveal.burst'`); got != want {
			t.Fatalf("independent actor alarm count=%d want=%d", got, want)
		}
	}
	rows, err := f.h.ApplicationPool().Query(ctx, `SELECT actor_user_id,subject_id,data,occurred_at FROM audit_events WHERE event_type='sensitive.reveal.burst'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var actor uuid.UUID
		var subject uuid.NullUUID
		var raw []byte
		var at time.Time
		if err := rows.Scan(&actor, &subject, &raw, &at); err != nil {
			t.Fatal(err)
		}
		var data map[string]json.RawMessage
		if err := json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		var start, end time.Time
		if err := json.Unmarshal(data["windowStartedAt"], &start); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data["windowEndsAt"], &end); err != nil {
			t.Fatal(err)
		}
		if actor == uuid.Nil || subject.Valid || len(data) != 4 || string(data["schemaVersion"]) != "1" || string(data["reason"]) != `"reveal_burst"` || !start.Equal(at) || end.Sub(start) != time.Duration(accesscontrol.AccessControlV1SensitiveRevealBurstWindowSeconds)*time.Second {
			t.Fatal("alarm shape or window was not closed")
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE data::text LIKE '%' || $1 || '%'`, bypassSentinel); got != 0 {
		t.Fatal("bypass canary leaked to audit")
	}
	if got := f.count(t, `SELECT count(*) FROM outbox_events WHERE payload::text LIKE '%' || $1 || '%'`, bypassSentinel); got != 0 {
		t.Fatal("bypass canary leaked to outbox")
	}
}

// The clock is the only substituted collaborator. The actual appender's lock,
// insertion, bounded count query and suppression query still execute in PG.
type burstClockTx struct {
	pgx.Tx
	at            time.Time
	detectorFault bool
}

func (tx burstClockTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if strings.Contains(sql, "AS database_now") {
		return tx.Tx.QueryRow(ctx, `SELECT $1::timestamptz`, tx.at)
	}
	if tx.detectorFault && strings.HasPrefix(sql, "SELECT EXISTS (SELECT 1 FROM audit_events") {
		return tx.Tx.QueryRow(ctx, `SELECT 1/0`)
	}
	return tx.Tx.QueryRow(ctx, sql, args...)
}

type burstClockAppender struct {
	at            time.Time
	detectorFault bool
}

func (a burstClockAppender) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	return audit.NewPostgresAppender().Append(ctx, burstClockTx{Tx: tx.(pgx.Tx), at: a.at, detectorFault: a.detectorFault}, entry)
}

func TestRevealBurstWindowEdgesThroughProducer(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "ios")
	ctx := context.Background()
	if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	f.deliver(t, mdmcommand.NewPostgresQueue(f.h.ApplicationPool()).WithActivationLockCustody(f.manager), bypassSentinel)
	owner := revealUser{session: f.owner}
	at := time.Now().UTC().Truncate(time.Microsecond)
	window := time.Duration(accesscontrol.AccessControlV1SensitiveRevealBurstWindowSeconds) * time.Second
	threshold := int(accesscontrol.AccessControlV1SensitiveRevealBurstThreshold)
	revealAt := func(now time.Time) {
		t.Helper()
		svc := activationlock.NewService(f.h.ApplicationPool(), f.manager, burstClockAppender{at: now})
		if got, err := f.reveal(t, svc, owner, "device_recovery"); err != nil || got.BypassCode != bypassSentinel {
			t.Fatalf("edge reveal failed (value omitted): %v", err)
		}
	}
	// Threshold-1 exact lower-edge facts and one future fact must not count.
	for i := 0; i < threshold-1; i++ {
		revealAt(at.Add(-window))
	}
	revealAt(at.Add(time.Microsecond))
	revealAt(at)
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.reveal.burst'`); got != 0 {
		t.Fatal("lower edge/future facts counted")
	}
	// The same lower-edge facts qualify one microsecond before the edge.
	revealAt(at.Add(-time.Microsecond))
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.reveal.burst'`); got != 1 {
		t.Fatal("just-inside edge did not alarm")
	}
	// Fill the current window; suppression is inclusive at alarmAt.
	for i := 0; i < threshold; i++ {
		revealAt(at)
	}
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.reveal.burst'`); got != 1 {
		t.Fatal("alarm did not suppress inclusive start")
	}
	// At alarmAt+window-1us the receipt still suppresses; exact expiry is eligible.
	expiry := at.Add(-time.Microsecond).Add(window)
	revealAt(expiry.Add(-time.Microsecond))
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.reveal.burst'`); got != 1 {
		t.Fatal("suppression expired early")
	}
	revealAt(expiry)
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.reveal.burst'`); got != 2 {
		t.Fatal("exact suppression expiry did not alarm")
	}
	revealAt(expiry.Add(window))
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.reveal.burst'`); got != 2 {
		t.Fatal("expiry alarmed without rolling threshold")
	}
}

func TestRevealBurstFailuresRollbackValueAndRetry(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"reveal-append", "detector", "alarm-append", "alarm-outbox", "commit"} {
		t.Run(phase, func(t *testing.T) {
			f := newFixture(t, "ios")
			ctx := context.Background()
			if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
			f.deliver(t, mdmcommand.NewPostgresQueue(f.h.ApplicationPool()).WithActivationLockCustody(f.manager), bypassSentinel)
			owner := revealUser{session: f.owner}
			service := f.service()
			threshold := int(accesscontrol.AccessControlV1SensitiveRevealBurstThreshold)
			for i := 1; i < threshold; i++ {
				if _, err := f.reveal(t, service, owner, "device_recovery"); err != nil {
					t.Fatal(err)
				}
			}
			before := f.count(t, `SELECT count(*) FROM outbox_events`)
			if phase == "detector" {
				service = activationlock.NewService(f.h.ApplicationPool(), f.manager, burstClockAppender{at: time.Now().UTC(), detectorFault: true})
			} else {
				condition := `NEW.event_type='sensitive.reveal.burst'`
				table := "audit_events"
				timing := "BEFORE"
				if phase == "reveal-append" {
					condition = `NEW.event_type='mdm.activation-lock.bypass-code-revealed'`
				}
				if phase == "alarm-outbox" {
					table = "outbox_events"
					condition = `EXISTS(SELECT 1 FROM audit_events WHERE id::text=NEW.payload->>'auditEventId' AND event_type='sensitive.reveal.burst')`
				}
				f.exec(t, `CREATE FUNCTION fail_burst() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF `+condition+` THEN RAISE EXCEPTION 'burst injected failure'; END IF; RETURN NEW; END $$`)
				if phase == "commit" {
					f.exec(t, `CREATE CONSTRAINT TRIGGER fail_burst AFTER INSERT ON audit_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_burst()`)
				} else {
					f.exec(t, `CREATE TRIGGER fail_burst `+timing+` INSERT ON `+table+` FOR EACH ROW EXECUTE FUNCTION fail_burst()`)
				}
			}
			got, err := f.reveal(t, service, owner, "device_recovery")
			if err == nil || got.BypassCode != "" {
				t.Fatal("failure returned a value")
			}
			marker := "burst injected failure"
			if phase == "detector" {
				marker = "division by zero"
			}
			if !strings.Contains(err.Error(), marker) {
				t.Fatalf("wrong fault observed: %v", err)
			}
			if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-revealed'`); got != threshold-1 {
				t.Fatal("failed reveal fact committed")
			}
			if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.reveal.burst'`); got != 0 {
				t.Fatal("failed alarm committed")
			}
			if got := f.count(t, `SELECT count(*) FROM outbox_events`); got != before {
				t.Fatal("failed outbox intent committed")
			}
			if phase != "detector" {
				table := "audit_events"
				if phase == "alarm-outbox" {
					table = "outbox_events"
				}
				f.exec(t, `DROP TRIGGER fail_burst ON `+table)
			}
			// The failed transaction left nothing behind, so a retry succeeds.
			got, err = f.reveal(t, f.service(), owner, "device_recovery")
			if err != nil || got.BypassCode != bypassSentinel {
				t.Fatalf("retry failed (value omitted): %v", err)
			}
			if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.reveal.burst'`); got != 1 {
				t.Fatal("retry duplicated or lost alarm")
			}
		})
	}
}

func TestRevealBurstConcurrentProducerSessions(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "ios")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := activationlock.Sweep(ctx, f.h.ApplicationPool(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	f.deliver(t, mdmcommand.NewPostgresQueue(f.h.ApplicationPool()).WithActivationLockCustody(f.manager), bypassSentinel)
	service := f.service()
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, int(accesscontrol.AccessControlV1SensitiveRevealBurstThreshold)+1)
	for range int(accesscontrol.AccessControlV1SensitiveRevealBurstThreshold) + 1 {
		// Different sessions avoid an earlier session row lock accidentally being
		// the detector's serialisation mechanism.
		sessionID := uuid.New()
		f.exec(t, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sessionID, f.owner.UserID, digest32("token", sessionID), digest32("csrf", sessionID))
		testdb.SignIn(ctx, t, f.h.MigrationPool(), sessionID)
		session := f.owner
		session.ID = sessionID.String()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			got, err := service.RevealInWindow(ctx, session, f.enrolment, "device_recovery")
			if err == nil && got.BypassCode != bypassSentinel {
				err = errors.New("missing reveal value")
			}
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.reveal.burst'`); got != 1 {
		t.Fatalf("concurrent alarm count=%d want=1", got)
	}
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-revealed'`); got != int(accesscontrol.AccessControlV1SensitiveRevealBurstThreshold)+1 {
		t.Fatal("concurrent reveal facts lost")
	}
}
