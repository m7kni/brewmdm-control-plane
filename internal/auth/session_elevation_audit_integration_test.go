package auth

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func elevationEndedAudits(t *testing.T, h *testdb.Harness, session uuid.UUID) int {
	t.Helper()
	var n int
	if err := h.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FROM audit_events AS event
JOIN sessions AS session ON session.id = event.subject_id AND session.user_id = event.actor_user_id
WHERE event.event_type = 'session.elevation.ended' AND event.subject_id = $1
  AND event.actor_device_id IS NULL AND event.data = '{"schemaVersion":1}'::jsonb
  AND event.occurred_at - session.fresh_at = make_interval(secs => $2)`, session, authz.FreshnessWindow.Seconds()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	var total int
	if err := h.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE event_type = 'session.elevation.ended'`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != n {
		t.Fatalf("%d session.elevation.ended events, only %d name the session, its user and the moment its window closed", total, n)
	}
	return n
}

// Ending elevated access early is audited (#1664): one event naming the user
// and the session, only when the window was open. Reading it, or ending a
// window that has already closed, records nothing.
func TestEndSessionElevationAuditsAnOpenWindowOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startSSOSessionSchema(t)
	store := NewStore(h.ApplicationPool())

	t.Run("open window", func(t *testing.T) {
		credentials, session, _, _, _, _ := seedBrowserSession(ctx, t, h)
		before := elevationEndedAudits(t, h, session)
		if _, err := store.SessionElevation(ctx, credentials.SessionToken, credentials.CSRFToken); err != nil {
			t.Fatal(err)
		}
		if n := elevationEndedAudits(t, h, session); n != before {
			t.Fatalf("reading the window audited %d", n)
		}
		for attempt := 1; attempt <= 2; attempt++ {
			ended, err := store.EndSessionElevation(ctx, credentials.SessionToken, credentials.CSRFToken)
			if err != nil || ended.ElevatedUntil != nil {
				t.Fatalf("End now %d = %#v, %v", attempt, ended, err)
			}
			if n := elevationEndedAudits(t, h, session); n != 1 {
				t.Fatalf("after End now %d: audits = %d, want 1", attempt, n)
			}
		}
	})

	t.Run("expired window", func(t *testing.T) {
		credentials, session, _, _, _, _ := seedBrowserSession(ctx, t, h)
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - interval '1 hour' WHERE id = $1`, session); err != nil {
			t.Fatal(err)
		}
		if _, err := store.EndSessionElevation(ctx, credentials.SessionToken, credentials.CSRFToken); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'session.elevation.ended' AND subject_id = $1`, session).Scan(&n); err != nil || n != 0 {
			t.Fatalf("ending an expired window audited %d (%v)", n, err)
		}
	})

	t.Run("wrong CSRF", func(t *testing.T) {
		credentials, session, _, _, _, _ := seedBrowserSession(ctx, t, h)
		if _, err := store.EndSessionElevation(ctx, credentials.SessionToken, credentials.SessionToken); err == nil {
			t.Fatal("End now without the CSRF pair was answered")
		}
		var n int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'session.elevation.ended' AND subject_id = $1`, session).Scan(&n); err != nil || n != 0 {
			t.Fatalf("refused End now audited %d (%v)", n, err)
		}
	})
}

// An SSO session's window is ended and audited the same way.
func TestEndSessionElevationAuditsAnSSOSession(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startSSOSessionSchema(t)
	minted := firstSSOOwner(t, h)
	session := uuid.MustParse(minted.Session.ID)
	store := NewStore(h.ApplicationPool())
	ended, err := store.EndSessionElevation(ctx, minted.Credentials.SessionToken, minted.Credentials.CSRFToken)
	if err != nil || ended.ElevatedUntil != nil || ended.Method != StepUpMethodIdentityProvider {
		t.Fatalf("End now = %#v, %v", ended, err)
	}
	if n := elevationEndedAudits(t, h, session); n != 1 {
		t.Fatalf("audits = %d, want 1", n)
	}
}

// Concurrent End now requests for one session close its window once.
func TestEndSessionElevationAuditsConcurrentRequestsOnce(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	h := startSSOSessionSchema(t)
	store := NewStore(h.ApplicationPool())
	minted := firstSSOOwner(t, h)
	start := make(chan struct{})
	errs := make(chan error, 4)
	var wait sync.WaitGroup
	for range 4 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			_, err := store.EndSessionElevation(ctx, minted.Credentials.SessionToken, minted.Credentials.CSRFToken)
			errs <- err
		}()
	}
	close(start)
	wait.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := elevationEndedAudits(t, h, uuid.MustParse(minted.Session.ID)); n != 1 {
		t.Fatalf("concurrent End now audits = %d, want 1", n)
	}
}

// The audit row and the closed window commit together: when the event cannot
// be written the window stays open and the request fails.
func TestEndSessionElevationRollsBackWithoutItsAudit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startSSOSessionSchema(t)
	store := NewStore(h.ApplicationPool())
	minted := firstSSOOwner(t, h)
	for _, statement := range []string{
		`CREATE FUNCTION refuse_elevation_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type = 'session.elevation.ended' THEN RAISE EXCEPTION 'injected audit failure'; END IF; RETURN NEW; END $$`,
		`CREATE TRIGGER refuse_elevation_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION refuse_elevation_audit()`,
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.EndSessionElevation(ctx, minted.Credentials.SessionToken, minted.Credentials.CSRFToken); err == nil || !strings.Contains(err.Error(), "injected audit failure") {
		t.Fatalf("End now without its audit = %v, want the injected failure", err)
	}
	elevation, err := store.SessionElevation(ctx, minted.Credentials.SessionToken, minted.Credentials.CSRFToken)
	if err != nil || elevation.ElevatedUntil == nil {
		t.Fatalf("window after a failed End now = %#v, %v; want still open", elevation, err)
	}
}
