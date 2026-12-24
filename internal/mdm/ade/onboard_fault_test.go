package ade

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
)

func activeCredentialFixture(t *testing.T, f *onboardFixture) string {
	t.Helper()
	var raw string
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT to_jsonb(c)::text FROM mdm_instance_credentials c WHERE credential_kind='ade-token'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestADEOnboardingRenewalAuditAndCommitFaultPreserveActive(t *testing.T) {
	for _, fault := range []string{"audit", "commit"} {
		t.Run(fault, func(t *testing.T) {
			f := newOnboardFixture(t)
			initial := startInitial(t, f)
			first, upload := validatedCandidate(t, f, initial, time.Now().UTC().Add(time.Hour))
			defer clear(upload)
			activatePreview(t, f, initial, first, uuid.NewString())
			if _, err := f.h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET ade_cursor='retained-cursor',ade_cursor_observed_at='2030-01-01T00:00:00.123456Z' WHERE credential_kind='ade-token'`); err != nil {
				t.Fatal(err)
			}
			renew, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "renew"}, uuid.NewString())
			if err != nil {
				t.Fatal(err)
			}
			candidate, secondUpload := validatedCandidate(t, f, renew, time.Now().UTC().Add(2*time.Hour))
			defer clear(secondUpload)
			if _, err = f.h.MigrationPool().Exec(t.Context(), `CREATE FUNCTION test_onboarding_terminal_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='mdm.ade.onboarding.completed' THEN RAISE EXCEPTION 'constructed terminal fault'; END IF; RETURN NEW; END $$`); err != nil {
				t.Fatal(err)
			}
			statement := `CREATE TRIGGER test_onboarding_terminal_fail BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION test_onboarding_terminal_fail()`
			if fault == "commit" {
				statement = `CREATE CONSTRAINT TRIGGER test_onboarding_terminal_fail AFTER INSERT ON audit_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_onboarding_terminal_fail()`
			}
			if _, err = f.h.MigrationPool().Exec(t.Context(), statement); err != nil {
				t.Fatal(err)
			}
			before, count := activeCredentialFixture(t, f), custodyCount(t, f)
			err = f.service.Activate(t.Context(), f.owner, renew.SessionID, OnboardingActivateRequest{candidate.CandidateID, candidate.ServerUUID, false}, uuid.NewString())
			if !errors.Is(err, ErrCustodyUnavailable) {
				t.Fatalf("constructed %s fault was not reached: %v", fault, err)
			}
			if activeCredentialFixture(t, f) != before || custodyCount(t, f) != count {
				t.Fatal("failed activation changed sealed version/metadata/cursor or immutable history")
			}
			recovered, err := f.service.Recover(t.Context(), f.owner)
			if err != nil || recovered.SessionID != renew.SessionID || recovered.CertificatePEM != renew.CertificatePEM {
				t.Fatal("failed activation destroyed pending resumability")
			}
			var receipts int
			if err = f.h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_ade_onboarding_records WHERE record_kind='terminal'`).Scan(&receipts); err != nil || receipts != 1 {
				t.Fatal("failed activation appended orphan terminal outcome")
			}
		})
	}
}

func TestADEOnboardingCancellationPreservesPendingAndActive(t *testing.T) {
	f := newOnboardFixture(t)
	initial := startInitial(t, f)
	p, upload := validatedCandidate(t, f, initial, time.Now().UTC().Add(time.Hour))
	defer clear(upload)
	activatePreview(t, f, initial, p, uuid.NewString())
	if _, err := f.h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET ade_cursor='retained-cursor',ade_cursor_observed_at=clock_timestamp() WHERE credential_kind='ade-token'`); err != nil {
		t.Fatal(err)
	}
	renew, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "renew"}, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	candidate, newUpload := validatedCandidate(t, f, renew, time.Now().UTC().Add(2*time.Hour))
	defer clear(newUpload)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	before, count := activeCredentialFixture(t, f), custodyCount(t, f)
	f.beforeGuard = func(exchange int) {
		if exchange == 1 {
			cancel()
		}
	}
	err = f.service.Activate(ctx, f.owner, renew.SessionID, OnboardingActivateRequest{candidate.CandidateID, candidate.ServerUUID, false}, uuid.NewString())
	if err == nil || activeCredentialFixture(t, f) != before || custodyCount(t, f) != count {
		t.Fatal("cancelled activation changed active/terminal custody")
	}
	f.beforeGuard = nil
	recovered, err := f.service.Recover(t.Context(), f.owner)
	if err != nil || recovered.SessionID != renew.SessionID {
		t.Fatal("cancellation destroyed durable pending intent")
	}
}

// exactExpiryWindow is how far ahead of the moment the candidate is validated its token
// expires. Everything Activate does before its final write (reads, decryption, the
// account exchanges) is itself checked against that expiry on the database clock, so the
// window must outlast it at any host load: an Activate that is refused earlier proves
// nothing about the final boundary. The trigger below does not stall for a fixed time; it
// waits until the exact expiry has passed, so a window larger than the work only costs
// the remaining wait, and the test cannot be failed by a slow host.
const exactExpiryWindow = 10 * time.Second

// A real SQL trigger stalls the final admission after token/head/cursor writes until the
// exact expiry has passed. Exact expiry must then roll back all effects, not just deny a
// later exchange.
func TestADEOnboardingExactExpiryBeforeActivationCommit(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	var now time.Time
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	expiry := now.UTC().Add(exactExpiryWindow).Truncate(time.Second).Add(123456789 * time.Nanosecond)
	p, upload := validatedCandidate(t, f, start, expiry)
	defer clear(upload)
	// The trigger waits for the database clock to pass the expiry (plus a margin for the
	// microsecond rounding of timestamptz), however early or late it fires.
	trigger := fmt.Sprintf(`CREATE SEQUENCE test_ade_commit_reached; GRANT USAGE,SELECT ON SEQUENCE test_ade_commit_reached TO brewmdm_app; CREATE FUNCTION test_ade_expire_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='mdm.ade.onboarding.completed' THEN PERFORM nextval('test_ade_commit_reached'); PERFORM pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM ('%s'::timestamptz - clock_timestamp()))) + 0.25); END IF; RETURN NEW; END $$; CREATE TRIGGER test_ade_expire_commit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION test_ade_expire_commit()`, expiry.Format(time.RFC3339Nano))
	if _, err := f.h.MigrationPool().Exec(t.Context(), trigger); err != nil {
		t.Fatal(err)
	}
	before := custodyCount(t, f)
	activationStarted := time.Now()
	err := f.service.Activate(t.Context(), f.owner, start.SessionID, OnboardingActivateRequest{p.CandidateID, p.ServerUUID, false}, uuid.NewString())
	var reached bool
	if e := f.h.MigrationPool().QueryRow(t.Context(), `SELECT is_called FROM test_ade_commit_reached`).Scan(&reached); e != nil || !reached {
		t.Fatalf("expiry test never reached final write/commit boundary: Activate returned %v after %s of a %s expiry window, so the earlier steps used the window up", err, time.Since(activationStarted).Round(time.Millisecond), exactExpiryWindow)
	}
	if !errors.Is(err, ErrOnboardingStale) || custodyCount(t, f) != before {
		t.Fatalf("exact expiry during final write admitted or orphaned custody: %v", err)
	}
	recovered, err := f.service.Recover(t.Context(), f.owner)
	if err != nil || recovered.SessionID != start.SessionID {
		t.Fatal("expired commit lost pending state")
	}
}

func TestADEOnboardingActivationWinsTerminalRace(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	p, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(time.Hour))
	defer clear(upload)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	blocker, err := f.h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if _, err = blocker.Exec(ctx, `SELECT pg_advisory_xact_lock(248175)`); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(ctx, `CREATE FUNCTION test_ade_race_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='mdm.ade.onboarding.completed' THEN PERFORM pg_advisory_xact_lock(248175); END IF; RETURN NEW; END $$; CREATE TRIGGER test_ade_race_commit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION test_ade_race_commit()`); err != nil {
		t.Fatal(err)
	}
	activated := make(chan error, 1)
	go func() {
		activated <- f.service.Activate(ctx, f.owner, start.SessionID, OnboardingActivateRequest{p.CandidateID, p.ServerUUID, false}, uuid.NewString())
	}()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err = f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND locktype='advisory' AND objid=248175 AND NOT granted)`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("activation final transaction not observed")
		case <-ticker.C:
		}
	}
	abandoned := make(chan error, 1)
	go func() {
		abandoned <- f.service.Abandon(ctx, f.owner, start.SessionID, OnboardingAbandonRequest{nil, true}, uuid.NewString())
	}()
	if err = blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-activated; err != nil {
		t.Fatal(err)
	}
	if err = <-abandoned; !errors.Is(err, ErrOnboardingStale) {
		t.Fatalf("late abandon overwrote completion: %v", err)
	}
	var outcomes, tokens int
	if err = f.h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_ade_onboarding_records WHERE record_kind='terminal'),(SELECT count(*) FROM mdm_ade_token_custody)`).Scan(&outcomes, &tokens); err != nil || outcomes != 1 || tokens != 1 {
		t.Fatal("terminal race installed duplicate/lost outcomes")
	}
	coords, err := f.service.custody.Coordinates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	token, err := f.service.custody.Load(ctx, coords)
	if err != nil {
		t.Fatal("race winner lacks strict provenance")
	}
	token.Clear()
}

// Use the authenticated staging contract's original 15-minute lifetime, merely
// move the constructed ceremony into the past. Replays cannot refresh deadlines.
func TestADEOnboardingExpiredCandidateRefusesReplayAndActivation(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	expiry := time.Now().UTC().Add(time.Hour)
	raw := constructedADEToken(t, expiry)
	defer clear(raw)
	upload := constructedOnboardingCMS(t, publicCert(t, start), raw, cmsFixtureOptions{})
	defer clear(upload)
	idem := uuid.NewString()
	p, err := f.service.Validate(t.Context(), f.owner, start.SessionID, upload, idem)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.h.MigrationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	repo, err := newOnboardingRepository(t.Context(), tx, f.manager)
	if err != nil {
		t.Fatal(err)
	}
	i, _, err := repo.head(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := repo.candidate(t.Context(), p.CandidateID, *i)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(candidate.Token)
	candidate.Deadline = time.Now().UTC().Add(-time.Second)
	candidate.VerifiedAt = candidate.Deadline.Add(-time.Duration(f.service.limits.CandidateSeconds) * time.Second)
	i.CreatedAt = candidate.VerifiedAt.Add(-time.Second)
	update := func(kind, id, table, column string, value any) {
		t.Helper()
		encoded, e := marshalOnboarding(value)
		if e != nil {
			t.Fatal(e)
		}
		defer clear(encoded)
		if kind == "intent" {
			s, e := f.manager.SealADEOnboardingState(t.Context(), id, encoded)
			if e != nil {
				t.Fatal(e)
			}
			_, e = tx.Exec(t.Context(), `UPDATE `+table+` SET nonce=$2,ciphertext=$3,tag=$4 WHERE `+column+`=$1`, id, s.Nonce, s.Ciphertext, s.Tag)
			if e != nil {
				t.Fatal(e)
			}
		} else {
			s, e := f.manager.SealADEOnboardingCandidate(t.Context(), id, encoded)
			if e != nil {
				t.Fatal(e)
			}
			_, e = tx.Exec(t.Context(), `UPDATE `+table+` SET nonce=$2,ciphertext=$3,tag=$4,created_at=$5 WHERE `+column+`=$1`, id, s.Nonce, s.Ciphertext, s.Tag, adeExpiryDatabaseProjection(candidate.VerifiedAt))
			if e != nil {
				t.Fatal(e)
			}
		}
	}
	update("intent", i.RecordID, "mdm_ade_onboarding_records", "record_id", i)
	update("candidate", candidate.CandidateID, "mdm_ade_onboarding_candidates", "candidate_id", candidate)
	if err = tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	before, calls := custodyCount(t, f), f.calls
	if _, err = f.service.Validate(t.Context(), f.owner, start.SessionID, upload, idem); !errors.Is(err, ErrOnboardingStale) {
		t.Fatal("expired candidate replay extended deadline")
	}
	if err = f.service.Activate(t.Context(), f.owner, start.SessionID, OnboardingActivateRequest{p.CandidateID, p.ServerUUID, false}, uuid.NewString()); !errors.Is(err, ErrOnboardingStale) {
		t.Fatal("expired candidate activated")
	}
	if custodyCount(t, f) != before || f.calls != calls {
		t.Fatal("expired candidate dispatched/appended custody")
	}
}
