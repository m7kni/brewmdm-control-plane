package oidc

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestStepUpSettlementKeepsTheFirstTerminalOutcome(t *testing.T) {
	t.Parallel()
	f := newDisplayFixture(t)
	const subject = "settlement-fixture-subject"
	userID, identityID := f.link(t, subject, "auditor")
	pool := f.harness.ApplicationPool()
	var session GeneralSession
	if err := pgx.BeginFunc(f.ctx, pool, func(tx pgx.Tx) error {
		var err error
		session, err = f.service.sessionMinter.MintGeneralSession(f.ctx, tx, userID, identityID)
		return err
	}); err != nil {
		t.Fatalf("mint synthetic session: %v", err)
	}

	// Take two ordinary attempts through the one-time claim. The settlement
	// test starts where provider verification would hand off to the service.
	selected := claimStepUpForSettlement(f.ctx, t, f.service, userID, session.ID)
	sibling := claimStepUpForSettlement(f.ctx, t, f.service, userID, session.ID)
	finish := func(claimed claimedAuthorization) error {
		return f.service.finishVerifiedStepUp(f.ctx, session.ID, claimed, verifiedIdentity{
			identity:  Identity{Issuer: f.issuer, Subject: subject},
			authTime:  claimed.startedAt,
			expiresAt: claimed.startedAt.Add(time.Minute),
		})
	}
	cancel := func(ref uuid.UUID, want StepUpCancellation) {
		t.Helper()
		if got, err := f.service.CancelStepUp(f.ctx, userID, session.ID, ref); err != nil || got != want {
			t.Fatalf("cancel = %q (%v), want %q", got, err, want)
		}
	}
	proofAndAudits := func() (time.Time, int) {
		t.Helper()
		var proof time.Time
		var audits int
		if err := pool.QueryRow(f.ctx, `SELECT fresh_at,
(SELECT count(*) FROM audit_events WHERE actor_user_id = $2 AND event_type = 'user.authenticated')
FROM sessions WHERE id = $1`, session.ID, userID).Scan(&proof, &audits); err != nil {
			t.Fatalf("read proof and authentication audit: %v", err)
		}
		return proof, audits
	}
	assertOutcome := func(ref uuid.UUID, want string) {
		t.Helper()
		if got := readStepUpOutcome(f.ctx, t, f.harness, ref); got != want {
			t.Fatalf("attempt outcome = %q, want %q", got, want)
		}
	}

	before, beforeAudits := proofAndAudits()
	cancel(selected.attemptID, StepUpCancellationConfirmed)
	var refusal authenticationFailure
	if err := finish(selected); !errors.As(err, &refusal) || refusal.cause != obs.CauseAttemptNotFound {
		t.Fatalf("finish after cancellation = %v, want refusal at the attempt gate", err)
	}
	assertOutcome(selected.attemptID, "cancelled")
	assertOutcome(sibling.attemptID, "")
	if proof, audits := proofAndAudits(); !proof.Equal(before) || audits != beforeAudits {
		t.Fatal("cancelling the selected attempt changed the existing proof or audit")
	}

	if err := finish(sibling); err != nil {
		t.Fatalf("finish the unaffected sibling: %v", err)
	}
	confirmed, confirmedAudits := proofAndAudits()
	if !confirmed.After(before) || confirmedAudits != beforeAudits+1 {
		t.Fatal("completion did not advance the proof and append its audit")
	}
	cancel(sibling.attemptID, StepUpAlreadySettled)
	assertOutcome(sibling.attemptID, "completed")
	assertOutcome(selected.attemptID, "cancelled")
	if proof, audits := proofAndAudits(); !proof.Equal(confirmed) || audits != confirmedAudits {
		t.Fatal("cancellation after completion changed the committed proof or audit")
	}
}

func claimStepUpForSettlement(ctx context.Context, t *testing.T, service *Service, userID, sessionID uuid.UUID) claimedAuthorization {
	t.Helper()
	start, err := service.BeginStepUp(ctx, userID, sessionID)
	if err != nil {
		t.Fatalf("begin synthetic step-up: %v", err)
	}
	authorization, err := url.Parse(start.URL)
	if err != nil {
		t.Fatalf("parse synthetic step-up: %v", err)
	}
	claimed, err := service.claimAuthorization(ctx, sessionID, digestStepUpState(authorization.Query().Get("state")), digestStepUpCorrelation(sessionID, start.BrowserCorrelation))
	if err != nil || claimed.attemptID != start.AttemptRef {
		t.Fatalf("claim of the selected attempt: %v", err)
	}
	return claimed
}

func readStepUpOutcome(ctx context.Context, t *testing.T, harness *testdb.Harness, ref uuid.UUID) string {
	t.Helper()
	var outcome string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT coalesce(step_up_outcome, '') FROM oidc_authorization_attempts WHERE id = $1`, ref).Scan(&outcome); err != nil {
		t.Fatalf("read attempt outcome: %v", err)
	}
	return outcome
}
