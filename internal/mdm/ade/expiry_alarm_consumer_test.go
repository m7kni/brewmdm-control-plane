package ade_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

type recordingPublisher struct{ records []string }

func (p *recordingPublisher) PublishInTx(_ context.Context, _ pgx.Tx, event notification.EventType, record string) error {
	if event != notification.MDMCredentialExpiring {
		return errors.New("unexpected event")
	}
	p.records = append(p.records, record)
	return nil
}

// End to end against real prepared custody holding a token three days from
// expiry: a custody change that lands between preparation and comparison
// makes the custody read fail with ErrStaleImport, and that tick is skipped
// without an error or a claim. The next tick reads the token, claims the 7-day window
// and notifies once; a further tick in the same window does nothing.
func TestReportADETokenExpirySkipsStaleImportThenAlarmsFromRealCustody(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	expiresAt := time.Now().UTC().Add(3 * 24 * time.Hour).Truncate(time.Second)
	f := ade.NewAlarmCustodyFixtureForTest(t, expiresAt)
	publisher := &recordingPublisher{}

	blocker, err := f.Migration.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	var blockerPID uint32
	if err := blocker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&blockerPID); err != nil {
		t.Fatal(err)
	}
	// Hold the ADE onboarding lock so the custody read prepares, then waits
	// inside its comparison; the custody change lands in between.
	if _, err := blocker.Exec(ctx, `SELECT pg_advisory_xact_lock(248159)`); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		recorded bool
		err      error
	}
	result := make(chan outcome, 1)
	go func() {
		recorded, err := credentialalarm.ReportADETokenExpiry(ctx, f.Application, f.Custody, publisher)
		result <- outcome{recorded, err}
	}()
	waitForLockWaiter(ctx, t, f, blockerPID)
	if _, err := blocker.Exec(ctx, `UPDATE mdm_ade_token_custody SET created_at=created_at+interval '1 millisecond'`); err != nil {
		t.Fatal(err)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	stale := <-result
	if stale.err != nil || stale.recorded || len(publisher.records) != 0 {
		t.Fatalf("stale tick = (%v, %v) published=%v, want skipped without error", stale.recorded, stale.err, publisher.records)
	}

	recorded, err := credentialalarm.ReportADETokenExpiry(ctx, f.Application, f.Custody, publisher)
	if err != nil || !recorded {
		t.Fatalf("next tick = (%v, %v), want (true, nil)", recorded, err)
	}
	if recorded, err = credentialalarm.ReportADETokenExpiry(ctx, f.Application, f.Custody, publisher); err != nil || recorded {
		t.Fatalf("repeat tick = (%v, %v), want (false, nil)", recorded, err)
	}
	var window string
	var claimedExpiry time.Time
	if err := f.Application.QueryRow(ctx, `SELECT alarm_window,expires_at FROM mdm_credential_expiry_alarms WHERE credential_kind='ade-token'`).Scan(&window, &claimedExpiry); err != nil {
		t.Fatal(err)
	}
	if window != "7d" || !claimedExpiry.Equal(expiresAt) || len(publisher.records) != 1 {
		t.Fatalf("claim=(%s, %s) published=%v, want one 7d claim at %s", window, claimedExpiry, publisher.records, expiresAt)
	}
}

func waitForLockWaiter(ctx context.Context, t *testing.T, f ade.AlarmCustodyFixture, blockerPID uint32) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := f.Admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid<>$1 AND wait_event_type='Lock' AND datname=current_database())`, blockerPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("custody read never waited on the held onboarding lock")
		case <-ticker.C:
		}
	}
}
