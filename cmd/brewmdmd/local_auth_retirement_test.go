package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

// The same transient job that used to prune local challenges must still
// prune expired OIDC attempts without removing a sign-in in progress.
func TestOIDCOnlyMaintenancePrunesExpiredAuthorizationAttempts(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness, provider := startLedgerSchemaHarness(t), newFixtureIdentityProvider(t)
	process, err := startOIDCOnly(ctx, t, harness, oidcOnlyEnvironment(provider.server.URL), provider.server.Client())
	if err != nil {
		t.Fatal(err)
	}
	start := func() {
		t.Helper()
		request := httptest.NewRequestWithContext(ctx, http.MethodGet, firstOwnerOrigin+"/api/v1/auth/oidc/start", nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "navigate")
		request.Header.Set("Sec-Fetch-Dest", "document")
		recorder := httptest.NewRecorder()
		process.handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusSeeOther {
			t.Fatalf("OIDC sign-in start = %d, want 303", recorder.Code)
		}
	}

	pool := harness.ApplicationPool()
	start()
	var expiredID, liveID uuid.UUID
	if err := pool.QueryRow(ctx, `UPDATE oidc_authorization_attempts
		SET created_at = clock_timestamp() - make_interval(secs => $1::double precision) - interval '2 hours',
		    expires_at = clock_timestamp() - make_interval(secs => $1::double precision) - interval '1 hour'
		RETURNING id`, float64(limits.RetentionMaintenanceV1TransientStateRetentionSeconds)).Scan(&expiredID); err != nil {
		t.Fatalf("age the first authorization attempt: %v", err)
	}
	start()
	if err := pool.QueryRow(ctx, `SELECT id FROM oidc_authorization_attempts WHERE id <> $1`, expiredID).Scan(&liveID); err != nil {
		t.Fatalf("locate the second authorization attempt: %v", err)
	}

	runCtx, stop := context.WithTimeout(ctx, time.Minute)
	done := process.services.maintenance.Start(runCtx)
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("maintenance stopped: %v", err)
		}
	}()
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	for {
		var completed, expired, live bool
		if err := pool.QueryRow(runCtx, `SELECT
			EXISTS (SELECT 1 FROM maintenance_domain_runs WHERE domain = 'transient' AND completed_at IS NOT NULL),
			EXISTS (SELECT 1 FROM oidc_authorization_attempts WHERE id = $1),
			EXISTS (SELECT 1 FROM oidc_authorization_attempts WHERE id = $2)`, expiredID, liveID).Scan(&completed, &expired, &live); err != nil {
			t.Fatalf("read transient maintenance outcome: %v", err)
		}
		if completed {
			if expired || !live {
				t.Fatalf("after transient maintenance: expired attempt present = %t, live attempt present = %t; want false, true", expired, live)
			}
			return
		}
		select {
		case err := <-done:
			t.Fatalf("maintenance exited before completing transient work: %v", err)
		case <-runCtx.Done():
			t.Fatalf("transient maintenance did not complete: %v", runCtx.Err())
		case <-poll.C:
		}
	}
}
