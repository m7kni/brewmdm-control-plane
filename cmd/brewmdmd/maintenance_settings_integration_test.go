package main

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

func TestServedMaintenanceSettingsRescheduleRunningCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	idp := newFixtureIdentityProvider(t)
	transport := http.DefaultTransport
	http.DefaultTransport = idp.server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = transport })
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL))
	owner := console.signIn(oidcOnlySubject)
	cadence := runtimesettings.MaintenanceTransientCadenceSeconds
	batch := runtimesettings.MaintenanceTransientBatchSize
	shortCadence := int64(limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds)
	// Start with a waiting job whose last completion is already older than
	// the short cadence, but whose current deadline is still well ahead.
	pool := harness.ApplicationPool()
	previous := uuid.New()
	var lastCompleted time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp() - make_interval(secs => $1::double precision)`, float64(shortCadence+1)).Scan(&lastCompleted); err != nil {
		t.Fatal(err)
	}
	initialDue := lastCompleted.Add(runtimesettings.Seconds(cadence.Default()))
	for _, fixture := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at, completed_at)
VALUES ($1, 'transient', $2::timestamptz - interval '1 second', $2)`, []any{previous, lastCompleted}},
		{`INSERT INTO maintenance_domain_cursors (domain, next_due_at, overdue_at)
VALUES ('transient', $1, $2)`, []any{initialDue, initialDue.Add(runtimesettings.Seconds(cadence.Default()))}},
		{`INSERT INTO materialized_export_jobs (id, created_by_user_id, idempotency_digest, model, source_at, row_count, created_at, expires_at)
SELECT gen_random_uuid(), users.id, sha256(n::text::bytea), 'devices', clock_timestamp() - interval '1 day', 0,
       clock_timestamp() - interval '1 day', clock_timestamp() - interval '1 hour'
FROM users JOIN access_assignments a ON a.user_id=users.id CROSS JOIN generate_series(1, 3) n WHERE a.role = 'owner'`, nil},
	} {
		if _, err := pool.Exec(ctx, fixture.sql, fixture.args...); err != nil {
			t.Fatal(err)
		}
	}

	workerCtx, stop := context.WithCancel(ctx)
	worker := console.waveFour.maintenance.Start(workerCtx)
	defer func() {
		stop()
		if err := <-worker; err != nil {
			t.Errorf("maintenance stopped with %v", err)
		}
	}()
	waitForRun := func(domain string, before uuid.UUID) {
		t.Helper()
		// The scheduler checks for a change at least every 30 seconds. The
		// deadline is longer than that, but well before the old due time.
		waitCtx, end := context.WithTimeout(ctx, 45*time.Second)
		defer end()
		ticks := time.NewTicker(50 * time.Millisecond)
		defer ticks.Stop()
		for {
			var ran bool
			if err := pool.QueryRow(waitCtx, `SELECT EXISTS (
SELECT 1 FROM maintenance_domain_runs WHERE completed_at IS NOT NULL AND domain = $1 AND run_id <> $2)`, domain, before).Scan(&ran); err != nil {
				t.Fatalf("read completed maintenance run: %v", err)
			}
			if ran {
				return
			}
			select {
			case <-waitCtx.Done():
				t.Fatalf("no new completed %s maintenance run", domain)
			case <-ticks.C:
			}
		}
	}
	waitForRun("quota", uuid.Nil)
	countExports := func() int {
		t.Helper()
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM materialized_export_jobs`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if got := countExports(); got != 3 {
		t.Fatalf("exports before saving = %d, want 3", got)
	}

	viewerID := uuid.New()
	if _, err := pool.Exec(ctx, insertFixtureAssignment, viewerID, "auditor"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id, state)
SELECT id, issuer, 'maintenance-viewer', $1, 'active' FROM oidc_connections WHERE state = 'active'`, viewerID); err != nil {
		t.Fatal(err)
	}
	viewer := console.signIn("maintenance-viewer")
	const settingsPath = "/api/v1/settings/runtime/"
	put := func(account consoleAccount, key string, value int64, want int) {
		t.Helper()
		body := fmt.Sprintf(`{"value":%d,"expectedRevision":0}`, value)
		if got := console.call(account, http.MethodPut, settingsPath+key, body, nil); got != want {
			t.Fatalf("save %s = %d, want %d", key, got, want)
		}
	}
	put(viewer, batch.Key(), 2, http.StatusForbidden)
	put(owner, cadence.Key(), shortCadence-1, http.StatusBadRequest)
	put(owner, batch.Key(), 1, http.StatusOK)
	put(owner, cadence.Key(), shortCadence, http.StatusOK)
	waitForRun("transient", previous)

	// Each pass removes at most the saved batch. A full pass starts the next
	// one at once, so the backlog drains before the saved cadence applies.
	const passes = `FROM maintenance_domain_runs r JOIN retention_maintenance_receipts m USING (run_id)
WHERE r.domain = 'transient' AND r.run_id <> $1 AND r.completed_at IS NOT NULL AND m.retention_class = 'transient-auth-device-state'`
	drained := time.Now().Add(45 * time.Second)
	for {
		var short bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 `+passes+` AND m.affected_count = 0)`, previous).Scan(&short); err != nil {
			t.Fatal(err)
		}
		if short {
			break
		}
		if time.Now().After(drained) {
			t.Fatalf("the backlog did not drain, %d exports left", countExports())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := countExports(); got != 0 {
		t.Fatalf("exports after the backlog drained = %d, want 0", got)
	}
	var full, other int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE m.affected_count = 1 AND r.transient_batch_size = 1),
 count(*) FILTER (WHERE m.affected_count > 1 OR r.transient_batch_size <> 1) `+passes, previous).Scan(&full, &other); err != nil {
		t.Fatal(err)
	}
	if full < 3 || other != 0 {
		t.Fatalf("passes that removed the saved batch of 1 = %d, passes with another batch = %d, want at least 3 and 0", full, other)
	}

	var scheduled, firstCompleted, lastPass, nextDue time.Time
	if err := pool.QueryRow(ctx, `SELECT min(r.scheduled_at), min(r.completed_at), max(r.completed_at),
 (SELECT next_due_at FROM maintenance_domain_cursors WHERE domain = 'transient') `+passes, previous).Scan(&scheduled, &firstCompleted, &lastPass, &nextDue); err != nil {
		t.Fatal(err)
	}
	gap := runtimesettings.Seconds(shortCadence)
	if !scheduled.Equal(lastCompleted.Add(gap)) || !firstCompleted.Before(initialDue) || !nextDue.Equal(lastPass.Add(gap)) {
		t.Fatalf("saved cadence did not move the passes: first scheduled %v, first completed %v, last completed %v, next due %v, old deadline %v", scheduled, firstCompleted, lastPass, nextDue, initialDue)
	}
	reopened := console.settings(viewer)
	for key, want := range map[string]string{cadence.Key(): fmt.Sprint(shortCadence), batch.Key(): "1"} {
		got := reopened.setting(t, key)
		if reopened.WriteAvailable || string(got.Value) != want || got.Revision != 1 || got.UpdatedBy == nil {
			t.Fatalf("reopened %s = %s revision %d, want %s revision 1 visible to the auditor", key, got.Value, got.Revision, want)
		}
		var history runtimesettings.SettingHistory
		if status := console.call(viewer, http.MethodGet, settingsPath+key+"/history", "", &history); status != http.StatusOK {
			t.Fatalf("read audit history for %s = %d", key, status)
		}
		if len(history.Entries) != 1 || string(history.Entries[0].After) != want || history.Entries[0].ActorUserID != *got.UpdatedBy {
			t.Errorf("audit history for %s = %+v, want only the accepted save", key, history)
		}
	}
}
