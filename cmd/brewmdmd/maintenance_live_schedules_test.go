package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/maintenance"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func TestMaintenanceLiveSchedulesReadTheSavedSettingsAndTheProtocolDefaultsOtherwise(t *testing.T) {
	ctx := context.Background()
	source := maintenanceLiveSchedules(runtimesettings.Static{})
	quota, ok, err := source(ctx, maintenance.DomainQuota)
	defaults := maintenance.ProtocolScheduleSettings()
	if err != nil || !ok || quota.Cadence != time.Duration(defaults.QuotaCadenceSeconds)*time.Second || quota.BatchSize != int(defaults.QuotaBatchSize) { // #nosec G115 -- protocol bounds.
		t.Fatalf("unsaved quota schedule = %+v, %t, %v; want the protocol defaults", quota, ok, err)
	}
	unsaved, ok, err := source(ctx, maintenance.DomainTransient)
	if err != nil || !ok || unsaved.Cadence != time.Duration(defaults.TransientCadenceSeconds)*time.Second || unsaved.BatchSize != int(defaults.TransientBatchSize) { // #nosec G115 -- protocol bounds.
		t.Fatalf("unsaved transient schedule = %+v, %t, %v; want the protocol defaults", unsaved, ok, err)
	}
	saved := maintenanceLiveSchedules(runtimesettings.Static{
		runtimesettings.MaintenanceQuotaCadenceSeconds.Key():     int64(900),
		runtimesettings.MaintenanceQuotaBatchSize.Key():          int64(250),
		runtimesettings.MaintenanceTransientCadenceSeconds.Key(): int64(1800),
		runtimesettings.MaintenanceTransientBatchSize.Key():      int64(125),
	})
	if quota, ok, err = saved(ctx, maintenance.DomainQuota); err != nil || !ok || quota.Cadence != 15*time.Minute || quota.BatchSize != 250 {
		t.Fatalf("saved quota schedule = %+v, %t, %v", quota, ok, err)
	}
	transient, ok, err := saved(ctx, maintenance.DomainTransient)
	if err != nil || !ok || transient.Cadence != 30*time.Minute || transient.BatchSize != 125 {
		t.Fatalf("saved transient schedule = %+v, %t, %v; want the saved cadence and batch", transient, ok, err)
	}
	// The retired invitation job and the other domains do not use these settings.
	for _, domain := range []maintenance.Domain{maintenance.DomainInvitation, maintenance.DomainRetention, maintenance.DomainExternalDeviceMetadata} {
		if _, ok, err := saved(ctx, domain); ok || err != nil {
			t.Errorf("%s answered (%t, %v); it keeps its own schedule", domain, ok, err)
		}
	}
}

// Any one setting that cannot be read makes the domain's schedule unreadable: a
// saved batch is never paired with a default cadence, nor the reverse.
func TestMaintenanceLiveSchedulesAnswerNothingWhenOneSettingCannotBeRead(t *testing.T) {
	ctx := context.Background()
	for key, domain := range map[string]maintenance.Domain{
		runtimesettings.MaintenanceQuotaCadenceSeconds.Key():     maintenance.DomainQuota,
		runtimesettings.MaintenanceQuotaBatchSize.Key():          maintenance.DomainQuota,
		runtimesettings.MaintenanceTransientCadenceSeconds.Key(): maintenance.DomainTransient,
		runtimesettings.MaintenanceTransientBatchSize.Key():      maintenance.DomainTransient,
	} {
		source := maintenanceLiveSchedules(oneUnreadableSetting{key: key})
		if schedule, ok, err := source(ctx, domain); err == nil || ok || schedule != (maintenance.Schedule{}) {
			t.Errorf("with %s unreadable, %s answered (%+v, %t, %v); want an error and nothing else", key, domain, schedule, ok, err)
		}
	}
}

// oneUnreadableSetting answers every setting as unsaved, except key, which it
// cannot read.
type oneUnreadableSetting struct{ key string }

func (source oneUnreadableSetting) Lookup(_ context.Context, key string) (json.RawMessage, bool, error) {
	if key == source.key {
		return nil, false, errors.New("settings unavailable")
	}
	return nil, false, nil
}

// The server as main composes it: a cadence the Owner saves through Settings is
// what its maintenance scheduler completes a run on. Neither composition nor
// maintenance.NewRuntime may leave the live schedules out.
func TestTheComposedServerRunsMaintenanceOnTheSavedCadence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	idp := newFixtureIdentityProvider(t)
	transport := http.DefaultTransport
	http.DefaultTransport = idp.server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = transport })
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL))
	owner := console.signIn(oidcOnlySubject)

	wantCadences := map[maintenance.Domain]time.Duration{
		maintenance.DomainQuota:     47 * time.Minute,
		maintenance.DomainTransient: 53 * time.Minute,
		maintenance.DomainRetention: time.Duration(maintenance.ProtocolScheduleSettings().RetentionCadenceSeconds) * time.Second, // #nosec G115 -- a protocol bound.
	}
	for domain, key := range map[maintenance.Domain]string{
		maintenance.DomainQuota:     runtimesettings.MaintenanceQuotaCadenceSeconds.Key(),
		maintenance.DomainTransient: runtimesettings.MaintenanceTransientCadenceSeconds.Key(),
	} {
		body := fmt.Sprintf(`{"value":%d,"expectedRevision":0}`, int(wantCadences[domain].Seconds()))
		if status := console.call(owner, http.MethodPut, "/api/v1/settings/runtime/"+key, body, nil); status != http.StatusOK {
			t.Fatalf("save %s = %d", key, status)
		}
	}

	// An upgrade can leave an overdue invitation cursor. It must not become
	// eligible work even while the surviving jobs are all being scheduled.
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO maintenance_domain_cursors (domain, next_due_at, overdue_at)
		VALUES ('invitation', clock_timestamp() - interval '2 days', clock_timestamp() - interval '1 day')`); err != nil {
		t.Fatal(err)
	}
	const savedBatch = 321
	if status := console.call(owner, http.MethodPut, "/api/v1/settings/runtime/"+runtimesettings.MaintenanceTransientBatchSize.Key(), fmt.Sprintf(`{"value":%d,"expectedRevision":0}`, savedBatch), nil); status != http.StatusOK {
		t.Fatalf("save the transient batch = %d", status)
	}

	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	result := console.waveFour.maintenance.Start(runCtx)
	gaps := func() map[maintenance.Domain]time.Duration {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT c.domain, c.next_due_at - max(r.completed_at) FROM maintenance_domain_cursors c JOIN maintenance_domain_runs r ON r.domain = c.domain AND r.completed_at IS NOT NULL WHERE c.run_id IS NULL GROUP BY c.domain, c.next_due_at`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[maintenance.Domain]time.Duration{}
		for rows.Next() {
			var domain string
			var gap time.Duration
			if err := rows.Scan(&domain, &gap); err != nil {
				t.Fatal(err)
			}
			out[maintenance.Domain(domain)] = gap
		}
		if rows.Err() != nil {
			t.Fatal(rows.Err())
		}
		return out
	}
	var got map[maintenance.Domain]time.Duration
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		got = gaps()
		if got[maintenance.DomainQuota] > 0 && got[maintenance.DomainTransient] > 0 && got[maintenance.DomainRetention] > 0 {
			break
		}
	}
	stop()
	if err := <-result; err != nil {
		t.Fatalf("maintenance stopped with %v", err)
	}
	for domain, want := range wantCadences {
		if got[domain] != want {
			t.Errorf("%s is next due %v after it completed, want %v (all: %v)", domain, got[domain], want, got)
		}
	}
	var invitationRuns int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM maintenance_domain_runs WHERE domain = 'invitation'`).Scan(&invitationRuns); err != nil {
		t.Fatal(err)
	}
	if invitationRuns != 0 {
		t.Errorf("the scheduler started %d retired invitation runs", invitationRuns)
	}
	// The transient run carries the batch the Owner saved.
	var batch int64
	if err := pool.QueryRow(ctx, `SELECT transient_batch_size FROM maintenance_domain_runs WHERE domain = 'transient' AND completed_at IS NOT NULL ORDER BY scheduled_at LIMIT 1`).Scan(&batch); err != nil || batch != savedBatch {
		t.Errorf("transient run batch = %d, %v; want the saved %d", batch, err, savedBatch)
	}
}
