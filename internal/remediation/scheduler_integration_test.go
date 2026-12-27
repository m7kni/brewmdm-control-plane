package remediation

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenancewindow"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type databaseUpgradeMaterializer struct{ calls int }

func (m *databaseUpgradeMaterializer) MaterializeAutomaticUpgrade(ctx context.Context, tx pgx.Tx, actor string, request UpgradeRequest, now time.Time) (string, error) {
	m.calls++
	id := uuid.NewString()
	_, err := tx.Exec(ctx, `INSERT INTO operations (id,creator_kind,creator_user_id,command_kind,package_kind,package_identity,target_snapshot_digest,target_snapshot_json,request_digest,request_json,protocol_version,created_at,expires_at) VALUES ($1,'console-user',$2,'homebrew-upgrade','formula',$3,$4,'{}',$5,'{}',1,$6::timestamptz,$6::timestamptz + interval '1 hour')`, id, actor, request.PackageIdentity, []byte("targets-"+id), []byte("request-"+id), now)
	return id, err
}

type failSecondUpgradeMaterializer struct{ calls int }

func (m *failSecondUpgradeMaterializer) MaterializeAutomaticUpgrade(ctx context.Context, tx pgx.Tx, actor string, request UpgradeRequest, now time.Time) (string, error) {
	m.calls++
	if m.calls == 2 {
		return "", errors.New("synthetic materialization failure")
	}
	return (&databaseUpgradeMaterializer{}).MaterializeAutomaticUpgrade(ctx, tx, actor, request, now)
}

type remediationMaintenanceWindowGate struct {
	decision maintenancewindow.SubjectDecision
	err      error
	calls    int
}

func (gate *remediationMaintenanceWindowGate) EvaluateSubjectsInTx(context.Context, pgx.Tx, time.Time, []string) (maintenancewindow.SubjectDecision, error) {
	gate.calls++
	return gate.decision, gate.err
}

func TestSchedulerDatabaseWindowEvaluationFailureDoesNotFailureHalt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, _ := seedRemediationFinding(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE remediation_global_settings SET enabled=true,changed_by_user_id=$1`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO remediation_ring_settings(ring,enabled,wave_limit,changed_by_user_id) VALUES('canary',true,1,$1)`, actor); err != nil {
		t.Fatal(err)
	}
	scheduler, err := NewScheduler(harness.ApplicationPool(), &databaseUpgradeMaterializer{})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	gate := &remediationMaintenanceWindowGate{err: maintenancewindow.ErrUnavailable}
	if err := scheduler.SetMaintenanceWindowGate(gate); err != nil {
		t.Fatalf("SetMaintenanceWindowGate: %v", err)
	}
	if _, err := scheduler.Run(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Run error = %v, want ErrUnavailable", err)
	}
	var halted bool
	var audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT failure_halted,(SELECT count(*) FROM remediation_configuration_audit WHERE action='automatic-failure-halt') FROM remediation_global_settings WHERE singleton`).Scan(&halted, &audits); err != nil {
		t.Fatalf("read halt state: %v", err)
	}
	if halted || audits != 0 {
		t.Fatalf("maintenance evaluation failure halted=%t audits=%d", halted, audits)
	}
}

func TestSchedulerDatabaseDefersEligibleFindingUntilMaintenanceWindowOpens(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, _ := seedRemediationFinding(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE remediation_global_settings SET enabled=true,changed_by_user_id=$1`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO remediation_ring_settings(ring,enabled,wave_limit,changed_by_user_id) VALUES('canary',true,1,$1)`, actor); err != nil {
		t.Fatal(err)
	}

	materializer := &databaseUpgradeMaterializer{}
	gate := &remediationMaintenanceWindowGate{decision: maintenancewindow.SubjectDecision{Decision: maintenancewindow.Decision{
		Blocked: true, WindowName: "Release freeze", NextOpen: time.Now().UTC().Add(time.Hour), Reason: maintenancewindow.ReasonWindowBlocked,
	}}}
	scheduler, err := NewScheduler(harness.ApplicationPool(), materializer)
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	if err := scheduler.SetMaintenanceWindowGate(gate); err != nil {
		t.Fatalf("SetMaintenanceWindowGate: %v", err)
	}
	result, err := scheduler.Run(ctx)
	if err != nil || materializer.calls != 0 || len(result.Decisions) != 1 || result.Decisions[0].Outcome != "skipped" || result.Decisions[0].Reason != "deferred by window Release freeze until "+gate.decision.NextOpen.UTC().Format(time.RFC3339) {
		t.Fatalf("deferred Run = %#v, %v; calls=%d", result, err, materializer.calls)
	}
	var storedReason string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT reason FROM remediation_decisions ORDER BY decided_at DESC,id DESC LIMIT 1`).Scan(&storedReason); err != nil || storedReason != result.Decisions[0].Reason {
		t.Fatalf("stored deferral reason=%q err=%v", storedReason, err)
	}

	gate.decision = maintenancewindow.SubjectDecision{}
	result, err = scheduler.Run(ctx)
	if err != nil || materializer.calls != 1 || len(result.Decisions) != 1 || result.Decisions[0].Outcome != "created" {
		t.Fatalf("open-window Run = %#v, %v; calls=%d", result, err, materializer.calls)
	}
	if gate.calls != 2 {
		t.Fatalf("maintenance gate calls=%d, want two", gate.calls)
	}
}

func TestSchedulerDatabaseDefaultGlobalOnlyAndEnabledRingRemainUpgradeOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, device := seedRemediationFinding(ctx, t, harness)
	materializer := &databaseUpgradeMaterializer{}
	scheduler, err := NewScheduler(harness.ApplicationPool(), materializer)
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}

	result, err := scheduler.Run(ctx)
	if err != nil || materializer.calls != 0 || len(result.Decisions) != 1 || result.Decisions[0].Reason != "global-disabled" {
		t.Fatalf("default Run = %#v, %v; calls=%d", result, err, materializer.calls)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE remediation_global_settings SET enabled=true, changed_by_user_id=$1`, actor); err != nil {
		t.Fatal(err)
	}
	result, err = scheduler.Run(ctx)
	if err != nil || materializer.calls != 0 || len(result.Decisions) != 1 || result.Decisions[0].Reason != "ring-disabled" {
		t.Fatalf("global-only Run = %#v, %v; calls=%d", result, err, materializer.calls)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO remediation_ring_settings(ring,enabled,wave_limit,changed_by_user_id) VALUES ('canary',true,1,$1)`, actor); err != nil {
		t.Fatal(err)
	}
	result, err = scheduler.Run(ctx)
	if err != nil || materializer.calls != 1 || len(result.Decisions) != 1 || result.Decisions[0].Outcome != "created" {
		t.Fatalf("enabled Run = %#v, %v; calls=%d", result, err, materializer.calls)
	}
	var operationKind, commandKind, storedDevice string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT action.operation_kind, operation.command_kind, action.device_id FROM remediation_automatic_actions action JOIN operations operation ON operation.id=action.operation_id`).Scan(&operationKind, &commandKind, &storedDevice); err != nil {
		t.Fatal(err)
	}
	if operationKind != "upgrade" || commandKind != "homebrew-upgrade" || storedDevice != device {
		t.Fatalf("automatic action = %q/%q/%q, want upgrade/homebrew-upgrade/%q", operationKind, commandKind, storedDevice, device)
	}
}

func TestSchedulerDatabaseBoundsWaveAndPersistsAttributionAtomically(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, firstDevice := seedRemediationFinding(ctx, t, harness)
	_, _ = seedRemediationFinding(ctx, t, harness) // a second eligible device in the latest refresh
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH latest AS (SELECT id FROM advisory_refreshes ORDER BY completed_at DESC,id DESC LIMIT 1), first_observation AS (SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id=$1) INSERT INTO advisory_package_assessments(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version) SELECT latest.id,$1,first_observation.observation_id,'formula','homebrew/core','curl','8.10.1','findings','OSS-Fuzz','curl','curated','test','v1' FROM latest,first_observation`, firstDevice); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH latest AS (SELECT id FROM advisory_refreshes ORDER BY completed_at DESC,id DESC LIMIT 1), first_observation AS (SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id=$1) INSERT INTO advisory_findings(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,fixed_version,source,mapping_confidence) SELECT latest.id,$1,first_observation.observation_id,'formula','homebrew/core','curl','8.10.1','OSV-second','HIGH','[]'::jsonb,'8.10.2','osv.dev','curated' FROM latest,first_observation`, firstDevice); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE remediation_global_settings SET enabled=true, changed_by_user_id=$1`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO remediation_ring_settings(ring,enabled,wave_limit,changed_by_user_id) VALUES ('canary',true,1,$1)`, actor); err != nil {
		t.Fatal(err)
	}
	materializer := &databaseUpgradeMaterializer{}
	scheduler, err := NewScheduler(harness.ApplicationPool(), materializer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := scheduler.Run(ctx)
	if err != nil || materializer.calls != 1 || len(result.Decisions) != 2 {
		t.Fatalf("Run = %#v, %v; calls=%d", result, err, materializer.calls)
	}
	var actions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM remediation_automatic_actions`).Scan(&actions); err != nil || actions != 1 {
		t.Fatalf("attribution count=%d err=%v, want one", actions, err)
	}
	var limited int
	for _, decision := range result.Decisions {
		if decision.Reason == "rate-limited" {
			limited++
		}
	}
	if limited != 1 {
		t.Fatalf("decisions=%#v, want one rate-limited disposition", result.Decisions)
	}
}

func TestSchedulerFailureRollsBackTheWholeWaveAndPersistsOnlyTheHalt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, firstDevice := seedRemediationFinding(ctx, t, harness)
	_, _ = seedRemediationFinding(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH latest AS (SELECT id FROM advisory_refreshes ORDER BY completed_at DESC,id DESC LIMIT 1), first_observation AS (SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id=$1) INSERT INTO advisory_package_assessments(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version) SELECT latest.id,$1,first_observation.observation_id,'formula','homebrew/core','curl','8.10.1','findings','synthetic','curl','curated','test','v1' FROM latest,first_observation`, firstDevice); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH latest AS (SELECT id FROM advisory_refreshes ORDER BY completed_at DESC,id DESC LIMIT 1), first_observation AS (SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id=$1) INSERT INTO advisory_findings(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,fixed_version,source,mapping_confidence) SELECT latest.id,$1,first_observation.observation_id,'formula','homebrew/core','curl','8.10.1','synthetic-second','HIGH','[]'::jsonb,'8.10.2','osv.dev','curated' FROM latest,first_observation`, firstDevice); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE remediation_global_settings SET enabled=true,changed_by_user_id=$1`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO remediation_ring_settings(ring,enabled,wave_limit,changed_by_user_id) VALUES('canary',true,2,$1)`, actor); err != nil {
		t.Fatal(err)
	}
	materializer := &failSecondUpgradeMaterializer{}
	scheduler, err := NewScheduler(harness.ApplicationPool(), materializer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = scheduler.Run(ctx); err == nil || materializer.calls != 2 {
		t.Fatalf("Run error=%v calls=%d, want second materialization failure", err, materializer.calls)
	}
	var operations, actions, decisions int
	var halted bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM operations),(SELECT count(*) FROM remediation_automatic_actions),(SELECT count(*) FROM remediation_decisions),(SELECT failure_halted FROM remediation_global_settings WHERE singleton)`).Scan(&operations, &actions, &decisions, &halted); err != nil {
		t.Fatal(err)
	}
	if operations != 0 || actions != 0 || decisions != 0 || !halted {
		t.Fatalf("failure effects operations=%d actions=%d decisions=%d halted=%t", operations, actions, decisions, halted)
	}
}

func TestSchedulerDatabaseConsumesPersistedPackageExclusion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, _ := seedRemediationFinding(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE remediation_global_settings SET enabled=true,changed_by_user_id=$1`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO remediation_ring_settings(ring,enabled,wave_limit,changed_by_user_id) VALUES('canary',true,1,$1)`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO remediation_package_exclusions(package_identity,excluded_by_user_id) VALUES('homebrew/core/curl',$1)`, actor); err != nil {
		t.Fatal(err)
	}
	materializer := &databaseUpgradeMaterializer{}
	scheduler, err := NewScheduler(harness.ApplicationPool(), materializer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := scheduler.Run(ctx)
	if err != nil || materializer.calls != 0 || len(result.Decisions) != 1 || result.Decisions[0].Reason != "excluded" {
		t.Fatalf("excluded Run = %#v, %v; calls=%d", result, err, materializer.calls)
	}
	var decisionReason string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT reason FROM remediation_decisions`).Scan(&decisionReason); err != nil || decisionReason != "excluded" {
		t.Fatalf("stored decision=%q err=%v", decisionReason, err)
	}
}

func TestSchedulerDatabaseRecordsProviderUnavailableRefusalAgainstPriorAvailableRefresh(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, _ := seedRemediationFinding(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE remediation_global_settings SET enabled=true,changed_by_user_id=$1`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO remediation_ring_settings(ring,enabled,wave_limit,changed_by_user_id) VALUES('canary',true,1,$1)`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES($1,'osv','unavailable',clock_timestamp(),clock_timestamp(),clock_timestamp())`, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	materializer := &databaseUpgradeMaterializer{}
	scheduler, err := NewScheduler(harness.ApplicationPool(), materializer)
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	result, err := scheduler.Run(ctx)
	if err != nil || materializer.calls != 0 || len(result.Decisions) != 1 || result.Decisions[0].Reason != "provider-unavailable" {
		t.Fatalf("unavailable provider Run = %#v, %v; calls=%d", result, err, materializer.calls)
	}
	var reason string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT reason FROM remediation_decisions`).Scan(&reason); err != nil || reason != "provider-unavailable" {
		t.Fatalf("stored refusal=%q err=%v", reason, err)
	}
}

func TestSchedulerDatabaseProjectionDistinguishesAutomaticAndOperatorUpgrades(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, device := seedRemediationFinding(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE remediation_global_settings SET enabled=true,changed_by_user_id=$1`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO remediation_ring_settings(ring,enabled,wave_limit,changed_by_user_id) VALUES('canary',true,2,$1)`, actor); err != nil {
		t.Fatal(err)
	}
	materializer := &databaseUpgradeMaterializer{}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	operatorOperationID, err := materializer.MaterializeAutomaticUpgrade(ctx, tx, actor, UpgradeRequest{Ring: RingCanary, DeviceID: device, AdvisoryID: "operator", FindingID: "operator-finding", PackageIdentity: "homebrew/core/operator"}, time.Now().UTC())
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("materialize operator operation: %v", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// The operation deliberately has no remediation attribution: that is the
	// durable distinction between an operator action and scheduler output.
	scheduler, err := NewScheduler(harness.ApplicationPool(), materializer)
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	result, err := scheduler.Run(ctx)
	if err != nil || len(result.Decisions) != 1 || result.Decisions[0].OperationID == "" {
		t.Fatalf("automatic Run = %#v, %v", result, err)
	}
	var operatorOrigin, automaticOrigin string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT origin FROM remediation_operation_projections WHERE operation_id=$1`, operatorOperationID).Scan(&operatorOrigin); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT origin FROM remediation_operation_projections WHERE operation_id=$1`, result.Decisions[0].OperationID).Scan(&automaticOrigin); err != nil {
		t.Fatal(err)
	}
	if operatorOrigin != "operator" || automaticOrigin != "automatic" {
		t.Fatalf("projection origins operator=%q automatic=%q", operatorOrigin, automaticOrigin)
	}
}

func TestAutomaticAttributionDatabaseBoundaryRejectsUninstall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, device := seedRemediationFinding(ctx, t, harness)
	operationID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO operations (id,creator_kind,creator_user_id,command_kind,package_kind,package_identity,target_snapshot_digest,target_snapshot_json,request_digest,request_json,protocol_version,created_at,expires_at) VALUES ($1,'console-user',$2,'homebrew-uninstall','formula','homebrew/core/curl',$3,'{}',$4,'{}',1,clock_timestamp(),clock_timestamp()+interval '1 hour')`, operationID, actor, []byte("targets-"+operationID), []byte("request-"+operationID)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO remediation_automatic_actions(operation_id,ring,device_id,advisory_id,finding_id,package_identity,operation_kind) VALUES($1,'canary',$2,'synthetic','uninstall-attempt','homebrew/core/curl','upgrade')`, operationID, device); err == nil {
		t.Fatal("automatic attribution accepted an uninstall operation")
	}
	var actions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM remediation_automatic_actions WHERE operation_id=$1`, operationID).Scan(&actions); err != nil || actions != 0 {
		t.Fatalf("uninstall attribution count=%d err=%v", actions, err)
	}
}

// A saved policy is read at every run: each threshold the administrator can
// save changes the eligibility decision for the same recorded finding, and a
// saved rate window changes admission for a second device. The columns are the
// ones Store.SetGlobal and Store.SetRing write.
func TestSchedulerDatabaseSavedThresholdsAndRateWindowChangeDecisions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, firstDevice := seedRemediationFinding(ctx, t, harness) // HIGH, observed 7h ago
	pool := harness.ApplicationPool()
	// A second finding, for another formula on the same device, in the latest refresh.
	if _, err := pool.Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts) SELECT device_id,'formula','homebrew/core','wget',observation_id,clock_timestamp()-interval '7 hours',jsonb_build_object('installed',jsonb_build_array(jsonb_build_object('version','1.0'))) FROM device_homebrew_inventory_heads WHERE device_id=$1`, firstDevice); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `WITH latest AS (SELECT id FROM advisory_refreshes ORDER BY completed_at DESC,id DESC LIMIT 1), first_observation AS (SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id=$1) INSERT INTO advisory_package_assessments(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version) SELECT latest.id,$1,first_observation.observation_id,'formula','homebrew/core','wget','1.0','findings','OSS-Fuzz','wget','curated','test','v1' FROM latest,first_observation`, firstDevice); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `WITH latest AS (SELECT id FROM advisory_refreshes ORDER BY completed_at DESC,id DESC LIMIT 1), first_observation AS (SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id=$1) INSERT INTO advisory_findings(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,fixed_version,source,mapping_confidence) SELECT latest.id,$1,first_observation.observation_id,'formula','homebrew/core','wget','1.0','OSV-second','HIGH','[]'::jsonb,'1.1','osv.dev','curated' FROM latest,first_observation`, firstDevice); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO remediation_ring_settings(ring,enabled,wave_limit,rate_window_seconds,changed_by_user_id) VALUES ('canary',true,1,86400,$1)`, actor); err != nil {
		t.Fatal(err)
	}
	saveGlobal := func(severity string, dwell, evidence int64) {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE remediation_global_settings SET enabled=true, minimum_severity=$2, minimum_confidence=0.8, minimum_dwell_seconds=$3, maximum_evidence_age_seconds=$4, changed_by_user_id=$1, changed_at=clock_timestamp()`, actor, severity, dwell, evidence); err != nil {
			t.Fatal(err)
		}
	}
	materializer := &databaseUpgradeMaterializer{}
	scheduler, err := NewScheduler(pool, materializer)
	if err != nil {
		t.Fatal(err)
	}
	reasons := func() map[string]int {
		t.Helper()
		result, err := scheduler.Run(ctx)
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		for _, d := range result.Decisions {
			counts[d.Reason]++
		}
		return counts
	}
	hour := int64(3600)
	for name, tc := range map[string]struct {
		severity        string
		dwell, evidence int64
		want            string
	}{
		"critical minimum refuses a high finding": {"critical", 6 * hour, 24 * hour, "severity-ineligible"},
		"longer dwell is incomplete":              {"high", 8 * hour, 24 * hour, "dwell-incomplete"},
		"shorter evidence age is stale":           {"high", 6 * hour, 1 * hour, "stale-evidence"},
	} {
		saveGlobal(tc.severity, tc.dwell, tc.evidence)
		if got := reasons(); got[tc.want] != 2 || materializer.calls != 0 {
			t.Fatalf("%s: decisions=%v calls=%d, want two %s", name, got, materializer.calls, tc.want)
		}
	}
	// Loosening the saved thresholds makes the same findings eligible; the ring
	// limit of one admits only the first.
	saveGlobal("high", 6*hour, 24*hour)
	if got := reasons(); got["eligible"] != 1 || got["rate-limited"] != 1 || materializer.calls != 1 {
		t.Fatalf("loosened: decisions=%v calls=%d, want one eligible and one rate-limited", got, materializer.calls)
	}
	// A saved one-second window releases the earlier action from the count.
	if _, err := pool.Exec(ctx, `UPDATE remediation_ring_settings SET rate_window_seconds=1 WHERE ring='canary'`); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond)
	if got := reasons(); got["eligible"] != 1 || materializer.calls != 2 {
		t.Fatalf("window: decisions=%v calls=%d, want one eligible after the window closes", got, materializer.calls)
	}
	var kinds int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM remediation_automatic_actions WHERE operation_kind='upgrade'`).Scan(&kinds); err != nil || kinds != 2 {
		t.Fatalf("upgrade actions=%d err=%v, want 2 upgrade-only actions", kinds, err)
	}
}

// The administrator's save is what the scheduler reads: the same recorded
// finding is decided differently after Store.SetGlobal and Store.SetRing, and
// the save touches nothing but the values it names.
func TestSchedulerDatabaseReadsPolicySavedThroughTheStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, _ := seedRemediationFinding(ctx, t, harness) // HIGH, observed 7h ago
	pool := harness.ApplicationPool()
	store, session := NewStore(pool), remediationSession(ctx, t, harness, actor)
	if err := store.SetPackageExcluded(ctx, session, "homebrew/core/wget", true); err != nil {
		t.Fatalf("SetPackageExcluded: %v", err)
	}
	if err := store.SetPromotion(ctx, session, RingEarly, true, "reviewed"); err != nil {
		t.Fatalf("SetPromotion: %v", err)
	}
	// A failure halt is never an administrator's control to set.
	if _, err := pool.Exec(ctx, `UPDATE remediation_global_settings SET failure_halted=true`); err != nil {
		t.Fatal(err)
	}
	policy := GlobalControls{Enabled: true, MinimumSeverity: SeverityCritical, MinimumConfidence: 0.8, MinimumDwellSeconds: 6 * 3600, MaximumEvidenceAgeSeconds: 24 * 3600}
	if err := store.SetRing(ctx, session, RingCanary, true, 1, 86400, 0); err != nil {
		t.Fatalf("SetRing: %v", err)
	}
	if err := store.SetGlobal(ctx, session, policy); err != nil {
		t.Fatalf("SetGlobal: %v", err)
	}
	materializer := &databaseUpgradeMaterializer{}
	scheduler, err := NewScheduler(pool, materializer)
	if err != nil {
		t.Fatal(err)
	}
	reason := func() string {
		t.Helper()
		result, err := scheduler.Run(ctx)
		if err != nil || len(result.Decisions) != 1 {
			t.Fatalf("Run = %#v, %v", result, err)
		}
		return result.Decisions[0].Reason
	}
	if got := reason(); got != "halted" {
		t.Fatalf("saving thresholds cleared the failure halt: %q", got)
	}
	if err := store.ClearFailureHalt(ctx, session); err != nil {
		t.Fatalf("ClearFailureHalt: %v", err)
	}
	if got := reason(); got != "severity-ineligible" {
		t.Fatalf("saved critical minimum: %q", got)
	}
	policy.ExpectedRevision = readRemediationSettings(ctx, t, store, session).Revision
	policy.MinimumSeverity, policy.MinimumDwellSeconds = SeverityHigh, 8*3600
	if err := store.SetGlobal(ctx, session, policy); err != nil {
		t.Fatalf("SetGlobal: %v", err)
	}
	if got := reason(); got != "dwell-incomplete" {
		t.Fatalf("saved longer dwell: %q", got)
	}
	policy.ExpectedRevision = readRemediationSettings(ctx, t, store, session).Revision
	policy.MinimumDwellSeconds, policy.MaximumEvidenceAgeSeconds = 6*3600, 3600
	if err := store.SetGlobal(ctx, session, policy); err != nil {
		t.Fatalf("SetGlobal: %v", err)
	}
	if got := reason(); got != "stale-evidence" {
		t.Fatalf("saved shorter evidence age: %q", got)
	}
	policy.ExpectedRevision = readRemediationSettings(ctx, t, store, session).Revision
	policy.MaximumEvidenceAgeSeconds = 24 * 3600
	if err := store.SetGlobal(ctx, session, policy); err != nil {
		t.Fatalf("SetGlobal: %v", err)
	}
	if got := reason(); got != "eligible" || materializer.calls != 1 {
		t.Fatalf("saved thresholds met: %q calls=%d", got, materializer.calls)
	}
	// The one action fills the day's window; a saved one-second window frees it,
	// and the finding is then refused as already acted on.
	if got := reason(); got != "rate-limited" {
		t.Fatalf("full window: %q", got)
	}
	if err := store.SetRing(ctx, session, RingCanary, true, 1, 1, readRingRevision(ctx, t, store, session, RingCanary)); err != nil {
		t.Fatalf("SetRing: %v", err)
	}
	time.Sleep(1200 * time.Millisecond)
	if got := reason(); got != "concurrent-exclusion" || materializer.calls != 1 {
		t.Fatalf("saved window: %q calls=%d", got, materializer.calls)
	}
	// Reopening the editor reads exactly what was saved, beside what was not.
	settings, err := store.List(ctx, session)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if settings.MinimumSeverity != SeverityHigh || settings.MinimumConfidence != 0.8 || settings.MinimumDwellSeconds != 6*3600 || settings.MaximumEvidenceAgeSeconds != 24*3600 ||
		!settings.GlobalEnabled || settings.ManualHalted || settings.FailureHalted || settings.RemediateKnownExploited ||
		len(settings.Items) != 1 || settings.Items[0].WaveLimit != 1 || settings.Items[0].RateWindowSeconds != 1 ||
		len(settings.PromotedRings) != 1 || settings.PromotedRings[0] != RingEarly ||
		len(settings.ExcludedPackages) != 1 || settings.ExcludedPackages[0] != "homebrew/core/wget" {
		t.Fatalf("settings after saving = %#v", settings)
	}
	var audits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM remediation_configuration_audit WHERE action='settings' AND actor_user_id=$1`, actor).Scan(&audits); err != nil || audits != 6 {
		t.Fatalf("settings audit rows=%d err=%v, want one for each of six saves", audits, err)
	}
}

// No finding records a graded confidence, so the saved confidence threshold
// cannot separate one finding from another: at either end of its range the
// finding passes that gate and is stopped only by the maintenance window behind
// it. The console states this. Recording a grade must change this test and the
// editor's notice together.
func TestSchedulerDatabaseConfidenceThresholdDoesNotDistinguishRecordedFindings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, _ := seedRemediationFinding(ctx, t, harness)
	pool := harness.ApplicationPool()
	store, session := NewStore(pool), remediationSession(ctx, t, harness, actor)
	if err := store.SetRing(ctx, session, RingCanary, true, 1, 86400, 0); err != nil {
		t.Fatalf("SetRing: %v", err)
	}
	scheduler, err := NewScheduler(pool, &databaseUpgradeMaterializer{})
	if err != nil {
		t.Fatal(err)
	}
	if err := scheduler.SetMaintenanceWindowGate(&remediationMaintenanceWindowGate{decision: maintenancewindow.SubjectDecision{Decision: maintenancewindow.Decision{
		Blocked: true, WindowName: "Release freeze", NextOpen: time.Now().UTC().Add(time.Hour), Reason: maintenancewindow.ReasonWindowBlocked,
	}}}); err != nil {
		t.Fatal(err)
	}
	for _, confidence := range []float64{0.0001, 0.8, 1} {
		if err := store.SetGlobal(ctx, session, GlobalControls{Enabled: true, MinimumSeverity: SeverityHigh, MinimumConfidence: confidence, MinimumDwellSeconds: 6 * 3600, MaximumEvidenceAgeSeconds: 24 * 3600, ExpectedRevision: readRemediationSettings(ctx, t, store, session).Revision}); err != nil {
			t.Fatalf("SetGlobal(%v): %v", confidence, err)
		}
		result, err := scheduler.Run(ctx)
		if err != nil || len(result.Decisions) != 1 || !strings.HasPrefix(result.Decisions[0].Reason, "deferred by window Release freeze") {
			t.Fatalf("confidence %v: Run = %#v, %v", confidence, result, err)
		}
	}
	// The only confidence a finding or an assessment can record is 'curated'.
	for _, table := range []string{"advisory_findings", "advisory_package_assessments"} {
		_, err := pool.Exec(ctx, `UPDATE `+table+` SET mapping_confidence='exact'`)
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.Code != "23514" {
			t.Fatalf("%s accepted another confidence: %v", table, err)
		}
	}
}

// The store refuses exactly what the database refuses, at the bounds of
// api/remediation-limits.v1.json.
func TestRemediationLimitsAreTheDatabaseBounds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startRemediationSchema(t)
	actor, _ := seedRemediationFinding(ctx, t, harness)
	pool := harness.ApplicationPool()
	store, session := NewStore(pool), remediationSession(ctx, t, harness, actor)
	bounds := Limits()
	type duration struct {
		seconds int64
		valid   bool
	}
	durations := []duration{{bounds.DurationMinimumSeconds, true}, {bounds.DurationMinimumSeconds - 1, false}, {bounds.DurationMaximumSeconds, true}, {bounds.DurationMaximumSeconds + 1, false}}
	check := func(what string, valid bool, saved, written error) {
		t.Helper()
		if valid {
			if saved != nil || written != nil {
				t.Fatalf("%s: store=%v database=%v, want both to accept", what, saved, written)
			}
			return
		}
		var refused *pgconn.PgError
		if !errors.Is(saved, ErrInvalid) || !errors.As(written, &refused) || refused.Code != "23514" {
			t.Fatalf("%s: store=%v database=%v, want both to refuse", what, saved, written)
		}
	}
	global := GlobalControls{MinimumSeverity: SeverityHigh, MinimumConfidence: 0.8, MinimumDwellSeconds: 60, MaximumEvidenceAgeSeconds: 60}
	for _, tc := range durations {
		seconds := uint64(tc.seconds) // #nosec G115 -- the smallest probe is zero.
		input := global
		input.ExpectedRevision = readRemediationSettings(ctx, t, store, session).Revision
		input.MinimumDwellSeconds = seconds
		_, written := pool.Exec(ctx, `UPDATE remediation_global_settings SET minimum_dwell_seconds=$1`, tc.seconds)
		check("dwell", tc.valid, store.SetGlobal(ctx, session, input), written)
		input = global
		input.ExpectedRevision = readRemediationSettings(ctx, t, store, session).Revision
		input.MaximumEvidenceAgeSeconds = seconds
		_, written = pool.Exec(ctx, `UPDATE remediation_global_settings SET maximum_evidence_age_seconds=$1`, tc.seconds)
		check("evidence age", tc.valid, store.SetGlobal(ctx, session, input), written)
		saved := store.SetRing(ctx, session, RingCanary, false, 1, seconds, readRingRevision(ctx, t, store, session, RingCanary))
		if _, err := pool.Exec(ctx, `INSERT INTO remediation_ring_settings(ring,wave_limit,changed_by_user_id) VALUES('early',1,$1) ON CONFLICT DO NOTHING`, actor); err != nil {
			t.Fatal(err)
		}
		_, written = pool.Exec(ctx, `UPDATE remediation_ring_settings SET rate_window_seconds=$1 WHERE ring='early'`, tc.seconds)
		check("rate window", tc.valid, saved, written)
	}
	for _, tc := range []duration{{bounds.WaveLimitMinimum, true}, {bounds.WaveLimitMinimum - 1, false}, {bounds.WaveLimitMaximum, true}, {bounds.WaveLimitMaximum + 1, false}} {
		saved := store.SetRing(ctx, session, RingCanary, false, uint64(tc.seconds), 60, readRingRevision(ctx, t, store, session, RingCanary)) // #nosec G115 -- the smallest probe is zero.
		_, written := pool.Exec(ctx, `UPDATE remediation_ring_settings SET wave_limit=$1 WHERE ring='early'`, tc.seconds)
		check("wave limit", tc.valid, saved, written)
	}
	lowest, highest := float64(bounds.ConfidencePercentExclusiveMinimum)/100, float64(bounds.ConfidencePercentMaximum)/100
	for confidence, valid := range map[float64]bool{lowest: false, lowest + 0.0001: true, highest: true, highest + 0.0001: false} {
		input := global
		input.ExpectedRevision = readRemediationSettings(ctx, t, store, session).Revision
		input.MinimumConfidence = confidence
		_, written := pool.Exec(ctx, `UPDATE remediation_global_settings SET minimum_confidence=$1`, confidence)
		check("confidence", valid, store.SetGlobal(ctx, session, input), written)
	}
	if err := store.SetRing(ctx, session, RingCanary, false, 1, 1<<63, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a window past int64: %v", err)
	}
}

func readRemediationSettings(ctx context.Context, t *testing.T, store *Store, session auth.Session) Settings {
	t.Helper()
	settings, err := store.List(ctx, session)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return settings
}

func readRingRevision(ctx context.Context, t *testing.T, store *Store, session auth.Session, ring Ring) int64 {
	t.Helper()
	for _, item := range readRemediationSettings(ctx, t, store, session).Items {
		if item.Ring == ring {
			return item.Revision
		}
	}
	return 0
}

func remediationSession(ctx context.Context, t *testing.T, harness *testdb.Harness, user string) auth.Session {
	t.Helper()
	id := uuid.NewString()
	digest := func(label string) []byte {
		sum := sha256.Sum256([]byte(label + id))
		return sum[:]
	}
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, []any{id, user, digest("token"), digest("csrf")}},
	} {
		if _, err := harness.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(ctx, t, harness.MigrationPool(), id)
	return auth.Session{ID: id, UserID: user, Scope: auth.GeneralSession}
}

func startRemediationSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedRemediationFinding(ctx context.Context, t *testing.T, harness *testdb.Harness) (string, string) {
	t.Helper()
	actor := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') ON CONFLICT (id) DO NOTHING RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor); err != nil {
		t.Fatal(err)
	}
	// The scheduler acts as this Owner without a session.
	testdb.EnsureIdentity(ctx, t, harness.ApplicationPool(), actor)
	device, observation, evidence := uuid.NewString(), uuid.NewString(), "sha256:"+uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,update_ring,platform,homebrew_prefix) VALUES ($1,$2,'test','active',$3,clock_timestamp(),'canary','macos','/opt/homebrew')`, device, "remediation-device-"+device, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES ($1,$2,'gzip',1,clock_timestamp())`, device, evidence); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_observations (device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome) VALUES ($1,$2,clock_timestamp()-interval '7 hours',clock_timestamp()-interval '7 hours',clock_timestamp()-interval '7 hours',clock_timestamp()-interval '7 hours','test','test',$3,$4,true,'baseline')`, device, observation, "hash-"+device, evidence); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_heads (device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at) VALUES ($1,$2,$2,clock_timestamp()-interval '7 hours',$3,'[]'::jsonb,clock_timestamp()-interval '7 hours')`, device, observation, "hash-"+device); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts) VALUES ($1,'formula','homebrew/core','curl',$2,clock_timestamp()-interval '7 hours',jsonb_build_object('installed',jsonb_build_array(jsonb_build_object('version','8.10.1'))))`, device, observation); err != nil {
		t.Fatal(err)
	}
	refresh := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES($1,'osv','available',clock_timestamp()-interval '1 hour',clock_timestamp()-interval '1 hour',clock_timestamp()-interval '1 hour')`, refresh); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_package_assessments(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version) VALUES($1,$2,$3,'formula','homebrew/core','curl','8.10.1','findings','OSS-Fuzz','curl','curated','test','v1')`, refresh, device, observation); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_findings(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,fixed_version,source,mapping_confidence) VALUES($1,$2,$3,'formula','homebrew/core','curl','8.10.1',$4,'HIGH','[]'::jsonb,'8.10.2','osv.dev','curated')`, refresh, device, observation, "OSV-"+device); err != nil {
		t.Fatal(err)
	}
	return actor, device
}
