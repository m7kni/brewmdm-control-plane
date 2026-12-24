package groups

import (
	"context"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestRuleMatchesExistingAndCurrentDeviceFactPredicateFamilies(t *testing.T) {
	t.Parallel()
	rule := Rule{All: []Rule{{Predicate: &Predicate{Fact: "ring", Op: "equals", Value: "canary"}}, {Predicate: &Predicate{Fact: "liveness", Op: "equals", Value: "live"}}, {Predicate: &Predicate{Fact: "custodian", Op: "equals", Value: "engineering"}}}}
	matched, err := rule.Match(CurrentFacts{Ring: "canary", Liveness: "live", Custodian: "engineering"})
	if err != nil || !matched {
		t.Fatalf("rule match = %v, %v; want true, nil", matched, err)
	}
	matched, err = rule.Match(CurrentFacts{Ring: "broad", Liveness: "live", Custodian: "engineering"})
	if err != nil || matched {
		t.Fatalf("excluded model match = %v, %v; want false, nil", matched, err)
	}
	for _, predicate := range []Predicate{
		{Fact: "os_version", Op: "greater_than_or_equal", Value: "15.0"},
		{Fact: "hardware_model", Op: "equals", Value: "Mac15,6"},
		{Fact: "architecture", Op: "equals", Value: "arm64"},
	} {
		matched, err := (Rule{Predicate: &predicate}).Match(CurrentFacts{DeviceFactsKnown: true, OSVersion: "15.6.1", HardwareModel: "Mac15,6", Architecture: "arm64"})
		if err != nil || !matched {
			t.Fatalf("%+v match = %v, %v; want true, nil", predicate, matched, err)
		}
	}
}

func TestRuleMatchesPlatformPredicateAndKeepsUnknownPlatformUnknown(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		facts    CurrentFacts
		operator string
		value    string
		want     bool
	}{
		{name: "linux equals linux", facts: CurrentFacts{Platform: "linux"}, operator: "equals", value: "linux", want: true},
		{name: "macOS does not equal linux", facts: CurrentFacts{Platform: "macos"}, operator: "equals", value: "linux", want: false},
		{name: "linux is not macOS", facts: CurrentFacts{Platform: "linux"}, operator: "not_equals", value: "macos", want: true},
		{name: "missing platform remains unknown", facts: CurrentFacts{}, operator: "equals", value: "linux", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matched, err := (Rule{Predicate: &Predicate{Fact: "platform", Op: test.operator, Value: test.value}}).Match(test.facts)
			if err != nil || matched != test.want {
				t.Fatalf("match=%t err=%v want=%t", matched, err, test.want)
			}
		})
	}
	if _, err := (Rule{Predicate: &Predicate{Fact: "platform", Op: "equals", Value: "windows"}}).Match(CurrentFacts{Platform: "linux"}); err == nil {
		t.Fatal("platform predicate accepted unsupported value")
	}
}

func TestLinuxNeverMatchesMacOnlyDeviceFactsAndTheirNegations(t *testing.T) {
	t.Parallel()
	macFacts := CurrentFacts{DeviceFactsKnown: true, OSVersion: "15.6.1", HardwareModel: "Mac15,6", Architecture: "arm64"}
	linux, macos := macFacts, macFacts
	linux.Platform, macos.Platform = "linux", "macos"
	for _, predicate := range []Predicate{
		{Fact: "os_version", Op: "greater_than_or_equal", Value: "15.0"},
		{Fact: "hardware_model", Op: "equals", Value: "Mac15,6"},
		{Fact: "architecture", Op: "equals", Value: "arm64"},
		{Fact: "architecture", Op: "not_equals", Value: "x86_64"},
	} {
		positive := Rule{Predicate: &predicate}
		negated := Rule{Not: &positive}
		if matched, err := positive.Match(macos); err != nil || !matched {
			t.Fatalf("%+v on macOS = %v, %v; want true", predicate, matched, err)
		}
		for name, rule := range map[string]Rule{"positive": positive, "negated": negated} {
			if verdict, err := rule.Verdict(linux); err != nil || verdict != VerdictUnknown {
				t.Fatalf("%s %+v on Linux = %v, %v; a macOS-only fact is not applicable and must stay unknown", name, predicate, verdict, err)
			}
		}
	}
}

func TestLinuxNeverMatchesTypedDDMFactsEvenWhenAReadingIsPresent(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	document := reportedVersion(t, now.Add(-time.Minute))
	for _, platform := range []string{"linux", "macos"} {
		facts := CurrentFacts{Platform: platform, DDMFacts: &document, DDMEvaluatedAt: now}
		want := VerdictUnknown
		if platform == "macos" {
			want = VerdictTrue
		}
		if verdict, err := osVersionIs26.Verdict(facts); err != nil || verdict != want {
			t.Fatalf("%s typed fact verdict = %v, %v; want %v", platform, verdict, err, want)
		}
		if verdict, err := (Rule{Not: &osVersionIs26}).Verdict(facts); err != nil || (platform == "linux" && verdict != VerdictUnknown) {
			t.Fatalf("%s negated typed fact verdict = %v, %v", platform, verdict, err)
		}
	}
}

func TestMixedFleetDynamicGroupNeverCountsAMissingOrNotApplicableFactAsAPass(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	macNew := seedGroupEndpoint(ctx, t, harness, owner.UserID, "mac-new")
	macOld := seedGroupEndpoint(ctx, t, harness, owner.UserID, "mac-old")
	macNone := seedGroupEndpoint(ctx, t, harness, owner.UserID, "mac-uncollected")
	linux := seedGroupEndpoint(ctx, t, harness, owner.UserID, "linux")
	if _, err := harness.MigrationPool().Exec(ctx, `
		UPDATE managed_endpoints
		SET platform = CASE WHEN id = $1::uuid THEN 'linux' ELSE 'macos' END,
		    homebrew_prefix = CASE WHEN id = $1::uuid THEN '/home/linuxbrew/.linuxbrew' ELSE '/opt/homebrew' END
		WHERE id IN ($1::uuid, $2::uuid, $3::uuid, $4::uuid)`, linux, macNew, macOld, macNone); err != nil {
		t.Fatalf("seed platform bindings: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	seedDynamicDeviceFact(ctx, t, harness, macNew, now, "15.6.1", "Mac15,6", "arm64", true)
	seedDynamicDeviceFact(ctx, t, harness, macOld, now, "14.7.6", "Mac14,2", "arm64", true)
	// The Linux endpoint holds a macOS-shaped reading that would satisfy both rules
	// below if platform were ignored; the macOS facts vocabulary is not Linux's.
	seedDynamicDeviceFact(ctx, t, harness, linux, now, "15.9", "Mac15,6", "arm64", true)

	service := newGroupService(harness)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Mixed fleet", IdempotencyDigest: testDigest("mixed-create"), RequestFingerprint: testDigest("mixed-create-request")})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	atLeast15 := Rule{Predicate: &Predicate{Fact: "os_version", Op: "greater_than_or_equal", Value: "15.0"}}
	for _, test := range []struct {
		name string
		rule Rule
		want []string
	}{
		{name: "positive version predicate", rule: atLeast15, want: []string{macNew}},
		{name: "negated version predicate", rule: Rule{Not: &atLeast15}, want: []string{macOld}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: test.rule}); err != nil {
				t.Fatalf("set rule: %v", err)
			}
			revision, _, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
			got := append([]string(nil), revision.EndpointIDs...)
			sort.Strings(got)
			if err != nil || !reflect.DeepEqual(got, test.want) {
				t.Fatalf("members = %v, err = %v; want %v (the uncollected Mac %s and the Linux endpoint %s are never members)", got, err, test.want, macNone, linux)
			}
		})
	}
}

func TestInstalledPackagePredicatesDistinguishPresenceAbsenceAndVersion(t *testing.T) {
	t.Parallel()
	facts := CurrentFacts{PackagesKnown: true, Packages: map[string][]string{"homebrew/core/curl": {"8.10.1", "8.10.2"}}}
	for _, test := range []struct {
		name      string
		predicate Predicate
		want      bool
	}{
		{name: "present", predicate: Predicate{Fact: "installed_package", Op: "present", Value: "homebrew/core/curl"}, want: true},
		{name: "absent", predicate: Predicate{Fact: "installed_package", Op: "absent", Value: "homebrew/core/sqlite"}, want: true},
		{name: "version", predicate: Predicate{Fact: "installed_package", Op: "version_equals", Package: "homebrew/core/curl", Value: "8.10.2"}, want: true},
		{name: "wrong version", predicate: Predicate{Fact: "installed_package", Op: "version_equals", Package: "homebrew/core/curl", Value: "9.0"}, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			matched, err := (Rule{Predicate: &test.predicate}).Match(facts)
			if err != nil || matched != test.want {
				t.Fatalf("match=%v err=%v want=%v", matched, err, test.want)
			}
		})
	}
	matched, err := (Rule{Predicate: &Predicate{Fact: "installed_package", Op: "absent", Value: "homebrew/core/sqlite"}}).Match(CurrentFacts{})
	if err != nil || matched {
		t.Fatalf("unknown inventory absence match=%v err=%v; want false without inventing absence", matched, err)
	}
}

func TestExternalGroupPredicateRequiresKnownMembershipAndUsesExistingOperators(t *testing.T) {
	t.Parallel()
	groupID := "11111111-1111-4111-8111-111111111111"
	for _, test := range []struct {
		name string
		fact CurrentFacts
		op   string
		want bool
	}{
		{name: "present", fact: CurrentFacts{ExternalGroupMembershipKnown: true, ExternalGroupIDs: map[string]bool{groupID: true}}, op: "present", want: true},
		{name: "absent", fact: CurrentFacts{ExternalGroupMembershipKnown: true, ExternalGroupIDs: map[string]bool{}}, op: "absent", want: true},
		{name: "unavailable holds unknown", fact: CurrentFacts{}, op: "present", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			matched, err := (Rule{Predicate: &Predicate{Fact: "external_group", Op: test.op, Value: groupID}}).Match(test.fact)
			if err != nil || matched != test.want {
				t.Fatalf("match=%t err=%v want=%t", matched, err, test.want)
			}
		})
	}
	if _, err := (Rule{Predicate: &Predicate{Fact: "external_group", Op: "equals", Value: groupID}}).Match(CurrentFacts{}); err == nil {
		t.Fatal("external group accepted unsupported operator")
	}
}

func externalGroupMembershipReady(ctx context.Context, tx pgx.Tx, now time.Time, validUntil ...*time.Time) (bool, error) {
	snapshot, err := externalGroupSnapshot(ctx, tx, now, validUntil...)
	return snapshot != nil, err
}

func TestExternalGroupMembershipReadinessRejectsALaterFailedSync(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	providerID, runID, snapshotID := uuid.New(), uuid.New(), uuid.New()
	tx, err := harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET CONSTRAINTS ALL DEFERRED`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO external_device_metadata_provider_configurations (id,provider_kind,tenant_id,client_id,secret_reference,secret_version,enabled,revision,created_at,updated_at) VALUES ($1,'microsoft_intune_graph',$2,$3,$4,1,true,1,$5,$5)`, providerID, uuid.New(), uuid.New(), "secret://external-device-metadata/"+providerID.String(), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO external_device_metadata_sync_runs (id,provider_configuration_id,started_at,finished_at,outcome,snapshot_id,source_digest) VALUES ($1,$2,$3,$4,'succeeded',$5,$6)`, runID, providerID, now.Add(-time.Hour), now.Add(-59*time.Minute), snapshotID, testDigest("external-groups-source")); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO external_device_metadata_snapshots (id,provider_configuration_id,sync_run_id,retrieved_at,published_at,source_digest,record_count) VALUES ($1,$2,$3,$4,$4,$5,0)`, snapshotID, providerID, runID, now.Add(-59*time.Minute), testDigest("external-groups-source")); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE external_device_metadata_provider_configurations SET current_snapshot_id=$2 WHERE id=$1`, providerID, snapshotID); err != nil {
		t.Fatal(err)
	}
	ready, err := externalGroupMembershipReady(ctx, tx, now)
	if err != nil || !ready {
		t.Fatalf("readiness after successful sync = %t, %v; want true, nil", ready, err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO external_device_metadata_sync_runs (id,provider_configuration_id,started_at,finished_at,outcome,failure_class) VALUES ($1,$2,$3,$4,'failed','provider-unavailable')`, uuid.New(), providerID, now.Add(-time.Minute), now); err != nil {
		t.Fatal(err)
	}
	ready, err = externalGroupMembershipReady(ctx, tx, now)
	if err != nil || ready {
		t.Fatalf("readiness after later failed sync = %t, %v; want false, nil", ready, err)
	}

	// A fresh success for the replacement connection cannot authenticate a
	// retained pointer to the old connection's snapshot.
	connection, freshRun, freshSnapshot := uuid.New(), uuid.New(), uuid.New()
	if _, err := tx.Exec(ctx, `UPDATE external_device_metadata_provider_configurations SET connection_id=$2,cadence_seconds=3600,sealed_credential=$3 WHERE id=$1`, providerID, connection, []byte("fixture-envelope")); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO external_device_metadata_sync_runs (id,provider_configuration_id,connection_id,started_at,finished_at,outcome,snapshot_id,source_digest) VALUES ($1,$2,$3,$4,$4,'succeeded',$5,$6)`, freshRun, providerID, connection, now, freshSnapshot, testDigest("new-source")); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO external_device_metadata_snapshots (id,provider_configuration_id,sync_run_id,retrieved_at,published_at,source_digest,record_count) VALUES ($1,$2,$3,$4,$4,$5,0)`, freshSnapshot, providerID, freshRun, now, testDigest("new-source")); err != nil {
		t.Fatal(err)
	}
	if ready, err := externalGroupMembershipReady(ctx, tx, now); err != nil || ready {
		t.Fatalf("retained pointer after rotation: ready=%t, err=%v", ready, err)
	}
	if _, err := tx.Exec(ctx, `UPDATE external_device_metadata_provider_configurations SET current_snapshot_id=$2 WHERE id=$1`, providerID, freshSnapshot); err != nil {
		t.Fatal(err)
	}
	if ready, err := externalGroupMembershipReady(ctx, tx, now); err != nil || !ready {
		t.Fatalf("active pointer after rotation: ready=%t, err=%v", ready, err)
	}
}

func TestDynamicEvaluationAppendsRevisionAndLeavesOperationProvenanceFrozen(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	first := seedGroupEndpoint(ctx, t, harness, owner.UserID, "first")
	_ = seedGroupEndpoint(ctx, t, harness, owner.UserID, "second")
	service := newGroupService(harness)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Apple silicon", EndpointIDs: nil, IdempotencyDigest: testDigest("dynamic-create"), RequestFingerprint: testDigest("dynamic-create-request")})
	if err != nil {
		t.Fatalf("create dynamic group shell: %v", err)
	}
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: Rule{Predicate: &Predicate{Fact: "ring", Op: "equals", Value: "canary"}}}); err != nil {
		t.Fatalf("set rule: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET update_ring='canary' WHERE id=$1`, first); err != nil {
		t.Fatalf("seed ring: %v", err)
	}

	operationID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO operations (id,creator_kind,creator_user_id,command_kind,package_kind,package_identity,target_snapshot_digest,target_snapshot_json,request_digest,request_json,protocol_version,created_at,expires_at) VALUES ($1,'console-user',$2,'homebrew-install','formula','wget',$3,'{}',$4,'{}',1,clock_timestamp(),clock_timestamp()+interval '1 hour')`, operationID, owner.UserID, testDigest("operation-target"), testDigest("operation-request")); err != nil {
		t.Fatalf("seed in-flight operation: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO operation_device_group_provenance (operation_id,group_id,revision,name_snapshot,membership_digest,membership_count) VALUES ($1,$2,1,$3,$4,1)`, operationID, created.Group.ID, created.Revision.Name, testDigest("membership")); err != nil {
		t.Fatalf("seed frozen provenance: %v", err)
	}

	evaluated, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	if err != nil || !changed || evaluated.Revision != 2 || len(evaluated.EndpointIDs) != 1 || evaluated.EndpointIDs[0] != first {
		t.Fatalf("first evaluation = %+v, changed=%v, err=%v", evaluated, changed, err)
	}
	var frozenRevision int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT revision FROM operation_device_group_provenance WHERE operation_id=$1`, operationID).Scan(&frozenRevision); err != nil || frozenRevision != 1 {
		t.Fatalf("in-flight provenance revision = %d, %v; want 1, nil", frozenRevision, err)
	}
	unchanged, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	if err != nil || changed || unchanged.Revision != 2 {
		t.Fatalf("unchanged evaluation = %+v, changed=%v, err=%v; want existing revision", unchanged, changed, err)
	}
	var revisionCount, evaluationCount int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_group_revisions WHERE group_id=$1),(SELECT count(*) FROM device_group_rule_evaluations WHERE group_id=$1)`, created.Group.ID).Scan(&revisionCount, &evaluationCount); err != nil || revisionCount != 2 || evaluationCount != 2 {
		t.Fatalf("revision/evaluation count = %d/%d, %v; want 2/2", revisionCount, evaluationCount, err)
	}
}

func TestScheduledDynamicEvaluationPublishesTheSameFrozenRevisionUsedByDownstreamConsumers(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	matched := seedGroupEndpoint(ctx, t, harness, owner.UserID, "scheduled matched")
	service := newGroupService(harness)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "scheduled", IdempotencyDigest: testDigest("scheduled-create"), RequestFingerprint: testDigest("scheduled-create-request")})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: Rule{Predicate: &Predicate{Fact: "ring", Op: "equals", Value: "canary"}}}); err != nil {
		t.Fatalf("set rule: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET update_ring='canary' WHERE id=$1`, matched); err != nil {
		t.Fatalf("seed match: %v", err)
	}

	results, err := service.EvaluateScheduled(ctx)
	if err != nil || len(results) != 1 || !results[0].Changed || results[0].Revision.Revision != 2 || len(results[0].Revision.EndpointIDs) != 1 || results[0].Revision.EndpointIDs[0] != matched {
		t.Fatalf("scheduled evaluation = %+v, %v", results, err)
	}
	var trigger string
	var actor *string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT trigger_kind,triggered_by_user_id::text FROM device_group_rule_evaluations WHERE group_id=$1 ORDER BY evaluated_at DESC,id DESC LIMIT 1`, created.Group.ID).Scan(&trigger, &actor); err != nil || trigger != "schedule" || actor != nil {
		t.Fatalf("scheduled audit trigger=%q actor=%v err=%v", trigger, actor, err)
	}
	// Targeting, operations, and configuration/policy selection all consume the
	// same immutable membership relation: schedule output never gets a live-only
	// membership path.
	var downstreamMatches int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_group_memberships WHERE group_id=$1 AND revision=$2 AND endpoint_id=$3`, created.Group.ID, results[0].Revision.Revision, matched).Scan(&downstreamMatches); err != nil || downstreamMatches != 1 {
		t.Fatalf("frozen downstream membership count=%d err=%v", downstreamMatches, err)
	}
}

func TestScheduledEvaluationRecordsOnlyMembershipChanges(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	endpoint := seedGroupEndpoint(ctx, t, harness, owner.UserID, "scheduled match")
	service := newGroupService(harness)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "scheduled audit", IdempotencyDigest: testDigest("scheduled-audit-create"), RequestFingerprint: testDigest("scheduled-audit-request")})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: Rule{Predicate: &Predicate{Fact: "ring", Op: "equals", Value: "canary"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET update_ring='canary' WHERE id=$1`, endpoint); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		results, err := service.EvaluateScheduled(ctx)
		if err != nil || len(results) != 1 || results[0].GroupID != created.Group.ID || results[0].Changed != (i == 0) || results[0].Revision.Revision != 2 || len(results[0].Revision.EndpointIDs) != 1 || results[0].Revision.EndpointIDs[0] != endpoint {
			t.Fatalf("scheduled run %d: results=%+v err=%v", i, results, err)
		}
	}
	var count, revision int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), COALESCE(min(resulting_revision),0) FROM device_group_rule_evaluations WHERE group_id=$1 AND trigger_kind='schedule'`, created.Group.ID).Scan(&count, &revision); err != nil || count != 1 || revision != 2 {
		t.Fatalf("initial schedule rows=%d revision=%d err=%v; want 1, revision 2", count, revision, err)
	}
	result, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	if err != nil || changed || result.Revision != 2 {
		t.Fatalf("on-demand result=%+v changed=%v err=%v", result, changed, err)
	}
	var actor *string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), min(triggered_by_user_id::text), COALESCE(min(resulting_revision),0) FROM device_group_rule_evaluations WHERE group_id=$1 AND trigger_kind='on-demand'`, created.Group.ID).Scan(&count, &actor, &revision); err != nil || count != 1 || actor == nil || *actor != owner.UserID || revision != 2 {
		t.Fatalf("on-demand rows=%d actor=%v revision=%d err=%v", count, actor, revision, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET update_ring='broad' WHERE id=$1`, endpoint); err != nil {
		t.Fatal(err)
	}
	results, err := service.EvaluateScheduled(ctx)
	if err != nil || len(results) != 1 || !results[0].Changed || results[0].Revision.Revision != 3 || len(results[0].Revision.EndpointIDs) != 0 {
		t.Fatalf("changed schedule results=%+v err=%v", results, err)
	}
	var firstRevision, lastRevision int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), COALESCE(min(resulting_revision),0), COALESCE(max(resulting_revision),0) FROM device_group_rule_evaluations WHERE group_id=$1 AND trigger_kind='schedule' AND triggered_by_user_id IS NULL`, created.Group.ID).Scan(&count, &firstRevision, &lastRevision); err != nil || count != 2 || firstRevision != 2 || lastRevision != 3 {
		t.Fatalf("schedule rows=%d revisions=%d,%d err=%v; want 2, revisions 2 and 3", count, firstRevision, lastRevision, err)
	}
}

func TestDynamicRulePreviewReturnsMatchesWithoutSavingDefinitionOrMembership(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	matched := seedGroupEndpoint(ctx, t, harness, owner.UserID, "preview matched")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET update_ring='canary' WHERE id=$1`, matched); err != nil {
		t.Fatalf("seed match: %v", err)
	}
	service := newGroupService(harness)
	preview, err := service.Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: Rule{Predicate: &Predicate{Fact: "ring", Op: "equals", Value: "canary"}}})
	if err != nil || len(preview.EndpointIDs) != 1 || preview.EndpointIDs[0] != matched {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	var rules, revisions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_group_rules),(SELECT count(*) FROM device_group_revisions)`).Scan(&rules, &revisions); err != nil || rules != 0 || revisions != 0 {
		t.Fatalf("preview mutated rules/revisions=%d/%d err=%v", rules, revisions, err)
	}
}

func TestDynamicEvaluationProjectsInstalledPackagePresenceAbsenceAndVersion(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	withCurl := seedGroupEndpoint(ctx, t, harness, owner.UserID, "with curl")
	withoutCurl := seedGroupEndpoint(ctx, t, harness, owner.UserID, "without curl")
	seedDynamicInventory(ctx, t, harness, withCurl, "8.10.1")
	seedDynamicInventory(ctx, t, harness, withoutCurl, "")
	service := newGroupService(harness)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Package facts", IdempotencyDigest: testDigest("package-create"), RequestFingerprint: testDigest("package-create-request")})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}

	tests := []struct {
		name      string
		predicate Predicate
		wantID    string
		wantRev   uint64
	}{
		{name: "present", predicate: Predicate{Fact: "installed_package", Op: "present", Value: "homebrew/core/curl"}, wantID: withCurl, wantRev: 2},
		{name: "absent", predicate: Predicate{Fact: "installed_package", Op: "absent", Value: "homebrew/core/curl"}, wantID: withoutCurl, wantRev: 3},
		{name: "version", predicate: Predicate{Fact: "installed_package", Op: "version_equals", Package: "homebrew/core/curl", Value: "8.10.1"}, wantID: withCurl, wantRev: 4},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: Rule{Predicate: &test.predicate}}); err != nil {
				t.Fatalf("set rule: %v", err)
			}
			revision, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
			if err != nil || !changed || revision.Revision != test.wantRev || len(revision.EndpointIDs) != 1 || revision.EndpointIDs[0] != test.wantID {
				t.Fatalf("evaluation=%+v changed=%v err=%v; want revision %d endpoint %s", revision, changed, err, test.wantRev, test.wantID)
			}
		})
	}
}

func TestDynamicEvaluationUsesCurrentDeviceFactHead(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	apple := seedGroupEndpoint(ctx, t, harness, owner.UserID, "apple")
	intel := seedGroupEndpoint(ctx, t, harness, owner.UserID, "intel")
	now := time.Now().UTC().Truncate(time.Second)

	// The old observation deliberately describes a different machine. Only the
	// row selected by device_fact_heads may affect dynamic membership.
	seedDynamicDeviceFact(ctx, t, harness, apple, now.Add(-time.Hour), "13.6", "MacBookPro15,1", "x86_64", false)
	seedDynamicDeviceFact(ctx, t, harness, apple, now, "15.6.1", "Mac15,6", "arm64", true)
	seedDynamicDeviceFact(ctx, t, harness, intel, now, "14.7.6", "MacBookPro15,1", "x86_64", true)

	service := newGroupService(harness)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Device facts", IdempotencyDigest: testDigest("facts-create"), RequestFingerprint: testDigest("facts-create-request")})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	for _, test := range []struct {
		name        string
		predicate   Predicate
		wantID      string
		wantRev     uint64
		wantChanged bool
	}{
		{name: "numeric OS version from current observation", predicate: Predicate{Fact: "os_version", Op: "greater_than_or_equal", Value: "15.0"}, wantID: apple, wantRev: 2, wantChanged: true},
		{name: "hardware model from current observation", predicate: Predicate{Fact: "hardware_model", Op: "equals", Value: "Mac15,6"}, wantID: apple, wantRev: 2, wantChanged: false},
		{name: "architecture from current observation", predicate: Predicate{Fact: "architecture", Op: "equals", Value: "x86_64"}, wantID: intel, wantRev: 3, wantChanged: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: Rule{Predicate: &test.predicate}}); err != nil {
				t.Fatalf("set rule: %v", err)
			}
			revision, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
			if err != nil || changed != test.wantChanged || revision.Revision != test.wantRev || len(revision.EndpointIDs) != 1 || revision.EndpointIDs[0] != test.wantID {
				t.Fatalf("evaluation=%+v changed=%v err=%v; want revision %d endpoint %s", revision, changed, err, test.wantRev, test.wantID)
			}
		})
	}
}

func TestDynamicEvaluationTargetsManagedEndpointsByPlatform(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	linux := seedGroupEndpoint(ctx, t, harness, owner.UserID, "linux")
	macos := seedGroupEndpoint(ctx, t, harness, owner.UserID, "macos")
	if _, err := harness.MigrationPool().Exec(ctx, `
		UPDATE managed_endpoints
		SET platform = CASE id WHEN $1::uuid THEN 'linux' ELSE 'macos' END,
		    homebrew_prefix = CASE id WHEN $1::uuid THEN '/home/linuxbrew/.linuxbrew' ELSE '/opt/homebrew' END
		WHERE id IN ($1::uuid, $2::uuid)`, linux, macos); err != nil {
		t.Fatalf("seed platform bindings: %v", err)
	}
	service := newGroupService(harness)
	created, err := service.Create(ctx, CreateInput{
		UserID: owner.UserID, SessionID: owner.ID, Name: "Platform targets",
		IdempotencyDigest: testDigest("platform-create"), RequestFingerprint: testDigest("platform-create-request"),
	})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	for _, test := range []struct {
		name     string
		operator string
		value    string
		wantID   string
		wantRev  uint64
	}{
		{name: "linux", operator: "equals", value: "linux", wantID: linux, wantRev: 2},
		{name: "non-linux", operator: "not_equals", value: "linux", wantID: macos, wantRev: 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := service.SetRule(ctx, SetRuleInput{
				UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID,
				Rule: Rule{Predicate: &Predicate{Fact: "platform", Op: test.operator, Value: test.value}},
			}); err != nil {
				t.Fatalf("set rule: %v", err)
			}
			revision, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
			if err != nil || !changed || revision.Revision != test.wantRev || len(revision.EndpointIDs) != 1 || revision.EndpointIDs[0] != test.wantID {
				t.Fatalf("evaluation=%+v changed=%v err=%v; want revision %d endpoint %s", revision, changed, err, test.wantRev, test.wantID)
			}
		})
	}
}

// verdictReadTrace records every statement a verdict read sends, with its
// arguments, at the driver boundary.
type verdictReadTrace struct {
	mu         sync.Mutex
	statements []verdictReadStatement
}

type verdictReadStatement struct {
	sql  string
	args []any
}

func (trace *verdictReadTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	trace.statements = append(trace.statements, verdictReadStatement{sql: data.SQL, args: append([]any(nil), data.Args...)})
	return ctx
}
func (*verdictReadTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (trace *verdictReadTrace) reset() {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	trace.statements = nil
}

// sent returns the statements whose text contains fragment.
func (trace *verdictReadTrace) sent(fragment string) []verdictReadStatement {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	var matched []verdictReadStatement
	for _, statement := range trace.statements {
		if strings.Contains(statement.sql, fragment) {
			matched = append(matched, statement)
		}
	}
	return matched
}

func TestDynamicRuleWithoutTypedFactsDoesNotReadThem(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	withCurl := seedGroupEndpoint(ctx, t, harness, owner.UserID, "with curl")
	withoutCurl := seedGroupEndpoint(ctx, t, harness, owner.UserID, "without curl")
	if _, err := harness.MigrationPool().Exec(ctx, `
		UPDATE managed_endpoints
		SET platform = CASE id WHEN $1::uuid THEN 'linux' ELSE 'macos' END,
		    homebrew_prefix = CASE id WHEN $1::uuid THEN '/home/linuxbrew/.linuxbrew' ELSE '/opt/homebrew' END
		WHERE id IN ($1::uuid, $2::uuid)`, withCurl, withoutCurl); err != nil {
		t.Fatalf("seed platform bindings: %v", err)
	}
	const channel = "group-read-test-device"
	enrolment := uuid.New()
	app := harness.ApplicationPool()
	if _, err := app.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES ($1,'macos','Mac','macOS','27.0',gen_random_uuid())`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES ($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	evidence := `{"basis":"complete-current-tuple","tuple":"complete"}`
	if _, err := app.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES ($1,$2,$3,'verified','verified',$4::jsonb,$5,clock_timestamp())`, uuid.New(), channel, withoutCurl, evidence, testDigest(evidence)); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(app, false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, enrolment, "group-read-test"); err != nil {
		t.Fatal(err)
	}
	signer := seedCanonicalStatusSigner(ctx, t, harness, channel)
	if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: signer, Endpoint: "status", Data: []byte(`{"StatusItems":{"diskmanagement.filevault.enabled":true},"Errors":[]}`)}); err != nil {
		t.Fatal(err)
	}
	var observedAt time.Time
	if err := app.QueryRow(ctx, `SELECT (item->>'observedAt')::timestamptz
		FROM mdm_enrolment_device_facts, jsonb_array_elements(device_facts->'items') AS item
		WHERE enrolment_id=$1 AND item->>'statusItem'='diskmanagement.filevault.enabled'`, enrolment).Scan(&observedAt); err != nil {
		t.Fatalf("read synthetic typed observation time: %v", err)
	}
	// Inventory is collected after the DDM observation so it cannot set an earlier expiry.
	seedDynamicInventory(ctx, t, harness, withCurl, "8.10.1")
	seedDynamicInventory(ctx, t, harness, withoutCurl, "")
	trace := &verdictReadTrace{}
	config := harness.ApplicationPool().Config().Copy()
	config.MaxConns = 1
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	withCurlID, withoutCurlID := uuid.MustParse(withCurl), uuid.MustParse(withoutCurl)
	const correlations = "mdm_agent_device_correlations"
	const projection = "mdm_enrolment_device_facts"
	const maximumAge = time.Hour
	const fleetQuery = "device_homebrew_inventory_current_packages"
	// fleetReads are the packages and the devices (nil for all) that each
	// fleet query was sent for.
	type fleetRead struct {
		packages []string
		devices  []uuid.UUID
	}
	expectFleetReads := func(t *testing.T, want ...fleetRead) {
		t.Helper()
		if sent := trace.sent("external_device_metadata_"); len(sent) != 0 {
			t.Fatalf("rule without a directory predicate read directory data: %+v", sent)
		}
		var got []fleetRead
		for _, statement := range trace.sent(fleetQuery) {
			args := statement.args
			if len(args) != 3 {
				t.Fatalf("fleet query arguments = %v, want a time, packages and devices", args)
			}
			if at, ok := args[0].(time.Time); !ok || !at.Equal(now) {
				t.Fatalf("fleet query time = %v, want %v", args[0], now)
			}
			read := fleetRead{devices: args[2].([]uuid.UUID)}
			if packages := args[1].([]string); len(packages) > 0 {
				read.packages = packages
			}
			got = append(got, read)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("fleet reads = %v, want %v", got, want)
		}
	}
	allDevices, curl := fleetRead{}, []string{"homebrew/core/curl"}

	platformRule := Rule{Predicate: &Predicate{Fact: "platform", Op: "equals", Value: "linux"}}
	t.Run("platform-only rule reads neither", func(t *testing.T) {
		trace.reset()
		verdicts, ready, err := PreviewVerdictsTx(ctx, tx, platformRule, now)
		if err != nil || !ready || verdicts[withCurlID] != VerdictTrue || verdicts[withoutCurlID] != VerdictFalse || len(verdicts) != 2 {
			t.Fatalf("verdicts=%v ready=%v err=%v", verdicts, ready, err)
		}
		if sent := trace.sent(correlations); len(sent) != 0 {
			t.Fatalf("platform-only rule read declarative facts: %+v", sent)
		}
		// This still reads the whole active fleet, but the platform projection
		// must not visit the full query that also reads inventory.
		sent := trace.sent("SELECT id, platform FROM managed_endpoints")
		if len(sent) != 1 || !reflect.DeepEqual(sent[0].args, []any{[]uuid.UUID(nil)}) {
			t.Fatalf("want one platform read for all endpoints, got %+v", sent)
		}
		expectFleetReads(t)
	})
	t.Run("installed package rule reads packages", func(t *testing.T) {
		trace.reset()
		rule := Rule{Predicate: &Predicate{Fact: "installed_package", Op: "present", Value: "homebrew/core/curl"}}
		verdicts, ready, err := PreviewVerdictsTx(ctx, tx, rule, now)
		if err != nil || !ready || verdicts[withCurlID] != VerdictTrue || verdicts[withoutCurlID] != VerdictFalse || len(verdicts) != 2 {
			t.Fatalf("verdicts=%v ready=%v err=%v", verdicts, ready, err)
		}
		expectFleetReads(t, fleetRead{packages: curl})
		if sent := trace.sent(correlations); len(sent) != 0 {
			t.Fatalf("package rule read declarative facts: %+v", sent)
		}
	})
	t.Run("negated installed package rule reads packages", func(t *testing.T) {
		trace.reset()
		rule := Rule{All: []Rule{platformRule, {Not: &Rule{Predicate: &Predicate{Fact: "installed_package", Op: "absent", Value: "homebrew/core/curl"}}}}}
		verdicts, ready, err := PreviewVerdictsTx(ctx, tx, rule, now)
		if err != nil || !ready || verdicts[withCurlID] != VerdictTrue || verdicts[withoutCurlID] != VerdictFalse {
			t.Fatalf("verdicts=%v ready=%v err=%v", verdicts, ready, err)
		}
		// The platform decides the other device, so its packages are not read.
		expectFleetReads(t, allDevices, fleetRead{curl, []uuid.UUID{withCurlID}})
	})
	t.Run("declarative rule reads facts and skips packages", func(t *testing.T) {
		trace.reset()
		rule := Rule{Predicate: &Predicate{Fact: "ddm.diskmanagement.filevault.enabled", Op: "equals", Value: "true"}}
		verdicts, ready, err := PreviewVerdictsTx(ctx, tx, rule, now)
		if err != nil || !ready || verdicts[withCurlID] != VerdictUnknown || verdicts[withoutCurlID] != VerdictTrue || len(verdicts) != 2 {
			t.Fatalf("verdicts=%v ready=%v err=%v", verdicts, ready, err)
		}
		if sent := trace.sent(correlations); len(sent) != 1 {
			t.Fatalf("declarative rule correlation reads = %d, want 1", len(sent))
		}
		expectFleetReads(t, allDevices)

		// Exercise the nested predicate path under the same freshness check as a publisher.
		typedRule := Rule{All: []Rule{{Not: &platformRule}, rule}}
		wantUntil := observedAt.Add(maximumAge)
		verdicts, ready, until, err := PreviewVerdictsUntilTx(ctx, tx, typedRule, now, maximumAge)
		if err != nil || !ready || verdicts[withCurlID] != VerdictFalse || verdicts[withoutCurlID] != VerdictTrue || len(verdicts) != 2 || !until.Equal(wantUntil) {
			t.Fatalf("fresh typed preview: verdicts=%v ready=%v until=%v (want %v) err=%v", verdicts, ready, until, wantUntil, err)
		}
		verdicts, ready, _, err = PreviewVerdictsUntilTx(ctx, tx, typedRule, wantUntil.Add(time.Second), maximumAge)
		if err != nil || !ready || verdicts[withCurlID] != VerdictFalse || verdicts[withoutCurlID] != VerdictUnknown || len(verdicts) != 2 {
			t.Fatalf("expired typed preview: verdicts=%v ready=%v err=%v", verdicts, ready, err)
		}
	})
	t.Run("platform preview with a validity boundary skips typed facts", func(t *testing.T) {
		trace.reset()
		verdicts, ready, _, err := PreviewVerdictsUntilTx(ctx, tx, platformRule, now, maximumAge)
		if err != nil || !ready || verdicts[withCurlID] != VerdictTrue || verdicts[withoutCurlID] != VerdictFalse || len(verdicts) != 2 {
			t.Fatalf("verdicts=%v ready=%v err=%v", verdicts, ready, err)
		}
		if sent := trace.sent(projection); len(sent) != 0 {
			t.Fatalf("platform boundary preview typed-fact reads = %d, want 0", len(sent))
		}
		expectFleetReads(t, allDevices)
	})
}

func seedDynamicDeviceFact(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID string, collectedAt time.Time, version, model, architecture string, current bool) {
	t.Helper()
	observationID := uuid.NewString()
	facts := protocol.DeviceFactsV1{
		HashRevision:    "brewmdm.device-facts/v1",
		CollectedAt:     collectedAt.Format(time.RFC3339),
		OperatingSystem: protocol.DeviceOperatingSystemV1{Name: "macOS", Version: version, Build: "24G90"},
		Hardware:        protocol.DeviceHardwareV1{ModelIdentifier: &model, Architecture: architecture},
		Runtime:         protocol.DeviceRuntimeV1{},
		Security:        protocol.DeviceSecurityV1{},
	}
	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatalf("marshal device facts: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_observations (id,device_id,collected_at,accepted_at,content_digest,facts)
		VALUES ($1,$2,$3,clock_timestamp(),$4,$5::jsonb)`, observationID, deviceID, collectedAt, testDigest("device-fact-"+observationID), raw); err != nil {
		t.Fatalf("seed device-fact observation: %v", err)
	}
	if current {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads (device_id,observation_id,collected_at,accepted_at) VALUES ($1,$2,$3,clock_timestamp())`, deviceID, observationID, collectedAt); err != nil {
			t.Fatalf("seed device-fact head: %v", err)
		}
	}
}

func seedDynamicInventory(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID, version string) {
	t.Helper()
	observationID := uuid.NewString()
	evidence := testDigest("dynamic-evidence-" + deviceID)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES ($1,$2,'gzip',1,clock_timestamp())`, deviceID, evidence); err != nil {
		t.Fatalf("seed evidence: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_observations (device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome) VALUES ($1,$2,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp(),'test','test',$3,$4,true,'baseline')`, deviceID, observationID, "hash-"+deviceID, evidence); err != nil {
		t.Fatalf("seed observation: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_heads (device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at) VALUES ($1,$2,$2,clock_timestamp(),$3,'[]'::jsonb,clock_timestamp())`, deviceID, observationID, "hash-"+deviceID); err != nil {
		t.Fatalf("seed inventory head: %v", err)
	}
	if version == "" {
		return
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts) VALUES ($1,'formula','homebrew/core','curl',$2,clock_timestamp(),jsonb_build_object('installed',jsonb_build_array(jsonb_build_object('version',$3::text))))`, deviceID, observationID, version); err != nil {
		t.Fatalf("seed installed package: %v", err)
	}
}
