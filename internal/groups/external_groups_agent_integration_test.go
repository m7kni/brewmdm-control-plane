package groups

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

// A Mac the directory cannot identify has unknown membership. It is neither in
// nor out, and it does not stop the rule deciding the other Macs.
func TestUnknownDirectoryMembershipAffectsOnlyThatDevice(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, h, "owner")
	service := newGroupService(h)
	matched := seedGroupEndpoint(ctx, t, h, owner.UserID, "Matched Mac")
	seedGroupEndpoint(ctx, t, h, owner.UserID, "Unmatched Mac")
	ambiguous := seedGroupEndpoint(ctx, t, h, owner.UserID, "Ambiguous Mac")

	inventory := inventoryFixture{ctx, t, h, owner.UserID}
	serial, model, system, version := "MATCHED", "Mac15,6", "macOS", "15.6"
	inventory.deviceFacts(matched, serial, 1, 2)
	group := uuid.NewString()
	providerID, runID, snapshotID, recordID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	retrieved := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	seed := func(query string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	seed(`SET CONSTRAINTS ALL DEFERRED`)
	seed(`INSERT INTO external_device_metadata_provider_configurations (id,provider_kind,tenant_id,client_id,secret_reference,secret_version,enabled,revision,created_at,updated_at) VALUES ($1,'microsoft_intune_graph',$2,$3,$4,1,true,1,$5,$5)`, providerID, uuid.New(), uuid.New(), "secret://external-device-metadata/"+providerID.String(), retrieved)
	seed(`INSERT INTO external_device_metadata_sync_runs (id,provider_configuration_id,started_at,finished_at,outcome,snapshot_id,source_digest) VALUES ($1,$2,$3,$3,'succeeded',$4,$5)`, runID, providerID, retrieved, snapshotID, testDigest("unknown-source"))
	seed(`INSERT INTO external_device_metadata_snapshots (id,provider_configuration_id,sync_run_id,retrieved_at,published_at,source_digest,record_count) VALUES ($1,$2,$3,$4,$4,$5,2)`, snapshotID, providerID, runID, retrieved, testDigest("unknown-source"))
	seed(`UPDATE external_device_metadata_provider_configurations SET current_snapshot_id=$2 WHERE id=$1`, providerID, snapshotID)
	seed(`INSERT INTO external_device_metadata_records (id,provider_configuration_id,provider_kind,external_device_id,snapshot_id,sync_run_id,retrieved_at,group_membership_state,transitive_group_ids,serial_number,model,operating_system,os_version) VALUES
 ($1,$2,'microsoft_intune_graph','matched',$3,$4,$5,'collected',jsonb_build_array($6::text),$7,$8,$9,$10),
 (gen_random_uuid(),$2,'microsoft_intune_graph','confirmed',$3,$4,$5,'collected',jsonb_build_array($6::text),'CONFIRMED',$8,$9,$10)`, recordID, providerID, snapshotID, runID, retrieved, group, serial, model, system, version)
	record := externaldevicemetadata.ExternalDeviceRecord{ID: recordID, ProviderConfigurationID: providerID, ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph, ExternalDeviceID: "matched", SnapshotID: snapshotID, SyncRunID: runID, RetrievedAt: retrieved, GroupMembershipState: "collected", TransitiveGroupIDs: []string{group}, SerialNumber: &serial, Model: &model, OperatingSystem: &system, OSVersion: &version}
	agent := externaldevicemetadata.AgentEndpointFacts{EndpointID: uuid.MustParse(matched), SerialNumber: &serial, ModelIdentifier: &model, OperatingSystem: &system, OSVersion: &version}
	results, err := externaldevicemetadata.Correlate([]externaldevicemetadata.ExternalDeviceRecord{record}, []externaldevicemetadata.AgentEndpointFacts{agent}, nil)
	if err != nil || len(results) != 1 || results[0].Status != externaldevicemetadata.CorrelationHigh {
		t.Fatalf("directory match: %+v, %v", results, err)
	}
	seed(`INSERT INTO external_device_metadata_correlations (id,provider_configuration_id,snapshot_id,external_record_id,endpoint_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES (gen_random_uuid(),$1,$2,$3,$4,$5,$6,'{}',$7,$8)`, providerID, snapshotID, recordID, matched, results[0].Status, results[0].Confidence, testDigest("matched"), retrieved)
	seed(`INSERT INTO external_device_metadata_correlations (id,provider_configuration_id,snapshot_id,endpoint_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES (gen_random_uuid(),$1,$2,$3,'conflict','none','{}',$4,$5)`, providerID, snapshotID, ambiguous, testDigest("ambiguous"), retrieved)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// "absent" names a group the matched Mac is not in: unknown Macs still do
	// not count as outside it.
	for _, test := range []struct{ op, value string }{{"present", group}, {"absent", uuid.NewString()}} {
		created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Directory " + test.op, IdempotencyDigest: testDigest(test.op), RequestFingerprint: testDigest(test.op + " body")})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: Rule{Predicate: &Predicate{Fact: "external_group", Op: test.op, Value: test.value}}}); err != nil {
			t.Fatal(err)
		}
		result, _, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(result.EndpointIDs, []string{matched}) {
			t.Errorf("%s members = %v, want %v", test.op, result.EndpointIDs, []string{matched})
		}
	}

	f := newAgentlessFixture(ctx, t, h)
	mac := f.device("macos", "Mac", "macOS")
	inventory.exec(`UPDATE mdm_devices SET serial_number=$2,model_identifier=$3,os_version=$4 WHERE device_channel_id=$1`, mac.channel, serial, model, version)
	f.osVersion(mac, version)
	links, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := links.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	check := func(agents, enrolments []string) {
		t.Helper()
		got, err := service.Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: predicateRule("external_group", "present", group)})
		if err != nil || !slices.Equal(got.EndpointIDs, agents) || !slices.Equal(got.AgentlessEnrolmentIDs, enrolments) {
			t.Errorf("directory members: %+v, %v, want agents %v enrolments %v", got, err, agents, enrolments)
		}
	}
	check(nil, []string{mac.enrolment.String()})
	// This Mac joined after the snapshot and has no directory correlation.
	confirmed := f.device("macos", "Mac", "macOS")
	inventory.exec(`UPDATE mdm_devices SET serial_number='CONFIRMED',model_identifier=$2,os_version=$3 WHERE device_channel_id=$1`, confirmed.channel, model, version)
	f.osVersion(confirmed, version)
	id := seedGroupEndpoint(ctx, t, h, owner.UserID, "Confirmed")
	inventory.deviceFacts(id, "CONFIRMED", 1, 2)
	endpoint := uuid.MustParse(id)
	if bound, err := links.ResolveCorrelation(ctx, owner, confirmed.channel, &endpoint, "bind-directory-enrolment"); err != nil || bound.Status != "verified" {
		t.Fatalf("bind: %+v, %v", bound, err)
	}
	check([]string{id}, []string{mac.enrolment.String()})

	// The directory still has the previous version while the Mac updates.
	if bound, err := links.ResolveCorrelation(ctx, owner, mac.channel, &agent.EndpointID, "bind-before-directory-update"); err != nil || bound.Status != "verified" {
		t.Fatalf("bind before update: %+v, %v", bound, err)
	}
	want := sortedStrings([]string{matched, id})
	check(want, nil)
	inventory.exec(`UPDATE mdm_devices SET os_version='15.7' WHERE device_channel_id=$1`, mac.channel)
	f.osVersion(mac, "15.7")
	if err := links.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	check(want, nil)
	inventory.exec(`UPDATE mdm_enrolments SET enabled=false, checked_out=true, token_hex=NULL,push_magic=NULL,topic=NULL,token_update_tally=0 WHERE id=$1`, mac.enrolment)
	if err := links.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	check(want, nil)
	if _, err := links.ResolveCorrelation(ctx, owner, mac.channel, nil, "unbind-after-directory-update"); err != nil {
		t.Fatal(err)
	}
	check([]string{id}, nil)
}

// Force both orders of the real snapshot query. The reader cannot rely on
// PostgreSQL returning rows in the order they were inserted.
type orderedDirectoryTx struct {
	pgx.Tx
	reverse bool
}

func (tx orderedDirectoryTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if strings.Contains(sql, "FROM external_device_metadata_records r") {
		sql += " ORDER BY r.external_device_id"
		if tx.reverse {
			sql += " DESC"
		}
	}
	return tx.Tx.Query(ctx, sql, args...)
}

func TestDirectoryBindingReadsItsOwnRecordInEitherOrder(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), startGroupSchema(t)
	owner := seedGroupSession(ctx, t, h, "owner")
	endpoint := uuid.MustParse(seedGroupEndpoint(ctx, t, h, owner.UserID, "Bound Mac"))
	serial, model, system, version := "SHARED", "Mac15,6", "macOS", "15.6"
	providerID, runID, snapshotID, recordID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	retrieved := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	seed := func(query string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	seed(`SET CONSTRAINTS ALL DEFERRED`)
	seed(`INSERT INTO external_device_metadata_provider_configurations (id,provider_kind,tenant_id,client_id,secret_reference,secret_version,enabled,revision,created_at,updated_at) VALUES ($1,'microsoft_intune_graph',$2,$3,$4,1,true,1,$5,$5)`, providerID, uuid.New(), uuid.New(), "secret://external-device-metadata/"+providerID.String(), retrieved)
	seed(`INSERT INTO external_device_metadata_sync_runs (id,provider_configuration_id,started_at,finished_at,outcome,snapshot_id,source_digest) VALUES ($1,$2,$3,$3,'succeeded',$4,$5)`, runID, providerID, retrieved, snapshotID, testDigest("binding-source"))
	seed(`INSERT INTO external_device_metadata_snapshots (id,provider_configuration_id,sync_run_id,retrieved_at,published_at,source_digest,record_count) VALUES ($1,$2,$3,$4,$4,$5,2)`, snapshotID, providerID, runID, retrieved, testDigest("binding-source"))
	seed(`UPDATE external_device_metadata_provider_configurations SET current_snapshot_id=$2 WHERE id=$1`, providerID, snapshotID)

	first := externaldevicemetadata.ExternalDeviceRecord{ID: recordID, ProviderConfigurationID: providerID, ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph, ExternalDeviceID: "first", SnapshotID: snapshotID, SyncRunID: runID, RetrievedAt: retrieved, GroupMembershipState: "collected", TransitiveGroupIDs: []string{uuid.NewString()}, SerialNumber: &serial, Model: &model, OperatingSystem: &system, OSVersion: &version}
	second := first
	second.ID, second.ExternalDeviceID, second.TransitiveGroupIDs = uuid.New(), "second", []string{uuid.NewString()}
	records := []externaldevicemetadata.ExternalDeviceRecord{first, second}
	for _, record := range records {
		seed(`INSERT INTO external_device_metadata_records(id,provider_configuration_id,provider_kind,external_device_id,snapshot_id,sync_run_id,retrieved_at,group_membership_state,transitive_group_ids,serial_number,model,operating_system,os_version)
 VALUES ($1,$2,'microsoft_intune_graph',$3,$4,$5,$6,'collected',jsonb_build_array($7::text),$8,$9,$10,$11)`, record.ID, providerID, record.ExternalDeviceID, snapshotID, runID, retrieved, record.TransitiveGroupIDs[0], serial, model, system, version)
	}
	agent := externaldevicemetadata.AgentEndpointFacts{EndpointID: endpoint, SerialNumber: &serial, ModelIdentifier: &model, OperatingSystem: &system, OSVersion: &version}
	binding := externaldevicemetadata.OwnerBinding{ExternalDeviceID: second.ExternalDeviceID, EndpointID: endpoint, Active: true}
	results, err := externaldevicemetadata.Correlate(records, []externaldevicemetadata.AgentEndpointFacts{agent}, []externaldevicemetadata.OwnerBinding{binding})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range results {
		if row.Status == externaldevicemetadata.CorrelationVerified && row.ExternalRecordID == second.ID {
			seed(`INSERT INTO external_device_metadata_correlations(id,provider_configuration_id,snapshot_id,external_record_id,endpoint_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES (gen_random_uuid(),$1,$2,$3,$4,$5,$6,'{}',$7,$8)`, providerID, snapshotID, row.ExternalRecordID, row.EndpointID, row.Status, row.Confidence, testDigest("bound"), retrieved)
		}
	}
	for _, reverse := range []bool{false, true} {
		got, err := readExternalGroups(ctx, orderedDirectoryTx{tx, reverse}, snapshotID, verdictReadOptions{}, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.endpoints[endpoint].ids, second.TransitiveGroupIDs) {
			t.Errorf("reverse=%t: membership came from the wrong directory record", reverse)
		}
	}
}
