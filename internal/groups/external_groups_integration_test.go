package groups

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

// A directory group rule reads the connected directory's device membership for
// an MDM-only device as it does for a Mac with the agent: one directory record
// and one enrolment sharing a complete serial, model, system and version.
func TestDirectoryGroupRuleSelectsMDMOnlyDevices(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, h, "owner")
	service := newGroupService(h)
	f := newAgentlessFixture(ctx, t, h)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// A device reports its system version in the current sign-in unless bare
	// is used: it keeps the version from an earlier sign-in and has no witness.
	bare := func(platform, family, system, serial, model string) (uuid.UUID, string) {
		t.Helper()
		d := f.device(platform, family, system)
		exec(`UPDATE mdm_devices SET serial_number=$2,model_identifier=$3 WHERE device_channel_id=$1`, d.channel, serial, model)
		return d.enrolment, d.channel
	}
	device := func(platform, family, system, serial, model string) uuid.UUID {
		t.Helper()
		enrolment, channel := bare(platform, family, system, serial, model)
		exec(`INSERT INTO mdm_device_os_observations (device_channel_id,os_version,observed_at,authentication_generation,source_kind,source_id)
			SELECT device_channel_id,os_version,clock_timestamp(),authentication_generation,'authenticate',authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, channel)
		return enrolment
	}
	inGroup := device("macos", "Mac", "macOS", "SERIALIN", "Mac15,6")
	outside := device("macos", "Mac", "macOS", "SERIALOUT", "Mac15,6")
	tablet := device("ios", "iPad", "iOS", "SERIALPAD", "iPad14,1")
	// No record, two records for one tuple, and two enrolments for one record
	// all leave membership unknown.
	bare("macos", "Mac", "macOS", "SERIALREAUTH", "Mac15,6")
	device("macos", "Mac", "macOS", "SERIALNONE", "Mac15,6")
	device("macos", "Mac", "macOS", "SERIALTWICE", "Mac15,6")
	device("macos", "Mac", "macOS", "SERIALCLONE", "Mac15,6")
	device("macos", "Mac", "macOS", "SERIALCLONE", "Mac15,6")

	group := uuid.NewString()
	providerID, runID, snapshotID := uuid.New(), uuid.New(), uuid.New()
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
	seed(`INSERT INTO external_device_metadata_sync_runs (id,provider_configuration_id,started_at,finished_at,outcome,snapshot_id,source_digest) VALUES ($1,$2,$3,$3,'succeeded',$4,$5)`, runID, providerID, retrieved, snapshotID, testDigest("mdm-only-source"))
	seed(`INSERT INTO external_device_metadata_snapshots (id,provider_configuration_id,sync_run_id,retrieved_at,published_at,source_digest,record_count) VALUES ($1,$2,$3,$4,$4,$5,7)`, snapshotID, providerID, runID, retrieved, testDigest("mdm-only-source"))
	seed(`UPDATE external_device_metadata_provider_configurations SET current_snapshot_id=$2 WHERE id=$1`, providerID, snapshotID)
	record := func(external, serial, model, system string, groups []string) {
		t.Helper()
		encoded, err := json.Marshal(groups)
		if err != nil {
			t.Fatal(err)
		}
		seed(`INSERT INTO external_device_metadata_records (id,provider_configuration_id,provider_kind,external_device_id,snapshot_id,sync_run_id,retrieved_at,serial_number,model,operating_system,os_version,group_membership_state,transitive_group_ids) VALUES (gen_random_uuid(),$1,'microsoft_intune_graph',$2,$3,$4,$5,$6,$7,$8,'26.0','collected',$9::jsonb)`, providerID, external, snapshotID, runID, retrieved, serial, model, system, string(encoded))
	}
	record("in", "SERIALIN", "Mac15,6", "macOS", []string{group})
	record("out", "SERIALOUT", "Mac15,6", "macOS", []string{})
	record("pad", "SERIALPAD", "iPad14,1", "iOS", []string{group})
	record("reauth", "SERIALREAUTH", "Mac15,6", "macOS", []string{})
	record("twice-a", "SERIALTWICE", "Mac15,6", "macOS", []string{group})
	record("twice-b", "SERIALTWICE", "Mac15,6", "macOS", []string{})
	record("clone", "SERIALCLONE", "Mac15,6", "macOS", []string{group})
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	var present uuid.UUID
	for _, test := range []struct {
		op   string
		want []uuid.UUID
	}{{"present", []uuid.UUID{inGroup, tablet}}, {"absent", []uuid.UUID{outside}}} {
		created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Directory " + test.op, IdempotencyDigest: testDigest(test.op), RequestFingerprint: testDigest(test.op + " body")})
		if err != nil {
			t.Fatal(err)
		}
		if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: Rule{Predicate: &Predicate{Fact: "external_group", Op: test.op, Value: group}}}); err != nil {
			t.Fatal(err)
		}
		if test.op == "present" {
			present = uuid.MustParse(created.Group.ID)
		}
		result, _, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
		if err != nil {
			t.Fatal(err)
		}
		want := []string{}
		for _, id := range test.want {
			want = append(want, id.String())
		}
		slices.Sort(want)
		if got := sortedStrings(result.AgentlessEnrolmentIDs); !slices.Equal(got, want) {
			t.Fatalf("%s members = %v, want %v", test.op, got, want)
		}
	}

	// Removal needs a proven "not in the group" from evidence that is current.
	removable := func() bool {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		ok, err := DynamicAppRemovalCurrent(ctx, tx, outside, []uuid.UUID{present}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !removable() {
		t.Fatal("current identity evidence did not prove the device outside the group")
	}
	exec(`UPDATE mdm_device_os_observations SET observed_at=clock_timestamp()-interval '365 days'
		WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, outside)
	if removable() {
		t.Fatal("identity evidence a year old allowed a removal")
	}
}
