package schema_test

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestSavedTargetsMigration274(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == "274" })
	if index < 1 || current.Steps[index-1].ID != "273" {
		t.Fatal("missing saved targets transition")
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	for _, path := range []string{"fresh", "upgrade273"} {
		t.Run(path, func(t *testing.T) {
			if path == "upgrade273" {
				h.Reset(t)
				fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
			} else {
				fingerprinttest.Apply(ctx, t, h, target)
			}
			f := newPersistedReaderSetFixture(t, h)
			app := h.ApplicationPool()
			old := uuid.New()
			mustExec(ctx, t, app, episodeRefreshSQL, old)
			if path == "upgrade273" {
				verify := seedErasedCampaign274(t, h, f.deviceID)
				fingerprinttest.Apply(ctx, t, h, target)
				verify()
			}
			var ok bool
			if err := app.QueryRow(ctx, `SELECT has_function_privilege(current_user,'public.erase_revoked_device(uuid)','EXECUTE')
 AND NOT has_function_privilege(current_user,'public.scrub_terminal_targets(uuid)','EXECUTE')
 AND NOT has_table_privilege(current_user,'operation_schedule_targets','DELETE')
 AND NOT has_table_privilege(current_user,'operation_campaign_targets','DELETE')
 AND NOT has_column_privilege(current_user,'operation_campaigns','target_snapshot_json','UPDATE')
 AND NOT has_column_privilege(current_user,'operation_campaigns','target_snapshot_digest','UPDATE')`).Scan(&ok); err != nil || !ok {
				t.Fatalf("saved target privileges: %v", err)
			}
			const event = `INSERT INTO audit_events(event_type,actor_device_id,subject_id,occurred_at,data) VALUES('package.local-command.outcome',$1,$2,now(),$3::jsonb)`
			const data = `{"commandKind":"upgrade-all","disposition":"completed"}`
			mustExec(ctx, t, app, event, f.deviceID, f.deviceID, data)
			mustExec(ctx, t, app, event, f.deviceID, f.deviceID, `{"commandKind":"update","disposition":"executed-contained"}`)
			mustExec(ctx, t, app, event, f.deviceID, f.deviceID, `{"commandKind":"install","disposition":"denied"}`)
			for _, invalid := range []string{`{}`, `{"commandKind":"update","disposition":"completed"}`, `{"commandKind":"install","disposition":"failed"}`, `{"commandKind":"upgrade-all","disposition":"completed","output":"extra"}`, `{"commandKind":"upgrade-all","disposition":"unlisted"}`, `{"commandKind":"unlisted","disposition":"denied"}`, `{"commandKind":null,"disposition":"completed"}`} {
				if _, err := app.Exec(ctx, event, f.deviceID, f.deviceID, invalid); err == nil {
					t.Fatal("invalid command evidence accepted")
				}
			}
			if _, err := app.Exec(ctx, event, f.deviceID, uuid.New(), data); err == nil {
				t.Fatal("cross-device command audit accepted")
			}
			if err := app.QueryRow(ctx, `SELECT agent_complete IS NULL AND mac_complete IS NULL AND agent_reported IS NULL AND mac_reported IS NULL FROM advisory_refreshes WHERE id=$1`, old).Scan(&ok); err != nil || !ok {
				t.Fatalf("legacy refresh gained evidence: %v", err)
			}
			const evidence = `INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at,
 agent_subjects,agent_observed,agent_assessed,agent_reported,agent_complete,mac_subjects,mac_observed,mac_assessed,mac_reported,mac_complete)
 VALUES($1,'multi','available',now(),now(),now(),1,1,1,0,true,2,1,1,3,$2)`
			id := uuid.New()
			mustExec(ctx, t, app, evidence, id, false)
			if _, err := app.Exec(ctx, evidence, uuid.New(), true); err == nil {
				t.Fatal("missing Mac list counted complete")
			}
			if _, err := app.Exec(ctx, `UPDATE advisory_refreshes SET mac_reported=0 WHERE id=$1`, id); err == nil {
				t.Fatal("refresh evidence rewritten")
			}
			mustExec(ctx, t, app, `UPDATE advisory_refreshes SET completed_at=now() WHERE id=$1`, id)
			if err := app.QueryRow(ctx, `SELECT agent_complete AND agent_reported=0 AND NOT mac_complete AND mac_reported=3 FROM advisory_refreshes WHERE id=$1`, id).Scan(&ok); err != nil || !ok {
				t.Fatalf("refresh lost scoped answer: %v", err)
			}
		})
	}
}

func seedErasedCampaign274(t *testing.T, h *testdb.Harness, survivor uuid.UUID) func() {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	gone := uuid.MustParse("00000000-0000-4000-8000-000000000001")
	id := uuid.New()
	prefix := fmt.Sprintf(`{"formatVersion":%d,"targets":[`, protocol.OperationCampaignV1FormatVersion)
	retained := fmt.Sprintf(`{"endpointId":"%s","ordinal":1,"stageNumber":1}]}`, survivor)
	snapshot := prefix + fmt.Sprintf(`{"endpointId":"%s","ordinal":0,"stageNumber":1},`, gone) + retained
	const domain = "brewmdm.operation-campaign-target-snapshot.v1\x00"
	digest := sha256.Sum256([]byte(domain + snapshot))
	mustExec(ctx, t, app, `INSERT INTO operation_campaigns(id,creator_user_id,command_kind,package_kind,package_identity,target_snapshot_digest,target_snapshot_json,state,current_stage,stage_count,automatic_halt_failure_ratio_basis_points,staged_ratio_basis_points_denominator,created_at,updated_at)
 SELECT $1,enrollment_approving_owner_user_id,'homebrew-uninstall','formula','homebrew/core/fixture',$2,$3,'completed',1,1,$4,$5,now(),now() FROM managed_endpoints WHERE id=$6`, id, digest[:], []byte(snapshot), protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints, protocol.OperationCampaignV1StagedRatioBasisPointsDenominator, survivor)
	mustExec(ctx, t, app, `INSERT INTO operation_campaign_stages VALUES($1,1,$2,0,2,now())`, id, protocol.OperationCampaignV1StagedRatioBasisPointsDenominator)
	mustExec(ctx, t, app, `INSERT INTO operation_campaign_targets(campaign_id,endpoint_id,target_ordinal,stage_number) VALUES($1,$2,0,1),($1,$3,1,1)`, id, gone, survivor)
	return func() {
		want := sha256.Sum256([]byte(domain + prefix + retained))
		var ok bool
		if err := app.QueryRow(ctx, `SELECT target_snapshot_digest=$2 AND target_snapshot_json=$3 AND (SELECT count(*) FROM operation_campaign_targets WHERE campaign_id=$1)=1 AND EXISTS(SELECT FROM operation_campaign_targets WHERE campaign_id=$1 AND endpoint_id=$4 AND target_ordinal=1) FROM operation_campaigns WHERE id=$1`, id, want[:], []byte(prefix+retained), survivor).Scan(&ok); err != nil || !ok {
			t.Fatalf("upgrade did not scrub the orphan while retaining the second ordinal: %v", err)
		}
	}
}
