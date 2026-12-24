package schema_test

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func seedPatchLinks(t *testing.T, h *testdb.Harness) (fingerprinttest.Fixture, uuid.UUID, uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	f := fingerprinttest.SeedCustodyAndBindings(ctx, t, h)
	app := h.ApplicationPool()
	exec := func(sql string, args ...any) { t.Helper(); mustExec(ctx, t, app, sql, args...) }
	owner, group, matched := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, owner)
	exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'Linked Macs',1,$2,now(),now()) RETURNING id)
		INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		SELECT id,1,'Linked Macs',sha256('member'),$2,now() FROM g`, group, owner)
	exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, f.EndpointID)

	exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation,platform,model_family,operating_system,os_version)
		VALUES('matched',gen_random_uuid(),'macos','Mac','macOS','15.6')`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
		VALUES($1,'matched','matched','device','topic','fixture','00',true,1)`, matched)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
		VALUES(gen_random_uuid(),'matched',$1,'high','high','{}',sha256('{}'),now())`, f.EndpointID)

	exec(`INSERT INTO mdm_app_config_revisions(bundle_identifier,revision,created_by_user_id,nonce,ciphertext,tag)
 VALUES('example.app',1,$1,decode(repeat('00',12),'hex'),'x',decode(repeat('00',16),'hex'))`, owner)
	exec(`INSERT INTO mdm_app_config_assignments(id,bundle_identifier,group_id,assigned_by_user_id)
 VALUES(gen_random_uuid(),'example.app',$1,$2)`, group, owner)
	return f, matched, group
}
func checkPatchCoverage(t *testing.T, h *testdb.Harness, id uuid.UUID, want bool) {
	t.Helper()
	var got bool
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT app_config_still_covered($1,'example.app')`, id).Scan(&got); err != nil || got != want {
		t.Fatalf("app configuration coverage=%v, want %v: %v", got, want, err)
	}
}
func TestAppConfigurationRequiresVerifiedGroupLink(t *testing.T) {
	h := startEmptyParallel(t)
	fingerprinttest.Apply(t.Context(), t, h, currentSchemaCached(t))
	f, matched, _ := seedPatchLinks(t, h)
	checkPatchCoverage(t, h, f.DeviceEnrolmentID, true)
	checkPatchCoverage(t, h, matched, false)
}
func TestPatchEvidenceMigration(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "311")
	target := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, before)
	f, matched, group := seedPatchLinks(t, h)
	checkPatchCoverage(t, h, matched, true)
	app := h.ApplicationPool()
	exec := func(q string, args ...any) { t.Helper(); mustExec(ctx, t, app, q, args...) }
	obs, refresh, fix := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
 VALUES($1,sha256('patch'),'gzip',1,now())`, f.EndpointID)
	exec(`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 VALUES($1,$2,now(),now(),now(),now(),'test','test','test',sha256('patch'),true,'baseline')`, f.EndpointID, obs)
	exec(`INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
 VALUES($1,'formula','','curl',$2,now(),'{"currentVersion":"2","outdated":true}')`, f.EndpointID, obs)
	exec(`INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at)
 VALUES($1,'osv','available',now(),now(),now()),($2,'osv','available',now(),now(),now()+interval '1 hour')`, refresh, fix)
	exec(`INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,resolution_reason,installed_versions,occurred_at,severity,first_detection_known)
 VALUES($1,$3,'formula','','curl','example','detected',NULL,'["1"]',now(),'high',true),
 ($2,$3,'formula','','curl','example','resolved','uninstalled','["1"]',now()+interval '1 hour',NULL,false)`, refresh, fix, f.EndpointID)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	fingerprinttest.AssertCustodyAndBindings(ctx, t, h, f)
	checkPatchCoverage(t, h, f.DeviceEnrolmentID, true)
	checkPatchCoverage(t, h, matched, false)
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, matched)
	checkPatchCoverage(t, h, matched, true)
	var versions, outdated, resolved int
	if err := app.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM patch_package_versions WHERE token='curl' AND version='2' AND devices=1 AND outdated=1),
 (SELECT count(*) FROM patch_outdated_devices WHERE device_id=$1 AND packages=1),
 (SELECT count(*) FROM patch_resolution_evidence WHERE device_id=$1 AND detected_at IS NOT NULL AND resolution_reason='uninstalled')`, f.EndpointID).Scan(&versions, &outdated, &resolved); err != nil || versions != 1 || outdated != 1 || resolved != 1 {
		t.Fatalf("backfill versions=%d outdated=%d resolved=%d: %v", versions, outdated, resolved, err)
	}
	// A later retention sweep can remove a detection without removing
	// its resolution. The clock must disappear in that transaction.
	mustExec(ctx, t, h.MigrationPool(), `DELETE FROM advisory_finding_transitions WHERE refresh_id=$1`, refresh)
	var unknown bool
	if err := app.QueryRow(ctx, `SELECT detected_at IS NULL AND NOT first_detection_known
 FROM patch_resolution_evidence WHERE device_id=$1 AND resolution_reason='uninstalled'`, f.EndpointID).Scan(&unknown); err != nil || !unknown {
		t.Fatalf("expired detection still provides evidence: %v", err)
	}
	// A retained change may be the only sighting before the current one.
	earlier := uuid.New()
	exec(`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 VALUES($1,$2,now()-interval '2 days',now()-interval '2 days',now(),now(),'test','test','earlier',sha256('patch'),true,'baseline')`, f.EndpointID, earlier)
	exec(`INSERT INTO device_homebrew_inventory_package_changes(device_id,after_observation_id,kind,tap_key,token,change_kind,after_facts)
 VALUES($1,$2,'formula','','curl','added','{"currentVersion":"2"}')`, f.EndpointID, earlier)
	// Two changes share the next timestamp. Pruning the first sighting
	// must discover both, and pruning just one must leave the date in place.
	left, right := uuid.New(), uuid.New()
	exec(`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 SELECT $1,id,now()-interval '1 day'-n*interval '1 second',now()-interval '1 day',now(),now(),'test','test',id::text,sha256('patch'),true,'baseline'
 FROM unnest(ARRAY[$2::uuid,$3::uuid]) WITH ORDINALITY AS tied(id,n)`, f.EndpointID, left, right)
	exec(`INSERT INTO device_homebrew_inventory_package_changes(device_id,after_observation_id,kind,tap_key,token,change_kind,after_facts)
 SELECT $1,id,'formula','','curl','added','{"currentVersion":"2"}' FROM unnest(ARRAY[$2::uuid,$3::uuid]) id`, f.EndpointID, left, right)
	checkFirst := func(id uuid.UUID, sightings int) {
		t.Helper()
		var matches bool
		if err := app.QueryRow(ctx, `SELECT v.observed_at=o.accepted_at AND v.first_sightings=$3 FROM patch_package_versions v
 CROSS JOIN homebrew_inventory_observations o WHERE o.device_id=$1 AND o.observation_id=$2 AND v.token='curl' AND v.version='2'`, f.EndpointID, id, sightings).Scan(&matches); err != nil || !matches {
			t.Fatalf("first sighting did not follow retained evidence: %v", err)
		}
	}
	remove := func(id uuid.UUID) {
		t.Helper()
		mustExec(ctx, t, h.MigrationPool(), `DELETE FROM device_homebrew_inventory_package_changes WHERE device_id=$1 AND after_observation_id=$2`, f.EndpointID, id)
	}
	checkFirst(earlier, 1)
	remove(earlier)
	checkFirst(left, 2)
	remove(left)
	checkFirst(right, 1)
	remove(right)
	checkFirst(obs, 1)
	exec(`UPDATE device_homebrew_inventory_current_packages SET facts='{"currentVersion":"3","outdated":false}' WHERE device_id=$1`, f.EndpointID)
	var moved bool
	if err := app.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM patch_outdated_devices WHERE device_id=$1)
 AND NOT EXISTS(SELECT FROM patch_package_versions WHERE token='curl' AND version='2')
 AND EXISTS(SELECT FROM patch_package_versions WHERE token='curl' AND version='3' AND devices=1 AND outdated=0)`, f.EndpointID).Scan(&moved); err != nil || !moved {
		t.Fatalf("version or outdated membership did not move: %v", err)
	}
	t.Logf("populated 310 → 311 matches fresh %s", target.HexDigest())
}
