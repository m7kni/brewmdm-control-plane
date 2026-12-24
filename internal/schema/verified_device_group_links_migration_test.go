package schema_test

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestVerifiedDeviceGroupLinksMigration(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "310")
	target := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, before)

	// Two enrolments point at the same group member. Only the first
	// has a confirmed link. The second has a match from inventory.
	f := fingerprinttest.SeedCustodyAndBindings(ctx, t, h)
	app := h.ApplicationPool()
	exec := func(sql string, args ...any) { t.Helper(); mustExec(ctx, t, app, sql, args...) }
	owner, operator, group, matched := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active'),($2,'operator','active')`, owner, operator)
	exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'Linked Macs',1,$2,now(),now()) RETURNING id)
		INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		SELECT id,1,'Linked Macs',sha256('member'),$2,now() FROM g`, group, owner)
	exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, f.EndpointID)
	exec(`INSERT INTO user_device_group_scopes(user_id,set_by_user_id,set_at) VALUES($1,$2,now())`, operator, owner)
	exec(`INSERT INTO user_device_group_scope_groups(user_id,group_id) VALUES($1,$2)`, operator, group)
	exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation,platform,model_family,operating_system,os_version)
		VALUES('matched',gen_random_uuid(),'macos','Mac','macOS','15.6')`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
		VALUES($1,'matched','matched','device','topic','fixture','00',true,1)`, matched)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
		VALUES(gen_random_uuid(),'matched',$1,'high','high','{}',sha256('{}'),now())`, f.EndpointID)

	check := func(label string, enrolment uuid.UUID, want bool) {
		t.Helper()
		var scoped, excluded, accepted bool
		err := app.QueryRow(ctx, `SELECT device_scope_admits_enrolment($1,$2),
			mdm_profile_matches_excluded_group($2,ARRAY[$3::uuid]),
			advisory_risk_scope_matches(NULL,NULL,$3,$2,'mdm-app','','example',now())`,
			operator, enrolment, group).Scan(&scoped, &excluded, &accepted)
		if err != nil || scoped != want || excluded != want || accepted != want {
			t.Fatalf("%s: scoped=%v excluded=%v risk matched=%v, want %v: %v", label, scoped, excluded, accepted, want, err)
		}
	}
	check("309 verified", f.DeviceEnrolmentID, true)
	check("309 match only", matched, true)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	t.Logf("fresh and upgraded catalogues agree at %s", target.HexDigest())
	fingerprinttest.AssertCustodyAndBindings(ctx, t, h, f)
	check("310 verified", f.DeviceEnrolmentID, true)
	check("310 match only", matched, false)
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, matched)
	check("310 direct member", matched, true)
}
