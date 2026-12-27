package schema_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

func seedSchemaRole(t *testing.T, db rolefixture.Querier, person uuid.UUID, role string) {
	t.Helper()
	if _, err := rolefixture.Create(t.Context(), db, rolefixture.RoleSpec{UserID: person, Role: role}); err != nil {
		t.Fatal(err)
	}
}

// Shared device and catalogue fixture builders also run on snapshots older
// than role evidence. Only those snapshots need the original user insert.
func seedMigrationOwner(t *testing.T, h *testdb.Harness, owner uuid.UUID) {
	t.Helper()
	db := h.MigrationPool()
	var assignments bool
	if err := db.QueryRow(t.Context(), `SELECT to_regclass('public.access_assignments') IS NOT NULL`).Scan(&assignments); err != nil {
		t.Fatal(err)
	}
	if assignments {
		seedSchemaRole(t, db, owner, "owner")
		return
	}
	mustExec(t.Context(), t, db, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, owner)
}

func requireAccessResult(t *testing.T, db rolefixture.Querier, query string, args ...any) {
	t.Helper()
	var ok bool
	if err := db.QueryRow(t.Context(), query, args...).Scan(&ok); err != nil || !ok {
		t.Fatalf("access invariant failed: %s: %v", query, err)
	}
}

func TestAccessAssignmentGuards(t *testing.T) {
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, currentSchemaCached(t))
	app := h.ApplicationPool()
	exec := func(q string, args ...any) { t.Helper(); mustExec(ctx, t, app, q, args...) }
	person, assignment := uuid.New(), uuid.New()
	exec(`INSERT INTO users(id,state) VALUES($1,'active')`, person)
	session := func() error {
		_, err := app.Exec(ctx, `INSERT INTO sessions(user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
			VALUES($1,'general',sha256(gen_random_uuid()::text::bytea),sha256(gen_random_uuid()::text::bytea),now(),now()+interval '1 hour',now()+interval '2 hours')`, person)
		return err
	}
	assertCustomRoleCheck(t, session(), "sessions_user_role_check")
	exec(`INSERT INTO access_assignments(id,user_id,role,limited) VALUES($1,$2,'operator',true)`, assignment, person)
	if err := session(); err != nil {
		t.Fatal(err)
	}
	requireAccessResult(t, app, `SELECT NOT EXISTS(SELECT FROM access_rows($1,ARRAY[$2::uuid],false,NULL))`, person, assignment)
	for _, role := range []string{"owner", "admin"} {
		_, err := app.Exec(ctx, `UPDATE access_assignments SET role=$1 WHERE id=$2`, role, assignment)
		wantCode(t, "limited "+role, err, "23514")
	}
	exec(`UPDATE access_assignments SET limited=false WHERE id=$1`, assignment)
	requireAccessResult(t, app, `SELECT NOT access_restricted($1,ARRAY[$2::uuid],false,NULL)
		AND access_restricted($1,ARRAY[$1::uuid],false,NULL) AND access_restricted($1,'{}',false,NULL)
		AND access_restricted(NULL,NULL,false,NULL) AND access_restricted(NULL,NULL,NULL,NULL)
		AND access_restricted($1,NULL,true,NULL) AND NOT access_restricted(NULL,NULL,true,NULL)
		AND NOT EXISTS(SELECT FROM access_rows($1,ARRAY[$2::uuid],false,'{}'))`, person, assignment)
	testdb.EnsureIdentity(ctx, t, app, person)
	_, err := app.Exec(ctx, `INSERT INTO scim_group_role_mappings(connection_id,external_group_id,role,configured_by_user_id,created_at,updated_at,limited)
		SELECT id,'admin','admin',$1,now(),now(),true FROM oidc_connections`, person)
	wantCode(t, "limited Admin mapping", err, "23514")
}

func TestAccessAssignmentUpgradeWithoutLimits(t *testing.T) {
	ctx := t.Context()
	h := startEmptyParallel(t)
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "323")
	fingerprinttest.Apply(ctx, t, h, before)
	actor, item := seedCuratedPolicyItem(t, h)
	app := h.ApplicationPool()
	mustExec(ctx, t, app, `UPDATE mdm_package_catalogue_items SET curated_title_id='example',curated_policy_change_id=gen_random_uuid() WHERE id=$1`, item)
	fingerprinttest.Apply(ctx, t, h, auditSchemaAfter(t, current, index))
	requireAccessResult(t, app, `SELECT EXISTS(SELECT FROM access_assignments WHERE user_id=$1 AND role='owner' AND NOT limited)
		AND EXISTS(SELECT FROM mdm_package_catalogue_items WHERE id=$2 AND curated_authorised_by_user_id IS NULL)`, actor, item)
	mustExec(ctx, t, app, `UPDATE mdm_package_catalogue_items SET curated_authorised_by_user_id=$1 WHERE id=$2`, actor, item)
	const stage = `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
		SELECT 'mdm.package-catalogue.scheduled-stage',$1,id,now(),jsonb_build_object('schemaVersion',1,'itemId',id,
		'curatedTitleId',curated_title_id,'policyChangeId',curated_policy_change_id,'previousRevisionId',gen_random_uuid()) || $3::jsonb
		FROM mdm_package_catalogue_items WHERE id=$2`
	failure := `{"reason":"source-unavailable"}`
	mustExec(ctx, t, app, stage, actor, item, failure)
	mustExec(ctx, t, app, stage, actor, item, `{"revisionId":"`+uuid.NewString()+`","packageSha256":"`+strings.Repeat("0", 64)+`"}`)
	for _, data := range []string{`{}`, `{"reason":"unknown"}`, `{"reason":"unsupported","sessionId":"` + uuid.NewString() + `"}`, `{"reason":"unsupported","agentUseId":"` + uuid.NewString() + `"}`} {
		_, err := app.Exec(ctx, stage, actor, item, data)
		assertCustomRoleCheck(t, err, "audit_events_scheduled_stage_check")
	}
	_, err := app.Exec(ctx, stage, nil, item, failure)
	assertCustomRoleCheck(t, err, "audit_events_scheduled_stage_check")
}

func TestAccessAssignmentsMigration(t *testing.T) {
	ctx := t.Context()
	h := startEmptyParallel(t)
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "323")
	target := auditSchemaAfter(t, current, index)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	requireAccessResult(t, h.ApplicationPool(), `SELECT NOT EXISTS (SELECT FROM access_release_gains)
		AND NOT EXISTS (SELECT FROM access_assignments) AND to_regclass('access_plan') IS NULL`)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, before)
	app := h.ApplicationPool()
	exec := func(q string, args ...any) { t.Helper(); mustExec(ctx, t, app, q, args...) }
	owner, item := seedCuratedPolicyItem(t, h)
	change := uuid.New()
	exec(`UPDATE mdm_package_catalogue_items SET curated_title_id='example',curated_policy_change_id=$2 WHERE id=$1`, item, change)
	exec(`INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
		VALUES('mdm.package-catalogue.curated-policy-changed',$1,$2,now(),jsonb_build_object('schemaVersion',1,
		'itemId',$2::uuid,'curatedTitleId','example','policyChangeId',$3::uuid,'policy','follow-latest','sessionId',gen_random_uuid()))`, owner, item, change)
	custom, local, empty, removed, roleless := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
		VALUES($1,'Field team',1,$2,now(),$2,now())`, custom, owner)
	exec(`INSERT INTO users(id,role,custom_role_id,role_source) VALUES
		($1,'custom',$2,'local'),($3,'auditor',NULL,NULL),($4,'admin',NULL,'scim'),($5,NULL,NULL,'scim')`, local, custom, empty, removed, roleless)
	exec(`UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, local)
	identity := testdb.EnsureIdentity(ctx, t, app, local)
	event := uuid.New()
	exec(`INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data)
		SELECT $1,'user.role-assigned',$2,user_id,now(),jsonb_build_object('source','explicit','connectionId',connection_id,
		'identityId',id,'customRoleId',$4::uuid) FROM oidc_identities WHERE id=$3`, event, owner, identity, custom)
	exec(`UPDATE users SET current_role_event_id=$2 WHERE id=$1`, local, event)
	limited, fleet, admin := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO users(id,role,role_source) VALUES($1,'operator','scim'),($2,'operator','scim'),($3,'admin','scim')`, limited, fleet, admin)
	for _, person := range []uuid.UUID{limited, fleet, admin} {
		id := testdb.EnsureIdentity(ctx, t, app, person)
		exec(`INSERT INTO scim_identities(id,connection_id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at)
			SELECT gen_random_uuid(),connection_id,subject,subject,user_id,id,issuer,subject,true,now(),now() FROM oidc_identities WHERE id=$1`, id)
	}
	exec(`INSERT INTO scim_groups(connection_id,external_group_id,display_name,created_at,updated_at)
		SELECT id,g,g,now(),now() FROM oidc_connections CROSS JOIN unnest(ARRAY['lab','office','all','read','admin']) g`)
	exec(`INSERT INTO scim_group_role_mappings(connection_id,external_group_id,role,configured_by_user_id,created_at,updated_at)
		SELECT connection_id,external_group_id,CASE external_group_id WHEN 'admin' THEN 'admin' WHEN 'read' THEN 'auditor' ELSE 'operator' END,$1,now(),now() FROM scim_groups`, owner)
	exec(`INSERT INTO scim_group_memberships(connection_id,external_group_id,scim_identity_id,created_at)
		SELECT s.connection_id,g.external_group_id,s.id,now() FROM scim_identities s JOIN scim_groups g USING(connection_id)
		WHERE g.external_group_id IN ('lab','read') OR (s.user_id=$1 AND g.external_group_id='office')
		 OR (s.user_id=$2 AND g.external_group_id='all') OR (s.user_id=$3 AND g.external_group_id='admin')`, limited, fleet, admin)
	lab, office := uuid.New(), uuid.New()
	for name, id := range map[string]uuid.UUID{"lab": lab, "office": office} {
		exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
			VALUES($1,$2,1,$3,now(),now()) RETURNING id,name)
			INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
			SELECT id,1,name,sha256('members'),$3,now() FROM g`, id, name, owner)
	}
	f := fingerprinttest.SeedCustodyAndBindings(ctx, t, h)
	exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, lab, f.EndpointID)
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, office, f.UserEnrolmentID)
	exec(`INSERT INTO user_device_group_scopes(user_id,set_by_user_id,set_at)
		VALUES($1,$2,now()),($3,$2,now()),($4,$2,now()),($5,$2,now()),($6,$2,now()),($2,$1,now())`, limited, owner, local, removed, empty, roleless)
	exec(`INSERT INTO user_device_group_scope_groups(user_id,group_id) VALUES($1,$2),($1,$3),($4,$2),($5,$3)`, limited, lab, office, removed, local)
	coverage := func() {
		t.Helper()
		requireAccessResult(t, app, `SELECT access_endpoint($1,ARRAY[$1::uuid],false,NULL,$2)
			AND access_enrolment($1,ARRAY[$1::uuid],false,NULL,$3) AND access_enrolment($1,ARRAY[$1::uuid],false,NULL,$4)
			AND access_group($1,ARRAY[$1::uuid],false,NULL,$5,1) AND access_group($1,ARRAY[$1::uuid],false,NULL,$6,NULL)
			AND access_restricted($1,ARRAY[$1::uuid],false,NULL) AND NOT access_endpoint($1,ARRAY[$1::uuid],false,NULL,$7)
			AND NOT access_endpoint($1,ARRAY[$1::uuid],false,ARRAY[$6::uuid],$2)`, limited, f.EndpointID, f.DeviceEnrolmentID, f.UserEnrolmentID, lab, office, uuid.New())
		for _, person := range []uuid.UUID{empty, local, roleless} {
			requireAccessResult(t, app, `SELECT NOT EXISTS(SELECT FROM access_rows($1,ARRAY[$1::uuid],false,NULL))`, person)
		}
		for _, person := range []uuid.UUID{fleet, owner, admin} {
			requireAccessResult(t, app, `SELECT NOT access_restricted($1,ARRAY[$1::uuid],false,NULL)`, person)
		}
	}
	coverage()
	refuse := func(reason string) {
		t.Helper()
		err := appschema.Apply(ctx, h.MigrationPool(), target)
		if err == nil || !strings.Contains(err.Error(), "People and roles > Upgrade access") {
			t.Fatalf("%s: expected actionable refusal, got %v", reason, err)
		}
		assertMigrationState(ctx, t, h, before, index)
		requireAccessResult(t, app, `SELECT to_regclass('access_assignments') IS NULL AND EXISTS(SELECT FROM access_before WHERE user_id=$1 AND role='operator' AND limited AND cardinality(groups)=2)`, limited)
	}
	refuse("missing plan and limited Admin")
	exec(`INSERT INTO access_plan(snapshot,confirmed_by,confirmed_at) VALUES('{}',$1,clock_timestamp())`, owner)
	exec(`INSERT INTO access_plan_mappings(connection_id,external_group_id,limited) SELECT connection_id,external_group_id,true FROM scim_groups WHERE external_group_id IN ('lab','office')`)
	exec(`INSERT INTO access_plan_groups SELECT p.connection_id,p.external_group_id,d.id FROM access_plan_mappings p JOIN device_groups d ON d.name=p.external_group_id`)
	confirm := func() {
		t.Helper()
		exec(`UPDATE access_plan SET snapshot=(SELECT snapshot FROM access_snapshot),confirmed_at=clock_timestamp()`)
	}
	confirm()
	refuse("limited Admin")
	exec(`UPDATE users SET state='disabled',disabled_at=clock_timestamp(),removed_at=clock_timestamp() WHERE id=$1`, removed)
	refuse("removed after confirmation")
	exec(`DELETE FROM access_plan`)
	refuse("missing plan")
	exec(`INSERT INTO access_plan(snapshot,confirmed_by,confirmed_at) VALUES('{}',$1,clock_timestamp())`, owner)
	confirm()
	refuse("no choices for limited directory member")
	exec(`INSERT INTO access_plan_mappings(connection_id,external_group_id,limited) SELECT connection_id,external_group_id,true FROM scim_groups WHERE external_group_id IN ('lab','office')`)
	exec(`INSERT INTO access_plan_groups SELECT p.connection_id,p.external_group_id,d.id FROM access_plan_mappings p JOIN device_groups d ON d.name=p.external_group_id`)
	confirm()
	exec(`DELETE FROM scim_group_memberships WHERE external_group_id='all'`)
	refuse("stale membership")
	confirm()
	refuse("currently unrestricted operator would be narrowed")
	exec(`INSERT INTO scim_group_memberships(connection_id,external_group_id,scim_identity_id,created_at) SELECT connection_id,'all',id,now() FROM scim_identities WHERE user_id=$1`, fleet)
	confirm()
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("upgraded assignment catalogue differs from fresh install")
	}
	coverage()
	requireAccessResult(t, app, `SELECT NOT EXISTS(SELECT FROM access_release_gains) AND NOT EXISTS(SELECT FROM access_assignments WHERE user_id IN ($1,$2))
		AND NOT EXISTS(SELECT FROM access_assignments WHERE id<>user_id) AND NOT EXISTS(SELECT FROM access_assignments GROUP BY user_id HAVING count(*)>1)
		AND EXISTS(SELECT FROM access_assignments WHERE user_id=$3 AND role='auditor' AND role_source IS NULL AND limited)
		AND EXISTS(SELECT FROM access_assignments WHERE user_id=$4 AND role='admin' AND role_source='scim' AND NOT limited)
		AND EXISTS(SELECT FROM access_assignments WHERE user_id=$5 AND role='operator' AND role_source='scim' AND NOT limited)`, removed, roleless, empty, admin, fleet)
	requireAccessResult(t, h.MigrationPool(), `SELECT EXISTS(SELECT FROM access_removed_history h JOIN users u ON u.id=h.user_id WHERE user_id=$1 AND u.removed_at IS NOT NULL AND role='admin' AND limited AND groups=ARRAY[$2::uuid] AND set_by_user_id=$3)`, removed, lab, owner)
	requireAccessResult(t, app, `SELECT EXISTS(SELECT FROM access_assignments a JOIN access_assignment_groups g ON g.assignment_id=a.id
		WHERE user_id=$1 AND role='custom' AND custom_role_id=$2 AND role_source='local' AND current_role_event_id=$3 AND limited AND set_by_user_id=$4 AND group_id=$5)`, local, custom, event, owner, office)
	requireAccessResult(t, app, `SELECT curated_authorised_by_user_id=$2 FROM mdm_package_catalogue_items WHERE id=$1`, item, owner)
	_, err := app.Exec(ctx, `UPDATE access_assignments SET role='operator',custom_role_id=NULL WHERE user_id=$1`, local)
	wantCode(t, "mismatched current assignment evidence", err, "23514")
	exec(`UPDATE users SET state='active',disabled_at=NULL WHERE id=$1`, local)
	exec(`INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('oidc.role-first-used',$1,$1,clock_timestamp(),jsonb_build_object('assignmentEventId',$2::uuid,'identityId',$3::uuid))`, local, event, identity)
	exec(`DELETE FROM audit_events WHERE id=$1`, event)
	requireAccessResult(t, app, `SELECT current_role_event_id IS NULL AND custom_role_id=$2 AND limited FROM access_assignments WHERE user_id=$1`, local, custom)
}
