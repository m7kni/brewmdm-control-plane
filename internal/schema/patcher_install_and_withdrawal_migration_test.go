package schema_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// Migration 291 lets the patcher rollout record that its profile must leave a
// Mac, and admits the patcher only for a Mac that holds the ignore-all
// preferences and the reviewed files (#1707). The rollout's own tests in
// internal/mdm/pkgcatalogue exercise the delivery guard with a whole Mac.
func TestPatcherInstallAndWithdrawalMigration291(t *testing.T) {
	const predecessor = "2d25608b2c263b2140b396ac38a275e725c38b93c6a41d0805d98dcebc95acc5"
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "291" })
	if index < 1 || current.Steps[index-1].ID != "290" || current.Steps[index].FromDigest != predecessor {
		t.Fatal("missing patcher install and withdrawal transition from 290 to 291")
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	admin, app := h.AdminPool(), h.ApplicationPool()

	actor, session, enrolment, profile, assignment := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	mustExec(ctx, t, admin, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	mustExec(ctx, t, admin, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,authentication_generation) VALUES('fixture-mac','macos','Mac','macOS',gen_random_uuid())`)
	mustExec(ctx, t, admin, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,'fixture-mac','fixture-mac','device')`, enrolment)
	mustExec(ctx, t, admin, `INSERT INTO third_party_patcher_profile_revisions(revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,saved_at) VALUES(1,'4.0','{}',$1,$2,now())`, actor, session)
	mustExec(ctx, t, admin, `INSERT INTO third_party_patcher_profile_publications(publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_at)
 VALUES(1,1,'4.0','x',$1,$2,now())`, actor, session)
	mustExec(ctx, t, app, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source)
 VALUES($1,'com.brewmdm.third-party-patcher.fixture',gen_random_uuid(),'x',sha256('x'),ARRAY['fixture'],'patcher_publication')`, profile)
	mustExec(ctx, t, app, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,owner)
 VALUES($1,$2,'com.brewmdm.third-party-patcher.fixture',$3,true,'imperative','imperative_capability_unavailable',sha256('x'),1,'effective','patcher')`, assignment, enrolment, profile)
	receipt := func(authority string, wanted *uuid.UUID, present bool, publication *int, person *uuid.UUID) error {
		_, err := app.Exec(ctx, `INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,authority,desired_profile_id,desired_present,authorised_profile_set_digest,patcher_publication,actor_user_id)
 VALUES(gen_random_uuid(),sha256(uuid_send(gen_random_uuid())),sha256('x'),$1,1,$2,$3,$4,sha256('x'),$5,$6)`, assignment, authority, wanted, present, publication, person)
		return err
	}
	created := func(described string) error {
		item := uuid.New()
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
 VALUES('mdm.package-catalogue.item-created',$1,$2,clock_timestamp(),jsonb_build_object('schemaVersion',1,'itemId',$2::uuid::text,'sessionId',$3::uuid::text,'installerIdentifier','com.example.definitions.pkg','publisherTeamId','EXAMPLE001')||$4::jsonb)`, actor, item, session, described)
		return err
	}
	const rule, auditRule = "mdm_profile_intent_receipts_layer_actor_check", "audit_events_mdm_package_catalogue_check"
	requireReaderSetError(t, "definitions item audit before the migration", created(`{"deliveryRoute":"definitions"}`), "23514", auditRule, "")
	publication := 1
	wantCode(t, "install receipt before the migration", receipt("patcher_rollout", &profile, true, &publication, nil), "")
	requireReaderSetError(t, "removal receipt before the migration", receipt("patcher_rollout", nil, false, &publication, nil), "23514", rule, "")

	mustExec(ctx, t, admin, `INSERT INTO third_party_patcher_enrolment_states(enrolment_id,authentication_generation,custody,decision_state,observed_installation,evaluated_at,updated_at)
 SELECT $1,authentication_generation,'managed','held','managed',now(),now() FROM mdm_devices`, enrolment)

	before := curatedAuditPredicates(t, h)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	const added = "'mdm.app-session.ended'::text, "
	for name, after := range curatedAuditPredicates(t, h) {
		if strings.Count(after, added) != 1 || strings.Replace(after, added, "", 1) != before[name] {
			t.Errorf("%s did not preserve every predecessor audit clause", name)
		}
	}
	ended := fmt.Sprintf(`{"schemaVersion":1,"sessionId":%q,"reason":"unreceived"}`, uuid.New())
	for _, fact := range []struct {
		name           string
		actor, subject *uuid.UUID
		data           string
		refused        bool
	}{
		{"ended session", nil, &enrolment, ended, false},
		{"session ended by a person", &actor, &enrolment, ended, true},
		{"ended session of nobody", nil, nil, ended, true},
		{"session ended for another reason", nil, &enrolment, strings.Replace(ended, "unreceived", "refused", 1), true},
		{"ended session without its identifier", nil, &enrolment, `{"schemaVersion":1,"reason":"unreceived"}`, true},
		{"ended session with a digest", nil, &enrolment, strings.Replace(ended, "}", `,"tokenDigest":"aa"}`, 1), true},
	} {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.app-session.ended',$1,$2,clock_timestamp(),$3::jsonb)`, fact.actor, fact.subject, fact.data)
		if fact.refused {
			requireReaderSetError(t, fact.name, err, "23514", "audit_events_mdm_app_session_check", "")
		} else {
			wantCode(t, fact.name, err, "")
		}
	}

	wantCode(t, "install receipt", receipt("patcher_rollout", &profile, true, &publication, nil), "")
	wantCode(t, "removal receipt", receipt("patcher_rollout", nil, false, &publication, nil), "")
	for name, err := range map[string]error{
		"install receipt without a profile":    receipt("patcher_rollout", nil, true, &publication, nil),
		"removal receipt that names a profile": receipt("patcher_rollout", &profile, false, &publication, nil),
		"removal receipt that names a person":  receipt("patcher_rollout", nil, false, &publication, &actor),
		"a person's removal without a session": receipt("operations.create", nil, false, nil, &actor),
	} {
		requireReaderSetError(t, name, err, "23514", rule, "")
	}

	// The audit names a definitions package by its route: it has no app to name.
	wantCode(t, "definitions item audit", created(`{"deliveryRoute":"definitions"}`), "")
	wantCode(t, "app item audit", created(`{"targetBundleIdentifier":"com.example.tool"}`), "")
	for name, described := range map[string]string{
		"item audit without a target or a route": `{}`,
		"item audit with a target and a route":   `{"targetBundleIdentifier":"com.example.tool","deliveryRoute":"definitions"}`,
		"item audit with another route":          `{"deliveryRoute":"patcher"}`,
	} {
		requireReaderSetError(t, name, created(described), "23514", auditRule, "")
	}

	// No earlier release sent an installer, so no patcher is claimed yet.
	var claim string
	if err := app.QueryRow(ctx, `SELECT patcher_claim FROM third_party_patcher_enrolment_states WHERE enrolment_id=$1`, enrolment).Scan(&claim); err != nil || claim != "none" {
		t.Errorf("claim after the upgrade = %q, %v; want none", claim, err)
	}
	for value, code := range map[string]string{"awaiting": "", "ours": "", "none": "", "theirs": "23514"} {
		_, err := app.Exec(ctx, `UPDATE third_party_patcher_enrolment_states SET patcher_claim=$2 WHERE enrolment_id=$1`, enrolment, value)
		wantCode(t, "claim "+value, err, code)
	}

	// A Mac with nothing recorded is ready for nothing.
	for name, signature := range map[string]string{
		"patcher_ignore_all_applied": "(uuid,uuid,bigint,timestamptz)",
		"definition_files_confirmed": "(uuid,uuid,uuid,bigint,timestamptz)",
	} {
		var mine, everyone bool
		if err := app.QueryRow(ctx, `SELECT has_function_privilege($1,'EXECUTE'),has_function_privilege('public',$1,'EXECUTE')`, "public."+name+signature).Scan(&mine, &everyone); err != nil || !mine || everyone {
			t.Errorf("%s: application may call it %t, everyone may %t, %v", name, mine, everyone, err)
		}
	}
	var applied, confirmed bool
	if err := app.QueryRow(ctx, `SELECT public.patcher_ignore_all_applied($1,gen_random_uuid(),1,now()),public.definition_files_confirmed($1,gen_random_uuid(),gen_random_uuid(),1,now())`, enrolment).
		Scan(&applied, &confirmed); err != nil || applied || confirmed {
		t.Errorf("a Mac without evidence: preferences %t, files %t, %v", applied, confirmed, err)
	}
}
