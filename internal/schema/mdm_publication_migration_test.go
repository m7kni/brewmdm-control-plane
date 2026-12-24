package schema_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestMigration255ApprovalsPublicationsAndDispatches(t *testing.T) {
	const from = "2910d29b95ecbe25726f5e5f3a4f2b4b87a2b23709803351f26a172451b05d10"
	prior, target, _ := savedReceiptStep(t, "255", "254", from)
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	admin, app := h.AdminPool(), h.ApplicationPool()
	actor, session, token, use := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	enrolment, generation := uuid.New(), uuid.New()
	channel := "fixture-" + enrolment.String()
	mustExec(ctx, t, admin, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	mustExec(ctx, t, admin, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
        VALUES($1,'macos','Mac','macOS','26.0',$2)`, channel, generation)
	mustExec(ctx, t, admin, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,$2,$2,'device')`, enrolment, channel)
	mustExec(ctx, t, admin, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
        VALUES($1,'fixture',$2,$3,now(),now()+interval '1 hour')`, token, make([]byte, 32), actor)
	mustExec(ctx, t, admin, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,occurred_at,request_operation)
        VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],now(),'POST /api/v1/fixture')`, use, actor, token)
	mustExec(ctx, t, admin, `INSERT INTO third_party_patcher_profile_revisions(revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,saved_at)
        VALUES(1,'4.0','{}',$1,$2,now())`, actor, session)
	mustExec(ctx, t, admin, `INSERT INTO third_party_patcher_profile_publications(publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_at)
        VALUES(1,1,'4.0','x',$1,$2,now())`, actor, session)

	check := func(err error, name string) {
		t.Helper()
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != name {
			t.Fatalf("want CHECK %s, got %v", name, err)
		}
	}
	const plan = `INSERT INTO mdm_return_to_service_plans(id,enrolment_id,device_channel_id,approved_certificate_sha256,approved_by,approved_at,expires_at,approved_session_id)
        VALUES(gen_random_uuid(),$1,$2,sha256('x'),$3,now(),now()+interval '1 hour',NULL)`
	const profile = `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source)
        VALUES($1,'com.brewmdm.third-party-patcher.fixture',gen_random_uuid(),'x',sha256('x'),ARRAY['fixture'],$2)`
	const delivery = `INSERT INTO mdm_profile_deliveries(id,profile_id,enrolment_id,command_uuid,source)
        VALUES(gen_random_uuid(),$1,$2,'fixture','patcher_publication')`
	const assignment = `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,
        route_reason,route_input_digest,generation,transition_state,owner)
        VALUES($1,$2,$3,$4,true,'imperative','imperative_capability_unavailable',sha256('x'),1,'imperative_install_pending',$5)`
	const identifier = "com.brewmdm.third-party-patcher.fixture"
	old, published, direct, patcher := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	mustExec(ctx, t, app, profile, old, "raw_upload")
	mustExec(ctx, t, app, assignment, direct, enrolment, "fixture.direct", old, "direct")
	_, err := app.Exec(ctx, plan, enrolment, channel, actor)
	wantCode(t, "session required", err, "23502")
	_, err = app.Exec(ctx, profile, published, "patcher_publication")
	check(err, "mdm_profiles_source_check")
	_, err = app.Exec(ctx, delivery, old, enrolment)
	check(err, "mdm_profile_deliveries_source_check")
	_, err = app.Exec(ctx, assignment, patcher, enrolment, identifier, old, "patcher")
	check(err, "mdm_profile_assignments_owner_check")
	const legacyReceipt = `INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,
        authority,desired_profile_id,desired_present,authorised_profile_set_digest)
        VALUES(gen_random_uuid(),sha256('r'),sha256('x'),$1,1,$2,$3,true,sha256('x'))`
	_, err = app.Exec(ctx, legacyReceipt, direct, "patcher_rollout", old)
	check(err, "mdm_profile_intent_receipts_authority_check")
	_, err = app.Exec(ctx, legacyReceipt, direct, "operations.create", old)
	check(err, "mdm_profile_intent_receipts_layer_actor_check")
	_, err = app.Exec(ctx, "SELECT sent_at FROM mdm_declaration_dispatches")
	wantCode(t, "dispatch table absent", err, "42P01")
	mustExec(ctx, t, app, `INSERT INTO mdm_return_to_service_plans(id,enrolment_id,device_channel_id,approved_certificate_sha256,
		approved_by,approved_at,expires_at,approved_session_id,state,terminal_at)
		VALUES(gen_random_uuid(),$1,$2,sha256('x'),$3,now(),now()+interval '1 hour',$4,'revoked',now())`, enrolment, channel, actor, session)

	fingerprinttest.Apply(ctx, t, h, target)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("upgraded catalogue differs from fresh install")
	}
	if chainText(ctx, t, app, `SELECT approved_session_id::text FROM mdm_return_to_service_plans
		WHERE enrolment_id=$1 AND approved_agent_use_id IS NULL`, enrolment) != session.String() {
		t.Fatal("lost browser approval")
	}
	_, err = app.Exec(ctx, plan, enrolment, channel, actor)
	check(err, "mdm_return_to_service_plans_one_approval")
	const approval = `INSERT INTO mdm_return_to_service_plans(id,enrolment_id,device_channel_id,approved_certificate_sha256,approved_by,approved_at,expires_at,approved_session_id,approved_agent_use_id)
        VALUES(gen_random_uuid(),$1,$2,sha256('x'),$3,now(),now()+interval '1 hour',$4,$5)`
	_, err = app.Exec(ctx, approval, enrolment, channel, actor, session, use)
	check(err, "mdm_return_to_service_plans_one_approval")
	_, err = app.Exec(ctx, approval, enrolment, channel, actor, nil, uuid.New())
	wantCode(t, "unknown agent use", err, "23503")
	mustExec(ctx, t, app, approval, enrolment, channel, actor, nil, use)
	mustExec(ctx, t, app, profile, published, "patcher_publication")
	mustExec(ctx, t, app, delivery, published, enrolment)
	_, err = app.Exec(ctx, assignment, patcher, enrolment, "fixture.other", published, "patcher")
	check(err, "mdm_profile_assignments_owner_check")
	mustExec(ctx, t, app, assignment, patcher, enrolment, identifier, published, "patcher")
	_, err = app.Exec(ctx, legacyReceipt, patcher, "patcher_rollout", published)
	check(err, "mdm_profile_intent_receipts_authority_check")
	const receipt = `INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,authority,
        desired_profile_id,desired_present,authorised_profile_set_digest,patcher_publication,actor_user_id)
        VALUES(gen_random_uuid(),sha256('r'),sha256('x'),$1,1,'patcher_rollout',$2,true,sha256('x'),$3,$4)`
	_, err = app.Exec(ctx, receipt, patcher, published, 1, actor)
	check(err, "mdm_profile_intent_receipts_layer_actor_check")
	_, err = app.Exec(ctx, receipt, patcher, published, 2, nil)
	wantCode(t, "unknown publication", err, "23503")
	mustExec(ctx, t, app, receipt, patcher, published, 1, nil)

	declaration, revision, assignmentID := uuid.New(), uuid.New(), uuid.New()
	mustExec(ctx, t, admin, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','fixture','fixture')`, declaration)
	mustExec(ctx, t, admin, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{}')`, revision, declaration)
	mustExec(ctx, t, admin, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, assignmentID, declaration, enrolment)
	const dispatch = `INSERT INTO mdm_declaration_dispatches(assignment_id,revision_id,authentication_generation) VALUES($1,$2,$3)`
	mustExec(ctx, t, app, dispatch, assignmentID, revision, generation)
	_, err = app.Exec(ctx, dispatch, assignmentID, revision, generation)
	wantCode(t, "duplicate dispatch", err, "23505")
	mustExec(ctx, t, app, dispatch, assignmentID, revision, uuid.New())
	mustExec(ctx, t, app, `UPDATE mdm_declaration_dispatches SET sent_at=clock_timestamp() WHERE assignment_id=$1`, assignmentID)
	_, err = app.Exec(ctx, `UPDATE mdm_declaration_dispatches SET revision_id=revision_id`)
	wantCode(t, "immutable revision", err, "42501")

	// Isolate the revision reference from the existing assignment guard:
	// the schema allows this assignment to name another declaration's revision.
	protected, eligible, protectedRevision := uuid.New(), uuid.New(), uuid.New()
	mustExec(ctx, t, admin, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,created_at) VALUES
		($1,'configuration','com.apple.configuration.softwareupdate.enforcement.specific','com.brewmdm.update-latest.server.protected','2001-01-01T00:00:00Z'),
		($2,'configuration','com.apple.configuration.softwareupdate.enforcement.specific','com.brewmdm.update-latest.server.eligible','2001-01-02T00:00:00Z')`, protected, eligible)
	mustExec(ctx, t, admin, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{}')`, protectedRevision, protected)
	mustExec(ctx, t, app, dispatch, assignmentID, protectedRevision, generation)

	// A dispatch-protected declaration must not consume the only candidate slot.
	const retireOne = `SELECT retire_mdm_update_latest_declarations('server',1)`
	var retired int
	if err = app.QueryRow(ctx, retireOne).Scan(&retired); err != nil || retired != 1 {
		t.Fatalf("retirement = %d (%v), want 1 without spending the page on a dispatched revision", retired, err)
	}
	if got := chainText(ctx, t, app, `SELECT EXISTS(SELECT 1 FROM mdm_declarations WHERE id=$1)::text`, eligible); got != "false" {
		t.Fatal("unreferenced declaration was not retired")
	}

	// Only the dispatch-protected declaration is left in scope. Preflight
	// must stop before the retirement takes a write lock.
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = tx.QueryRow(ctx, retireOne).Scan(&retired); err != nil || retired != 0 {
		t.Fatalf("dispatch-only retirement = %d (%v), want 0", retired, err)
	}
	var writeLocked bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid()
		AND relation='public.mdm_declarations'::regclass AND mode='RowExclusiveLock' AND granted)`).Scan(&writeLocked); err != nil || writeLocked {
		t.Fatalf("dispatch-only preflight acquired a write lock = %t (%v), want false", writeLocked, err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	mustExec(ctx, t, admin, `DELETE FROM mdm_declaration_assignments WHERE id=$1`, assignmentID)
	if chainText(ctx, t, app, `SELECT count(*)::text FROM mdm_declaration_dispatches`) != "0" {
		t.Fatal("dispatch outlived assignment")
	}
	if err = app.QueryRow(ctx, retireOne).Scan(&retired); err != nil || retired != 1 {
		t.Fatalf("retirement after dispatch removal = %d (%v), want 1", retired, err)
	}
}
