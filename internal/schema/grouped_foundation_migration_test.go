package schema_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const groupedFoundationPredecessor = "f024d97cc9c58c8c3ba807e7f23b0606722a73e245c4819e7bafa15e0d8a0125"

// Migration 286 carries storage for several features. Each constraint accepts
// the row its feature will write and refuses the wrong one, and a device group
// whose layer assignments are all retracted can be deleted (#4444).
func TestGroupedFoundationMigration286(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "286" })
	if index < 1 || current.Steps[index-1].ID != "285" || current.Steps[index].FromDigest != groupedFoundationPredecessor {
		t.Fatal("missing grouped foundation transition from 285 to 286")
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
	migration, app := h.MigrationPool(), h.ApplicationPool()
	exec := func(sql string, args ...any) error {
		_, err := app.Exec(ctx, sql, args...)
		return err
	}
	count := func(sql string, args ...any) int {
		t.Helper()
		var got int
		if err := app.QueryRow(ctx, sql, args...).Scan(&got); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return got
	}

	actor, session := uuid.New(), uuid.New()
	mustExec(ctx, t, migration, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	mustExec(ctx, t, migration, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
 VALUES($1,$2,'general',sha256('fixture token'),sha256('fixture csrf'),now(),now(),'infinity','infinity')`, session, actor)
	group := func(name string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		mustExec(ctx, t, migration, `WITH seeded AS (
 INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,now(),now()) RETURNING id,name
 ) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,name,sha256('fixture members'),$3,now() FROM seeded`, id, name, actor)
		return id
	}
	const revise = `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,absent_keys,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
 VALUES($1,$2,$3,CASE WHEN $3='claim' THEN ARRAY['opaque/profile/com.example.fixture'] ELSE '{}'::text[] END,$4,$5,sha256(uuid_send(gen_random_uuid())),sha256('fixture'),now())`
	assign := func(selector string, groupID *uuid.UUID, states ...string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		err := pgx.BeginFunc(ctx, app, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at)
 VALUES($1,'profile',$2,$3,'Fixture claim',$4,$5,now())`, id, selector, groupID, len(states), actor); err != nil {
				return err
			}
			for i, state := range states {
				if _, err := tx.Exec(ctx, revise, id, i+1, state, actor, session); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("seed %s assignment: %v", selector, err)
		}
		return id
	}
	const exclude = `INSERT INTO mdm_standing_profile_exclusions(assignment_id,group_id) VALUES($1,$2)`
	retired, live, excluded := group("Retired"), group("Live"), group("Excluded")
	retracted := assign("group", &retired, "claim", "retracted")
	claimed := assign("group", &live, "claim")
	pastStanding := assign("all-devices", nil, "claim", "retracted")
	standing := assign("all-devices", nil, "claim")
	mustExec(ctx, t, app, exclude, pastStanding, retired)
	mustExec(ctx, t, app, exclude, standing, excluded)
	mustExec(ctx, t, app, `INSERT INTO mdm_layer_group_priorities(group_id,priority,priority_revision,assigned_by_user_id,assigned_at) VALUES($1,10,1,$2,now())`, retired, actor)
	mustExec(ctx, t, app, `INSERT INTO mdm_layer_group_priority_revisions(group_id,priority_revision,priority,actor_user_id,actor_session_id,idempotency_digest,assigned_at)
 VALUES($1,1,10,$2,$3,sha256('priority'),now())`, retired, actor, session)
	const deleteGroup = `SELECT fleet_config_delete_resource('group',$1)`
	wantCode(t, "delete the retired group before the migration", exec(deleteGroup, retired), "23503")
	// A newer policy revision replaced the one these scripts were issued under.
	reader := newPersistedReaderSetFixture(t, h)
	script, expired := uuid.New(), uuid.New()
	issueScripts(t, reader, actor, script, expired)
	mustExec(ctx, t, app, `UPDATE policy_device_heads SET highest_effective_revision=2 WHERE device_id=$1`, reader.deviceID)
	attempt := func(device, script uuid.UUID, revision int) error {
		return exec(`INSERT INTO managed_script_attempts(device_id,effective_revision,script_id,script_revision,purpose,run_id,started_at,result_digest,result_body)
 VALUES($1,$2,$3,1,'library',gen_random_uuid(),date_trunc('second',now()),sha256('result'::bytea),'result')`, device, revision, script)
	}
	wantCode(t, "superseded result before the migration", attempt(reader.deviceID, script, 1), "23514")
	mustExec(ctx, t, app, `INSERT INTO apple_business_sync_state(pass_generation) VALUES(1)`)
	before := curatedAuditPredicates(t, h)

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	for name, after := range curatedAuditPredicates(t, h) {
		lines := strings.Split(after, "\n")
		kept := slices.DeleteFunc(slices.Clone(lines), func(line string) bool {
			return strings.Contains(line, "'mdm.migration-wave.created'::text") && strings.Contains(line, "'mdm.agent-rollout.delivery-settled'::text")
		})
		if len(lines)-len(kept) != 1 || strings.Join(kept, "\n") != before[name] {
			t.Errorf("%s did not preserve every predecessor audit clause", name)
		}
	}

	t.Run("group deletion", func(t *testing.T) {
		requireReaderSetError(t, "delete a group with a live assignment", exec(deleteGroup, live), "23503", "mdm_layer_assignments_live_group_id_fkey", "")
		requireReaderSetError(t, "delete a group a live assignment excludes", exec(deleteGroup, excluded), "23503", "mdm_standing_profile_exclusions_live_group_id_fkey", "")
		wantCode(t, "delete the retired group", exec(deleteGroup, retired), "")
		if got := count(`SELECT count(*) FROM mdm_layer_group_priorities WHERE group_id=$1`, retired); got != 0 {
			t.Errorf("the deleted group kept %d live priorities", got)
		}
		if got := count(`SELECT (SELECT count(*) FROM mdm_layer_group_priority_revisions WHERE group_id=$1)
 +(SELECT count(*) FROM mdm_layer_assignments WHERE id=$2 AND group_id=$1 AND live_group_id IS NULL)
 +(SELECT count(*) FROM mdm_layer_assignment_revisions WHERE assignment_id=$2)
 +(SELECT count(*) FROM mdm_standing_profile_exclusions WHERE assignment_id=$3 AND group_id=$1 AND live_group_id IS NULL)`, retired, retracted, pastStanding); got != 5 {
			t.Errorf("retained history rows = %d, want 5", got)
		}
		requireReaderSetError(t, "claim again after the group is gone", exec(revise, retracted, 3, "claim", actor, session), "23503", "mdm_layer_assignments_live_group_id_fkey", "")
		requireReaderSetError(t, "claim a standing assignment that excludes a deleted group", exec(revise, pastStanding, 3, "claim", actor, session), "23503", "mdm_layer_assignments_live_group_id_fkey", "")
		wantCode(t, "application detaches a live assignment", exec(`UPDATE mdm_layer_assignments SET live_group_id=NULL WHERE id=$1`, claimed), "42501")
		wantCode(t, "exclude an unknown group", exec(exclude, standing, uuid.New()), "23503")
		// Retracting the last claims frees both groups.
		for _, id := range []uuid.UUID{claimed, standing} {
			wantCode(t, "retract", exec(revise, id, 2, "retracted", actor, session), "")
			wantCode(t, "advance", exec(`UPDATE mdm_layer_assignments SET current_revision=2 WHERE id=$1`, id), "")
		}
		wantCode(t, "delete the group after its retraction", exec(deleteGroup, live), "")
		wantCode(t, "delete the excluded group after the retraction", exec(deleteGroup, excluded), "")
	})

	t.Run("migration waves", func(t *testing.T) {
		wave, other := uuid.New(), uuid.New()
		const insertWave = `INSERT INTO mdm_migration_waves(id,name,created_by_user_id,created_at,updated_at) VALUES($1,$2,$3,now(),now())`
		const insertDevice = `INSERT INTO mdm_migration_wave_devices(wave_id,serial_number,added_by_user_id,added_at) VALUES($1,$2,$3,now())`
		wantCode(t, "create a wave", exec(insertWave, wave, "First wave", actor), "")
		wantCode(t, "same name in another case", exec(insertWave, other, "FIRST WAVE", actor), "23505")
		wantCode(t, "padded name", exec(insertWave, other, " Second wave", actor), "23514")
		wantCode(t, "second wave", exec(insertWave, other, "Second wave", actor), "")
		wantCode(t, "add a device", exec(insertDevice, wave, "FIXTURE0001", actor), "")
		wantCode(t, "lower-case serial", exec(insertDevice, wave, "fixture0002", actor), "23514")
		wantCode(t, "device of an unknown wave", exec(insertDevice, uuid.New(), "FIXTURE0002", actor), "23503")
		requireReaderSetError(t, "device in two open waves", exec(insertDevice, other, "FIXTURE0001", actor), "23505", "mdm_migration_wave_devices_open_serial_idx", "")
		wantCode(t, "close without an actor", exec(`UPDATE mdm_migration_waves SET closed_at=now() WHERE id=$1`, wave), "23514")
		wantCode(t, "close", exec(`UPDATE mdm_migration_waves SET closed_at=now(),closed_by_user_id=$2 WHERE id=$1`, wave, actor), "")
		wantCode(t, "release its devices", exec(`UPDATE mdm_migration_wave_devices SET in_open_wave=false WHERE wave_id=$1`, wave), "")
		wantCode(t, "device joins the next wave", exec(insertDevice, other, "FIXTURE0001", actor), "")
		wantCode(t, "application deletes a wave", exec(`DELETE FROM mdm_migration_waves WHERE id=$1`, wave), "42501")
		wantCode(t, "remove a device", exec(`DELETE FROM mdm_migration_wave_devices WHERE wave_id=$1`, other), "")
		if got := count(`SELECT count(*) FROM mdm_cohort_source_movements WHERE source_name='mdm_migration_wave_devices'`); got != 4 {
			t.Errorf("wave device movements = %d, want 4", got)
		}
		_, err := migration.Exec(ctx, `TRUNCATE mdm_migration_wave_devices`)
		wantCode(t, "truncate a cohort source", err, "P0001")
		activity := uuid.New()
		wantCode(t, "Apple Business activity", exec(`INSERT INTO apple_business_activities(id,activity_type,mdm_server_id,device_count,requested_by_user_id,requested_at,outcome) VALUES($1,'ASSIGN_DEVICES','server-1',1,$2,clock_timestamp(),'pending')`, activity, actor), "")
		const link = `INSERT INTO mdm_migration_wave_activities(activity_id,wave_id) VALUES($1,$2)`
		wantCode(t, "unknown activity", exec(link, uuid.New(), other), "23503")
		wantCode(t, "link an activity", exec(link, activity, other), "")
		wantCode(t, "link it to a second wave", exec(link, activity, wave), "23505")
	})

	t.Run("agent rollout deliveries", func(t *testing.T) {
		const channel = "rollout-fixture"
		enrolment, endpoint, place := uuid.New(), uuid.New(), group("Placement")
		mustExec(ctx, t, migration, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES($1,'macos','Mac',gen_random_uuid())`, channel)
		mustExec(ctx, t, migration, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','00',1)`, enrolment, channel)
		mustExec(ctx, t, migration, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'Fixture Mac','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, endpoint, actor)
		generation := uuid.New()
		deliver := func(id uuid.UUID, attempt int, state string) error {
			return exec(`INSERT INTO mdm_agent_rollout_deliveries(id,enrolment_id,authentication_generation,source_group_id,policy_revision,target_group_id,attempt,install_command_id,state,created_at)
 VALUES($1,$2,$3,gen_random_uuid(),1,$4,$5,gen_random_uuid(),$6,now())`, id, enrolment, generation, place, attempt, state)
		}
		first, second := uuid.New(), uuid.New()
		wantCode(t, "closed without a reason", deliver(uuid.New(), 1, "closed"), "23514")
		wantCode(t, "queue a delivery", deliver(first, 1, "queued"), "")
		requireReaderSetError(t, "second live delivery", deliver(second, 2, "queued"), "23505", "mdm_agent_rollout_deliveries_live_idx", "")
		wantCode(t, "enrolled before delivery", exec(`UPDATE mdm_agent_rollout_deliveries SET state='enrolled',settled_at=now() WHERE id=$1`, first), "23514")
		wantCode(t, "unknown reason", exec(`UPDATE mdm_agent_rollout_deliveries SET state='closed',close_reason='other',settled_at=now() WHERE id=$1`, first), "23514")
		wantCode(t, "close", exec(`UPDATE mdm_agent_rollout_deliveries SET state='closed',close_reason='expired',settled_at=now() WHERE id=$1`, first), "")
		wantCode(t, "repeat an attempt", deliver(second, 1, "queued"), "23505")
		wantCode(t, "next attempt", deliver(second, 2, "queued"), "")
		wantCode(t, "deliver and enrol", exec(`UPDATE mdm_agent_rollout_deliveries SET state='enrolled',delivered_at=now(),settled_at=now(),endpoint_id=$2 WHERE id=$1`, second, endpoint), "")
		wantCode(t, "application rewrites a decision", exec(`UPDATE mdm_agent_rollout_deliveries SET target_group_id=gen_random_uuid() WHERE id=$1`, second), "42501")

		mint := func(label string, session, delivery *uuid.UUID, uses int) error {
			return exec(`INSERT INTO preauthorized_enrollment_authorizations(id,mint_batch_id,instance_id,lookup_key_version,lookup_mac,minted_by_user_id,minted_by_session_id,managed_delivery_id,maximum_uses,endpoint_update_variant,target_group_id,expires_at,created_at)
 SELECT gen_random_uuid(),gen_random_uuid(),instance_id,1,sha256($1::text::bytea),$2,$3,$4,$5,'test',$6,now()+interval '1 hour',now() FROM brewmdm_instance_identity WHERE singleton`, label, actor, session, delivery, uses, place)
		}
		wantCode(t, "token of a delivery", mint("delivery", nil, &second, 1), "")
		wantCode(t, "token of a session", mint("session", &session, nil, 1), "")
		requireReaderSetError(t, "token of nobody", mint("nobody", nil, nil, 1), "23514", "preauthorized_enrollment_authorizations_mint_actor_check", "")
		requireReaderSetError(t, "token of both", mint("both", &session, &second, 1), "23514", "preauthorized_enrollment_authorizations_mint_actor_check", "")
		requireReaderSetError(t, "reusable token of a delivery", mint("reusable", nil, &second, 2), "23514", "preauthorized_enrollment_authorizations_managed_check", "")

		resolve := func(resolution string, device *uuid.UUID, session, delivery *uuid.UUID) error {
			return exec(`INSERT INTO mdm_correlation_resolutions(id,device_channel_id,agent_device_id,resolution,actor_user_id,actor_session_id,managed_delivery_id,idempotency_digest,created_at)
 VALUES(gen_random_uuid(),$1,$2,$3,$4,$5,$6,sha256(uuid_send(gen_random_uuid())),now())`, channel, device, resolution, actor, session, delivery)
		}
		wantCode(t, "link by a delivery", resolve("bind", &endpoint, nil, &second), "")
		requireReaderSetError(t, "link by nobody", resolve("bind", &endpoint, nil, nil), "23514", "mdm_correlation_resolutions_actor_check", "")
		requireReaderSetError(t, "unlink by a delivery", resolve("unbind", nil, nil, &second), "23514", "mdm_correlation_resolutions_managed_check", "")
	})

	t.Run("Git configuration", func(t *testing.T) {
		token, receipt := uuid.New(), uuid.New()
		mustExec(ctx, t, app, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'fixture',sha256('fixture'),$2,now(),now()+interval '1 hour')`, token, actor)
		mustExec(ctx, t, app, `INSERT INTO fleet_config_apply_receipts(id,idempotency_digest,request_digest,token_id,token_scope,minted_by_user_id,instance_id,source_revision,plan_digest,bundle_digest,observed_state_digest,applied_at,receipt)
 SELECT $1,sha256('a'),sha256('a'),$2,'fleet-config:apply',$3,instance_id,$4,sha256('a'),sha256('a'),sha256('a'),now(),'{}'::bytea FROM brewmdm_instance_identity WHERE singleton`, receipt, token, actor, strings.Repeat("a", 40))
		ordinal := 0
		mutate := func(kind, action string, observed, resulting *int) error {
			ordinal++
			return exec(`INSERT INTO fleet_config_apply_mutations(receipt_id,ordinal,resource_key,kind,action,resource_id,observed_revision,resulting_revision,before_sha256,after_sha256)
 VALUES($1,$2,'fixture',$3,$4,gen_random_uuid(),$5,$6,CASE WHEN $5::bigint IS NULL THEN NULL ELSE sha256('before') END,sha256('after'))`, receipt, ordinal, kind, action, observed, resulting)
		}
		one := 1
		wantCode(t, "create an ADE definition", mutate("ADEDefinition", "create", nil, &one), "")
		wantCode(t, "create a profile assignment", mutate("ProfileAssignment", "create", nil, &one), "")
		wantCode(t, "adopt a group", mutate("StaticGroup", "adopt", &one, &one), "")
		wantCode(t, "adopt without an observed revision", mutate("StaticGroup", "adopt", nil, &one), "23514")
		wantCode(t, "adopt a Brewfile", mutate("Brewfile", "adopt", &one, &one), "23514")
		wantCode(t, "unknown kind", mutate("Other", "create", nil, &one), "23514")
		const key = `INSERT INTO fleet_config_resource_keys(resource_key,resource_class,resource_id,receipt_id) VALUES($1,$2,gen_random_uuid(),$3)`
		wantCode(t, "ADE definition key", exec(key, "ade", "ade_definition", receipt), "")
		wantCode(t, "profile assignment key", exec(key, "assignment", "profile_assignment", receipt), "")
		wantCode(t, "unknown class", exec(key, "other", "other", receipt), "23514")

		change := uuid.New()
		mustExec(ctx, t, app, `INSERT INTO mdm_ade_profile_changes(id,server_id,kind,platform,os_major,os_minor,definition,device_count,request_digest,requested_by_user_id,requested_at,outcome) VALUES($1,'server','define','macos',27,0,'{}',0,sha256('d'),$2,clock_timestamp(),'pending')`, change, actor)
		const define = `INSERT INTO fleet_config_ade_definitions(id,revision,server_id,definition_sha256,change_id,profile_uuid,created_at,updated_at) VALUES(gen_random_uuid(),1,'server',sha256('d'),$1,$2,now(),now())`
		var noChange *uuid.UUID
		var noProfile *string
		wantCode(t, "queued ADE definition", exec(define, change, noProfile), "")
		requireReaderSetError(t, "ADE definition of nothing", exec(define, noChange, noProfile), "23514", "fleet_config_ade_definitions_target_check", "")
		requireReaderSetError(t, "ADE definition of an unknown profile", exec(define, noChange, "missing"), "23503", "fleet_config_ade_definitions_profile_fkey", "")

		const refresh = `INSERT INTO fleet_config_git_refresh(repository,ref,environment,commit_sha,observed_at,result,attempted_at,failing_since,failure_cause)
 VALUES('example/fleet','main','preprod',$1,CASE WHEN $1::text IS NULL THEN NULL ELSE now() END,$2::jsonb,now(),CASE WHEN $3::text IS NULL THEN NULL ELSE now() END,$3)`
		var none *string
		commit := strings.Repeat("b", 40)
		requireReaderSetError(t, "refresh without an outcome", exec(refresh, none, none, none), "23514", "fleet_config_git_refresh_outcome_check", "")
		requireReaderSetError(t, "commit without a result", exec(refresh, commit, none, none), "23514", "fleet_config_git_refresh_success_check", "")
		wantCode(t, "successful refresh", exec(refresh, commit, "{}", none), "")
		wantCode(t, "second refresh row", exec(refresh, commit, "{}", none), "23505")
		requireReaderSetError(t, "failure without a time", exec(`UPDATE fleet_config_git_refresh SET failure_cause='unreachable'`), "23514", "fleet_config_git_refresh_failure_check", "")
		wantCode(t, "failed refresh keeps the result", exec(`UPDATE fleet_config_git_refresh SET failure_cause='unreachable',failing_since=now(),attempted_at=now()`), "")
	})

	t.Run("superseded script results", func(t *testing.T) {
		device := reader.deviceID
		var current, issued, future bool
		if err := app.QueryRow(ctx, `SELECT current_script_reader($1,1),issued_script_reader($1,1),issued_script_reader($1,3)`, device).Scan(&current, &issued, &future); err != nil || current || !issued || future {
			t.Fatalf("current=%t issued=%t future=%t: %v", current, issued, future, err)
		}
		// The refusals come first, so a spent run cannot explain them.
		mustExec(ctx, t, migration, `UPDATE managed_script_permits p SET expires_at=b.issued_at FROM policy_effective_bundles b WHERE b.device_id=p.device_id AND p.script_id=$1`, expired)
		wantCode(t, "expired permit", attempt(device, expired, 1), "23514")
		wantCode(t, "permit never issued", attempt(device, uuid.New(), 1), "23514")
		wantCode(t, "revision without the permit", attempt(device, script, 2), "23514")
		wantCode(t, "another device", attempt(uuid.New(), script, 1), "23514")
		// Archiving the script stops delivery, not the record of its run.
		mustExec(ctx, t, migration, `UPDATE managed_scripts SET archived_at=now() WHERE id=$1`, script)
		wantCode(t, "superseded permit", attempt(device, script, 1), "")
		requireReaderSetError(t, "second run of a once-only script", attempt(device, script, 1), "23505", "managed_script_once", "")
		mustExec(ctx, t, migration, `UPDATE policy_signing_roots SET state='retired',retired_at=now()`)
		wantCode(t, "permit under a retired signing key", attempt(device, script, 1), "23514")
	})

	t.Run("Apple Business sync outcome", func(t *testing.T) {
		if got := count(`SELECT count(*) FROM apple_business_sync_state WHERE pass_generation=1 AND num_nonnulls(last_sync_binding,last_sync_succeeded,last_sync_at)=0`); got != 1 {
			t.Errorf("earlier sync states without an outcome = %d, want 1", got)
		}
		const record = `UPDATE apple_business_sync_state SET last_sync_binding=$1,last_sync_succeeded=$2,last_sync_at=now()`
		wantCode(t, "record a success", exec(record, "server-1@v1", true), "")
		wantCode(t, "record a failure", exec(record, "server-1@v1", false), "")
		requireReaderSetError(t, "outcome without a result", exec(record, "server-1@v1", nil), "23514", "apple_business_last_sync_check", "")
		requireReaderSetError(t, "outcome of an unnamed connection", exec(record, "", true), "23514", "apple_business_sync_state_last_sync_binding_check", "")
	})

	t.Run("audit", func(t *testing.T) {
		subject, other := uuid.New(), uuid.New()
		wave := fmt.Sprintf(`"schemaVersion":1,"waveId":"%s","revision":1`, subject)
		rollout := fmt.Sprintf(`"schemaVersion":1,"deliveryId":"%s","attempt":1`, other)
		fleet := fmt.Sprintf(`"schemaVersion":1,"actorKind":"api-token","tokenScope":"fleet-config:apply","tokenId":"%s","receiptId":"%s","key":"fixture"`, other, other)
		request := `"schemaVersion":1,"activityType":"ASSIGN_DEVICES","deviceCount":1,"migrationDeadline":null`
		for _, fact := range []struct {
			name, event string
			actor       *uuid.UUID
			data        string
			constraint  string
		}{
			{"wave created", "mdm.migration-wave.created", &actor, wave + `,"name":"First wave"`, ""},
			{"wave created by a credential", "mdm.migration-wave.created", &actor, wave + fmt.Sprintf(`,"name":"First wave","agentCredentialId":"%s","agentUseId":"%s"`, other, other), ""},
			{"wave credential without its use", "mdm.migration-wave.created", &actor, wave + fmt.Sprintf(`,"name":"First wave","agentCredentialId":"%s"`, other), "audit_events_mdm_migration_wave_check"},
			{"wave created without a name", "mdm.migration-wave.created", &actor, wave, "audit_events_mdm_migration_wave_check"},
			{"wave created by nobody", "mdm.migration-wave.created", nil, wave + `,"name":"First wave"`, "audit_events_mdm_migration_wave_check"},
			{"wave updated", "mdm.migration-wave.updated", &actor, wave + `,"name":"First wave"`, ""},
			{"wave closed", "mdm.migration-wave.closed", &actor, wave, ""},
			{"devices added", "mdm.migration-wave.devices-added", &actor, wave + `,"deviceCount":2`, ""},
			{"devices added with serials", "mdm.migration-wave.devices-added", &actor, wave + `,"deviceCount":1,"serialNumbers":["FIXTURE0001"]`, "audit_events_mdm_migration_wave_check"},
			{"devices removed", "mdm.migration-wave.devices-removed", &actor, wave + `,"deviceCount":1,"serialNumbers":["FIXTURE0001"]`, ""},
			{"devices removed with a wrong count", "mdm.migration-wave.devices-removed", &actor, wave + `,"deviceCount":2,"serialNumbers":["FIXTURE0001"]`, "audit_events_mdm_migration_wave_check"},
			{"devices removed with a number", "mdm.migration-wave.devices-removed", &actor, wave + `,"deviceCount":1,"serialNumbers":[1]`, "audit_events_mdm_migration_wave_check"},
			{"retry", "mdm.agent-rollout.retry-requested", &actor, rollout + fmt.Sprintf(`,"sessionId":"%s"`, session), ""},
			{"retry by nobody", "mdm.agent-rollout.retry-requested", nil, rollout + fmt.Sprintf(`,"sessionId":"%s"`, session), "audit_events_mdm_agent_rollout_check"},
			{"token delivered", "mdm.agent-rollout.token-delivered", nil, rollout, ""},
			{"token delivered with a digest", "mdm.agent-rollout.token-delivered", nil, rollout + `,"tokenDigest":"aa"`, "audit_events_mdm_agent_rollout_check"},
			{"enrolled", "mdm.agent-rollout.delivery-settled", nil, rollout + fmt.Sprintf(`,"outcome":"enrolled","endpointId":"%s"`, other), ""},
			{"enrolled without an endpoint", "mdm.agent-rollout.delivery-settled", nil, rollout + `,"outcome":"enrolled"`, "audit_events_mdm_agent_rollout_check"},
			{"closed", "mdm.agent-rollout.delivery-settled", nil, rollout + `,"outcome":"expired"`, ""},
			{"unknown outcome", "mdm.agent-rollout.delivery-settled", nil, rollout + `,"outcome":"other"`, "audit_events_mdm_agent_rollout_check"},
			{"Git adopts a group", "fleet-config.resource.applied", &actor, fleet + `,"kind":"StaticGroup","action":"adopt"`, ""},
			{"Git creates an ADE definition", "fleet-config.resource.applied", &actor, fleet + `,"kind":"ADEDefinition","action":"create"`, ""},
			{"Git adopts a Brewfile", "fleet-config.resource.applied", &actor, fleet + `,"kind":"Brewfile","action":"adopt"`, "audit_events_fleet_config_apply_check"},
			{"Apple Business request", "mdm.apple-business.activity-requested", &actor, request, ""},
			{"Apple Business request of a wave", "mdm.apple-business.activity-requested", &actor, request + fmt.Sprintf(`,"waveId":"%s"`, other), ""},
			{"Apple Business request of a bad wave", "mdm.apple-business.activity-requested", &actor, request + `,"waveId":"first"`, "audit_events_mdm_apple_business_activity_check"},
		} {
			err := exec(`INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,clock_timestamp(),$4::jsonb)`, fact.event, fact.actor, subject, "{"+fact.data+"}")
			if fact.constraint == "" {
				wantCode(t, fact.name, err, "")
			} else {
				requireReaderSetError(t, fact.name, err, "23514", fact.constraint, "")
			}
		}
	})

	// Each index serves the read it was added for, without a sort.
	t.Run("bounded reads", func(t *testing.T) {
		for name, query := range map[string]string{
			"command_invocations_actor_created_id_idx": `SELECT id FROM command_invocations WHERE actor_user_id='00000000-0000-4000-8000-000000000001' ORDER BY created_at DESC,id DESC LIMIT 10`,
			"outbox_events_topic_claim_idx":            `SELECT id FROM outbox_events WHERE topic='fixture' AND delivered_at IS NULL AND dead_lettered_at IS NULL ORDER BY urgent DESC,available_at,id LIMIT 1`,
			"operations_created_id_idx":                `SELECT id FROM operations ORDER BY created_at DESC,id DESC LIMIT 10`,
			"managed_script_permit_source":             `SELECT device_id FROM managed_script_permits WHERE source_id='00000000-0000-4000-8000-000000000001'`,
			"operations_package_created_id_idx":        `SELECT id FROM operations ORDER BY package_identity,created_at,id LIMIT 10`,
		} {
			err := pgx.BeginFunc(ctx, migration, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan=off; SET LOCAL enable_bitmapscan=off`); err != nil {
					return err
				}
				rows, err := tx.Query(ctx, "EXPLAIN "+query)
				if err != nil {
					return err
				}
				lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
				if err != nil {
					return err
				}
				if plan := strings.Join(lines, "\n"); !strings.Contains(plan, name) || strings.Contains(plan, "Sort") {
					t.Errorf("%s does not serve its ordered read:\n%s", name, plan)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
	})
}

// issueScripts gives the device one signed policy revision that permits each
// library script to run once.
func issueScripts(t *testing.T, f persistedReaderSetFixture, actor uuid.UUID, scripts ...uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	challenge := f.persist(t, "{local-homebrew-writes-reader/v1,managed-scripts-reader/v3,upgrade-safety-reader/v1,version-ceilings-enforcement/v1,version-locking-visibility/v1}")
	mustExec(ctx, t, f.app, `INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at) SELECT 1,instance_id,decode(repeat('01',65),'hex'),sha256('fixture'::bytea),1,decode(repeat('03',12),'hex'),decode(repeat('04',32),'hex'),decode(repeat('05',16),'hex'),'active',now() FROM brewmdm_instance_identity`)
	mustExec(ctx, t, f.app, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES(gen_random_uuid(),1,$1,now(),1,'{}',sha256('{}'::bytea))`, actor)
	mustExec(ctx, t, f.app, `INSERT INTO device_enrollment_claims(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,proposed_name,endpoint_update_variant,device_identity_custody,status,created_at,expires_at) SELECT gen_random_uuid(),device_id,id,sha256(uuid_send(id)),sha256(uuid_send(device_id)),public_key,sha256(public_key),'Test Mac','test','system-keychain-root-helper/v1','approved',now(),now()+interval '1 hour' FROM device_keys WHERE device_id=$1`, f.deviceID)
	for _, sql := range []string{
		`INSERT INTO policy_device_heads(device_id,highest_effective_revision) VALUES($1,1)`,
		`INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest,reader_capability_set_digest) VALUES($1,1,1,1,date_trunc('second',now()),sha256('p'::bytea),sha256('e'::bytea),'fixture',sha256('fixture'::bytea),sha256('readers'::bytea))`,
		`INSERT INTO policy_delivery_records(endpoint_id,effective_revision,baseline_revision,delivered_at) VALUES($1,1,1,now())`,
		`INSERT INTO managed_script_readiness(device_id,instance_id) SELECT $1,instance_id FROM brewmdm_instance_identity`,
		`UPDATE managed_script_readiness SET inspection_digest=sha256('test'::bytea) WHERE device_id=$1`,
		`UPDATE managed_script_readiness SET inspection_digest=NULL,publication_id=gen_random_uuid(),first_acknowledged_at=now() WHERE device_id=$1`,
	} {
		mustExec(ctx, t, f.app, sql, f.deviceID)
	}
	mustExec(ctx, t, f.app, `INSERT INTO policy_reader_issuances(device_id,effective_revision,session_id,instance_id,tier) SELECT s.device_id,1,s.id,i.instance_id,'scripts' FROM device_sessions s CROSS JOIN brewmdm_instance_identity i WHERE s.authentication_challenge_id=$1`, challenge)
	for _, script := range scripts {
		mustExec(ctx, t, f.app, `INSERT INTO managed_scripts(id,name,created_by_user_id,created_at,latest_revision) VALUES($1,$1::uuid::text,$2,now(),1)`, script, actor)
		mustExec(ctx, t, f.app, `INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at) VALUES($1,1,'zsh','daemon-non-root','fixture','[]',1000,1000,$2,now())`, script, actor)
		mustExec(ctx, t, f.app, `INSERT INTO managed_script_permits(device_id,effective_revision,script_id,source_id,script_revision,purpose,trigger_kind,expires_at) VALUES($1,1,$2,$2,1,'library','assignment',now()+interval '1 hour')`, f.deviceID, script)
	}
}
