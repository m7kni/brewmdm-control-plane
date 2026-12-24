package schema_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const layerClaimsPredecessor = "45efc176a60a429a765333fbcc2dcb2f4eb9f1c816c2726031d992415f5a23f4"

// Migration 288 gives each group and profile one claim slot (#3660), and stores
// wave notices (#4381), management app sessions and notices (#4394, #4395) and
// the combined policy reader (#244). An upgraded database may already hold two
// claims of one pair: the oldest takes the slot and both assignments survive.
func TestLayerClaimsAndAppSessionsMigration288(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "288" })
	if index < 1 || current.Steps[index-1].ID != "287" || current.Steps[index].FromDigest != layerClaimsPredecessor {
		t.Fatal("missing layer claims and app sessions transition from 287 to 288")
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
	digest := func(label string) []byte {
		sum := sha256.Sum256([]byte(label))
		return sum[:]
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
	profile := func(identifier, body string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		mustExec(ctx, t, migration, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source)
 VALUES($1,$2,gen_random_uuid(),$3::bytea,sha256($3::bytea),ARRAY['com.example.payload'],'raw_upload')`, id, identifier, []byte(body))
		return id
	}
	const revise = `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
 VALUES($1,$2,$3,$4,$5,$6,sha256(uuid_send(gen_random_uuid())),sha256('fixture'),now())`
	// assign writes a claim as the console does, then retracts it when asked.
	assign := func(selector string, groupID *uuid.UUID, profileID uuid.UUID, hoursOld int, retracted bool) (uuid.UUID, error) {
		id, last := uuid.New(), 1
		if retracted {
			last = 2
		}
		return id, pgx.BeginFunc(ctx, app, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at)
 VALUES($1,'profile',$2,$3,'Fixture claim',$4,$5,now()-make_interval(hours=>$6))`, id, selector, groupID, last, actor, hoursOld); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, revise, id, 1, "claim", profileID, actor, session); err != nil {
				return err
			}
			if retracted {
				_, err := tx.Exec(ctx, revise, id, 2, "retracted", nil, actor, session)
				return err
			}
			return nil
		})
	}
	retract := func(id uuid.UUID) error {
		return pgx.BeginFunc(ctx, app, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, revise, id, 2, "retracted", nil, actor, session); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE mdm_layer_assignments SET current_revision=2 WHERE id=$1`, id)
			return err
		})
	}
	seed := func(selector string, groupID *uuid.UUID, profileID uuid.UUID, hoursOld int, retracted bool) uuid.UUID {
		t.Helper()
		id, err := assign(selector, groupID, profileID, hoursOld, retracted)
		if err != nil {
			t.Fatalf("seed %s assignment: %v", selector, err)
		}
		return id
	}
	engineering, support := group("Engineering"), group("Support")
	wifi, newerWifi, idle := profile("com.example.wifi", "older"), profile("com.example.wifi", "newer"), profile("com.example.idle", "idle")
	// The later claim is inserted first, so only its creation time can lose it the slot.
	duplicate := seed("group", &engineering, newerWifi, 1, false)
	oldest := seed("group", &engineering, wifi, 2, false)
	seed("group", &engineering, idle, 3, true)
	elsewhere := seed("group", &support, wifi, 1, false)
	seed("all-devices", nil, wifi, 1, false)

	const combined = "{local-homebrew-writes-reader/v1,managed-scripts-reader/v3,managed-tap-trust-reader/v3,upgrade-safety-reader/v1,version-ceilings-enforcement/v1,version-locking-projection-reader/v1,version-locking-visibility/v1}"
	reader := newPersistedReaderSetFixture(t, h)
	script := uuid.New()
	issueScripts(t, reader, actor, script)
	_, err := reader.challenge(t, combined)
	requireReaderSetError(t, "combined reader before the migration", err, "23514", "device_authentication_challenges_reader_capabilities_check", "")
	before := curatedAuditPredicates(t, h)

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	const added = "'mdm.app-session.created'::text, 'mdm.app-session.refused'::text, "
	for name, after := range curatedAuditPredicates(t, h) {
		if strings.Count(after, added) != 1 || strings.Replace(after, added, "", 1) != before[name] {
			t.Errorf("%s did not preserve every predecessor audit clause", name)
		}
	}

	t.Run("group claims", func(t *testing.T) {
		const slot = "mdm_layer_group_claims_pkey"
		holder := func(groupID uuid.UUID) uuid.UUID {
			t.Helper()
			var id uuid.UUID
			if err := app.QueryRow(ctx, `SELECT assignment_id FROM mdm_layer_group_claims WHERE group_id=$1 AND profile_identifier='com.example.wifi'`, groupID).Scan(&id); err != nil {
				t.Fatalf("read the slot: %v", err)
			}
			return id
		}
		if total := count(`SELECT count(*) FROM mdm_layer_group_claims`); total != 2 || holder(engineering) != oldest || holder(support) != elsewhere {
			t.Errorf("backfill kept %d slots; want the oldest claim of each group only", total)
		}
		if got := count(`SELECT count(*) FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE a.id IN ($1,$2) AND r.state='claim'`, oldest, duplicate); got != 2 {
			t.Errorf("retained claims of the duplicated pair = %d, want 2", got)
		}
		_, err := assign("group", &support, newerWifi, 0, false)
		requireReaderSetError(t, "second claim of a pair", err, "23505", slot, "")
		requireReaderSetError(t, "revise the later duplicate", exec(revise, duplicate, 2, "claim", newerWifi, actor, session), "23505", slot, "")
		wantCode(t, "revise the claim that holds the slot", exec(revise, elsewhere, 2, "claim", newerWifi, actor, session), "")
		wantCode(t, "retract the later duplicate", retract(duplicate), "")
		if holder(engineering) != oldest {
			t.Error("retracting a claim without a slot released the slot")
		}
		wantCode(t, "retract the oldest", retract(oldest), "")
		_, err = assign("group", &engineering, newerWifi, 0, false)
		wantCode(t, "claim the freed pair", err, "")
		_, err = assign("group", &engineering, idle, 0, false)
		wantCode(t, "claim after an earlier retraction", err, "")
		_, err = assign("all-devices", nil, wifi, 0, false)
		wantCode(t, "a second claim for all devices", err, "")
		wantCode(t, "application writes a slot", exec(`DELETE FROM mdm_layer_group_claims`), "42501")
	})

	t.Run("wave notices", func(t *testing.T) {
		wave := uuid.New()
		mustExec(ctx, t, app, `INSERT INTO mdm_migration_waves(id,name,created_by_user_id,created_at,updated_at) VALUES($1,'First wave',$2,now(),now())`, wave, actor)
		raise := func(kind string, newlyFailed, waiting, failed int) error {
			return exec(`INSERT INTO mdm_migration_wave_notices(id,wave_id,kind,newly_failed,waiting_devices,moved_devices,failed_devices,raised_at)
 VALUES(gen_random_uuid(),$1,$2,$3,$4,0,$5,now())`, wave, kind, newlyFailed, waiting, failed)
		}
		wantCode(t, "unknown kind", raise("other", 0, 0, 0), "23514")
		wantCode(t, "failure notice without a failure", raise("devices-failed", 0, 1, 1), "23514")
		wantCode(t, "more new failures than failures", raise("devices-failed", 2, 1, 1), "23514")
		wantCode(t, "finished with a waiting device", raise("finished", 0, 1, 0), "23514")
		wantCode(t, "failure notice", raise("devices-failed", 1, 1, 1), "")
		wantCode(t, "a second failure notice", raise("devices-failed", 1, 0, 2), "")
		wantCode(t, "finished", raise("finished", 0, 0, 2), "")
		requireReaderSetError(t, "finished twice", raise("finished", 0, 0, 2), "23505", "mdm_migration_wave_notices_finished_idx", "")
		wantCode(t, "clear a failure notice", exec(`UPDATE mdm_migration_wave_notices SET cleared_at=now() WHERE kind='devices-failed'`), "23514")
		wantCode(t, "a device waits again", exec(`UPDATE mdm_migration_wave_notices SET cleared_at=now() WHERE kind='finished'`), "")
		wantCode(t, "finished again", raise("finished", 0, 0, 2), "")
		wantCode(t, "application deletes a notice", exec(`DELETE FROM mdm_migration_wave_notices`), "42501")
		const fail = `INSERT INTO mdm_migration_wave_failures(wave_id,serial_number) VALUES($1,$2)`
		wantCode(t, "lower-case serial", exec(fail, wave, "fixture0001"), "23514")
		wantCode(t, "failure of an unknown wave", exec(fail, uuid.New(), "FIXTURE0001"), "23503")
		wantCode(t, "note a failure", exec(fail, wave, "FIXTURE0001"), "")
		requireReaderSetError(t, "note it twice", exec(fail, wave, "FIXTURE0001"), "23505", "mdm_migration_wave_failures_pkey", "")
		wantCode(t, "forget a failure", exec(`DELETE FROM mdm_migration_wave_failures WHERE wave_id=$1`, wave), "")
		if got := count(`SELECT count(*) FROM notification_event_catalogue WHERE event_type IN ('mdm.migration-wave.devices-failed','mdm.migration-wave.finished')`); got != 2 {
			t.Errorf("catalogued wave notices = %d, want 2", got)
		}
	})

	t.Run("management app", func(t *testing.T) {
		const channel = "app-session-fixture"
		enrolment, unit, install, generation := uuid.New(), uuid.New(), uuid.New(), uuid.New()
		mustExec(ctx, t, migration, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,authentication_generation) VALUES($1,'ios','iPhone','iOS',$2)`, channel, generation)
		mustExec(ctx, t, migration, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','00',1)`, enrolment, channel)
		mustExec(ctx, t, app, `INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture','{}')`, unit)
		mustExec(ctx, t, app, `INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number) VALUES($1,$2,'123','STDQ',$3,'example')`, install, unit, enrolment)
		bootstrap := func(id, enrolment uuid.UUID, value []byte) error {
			return exec(`INSERT INTO mdm_app_bootstraps(id,enrolment_id,authentication_generation,install_id,value_digest,created_at,expires_at)
 VALUES($1,$2,$3,$4,$5,now(),now()+interval '1 hour')`, id, enrolment, generation, install, value)
		}
		open := func(bootstrap uuid.UUID, token []byte, version *string) error {
			return exec(`INSERT INTO mdm_app_sessions(id,enrolment_id,authentication_generation,install_id,bootstrap_id,token_digest,created_at,expires_at,app_version)
 VALUES(gen_random_uuid(),$1,$2,$3,$4,$5,now(),now()+interval '1 day',$6)`, enrolment, generation, install, bootstrap, token, version)
		}
		first, second, empty := uuid.New(), uuid.New(), ""
		wantCode(t, "short bootstrap digest", bootstrap(first, enrolment, make([]byte, 31)), "23514")
		wantCode(t, "bootstrap of an unknown enrolment", bootstrap(first, uuid.New(), digest("first")), "23503")
		wantCode(t, "bootstrap", bootstrap(first, enrolment, digest("first")), "")
		wantCode(t, "reused bootstrap value", bootstrap(second, enrolment, digest("first")), "23505")
		wantCode(t, "second bootstrap", bootstrap(second, enrolment, digest("second")), "")
		wantCode(t, "spend a bootstrap", exec(`UPDATE mdm_app_bootstraps SET spent_at=now() WHERE id=$1`, first), "")
		wantCode(t, "application changes a bootstrap value", exec(`UPDATE mdm_app_bootstraps SET value_digest=$1`, digest("forged")), "42501")
		wantCode(t, "empty app version", open(first, digest("token"), &empty), "23514")
		wantCode(t, "open a session", open(first, digest("token"), nil), "")
		requireReaderSetError(t, "second open session", open(second, digest("next token"), nil), "23505", "mdm_app_sessions_open_idx", "")
		wantCode(t, "end the session", exec(`UPDATE mdm_app_sessions SET ended_at=now()`), "")
		wantCode(t, "second session from one bootstrap", open(first, digest("next token"), nil), "23505")
		wantCode(t, "open the next session", open(second, digest("next token"), nil), "")
		wantCode(t, "application changes a token", exec(`UPDATE mdm_app_sessions SET token_digest=$1`, digest("forged")), "42501")
		wantCode(t, "application deletes a session", exec(`DELETE FROM mdm_app_sessions`), "42501")

		message := func() uuid.UUID {
			t.Helper()
			id := uuid.New()
			mustExec(ctx, t, migration, `INSERT INTO device_messages(id,target_kind,target_id,target_name,title,body,recipient_count,members_without_agent,created_by_user_id,created_at,expires_at,idempotency_digest,request_fingerprint)
 VALUES($1,'device',$2,'Fixture iPhone','Fixture notice','Fixture text',1,0,$3,now(),now()+interval '1 hour',sha256(uuid_send($1)),sha256('fixture'))`, id, enrolment, actor)
			return id
		}
		const address = `INSERT INTO mdm_app_notice_recipients(message_id,enrolment_id,authentication_generation) VALUES($1,$2,$3)`
		kept, removed := message(), message()
		wantCode(t, "notice nobody sent", exec(address, uuid.New(), enrolment, generation), "23503")
		wantCode(t, "address a notice", exec(address, kept, enrolment, generation), "")
		wantCode(t, "address it twice", exec(address, kept, enrolment, generation), "23505")
		wantCode(t, "address another", exec(address, removed, enrolment, generation), "")
		wantCode(t, "read a notice", exec(`UPDATE mdm_app_notice_recipients SET delivered_at=now(),read_at=now()`), "")
		wantCode(t, "application removes a recipient", exec(`DELETE FROM mdm_app_notice_recipients`), "42501")

		// Each parent can still be deleted, and takes its rows with it.
		mustExec(ctx, t, migration, `DELETE FROM device_messages WHERE id=$1`, removed)
		if got := count(`SELECT count(*) FROM mdm_app_notice_recipients`); got != 1 {
			t.Errorf("recipients after their message was deleted = %d, want 1", got)
		}
		mustExec(ctx, t, migration, `DELETE FROM mdm_apps_books_installs WHERE id=$1`, install)
		if got := count(`SELECT (SELECT count(*) FROM mdm_app_bootstraps)+(SELECT count(*) FROM mdm_app_sessions)`); got != 0 {
			t.Errorf("sessions and bootstraps after their install was deleted = %d, want 0", got)
		}
		mustExec(ctx, t, migration, `DELETE FROM mdm_enrolments WHERE id=$1`, enrolment)
		if got := count(`SELECT count(*) FROM mdm_app_notice_recipients`); got != 0 {
			t.Errorf("recipients after their enrolment was deleted = %d, want 0", got)
		}
	})

	t.Run("app session audit", func(t *testing.T) {
		const rule = "audit_events_mdm_app_session_check"
		subject := uuid.New()
		created := fmt.Sprintf(`{"schemaVersion":1,"sessionId":"%s"}`, uuid.New())
		for _, fact := range []struct {
			name, event    string
			actor, subject *uuid.UUID
			data           string
			refused        bool
		}{
			{"created", "mdm.app-session.created", nil, &subject, created, false},
			{"created by a person", "mdm.app-session.created", &actor, &subject, created, true},
			{"created for nobody", "mdm.app-session.created", nil, nil, created, true},
			{"created with a digest", "mdm.app-session.created", nil, &subject, strings.Replace(created, "}", `,"tokenDigest":"aa"}`, 1), true},
			{"refused", "mdm.app-session.refused", nil, nil, `{"schemaVersion":1,"reason":"refused"}`, false},
			{"rate limited", "mdm.app-session.refused", nil, &subject, `{"schemaVersion":1,"reason":"rate-limited"}`, false},
			{"rate limited for nobody", "mdm.app-session.refused", nil, nil, `{"schemaVersion":1,"reason":"rate-limited"}`, true},
			{"unknown reason", "mdm.app-session.refused", nil, nil, `{"schemaVersion":1,"reason":"other"}`, true},
		} {
			err := exec(`INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES($1,$2,$3,clock_timestamp(),$4::jsonb)`, fact.event, fact.actor, fact.subject, fact.data)
			if fact.refused {
				requireReaderSetError(t, fact.name, err, "23514", rule, "")
			} else {
				wantCode(t, fact.name, err, "")
			}
		}
	})

	t.Run("combined reader", func(t *testing.T) {
		if _, err := reader.challenge(t, combined); err == nil || !strings.Contains(err.Error(), "missing reader pair") {
			t.Errorf("combined challenge without a pair = %v, want missing reader pair", err)
		}
		reader.refuse(t, strings.Replace(combined, "managed-tap-trust-reader/v3", "managed-tap-trust-reader/v2", 1))
		// Only an insert proves the pair, so the owner can change the tier of the
		// stored issuance and show what each guard reads from it.
		issue := func(tier string, projection *string) error {
			_, err := migration.Exec(ctx, `UPDATE policy_reader_issuances SET tier=$2,projection=$3,enrolment_id=gen_random_uuid(),authentication_generation=gen_random_uuid() WHERE device_id=$1`, reader.deviceID, tier, projection)
			return err
		}
		permit := func() error {
			return exec(`INSERT INTO managed_script_permits(device_id,effective_revision,script_id,source_id,script_revision,purpose,trigger_kind,expires_at)
 VALUES($1,1,$2,$2,1,'library','assignment',now()+interval '1 hour')`, reader.deviceID, script)
		}
		none := "none"
		mustExec(ctx, t, migration, `DELETE FROM managed_script_permits WHERE device_id=$1`, reader.deviceID)
		requireReaderSetError(t, "unknown tier", issue("other", nil), "23514", "policy_reader_issuances_tier_check", "")
		requireReaderSetError(t, "combined issuance without a projection", issue("combined", nil), "23514", "policy_reader_issuances_check", "")
		wantCode(t, "projection issuance", issue("projection", &none), "")
		wantCode(t, "script permit under a projection issuance", permit(), "23514")
		wantCode(t, "combined issuance", issue("combined", &none), "")
		wantCode(t, "script permit under a combined issuance", permit(), "")
	})
}
