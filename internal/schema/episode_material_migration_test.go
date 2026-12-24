package schema_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestEpisodeMaterialMigration273(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == "273" })
	target := current
	if index >= 0 && index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	seedEpisodeMaterial(t, h).verify(t, h)
	if index < 1 || current.Steps[index-1].ID != "272" || current.Steps[index].ToDigest != target.HexDigest() {
		t.Fatal("missing episode material transition")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	if prior.HexDigest() != "5ab265d5701fe6fde8fcb9862e36d80ec3e843964f00534ef75ae77c3cf5d101" {
		t.Fatal("wrong episode material predecessor")
	}
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	f := seedEpisodeMaterial(t, h)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	f.verify(t, h)
}

type episodeMaterial struct {
	actor, device, enrol, generation, intent, install, revision, activation, observation uuid.UUID
	detection                                                                            int64
}

func seedEpisodeMaterial(t *testing.T, h *testdb.Harness) episodeMaterial {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	exec := func(sql string, args ...any) { t.Helper(); mustExec(ctx, t, app, sql, args...) }
	f := episodeMaterial{device: newPersistedReaderSetFixture(t, h).deviceID, enrol: uuid.New(), generation: uuid.New(), intent: uuid.New(), install: uuid.New(), revision: uuid.New(), activation: uuid.New(), observation: uuid.New()}
	if err := app.QueryRow(ctx, `SELECT enrollment_approving_owner_user_id FROM managed_endpoints WHERE id=$1`, f.device).Scan(&f.actor); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_devices(device_channel_id,serial_number,authentication_generation,platform,model_family,operating_system,os_version) VALUES('fixture','example',$1,'macos','Mac','macOS','27.0')`, f.generation)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'fixture','fixture','device','topic','fixture','00',true,1)`, f.enrol)
	exec(`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'fixture')`, f.enrol)
	exec(`INSERT INTO mdm_app_config_revisions(bundle_identifier,revision,created_by_user_id,nonce,ciphertext,tag) VALUES('test.example.app',1,$1,decode(repeat('01',12),'hex'),'sealed',decode(repeat('02',16),'hex'))`, f.actor)
	exec(`INSERT INTO mdm_app_config_assignments(id,bundle_identifier,enrolment_id,assigned_by_user_id) VALUES(gen_random_uuid(),'test.example.app',$1,$2)`, f.enrol, f.actor)
	exec(`INSERT INTO mdm_app_config_targets(enrolment_id,authentication_generation,bundle_identifier,desired_revision,ddm_conflict,intent_id) VALUES($1,$2,'test.example.app',1,true,$3)`, f.enrol, f.generation, f.intent)
	unit, config := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture','{}')`, unit)
	exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES('123','test.example.app',now())`)
	exec(`INSERT INTO mdm_apps_books_enrolment_assignments(id,unit_id,adam_id,pricing_param,enrolment_id,assigned_by_user_id,assigned_at) VALUES(gen_random_uuid(),$1,'123','STDQ',$2,$3,now())`, unit, f.enrol, f.actor)
	identifier := "app.brewmdm.managed-app." + f.install.String()
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.app.managed',$3::text),($2,'activation','com.apple.activation.simple',$3::text||'.activation')`, config, f.activation, identifier)
	activationRevision := uuid.New()
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES
 ($1,$2,'{"AppStoreID":"123","InstallBehavior":{"Install":"Required","License":{"Assignment":"Device"}}}'),
 ($3,$4,jsonb_build_object('StandardConfigurations',jsonb_build_array($5::text)))`, f.revision, config, activationRevision, f.activation, identifier)
	exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, f.revision, config)
	exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, activationRevision, f.activation)
	exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES(gen_random_uuid(),$1,$3),(gen_random_uuid(),$2,$3)`, config, f.activation, f.enrol)
	exec(`INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,declaration_id,declared_at) VALUES($1,$2,'123','STDQ',$3,'example',$4,now())`, f.install, unit, f.enrol, config)
	exec(`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES($1,sha256('fixture'),'gzip',1,now())`, f.device)
	exec(`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome) VALUES($1,$2,now(),now(),now(),now(),'test','test','hash',sha256('fixture'),true,'baseline')`, f.device, f.observation)
	if err := app.QueryRow(ctx, `WITH r AS (INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES(gen_random_uuid(),'osv','available',now(),now(),now()) RETURNING id)
 INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,installed_versions,occurred_at)
 SELECT id,$1,'formula','homebrew/core','curl','example','detected','["1"]',now() FROM r RETURNING transition_sequence`, f.device).Scan(&f.detection); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f episodeMaterial) verify(t *testing.T, h *testdb.Harness) {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	args := []any{f.intent, f.enrol, f.generation, "test.example.app", int64(1), f.install, f.revision}
	read := func(want bool, params ...any) {
		t.Helper()
		var count, matched int
		err := app.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE ciphertext='sealed'::bytea AND dek_generation=1 AND aad_version=1 AND octet_length(nonce)=12 AND octet_length(tag)=16)
 FROM public.mdm_app_config_ddm_material($1,$2,$3,$4,$5,$6,$7)`, params...).Scan(&count, &matched)
		if err != nil {
			t.Fatalf("assigned declarative revision unavailable: %v", err)
		}
		if count != matched || count > 1 || (count == 1) != want {
			t.Fatalf("sealed rows=%d matching=%d want visible=%t", count, matched, want)
		}
	}
	read(true, args...)
	for _, member := range []string{"configuration", "activation"} {
		t.Run(member+"Origin", func(t *testing.T) { f.rejectForeignOrigin(t, h, member, args) })
		read(true, args...)
	}
	for i, bad := range []any{uuid.New(), uuid.New(), uuid.New(), "test.example.other", int64(2), uuid.New(), uuid.New()} {
		wrong := slices.Clone(args)
		wrong[i] = bad
		read(false, wrong...)
	}
	var safe bool
	if err := app.QueryRow(ctx, `SELECT NOT has_function_privilege('brewmdm_mdm_assets','public.mdm_app_config_ddm_material(uuid,uuid,uuid,text,bigint,uuid,uuid)','EXECUTE')
 AND NOT has_any_column_privilege('brewmdm_mdm_assets','mdm_app_config_revisions','SELECT')
 AND NOT has_column_privilege('mdm_app_config_revisions','ciphertext','SELECT')
 AND NOT EXISTS(SELECT FROM mdm_app_config_material($1))`, f.intent).Scan(&safe); err != nil || !safe {
		t.Fatalf("material exposed outside assigned route: %v", err)
	}
	queue := uuid.New()
	exec := func(sql string, args ...any) { t.Helper(); mustExec(ctx, t, app, sql, args...) }
	exec(`WITH c AS (INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES(gen_random_uuid(),gen_random_uuid()::text,'Settings','BREWMDM-SEALED:ApplicationConfiguration',now()+interval '1 hour') RETURNING id)
 INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,id,1,'queued' FROM c`, queue, f.enrol)
	const enqueue = `INSERT INTO mdm_app_config_commands(queue_id,enrolment_id,authentication_generation,bundle_identifier,intent_id,revision) SELECT $1,enrolment_id,authentication_generation,bundle_identifier,intent_id,desired_revision FROM mdm_app_config_targets`
	_, err := app.Exec(ctx, enqueue, queue)
	requireCheckViolation(t, err)
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='fixture'`)
	read(false, args...)
	exec(`UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id='fixture'`, f.generation)
	read(true, args...)
	otherRevision := uuid.New()
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) SELECT $1,declaration_id,jsonb_set(payload,'{AppStoreID}','"456"') FROM mdm_declaration_revisions WHERE id=$2`, otherRevision, f.revision)
	exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE current_revision_id=$2`, otherRevision, f.revision)
	read(false, args...)
	args[6] = otherRevision
	read(false, args...)
	exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE current_revision_id=$2`, f.revision, otherRevision)
	args[6] = f.revision
	read(true, args...)
	exec(`DELETE FROM mdm_declaration_assignments WHERE declaration_id=$1`, f.activation)
	read(false, args...)
	exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES(gen_random_uuid(),$1,$2)`, f.activation, f.enrol)
	exec(`UPDATE mdm_app_config_assignments SET removed_at=clock_timestamp(),removed_by_user_id=$1`, f.actor)
	read(false, args...)
	group := uuid.New()
	exec(`WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Fixture',1,$2,now(),now()) RETURNING id)
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT id,1,'Fixture',sha256('members'),$2,now() FROM g`, group, f.actor)
	exec(`INSERT INTO mdm_app_config_assignments(id,bundle_identifier,group_id,assigned_by_user_id) VALUES(gen_random_uuid(),'test.example.app',$1,$2)`, group, f.actor)
	read(false, args...)
	exec(`INSERT INTO device_group_enrolment_memberships(group_id,revision,enrolment_id) VALUES($1,1,$2)`, group, f.enrol)
	read(true, args...)
	exec(`INSERT INTO mdm_app_config_revisions(bundle_identifier,revision,created_by_user_id,nonce,ciphertext,tag) VALUES('test.example.app',2,$1,decode(repeat('03',12),'hex'),'sealed',decode(repeat('04',16),'hex'))`, f.actor)
	read(false, args...)
	exec(`UPDATE mdm_app_config_targets SET desired_revision=2`)
	args[4] = int64(2)
	read(true, args...)
	exec(`UPDATE mdm_app_config_targets SET ddm_conflict=false`)
	read(false, args...)
	exec(enqueue, queue)
	exec(`UPDATE mdm_app_config_targets SET ddm_conflict=true`)
	read(false, args...)
	args[0] = uuid.New()
	exec(`UPDATE mdm_app_config_targets SET intent_id=$1`, args[0])
	read(true, args...)
	exec(`UPDATE mdm_apps_books_enrolment_assignments SET removed_at=clock_timestamp()`)
	read(false, args...)
	f.verifyEpisode(t, h)
}

// Change one origin at a time in a rollback-only fixture. A profile activation
// is valid as-is. The legacy CHECK forbids a new profile-route app configuration,
// so simulate a pre-existing inconsistent row under that NOT VALID constraint.
// Restore the exact CHECK before querying the real reader as the application.
func (f episodeMaterial) rejectForeignOrigin(t *testing.T, h *testdb.Harness, member string, args []any) {
	t.Helper()
	ctx := t.Context()
	tx, err := h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if member == "configuration" {
		if _, err := tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `DO $$
DECLARE definition text;
BEGIN
 SELECT pg_get_constraintdef(oid) INTO STRICT definition FROM pg_constraint
 WHERE conrelid='public.mdm_declarations'::regclass AND conname='mdm_declarations_legacy_origin_check' AND NOT convalidated;
 ALTER TABLE public.mdm_declarations DROP CONSTRAINT mdm_declarations_legacy_origin_check;
 UPDATE public.mdm_declarations SET origin='profile_route' WHERE id=(SELECT declaration_id FROM public.mdm_apps_books_installs);
 EXECUTE 'ALTER TABLE public.mdm_declarations ADD CONSTRAINT mdm_declarations_legacy_origin_check ' || definition;
END $$`); err != nil {
			t.Fatal(err)
		}
	} else if _, err := tx.Exec(ctx, `UPDATE mdm_declarations SET origin='profile_route' WHERE id=$1`, f.activation); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL ROLE brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	var changed string
	if err := tx.QueryRow(ctx, `SELECT string_agg(declaration_class, ',') FROM mdm_declarations WHERE origin='profile_route' AND (id=$1 OR current_revision_id=$2)`, f.activation, f.revision).Scan(&changed); err != nil || changed != member {
		t.Fatalf("changed origin on %q, want %q: %v", changed, member, err)
	}
	var appRole, visible bool
	if err := tx.QueryRow(ctx, `SELECT current_user='brewmdm_app', EXISTS(SELECT FROM public.mdm_app_config_ddm_material($1,$2,$3,$4,$5,$6,$7))`, args...).Scan(&appRole, &visible); err != nil || !appRole || visible {
		t.Fatalf("foreign %s origin: application role=%t material visible=%t: %v", member, appRole, visible, err)
	}
}

func (f episodeMaterial) verifyEpisode(t *testing.T, h *testdb.Harness) {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	for _, sql := range []string{`INSERT INTO advisory_episode_gaps DEFAULT VALUES`, `UPDATE advisory_episode_gaps SET inconclusive_refresh_id=gen_random_uuid()`, `DELETE FROM advisory_episode_gaps`} {
		_, err := app.Exec(ctx, sql)
		requireReaderSetError(t, "episode authority", err, "42501", "", "")
	}
	const incomplete = `INSERT INTO advisory_package_assessments(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version,answer_incomplete)
 VALUES($1,$2,$3,'formula','homebrew/core','curl','1','provider-unavailable','example','curl','curated','example','1',true)`
	gap := uuid.New()
	mustExec(ctx, t, app, episodeRefreshSQL, gap)
	mustExec(ctx, t, app, incomplete, gap, f.device, f.observation)
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func(tx pgx.Tx) { _ = tx.Rollback(ctx) }(tx)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	attest := func(want bool) {
		t.Helper()
		var got bool
		if err := tx.QueryRow(ctx, `SELECT advisory_record_episode_gap($1,$2)`, f.detection, gap).Scan(&got); err != nil || got != want {
			t.Fatalf("episode attestation=%t want %t: %v", got, want, err)
		}
	}
	// Even an explicitly incomplete historical answer cannot be replayed by
	// writing this transaction's ID to the refresh header.
	attest(false)
	exec(`UPDATE advisory_refreshes SET episode_insert_xid=pg_current_xact_id() WHERE id=$1`, gap)
	attest(false)
	gap = uuid.New()
	exec(episodeRefreshSQL, gap)
	attest(false)
	exec(episodeAssessmentSQL, gap, f.device, f.observation, "zero-findings")
	attest(false)
	exec(`UPDATE advisory_package_assessments SET assessment_state='provider-unavailable',answer_incomplete=true WHERE refresh_id=$1`, gap)
	attest(false)
	gap = uuid.New()
	exec(`INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES($1,'osv','unavailable',now(),now(),now())`, gap)
	exec(incomplete, gap, f.device, f.observation)
	attest(false)
	gap = uuid.New()
	exec(episodeRefreshSQL, gap)
	exec(incomplete, gap, f.device, f.observation)
	exec(`INSERT INTO advisory_findings(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,source,mapping_confidence)
 VALUES($1,$2,$3,'formula','homebrew/core','curl','1','example','HIGH','[]','osv.dev','curated')`, gap, f.device, f.observation)
	attest(false)
	gap = uuid.New()
	exec(episodeRefreshSQL, gap)
	exec(incomplete, gap, f.device, f.observation)
	attest(true)
	attest(false)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	mustExec(ctx, t, app, `DELETE FROM advisory_package_assessments WHERE refresh_id=$1`, gap)
	var ok bool
	if err := app.QueryRow(ctx, `SELECT EXISTS(SELECT FROM advisory_episode_gaps WHERE detected_transition_sequence=$1 AND inconclusive_refresh_id=$2) AND (SELECT count(*)=1 FROM advisory_finding_transitions)`, f.detection, gap).Scan(&ok); err != nil || !ok {
		t.Fatalf("pruning changed the episode: %v", err)
	}
	checkRetention := func(days int, cutoff string) {
		t.Helper()
		mustExec(ctx, t, app, episodeRetentionSQL, days)
		mustExec(ctx, t, app, `SELECT sweep_advisory_finding_transitions($1::text::timestamptz,1)`, cutoff)
		if err := app.QueryRow(ctx, `SELECT EXISTS(SELECT FROM advisory_episode_gaps WHERE detected_transition_sequence=$1 AND inconclusive_refresh_id=$2)`, f.detection, gap).Scan(&ok); err != nil || !ok {
			t.Fatalf("premature expiry with retention=%d cutoff=%s: %v", days, cutoff, err)
		}
	}
	checkRetention(30, "infinity")
	// Only the migration fixture can age the database receipt. Zero days
	// disables expiry and the caller can request a more conservative cutoff.
	mustExec(ctx, t, h.MigrationPool(), `UPDATE advisory_episode_gaps SET recorded_at=now()-interval '31 days' WHERE inconclusive_refresh_id=$1`, gap)
	checkRetention(0, "infinity")
	checkRetention(32, "infinity")
	// The independent transition setting predates episode evidence. Exercise
	// the same service entry used by maintenance on both sides of the change.
	maintenance := retention.NewService(app, nil)
	sweep := func(wantGap bool) {
		t.Helper()
		cutoff, affected, err := maintenance.SweepFindingTransitions(ctx, 1)
		if err != nil || cutoff.IsZero() || affected != 0 {
			t.Fatalf("open episode sweep cutoff=%v affected=%d: %v", cutoff, affected, err)
		}
		var present bool
		if err := app.QueryRow(ctx, `SELECT EXISTS(SELECT FROM advisory_episode_gaps WHERE detected_transition_sequence=$1 AND inconclusive_refresh_id=$2)`, f.detection, gap).Scan(&present); err != nil || present != wantGap {
			t.Fatalf("gap present=%t want %t after maintenance: %v", present, wantGap, err)
		}
	}
	sweep(true)
	checkRetention(30, "-infinity")
	sweep(false)
	mustExec(ctx, t, app, `SELECT sweep_advisory_finding_transitions(now()-interval '30 days',1)`)
	if err := app.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM advisory_episode_gaps) AND EXISTS(SELECT FROM advisory_finding_transitions WHERE transition_sequence=$1)`, f.detection).Scan(&ok); err != nil || !ok {
		t.Fatalf("gap expiry changed open detection: %v", err)
	}

	// Closing a detection must not provide a second path around expiry via
	// the parent FK. After expiry the original head-first sweep still applies.
	gap = uuid.New()
	tx, err = app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func(tx pgx.Tx) { _ = tx.Rollback(ctx) }(tx)
	exec(episodeRefreshSQL, gap)
	exec(incomplete, gap, f.device, f.observation)
	attest(true)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	resolution := uuid.New()
	mustExec(ctx, t, app, episodeRefreshSQL, resolution)
	mustExec(ctx, t, app, `INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,resolution_reason,installed_versions,occurred_at)
 VALUES($1,$2,'formula','homebrew/core','curl','example','resolved','no_longer_reported','["1"]',now())`, resolution, f.device)
	checkRetention(30, "infinity")
	mustExec(ctx, t, h.MigrationPool(), `UPDATE advisory_episode_gaps SET recorded_at=now()-interval '31 days' WHERE inconclusive_refresh_id=$1`, gap)
	var swept int64
	if err := app.QueryRow(ctx, `SELECT sweep_advisory_finding_transitions(now()+interval '1 day',1)`).Scan(&swept); err != nil || swept != 1 {
		t.Fatalf("expired closed detection sweep=%d: %v", swept, err)
	}
	if err := app.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM advisory_episode_gaps) AND NOT EXISTS(SELECT FROM advisory_finding_transitions WHERE transition_sequence=$1) AND EXISTS(SELECT FROM advisory_finding_transitions WHERE refresh_id=$2 AND transition_kind='resolved')`, f.detection, resolution).Scan(&ok); err != nil || !ok {
		t.Fatalf("closed detection sweep lost the resolution: %v", err)
	}
}
