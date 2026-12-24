package schema_test

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const issuerNoticesPredecessor = "cd20283446e2ef5a1abf80ecea681d11cbb2462c81838760febdb224b8d28eff"

// Migration 287 stores the enrolment CA notices (#4359, #4416) and lets a
// service account script take parameters (#2938). Certificates noted before it
// each gain their own id, because a notification names its record by uuid. A Run
// now or a retry has no interval, and its permit no longer needs one (#2938).
func TestIssuerNoticesMigration287(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "287" })
	if index < 1 || current.Steps[index-1].ID != "286" || current.Steps[index].FromDigest != issuerNoticesPredecessor {
		t.Fatal("missing issuer notices transition from 286 to 287")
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

	actor, issuer, script := uuid.New(), uuid.New(), uuid.New()
	mustExec(ctx, t, migration, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	mustExec(ctx, t, app, `INSERT INTO mdm_enrolment_issuers(id,kind,state,display_name,url_scheme,url_host,
 connection_dek_generation,connection_aad_version,connection_nonce,connection_ciphertext,connection_tag,
 trust_anchor_der,trust_anchor_sha256,trust_not_after,saved_by_user_id,saved_at)
 VALUES($1,'external-scep','draft','Fixture CA','https','ca.example.test',1,1,$2,$3,$4,$5,$6,clock_timestamp()+interval '1 year',$7,clock_timestamp())`,
		issuer, make([]byte, 12), []byte{1}, make([]byte, 16), []byte{0x30}, make([]byte, 32), actor)
	const leaf = `INSERT INTO mdm_enrolment_issuer_unrecorded_leaves(certificate_sha256,issuer_id,serial,not_after,cause)
 VALUES($1,$2,$3,clock_timestamp()+interval '1 year','refused-leaf')`
	mustExec(ctx, t, app, leaf, digest("first"), issuer, []byte{1})
	mustExec(ctx, t, app, leaf, digest("second"), issuer, []byte{2})
	mustExec(ctx, t, app, `INSERT INTO managed_scripts(id,name,created_by_user_id,created_at,latest_revision) VALUES($1,'Fixture script',$2,now(),1)`, script, actor)
	revise := func(revision int, executionContext, parameters string) error {
		return exec(`INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
 VALUES($1,$2,'zsh',$3,'fixture',$4::jsonb,1000,1000,$5,now())`, script, revision, executionContext, parameters, actor)
	}
	const parameters, contextCheck = `[{"name":"LEVEL","value":"1"}]`, "managed_script_revisions_execution_context_check"
	requireReaderSetError(t, "service account parameters before the migration", revise(1, "daemon-non-root", parameters), "23514", contextCheck, "")
	wantCode(t, "service account script without parameters", revise(1, "daemon-non-root", "[]"), "")

	// The device has a current policy revision and an open request of each kind,
	// so only the interval rule can refuse these permits.
	reader := newPersistedReaderSetFixture(t, h)
	library, runNow, retry := uuid.New(), uuid.New(), uuid.New()
	issueScripts(t, reader, actor, library)
	mustExec(ctx, t, app, `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,expires_at)
 VALUES($1,$3,1,$4,'run-now',$5,now(),now()+interval '2 hours'),($2,$3,1,$4,'retry',NULL,now(),now()+interval '2 hours')`, runNow, retry, library, reader.deviceID, actor)
	permit := func(id uuid.UUID, trigger string, interval *int) error {
		return exec(`INSERT INTO managed_script_permits(device_id,effective_revision,script_id,source_id,script_revision,purpose,trigger_kind,interval_seconds,expires_at)
 VALUES($1,1,$2,$3,1,'library',$4,$5,now()+interval '1 hour')`, reader.deviceID, id, library, trigger, interval)
	}
	// PostgreSQL chose this name, so the refusal also proves which rule 287 drops.
	const oldInterval, newInterval = "managed_script_permits_check", "managed_script_permits_interval_check"
	requireReaderSetError(t, "Run now without an interval before the migration", permit(runNow, "run-now", nil), "23514", oldInterval, "")
	requireReaderSetError(t, "retry without an interval before the migration", permit(retry, "retry", nil), "23514", oldInterval, "")

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}

	t.Run("service account parameters", func(t *testing.T) {
		wantCode(t, "service account script with parameters", revise(2, "daemon-non-root", parameters), "")
		wantCode(t, "signed-in user script with parameters", revise(3, "signed-in-user", parameters), "")
		requireReaderSetError(t, "unknown context", revise(4, "root", "[]"), "23514", contextCheck, "")
		wantCode(t, "parameters that are not a list", revise(4, "daemon-non-root", "{}"), "23514")
	})

	t.Run("script permit intervals", func(t *testing.T) {
		hour, zero := 3600, 0
		requireReaderSetError(t, "Run now with an interval", permit(runNow, "run-now", &hour), "23514", newInterval, "")
		requireReaderSetError(t, "retry with an interval", permit(retry, "retry", &hour), "23514", newInterval, "")
		requireReaderSetError(t, "assignment with a zero interval", permit(library, "assignment", &zero), "23514", newInterval, "")
		wantCode(t, "Run now without an interval", permit(runNow, "run-now", nil), "")
		wantCode(t, "retry without an interval", permit(retry, "retry", nil), "")
		mustExec(ctx, t, migration, `DELETE FROM managed_script_permits WHERE script_id=$1`, library)
		wantCode(t, "assignment with an interval", permit(library, "assignment", &hour), "")
	})

	t.Run("issuer outages", func(t *testing.T) {
		const raise = `INSERT INTO mdm_enrolment_issuer_outages(issuer_id,cause,failures) VALUES($1,$2,$3)`
		wantCode(t, "unknown cause", exec(raise, issuer, "other", 3), "23514")
		wantCode(t, "no failures", exec(raise, issuer, "timeout", 0), "23514")
		wantCode(t, "unknown issuer", exec(raise, uuid.New(), "timeout", 3), "23503")
		wantCode(t, "raise", exec(raise, issuer, "timeout", 3), "")
		requireReaderSetError(t, "second open outage", exec(raise, issuer, "dns", 4), "23505", "mdm_enrolment_issuer_outages_one_open", "")
		wantCode(t, "application edits the cause", exec(`UPDATE mdm_enrolment_issuer_outages SET cause='dns'`), "42501")
		wantCode(t, "clear", exec(`UPDATE mdm_enrolment_issuer_outages SET cleared_at=clock_timestamp() WHERE cleared_at IS NULL`), "")
		wantCode(t, "raise again after it cleared", exec(raise, issuer, "dns", 3), "")
		wantCode(t, "application deletes an outage", exec(`DELETE FROM mdm_enrolment_issuer_outages`), "42501")
		// An outage takes every cause that issuer health can record.
		if got := count(`WITH checks AS (SELECT conrelid::regclass::text AS relation,
  array(SELECT m[1] FROM regexp_matches(pg_get_constraintdef(oid),'''([a-z-]+)''::text','g') m ORDER BY 1) AS causes
  FROM pg_constraint WHERE contype='c' AND conrelid IN ('public.mdm_enrolment_issuer_outages'::regclass,'public.mdm_enrolment_issuer_health'::regclass)
   AND pg_get_constraintdef(oid) LIKE '%leaf-shape%')
 SELECT count(*) FROM checks a JOIN checks b ON a.relation<b.relation AND a.causes=b.causes WHERE cardinality(a.causes)=15`); got != 1 {
			t.Error("outage and health causes differ")
		}
	})

	t.Run("certificates to revoke", func(t *testing.T) {
		if got := count(`SELECT count(DISTINCT id) FROM mdm_enrolment_issuer_unrecorded_leaves WHERE certificate_sha256 IN ($1,$2)`, digest("first"), digest("second")); got != 2 {
			t.Errorf("certificates noted before the migration have %d ids, want 2", got)
		}
		wantCode(t, "note a certificate", exec(leaf, digest("third"), issuer, []byte{3}), "")
		requireReaderSetError(t, "reuse an id", exec(`INSERT INTO mdm_enrolment_issuer_unrecorded_leaves(certificate_sha256,issuer_id,serial,not_after,cause,id)
 SELECT $1::bytea,issuer_id,serial,not_after,cause,id FROM mdm_enrolment_issuer_unrecorded_leaves WHERE certificate_sha256=$2`, digest("fourth"), digest("third")),
			"23505", "mdm_enrolment_issuer_unrecorded_leaves_id_key", "")
		wantCode(t, "application changes an id", exec(`UPDATE mdm_enrolment_issuer_unrecorded_leaves SET id=gen_random_uuid()`), "42501")
		if got := count(`SELECT count(*) FROM pg_index WHERE indexrelid='public.mdm_scep_identities_external_idx'::regclass AND indisvalid
 AND pg_get_expr(indpred,indrelid)='(issuer_id IS NOT NULL)'`); got != 1 {
			t.Error("the external identity index is missing or covers other identities")
		}
	})

	t.Run("chain expiry alarms", func(t *testing.T) {
		const alarm = `INSERT INTO mdm_enrolment_chain_expiry_alarms(certificate_sha256,authority,subject,expires_at,transition,recorded_at)
 VALUES($1,$2,'CN=Fixture root',$3::text::timestamptz,$4,now())`
		const expiry = "2027-01-02T03:04:00Z"
		wantCode(t, "short digest", exec(alarm, make([]byte, 31), "built-in", expiry, "expiring"), "23514")
		wantCode(t, "unknown authority", exec(alarm, digest("root"), "other", expiry, "expiring"), "23514")
		wantCode(t, "unknown transition", exec(alarm, digest("root"), "built-in", expiry, "renewed"), "23514")
		wantCode(t, "no real expiry", exec(alarm, digest("root"), "built-in", "infinity", "expiring"), "23514")
		wantCode(t, "built-in certificate", exec(alarm, digest("root"), "built-in", expiry, "expiring"), "")
		wantCode(t, "external certificate", exec(alarm, digest("external"), "external", expiry, "expired"), "")
		wantCode(t, "second alarm for a certificate", exec(alarm, digest("root"), "built-in", expiry, "expired"), "23505")
		wantCode(t, "application edits an alarm", exec(`UPDATE mdm_enrolment_chain_expiry_alarms SET transition='expired'`), "42501")
		wantCode(t, "application deletes an alarm", exec(`DELETE FROM mdm_enrolment_chain_expiry_alarms`), "42501")
	})

	if got := count(`SELECT count(*) FROM notification_event_catalogue WHERE event_type IN ('mdm.enrolment-issuer.unavailable','mdm.enrolment-issuer.revocation-due')`); got != 2 {
		t.Errorf("catalogued issuer notices = %d, want 2", got)
	}
}
