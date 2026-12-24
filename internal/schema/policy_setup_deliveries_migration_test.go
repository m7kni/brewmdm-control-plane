package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestPolicySetupDeliveriesMigration(t *testing.T) {
	ctx := t.Context()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("CREATE TABLE policy_setup_deliveries"))
	})
	if index < 1 {
		t.Fatal("missing scoped-policy-delivery migration after an immutable predecessor")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	app := h.ApplicationPool()
	owner, endpoint, enrolment, generation, baseline, oldAck := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO users (id,role,state) VALUES ($1,'owner','active')`, owner); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := app.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		VALUES($1,'Setup delivery migration fixture','test','active',$2,now(),'macos','/opt/homebrew')`, endpoint, owner)
	exec(`INSERT INTO policy_signing_roots (epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',now() FROM brewmdm_instance_identity`, bytes.Repeat([]byte{1}, 65), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 12), bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 16))
	exec(`INSERT INTO policy_baselines (id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		VALUES($1,1,$2,now(),1,'fixture',sha256('fixture'::bytea))`, baseline, owner)
	exec(`INSERT INTO policy_delivery_records (endpoint_id,effective_revision,baseline_revision,delivered_at,setup_enrolment_id,setup_authentication_generation)
		VALUES($1,7,1,now(),$2,$3)`, endpoint, enrolment, generation)
	exec(`INSERT INTO policy_application_acknowledgements (acknowledgement_id,endpoint_id,effective_revision,outcome,occurred_at_wire,occurred_at,received_at,setup_enrolment_id,setup_authentication_generation)
		VALUES($1,$2,7,'applied','2026-08-12T10:15:30Z','2026-08-12T10:15:30Z',now(),$3,$4)`, oldAck, endpoint, enrolment, generation)
	evidence := func(after bool) string {
		t.Helper()
		var row string
		if err := app.QueryRow(ctx, `SELECT d.xmin::text || to_jsonb(d)::text || a.xmin::text || (to_jsonb(a)-'policy_delivery_id')::text
			FROM policy_delivery_records d JOIN policy_application_acknowledgements a USING(endpoint_id,effective_revision)
			WHERE a.acknowledgement_id=$1`, oldAck).Scan(&row); err != nil {
			t.Fatalf("read retained evidence (after migration: %t): %v", after, err)
		}
		return row
	}
	before := evidence(false)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if evidence(true) != before {
		t.Fatal("247 rewrote the first delivery or legacy receipt")
	}
	var nullLink bool
	var scoped, publicGrants int
	if err := app.QueryRow(ctx, `SELECT (SELECT policy_delivery_id IS NULL FROM policy_application_acknowledgements WHERE acknowledgement_id=$1),
		(SELECT count(*) FROM policy_setup_deliveries),
		(SELECT count(*) FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) acl
		 WHERE c.oid='policy_setup_deliveries'::regclass AND acl.grantee=0)`, oldAck).Scan(&nullLink, &scoped, &publicGrants); err != nil || !nullLink || scoped != 0 || publicGrants != 0 {
		t.Fatalf("upgrade added legacy link, scoped rows or public privileges: %v", err)
	}
	newID := uuid.New()
	const insertScoped = `INSERT INTO policy_setup_deliveries (delivery_id,endpoint_id,effective_revision,enrolment_id,authentication_generation,delivered_at)
		VALUES($1,$2,$3,$4,$5,now())`
	exec(insertScoped, newID, endpoint, 7, enrolment, generation)
	mustRefuse := func(code, sql string, args ...any) {
		t.Helper()
		_, err := app.Exec(ctx, sql, args...)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Fatalf("app write should fail with SQLSTATE %s: %v", code, err)
		}
	}
	mustRefuse("23505", insertScoped, uuid.New(), endpoint, 7, enrolment, generation)
	mustRefuse("23514", insertScoped, uuid.Nil, endpoint, 7, enrolment, generation)
	mustRefuse("23514", insertScoped, uuid.New(), endpoint, 7, uuid.Nil, generation)
	mustRefuse("23514", insertScoped, uuid.New(), endpoint, 7, enrolment, uuid.Nil)
	mustRefuse("23503", insertScoped, uuid.New(), endpoint, 8, enrolment, generation)
	const insertLinked = `INSERT INTO policy_application_acknowledgements (acknowledgement_id,endpoint_id,effective_revision,outcome,occurred_at_wire,occurred_at,received_at,policy_delivery_id,setup_enrolment_id,setup_authentication_generation)
		VALUES($1,$2,$3,'applied','2026-08-12T10:15:30Z','2026-08-12T10:15:30Z',now(),$4,$5,$6)`
	mustRefuse("23503", insertLinked, uuid.New(), endpoint, 8, newID, nil, nil)
	mustRefuse("23514", insertLinked, uuid.New(), endpoint, 7, newID, enrolment, generation)
	newAck := uuid.New()
	exec(insertLinked, newAck, endpoint, 7, newID, nil, nil)
	mustRefuse("42501", `UPDATE policy_setup_deliveries SET delivered_at=now() WHERE delivery_id=$1`, newID)
	mustRefuse("42501", `DELETE FROM policy_setup_deliveries WHERE delivery_id=$1`, newID)
	mustRefuse("42501", `UPDATE policy_application_acknowledgements SET policy_delivery_id=$2 WHERE acknowledgement_id=$1`, oldAck, newID)
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM policy_delivery_records WHERE endpoint_id=$1 AND effective_revision=7`, endpoint); err != nil {
		t.Fatal(err)
	}
	var legacyRemaining, scopedRemaining, linkedRemaining bool
	if err := app.QueryRow(ctx, `SELECT
		EXISTS(SELECT 1 FROM policy_application_acknowledgements WHERE acknowledgement_id=$1 AND policy_delivery_id IS NULL),
		EXISTS(SELECT 1 FROM policy_setup_deliveries WHERE delivery_id=$2),
		EXISTS(SELECT 1 FROM policy_application_acknowledgements WHERE acknowledgement_id=$3)`, oldAck, newID, newAck).Scan(&legacyRemaining, &scopedRemaining, &linkedRemaining); err != nil || !legacyRemaining || scopedRemaining || linkedRemaining {
		t.Fatalf("first-delivery purge did not cascade only through scoped evidence: %v", err)
	}
}
