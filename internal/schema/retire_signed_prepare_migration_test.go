package schema_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestRetireSignedPrepareUpgrade(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "317")
	target := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, before)
	pool := h.MigrationPool()
	// Use the isolated seeder for the references to unrelated user and group trees.
	token, use, event := uuid.New(), uuid.New(), uuid.New()
	if err := alone(t, h, `INSERT INTO preauthorized_enrollment_authorizations
   (id,mint_batch_id,instance_id,lookup_key_version,lookup_mac,minted_by_user_id,minted_by_session_id,
    endpoint_update_variant,target_group_id,created_at,expires_at,maximum_uses,use_count)
   VALUES($1,gen_random_uuid(),gen_random_uuid(),1,sha256(uuid_send($1)),gen_random_uuid(),gen_random_uuid(),
    'test',gen_random_uuid(),now(),now()+interval '1 hour',3,1)`, token); err != nil {
		t.Fatal(err)
	}
	if err := alone(t, h, `INSERT INTO preauthorized_enrollment_authorization_uses
  (id,authorization_id,target_group_id,state,key_fingerprint,reserved_at,key_possession_verified_at,consumed_at)
  SELECT $1,id,target_group_id,'consumed',sha256('fixture'),now(),now(),now()
  FROM preauthorized_enrollment_authorizations WHERE id=$2`, use, token); err != nil {
		t.Fatal(err)
	}
	mustExec(ctx, t, pool, `INSERT INTO preauthorized_enrollment_prepare_audit_events
   (id,authorization_id,authorization_use_id,event_type,occurred_at) VALUES($1,$2,$3,'consumed',now())`, event, token, use)
	// This application connection belongs to the version deployed before the
	// drop. Use it on both sides to exercise a running server's durable queries.
	app, err := h.ApplicationPool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Release()
	checkLedger := func() {
		t.Helper()
		var preserved bool
		var pin []byte
		if err := app.QueryRow(ctx, `SELECT repair_key_fingerprint FROM preauthorized_enrollment_authorizations WHERE id=$1 FOR UPDATE`, token).Scan(&pin); err != nil || pin != nil {
			t.Fatalf("running server read token: %v", err)
		}
		if err := app.QueryRow(ctx, `SELECT a.use_count=1 AND a.maximum_uses=3 AND u.state='consumed'
   AND u.key_fingerprint=sha256('fixture') AND e.event_type='consumed'
   FROM preauthorized_enrollment_authorizations a
   JOIN preauthorized_enrollment_authorization_uses u ON u.authorization_id=a.id
   JOIN preauthorized_enrollment_prepare_audit_events e ON e.authorization_id=a.id AND e.authorization_use_id=u.id
   WHERE a.id=$1 AND u.id=$2 AND e.id=$3`, token, use, event).Scan(&preserved); err != nil || !preserved {
			t.Fatalf("reusable use and audit: %v, %v", preserved, err)
		}
	}
	checkLedger()
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	checkLedger()
	for _, name := range []string{"preauthorized_enrollment_prepare_outcomes", "preauthorized_enrollment_repair_links", "preauthorized_enrollment_response_signing_keys"} {
		var gone bool
		if err := app.QueryRow(ctx, `SELECT to_regclass($1) IS NULL`, "public."+name).Scan(&gone); err != nil || !gone {
			t.Fatalf("retired table %s: gone=%v, %v", name, gone, err)
		}
	}
	if err := appschema.Apply(ctx, pool, before); !errors.Is(err, appschema.ErrSchemaMismatch) {
		t.Fatalf("old server startup on upgraded database: %v", err)
	}
	checkLedger()
}

func TestRetireSignedPrepareRefusesPopulatedTables(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "317")
	target := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, before)
	pool := h.MigrationPool()
	// Exercise each refusal in isolation, even where the usual foreign keys
	// would also require a row in another retired table.
	for _, fixture := range []struct{ name, insert string }{
		{"preauthorized_enrollment_response_signing_keys", `INSERT INTO preauthorized_enrollment_response_signing_keys
   (epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
   VALUES(1,gen_random_uuid(),repeat('x',65)::bytea,sha256('key'),1,repeat('x',12)::bytea,'sealed',repeat('x',16)::bytea,'retained',now())`},
		{"preauthorized_enrollment_prepare_outcomes", `INSERT INTO preauthorized_enrollment_prepare_outcomes
   (authorization_id,instance_id,key_fingerprint,public_key,prepare_attempt_nonce,key_material_version,request_equality_mac,
   first_request_equality_mac,endpoint_update_variant,proposed_name,prepare_outcome,disposition,response_signing_epoch,created_at,updated_at)
   VALUES(gen_random_uuid(),gen_random_uuid(),sha256('device'),repeat('x',65)::bytea,sha256('nonce'),1,sha256('request'),sha256('request'),
   'test','Fixture','binding-committed','terminal-consumed',1,now(),now())`},
		{"preauthorized_enrollment_repair_links", `INSERT INTO preauthorized_enrollment_repair_links
   (id,old_authorization_id,successor_authorization_id,key_fingerprint,owner_user_id,created_at)
   VALUES(gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),sha256('device'),gen_random_uuid(),now())`},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			if err := alone(t, h, fixture.insert); err != nil {
				t.Fatal(err)
			}
			table := pgx.Identifier{"public", fixture.name}.Sanitize()
			snapshot := func() string {
				t.Helper()
				var row string
				if err := pool.QueryRow(ctx, "SELECT to_jsonb(r)::text FROM "+table+" r").Scan(&row); err != nil {
					t.Fatal(err)
				}
				return row
			}
			saved := snapshot()
			t.Run("lock_before_row_check", func(t *testing.T) {
				// A reader permits the emptiness check but conflicts with ACCESS
				// EXCLUSIVE. Without the early lock, the row triggers 55000 before
				// DROP TABLE can take its own lock.
				reader, err := pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = reader.Rollback(ctx) }()
				if _, err := reader.Exec(ctx, "SELECT 1 FROM "+table+" LIMIT 1"); err != nil {
					t.Fatal(err)
				}
				err = appschema.ApplyWithBounds(ctx, pool, target, appschema.Bounds{
					Lock: 200 * time.Millisecond, Statement: 10 * time.Second, Apply: 20 * time.Second,
				})
				var lock *pgconn.PgError
				if !errors.As(err, &lock) || lock.Code != "55P03" {
					t.Fatalf("expected lock timeout before checking %s, got %v", table, err)
				}
			})
			err := appschema.Apply(ctx, pool, target)
			var refusal *pgconn.PgError
			if !errors.As(err, &refusal) || refusal.Code != "55000" || refusal.ConstraintName != "retired_signed_prepare_empty" ||
				!strings.Contains(refusal.Message, fixture.name) || !strings.Contains(refusal.Message, "migration 316") ||
				!strings.Contains(refusal.Message, "brewmdm_schema_migrations") ||
				!strings.Contains(refusal.Message, "back up") {
				t.Fatalf("expected refusal naming the table and next action, got %v", err)
			}
			assertMigrationState(ctx, t, h, before, index)
			if snapshot() != saved {
				t.Fatal("refused upgrade changed the retained row")
			}
			mustExec(ctx, t, pool, "DELETE FROM "+table)
		})
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
}

// A server that already stopped looking up repair links still calls the
// database eraser while running on the schema before the drop.
func TestRetireSignedPrepareLiveRepairBlocksErasure(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "317")
	target := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, before)
	pool := h.MigrationPool()
	owner, device, link := uuid.New(), uuid.New(), uuid.New()
	mustExec(ctx, t, pool, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, owner)
	mustExec(ctx, t, pool, `INSERT INTO managed_endpoints
		(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,revoked_at,platform,homebrew_prefix)
		VALUES($1,'Repair fixture','test','revoked',$2,now(),now(),'macos','/opt/homebrew')`, device, owner)
	// Isolate the repair. No authorisation use can account for the refusal.
	if err := alone(t, h, `INSERT INTO preauthorized_enrollment_repair_links
		(id,old_authorization_id,successor_authorization_id,key_fingerprint,owner_user_id,old_endpoint_id,created_at)
		VALUES($1,gen_random_uuid(),gen_random_uuid(),sha256('device'),$2,$3,now())`, link, owner, device); err != nil {
		t.Fatal(err)
	}
	erase := func() error {
		_, err := h.ApplicationPool().Exec(ctx, `SELECT public.erase_revoked_device($1)`, device)
		return err
	}
	var refusal *pgconn.PgError
	if err := erase(); !errors.As(err, &refusal) || refusal.Code != "23514" || refusal.ConstraintName != "device_erasure_recovery_open" {
		t.Fatalf("expected the database recovery guard to refuse erasure, got %v", err)
	}
	var held bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM preauthorized_enrollment_repair_links r
		JOIN managed_endpoints e ON e.id=r.old_endpoint_id WHERE r.id=$1 AND e.id=$2 AND e.status='revoked')`, link, device).Scan(&held); err != nil || !held {
		t.Fatalf("refused erasure lost the predecessor: held=%v, %v", held, err)
	}
	// Remove only this synthetic obstacle. The same call must now succeed
	// against the replacement function without any signed prepare stores.
	mustExec(ctx, t, pool, `DELETE FROM preauthorized_enrollment_repair_links WHERE id=$1`, link)
	fingerprinttest.Apply(ctx, t, h, target)
	if err := erase(); err != nil {
		t.Fatalf("erase after dropping empty stores: %v", err)
	}
	var gone bool
	if err := pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM managed_endpoints WHERE id=$1)`, device).Scan(&gone); err != nil || !gone {
		t.Fatalf("endpoint survived erasure: gone=%v, %v", gone, err)
	}
}
