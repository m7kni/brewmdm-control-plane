package schema_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestMDMBetaRevisionBindingsMigrationFromExactPredecessor(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("CREATE TABLE mdm_beta_revision_bindings")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable predecessor precedes the beta revision bindings step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the beta revision bindings step predecessor is not the exact preceding schema")
	}

	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)

	h.Reset(t)
	fpApply(ctx, t, h, prior)
	pool := h.MigrationPool()
	var existed bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('public.mdm_beta_revision_bindings') IS NOT NULL
 OR to_regclass('public.mdm_beta_declaration_issuances') IS NOT NULL`).Scan(&existed); err != nil || existed {
		t.Fatalf("predecessor already contains beta revision binding tables: existed=%v err=%v", existed, err)
	}

	// Seed an existing pre-migration private publication row and confirm it
	// survives upgrade intact and enforces receipt immutability afterwards.
	choiceID := uuid.New()
	materialID := uuid.New()
	credRev := uuid.New()
	originalReceipt := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_beta_publication_choices
 (id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period)
 VALUES($1,'mig-server',$2,'SYNTHETICMIG01','mig-profile','macOS','mig-period')`, choiceID, credRev); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_beta_publication_material
 (id,server_id,credential_revision,operating_system,seeding_period,dek_generation,aad_version,nonce,ciphertext,tag)
 VALUES($1,'mig-server',$2,'macOS','mig-period',1,1,$3,$4,$5)`,
		materialID, credRev, bytes.Repeat([]byte{0x11}, 12), []byte("mig-sealed"), bytes.Repeat([]byte{0x22}, 16)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_beta_private_publications(choice_id,material_id,assignment_receipt_id)
 VALUES($1,$2,$3)`, choiceID, materialID, originalReceipt); err != nil {
		t.Fatal(err)
	}

	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}

	// Original receipt survived upgrade untouched.
	var retainedReceipt uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT assignment_receipt_id FROM mdm_beta_private_publications
 WHERE choice_id=$1 AND material_id=$2`, choiceID, materialID).Scan(&retainedReceipt); err != nil || retainedReceipt != originalReceipt {
		t.Fatalf("original receipt drifted across migration: got=%v want=%v err=%v", retainedReceipt, originalReceipt, err)
	}

	// Drifting receipt insert is refused by trigger while leaving original intact.
	app := h.ApplicationPool()
	_, driftErr := app.Exec(ctx, `INSERT INTO mdm_beta_private_publications(choice_id,material_id,assignment_receipt_id)
 VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, choiceID, materialID, uuid.New())
	var pgErr *pgconn.PgError
	if driftErr == nil || !errors.As(driftErr, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "mdm_beta_private_publications_receipt_immutable" {
		t.Fatalf("expected receipt drift refusal, got %v", driftErr)
	}

	// Verify narrow least-privilege grants for brewmdm_app and PUBLIC revocation.
	for _, table := range []string{"mdm_beta_revision_bindings", "mdm_beta_declaration_issuances"} {
		var sel, ins, upd, del, pub bool
		if err := pool.QueryRow(ctx, `SELECT
 has_table_privilege('brewmdm_app',$1,'SELECT'),
 has_table_privilege('brewmdm_app',$1,'INSERT'),
 has_table_privilege('brewmdm_app',$1,'UPDATE'),
 has_table_privilege('brewmdm_app',$1,'DELETE'),
 has_table_privilege('public',$1,'SELECT') OR has_table_privilege('public',$1,'INSERT')`, table).Scan(&sel, &ins, &upd, &del, &pub); err != nil {
			t.Fatal(err)
		}
		if !sel || !ins || upd || del || pub {
			t.Fatalf("%s privileges: sel=%v ins=%v upd=%v del=%v pub=%v", table, sel, ins, upd, del, pub)
		}
	}
	var pubSelect, cipherSelect bool
	if err := pool.QueryRow(ctx, `SELECT
 has_table_privilege('brewmdm_app','mdm_beta_private_publications','SELECT'),
 has_column_privilege('brewmdm_app','mdm_beta_publication_material','ciphertext','SELECT')`).Scan(&pubSelect, &cipherSelect); err != nil {
		t.Fatal(err)
	}
	if pubSelect || cipherSelect {
		t.Fatalf("sealed beta custody widened to brewmdm_app: publications_select=%v ciphertext_select=%v", pubSelect, cipherSelect)
	}
	for _, fn := range []string{
		"mdm_beta_private_publication_reject_receipt_drift()",
		"mdm_beta_revision_binding_enforce_invariants()",
		"mdm_beta_revision_binding_reject_mutation()",
		"mdm_beta_declaration_issuance_enforce_invariants()",
		"mdm_beta_declaration_issuance_reject_mutation()",
	} {
		var pubExec bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM pg_proc p, aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a
 WHERE p.oid=$1::regprocedure AND a.grantee=0)`, fn).Scan(&pubExec); err != nil {
			t.Fatal(err)
		}
		if pubExec {
			t.Fatalf("PUBLIC retains EXECUTE on %s", fn)
		}
	}
}
