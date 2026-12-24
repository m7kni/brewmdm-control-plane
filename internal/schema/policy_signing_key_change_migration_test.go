package schema_test

import (
	"bytes"
	"slices"
	"testing"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

const (
	policyKeyChangeStep        = "294"
	policyKeyChangePredecessor = "0dafb7986b88e71659ed672fd218ddaf0e44c4040d6adcef6ce8f2ba4cf17fe8"
)

// The upgrade keeps the signing key and every other stored byte of it.
func TestPolicySigningKeyChangeMigrationKeepsTheKey(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == policyKeyChangeStep })
	if index < 1 || current.Steps[index].FromDigest != policyKeyChangePredecessor {
		t.Fatalf("missing policy signing key transition %s", policyKeyChangeStep)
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
	if _, err := h.AdminPool().Exec(ctx, `INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,decode(repeat('01',65),'hex'),decode(repeat('02',32),'hex'),1,decode(repeat('03',12),'hex'),decode(repeat('04',32),'hex'),decode(repeat('05',16),'hex'),'active',clock_timestamp()
		FROM brewmdm_instance_identity WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	stored := func() (row string) {
		t.Helper()
		if err := h.AdminPool().QueryRow(ctx, `SELECT to_jsonb(k)::text FROM policy_signing_roots k`).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	before := stored()

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	if after := stored(); after != before {
		t.Fatal("the upgrade changed the stored signing key")
	}
	// A key that still signs keeps its sealed private key.
	if _, err := h.AdminPool().Exec(ctx, `UPDATE policy_signing_roots SET state='retiring',ciphertext=NULL,nonce=NULL,tag=NULL`); err == nil {
		t.Fatal("a signing key was stored without its private key")
	}
}
