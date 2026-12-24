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

func TestPolicyBundleReaderCapabilitySetMigration(t *testing.T) {
	ctx := t.Context()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == "147" })
	if index < 0 {
		t.Fatal("missing policy bundle reader-set migration 147")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)

	app := h.ApplicationPool()
	endpointID, ownerID, baselineID := uuid.New(), uuid.New(), uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1,'owner','active')`, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at)
		VALUES ($1, 'Reader set predecessor', 'test', 'active', $2, now())`, endpointID, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO policy_signing_roots (epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version, nonce, ciphertext, tag, state, created_at)
		SELECT 1, instance_id, $1, $2, 1, $3, $4, $5, 'active', now() FROM brewmdm_instance_identity`, bytes.Repeat([]byte{1}, 65), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 12), bytes.Repeat([]byte{4}, 32), bytes.Repeat([]byte{5}, 16)); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO policy_baselines (id, revision, activated_by_owner_user_id, activated_at, signing_epoch, canonical_payload, canonical_payload_digest)
		VALUES ($1, 1, $2, now(), 1, $3, $4)`, baselineID, ownerID, []byte("fixture canonical payload"), bytes.Repeat([]byte{6}, 32)); err != nil {
		t.Fatal(err)
	}
	payloadDigest, envelopeDigest, transport, transportDigest := bytes.Repeat([]byte{6}, 32), bytes.Repeat([]byte{7}, 32), []byte{0, 0xff, 0x01}, bytes.Repeat([]byte{8}, 32)
	if _, err := app.Exec(ctx, `INSERT INTO policy_effective_bundles
		(device_id, effective_revision, baseline_revision, signing_epoch, issued_at, canonical_payload_digest, authenticated_envelope_digest, transport, transport_digest)
		VALUES ($1, 7, 1, 1, now(), $2, $3, $4, $5)`, endpointID, payloadDigest, envelopeDigest, transport, transportDigest); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO policy_device_heads (device_id, highest_effective_revision) VALUES ($1, 7)`, endpointID); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO policy_delivery_records (endpoint_id, effective_revision, baseline_revision, delivered_at) VALUES ($1, 7, 1, now())`, endpointID); err != nil {
		t.Fatal(err)
	}
	readEvidence := func() string {
		t.Helper()
		var evidence string
		if err := app.QueryRow(ctx, `SELECT b.xmin::text || (to_jsonb(b) - 'reader_capability_set_digest')::text || h.xmin::text || to_jsonb(h)::text || d.xmin::text || to_jsonb(d)::text
			FROM policy_effective_bundles AS b JOIN policy_device_heads AS h USING (device_id)
			JOIN policy_delivery_records AS d ON d.endpoint_id=b.device_id AND d.effective_revision=b.effective_revision
			WHERE b.device_id=$1 AND b.effective_revision=7`, endpointID).Scan(&evidence); err != nil {
			t.Fatal(err)
		}
		return evidence
	}
	before := readEvidence()
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if after := readEvidence(); after != before {
		t.Fatal("migration rewrote retained bundle, head or delivery evidence")
	}
	var unbound bool
	if err := app.QueryRow(ctx, `SELECT reader_capability_set_digest IS NULL FROM policy_effective_bundles WHERE device_id=$1 AND effective_revision=7`, endpointID).Scan(&unbound); err != nil || !unbound {
		t.Fatalf("legacy binding is NULL=%t err=%v", unbound, err)
	}
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from fresh target")
	}
	var pgErr *pgconn.PgError
	_, err = app.Exec(ctx, `INSERT INTO policy_effective_bundles
		(device_id, effective_revision, baseline_revision, signing_epoch, issued_at, canonical_payload_digest, authenticated_envelope_digest, transport, transport_digest, reader_capability_set_digest)
		VALUES ($1, 8, 1, 1, now(), $2, $3, $4, $5, $6)`, endpointID, payloadDigest, envelopeDigest, transport, transportDigest, []byte{1})
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "policy_effective_bundles_reader_capability_set_digest_length" {
		t.Fatalf("app insert with malformed digest: want reader-set CHECK violation, got %v", err)
	}
	_, err = app.Exec(ctx, `UPDATE policy_effective_bundles SET reader_capability_set_digest=$2 WHERE device_id=$1 AND effective_revision=7`, endpointID, bytes.Repeat([]byte{9}, 32))
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("app cannot relabel legacy evidence: want insufficient privilege, got %v", err)
	}
}
