package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policy/policykeytest"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func (proof mirrorMaterializationProof) assertSignedGrant(t *testing.T, offeredBody []byte, offer protocol.HomebrewMirrorArtefactAdmissionV1, foreignToken []byte) {
	t.Helper()
	const path = "/agent/v1/homebrew-mirror-artefact-admission-grants"
	ctx := context.Background()
	pool := proof.harness.ApplicationPool()
	for _, tc := range []struct {
		label  string
		token  []byte
		status int
	}{
		{"no signing root", proof.agentToken, http.StatusServiceUnavailable},
		{"no agent session", nil, http.StatusUnauthorized},
		{"foreign device", foreignToken, http.StatusConflict},
	} {
		response := proof.postArtefactAdmission(t, tc.token, path, offeredBody)
		body := readProofBody(t, response)
		if response.StatusCode != tc.status || bytes.Contains(body, []byte(`"signature"`)) {
			t.Fatalf("%s: grant endpoint returned %d, want %d with no grant", tc.label, response.StatusCode, tc.status)
		}
	}
	var unavailableAudited, foreignRefusals int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE endpoint_id=$1 AND decision='admitted'),
		count(*) FILTER (WHERE endpoint_id<>$1 AND decision='refused' AND grant_digest IS NULL)
		FROM mirror_artefact_admission_decisions`, proof.endpointID).Scan(&unavailableAudited, &foreignRefusals); err != nil || unavailableAudited != 1 || foreignRefusals != 1 {
		t.Fatalf("before signing: admitted (legacy only)=%d, foreign refusal (no grant)=%d, err=%v", unavailableAudited, foreignRefusals, err)
	}

	var lease time.Time
	admin := proof.harness.AdminPool()
	if err := admin.QueryRow(ctx, `UPDATE operation_delivery_attempts
		SET lease_expires_at=date_trunc('second', clock_timestamp())+interval '2 minutes 0.75 seconds'
		WHERE id=$1 RETURNING lease_expires_at`, proof.attemptID).Scan(&lease); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin=$1 WHERE singleton`, mirrorMaterializationProofOrigin); err != nil {
		t.Fatal(err)
	}
	section := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/wget"}}
	input, err := policy.NewAuthoringInput(section, section)
	if err != nil {
		t.Fatal(err)
	}
	fixtureDigest := sha256.Sum256([]byte("mirror grant test policy activation"))
	activation, err := policy.NewActivationRequest(proof.ownerUserID, proof.ownerSessionID, 0, fixtureDigest[:], fixtureDigest[:], input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = proof.policy.Activate(ctx, activation); err != nil {
		t.Fatalf("activate fixture policy and initialise its signing root: %v", err)
	}

	var instanceID string
	var epoch uint64
	var publicKey, fingerprint []byte
	if err := pool.QueryRow(ctx, `SELECT root.instance_id::text, root.epoch, root.public_key, root.public_key_fingerprint
		FROM policy_state AS state JOIN policy_signing_roots AS root ON root.epoch=state.active_signing_epoch WHERE state.singleton`).Scan(&instanceID, &epoch, &publicKey, &fingerprint); err != nil {
		t.Fatal(err)
	}
	trust := protocol.HomebrewMirrorArtefactAdmissionGrantTrustV1{
		InstanceID: instanceID, DeviceID: proof.endpointID, PolicyKeyEpoch: epoch,
		PolicyRootPublicKey: base64.RawURLEncoding.EncodeToString(publicKey), PolicyRootFingerprint: base64.RawURLEncoding.EncodeToString(fingerprint),
	}
	response := proof.postArtefactAdmission(t, proof.agentToken, path, offeredBody)
	body := readProofBody(t, response)
	if response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("grant = %d, want 200 no-store JSON", response.StatusCode)
	}
	grant, err := protocol.DecodeHomebrewMirrorArtefactAdmissionGrantV1(body)
	if err != nil {
		t.Fatal(err)
	}
	if grant.Operation != "install" || grant.OperationID != offer.OperationID || grant.DeliveryAttemptID != offer.DeliveryAttemptID || grant.OfferDigest != offer.OfferDigest ||
		grant.MaterialisationJobID != offer.MaterialisationJobID || grant.MaterialisationJobDigest != offer.MaterialisationJobDigest ||
		grant.AssignmentID != offer.AssignmentID || grant.AssignmentRevision != offer.AssignmentRevision || grant.AssignmentDigest != offer.AssignmentDigest ||
		grant.MaterialisationPlanID != offer.MaterialisationPlanID || grant.MaterialisationPlanDigest != offer.MaterialisationPlanDigest ||
		grant.FormulaName != offer.FormulaName || grant.BottleTag != offer.BottleTag || grant.ArtefactSHA256 != offer.ArtefactSHA256 || grant.MirrorURL != offer.MirrorURL {
		t.Fatal("signed grant does not match the admitted offer and operation")
	}
	if strconv.FormatUint(grant.ExpiresAt, 10) != strconv.FormatInt(lease.Unix(), 10) {
		t.Fatalf("grant expiry %d, want whole-second lease deadline %d", grant.ExpiresAt, lease.Unix())
	}
	if ok, err := protocol.VerifyHomebrewMirrorArtefactAdmissionGrantV1(grant, trust, grant.IssuedAt); err != nil || !ok {
		t.Fatalf("grant does not verify with the existing policy root: %v", err)
	}
	if ok, _ := protocol.VerifyHomebrewMirrorArtefactAdmissionGrantV1(grant, trust, grant.ExpiresAt); ok {
		t.Fatal("grant verifies at its exclusive expiry")
	}
	var auditEpoch, issued, expires uint64
	var auditDigest []byte
	if err := pool.QueryRow(ctx, `SELECT grant_signing_key_epoch, extract(epoch from grant_issued_at)::bigint, extract(epoch from grant_expires_at)::bigint, grant_digest
		FROM mirror_artefact_admission_decisions WHERE admission_decision_id=$1 AND decision='admitted'`, grant.GrantID).Scan(&auditEpoch, &issued, &expires, &auditDigest); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	if auditEpoch != epoch || issued != grant.IssuedAt || expires != grant.ExpiresAt || !bytes.Equal(auditDigest, digest[:]) {
		t.Fatal("admission history does not bind the exact issued grant")
	}

	// After a change of key the Mac still holds the old one, so its next grant
	// must verify with that.
	policykeytest.Replace(ctx, t, pool)
	response = proof.postArtefactAdmission(t, proof.agentToken, path, offeredBody)
	body = readProofBody(t, response)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("grant after a change of policy key = %d, want 200", response.StatusCode)
	}
	later, err := protocol.DecodeHomebrewMirrorArtefactAdmissionGrantV1(body)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := protocol.VerifyHomebrewMirrorArtefactAdmissionGrantV1(later, trust, later.IssuedAt); err != nil || !ok {
		t.Fatalf("grant after a change of policy key does not verify with the Mac's key: %v", err)
	}
}
