package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	mirrorMaterializationProofOrigin = "https://example.test"
	mirrorMaterializationDeviceHost  = "device.example.test"
)

func TestMirrorMaterializationOwnerCanRevokeOwnCredential(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	credential := proof.issueCredential(t)
	if credential.StatusCode != http.StatusCreated {
		t.Fatalf("owner materialiser credential issuance = %d %q, want 201", credential.StatusCode, readProofBody(t, credential))
	}
	_ = readProofBody(t, credential)

	revoked := proof.ownerPost(t, "/api/v1/homebrew-mirror-materialiser-credentials/"+proof.materialiserCredentialID+"/revoke", `{}`)
	if revoked.StatusCode != http.StatusNoContent || len(readProofBody(t, revoked)) != 0 {
		t.Fatalf("owner credential revocation = %d, want empty 204", revoked.StatusCode)
	}
	var ownerID string
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `
		SELECT created_by_owner_user_id::text FROM mirror_materialiser_credentials
		WHERE credential_id=$1 AND revoked_at IS NOT NULL`, proof.materialiserCredentialID).Scan(&ownerID); err != nil {
		t.Fatalf("read revoked materialiser credential: %v", err)
	}
	if ownerID != proof.ownerUserID {
		t.Fatalf("revoked materialiser credential owner = %s, want %s", ownerID, proof.ownerUserID)
	}
}

// Owner decision P4 (#1550): mirror materialiser credentials keep the
// step-up only where a bearer token is revealed. With a proof a day
// old, minting a credential is refused, while a materialisation job and the
// revocation of the existing credential are routine and succeed. (Until P4
// all three needed a fresh proof.)
func TestMirrorMaterializationCredentialMintKeepsStepUpAndTheRestIsRoutine(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	credential := proof.issueCredential(t)
	if credential.StatusCode != http.StatusCreated {
		t.Fatalf("owner materialiser credential issuance = %d %q, want 201", credential.StatusCode, readProofBody(t, credential))
	}
	_ = readProofBody(t, credential)
	if _, err := proof.harness.MigrationPool().Exec(context.Background(), `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE user_id=$1`, proof.ownerUserID); err != nil {
		t.Fatalf("age the proof: %v", err)
	}
	minted := proof.ownerPost(t, "/api/v1/homebrew-mirror-materialiser-credentials", `{}`)
	if minted.StatusCode != http.StatusUnauthorized {
		t.Fatalf("aged-proof credential mint = %d %q, want the step-up refusal (401 without the console boundary)", minted.StatusCode, readProofBody(t, minted))
	}
	_ = readProofBody(t, minted)
	proof.createAndClaim(t)
	revoked := proof.ownerPost(t, "/api/v1/homebrew-mirror-materialiser-credentials/"+proof.materialiserCredentialID+"/revoke", `{}`)
	if revoked.StatusCode != http.StatusNoContent || len(readProofBody(t, revoked)) != 0 {
		t.Fatalf("aged-proof credential revocation = %d, want routine 204", revoked.StatusCode)
	}
	var credentials, jobs, revokedCount int
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `
		SELECT
			(SELECT count(*) FROM mirror_materialiser_credentials),
			(SELECT count(*) FROM mirror_materialisation_jobs),
			(SELECT count(*) FROM mirror_materialiser_credentials WHERE revoked_at IS NOT NULL)`).Scan(&credentials, &jobs, &revokedCount); err != nil {
		t.Fatalf("read aged-proof mirror effects: %v", err)
	}
	if credentials != 1 || jobs != 1 || revokedCount != 1 {
		t.Fatalf("aged-proof mirror effects = credentials:%d jobs:%d revoked:%d, want 1/1/1", credentials, jobs, revokedCount)
	}
}

func TestMirrorMaterializationMutationsRequireAdministrativeAccess(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	credential := proof.issueCredential(t)
	if credential.StatusCode != http.StatusCreated {
		t.Fatalf("owner materialiser credential issuance = %d %q, want 201", credential.StatusCode, readProofBody(t, credential))
	}
	_ = readProofBody(t, credential)

	if _, err := proof.harness.ApplicationPool().Exec(context.Background(), `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, proof.ownerUserID); err != nil {
		t.Fatalf("make materialisation actor Operator: %v", err)
	}
	jobBody := fmt.Sprintf(`{"assignmentId":"%s","assignmentRevision":%d,"assignmentDigest":"%s","materialisationPlanId":"%s","materialisationPlanDigest":"%s","formulaName":"homebrew/core/wget","bottleTag":"arm64_sonoma","upstreamUrl":"https://upstream.example.test/homebrew/wget.arm64_sonoma.bottle.tar.gz","artefactSha256":"%s","mirrorUrl":"%s"}`,
		proof.assignmentID, proof.assignmentRev, proof.assignmentHash, proof.planID, proof.planDigest, proofArtefactSHA, proofMirrorURL)
	for _, test := range []struct {
		name string
		path string
		body string
	}{
		{name: "issue credential", path: "/api/v1/homebrew-mirror-materialiser-credentials", body: `{}`},
		{name: "create job", path: "/api/v1/homebrew-mirror-materialisation-jobs", body: jobBody},
		{name: "revoke credential", path: "/api/v1/homebrew-mirror-materialiser-credentials/" + proof.materialiserCredentialID + "/revoke", body: `{}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := proof.ownerPost(t, test.path, test.body)
			if response.StatusCode != http.StatusUnauthorized {
				t.Fatalf("Operator mutation = %d %q, want 401", response.StatusCode, readProofBody(t, response))
			}
			_ = readProofBody(t, response)
		})
	}

	var credentials, jobs, revoked int
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `
		SELECT
			(SELECT count(*) FROM mirror_materialiser_credentials),
			(SELECT count(*) FROM mirror_materialisation_jobs),
			(SELECT count(*) FROM mirror_materialiser_credentials WHERE revoked_at IS NOT NULL)`).Scan(&credentials, &jobs, &revoked); err != nil {
		t.Fatalf("read refused Operator mutation effects: %v", err)
	}
	if credentials != 1 || jobs != 0 || revoked != 0 {
		t.Fatalf("refused Operator mutation effects = credentials:%d jobs:%d revoked:%d, want 1/0/0", credentials, jobs, revoked)
	}
	if _, err := proof.harness.ApplicationPool().Exec(t.Context(), `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, proof.ownerUserID); err != nil {
		t.Fatal(err)
	}
	response := proof.ownerPost(t, "/api/v1/homebrew-mirror-materialiser-credentials/"+proof.materialiserCredentialID+"/revoke", `{}`)
	if response.StatusCode != http.StatusNoContent || len(readProofBody(t, response)) != 0 {
		t.Fatalf("Admin credential revocation = %d, want empty 204", response.StatusCode)
	}
}

func TestMirrorMaterializationReceiptRequiresServerAuthoredClaim(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	credential := proof.issueCredential(t)
	if credential.StatusCode != http.StatusCreated {
		t.Fatalf("materialiser credential issuance = %d %q, want 201", credential.StatusCode, readProofBody(t, credential))
	}
	_ = readProofBody(t, credential)

	unclaimed := proof.record(t, false)
	if unclaimed.StatusCode != http.StatusConflict {
		t.Fatalf("unclaimed materialisation receipt = %d %q, want 409", unclaimed.StatusCode, readProofBody(t, unclaimed))
	}
	_ = readProofBody(t, unclaimed)

	var records int
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FROM mirror_materialisation_records`).Scan(&records); err != nil {
		t.Fatalf("count unclaimed materialisation records: %v", err)
	}
	if records != 0 {
		t.Fatalf("unclaimed materialisation records = %d, want zero", records)
	}
}

func TestMirrorMaterializationClaimIsOneWinnerAndGenerationFenced(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	credential := proof.issueCredential(t)
	if credential.StatusCode != http.StatusCreated {
		t.Fatalf("materialiser credential issuance = %d %q, want 201", credential.StatusCode, readProofBody(t, credential))
	}
	_ = readProofBody(t, credential)
	proof.createAndClaim(t)
	stale := proof

	contended := proof.claimJob(t) //nolint:bodyclose // assertMirrorAdmissionConflict drains and closes the response body.
	assertMirrorAdmissionConflict(t, contended, "competing materialiser claim")

	if _, err := proof.harness.AdminPool().Exec(context.Background(), `UPDATE mirror_materialisation_job_claims SET claimed_at=clock_timestamp()-interval '20 minutes',lease_expires_at=clock_timestamp()-interval '1 second' WHERE materialisation_job_id=$1`, proof.jobID); err != nil {
		t.Fatalf("expire materialisation claim: %v", err)
	}
	reclaimed := proof.claimJob(t)
	reclaimedBody := readProofBody(t, reclaimed)
	if reclaimed.StatusCode != http.StatusOK {
		t.Fatalf("reclaimed materialisation job = %d %q, want 200", reclaimed.StatusCode, reclaimedBody)
	}
	proof.applyClaimResponse(t, reclaimedBody)
	if proof.claimGeneration != stale.claimGeneration+1 || proof.claimLeaseID == stale.claimLeaseID {
		t.Fatalf("reclaimed lease = %s generation %d, want new lease and generation %d", proof.claimLeaseID, proof.claimGeneration, stale.claimGeneration+1)
	}

	staleReceipt := stale.record(t, false) //nolint:bodyclose // assertMirrorAdmissionConflict drains and closes the response body.
	assertMirrorAdmissionConflict(t, staleReceipt, "stale lease generation receipt")
	currentReceipt := proof.record(t, false)
	if currentReceipt.StatusCode != http.StatusCreated || len(readProofBody(t, currentReceipt)) != 0 {
		t.Fatalf("current lease generation receipt = %d, want empty 201", currentReceipt.StatusCode)
	}

	var generation int64
	var state string
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `SELECT lease_generation,state FROM mirror_materialisation_job_claims WHERE materialisation_job_id=$1`, proof.jobID).Scan(&generation, &state); err != nil {
		t.Fatalf("read fenced materialisation claim: %v", err)
	}
	if generation < 1 || uint64(generation) != proof.claimGeneration || state != "completed" { // #nosec G115 -- a positive int64 is exactly representable as uint64.
		t.Fatalf("fenced materialisation claim = generation %d state %q, want %d/completed", generation, state, proof.claimGeneration)
	}
}

func TestMirrorMaterializationAuthenticatedPostgresHTTPProof(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)

	credential := proof.issueCredential(t)
	if credential.StatusCode != http.StatusCreated {
		t.Fatalf("materialiser credential issuance = %d %q, want 201", credential.StatusCode, readProofBody(t, credential))
	}
	_ = readProofBody(t, credential)

	forged := proof.record(t, true)
	if forged.StatusCode != http.StatusBadRequest {
		t.Fatalf("caller-declared verification = %d %q, want 400", forged.StatusCode, readProofBody(t, forged))
	}
	_ = readProofBody(t, forged)

	refused := proof.admit(t, "88888888-8888-4888-8888-888888888888")
	if refused.StatusCode != http.StatusConflict {
		t.Fatalf("absent artefact admission = %d %q, want 409", refused.StatusCode, readProofBody(t, refused))
	}
	_ = readProofBody(t, refused)

	queued := proof.admit(t, "66666666-6666-4666-8666-666666666666")
	if queued.StatusCode != http.StatusConflict {
		t.Fatalf("queued admission = %d %q, want 409", queued.StatusCode, readProofBody(t, queued))
	}
	_ = readProofBody(t, queued)
	proof.createAndClaim(t)

	recorded := proof.record(t, false)
	recordedBody := readProofBody(t, recorded)
	if recorded.StatusCode != http.StatusCreated || len(recordedBody) != 0 {
		t.Fatalf("verified materialisation record = %d body=%q", recorded.StatusCode, recordedBody)
	}

	admitted := proof.admit(t, "77777777-7777-4777-8777-777777777777")
	if admitted.StatusCode != http.StatusNoContent || len(readProofBody(t, admitted)) != 0 {
		t.Fatalf("verified artefact admission = %d with non-empty body", admitted.StatusCode)
	}

	staleAttempt := proof.admitWith(t, "77777777-7777-4777-8777-777777777777", "99999999-9999-4999-8999-999999999999", proof.offerDigest)
	if staleAttempt.StatusCode != http.StatusConflict {
		t.Fatalf("stale delivery attempt admission = %d %q, want 409", staleAttempt.StatusCode, readProofBody(t, staleAttempt))
	}
	_ = readProofBody(t, staleAttempt)

	var records, admittedDecisions, refusedDecisions, absentRefusals, queuedRefusals, staleRefusals int
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `
		SELECT
			(SELECT count(*) FROM mirror_materialisation_records),
			(SELECT count(*) FROM mirror_artefact_admission_decisions WHERE decision='admitted'),
			(SELECT count(*) FROM mirror_artefact_admission_decisions WHERE decision='refused'),
			(SELECT count(*) FROM mirror_artefact_admission_decisions WHERE reason='no-materialisation-record'),
			(SELECT count(*) FROM mirror_artefact_admission_decisions WHERE reason='queued'),
			(SELECT count(*) FROM mirror_artefact_admission_decisions WHERE reason='delivery-attempt-mismatch')`).
		Scan(&records, &admittedDecisions, &refusedDecisions, &absentRefusals, &queuedRefusals, &staleRefusals); err != nil {
		t.Fatalf("read durable materialisation/admission proof: %v", err)
	}
	if records != 1 || admittedDecisions != 1 || refusedDecisions != 3 || absentRefusals != 1 || queuedRefusals != 1 || staleRefusals != 1 {
		t.Fatalf("durable proof = records:%d admitted:%d refused:%d absent:%d queued:%d stale:%d, want 1/1/3/1/1/1", records, admittedDecisions, refusedDecisions, absentRefusals, queuedRefusals, staleRefusals)
	}
}

// The endpoint learns the admission tuple from the offer route and posts the
// same bytes to admission; the offer itself persists nothing (macos-agent#284).
func TestMirrorArtefactOfferIsTheAdmissibleTupleEndToEnd(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	credential := proof.issueCredential(t)
	if credential.StatusCode != http.StatusCreated {
		t.Fatalf("materialiser credential issuance = %d %q, want 201", credential.StatusCode, readProofBody(t, credential))
	}
	_ = readProofBody(t, credential)

	const operationID = "77777777-7777-4777-8777-777777777777"
	before := proof.offer(t, operationID, proof.attemptID, proof.offerDigest, "arm64_sonoma")
	beforeBody := readProofBody(t, before)
	if before.StatusCode != http.StatusConflict || !bytes.Contains(beforeBody, []byte(`"reason":"no-materialisation-record"`)) {
		t.Fatalf("offer before materialisation = %d %q, want 409 no-materialisation-record", before.StatusCode, beforeBody)
	}
	proof.createAndClaim(t)
	recorded := proof.record(t, false)
	if recorded.StatusCode != http.StatusCreated {
		t.Fatalf("verified materialisation record = %d %q", recorded.StatusCode, readProofBody(t, recorded))
	}
	_ = readProofBody(t, recorded)

	otherBottle := proof.offer(t, operationID, proof.attemptID, proof.offerDigest, "x86_64_linux")
	if otherBottle.StatusCode != http.StatusConflict {
		t.Fatalf("offer for another bottle tag = %d %q, want 409", otherBottle.StatusCode, readProofBody(t, otherBottle))
	}
	_ = readProofBody(t, otherBottle)
	queued := proof.offer(t, "66666666-6666-4666-8666-666666666666", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", proofDigest43("Q"), "arm64_sonoma")
	if queuedBody := readProofBody(t, queued); queued.StatusCode != http.StatusConflict || !bytes.Contains(queuedBody, []byte(`"reason":"queued"`)) {
		t.Fatalf("offer for queued target = %d %q, want 409 queued", queued.StatusCode, queuedBody)
	}

	offered := proof.offer(t, operationID, proof.attemptID, proof.offerDigest, "arm64_sonoma")
	offeredBody := readProofBody(t, offered)
	if offered.StatusCode != http.StatusOK || offered.Header.Get("Cache-Control") != "no-store" || offered.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("offer = %d %q headers %v, want 200 no-store JSON", offered.StatusCode, offeredBody, offered.Header)
	}
	admission, err := protocol.DecodeHomebrewMirrorArtefactAdmissionV1(offeredBody)
	if err != nil {
		t.Fatalf("offer body is not a protocol admission record: %v %q", err, offeredBody)
	}
	if admission.OperationID != operationID || admission.DeliveryAttemptID != proof.attemptID || admission.OfferDigest != proof.offerDigest ||
		admission.MaterialisationJobID != proof.jobID || admission.MaterialisationJobDigest != proof.jobDigest ||
		admission.AssignmentID != proof.assignmentID || admission.AssignmentRevision != proof.assignmentRev || admission.AssignmentDigest != proof.assignmentHash ||
		admission.MaterialisationPlanID != proof.planID || admission.MaterialisationPlanDigest != proof.planDigest ||
		admission.FormulaName != "homebrew/core/wget" || admission.BottleTag != "arm64_sonoma" || admission.ArtefactSHA256 != proofArtefactSHA || admission.MirrorURL != proofMirrorURL {
		t.Fatalf("offered tuple = %#v", admission)
	}
	var decisions int
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FROM mirror_artefact_admission_decisions`).Scan(&decisions); err != nil || decisions != 0 {
		t.Fatalf("offers persisted %d decisions (%v), want none", decisions, err)
	}

	// Another enrolled device, even one under the same selected assignment,
	// never learns this device's tuple: operations are read for the
	// authenticated endpoint only.
	otherToken := proof.seedSelectedEndpoint(t, 0x43)
	foreign := proof.offerWithToken(t, otherToken, operationID, proof.attemptID, proof.offerDigest, "arm64_sonoma")
	if foreignBody := readProofBody(t, foreign); foreign.StatusCode != http.StatusConflict || !bytes.Contains(foreignBody, []byte(`"reason":"operation-not-admissible"`)) || bytes.Contains(foreignBody, []byte(proofMirrorURL)) {
		t.Fatalf("offer of another device's operation = %d %q, want 409 operation-not-admissible without the tuple", foreign.StatusCode, foreignBody)
	}

	admitted := proof.postAdmission(t, offeredBody)
	if admitted.StatusCode != http.StatusNoContent || len(readProofBody(t, admitted)) != 0 {
		t.Fatalf("admission of the offered bytes = %d, want empty 204", admitted.StatusCode)
	}
	// The pre-protocol fourteen-member body is no longer accepted.
	legacy := proof.postAdmission(t, bytes.Replace(offeredBody, []byte(`"schemaId":"urn:brewmdm:protocol:homebrew-mirror-artefact-admission:v1","protocolVersion":1,`), nil, 1))
	if legacy.StatusCode != http.StatusBadRequest {
		t.Fatalf("envelope-less admission body = %d %q, want 400", legacy.StatusCode, readProofBody(t, legacy))
	}
	_ = readProofBody(t, legacy)
	var admittedDecisions, refusedDecisions int
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `
		SELECT (SELECT count(*) FROM mirror_artefact_admission_decisions WHERE decision='admitted'),
		       (SELECT count(*) FROM mirror_artefact_admission_decisions WHERE decision='refused')`).Scan(&admittedDecisions, &refusedDecisions); err != nil {
		t.Fatalf("read admission decisions: %v", err)
	}
	if admittedDecisions != 1 || refusedDecisions != 0 {
		t.Fatalf("decisions admitted:%d refused:%d, want 1/0", admittedDecisions, refusedDecisions)
	}

	t.Run("signed grant", func(t *testing.T) {
		proof.assertSignedGrant(t, offeredBody, admission, otherToken)
	})

	// A lost session is 401, never a refusal the endpoint could act on.
	if _, err := proof.harness.ApplicationPool().Exec(context.Background(), `UPDATE device_sessions SET status='revoked',revoked_at=clock_timestamp() WHERE device_id=$1`, proof.endpointID); err != nil {
		t.Fatalf("revoke device session: %v", err)
	}
	lost := proof.offer(t, operationID, proof.attemptID, proof.offerDigest, "arm64_sonoma")
	if lost.StatusCode != http.StatusUnauthorized {
		t.Fatalf("offer after the session was revoked = %d %q, want 401", lost.StatusCode, readProofBody(t, lost))
	}
	_ = readProofBody(t, lost)
}

// seedSelectedEndpoint enrols a second device with a live session and the
// proof's assignment selected, and returns its bearer token.
func (proof mirrorMaterializationProof) seedSelectedEndpoint(t *testing.T, tokenByte byte) []byte {
	t.Helper()
	ctx := context.Background()
	pool := proof.harness.ApplicationPool()
	endpointID, keyID, challengeID, sessionID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	token := bytes.Repeat([]byte{tokenByte}, 32)
	digest := sha256.Sum256(token)
	publicKey := append([]byte{4}, bytes.Repeat([]byte{2}, 64)...)
	if _, err := pool.Exec(ctx, `
		INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'materializer second endpoint','test','active',$9,clock_timestamp(),'macos','/opt/homebrew');
		INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($2,$1,1,$3,'active',clock_timestamp());
		INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
		VALUES($4,$1,$2,$5,$6,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp());
		INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES($7,$1,$2,$4,$8,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour');
		INSERT INTO mirror_assignment_targets(assignment_id,endpoint_id) VALUES($10,$1);
		INSERT INTO mirror_assignment_endpoint_state(endpoint_id,highest_assignment_id,highest_assignment_revision,highest_assignment_digest,effective_state,effective_at)
		VALUES($1,$10,7,$11,'selected',clock_timestamp())`,
		pgx.QueryExecModeSimpleProtocol, endpointID, keyID, publicKey, challengeID, []byte("materializer-second-challenge"), []byte("materializer-second-body"), sessionID, digest[:], proof.ownerUserID,
		proof.assignmentID, proof.assignmentHash); err != nil {
		t.Fatalf("seed second endpoint: %v", err)
	}
	return token
}

func (proof mirrorMaterializationProof) offer(t *testing.T, operationID, attemptID, offerDigest, bottleTag string) *http.Response {
	t.Helper()
	return proof.offerWithToken(t, proof.agentToken, operationID, attemptID, offerDigest, bottleTag)
}

func (proof mirrorMaterializationProof) offerWithToken(t *testing.T, token []byte, operationID, attemptID, offerDigest, bottleTag string) *http.Response {
	t.Helper()
	body := fmt.Sprintf(`{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-artefact-offer-request:v1","protocolVersion":1,"operationId":"%s","deliveryAttemptId":"%s","offerDigest":"%s","bottleTag":"%s"}`, operationID, attemptID, offerDigest, bottleTag)
	request, err := http.NewRequest(http.MethodPost, proof.server.URL+"/agent/v1/homebrew-mirror-artefact-offers", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("create artefact offer request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	response, err := proof.server.Client().Do(request)
	if err != nil {
		t.Fatalf("request mirror artefact offer over HTTP: %v", err)
	}
	return response
}

func (proof mirrorMaterializationProof) postAdmission(t *testing.T, body []byte) *http.Response {
	t.Helper()
	return proof.postArtefactAdmission(t, proof.agentToken, "/agent/v1/homebrew-mirror-artefact-admissions", body)
}

func (proof mirrorMaterializationProof) postArtefactAdmission(t *testing.T, token []byte, path string, body []byte) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, proof.server.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("create artefact admission request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Host = mirrorMaterializationDeviceHost
	if token != nil {
		request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	}
	response, err := proof.server.Client().Do(request)
	if err != nil {
		t.Fatalf("admit mirror artefact over HTTP: %v", err)
	}
	return response
}

// A delivery lease must still be live after admission waits for row locks.
func TestMirrorMaterializationAdmissionRefusesLeaseExpiredDuringLockWait(t *testing.T) {
	t.Parallel()
	assertMirrorAdmissionRefusesLeaseExpiredDuringWait(t, false)
}

func TestMirrorMaterializationAdmissionRefusesLeaseExpiredDuringHistoryLockWait(t *testing.T) {
	t.Parallel()
	assertMirrorAdmissionRefusesLeaseExpiredDuringWait(t, true)
}

func assertMirrorAdmissionRefusesLeaseExpiredDuringWait(t *testing.T, historyLock bool) {
	t.Helper()
	proof := newMirrorMaterializationProof(t)
	credential := proof.issueCredential(t)
	if credential.StatusCode != http.StatusCreated {
		t.Fatalf("issue credential: %d %s", credential.StatusCode, readProofBody(t, credential))
	}
	_ = readProofBody(t, credential)
	proof.createAndClaim(t)
	recorded := proof.record(t, false)
	if recorded.StatusCode != http.StatusCreated {
		t.Fatalf("record receipt: %d %s", recorded.StatusCode, readProofBody(t, recorded))
	}
	_ = readProofBody(t, recorded)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool := proof.harness.AdminPool()
	var expiresAt time.Time
	if err := pool.QueryRow(ctx, `UPDATE operation_delivery_attempts
		SET lease_expires_at=clock_timestamp()+interval '3 seconds'
		WHERE id=$1 RETURNING lease_expires_at`, proof.attemptID).Scan(&expiresAt); err != nil {
		t.Fatalf("bound delivery lease: %v", err)
	}
	locker, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin blocking transaction: %v", err)
	}
	defer func() { _ = locker.Rollback(context.Background()) }()
	var lockerPID int
	waitQuery := "%FROM operations AS operation%"
	if historyLock {
		if _, err := locker.Exec(ctx, `LOCK TABLE mirror_artefact_admission_decisions IN SHARE MODE`); err != nil {
			t.Fatalf("lock admission history: %v", err)
		}
		if err := locker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&lockerPID); err != nil {
			t.Fatalf("read admission history locker PID: %v", err)
		}
		waitQuery = "%mirror_artefact_admission_decisions%"
	} else if err := locker.QueryRow(ctx, `SELECT pg_backend_pid() FROM operation_targets
		WHERE operation_id='77777777-7777-4777-8777-777777777777' AND endpoint_id=$1
		FOR UPDATE`, proof.endpointID).Scan(&lockerPID); err != nil {
		t.Fatalf("lock admission target: %v", err)
	}

	body := fmt.Sprintf(`{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-artefact-admission:v1","protocolVersion":1,"operationId":"77777777-7777-4777-8777-777777777777","deliveryAttemptId":"%s","offerDigest":"%s","materialisationJobId":"%s","materialisationJobDigest":"%s","assignmentId":"%s","assignmentRevision":%d,"assignmentDigest":"%s","materialisationPlanId":"%s","materialisationPlanDigest":"%s","formulaName":"homebrew/core/wget","bottleTag":"arm64_sonoma","artefactSha256":"%s","mirrorUrl":"%s"}`,
		proof.attemptID, proof.offerDigest, proof.jobID, proof.jobDigest, proof.assignmentID, proof.assignmentRev, proof.assignmentHash, proof.planID, proof.planDigest, proofArtefactSHA, proofMirrorURL)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, proof.server.URL+"/agent/v1/homebrew-mirror-artefact-admissions", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("create contended admission request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(proof.agentToken))
	type result struct {
		status int
		body   []byte
		err    error
	}
	completed := make(chan result, 1)
	go func() {
		response, err := proof.server.Client().Do(request)
		if err != nil {
			completed <- result{err: err}
			return
		}
		body, err := io.ReadAll(response.Body)
		if closeErr := response.Body.Close(); err == nil {
			err = closeErr
		}
		completed <- result{status: response.StatusCode, body: body, err: err}
	}()

	// Observe actual PostgreSQL contention before expiry, not a scheduling sleep.
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked, live bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))
			AND query LIKE $3), clock_timestamp() < $2`, lockerPID, expiresAt, waitQuery).Scan(&blocked, &live); err != nil {
			t.Fatalf("observe admission lock wait: %v", err)
		}
		if !live {
			t.Fatal("lease expired before admission lock contention was observed")
		}
		if blocked {
			break
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal("admission did not enter lock wait")
		}
	}
	for {
		var expired bool
		if err := pool.QueryRow(ctx, `SELECT clock_timestamp() >= $1`, expiresAt).Scan(&expired); err != nil {
			t.Fatalf("observe database lease expiry: %v", err)
		}
		if expired {
			break
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal("database lease did not expire")
		}
	}
	if err := locker.Commit(ctx); err != nil {
		t.Fatalf("release admission lock: %v", err)
	}
	select {
	case outcome := <-completed:
		if outcome.err != nil {
			t.Fatalf("contended HTTP admission: %v", outcome.err)
		}
		assertMirrorAdmissionRefusal(t, &http.Response{StatusCode: outcome.status, Body: io.NopCloser(bytes.NewReader(outcome.body))}, "lease expired during lock wait")
	case <-ctx.Done():
		t.Fatal("contended HTTP admission did not finish")
	}
	var decision, reason string
	var decidedAt time.Time
	if err := pool.QueryRow(ctx, `SELECT decision,reason,decided_at FROM mirror_artefact_admission_decisions
		WHERE endpoint_id=$1 AND operation_id='77777777-7777-4777-8777-777777777777'`, proof.endpointID).Scan(&decision, &reason, &decidedAt); err != nil {
		t.Fatalf("read durable contended admission refusal: %v", err)
	}
	if decision != "refused" || reason != "lease-expired" || decidedAt.Before(expiresAt) {
		t.Fatalf("contended decision = %s/%s at %s, want refused/lease-expired after %s", decision, reason, decidedAt, expiresAt)
	}
}

// Each evaluation of the same authenticated request must survive changing authority.
func TestMirrorMaterializationSameRequestAppendsAuthorityChanges(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	credential := proof.issueCredential(t)
	if credential.StatusCode != http.StatusCreated {
		t.Fatalf("issue credential: %d %s", credential.StatusCode, readProofBody(t, credential))
	}
	_ = readProofBody(t, credential)
	proof.createAndClaim(t)
	recorded := proof.record(t, false)
	if recorded.StatusCode != http.StatusCreated {
		t.Fatalf("record receipt: %d %s", recorded.StatusCode, readProofBody(t, recorded))
	}
	_ = readProofBody(t, recorded)
	const operationID = "77777777-7777-4777-8777-777777777777"
	admitted := proof.admit(t, operationID)
	body := readProofBody(t, admitted)
	if admitted.StatusCode != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("admission = %d %q", admitted.StatusCode, body)
	}
	var original string
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `SELECT row_to_json(d)::text FROM mirror_artefact_admission_decisions d WHERE decision='admitted'`).Scan(&original); err != nil {
		t.Fatal(err)
	}
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `UPDATE mirror_assignment_endpoint_state SET effective_state='cleared',effective_at=clock_timestamp() WHERE endpoint_id=$1`, proof.endpointID); err != nil {
		t.Fatal(err)
	}
	cleared := proof.admit(t, operationID) //nolint:bodyclose // helper drains and closes body.
	assertMirrorAdmissionRefusal(t, cleared, "same request after assignment clearance")
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `UPDATE mirror_assignment_endpoint_state SET effective_state='selected',effective_at=clock_timestamp() WHERE endpoint_id=$1`, proof.endpointID); err != nil {
		t.Fatal(err)
	}
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `WITH stale AS (SELECT clock_timestamp()-interval '2 hours' AS recorded_at) UPDATE mirror_materialisation_records SET recorded_at=stale.recorded_at,verified_at=stale.recorded_at,valid_until=stale.recorded_at+interval '1 hour' FROM stale WHERE materialisation_job_id=$1`, proof.jobID); err != nil {
		t.Fatal(err)
	}
	stale := proof.admit(t, operationID) //nolint:bodyclose // helper drains and closes body.
	assertMirrorAdmissionRefusal(t, stale, "same request after materialisation expiry")
	var admittedCount, clearedCount, staleCount, requestCount int
	var preserved string
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FILTER (WHERE reason='verified'), count(*) FILTER (WHERE reason='assignment-not-selected'), count(*) FILTER (WHERE reason='stale'), count(DISTINCT (endpoint_id,operation_id,delivery_attempt_id,offer_digest)), max(row_to_json(d)::text) FILTER (WHERE reason='verified') FROM mirror_artefact_admission_decisions d`).Scan(&admittedCount, &clearedCount, &staleCount, &requestCount, &preserved); err != nil {
		t.Fatal(err)
	}
	if admittedCount != 1 || clearedCount != 1 || staleCount != 1 || requestCount != 1 || preserved != original {
		t.Fatalf("same request history admitted/cleared/stale/requests = %d/%d/%d/%d; original preserved = %v", admittedCount, clearedCount, staleCount, requestCount, preserved == original)
	}
	for _, statement := range []string{`UPDATE mirror_artefact_admission_decisions SET reason=reason`, `DELETE FROM mirror_artefact_admission_decisions`} {
		if _, err := proof.harness.ApplicationPool().Exec(context.Background(), statement); err == nil {
			t.Fatalf("application role can mutate admission history: %s", statement)
		}
	}
}

func TestMirrorMaterializationSchemaAndRoutesCannotHoldOrServeBottleBytes(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	// Only the three digest columns may store binary data. Require the validated
	// 32-byte check on each specific table so a digest name alone grants no exception.
	var forbiddenColumns int
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `
		SELECT count(*)
		FROM information_schema.columns
		WHERE table_schema='public'
		  AND table_name IN ('mirror_materialiser_credentials','mirror_materialisation_jobs','mirror_materialisation_job_claims','mirror_materialisation_records','mirror_artefact_admission_decisions')
		  AND (
			(data_type = 'bytea' AND NOT EXISTS (
				SELECT 1 FROM pg_constraint c
				WHERE c.conrelid = to_regclass('public.' || table_name)
				  AND c.contype = 'c' AND c.convalidated
				  AND (table_name, column_name, pg_get_constraintdef(c.oid)) IN (
					('mirror_materialiser_credentials', 'token_digest', 'CHECK ((octet_length(token_digest) = 32))'),
					('mirror_artefact_admission_decisions', 'offer_digest', 'CHECK ((octet_length(offer_digest) = 32))'),
					('mirror_artefact_admission_decisions', 'grant_digest', 'CHECK (((grant_digest IS NULL) OR (octet_length(grant_digest) = 32)))')
				  )
			))
			OR column_name ~ '(body|blob|content|payload|raw|bytes)'
		  )`).Scan(&forbiddenColumns); err != nil {
		t.Fatalf("inspect mirror materialisation custody columns: %v", err)
	}
	if forbiddenColumns != 0 {
		t.Fatalf("mirror materialisation custody columns = %d, want zero byte/body/blob/content/payload/raw storage columns", forbiddenColumns)
	}

	for _, path := range []string{"/api/v1/homebrew-mirror-materialisation-jobs", "/api/v1/homebrew-mirror-materialisation-jobs/claim", "/api/v1/homebrew-mirror-materialisations", "/agent/v1/homebrew-mirror-artefact-admissions", "/agent/v1/homebrew-mirror-artefact-admission-grants"} {
		response, err := proof.server.Client().Get(proof.server.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body := readProofBody(t, response)
		if response.StatusCode != http.StatusMethodNotAllowed || len(body) != 0 {
			t.Fatalf("GET %s = %d body=%q, want empty 405 and no serving path", path, response.StatusCode, body)
		}
	}
}

func TestMirrorMaterializationAdmissionRechecksAuthorityVersionLeaseAndEligibility(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	credential := proof.issueCredential(t)
	if credential.StatusCode != http.StatusCreated {
		t.Fatalf("materialiser credential issuance = %d %q", credential.StatusCode, readProofBody(t, credential))
	}
	_ = readProofBody(t, credential)
	proof.createAndClaim(t)
	recorded := proof.record(t, false)
	if recorded.StatusCode != http.StatusCreated {
		t.Fatalf("materialisation receipt = %d %q", recorded.StatusCode, readProofBody(t, recorded))
	}
	_ = readProofBody(t, recorded)

	attemptID, offerDigest := proof.advanceAttempt(t, 2)
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `UPDATE managed_endpoints SET authority_version=authority_version+1 WHERE id=$1`, proof.endpointID); err != nil {
		t.Fatalf("rotate endpoint authority version: %v", err)
	}
	versionMismatch := proof.admitWith(t, "88888888-8888-4888-8888-888888888888", attemptID, offerDigest)
	if versionMismatch.StatusCode != http.StatusConflict {
		t.Fatalf("authority-version mismatch admission = %d %q, want 409", versionMismatch.StatusCode, readProofBody(t, versionMismatch))
	}
	_ = readProofBody(t, versionMismatch)
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `UPDATE managed_endpoints SET authority_version=authority_version-1 WHERE id=$1`, proof.endpointID); err != nil {
		t.Fatalf("restore endpoint authority version: %v", err)
	}

	attemptID, offerDigest = proof.advanceAttempt(t, 3)
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `UPDATE operation_delivery_attempts SET offered_at=clock_timestamp()-interval '2 minutes',lease_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, attemptID); err != nil {
		t.Fatalf("expire delivery lease: %v", err)
	}
	leaseExpired := proof.admitWith(t, "88888888-8888-4888-8888-888888888888", attemptID, offerDigest)
	if leaseExpired.StatusCode != http.StatusConflict {
		t.Fatalf("expired-lease admission = %d %q, want 409", leaseExpired.StatusCode, readProofBody(t, leaseExpired))
	}
	_ = readProofBody(t, leaseExpired)

	attemptID, offerDigest = proof.advanceAttempt(t, 4)
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `UPDATE operation_targets SET next_eligible_at=clock_timestamp()+interval '1 hour' WHERE operation_id=$1 AND endpoint_id=$2`, "88888888-8888-4888-8888-888888888888", proof.endpointID); err != nil {
		t.Fatalf("defer operation eligibility: %v", err)
	}
	notEligible := proof.admitWith(t, "88888888-8888-4888-8888-888888888888", attemptID, offerDigest)
	if notEligible.StatusCode != http.StatusConflict {
		t.Fatalf("ineligible admission = %d %q, want 409", notEligible.StatusCode, readProofBody(t, notEligible))
	}
	_ = readProofBody(t, notEligible)
	var versionRefusals, leaseRefusals, eligibilityRefusals int
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `
		SELECT
			count(*) FILTER (WHERE reason='authority-version-mismatch'),
			count(*) FILTER (WHERE reason='lease-expired'),
			count(*) FILTER (WHERE reason='not-eligible')
		FROM mirror_artefact_admission_decisions`).Scan(&versionRefusals, &leaseRefusals, &eligibilityRefusals); err != nil {
		t.Fatalf("read authority/lease/eligibility decisions: %v", err)
	}
	if versionRefusals != 1 || leaseRefusals != 1 || eligibilityRefusals != 1 {
		t.Fatalf("authority/lease/eligibility refusals = %d/%d/%d, want 1/1/1", versionRefusals, leaseRefusals, eligibilityRefusals)
	}
}

func TestMirrorMaterializationAdmissionPersistsExactProductionRefusals(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	credential := proof.issueCredential(t)
	if credential.StatusCode != http.StatusCreated {
		t.Fatalf("materialiser credential issuance = %d %q", credential.StatusCode, readProofBody(t, credential))
	}
	_ = readProofBody(t, credential)
	proof.createAndClaim(t)
	recorded := proof.record(t, false)
	if recorded.StatusCode != http.StatusCreated {
		t.Fatalf("materialisation receipt = %d %q", recorded.StatusCode, readProofBody(t, recorded))
	}
	_ = readProofBody(t, recorded)

	secondKeyID := "15151515-1515-4515-8515-151515151515"
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `
		INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at,revoked_at)
		VALUES($1,$2,2,$3,'revoked',clock_timestamp(),clock_timestamp());
		UPDATE operation_targets SET active_key_id=$1,active_key_fingerprint=$4
		WHERE operation_id=$5 AND endpoint_id=$2`, pgx.QueryExecModeSimpleProtocol,
		secondKeyID, proof.endpointID, append([]byte{4}, bytes.Repeat([]byte{2}, 64)...), []byte("second-key-fingerprint"), "88888888-8888-4888-8888-888888888888"); err != nil {
		t.Fatalf("seed target-key mismatch: %v", err)
	}
	attemptID, offerDigest := proof.advanceAttempt(t, 2)
	targetKeyMismatchResponse := proof.admitWith(t, "88888888-8888-4888-8888-888888888888", attemptID, offerDigest) //nolint:bodyclose // assertMirrorAdmissionConflict drains and closes the response body.
	assertMirrorAdmissionConflict(t, targetKeyMismatchResponse, "target-key mismatch")
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `UPDATE operation_targets SET active_key_id=$1,active_key_fingerprint=$2 WHERE operation_id=$3 AND endpoint_id=$4`, proof.keyID, []byte("active-key-fingerprint"), "88888888-8888-4888-8888-888888888888", proof.endpointID); err != nil {
		t.Fatalf("restore target key: %v", err)
	}

	attemptID, _ = proof.advanceAttempt(t, 3)
	offerMismatchResponse := proof.admitWith(t, "88888888-8888-4888-8888-888888888888", attemptID, proofDigest43("same-attempt-wrong-offer")) //nolint:bodyclose // assertMirrorAdmissionConflict drains and closes the response body.
	assertMirrorAdmissionConflict(t, offerMismatchResponse, "same-attempt offer mismatch")

	attemptID, offerDigest = proof.advanceAttempt(t, 4)
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `UPDATE mirror_assignment_endpoint_state SET effective_state='cleared',effective_at=clock_timestamp() WHERE endpoint_id=$1`, proof.endpointID); err != nil {
		t.Fatalf("clear mirror assignment: %v", err)
	}
	clearedAssignmentResponse := proof.admitWith(t, "88888888-8888-4888-8888-888888888888", attemptID, offerDigest) //nolint:bodyclose // assertMirrorAdmissionConflict drains and closes the response body.
	assertMirrorAdmissionConflict(t, clearedAssignmentResponse, "cleared assignment")
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `UPDATE mirror_assignment_endpoint_state SET effective_state='selected',effective_at=clock_timestamp() WHERE endpoint_id=$1`, proof.endpointID); err != nil {
		t.Fatalf("restore selected mirror assignment: %v", err)
	}

	attemptID, offerDigest = proof.advanceAttempt(t, 5)
	wrongAssignment := proof
	wrongAssignment.assignmentHash = proofDigest43("wrong-exact-assignment")
	exactAssignmentMismatchResponse := wrongAssignment.admitWith(t, "88888888-8888-4888-8888-888888888888", attemptID, offerDigest) //nolint:bodyclose // assertMirrorAdmissionConflict drains and closes the response body.
	assertMirrorAdmissionConflict(t, exactAssignmentMismatchResponse, "exact assignment mismatch")

	attemptID, offerDigest = proof.advanceAttempt(t, 6)
	wrongSHA := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `UPDATE mirror_materialisation_records SET artefact_sha256=$2,upstream_artefact_sha256=$2,served_artefact_sha256=$2 WHERE materialisation_job_id=$1`, proof.jobID, wrongSHA); err != nil {
		t.Fatalf("mutate verified artefact identity witness: %v", err)
	}
	artefactIdentityMismatchResponse := proof.admitWith(t, "88888888-8888-4888-8888-888888888888", attemptID, offerDigest) //nolint:bodyclose // assertMirrorAdmissionConflict drains and closes the response body.
	assertMirrorAdmissionConflict(t, artefactIdentityMismatchResponse, "verified artefact identity mismatch")
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `UPDATE mirror_materialisation_records SET artefact_sha256=$2,upstream_artefact_sha256=$2,served_artefact_sha256=$2 WHERE materialisation_job_id=$1`, proof.jobID, proofArtefactSHA); err != nil {
		t.Fatalf("restore verified artefact identity: %v", err)
	}

	attemptID, offerDigest = proof.advanceAttempt(t, 7)
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `WITH stale AS (SELECT clock_timestamp()-interval '2 hours' AS recorded_at)
		UPDATE mirror_materialisation_records SET recorded_at=stale.recorded_at,verified_at=stale.recorded_at,valid_until=stale.recorded_at+interval '1 hour'
		FROM stale WHERE materialisation_job_id=$1`, proof.jobID); err != nil {
		t.Fatalf("stale verified artefact witness: %v", err)
	}
	staleArtefactResponse := proof.admitWith(t, "88888888-8888-4888-8888-888888888888", attemptID, offerDigest) //nolint:bodyclose // assertMirrorAdmissionConflict drains and closes the response body.
	assertMirrorAdmissionConflict(t, staleArtefactResponse, "stale verified artefact")

	var keyMismatch, offerMismatch, cleared, assignmentMismatch, artefactMismatch, stale int
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `SELECT
		count(*) FILTER (WHERE reason='authority-key-mismatch'),
		count(*) FILTER (WHERE reason='offer-mismatch'),
		count(*) FILTER (WHERE reason='assignment-not-selected'),
		count(*) FILTER (WHERE reason='assignment-mismatch'),
		count(*) FILTER (WHERE reason='artefact-mismatch'),
		count(*) FILTER (WHERE reason='stale')
		FROM mirror_artefact_admission_decisions`).Scan(&keyMismatch, &offerMismatch, &cleared, &assignmentMismatch, &artefactMismatch, &stale); err != nil {
		t.Fatalf("read exact production refusal evidence: %v", err)
	}
	if keyMismatch != 1 || offerMismatch != 1 || cleared != 1 || assignmentMismatch != 1 || artefactMismatch != 1 || stale != 1 {
		t.Fatalf("exact refusal evidence = key:%d offer:%d cleared:%d assignment:%d artefact:%d stale:%d, want one each", keyMismatch, offerMismatch, cleared, assignmentMismatch, artefactMismatch, stale)
	}
}

func assertMirrorAdmissionRefusal(t *testing.T, response *http.Response, witness string) {
	t.Helper()
	body := readProofBody(t, response)
	var payload struct {
		Error string `json:"error"`
	}
	if response.StatusCode != http.StatusConflict || json.Unmarshal(body, &payload) != nil || payload.Error != "verified-mirror-artefact-unavailable" {
		t.Fatalf("%s = %d %q, want standard fail-closed refusal", witness, response.StatusCode, body)
	}
}

func assertMirrorAdmissionConflict(t *testing.T, response *http.Response, witness string) {
	t.Helper()
	body := readProofBody(t, response)
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("%s admission = %d %q, want 409", witness, response.StatusCode, body)
	}
}

func TestMirrorMaterializationAdmissionRefusesInactiveAgentKey(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	credential := proof.issueCredential(t)
	if credential.StatusCode != http.StatusCreated {
		t.Fatalf("materialiser credential issuance = %d %q", credential.StatusCode, readProofBody(t, credential))
	}
	_ = readProofBody(t, credential)
	proof.createAndClaim(t)
	recorded := proof.record(t, false)
	if recorded.StatusCode != http.StatusCreated {
		t.Fatalf("materialisation receipt = %d %q", recorded.StatusCode, readProofBody(t, recorded))
	}
	_ = readProofBody(t, recorded)
	attemptID, offerDigest := proof.advanceAttempt(t, 2)
	if _, err := proof.harness.AdminPool().Exec(context.Background(), `UPDATE device_keys SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, proof.keyID); err != nil {
		t.Fatalf("revoke active endpoint key: %v", err)
	}
	inactive := proof.admitWith(t, "88888888-8888-4888-8888-888888888888", attemptID, offerDigest)
	if inactive.StatusCode != http.StatusUnauthorized {
		t.Fatalf("inactive-key admission = %d %q, want 401", inactive.StatusCode, readProofBody(t, inactive))
	}
	_ = readProofBody(t, inactive)
}

type mirrorMaterializationProof struct {
	t                        *testing.T
	harness                  *testdb.Harness
	server                   *httptest.Server
	ownerToken               []byte
	ownerCSRF                []byte
	ownerUserID              string
	ownerSessionID           string
	policy                   *policy.Service
	materialiserCredentialID string
	materialiserToken        []byte
	agentToken               []byte
	endpointID               string
	keyID                    string
	assignmentID             string
	assignmentRev            uint64
	assignmentHash           string
	planID                   string
	planDigest               string
	jobID                    string
	jobDigest                string
	claimLeaseID             string
	claimGeneration          uint64
	attemptID                string
	offerDigest              string
}

func newMirrorMaterializationProof(t *testing.T) mirrorMaterializationProof {
	t.Helper()
	harness := startMirrorMaterializationHarness(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()

	ownerID, sessionID := uuid.NewString(), uuid.NewString()
	ownerToken := bytes.Repeat([]byte{0x31}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	ownerCSRF := bytes.Repeat([]byte{0x32}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	tokenDigest := mirrorMaterializationBrowserDigest("brewmdm.session-token/v1", ownerToken)
	csrfDigest := mirrorMaterializationBrowserDigest("brewmdm.session-csrf/v1", ownerCSRF)
	if _, err := pool.Exec(ctx, `
		WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person;
		INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES($2,$1,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`,
		pgx.QueryExecModeSimpleProtocol, ownerID, sessionID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatalf("seed owner authority: %v", err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)

	endpointID, keyID, challengeID, deviceSessionID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	agentToken := bytes.Repeat([]byte{0x41}, 32)
	agentDigest := sha256.Sum256(agentToken)
	publicKey := append([]byte{4}, bytes.Repeat([]byte{1}, 64)...)
	if _, err := pool.Exec(ctx, `
		INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'materializer proof endpoint','test','active',$9,clock_timestamp(),'macos','/opt/homebrew');
		INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($2,$1,1,$3,'active',clock_timestamp());
		INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
		VALUES($4,$1,$2,$5,$6,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp());
		INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES($7,$1,$2,$4,$8,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`,
		pgx.QueryExecModeSimpleProtocol, endpointID, keyID, publicKey, challengeID, []byte("materializer-challenge"), []byte("materializer-body"), deviceSessionID, agentDigest[:], ownerID); err != nil {
		t.Fatalf("seed agent authority: %v", err)
	}

	assignmentID := "44444444-4444-4444-8444-444444444444"
	assignmentDigest, planID, planDigest := proofDigest43("A"), "55555555-5555-4555-8555-555555555555", proofDigest43("B")
	positiveAttemptID := "88888888-8888-4888-8888-888888888888"
	absentAttemptID := "99999999-9999-4999-8999-999999999999"
	positiveOfferDigest := proofDigest43("C")
	absentOfferDigest := proofDigest43("D")
	positiveOfferBytes, err := base64.RawURLEncoding.DecodeString(positiveOfferDigest)
	if err != nil {
		t.Fatalf("decode positive offer digest: %v", err)
	}
	absentOfferBytes, err := base64.RawURLEncoding.DecodeString(absentOfferDigest)
	if err != nil {
		t.Fatalf("decode absent offer digest: %v", err)
	}
	var instanceID string
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO mirror_assignments(assignment_id,instance_id,assignment_revision,materialisation_plan_id,materialisation_plan_digest,assignment_raw,assignment_digest,created_by_owner_user_id)
		VALUES($1,$2,7,$3,$4,$5,$6,$7);
		INSERT INTO mirror_assignment_targets(assignment_id,endpoint_id) VALUES($1,$8);
		INSERT INTO mirror_assignment_endpoint_state(endpoint_id,highest_assignment_id,highest_assignment_revision,highest_assignment_digest,effective_state,effective_at)
		VALUES($8,$1,7,$6,'selected',clock_timestamp());
		INSERT INTO operations(id,creator_kind,creator_user_id,command_kind,package_kind,package_identity,target_snapshot_digest,target_snapshot_json,request_digest,request_json,protocol_version,created_at,expires_at)
		VALUES
		('66666666-6666-4666-8666-666666666666','console-user',$7,'homebrew-install','formula','homebrew/core/wget',$9,$10,$11,$12,1,clock_timestamp(),clock_timestamp()+interval '1 hour'),
		('77777777-7777-4777-8777-777777777777','console-user',$7,'homebrew-install','formula','homebrew/core/wget',$13,$14,$15,$16,1,clock_timestamp(),clock_timestamp()+interval '1 hour'),
		('88888888-8888-4888-8888-888888888888','console-user',$7,'homebrew-install','formula','homebrew/core/wget',$17,$18,$19,$20,1,clock_timestamp(),clock_timestamp()+interval '1 hour');
		INSERT INTO operation_targets(operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at)
		VALUES
		('66666666-6666-4666-8666-666666666666',$8,$21,$22,1,0,$23,'queued',clock_timestamp(),clock_timestamp()),
		('77777777-7777-4777-8777-777777777777',$8,$21,$22,1,0,$23,'queued',clock_timestamp(),clock_timestamp()),
		('88888888-8888-4888-8888-888888888888',$8,$21,$22,1,0,$23,'queued',clock_timestamp(),clock_timestamp());
		INSERT INTO operation_delivery_attempts(id,operation_id,endpoint_id,attempt_number,offer_digest,offer_json,state,offered_at,lease_expires_at)
		VALUES
		($26,'77777777-7777-4777-8777-777777777777',$8,1,$24,$28,'offered',clock_timestamp(),clock_timestamp()+interval '1 hour'),
		($27,'88888888-8888-4888-8888-888888888888',$8,1,$25,$29,'offered',clock_timestamp(),clock_timestamp()+interval '1 hour');
		UPDATE operation_targets SET state='offered',current_delivery_attempt_id=$26 WHERE operation_id='77777777-7777-4777-8777-777777777777' AND endpoint_id=$8;
		UPDATE operation_targets SET state='offered',current_delivery_attempt_id=$27 WHERE operation_id='88888888-8888-4888-8888-888888888888' AND endpoint_id=$8`, pgx.QueryExecModeSimpleProtocol,
		assignmentID, instanceID, planID, planDigest, []byte(`{"assignment":"metadata-only"}`), assignmentDigest, ownerID, endpointID,
		[]byte("target-snapshot-one"), []byte(`{"targets":["endpoint"]}`), []byte("request-digest-one"), []byte(`{"package":"wget"}`),
		[]byte("target-snapshot-two"), []byte(`{"targets":["endpoint"]}`), []byte("request-digest-two"), []byte(`{"package":"wget"}`),
		[]byte("target-snapshot-three"), []byte(`{"targets":["endpoint"]}`), []byte("request-digest-three"), []byte(`{"package":"wget"}`),
		keyID, []byte("active-key-fingerprint"), []byte("policy-envelope-digest"), positiveOfferBytes, absentOfferBytes,
		positiveAttemptID, absentAttemptID, []byte(`{"operation":"positive"}`), []byte(`{"operation":"absent"}`)); err != nil {
		t.Fatalf("seed selected mirror assignment: %v", err)
	}

	wrap := sha256.Sum256([]byte("synthetic mirror admission policy wrapping fixture"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, wrap[:])
	if err != nil {
		t.Fatal(err)
	}
	policyService := policy.NewService(pool, keys, audit.NewPostgresAppender())
	service := mirrormaterialization.NewService(mirrormaterialization.NewPostgresRepository(pool, policyService))
	router := chi.NewRouter()
	if err := MountMirrorMaterializationRoutes(router, MirrorMaterializationRoutesConfig{
		Sessions: auth.NewStore(pool), Authority: NewAgentSessionAuthorizer(pool), Service: service, ExpectedOrigin: mirrorMaterializationProofOrigin,
	}); err != nil {
		t.Fatalf("mount mirror materialisation routes: %v", err)
	}
	deviceOrigin := "https://" + mirrorMaterializationDeviceHost
	gated, err := ComposeDeviceHostGate(router, deviceOrigin, deviceOrigin)
	if err != nil {
		t.Fatalf("compose device origin gate: %v", err)
	}
	server := httptest.NewServer(gated)
	t.Cleanup(server.Close)
	return mirrorMaterializationProof{t: t, harness: harness, server: server, ownerToken: ownerToken, ownerCSRF: ownerCSRF, ownerUserID: ownerID, ownerSessionID: sessionID, policy: policyService, agentToken: agentToken, endpointID: endpointID, keyID: keyID,
		assignmentID: assignmentID, assignmentRev: 7, assignmentHash: assignmentDigest, planID: planID, planDigest: planDigest,
		jobID: "abababab-abab-4bab-8bab-abababababab", jobDigest: proofDigest43("unclaimed-job"), claimLeaseID: "acacacac-acac-4cac-8cac-acacacacacac", claimGeneration: 1,
		attemptID: positiveAttemptID, offerDigest: positiveOfferDigest}
}

func (proof *mirrorMaterializationProof) issueCredential(t *testing.T) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, proof.server.URL+"/api/v1/homebrew-mirror-materialiser-credentials", bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatalf("create materialiser credential request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", mirrorMaterializationProofOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	csrf := base64.RawURLEncoding.EncodeToString(proof.ownerCSRF)
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(proof.ownerToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF cookie is intentionally browser-readable.
	response, err := proof.server.Client().Do(request)
	if err != nil {
		t.Fatalf("issue materialiser credential over HTTP: %v", err)
	}
	if response.StatusCode != http.StatusCreated {
		return response
	}
	body := readProofBody(t, response)
	var value struct {
		CredentialID string `json:"credentialId"`
		Audience     string `json:"audience"`
		BearerToken  string `json:"bearerToken"`
		ExpiresAt    string `json:"expiresAt"`
	}
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatalf("decode materialiser credential response: %v", err)
	}
	if !canonicalid.Valid(value.CredentialID) || value.Audience != mirrormaterialization.MaterialiserAudience || value.ExpiresAt == "" {
		t.Fatalf("materialiser credential response = %#v, want authenticated credential metadata", value)
	}
	token, err := base64.RawURLEncoding.DecodeString(value.BearerToken)
	if err != nil || len(token) != mirrormaterialization.MaterialiserTokenBytes {
		t.Fatalf("materialiser credential token = %q, want base64url 32-byte token", value.BearerToken)
	}
	proof.materialiserToken = token
	proof.materialiserCredentialID = value.CredentialID
	return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(bytes.NewReader(nil))}
}

func (proof mirrorMaterializationProof) ownerPost(t *testing.T, path, body string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, proof.server.URL+path, bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("create owner mutation request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", mirrorMaterializationProofOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	csrf := base64.RawURLEncoding.EncodeToString(proof.ownerCSRF)
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(proof.ownerToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF cookie is intentionally browser-readable.
	response, err := proof.server.Client().Do(request)
	if err != nil {
		t.Fatalf("perform owner mutation request: %v", err)
	}
	return response
}

func (proof *mirrorMaterializationProof) createAndClaim(t *testing.T) {
	t.Helper()
	jobBody := fmt.Sprintf(`{"assignmentId":"%s","assignmentRevision":%d,"assignmentDigest":"%s","materialisationPlanId":"%s","materialisationPlanDigest":"%s","formulaName":"homebrew/core/wget","bottleTag":"arm64_sonoma","upstreamUrl":"https://upstream.example.test/homebrew/wget.arm64_sonoma.bottle.tar.gz","artefactSha256":"%s","mirrorUrl":"%s"}`,
		proof.assignmentID, proof.assignmentRev, proof.assignmentHash, proof.planID, proof.planDigest, proofArtefactSHA, proofMirrorURL)
	request, err := http.NewRequest(http.MethodPost, proof.server.URL+"/api/v1/homebrew-mirror-materialisation-jobs", bytes.NewBufferString(jobBody))
	if err != nil {
		t.Fatalf("create materialisation job request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", mirrorMaterializationProofOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	csrf := base64.RawURLEncoding.EncodeToString(proof.ownerCSRF)
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(proof.ownerToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF cookie is intentionally browser-readable.
	response, err := proof.server.Client().Do(request)
	if err != nil {
		t.Fatalf("create materialisation job over HTTP: %v", err)
	}
	jobResponse := readProofBody(t, response)
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("materialisation job creation = %d %q, want 201", response.StatusCode, jobResponse)
	}
	var job struct {
		ID     string `json:"materialisationJobId"`
		Digest string `json:"materialisationJobDigest"`
	}
	if err := json.Unmarshal(jobResponse, &job); err != nil || !canonicalid.Valid(job.ID) || len(job.Digest) != 43 {
		t.Fatalf("decode materialisation job response %q: %#v %v", jobResponse, job, err)
	}
	claimResponse := proof.claimJob(t)
	claimBody := readProofBody(t, claimResponse)
	if claimResponse.StatusCode != http.StatusOK {
		t.Fatalf("materialisation job claim = %d %q, want 200", claimResponse.StatusCode, claimBody)
	}
	proof.applyClaimResponse(t, claimBody)
	if proof.jobID != job.ID || proof.jobDigest != job.Digest {
		t.Fatalf("claimed job = %s/%s, want %s/%s", proof.jobID, proof.jobDigest, job.ID, job.Digest)
	}
}

func (proof mirrorMaterializationProof) claimJob(t *testing.T) *http.Response {
	t.Helper()
	claimRequest, err := http.NewRequest(http.MethodPost, proof.server.URL+"/api/v1/homebrew-mirror-materialisation-jobs/claim", bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatalf("create materialisation claim request: %v", err)
	}
	claimRequest.Header.Set("Content-Type", "application/json")
	claimRequest.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(proof.materialiserToken))
	claimResponse, err := proof.server.Client().Do(claimRequest)
	if err != nil {
		t.Fatalf("claim materialisation job over HTTP: %v", err)
	}
	return claimResponse
}

func (proof *mirrorMaterializationProof) applyClaimResponse(t *testing.T, claimBody []byte) {
	t.Helper()
	var claim struct {
		JobID      string `json:"materialisationJobId"`
		JobDigest  string `json:"materialisationJobDigest"`
		LeaseID    string `json:"claimLeaseId"`
		Generation uint64 `json:"claimLeaseGeneration"`
	}
	if err := json.Unmarshal(claimBody, &claim); err != nil || !canonicalid.Valid(claim.JobID) || len(claim.JobDigest) != 43 || !canonicalid.Valid(claim.LeaseID) || claim.Generation == 0 {
		t.Fatalf("decode materialisation claim response %q: %#v %v", claimBody, claim, err)
	}
	proof.jobID, proof.jobDigest, proof.claimLeaseID, proof.claimGeneration = claim.JobID, claim.JobDigest, claim.LeaseID, claim.Generation
}

func (proof mirrorMaterializationProof) record(t *testing.T, forged bool) *http.Response {
	t.Helper()
	body := fmt.Sprintf(`{"materialisationRecordId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","receiptId":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","materialisationJobId":"%s","materialisationJobDigest":"%s","claimLeaseId":"%s","claimLeaseGeneration":%d,"materialisationPlanId":"%s","materialisationPlanDigest":"%s","formulaName":"homebrew/core/wget","bottleTag":"arm64_sonoma","artefactSha256":"%s","mirrorUrl":"%s","upstreamUrl":"https://upstream.example.test/homebrew/wget.arm64_sonoma.bottle.tar.gz","upstreamArtefactSha256":"%s","servedUrl":"%s","servedArtefactSha256":"%s"}`,
		proof.jobID, proof.jobDigest, proof.claimLeaseID, proof.claimGeneration, proof.planID, proof.planDigest, proofArtefactSHA, proofMirrorURL, proofArtefactSHA, proofMirrorURL, proofArtefactSHA)
	if forged {
		body = body[:len(body)-1] + `,"verificationState":"verified"}`
	}
	request, err := http.NewRequest(http.MethodPost, proof.server.URL+"/api/v1/homebrew-mirror-materialisations", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("create materialisation record request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(proof.materialiserToken))
	response, err := proof.server.Client().Do(request)
	if err != nil {
		t.Fatalf("record materialisation over HTTP: %v", err)
	}
	return response
}

func (proof mirrorMaterializationProof) admit(t *testing.T, operationID string) *http.Response {
	t.Helper()
	attemptID, offerDigest := proof.attemptID, proof.offerDigest
	if operationID == "66666666-6666-4666-8666-666666666666" {
		attemptID, offerDigest = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", proofDigest43("Q")
	}
	if operationID == "88888888-8888-4888-8888-888888888888" {
		attemptID, offerDigest = "99999999-9999-4999-8999-999999999999", proofDigest43("D")
	}
	return proof.admitWith(t, operationID, attemptID, offerDigest)
}

func (proof mirrorMaterializationProof) admitWith(t *testing.T, operationID, attemptID, offerDigest string) *http.Response {
	t.Helper()
	body := fmt.Sprintf(`{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-artefact-admission:v1","protocolVersion":1,"operationId":"%s","deliveryAttemptId":"%s","offerDigest":"%s","materialisationJobId":"%s","materialisationJobDigest":"%s","assignmentId":"%s","assignmentRevision":%d,"assignmentDigest":"%s","materialisationPlanId":"%s","materialisationPlanDigest":"%s","formulaName":"homebrew/core/wget","bottleTag":"arm64_sonoma","artefactSha256":"%s","mirrorUrl":"%s"}`,
		operationID, attemptID, offerDigest, proof.jobID, proof.jobDigest, proof.assignmentID, proof.assignmentRev, proof.assignmentHash, proof.planID, proof.planDigest, proofArtefactSHA, proofMirrorURL)
	request, err := http.NewRequest(http.MethodPost, proof.server.URL+"/agent/v1/homebrew-mirror-artefact-admissions", bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("create artefact admission request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(proof.agentToken))
	response, err := proof.server.Client().Do(request)
	if err != nil {
		t.Fatalf("admit mirror artefact over HTTP: %v", err)
	}
	return response
}

func (proof mirrorMaterializationProof) advanceAttempt(t *testing.T, attemptNumber int) (string, string) {
	t.Helper()
	attemptIDs := map[int]string{
		2: "12121212-1212-4212-8212-121212121212",
		3: "13131313-1313-4313-8313-131313131313",
		4: "14141414-1414-4414-8414-141414141414",
		5: "15151515-1515-4515-8515-151515151515",
		6: "16161616-1616-4616-8616-161616161616",
		7: "17171717-1717-4717-8717-171717171717",
	}
	attemptID, ok := attemptIDs[attemptNumber]
	if !ok {
		t.Fatalf("unsupported proof attempt number %d", attemptNumber)
	}
	offerDigest := proofDigest43(fmt.Sprintf("attempt-%d", attemptNumber))
	offerBytes, err := base64.RawURLEncoding.DecodeString(offerDigest)
	if err != nil {
		t.Fatalf("decode proof offer digest: %v", err)
	}
	if _, err := proof.harness.ApplicationPool().Exec(context.Background(), `
		INSERT INTO operation_delivery_attempts(id,operation_id,endpoint_id,attempt_number,offer_digest,offer_json,state,offered_at,lease_expires_at)
		VALUES($1,$2,$3,$4,$5,$6,'offered',clock_timestamp(),clock_timestamp()+interval '1 hour');
		UPDATE operation_targets SET state='offered',current_delivery_attempt_id=$1
		WHERE operation_id=$2 AND endpoint_id=$3`,
		pgx.QueryExecModeSimpleProtocol, attemptID, "88888888-8888-4888-8888-888888888888", proof.endpointID, attemptNumber, offerBytes, []byte(`{"operation":"witness"}`)); err != nil {
		t.Fatalf("advance current delivery attempt %d: %v", attemptNumber, err)
	}
	return attemptID, offerDigest
}

const (
	proofArtefactSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	proofMirrorURL   = "https://mirror.example.test/v2/homebrew/core/wget/blobs/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func readProofBody(t *testing.T, response *http.Response) []byte {
	t.Helper()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read HTTP proof response: %v", err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatalf("close HTTP proof response: %v", err)
	}
	return body
}

// startMirrorMaterializationHarness returns a harness holding the current
// schema, built with Build, on its own clone of the binary's template.
func startMirrorMaterializationHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatalf("read mirror materialisation schema directory: %v", err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || len(name) < len("00_x.sql") || name[len(name)-len(".sql"):] != ".sql" {
			continue
		}
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- test-owned schema directory.
		if err != nil {
			t.Fatalf("read mirror materialisation schema %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content, Mode: fs.FileMode(0o600)}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build mirror materialisation schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func mirrorMaterializationBrowserDigest(domain string, value []byte) [sha256.Size]byte {
	return sha256.Sum256(append(append([]byte(domain), 0), value...))
}

func proofDigest43(character string) string {
	digest := sha256.Sum256([]byte(character))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}
