package endpoint_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

const (
	proposalV2MacOS = `{"platform":"macos","deviceIdentityCustody":"system-keychain-root-helper/v1","homebrewPrefix":"/opt/homebrew"}`
	proposalV2Linux = `{"platform":"linux","deviceIdentityCustody":"root-key-file-root-signer/v1","homebrewPrefix":"/home/linuxbrew/.linuxbrew"}`
)

func (mac *claimingMac) requestClaimV3(t *testing.T, name, platform, custody string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"messageType": "preauthorized-claim-initiation", "protocolVersion": 3, "endpointUpdateVariant": mac.updateVariant(),
		"proposedDeviceName": name, "publicKey": mac.publicKey, "preAuthorization": mac.capability,
		"platform": platform, "deviceIdentityCustody": custody,
	})
	if err != nil {
		t.Fatal(err)
	}
	return mac.post(t, "/agent/v1/enrollment/claims", body, nil)
}

func (mac *claimingMac) claimV3(t *testing.T, name string, wantStatus int) claimAnswer {
	t.Helper()
	return mac.claimV3As(t, name, endpoint.PreauthorizedEnrollmentPlatform, wantStatus)
}

func (mac *claimingMac) claimV3As(t *testing.T, name, platform string, wantStatus int) claimAnswer {
	t.Helper()
	custody := endpoint.EnrollmentCustodyFor(platform)
	response := mac.requestClaimV3(t, name, platform, custody)
	var answer claimAnswer
	if response.Code != wantStatus || json.Unmarshal(response.Body.Bytes(), &answer) != nil {
		t.Fatalf("version 3 claim as %q = %d %s, want %d", name, response.Code, response.Body, wantStatus)
	}
	// Work out what the proof must cover, apart from the server's code.
	projection, err := json.Marshal(map[string]string{ // Marshal sorts the names.
		"authorizationUseId": answer.AuthorizationUseID, "challengeId": answer.ChallengeID, "claimId": answer.ClaimID,
		"deviceId": answer.DeviceID, "endpointUpdateVariant": mac.updateVariant(), "keyId": answer.KeyID,
		"proposedDeviceName": name, "publicKey": mac.publicKey,
		"platform": platform, "deviceIdentityCustody": custody,
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte("brewmdm.pre-authorisation-proof-projection.v1\x00"), projection...))
	if answer.BodyDigest != base64.RawURLEncoding.EncodeToString(digest[:]) {
		t.Fatal("the answer does not cover the platform and custody of the claim")
	}
	return answer
}

func (mac *claimingMac) complete(t *testing.T, answer claimAnswer, submission any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	headers := answer.credentials()
	headers["Idempotency-Key"] = "claim-v3-" + answer.ClaimID
	return mac.post(t, "/agent/v1/enrollment/complete", body, headers)
}

// challengeV2 proposes a platform and prefix and reads the version 2 challenge.
func (mac *claimingMac) challengeV2(t *testing.T, answer claimAnswer, proposal string) enrollmentcommitment.ChallengeV2 {
	t.Helper()
	response := mac.post(t, "/agent/v1/enrollment/challenges", []byte(proposal), answer.credentials())
	issued, err := enrollmentcommitment.DecodeChallengeTransportV2(response.Body.Bytes())
	if response.Code != http.StatusOK || err != nil {
		t.Fatalf("completion challenge = %d %s, %v", response.Code, response.Body, err)
	}
	bodyDigest, err := enrollmentcommitment.PlatformPrefixProposalBodyDigestV2([]byte(proposal))
	if err != nil || issued.BodyDigest != bodyDigest {
		t.Fatalf("the challenge does not cover the proposal: %v", err)
	}
	return issued
}

// submission answers the challenge with a signature over these bytes.
func (mac *claimingMac) submission(t *testing.T, issued enrollmentcommitment.ChallengeV2, message []byte, version uint8) enrollmentcommitment.Submission {
	t.Helper()
	return enrollmentcommitment.Submission{
		MessageType: "enrollment-commitment-submission", ProtocolVersion: version, Challenge: issued.Challenge, ChallengeID: issued.ChallengeID,
		DeviceID: issued.DeviceID, KeyID: issued.KeyID, DeviceAuthorityVersion: issued.DeviceAuthorityVersion, ExpectedPolicyKeyEpoch: issued.ExpectedPolicyKeyEpoch,
		Platform: issued.Platform, HomebrewPrefix: issued.HomebrewPrefix, BodyDigest: issued.BodyDigest, Signature: (&projectionMac{key: mac.key}).sign(t, message),
	}
}

func (mac *claimingMac) submissionV2(t *testing.T, issued enrollmentcommitment.ChallengeV2) enrollmentcommitment.SubmissionV2 {
	t.Helper()
	signed, err := enrollmentcommitment.BuildSignedBytesV2(issued.SignedEnvelopeV2)
	if err != nil {
		t.Fatal(err)
	}
	return enrollmentcommitment.SubmissionV2{Submission: mac.submission(t, issued, signed, 2), DeviceIdentityCustody: issued.DeviceIdentityCustody}
}

// wantReceiptV2 reads the completion and compares its receipt with the claim.
func wantReceiptV2(t *testing.T, response *httptest.ResponseRecorder, claimID, name, state string, issued enrollmentcommitment.ChallengeV2) enrollmentcommitment.ReceiptV2 {
	t.Helper()
	completed, err := enrollmentcommitment.DecodeCompletionV2(response.Body.Bytes())
	if response.Code != http.StatusOK || err != nil || completed.CredentialState != state {
		t.Fatalf("completion = %d, state %q, %v, want %s", response.Code, completed.CredentialState, err, state)
	}
	if err := enrollmentcommitment.RequireReceiptMatchesClaimV2(enrollmentcommitment.HeldClaimV2{
		ClaimID: claimID, DeviceName: name, Placement: completed.Receipt.Placement, Commitment: issued.SignedEnvelopeV2,
	}, completed.Receipt); err != nil {
		t.Fatalf("the receipt does not match the claim: %v", err)
	}
	return completed.Receipt
}

// A version 3 claim keeps its revision to the end: it signs commitment v2 and
// gets receipt v2, on the first answer and on a replay.
func TestVersion3TokenClaimEnrolsAMacWithReceiptV2(t *testing.T) {
	fixture := newPreauthorizedEnrollmentFixture(t)
	minted := mintReusable(t.Context(), t, fixture, 1, 2, time.Hour)[0]
	mac := newClaimingMac(t, newClaimRouter(t, fixture), minted.Capability)

	first := mac.claimV3(t, "Studio Mac", http.StatusCreated)
	if again := mac.claimV3(t, "Studio Mac", http.StatusOK); again != first {
		t.Fatal("an exact repeat differs")
	}
	// A repeat in the older revision is not this claim, and changes nothing.
	mac.wantRefused(t, "Studio Mac")
	answer := mac.claimV3(t, "Reception Mac", http.StatusOK)
	if answer.ClaimID != first.ClaimID || answer.BodyDigest == first.BodyDigest {
		t.Fatal("a renamed Mac did not get its own claim back for its new name")
	}
	if status := mac.prove(t, answer); status != http.StatusNoContent {
		t.Fatalf("proof = %d, want 204", status)
	}

	if response := mac.post(t, "/agent/v1/enrollment/challenges", platformPrefixProposalBody(), answer.credentials()); response.Code != http.StatusUnauthorized {
		t.Fatalf("version 1 proposal for a version 3 claim = %d, want 401", response.Code)
	}
	issued := mac.challengeV2(t, answer, proposalV2MacOS)
	// A commitment v1 for the same challenge is correctly signed, but it leaves
	// out the custody, so this claim does not take it.
	older := issued.SignedEnvelope
	older.ProtocolVersion = 1
	olderBytes, err := enrollmentcommitment.BuildSignedBytes(older)
	if err != nil {
		t.Fatal(err)
	}
	if response := mac.complete(t, answer, mac.submission(t, issued, olderBytes, 1)); response.Code != http.StatusUnauthorized {
		t.Fatalf("commitment v1 for a version 3 claim = %d, want 401", response.Code)
	}

	submission := mac.submissionV2(t, issued)
	receipt := wantReceiptV2(t, mac.complete(t, answer, submission), answer.ClaimID, "Reception Mac", "issued", issued)
	if replayed := wantReceiptV2(t, mac.complete(t, answer, submission), answer.ClaimID, "Reception Mac", "not-reissued", issued); !reflect.DeepEqual(replayed, receipt) {
		t.Fatalf("replayed receipt = %#v, want %#v", replayed, receipt)
	}

	var version, sessions int
	var platform, custody, class string
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT claim.initiation_version,claim.platform,
		(SELECT count(*) FROM device_sessions WHERE device_id=endpoint.id),endpoint.device_identity_custody,endpoint.device_identity_custody_class
		FROM device_enrollment_claims AS claim JOIN managed_endpoints AS endpoint ON endpoint.id=claim.reserved_device_id
		WHERE claim.id=$1`, answer.ClaimID).Scan(&version, &platform, &sessions, &custody, &class); err != nil {
		t.Fatal(err)
	}
	if version != 3 || platform != "macos" || sessions != 1 || custody != endpoint.PreauthorizedEnrollmentDeviceCustody || class != "software-unattested" {
		t.Fatalf("stored version=%d platform=%q sessions=%d custody=%q class=%q", version, platform, sessions, custody, class)
	}
	if got := readTokenLedger(t, fixture, minted.ID); got != (tokenLedger{UseCount: 1, Consumed: 1, Reservations: 1}) {
		t.Fatalf("the token holds %+v, want one use spent", got)
	}
}

// A version 2 claim keeps the older messages, and cannot move to the new ones.
func TestVersion2TokenClaimKeepsItsRevision(t *testing.T) {
	fixture := newPreauthorizedEnrollmentFixture(t)
	minted := mintReusable(t.Context(), t, fixture, 1, 2, time.Hour)[0]
	mac := newClaimingMac(t, newClaimRouter(t, fixture), minted.Capability)
	answer := mac.claim(t, "Studio Mac", http.StatusCreated)
	if response := mac.requestClaimV3(t, "Studio Mac", endpoint.PreauthorizedEnrollmentPlatform, endpoint.PreauthorizedEnrollmentDeviceCustody); response.Code != http.StatusForbidden {
		t.Fatalf("version 3 repeat of a version 2 claim = %d, want 403", response.Code)
	}
	if again := mac.claim(t, "Studio Mac", http.StatusOK); again != answer {
		t.Fatal("the refused repeat changed the claim")
	}
	if status := mac.prove(t, answer); status != http.StatusNoContent {
		t.Fatalf("proof = %d, want 204", status)
	}
	if response := mac.post(t, "/agent/v1/enrollment/challenges", []byte(proposalV2MacOS), answer.credentials()); response.Code != http.StatusUnauthorized {
		t.Fatalf("version 2 proposal for a version 2 claim = %d, want 401", response.Code)
	}
	// A commitment v2 for its challenge is correctly signed, but this claim does
	// not take it.
	var newer enrollmentcommitment.ChallengeV2
	response := mac.post(t, "/agent/v1/enrollment/challenges", platformPrefixProposalBody(), answer.credentials())
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &newer) != nil {
		t.Fatalf("version 1 challenge = %d %s", response.Code, response.Body)
	}
	newer.ProtocolVersion, newer.DeviceIdentityCustody = 2, endpoint.PreauthorizedEnrollmentDeviceCustody
	if response := mac.complete(t, answer, mac.submissionV2(t, newer)); response.Code != http.StatusUnauthorized {
		t.Fatalf("commitment v2 for a version 2 claim = %d, want 401", response.Code)
	}
	if name := mac.enrolProved(t, answer); name != "Studio Mac" {
		t.Fatalf("receipt names the device %q", name)
	}
}

// The token and the claim must name one platform. A refusal stores nothing and
// spends nothing.
func TestVersion3TokenClaimMustMatchItsToken(t *testing.T) {
	fixture := newPreauthorizedEnrollmentFixture(t)
	minted := mintReusable(t.Context(), t, fixture, 1, 2, time.Hour)[0]
	mac := newClaimingMac(t, newClaimRouter(t, fixture), minted.Capability)
	setToken := func(platform, custody string) {
		t.Helper()
		if _, err := fixture.harness.MigrationPool().Exec(t.Context(), `UPDATE preauthorized_enrollment_authorizations
			SET platform=$2,device_identity_custody=$3 WHERE id=$1`, minted.ID, platform, custody); err != nil {
			t.Fatal(err)
		}
	}
	const macOS, macOSCustody = endpoint.PreauthorizedEnrollmentPlatform, endpoint.PreauthorizedEnrollmentDeviceCustody
	for _, attempt := range []struct{ name, tokenPlatform, tokenCustody, platform, custody string }{
		{"Linux claim, macOS token", macOS, macOSCustody, "linux", linuxCustody},
		{"macOS claim, Linux token", "linux", linuxCustody, macOS, macOSCustody},
	} {
		setToken(attempt.tokenPlatform, attempt.tokenCustody)
		if response := mac.requestClaimV3(t, "build host", attempt.platform, attempt.custody); response.Code != http.StatusForbidden {
			t.Fatalf("%s = %d %s, want 403", attempt.name, response.Code, response.Body)
		}
	}
	setToken(macOS, macOSCustody)
	if response := mac.requestClaimV3(t, "build host", macOS, linuxCustody); response.Code != http.StatusBadRequest {
		t.Fatalf("a mixed platform and custody = %d, want 400", response.Code)
	}
	var claims int
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM device_enrollment_claims`).Scan(&claims); err != nil || claims != 0 {
		t.Fatalf("refused claims stored %d rows, %v", claims, err)
	}
	if got := readTokenLedger(t, fixture, minted.ID); got != (tokenLedger{}) {
		t.Fatalf("after the refusals the token holds %+v, want nothing", got)
	}
	mac.claimV3(t, "build host", http.StatusCreated)
}
