package endpoint_test

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

// claimingMac is a Mac that enrols with a token through the agent's HTTP
// routes. It checks and signs each answer as the agent does.
type claimingMac struct {
	router       http.Handler
	key          *ecdsa.PrivateKey
	publicKey    string
	capability   string
	serialNumber string
	hardwareUUID string
	variant      string // "test" unless a test sets it.
}

// claimAnswer is the server's answer to a claim made with a token.
type claimAnswer struct {
	InstanceID, ClaimID, AuthorizationUseID, ClaimSecret string
	Challenge, ChallengeID, DeviceID, KeyID, BodyDigest  string
	ExpiresAt, IssuedAt, ChallengeExpiresAt              uint64
}

func newClaimRouter(t *testing.T, fixture *preauthorizedEnrollmentFixture) http.Handler {
	t.Helper()
	config, err := httpapi.NewAgentRoutesConfig(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), testEnrollmentPolicyRecorder(), erasureHTTPTestOrigin)
	if err != nil {
		t.Fatal(err)
	}
	config.PreauthorizedClaims = newReusablePrepareService(t, fixture)
	router := chi.NewRouter()
	if err := httpapi.MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	return router
}

func newClaimingMac(t *testing.T, router http.Handler, capability string) *claimingMac {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return &claimingMac{router: router, key: key, publicKey: base64.RawURLEncoding.EncodeToString(publicKey), capability: capability}
}

func (mac *claimingMac) updateVariant() string { return cmp.Or(mac.variant, "test") }

func (mac *claimingMac) post(t *testing.T, path string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response := httptest.NewRecorder()
	mac.router.ServeHTTP(response, request)
	return response
}

func (mac *claimingMac) requestClaim(t *testing.T, name string) *httptest.ResponseRecorder {
	t.Helper()
	message := map[string]any{
		"messageType": "preauthorized-claim-initiation", "protocolVersion": 2, "endpointUpdateVariant": "test",
		"proposedDeviceName": name, "publicKey": mac.publicKey, "preAuthorization": mac.capability,
	}
	if mac.serialNumber != "" {
		message["serialNumber"], message["hardwareUuid"] = mac.serialNumber, mac.hardwareUUID
	}
	body, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return mac.post(t, "/agent/v1/enrollment/claims", body, nil)
}

// claim makes a claim that must succeed. The answer must cover this name and
// this Mac: the agent refuses any other.
func (mac *claimingMac) claim(t *testing.T, name string, wantStatus int) claimAnswer {
	t.Helper()
	response := mac.requestClaim(t, name)
	if response.Code != wantStatus {
		t.Fatalf("claim as %q = %d %s, want %d", name, response.Code, response.Body, wantStatus)
	}
	var answer claimAnswer
	if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	if want := mac.bodyDigest(t, name, answer); answer.BodyDigest != want {
		t.Fatalf("answer to the claim as %q covers another name", name)
	}
	return answer
}

func (mac *claimingMac) wantRefused(t *testing.T, name string) {
	t.Helper()
	if response := mac.requestClaim(t, name); response.Code != http.StatusForbidden {
		t.Fatalf("claim as %q = %d %s, want 403", name, response.Code, response.Body)
	}
}

// bodyDigest works out what the proof must cover, apart from the server's code.
func (mac *claimingMac) bodyDigest(t *testing.T, name string, answer claimAnswer) string {
	t.Helper()
	fields := map[string]string{
		"authorizationUseId": answer.AuthorizationUseID, "challengeId": answer.ChallengeID, "claimId": answer.ClaimID,
		"deviceId": answer.DeviceID, "endpointUpdateVariant": "test", "keyId": answer.KeyID,
		"proposedDeviceName": name, "publicKey": mac.publicKey,
	}
	if mac.serialNumber != "" {
		fields["serialNumber"], fields["hardwareUuid"] = mac.serialNumber, mac.hardwareUUID
	}
	projection, err := json.Marshal(fields) // Marshal sorts the names.
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte("brewmdm.pre-authorisation-proof-projection.v1\x00"), projection...))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func (answer claimAnswer) credentials() map[string]string {
	return map[string]string{"BrewMDM-Claim-Id": answer.ClaimID, "Authorization": "BrewMDM-Claim " + answer.ClaimSecret}
}

func (mac *claimingMac) prove(t *testing.T, answer claimAnswer) int {
	t.Helper()
	return mac.post(t, "/agent/v1/enrollment/complete", mac.proof(t, answer), answer.credentials()).Code
}

// proof signs once. The agent sends the same bytes again when it tries again.
func (mac *claimingMac) proof(t *testing.T, answer claimAnswer) []byte {
	t.Helper()
	signed, err := deviceauthv2.BuildSignedBytes(deviceauthv2.SignedEnvelope{
		ProtocolVersion: uint8(deviceauthv2.DeviceAuthenticationV2ProtocolVersion),
		InstanceID:      answer.InstanceID, ProofKind: "enrollment-key-possession",
		Challenge: answer.Challenge, ChallengeID: answer.ChallengeID, DeviceID: answer.DeviceID, KeyID: answer.KeyID,
		Method: http.MethodPost, RegisteredRoute: "/agent/v1/enrollment/complete",
		IssuedAt: answer.IssuedAt, ExpiresAt: answer.ChallengeExpiresAt, BodyDigest: answer.BodyDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"messageType": "proof-submission", "protocolVersion": deviceauthv2.DeviceAuthenticationV2ProtocolVersion,
		"challenge": answer.Challenge, "challengeId": answer.ChallengeID, "deviceId": answer.DeviceID,
		"keyId": answer.KeyID, "bodyDigest": answer.BodyDigest, "signature": (&projectionMac{key: mac.key}).sign(t, signed),
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// enrol proves and completes a claim, and returns the device name in the receipt.
func (mac *claimingMac) enrol(t *testing.T, answer claimAnswer) string {
	t.Helper()
	if status := mac.prove(t, answer); status != http.StatusNoContent {
		t.Fatalf("proof = %d, want 204", status)
	}
	return mac.enrolProved(t, answer)
}

// enrolProved completes a claim whose proof the server already took. A second
// proof would have a new signature, which the server refuses as another request.
func (mac *claimingMac) enrolProved(t *testing.T, answer claimAnswer) string {
	t.Helper()
	submission := mac.commitment(t, answer, mac.post(t, "/agent/v1/enrollment/challenges", platformPrefixProposalBody(), answer.credentials()))
	headers := answer.credentials()
	headers["Idempotency-Key"] = "claim-rename-completion"
	response := mac.post(t, "/agent/v1/enrollment/complete", submission, headers)
	var completed struct {
		Receipt struct{ DeviceID, DeviceName string }
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &completed) != nil || completed.Receipt.DeviceID != answer.DeviceID {
		t.Fatalf("completion = %d, want 200 for the claimed device", response.Code)
	}
	return completed.Receipt.DeviceName
}

// commitment signs the version 1 completion for an issued challenge.
func (mac *claimingMac) commitment(t *testing.T, answer claimAnswer, response *httptest.ResponseRecorder) []byte {
	t.Helper()
	var issued enrollmentcommitment.Challenge
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &issued) != nil || issued.ExpectedPolicyKeyEpoch == nil {
		t.Fatalf("completion challenge = %d %s", response.Code, response.Body)
	}
	digest, err := base64.RawURLEncoding.DecodeString(issued.BodyDigest)
	if err != nil {
		t.Fatal(err)
	}
	epoch := int64(*issued.ExpectedPolicyKeyEpoch) // #nosec G115 -- the test recorder's epoch is one.
	submission, err := json.Marshal(signIssuedEnrollmentChallenge(t, mac.key, endpoint.ClaimConsumptionChallenge{
		ClaimID: answer.ClaimID, InstanceID: issued.InstanceID, DeviceID: issued.DeviceID, KeyID: issued.KeyID,
		ChallengeID: issued.ChallengeID, Challenge: issued.Challenge, BodyDigest: digest,
		Platform: issued.Platform, HomebrewPrefix: issued.HomebrewPrefix,
		DeviceAuthorityVersion: int64(issued.DeviceAuthorityVersion), // #nosec G115 -- a new device's version is one.
		ExpectedPolicyKeyEpoch: &epoch,
		IssuedAt:               time.Unix(int64(issued.IssuedAt), 0),  // #nosec G115 -- a current time.
		ExpiresAt:              time.Unix(int64(issued.ExpiresAt), 0), // #nosec G115 -- a current time.
	}))
	if err != nil {
		t.Fatal(err)
	}
	return submission
}

// tokenLedger is what the server holds about one token's claims.
type tokenLedger struct {
	UseCount, Reserved, Consumed, Expired, Reservations int
}

func readTokenLedger(t *testing.T, fixture *preauthorizedEnrollmentFixture, tokenID string) tokenLedger {
	t.Helper()
	var ledger tokenLedger
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT a.use_count,
		(SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=a.id AND state='reserved'),
		(SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=a.id AND state='consumed'),
		(SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=a.id AND state='expired'),
		(SELECT count(*) FROM preauthorized_enrollment_prepare_audit_events WHERE authorization_id=a.id AND event_type='reservation-created')
		FROM preauthorized_enrollment_authorizations AS a WHERE a.id=$1`, tokenID).Scan(
		&ledger.UseCount, &ledger.Reserved, &ledger.Consumed, &ledger.Expired, &ledger.Reservations); err != nil {
		t.Fatal(err)
	}
	return ledger
}

func storedClaimName(t *testing.T, fixture *preauthorizedEnrollmentFixture, claimID string) string {
	t.Helper()
	var name string
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT proposed_name FROM device_enrollment_claims WHERE id=$1`, claimID).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name
}

// The token and the device key identify a claimant, and the name is a label. A
// Mac renamed while its claim is pending gets the same claim back, for its new
// name, and enrols under it. The repeat takes no other use of the token.
func TestRenamedMacRepeatsItsPendingTokenClaim(t *testing.T) {
	for _, token := range []struct {
		name     string
		uses     int
		namesMac bool
	}{{"one device", 1, false}, {"reusable", 2, false}, {"reusable, agent sends the Mac's identity", 2, true}} {
		t.Run(token.name, func(t *testing.T) {
			fixture := newPreauthorizedEnrollmentFixture(t)
			minted := mintReusable(t.Context(), t, fixture, 1, token.uses, time.Hour)[0]
			mac := newClaimingMac(t, newClaimRouter(t, fixture), minted.Capability)
			if token.namesMac {
				mac.serialNumber, mac.hardwareUUID = "SYNTHETIC1", uuid.NewString()
			}

			first := mac.claim(t, "Studio Mac", http.StatusCreated)
			renamed := mac.claim(t, "Reception Mac", http.StatusOK)
			want := first
			want.BodyDigest = renamed.BodyDigest // claim has checked that it covers the new name.
			if renamed != want {
				t.Fatal("the renamed Mac did not get its own pending claim back")
			}
			if again := mac.claim(t, "Reception Mac", http.StatusOK); again != renamed {
				t.Fatal("an exact repeat after the rename differs")
			}
			if name := storedClaimName(t, fixture, first.ClaimID); name != "Reception Mac" {
				t.Fatalf("stored claim name = %q", name)
			}
			if got := readTokenLedger(t, fixture, minted.ID); got != (tokenLedger{Reserved: 1, Reservations: 1}) {
				t.Fatalf("after the repeat the token holds %+v, want one unspent reservation", got)
			}

			if name := mac.enrol(t, renamed); name != "Reception Mac" {
				t.Fatalf("receipt names the device %q", name)
			}
			var name string
			if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT name FROM managed_endpoints WHERE id=$1`, first.DeviceID).Scan(&name); err != nil || name != "Reception Mac" {
				t.Fatalf("device name = %q, %v", name, err)
			}

			// An enrolled key gets nothing more from the token, under any name.
			mac.wantRefused(t, "Reception Mac")
			mac.wantRefused(t, "Third Mac")
			if got := readTokenLedger(t, fixture, minted.ID); got != (tokenLedger{UseCount: 1, Consumed: 1, Reservations: 1}) {
				t.Fatalf("after the enrolment the token holds %+v, want one use spent", got)
			}
			if name := storedClaimName(t, fixture, first.ClaimID); name != "Reception Mac" {
				t.Fatalf("a refused claim changed the stored name to %q", name)
			}
		})
	}
}

// A token holder with another device key never reaches the first Mac's claim,
// whether or not it uses that Mac's name, and cannot enrol once the token is
// spent.
func TestAnotherKeyNeverGetsAPendingTokenClaim(t *testing.T) {
	for name, uses := range map[string]int{"one device": 1, "reusable": 2} {
		t.Run(name, func(t *testing.T) {
			fixture := newPreauthorizedEnrollmentFixture(t)
			minted := mintReusable(t.Context(), t, fixture, 1, uses, time.Hour)[0]
			router := newClaimRouter(t, fixture)
			mac := newClaimingMac(t, router, minted.Capability)
			first := mac.claim(t, "Studio Mac", http.StatusCreated)

			others := map[string]*claimingMac{
				"Studio Mac": newClaimingMac(t, router, minted.Capability),
				"Other Mac":  newClaimingMac(t, router, minted.Capability),
			}
			claims := map[string]claimAnswer{}
			for name, other := range others {
				// Its own new claim (201), never a repeat of the first one (200).
				claim := other.claim(t, name, http.StatusCreated)
				if claim.ClaimID == first.ClaimID || claim.ClaimSecret == first.ClaimSecret || claim.DeviceID == first.DeviceID ||
					claim.KeyID == first.KeyID || claim.Challenge == first.Challenge || claim.AuthorizationUseID == first.AuthorizationUseID {
					t.Fatalf("another key claiming as %q got part of the first Mac's claim", name)
				}
				if status := other.prove(t, first); status != http.StatusUnauthorized {
					t.Fatalf("another key's proof of the first Mac's claim = %d, want 401", status)
				}
				claims[name] = claim
			}
			if again := mac.claim(t, "Studio Mac", http.StatusOK); again != first {
				t.Fatal("another key changed the first Mac's claim")
			}
			if name := mac.enrol(t, first); name != "Studio Mac" {
				t.Fatalf("receipt names the device %q", name)
			}
			if uses > 1 {
				return
			}
			for name, other := range others {
				if status := other.prove(t, claims[name]); status != http.StatusUnauthorized {
					t.Fatalf("proof on a spent token = %d, want 401", status)
				}
				other.wantRefused(t, name)
				other.wantRefused(t, "Studio Mac")
			}
			if got := readTokenLedger(t, fixture, minted.ID); got.UseCount != 1 || got.Consumed != 1 {
				t.Fatalf("spent one-device token holds %+v", got)
			}
		})
	}
}

// A claim that lapsed before its proof spent nothing, so the same key claims
// again, under any name. That holds after retention has cleared the old claim
// too, while the token is still valid.
func TestLapsedTokenClaimIsMadeAgainUnderANewName(t *testing.T) {
	for _, stage := range []string{"just lapsed", "cleared by retention"} {
		t.Run(stage, func(t *testing.T) {
			fixture := newPreauthorizedEnrollmentFixture(t)
			minted := mintReusable(t.Context(), t, fixture, 1, 2, 48*time.Hour)[0]
			mac := newClaimingMac(t, newClaimRouter(t, fixture), minted.Capability)
			first := mac.claim(t, "Studio Mac", http.StatusCreated)
			if _, err := fixture.harness.MigrationPool().Exec(t.Context(), `UPDATE device_enrollment_claims SET expires_at=created_at+interval '1 microsecond' WHERE id=$1`, first.ClaimID); err != nil {
				t.Fatal(err)
			}
			if stage == "cleared by retention" {
				cleared, err := retentiondb.New(fixture.harness.ApplicationPool()).TombstoneExpiredReferencedEnrollmentClaims(t.Context(),
					retentiondb.TombstoneExpiredReferencedEnrollmentClaimsParams{CutoffAt: pgtype.Timestamptz{Time: time.Now().Add(time.Hour), Valid: true}, BatchSize: 10})
				if err != nil || cleared != 1 {
					t.Fatalf("retention cleared %d claims, %v", cleared, err)
				}
			}

			second := mac.claim(t, "Reception Mac", http.StatusCreated)
			if second.ClaimID == first.ClaimID || second.ClaimSecret == first.ClaimSecret {
				t.Fatal("a lapsed claim was given out again")
			}
			if got := readTokenLedger(t, fixture, minted.ID); got != (tokenLedger{Reserved: 1, Expired: 1, Reservations: 2}) {
				t.Fatalf("after the new claim the token holds %+v, want nothing spent", got)
			}
			if name := mac.enrol(t, second); name != "Reception Mac" {
				t.Fatalf("receipt names the device %q", name)
			}
		})
	}
}
