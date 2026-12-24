package fleetbrewfilesuite

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentrecord"
)

func TestOwnerMintReturnsPersistedPreauthorizationInstance(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	var lookupKey [sha256.Size]byte
	if _, err := rand.Read(lookupKey[:]); err != nil {
		t.Fatal(err)
	}
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		config.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		service, err := endpoint.NewPreauthorizedEnrollmentService(kit.pool, audit.NewPostgresAppender(), 1, lookupKey[:])
		if err != nil {
			t.Fatal(err)
		}
		kit.withGroups(config)
		config.PreauthorizedEnrollment = &httpapi.PreauthorizedEnrollmentRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin}
	})
	const path = "/api/v1/device-enrollment/preauthorizations"
	groupID := kit.group("Preauthorized group")
	expiry := time.Now().UTC().Truncate(time.Second).Add(time.Hour).Format(time.RFC3339)
	body := func(count int) string {
		return `{"count":` + strconv.Itoa(count) + `,"endpointUpdateVariant":"test","placement":null,"targetGroupId":"` + groupID + `","expiresAt":"` + expiry + `"}`
	}
	profileGrant, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{
		Name: "fixture MDM profile issuance", Scopes: []apitoken.Scope{apitoken.AgentOperations, apitoken.AgentEnrolmentProfiles},
		ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal("could not issue fixture MDM profile grant")
	}
	before := kit.snapshot("preauthorized_enrollment_authorizations")
	for _, grant := range []struct{ name, secret string }{{"ordinary Owner grant", kit.grant.Secret}, {"MDM profile grant", profileGrant.Secret}} {
		if w := kit.bearer(grant.secret, http.MethodPost, path, body(1), ""); w.Code != http.StatusForbidden {
			t.Fatalf("%s mint status=%d, want 403", grant.name, w.Code)
		}
	}
	kit.unchanged(before)
	if w := kit.console(http.MethodPost, path, body(2), "fixture-idempotency-key"); w.Code != http.StatusBadRequest {
		t.Fatalf("mint with idempotency key status=%d, want 400", w.Code)
	}
	w := kit.console(http.MethodPost, path, body(2), "")
	if w.Code != http.StatusCreated || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Owner mint status=%d, want 201 and no-store", w.Code)
	}
	var minted struct {
		Authorizations []struct {
			ID         string `json:"id"`
			InstanceID string `json:"instanceId"`
			Capability string `json:"capability"`
		} `json:"authorizations"`
	}
	if err := json.NewDecoder(w.Body).Decode(&minted); err != nil {
		t.Fatal("could not decode the secret-bearing mint response")
	}
	requestID := w.Header().Get("X-Request-ID")
	if requestID == "" || !bytes.Contains(logs.Bytes(), []byte(requestID)) {
		t.Fatal("mint request log was not captured")
	}
	if len(minted.Authorizations) != 2 {
		t.Fatalf("mint returned %d authorisations, want 2", len(minted.Authorizations))
	}
	listed := kit.console(http.MethodGet, path, "", "")
	if listed.Code != http.StatusOK || bytes.Contains(listed.Body.Bytes(), []byte(`"capability"`)) || bytes.Contains(listed.Body.Bytes(), []byte(`"instanceId"`)) {
		t.Fatalf("list status=%d or disclosed mint-only fields", listed.Code)
	}
	for _, item := range minted.Authorizations {
		if item.Capability == "" || bytes.Contains(listed.Body.Bytes(), []byte(item.Capability)) {
			t.Fatal("missing capability at mint or capability disclosed by list")
		}
		for _, response := range []http.Header{w.Header(), listed.Header()} {
			for _, values := range response {
				for _, value := range values {
					if strings.Contains(value, item.Capability) {
						t.Fatal("fixture capability escaped into a response header")
					}
				}
			}
		}
		if bytes.Contains(logs.Bytes(), []byte(item.Capability)) {
			t.Fatal("router logged the fixture enrolment capability")
		}
		var persisted, rowJSON string
		var storedMAC []byte
		var auditCount int
		if err := kit.pool.QueryRow(kit.ctx, `SELECT a.instance_id::text, to_jsonb(a)::text, a.lookup_mac,
  (SELECT count(*) FROM audit_events e WHERE e.event_type = 'device.enrollment.preauthorization.minted'
   AND e.subject_id = a.id AND e.actor_user_id = $2 AND e.data = jsonb_build_object('schemaVersion', 1, 'batchId', a.mint_batch_id))
FROM preauthorized_enrollment_authorizations a JOIN brewmdm_instance_identity i ON i.instance_id = a.instance_id
WHERE a.id = $1 AND i.singleton`, item.ID, kit.owner.UserID).Scan(&persisted, &rowJSON, &storedMAC, &auditCount); err != nil {
			t.Fatalf("read persisted authorisation and audit: %v", err)
		}
		if item.InstanceID != persisted {
			t.Error("mint response instance differs from the persisted authorisation")
		}
		raw, err := base64.RawURLEncoding.DecodeString(item.Capability)
		if err != nil || len(raw) != sha256.Size || !bytes.Equal(storedMAC, endpoint.PreauthorizedEnrollmentLookupMAC(lookupKey[:], 1, raw)) || bytes.Contains([]byte(rowJSON), []byte(item.Capability)) {
			t.Fatal("persisted lookup was not a value-free keyed lookup")
		}
		if auditCount != 1 {
			t.Fatal("mint did not record exactly one matching value-free Owner audit")
		}
	}
	if bytes.Contains(logs.Bytes(), []byte(kit.grant.Secret)) || bytes.Contains(logs.Bytes(), []byte(profileGrant.Secret)) {
		t.Fatal("router logged a fixture bearer value")
	}
}

// TestEnrolmentAgentGrantDecidesClaimsAndRevokesPreauthorizations covers the
// enrolment queue writes #1603 delegates: approving or rejecting a
// proof-verified claim and revoking a preauthorization. The agent gets the
// browser Owner's result, its effect and audit event name its exact use, and
// a revoked grant or one whose issuer lost the Owner role changes nothing.
func TestEnrolmentAgentGrantDecidesClaimsAndRevokesPreauthorizations(t *testing.T) {
	t.Parallel()
	var decisions *httpapi.PostgresOwnerEnrollmentService
	var preauthorizations *endpoint.PreauthorizedEnrollmentService
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		decisions = httpapi.NewOwnerEnrollmentService(kit.pool, audit.NewPostgresAppender())
		lookupKey := make([]byte, 32)
		if _, err := rand.Read(lookupKey); err != nil {
			t.Fatal(err)
		}
		var err error
		preauthorizations, err = endpoint.NewPreauthorizedEnrollmentService(kit.pool, audit.NewPostgresAppender(), 1, lookupKey)
		if err != nil {
			t.Fatal(err)
		}
		kit.withGroups(config)
		config.OwnerEnrollment = &httpapi.OwnerEnrollmentRoutesConfig{Sessions: kit.sessions, Service: decisions, ExpectedOrigin: agentKitOrigin}
		config.PreauthorizedEnrollment = &httpapi.PreauthorizedEnrollmentRoutesConfig{Sessions: kit.sessions, Service: preauthorizations, ExpectedOrigin: agentKitOrigin}
	})
	ctx, pool := kit.ctx, kit.pool

	claim := func() string {
		t.Helper()
		claimID, deviceID, keyID := uuid.NewString(), uuid.NewString(), uuid.NewString()
		if _, err := pool.Exec(ctx, `INSERT INTO device_enrollment_claims (id, reserved_device_id, reserved_key_id, secret_digest, locator_digest, public_key, key_fingerprint, proposed_name, endpoint_update_variant, device_identity_custody, status, created_at, expires_at, key_possession_verified_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, 'test endpoint', 'test', $8, 'proof_verified', clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp())`,
			claimID, deviceID, keyID, []byte("claim-secret-"+claimID), []byte("claim-locator-"+claimID), []byte("public-key"), []byte("fingerprint-"+claimID), enrollmentrecord.DeviceEnrollmentRecordV1DeviceIdentityCustody); err != nil {
			t.Fatal(err)
		}
		return claimID
	}
	claimStatus := func(id string) string {
		t.Helper()
		var status string
		if err := pool.QueryRow(ctx, `SELECT status FROM device_enrollment_claims WHERE id=$1`, id).Scan(&status); err != nil {
			t.Fatal(err)
		}
		return status
	}
	groupID := kit.group("Preauthorized group")
	preauthorization := func() string {
		t.Helper()
		minted, err := preauthorizations.Mint(ctx, kit.owner, endpoint.PreauthorizedEnrollmentMintRequest{Count: 1, EndpointUpdateVariant: "test", TargetGroupID: groupID, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err != nil || len(minted.Authorizations) != 1 {
			t.Fatalf("mint preauthorization: %v", err)
		}
		return minted.Authorizations[0].ID
	}
	preauthorizationState := func(id string) string {
		t.Helper()
		var state string
		if err := pool.QueryRow(ctx, `SELECT state FROM preauthorized_enrollment_authorizations WHERE id=$1`, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	const (
		approveRoute = "POST /api/v1/device-enrollment/claims/{claimId}/approve"
		rejectRoute  = "POST /api/v1/device-enrollment/claims/{claimId}/reject"
		revokeRoute  = "POST /api/v1/device-enrollment/preauthorizations/{authorizationId}/revoke"
	)

	// Success: the same result as the browser Owner, attributed to the use.
	agentApproved := claim()
	kit.same("approve claim", "POST", "/api/v1/device-enrollment/claims/"+claim()+"/approve", "/api/v1/device-enrollment/claims/"+agentApproved+"/approve", "{}", "{}", "claim-approve-key-0001", 200)
	if claimStatus(agentApproved) != "approved" {
		t.Fatalf("agent approval left claim %s", claimStatus(agentApproved))
	}
	kit.attributed(approveRoute, agentApproved)
	kit.domainEvent(approveRoute, string(audit.DeviceEnrollmentApproved), "")
	agentRejected := claim()
	kit.same("reject claim", "POST", "/api/v1/device-enrollment/claims/"+claim()+"/reject", "/api/v1/device-enrollment/claims/"+agentRejected+"/reject", "{}", "{}", "claim-reject-key-00001", 200)
	if claimStatus(agentRejected) != "rejected" {
		t.Fatalf("agent rejection left claim %s", claimStatus(agentRejected))
	}
	kit.attributed(rejectRoute, agentRejected)
	kit.domainEvent(rejectRoute, string(audit.DeviceEnrollmentRejected), "")
	agentRevoked := preauthorization()
	kit.same("revoke preauthorization", "POST", "/api/v1/device-enrollment/preauthorizations/"+preauthorization()+"/revoke", "/api/v1/device-enrollment/preauthorizations/"+agentRevoked+"/revoke", "{}", "{}", "", 200)
	if preauthorizationState(agentRevoked) != "revoked" {
		t.Fatalf("agent revocation left preauthorization %s", preauthorizationState(agentRevoked))
	}
	kit.attributed(revokeRoute, agentRevoked)
	kit.domainEvent(revokeRoute, string(audit.DeviceEnrollmentPreauthorizationRevoked), agentRevoked)

	// The service rechecks the grant in its own transaction: the same admitted
	// use succeeds before revocation and is refused after it.
	digest := func() []byte {
		value := make([]byte, 32)
		if _, err := rand.Read(value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	decideCtx, decideSession := kit.admit(approveRoute, authz.ApproveDeviceEnrollment)
	revokeCtx, revokeSession := kit.admit(revokeRoute, authz.ApproveDeviceEnrollment)
	early, late := claim(), claim()
	earlyPreauthorization, latePreauthorization := preauthorization(), preauthorization()
	decide := func(id string) error {
		_, err := decisions.Decide(decideCtx, decideSession, httpapi.OwnerEnrollmentDecision{ClaimID: id, Decision: "approved", IdempotencyDigest: endpoint.IdempotencyDigest(digest()), RequestFingerprint: endpoint.RequestFingerprint(digest())})
		return err
	}
	if err := decide(early); err != nil {
		t.Fatalf("decision before revocation: %v", err)
	}
	if _, err := preauthorizations.Revoke(revokeCtx, revokeSession, earlyPreauthorization); err != nil {
		t.Fatalf("preauthorization revoke before revocation: %v", err)
	}
	kit.revoke()
	tables := []string{"device_enrollment_claims", "device_enrollment_approvals", "preauthorized_enrollment_authorizations", "audit_events", "api_agent_resource_effects", "api_agent_domain_events"}
	before := kit.snapshot(tables...)
	if err := decide(late); !errors.Is(err, httpapi.ErrOwnerEnrollmentForbidden) {
		t.Errorf("decision with a revoked grant's admitted use: %v, want forbidden", err)
	}
	if _, err := preauthorizations.Revoke(revokeCtx, revokeSession, latePreauthorization); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Errorf("preauthorization revoke with a revoked grant's admitted use: %v, want forbidden", err)
	}
	kit.unchanged(before)
	if claimStatus(late) != "proof_verified" || preauthorizationState(latePreauthorization) != "active" {
		t.Fatal("a revoked use changed the enrolment queue")
	}
	// The revoked bearer is refused at the route.
	for _, path := range []string{"/api/v1/device-enrollment/claims/" + late + "/approve", "/api/v1/device-enrollment/claims/" + late + "/reject"} {
		if w := kit.bearer(kit.grant.Secret, "POST", path, "{}", "claim-revoked-key-0001"); w.Code != 401 {
			t.Errorf("revoked grant %s: %d", path, w.Code)
		}
	}
	if w := kit.bearer(kit.grant.Secret, "POST", "/api/v1/device-enrollment/preauthorizations/"+latePreauthorization+"/revoke", "{}", ""); w.Code != 401 {
		t.Errorf("revoked grant preauthorization revoke: %d", w.Code)
	}

	// An issuer disabled or demoted from Owner ends the grant.
	for _, lost := range kit.lostOwnerGrants() {
		if w := kit.bearer(lost.Secret, "POST", "/api/v1/device-enrollment/claims/"+late+"/approve", "{}", "claim-demoted-key-0001"); w.Code != 403 {
			t.Errorf("approve with a grant whose issuer lost the Owner role: %d, want 403", w.Code)
		}
		if w := kit.bearer(lost.Secret, "POST", "/api/v1/device-enrollment/preauthorizations/"+latePreauthorization+"/revoke", "{}", ""); w.Code != 403 {
			t.Errorf("preauthorization revoke with a grant whose issuer lost the Owner role: %d, want 403", w.Code)
		}
	}
	if claimStatus(late) != "proof_verified" || preauthorizationState(latePreauthorization) != "active" {
		t.Fatal("a grant without Owner authority changed the enrolment queue")
	}
}
