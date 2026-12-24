package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/devicelifecycle"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentrecord"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestOrdinaryAgentEnrollmentDoesNotGainSetupScopeFromCurrentProfile(t *testing.T) {
	t.Parallel()
	h := startAPITokenHarness(t)
	ctx, app := t.Context(), h.ApplicationPool()
	owner := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	claim := seedOrdinaryMacClaim(t, h, owner.UserID)
	const agentOrigin = "https://control.example.test"
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin=$1,agent_origin=$1 WHERE singleton`, agentOrigin); err != nil {
		t.Fatal(err)
	}
	material := sha256.Sum256([]byte("ordinary reader fixture wrapping material"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	appender := audit.NewPostgresAppender()
	policies := policy.NewService(app, keys, appender)
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	input, err := policy.NewAuthoringInput(open, open)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("ordinary reader fixture activation"))
	activation, err := policy.NewActivationRequest(owner.UserID, owner.ID, 0, digest[:], digest[:], input)
	if err != nil {
		t.Fatal(err)
	}
	activated, err := policies.Activate(ctx, activation)
	if err != nil {
		t.Fatal(err)
	}

	router := chi.NewRouter()
	config, err := NewAgentRoutesConfig(app, appender, policies, agentOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	if err := MountAgentWaveTwoRoutes(router, AgentWaveTwoRoutesConfig{
		Authority: NewAgentSessionAuthorizer(app), Policy: policies,
		Inventory: NewAgentInventoryHTTPService(nil), Compliance: NewAgentComplianceHTTPService(nil),
	}); err != nil {
		t.Fatal(err)
	}
	if err := MountAgentRotationRoutes(router, AgentRotationRoutesConfig{
		Service: device.NewRotationService(app, appender, nil, command.NewStore(app, appender)),
	}); err != nil {
		t.Fatal(err)
	}

	// A current MDM-owned profile is readable by its own synthetic certificate.
	// Neither the certificate nor its channel is supplied to agent completion.
	assertCurrentProfile := seedOrdinaryReaderProfile(t, h)
	assertCurrentProfile()
	complete := claim.signedCompletion(t, router)
	enrolled := readOrdinaryAgentCredential(t, complete())
	var enrollment endpoint.EnrollmentReceipt
	if err := decodeOrdinaryAgentResponse(enrolled.Receipt, &enrollment); err != nil ||
		enrollment.ClaimID != claim.claimID || enrollment.DeviceID != claim.deviceID || enrollment.KeyID != claim.keyID || enrollment.DeviceAuthorityVersion != 1 {
		t.Fatalf("ordinary enrollment receipt did not identify the reserved authority: %v", err)
	}

	fetch := func(token string, status int) []byte {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/agent/v1/policy/effective", nil).WithContext(ctx)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != status || len(response.Header().Values("BrewMDM-Policy-Delivery-ID")) != 0 {
			t.Fatalf("ordinary policy status=%d, want %d and no setup delivery signal", response.Code, status)
		}
		return response.Body.Bytes()
	}
	assertSession := func(token, keyID, sessionID string, generation, total int) {
		t.Helper()
		credential, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil || len(credential) == 0 {
			t.Fatal("expected an ordinary bearer credential")
		}
		digest := sha256.Sum256(credential)
		var id, key string
		var readers []string
		var gotGeneration, all, active int
		if err := app.QueryRow(ctx, `SELECT s.id,s.key_id,k.generation,s.reader_capabilities,
			(SELECT count(*) FROM device_sessions WHERE device_id=s.device_id),
			(SELECT count(*) FROM device_sessions WHERE device_id=s.device_id AND status='active')
			FROM device_sessions s JOIN device_keys k ON k.id=s.key_id AND k.device_id=s.device_id
			WHERE s.device_id=$1 AND s.token_digest=$2 AND s.status='active' AND k.status='active'`, claim.deviceID, digest[:]).Scan(&id, &key, &gotGeneration, &readers, &all, &active); err != nil {
			t.Fatalf("read ordinary session authority: %v", err)
		}
		if (sessionID != "" && id != sessionID) || key != keyID || gotGeneration != generation || len(readers) != 0 || all != total || active != 1 {
			t.Fatalf("ordinary session changed identity, key generation, reader set or session counts: generation=%d sessions=%d active=%d", gotGeneration, all, active)
		}
	}
	if enrolled.CredentialState != endpoint.CredentialIssued || enrollment.SessionID == "" ||
		enrolled.MessageType != "" || enrolled.ProtocolVersion != 0 || enrollment.ExpectedPolicyKeyEpoch == nil || *enrollment.ExpectedPolicyKeyEpoch <= 0 {
		t.Fatal("ordinary completion did not retain its ordinary receipt and issue the initial session")
	}
	token := enrolled.token(t, deviceauthv2.DeviceAuthenticationV2ProtocolVersion)
	assertSession(token, claim.keyID, enrollment.SessionID, 1, 1)
	ordinary := fetch(token, http.StatusOK)
	bundle, err := protocol.DecodeEffectivePolicyTransportV2(ordinary)
	if err != nil || len(bundle.Signatures) != 1 || bundle.InstanceID != enrollment.InstanceID || bundle.DeviceID != claim.deviceID ||
		bundle.BaselineRevision != activated.Revision || strconv.FormatUint(bundle.SigningKeyEpoch, 10) != strconv.FormatInt(*enrollment.ExpectedPolicyKeyEpoch, 10) ||
		bundle.Payload.Formulae.Admission != open.Admission || bundle.Payload.Casks.Admission != open.Admission {
		t.Fatalf("expected the ordinary v2 signed fleet policy for the enrolled endpoint: %v", err)
	}
	var publicKey []byte
	if err := app.QueryRow(ctx, `SELECT public_key FROM policy_signing_roots WHERE epoch=$1`, bundle.SigningKeyEpoch).Scan(&publicKey); err != nil {
		t.Fatal(err)
	}
	envelope := protocol.EffectivePolicySignedEnvelopeV2{InstanceID: bundle.InstanceID, DeviceID: bundle.DeviceID, BaselineRevision: bundle.BaselineRevision, EffectiveRevision: bundle.EffectiveRevision, SigningKeyEpoch: bundle.SigningKeyEpoch, IssuedAt: bundle.IssuedAt, CanonicalPayloadSHA256: bundle.CanonicalPayloadSHA256, CanonicalPayloadLength: bundle.CanonicalPayloadLength}
	if valid, err := protocol.VerifyEffectivePolicySignatureV2(base64.RawURLEncoding.EncodeToString(publicKey), bundle.Signatures[0].Signature, envelope); err != nil || !valid {
		t.Fatalf("ordinary v2 policy signature did not verify: %v", err)
	}

	// Retry exactly what the client sent if it did not receive completion.
	assertOrdinaryAgentReplay(t, enrolled, readOrdinaryAgentCredential(t, complete()))
	assertSession(token, claim.keyID, enrollment.SessionID, 1, 1)
	if !bytes.Equal(fetch(token, http.StatusOK), ordinary) {
		t.Fatal("completion replay changed the signed policy")
	}

	rotated, operation := rotateOrdinaryAgentReader(t, router, token, claim.privateKey)
	var rotation struct {
		SchemaVersion, CommittedAt                uint64
		DeviceID, OldKeyID, NewKeyID, PublicState string
		Generation, AuthorityVersion              int
	}
	if err := decodeOrdinaryAgentResponse(rotated.Receipt, &rotation); err != nil || rotated.CredentialState != endpoint.CredentialIssued ||
		rotation.DeviceID != claim.deviceID || rotation.OldKeyID != claim.keyID || rotation.NewKeyID != operation.NewKeyID ||
		rotation.Generation != 2 || rotation.AuthorityVersion != 2 || rotation.PublicState != "active" {
		t.Fatalf("ordinary rotation did not advance the reserved endpoint's key: %v", err)
	}
	assertCurrentProfile()
	replacement := rotated.token(t, devicelifecycle.DeviceLifecycleV1ProtocolVersion)
	assertSession(replacement, rotation.NewKeyID, "", 2, 2)
	fetch(token, http.StatusUnauthorized)
	if !bytes.Equal(fetch(replacement, http.StatusOK), ordinary) {
		t.Fatal("rotation changed the signed policy")
	}

	var ordinaryRecords, scopedRecords, correlations int
	if err := app.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM policy_delivery_records WHERE endpoint_id=$1 AND effective_revision=$2 AND baseline_revision=$3 AND setup_enrolment_id IS NULL AND setup_authentication_generation IS NULL),
		(SELECT count(*) FROM policy_setup_deliveries WHERE endpoint_id=$1),
		(SELECT count(*) FROM mdm_agent_device_correlations WHERE agent_device_id=$1)`, claim.deviceID, bundle.EffectiveRevision, activated.Revision).Scan(&ordinaryRecords, &scopedRecords, &correlations); err != nil {
		t.Fatal(err)
	}
	if ordinaryRecords != 1 || scopedRecords != 0 || correlations != 0 {
		t.Fatalf("ordinary=%d scoped=%d correlations=%d, want one ordinary record and no scoped evidence", ordinaryRecords, scopedRecords, correlations)
	}
}

// seedOrdinaryReaderProfile uses the positive current-asset arm of the MDM
// profile delivery fixture, without seeding any agent-to-MDM association.
func seedOrdinaryReaderProfile(t *testing.T, h *testdb.Harness) func() {
	t.Helper()
	ctx, pool := t.Context(), h.MigrationPool()
	const origin = "https://assets.example.test"
	const raw = "current-owned-profile-bytes"
	channel := "ordinary-reader-profile-" + uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,authentication_generation) VALUES($1,'macOS','15.0',$2)`, channel, uuid.New()); err != nil {
		t.Fatal(err)
	}
	der := seedCanonicalStatusSigner(ctx, t, h, channel)
	certificateDigest, profileDigest := sha256.Sum256(der), sha256.Sum256([]byte(raw))
	enrolment, profile, assignment := uuid.New(), uuid.New(), uuid.New()
	config, configRevision, asset, assetRevision := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	url := origin + "/mdm/v1/profiles/" + profile.String()
	if _, err := pool.Exec(ctx, `
INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($2,$1,$1,'device',true,'topic','magic','aa',1);
INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($3,$4,clock_timestamp()+interval '1 hour',$1);
INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($2,'test');
INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($5,'com.example.ordinary-reader',$6,$7,$8,ARRAY['com.example.payload'],'raw_upload');
INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($9,'configuration','com.apple.configuration.legacy',$10,'profile_route'),($12,'asset','com.apple.asset.data',$10::text||'.asset','profile_route');
INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($11,$9,jsonb_build_object('ProfileAssetReference',$10::text||'.asset'));
INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) SELECT $13,$12,jsonb_build_object('Reference',jsonb_build_object('DataURL',$14::text,'Size',octet_length(raw_profile),'ContentType','application/x-apple-aspen-config','Hash-SHA-256',encode(raw_sha256,'hex')),'Authentication',jsonb_build_object('Type','MDM')) FROM mdm_profiles WHERE id=$5;
UPDATE mdm_declarations SET current_revision_id=$11 WHERE id=$9;
UPDATE mdm_declarations SET current_revision_id=$13 WHERE id=$12;
INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state,profile_declaration_id) VALUES($15,$2,'com.example.ordinary-reader',$5,true,'declarative','declarative_eligible',$16,1,'declarative_apply_pending',$9);
INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($17,$9,$2),($18,$12,$2);
INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,declaration_server_token,asset_server_token,state)
SELECT $19,$15,1,'declarative_apply',$5,$9,cr.server_token,ar.server_token,'pending' FROM mdm_declaration_revisions cr CROSS JOIN mdm_declaration_revisions ar WHERE cr.id=$11 AND ar.id=$13`, pgx.QueryExecModeSimpleProtocol,
		channel, enrolment, certificateDigest[:], der, profile, uuid.New(), []byte(raw), profileDigest[:], config, "com.brewmdm.profile."+assignment.String(), configRevision, asset, assetRevision, url, assignment, make([]byte, sha256.Size), uuid.New(), uuid.New(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	handler := profiledelivery.NewHandler(profiledelivery.NewPostgresRepository(h.AssetPool(), origin))
	return func() {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, url, nil).WithContext(ctx)
		request.Header.Set("X-Forwarded-Tls-Client-Cert", base64.StdEncoding.EncodeToString(der))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Body.String() != raw || response.Header().Get("Cache-Control") != "no-store" ||
			response.Header().Get("Content-Type") != "application/x-apple-aspen-config" || response.Header().Get("Content-Length") != strconv.Itoa(len(raw)) {
			t.Fatalf("current owned profile readback status=%d, want 200 with exact bytes and delivery headers", response.Code)
		}
	}
}

type ordinaryAgentCredential struct {
	MessageType      string
	ProtocolVersion  uint64
	CredentialState  endpoint.CredentialState
	Receipt, Session json.RawMessage
}

func decodeOrdinaryAgentResponse(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}

func readOrdinaryAgentCredential(t *testing.T, response *httptest.ResponseRecorder) ordinaryAgentCredential {
	t.Helper()
	var decoded ordinaryAgentCredential
	if response.Code != http.StatusOK || len(response.Header().Values("BrewMDM-Policy-Delivery-ID")) != 0 {
		t.Fatalf("ordinary agent result status=%d, want 200 and no setup delivery signal", response.Code)
	}
	if err := decodeOrdinaryAgentResponse(response.Body.Bytes(), &decoded); err != nil || len(decoded.Receipt) == 0 {
		t.Fatalf("ordinary agent result did not use the ordinary receipt framing: %v", err)
	}
	return decoded
}

func (r ordinaryAgentCredential) token(t *testing.T, version uint64) string {
	t.Helper()
	var session struct {
		MessageType, AuthorizationScheme, SessionToken      string
		ProtocolVersion, IssuedAt, IdleExpiresAt, ExpiresAt uint64
	}
	if err := decodeOrdinaryAgentResponse(r.Session, &session); err != nil || session.SessionToken == "" ||
		session.MessageType != "device-session" || session.AuthorizationScheme != "Bearer" || session.ProtocolVersion != version {
		t.Fatal("ordinary agent result did not carry an ordinary bearer session")
	}
	return session.SessionToken
}

func assertOrdinaryAgentReplay(t *testing.T, issued, replay ordinaryAgentCredential) {
	t.Helper()
	if replay.CredentialState != endpoint.CredentialNotReissued || len(replay.Session) != 0 || !bytes.Equal(replay.Receipt, issued.Receipt) ||
		replay.MessageType != issued.MessageType || replay.ProtocolVersion != issued.ProtocolVersion {
		t.Fatal("ordinary replay changed the receipt or reissued a session")
	}
}

func rotateOrdinaryAgentReader(t *testing.T, router http.Handler, token string, current *ecdsa.PrivateKey) (ordinaryAgentCredential, devicelifecycle.SignedEnvelope) {
	t.Helper()
	const path = "/agent/v1/device-key-rotation/"
	proposed, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := proposed.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	post := func(route string, body any, operationID string) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, path+route, bytes.NewReader(raw)).WithContext(t.Context())
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		if operationID != "" {
			request.Header.Set("BrewMDM-Lifecycle-Operation-Id", operationID)
			request.Header.Set("Idempotency-Key", "ordinary-reader-rotation")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	challenges := post("challenges", map[string]any{
		"messageType": "device-key-rotation-initiation", "protocolVersion": devicelifecycle.DeviceLifecycleV1ProtocolVersion,
		"proposedPublicKey": base64.RawURLEncoding.EncodeToString(public),
	}, "")
	var pair struct {
		AuthorizeProof, PossessionProof devicelifecycle.SignedEnvelope
	}
	if challenges.Code != http.StatusOK || json.Unmarshal(challenges.Body.Bytes(), &pair) != nil ||
		devicelifecycle.ValidateRotationChallengePair(pair.AuthorizeProof, pair.PossessionProof) != nil {
		t.Fatalf("ordinary rotation challenge status=%d, want 200 and a valid proof pair", challenges.Code)
	}
	body := map[string]any{
		"messageType": "device-key-rotation-completion", "protocolVersion": devicelifecycle.DeviceLifecycleV1ProtocolVersion,
		"authorizeProof":  ordinaryRotationProof(t, current, pair.AuthorizeProof),
		"possessionProof": ordinaryRotationProof(t, proposed, pair.PossessionProof),
	}
	issued := readOrdinaryAgentCredential(t, post("complete", body, pair.AuthorizeProof.OperationID))
	if issued.MessageType != "device-key-rotation-result" || issued.ProtocolVersion != devicelifecycle.DeviceLifecycleV1ProtocolVersion {
		t.Fatal("rotation did not retain the ordinary response framing")
	}
	assertOrdinaryAgentReplay(t, issued, readOrdinaryAgentCredential(t, post("complete", body, pair.AuthorizeProof.OperationID)))
	return issued, pair.AuthorizeProof
}

func ordinaryRotationProof(t *testing.T, key *ecdsa.PrivateKey, challenge devicelifecycle.SignedEnvelope) map[string]string {
	t.Helper()
	raw, err := devicelifecycle.BuildSignedBytes(challenge)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if half := new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1); s.Cmp(half) > 0 {
		s.Sub(key.Params().N, s)
	}
	width := int(devicelifecycle.DeviceLifecycleV1SignatureBytes / 2)
	value := make([]byte, width*2)
	r.FillBytes(value[:width])
	s.FillBytes(value[width:])
	return map[string]string{"proofKind": challenge.ProofKind, "challengeId": challenge.ChallengeID, "signature": base64.RawURLEncoding.EncodeToString(value)}
}

type ordinaryMacClaimFixture struct {
	claimID, deviceID, keyID string
	secret                   []byte
	privateKey               *ecdsa.PrivateKey
}

func seedOrdinaryMacClaim(t *testing.T, harness *testdb.Harness, ownerID string) ordinaryMacClaimFixture {
	t.Helper()
	ctx := t.Context()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := privateKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	claimID, deviceID, keyID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	secret := bytes.Repeat([]byte{0x91}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	secretDigest, keyFingerprint := sha256.Sum256(secret), sha256.Sum256(publicKey)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_claims (
			id, reserved_device_id, reserved_key_id, secret_digest, locator_digest, public_key, key_fingerprint,
			proposed_name, endpoint_update_variant, device_identity_custody, status, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, 'HTTP enrolled Mac', 'test', $8, 'approved', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		claimID, deviceID, keyID, secretDigest[:], bytes.Repeat([]byte{0x92}, 32), publicKey, keyFingerprint[:], enrollmentrecord.DeviceEnrollmentRecordV1DeviceIdentityCustody); err != nil {
		t.Fatalf("seed approved enrollment claim: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_approvals (receipt_id, claim_id, owner_user_id, decision, decided_at, idempotency_digest, request_fingerprint)
		VALUES ($1, $2, $3, 'approved', clock_timestamp(), $4, $5)`,
		uuid.NewString(), claimID, ownerID, []byte("http-enrollment-approval"), []byte("http-enrollment-approval-request")); err != nil {
		t.Fatalf("seed enrollment approval: %v", err)
	}
	return ordinaryMacClaimFixture{claimID: claimID, deviceID: deviceID, keyID: keyID, secret: secret, privateKey: privateKey}
}

func (claim ordinaryMacClaimFixture) signedCompletion(t *testing.T, router http.Handler) func() *httptest.ResponseRecorder {
	t.Helper()
	challengeRequest := authenticatedEnrollmentRequest(http.MethodPost, "/agent/v1/enrollment/challenges", claim.claimID, claim.secret, []byte(`{"homebrewPrefix":"/opt/homebrew","platform":"macos"}`))
	challengeResponse := httptest.NewRecorder()
	router.ServeHTTP(challengeResponse, challengeRequest)
	if challengeResponse.Code != http.StatusOK {
		t.Fatalf("challenge response=%d body=%q", challengeResponse.Code, challengeResponse.Body.String())
	}
	challenge, err := enrollmentcommitment.DecodeChallengeTransport(challengeResponse.Body.Bytes())
	if err != nil {
		t.Fatalf("decode authenticated enrollment challenge: %v", err)
	}
	submission, err := signedHTTPEnrollmentSubmission(claim.privateKey, challenge)
	if err != nil {
		t.Fatal(err)
	}
	rawSubmission, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	return func() *httptest.ResponseRecorder {
		request := authenticatedEnrollmentRequest(http.MethodPost, "/agent/v1/enrollment/complete", claim.claimID, claim.secret, rawSubmission)
		request.Header.Set("Idempotency-Key", "authenticated-enrollment-01")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
}
