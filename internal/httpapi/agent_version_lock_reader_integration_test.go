package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestAuthenticatedHTTPDeviceSessionBindsV5ReaderCapabilitiesToExactCandidate(t *testing.T) {
	t.Parallel()
	f := newVersionLockReaderHTTPFixture(t)
	const (
		v5       = deviceauthv2.ReaderCapabilityCandidateSchemaIDV5
		lock     = protocol.VisibilityCapabilityV1
		safety   = deviceauthv2.UpgradeSafetyReaderCapabilityV1
		ceilings = deviceauthv2.VersionCeilingsEnforcementCapabilityV1
		tap      = deviceauthv2.ManagedTapTrustReaderCapabilityV1
		scripts  = deviceauthv2.ManagedScriptsReaderCapabilityV2
	)
	oldToken := f.session(t, "v1", "", []string{safety})
	for _, test := range []struct {
		name, tag string
		set       []string
	}{
		{"v2", deviceauthv2.ReaderCapabilityCandidateSchemaIDV2, []string{safety, ceilings}},
		{"v3", deviceauthv2.ReaderCapabilityCandidateSchemaIDV3, []string{tap}},
		{"v4", deviceauthv2.ReaderCapabilityCandidateSchemaIDV4, []string{scripts, tap}},
		{"lock", v5, []string{lock}},
		{"lock-safety", v5, []string{safety, lock}},
		{"lock-ceilings", v5, []string{ceilings, lock}},
		{"lock-safety-ceilings", v5, []string{safety, ceilings, lock}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.session(t, test.name, test.tag, test.set)
		})
	}

	candidate := f.candidate(v5, []string{lock})
	pending := requestDeviceAuthenticationChallenge(t, f.router, candidate)
	counts := func(t *testing.T) (challenges, sessions int) {
		t.Helper()
		if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT (SELECT count(*) FROM device_authentication_challenges WHERE device_id=$1), (SELECT count(*) FROM device_sessions WHERE device_id=$1)`, f.deviceID).Scan(&challenges, &sessions); err != nil {
			t.Fatal(err)
		}
		return challenges, sessions
	}
	beforeChallenges, beforeSessions := counts(t)
	for _, test := range []struct {
		name, tag string
		set       []string
	}{
		{"untagged-lock", "", []string{lock}},
		{"v2-lock", deviceauthv2.ReaderCapabilityCandidateSchemaIDV2, []string{lock}},
		{"v3-lock", deviceauthv2.ReaderCapabilityCandidateSchemaIDV3, []string{lock}},
		{"v4-lock", deviceauthv2.ReaderCapabilityCandidateSchemaIDV4, []string{lock}},
		{"missing-lock", v5, []string{safety}},
		{"no-capabilities", v5, nil},
		{"unknown-tag", "urn:example:unknown-reader", []string{lock}},
		{"unknown-token", v5, []string{"example-reader/v1", lock}},
		{"v5-tap", v5, []string{tap, lock}},
		{"v5-script", v5, []string{scripts, lock}},
		{"duplicate", v5, []string{lock, lock}},
		{"unsorted", v5, []string{lock, ceilings}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/authentication/challenges", bytes.NewReader(f.candidate(test.tag, test.set)))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			f.router.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("candidate status = %d, want 400", response.Code)
			}
		})
	}
	var status string
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT status FROM device_authentication_challenges WHERE id=$1`, pending.ChallengeID).Scan(&status); err != nil || status != "pending" {
		t.Fatalf("refused candidates changed pending challenge: status=%q err=%v", status, err)
	}
	if challenges, sessions := counts(t); challenges != beforeChallenges || sessions != beforeSessions {
		t.Fatalf("refused candidates changed row counts: challenges %d -> %d, sessions %d -> %d", beforeChallenges, challenges, beforeSessions, sessions)
	}

	var compact bytes.Buffer
	if err := json.Compact(&compact, candidate); err != nil {
		t.Fatal(err)
	}
	for i, test := range []struct {
		name string
		body []byte
	}{{"same-set-different-bytes", compact.Bytes()}, {"older-candidate", f.candidate(deviceauthv2.ReaderCapabilityCandidateSchemaIDV2, nil)}} {
		t.Run(test.name, func(t *testing.T) {
			challenge := pending
			if i != 0 {
				challenge = requestDeviceAuthenticationChallenge(t, f.router, candidate)
			}
			proof := signedDeviceAuthenticationSubmission(t, f.privateKey, challenge, authCandidateDigest(test.body))
			response := requestDeviceAuthenticationSession(t, f.router, proof, "version-lock-refused-"+test.name)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("nonmatching proof status = %d, want 401", response.Code)
			}
			var state string
			var issued bool
			if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT c.status, EXISTS(SELECT 1 FROM device_sessions s WHERE s.authentication_challenge_id=c.id) FROM device_authentication_challenges c WHERE c.id=$1`, challenge.ChallengeID).Scan(&state, &issued); err != nil || issued || state != "failed" {
				t.Fatalf("refused proof state=%q issued=%t err=%v", state, issued, err)
			}
		})
	}
	if _, sessions := counts(t); sessions != beforeSessions {
		t.Fatalf("refused proofs changed session count: %d -> %d", beforeSessions, sessions)
	}
	app := f.h.ApplicationPool()
	decoded, err := base64.RawURLEncoding.DecodeString(oldToken)
	if err != nil {
		t.Fatal("decode old session fixture credential")
	}
	tokenDigest := sha256.Sum256(decoded)
	var retained []string
	if err := app.QueryRow(t.Context(), `SELECT reader_capabilities FROM device_sessions WHERE token_digest=$1 AND status='active'`, tokenDigest[:]).Scan(&retained); err != nil || !slices.Equal(retained, []string{safety}) {
		t.Fatalf("older authenticated set changed: %v (%v)", retained, err)
	}
	var pre, post, anomalies int
	if err := app.QueryRow(t.Context(), `SELECT
		(SELECT COALESCE(sum(failures),0) FROM device_authority_admission WHERE key_kind='pre-resolution'),
		(SELECT COALESCE(sum(failures),0) FROM device_authority_admission WHERE key_kind='post-resolution'),
		(SELECT count(*) FROM audit_events WHERE event_type='device.authentication.anomaly' AND subject_id=$1 AND data->>'anomalyClass'='session-proof-verification-failed')`, f.deviceID).Scan(&pre, &post, &anomalies); err != nil || pre != 2 || post != 2 || anomalies != 2 {
		t.Fatalf("proof refusal accounting pre=%d post=%d audit=%d: %v", pre, post, anomalies, err)
	}
}

func TestAuthenticatedHTTPV5ReaderKeepsOrdinarySignedPolicy(t *testing.T) {
	t.Parallel()
	f := newVersionLockReaderHTTPFixture(t)
	f.seedGroupLock(t)
	app := f.h.ApplicationPool()
	material := sha256.Sum256([]byte("version lock HTTP fixture wrapping material"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE brewmdm_instance_identity SET public_origin='https://control.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	service := policy.NewService(app, keys, audit.NewPostgresAppender())
	if err := MountAgentWaveTwoRoutes(f.router, AgentWaveTwoRoutesConfig{
		Authority: NewAgentSessionAuthorizer(app), Policy: service,
		Inventory: NewAgentInventoryHTTPService(nil), Compliance: NewAgentComplianceHTTPService(nil),
	}); err != nil {
		t.Fatal(err)
	}
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	input, err := policy.NewAuthoringInputWithTerms(open, open, &[]string{}, &[]protocol.EffectivePolicyBundleV2PackageReference{}, &[]string{})
	if err != nil {
		t.Fatal(err)
	}
	ceiling := protocol.VersionCeilingV1{Package: protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: "homebrew/core/git"}, MaximumVersion: "2.40.1_2"}
	input, err = input.WithVersionCeilings([]protocol.VersionCeilingV1{ceiling})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("version lock HTTP fixture activation"))
	activation, err := policy.NewActivationRequest(f.owner.UserID, f.owner.ID, 0, digest[:], digest[:], input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Activate(t.Context(), activation); err != nil {
		t.Fatal(err)
	}

	fetch := func(t *testing.T, credential string) []byte {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/agent/v1/policy/effective", nil)
		request.Header.Set("Authorization", "Bearer "+credential)
		response := httptest.NewRecorder()
		f.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("effective policy status = %d, want 200", response.Code)
		}
		return response.Body.Bytes()
	}
	const (
		v2       = deviceauthv2.ReaderCapabilityCandidateSchemaIDV2
		v5       = deviceauthv2.ReaderCapabilityCandidateSchemaIDV5
		lock     = protocol.VisibilityCapabilityV1
		ceilings = deviceauthv2.VersionCeilingsEnforcementCapabilityV1
	)
	for _, test := range []struct {
		name              string
		ordinary, capable []string
	}{
		{"v2", nil, []string{lock}},
		{"v4-ceilings", []string{ceilings}, []string{ceilings, lock}},
	} {
		t.Run(test.name, func(t *testing.T) {
			old := fetch(t, f.session(t, test.name+"-ordinary", v2, test.ordinary))
			var before int64
			if err := app.QueryRow(t.Context(), `SELECT highest_effective_revision FROM policy_device_heads WHERE device_id=$1`, f.deviceID).Scan(&before); err != nil {
				t.Fatal(err)
			}
			got := fetch(t, f.session(t, test.name+"-inert", v5, test.capable))
			if !bytes.Equal(got, old) {
				t.Fatal("inert capability changed ordinary signed bytes or allocated a new revision")
			}
			var payload struct{ Payload map[string]json.RawMessage }
			if err := json.Unmarshal(got, &payload); err != nil || payload.Payload == nil || payload.Payload["versionLockAssignment"] != nil {
				t.Fatalf("ordinary policy carried a lock member or had invalid payload: %v", err)
			}
			var after int64
			var publicKey []byte
			if err := app.QueryRow(t.Context(), `SELECT h.highest_effective_revision,r.public_key FROM policy_device_heads h JOIN policy_effective_bundles b ON b.device_id=h.device_id AND b.effective_revision=h.highest_effective_revision JOIN policy_signing_roots r ON r.epoch=b.signing_epoch WHERE h.device_id=$1`, f.deviceID).Scan(&after, &publicKey); err != nil || after != before {
				t.Fatalf("inert projection head %d -> %d: %v", before, after, err)
			}
			encodedKey := base64.RawURLEncoding.EncodeToString(publicKey)
			if len(test.ordinary) == 0 {
				bundle, err := protocol.DecodeEffectivePolicyTransportV2(got)
				if err != nil || len(bundle.Signatures) != 1 || payload.Payload["versionCeilings"] != nil {
					t.Fatalf("ordinary v2 policy changed: %v", err)
				}
				envelope := protocol.EffectivePolicySignedEnvelopeV2{InstanceID: bundle.InstanceID, DeviceID: bundle.DeviceID, BaselineRevision: bundle.BaselineRevision, EffectiveRevision: bundle.EffectiveRevision, SigningKeyEpoch: bundle.SigningKeyEpoch, IssuedAt: bundle.IssuedAt, CanonicalPayloadSHA256: bundle.CanonicalPayloadSHA256, CanonicalPayloadLength: bundle.CanonicalPayloadLength}
				if valid, err := protocol.VerifyEffectivePolicySignatureV2(encodedKey, bundle.Signatures[0].Signature, envelope); !valid || err != nil {
					t.Fatalf("ordinary v2 signature: %v", err)
				}
				return
			}
			bundle, err := protocol.DecodeEffectivePolicyTransportV4(got, test.ordinary)
			if err != nil || !slices.Equal(bundle.Payload.VersionCeilings, []protocol.VersionCeilingV1{ceiling}) || len(bundle.Signatures) != 1 {
				t.Fatalf("ordinary v4 ceiling was not retained: %v", err)
			}
			if valid, err := protocol.VerifyEffectivePolicySignatureV4(encodedKey, bundle.Signatures[0].Signature, bundle, test.ordinary); !valid || err != nil {
				t.Fatalf("ordinary v4 signature: %v", err)
			}
		})
	}
	var anchors, receipts int
	if err := app.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM version_lock_assignments WHERE endpoint_id=$1), (SELECT count(*) FROM version_lock_signed_application_receipts WHERE endpoint_id=$1)`, f.deviceID).Scan(&anchors, &receipts); err != nil || anchors != 0 || receipts != 0 {
		t.Fatalf("inert policy recorded lock assignments=%d receipts=%d: %v", anchors, receipts, err)
	}
}

type versionLockReaderHTTPFixture struct {
	h               *testdb.Harness
	router          chi.Router
	owner           auth.Session
	deviceID, keyID string
	privateKey      *ecdsa.PrivateKey
}

func newVersionLockReaderHTTPFixture(t *testing.T) versionLockReaderHTTPFixture {
	t.Helper()
	h := startAPITokenHarness(t) // Current schema, not the older agent fragment subset.
	ctx := t.Context()
	f := versionLockReaderHTTPFixture{h: h, router: chi.NewRouter(), owner: seedAPITokenBrowserSession(ctx, t, h, authz.Owner), deviceID: uuid.NewString(), keyID: uuid.NewString()}
	var err error
	f.privateKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := f.privateKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	app := h.ApplicationPool()
	if _, err := app.Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1,'Version lock fixture','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, f.deviceID, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at) VALUES ($1,$2,1,$3,'active',clock_timestamp())`, f.keyID, f.deviceID, publicKey); err != nil {
		t.Fatal(err)
	}
	config, err := NewAgentRoutesConfig(app, audit.NewPostgresAppender(), agentEnrollmentPolicyRecorder{}, "https://control.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := MountAgentRoutes(f.router, config); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f versionLockReaderHTTPFixture) candidate(tag string, readers []string) []byte {
	// Deliberately use hand-written member order and spacing rather than the encoder.
	body := fmt.Sprintf("{\n  \"keyId\": %q,\n  \"deviceId\": %q", f.keyID, f.deviceID)
	if tag != "" {
		body += fmt.Sprintf(",\n  \"schemaId\": %q", tag)
	}
	if readers != nil {
		raw, err := json.Marshal(readers)
		if err != nil {
			panic(err) // A slice of strings has no JSON marshal failure modes.
		}
		body += ",\n  \"readerCapabilities\": " + string(raw)
	}
	return []byte(body + "\n}")
}

func authCandidateDigest(body []byte) string {
	digest := sha256.Sum256(body)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func (f versionLockReaderHTTPFixture) session(t *testing.T, name, tag string, readers []string) string {
	t.Helper()
	body := f.candidate(tag, readers)
	challenge := requestDeviceAuthenticationChallenge(t, f.router, body)
	digest := authCandidateDigest(body)
	if challenge.BodyDigest != digest {
		t.Fatal("challenge does not bind the exact candidate bytes")
	}
	proof := signedDeviceAuthenticationSubmission(t, f.privateKey, challenge, digest)
	key := "version-lock-reader-" + name
	decode := func(response *httptest.ResponseRecorder) (string, json.RawMessage, string) {
		t.Helper()
		if response.Code != http.StatusOK {
			t.Fatalf("authentication status = %d, want 200", response.Code)
		}
		var issued struct {
			Session         struct{ SessionToken string }
			Receipt         json.RawMessage
			CredentialState string
		}
		if err := json.Unmarshal(response.Body.Bytes(), &issued); err != nil {
			t.Fatalf("decode authentication response: %v", err)
		}
		return issued.Session.SessionToken, issued.Receipt, issued.CredentialState
	}
	token, receipt, state := decode(requestDeviceAuthenticationSession(t, f.router, proof, key))
	if state != "issued" || token == "" || len(receipt) == 0 {
		t.Fatal("signed proof did not yield a session and receipt")
	}
	replayToken, replayReceipt, replayState := decode(requestDeviceAuthenticationSession(t, f.router, proof, key))
	if replayState != "not-reissued" || replayToken != "" || !bytes.Equal(replayReceipt, receipt) {
		t.Fatal("exact proof replay changed the receipt or minted another credential")
	}
	var storedBodyDigest []byte
	var challengeSet, sessionSet []string
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT c.body_digest,c.reader_capabilities,s.reader_capabilities FROM device_authentication_challenges c JOIN device_sessions s ON s.authentication_challenge_id=c.id WHERE c.id=$1 AND c.status='consumed'`, challenge.ChallengeID).Scan(&storedBodyDigest, &challengeSet, &sessionSet); err != nil {
		t.Fatal(err)
	}
	if base64.RawURLEncoding.EncodeToString(storedBodyDigest) != digest || !slices.Equal(challengeSet, readers) || !slices.Equal(sessionSet, readers) {
		t.Fatalf("stored digest or capability set differs: challenge=%v session=%v want=%v", challengeSet, sessionSet, readers)
	}
	return token
}

func (f versionLockReaderHTTPFixture) seedGroupLock(t *testing.T) (string, string) {
	t.Helper()
	ctx := t.Context()
	groupID, brewfileID := uuid.New(), uuid.New()
	membership := sha256.Sum256([]byte(f.deviceID))
	if err := pgx.BeginFunc(ctx, f.h.ApplicationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO brewfiles(id,name,source,source_digest,created_by_user_id,created_at,updated_at) VALUES($1,'Version lock fixture','{}',$2,$3,now(),now())`, brewfileID, bytes.Repeat([]byte{0xaa}, sha256.Size), f.owner.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Version lock fixture',1,$2,now(),now())`, groupID, f.owner.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Version lock fixture',$2,$3,now())`, groupID, membership[:], f.owner.UserID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, groupID, f.deviceID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../versionlock/testdata/manifest-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := versionlock.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	service := versionlock.NewService(f.h.ApplicationPool())
	generated, err := service.Generate(ctx, versionlock.GenerateInput{BrewfileID: brewfileID.String(), ActorID: f.owner.UserID, Manifest: manifest})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetGroupLock(ctx, f.owner, groupID.String(), &generated.Digest, 0); err != nil {
		t.Fatal(err)
	}
	return groupID.String(), generated.Digest
}

func TestMountedGroupLockDriftRequiresConsistentManifest(t *testing.T) {
	t.Parallel()
	f := newVersionLockReaderHTTPFixture(t)
	group, digest := f.seedGroupLock(t)
	_, creds := seedReadScopeSession(t.Context(), t, f.h, authz.Owner)
	app := f.h.ApplicationPool()
	if err := MountVersionLockRoutes(f.router, VersionLockRoutesConfig{
		Sessions: auth.NewStore(app), ExpectedOrigin: readScopeOrigin, ResponseBytes: 1 << 20,
		Reads: versionlock.NewVisibilityService(app, 50), GroupLocks: versionlock.NewService(app),
	}); err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string, status int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, "/api/v1/version-locks/"+path, bytes.NewBufferString(body))
		addBrowserSessionCredentials(r, creds.SessionToken, creds.CSRFToken)
		r.Header.Set("Origin", readScopeOrigin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: HTTP %d, want %d and no-store", method, path, w.Code, status)
		}
		return w.Body.Bytes()
	}
	var result struct{ Items []versionlock.DriftVisibility }
	if err := json.Unmarshal(request("GET", "drift", "", 200), &result); err != nil || len(result.Items) == 0 {
		t.Fatalf("expected group drift before inventory: %v", err)
	}
	for _, row := range result.Items {
		if row.EndpointID != f.deviceID || row.GroupID == nil || *row.GroupID != group || row.ManifestDigest != digest || row.EffectiveRevision != nil || row.Status != "unproven" || row.ObservationID != nil {
			t.Fatalf("unexpected group comparison: %+v", row)
		}
	}
	request("PUT", "group-locks/"+group, `{"manifestDigest":null,"expectedRevision":0}`, 409)
	// The document is still canonical with a matching digest. The relational
	// snapshot alone is stale, so there is no safe comparison to publish.
	if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE version_lock_manifests SET snapshot_id='other-snapshot' WHERE manifest_digest=decode($1,'hex')`, digest); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(request("GET", "drift", "", 503), []byte(`"items"`)) {
		t.Fatal("invalid evidence returned a partial comparison")
	}
	withdrawn := request("PUT", "group-locks/"+group, `{"manifestDigest":null,"expectedRevision":1}`, 200)
	if !bytes.Contains(withdrawn, []byte(`"manifestDigest":null`)) || !bytes.Contains(withdrawn, []byte(`"revision":2`)) {
		t.Fatal("withdrawal did not return an explicit empty lock at the next revision")
	}
	if got := request("GET", "drift", "", 200); !bytes.Equal(bytes.TrimSpace(got), []byte(`{"items":[]}`)) {
		t.Fatal("withdrawal revived the previous lock")
	}
}
