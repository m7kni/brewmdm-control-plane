package endpoint_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
	protocolversionlock "github.com/m7kni/brewmdm-protocol/go/versionlock"
)

// A confirmed Mac receives its group's lock in signed policy, acknowledges it,
// and loses both when the Owner withdraws the pairing.
func TestReaderPairGroupProjection(t *testing.T) {
	t.Parallel()
	exerciseReaderPair(t, nil, "projection")
}

var groupProjectionReaders = []string{
	deviceauthv2.LocalHomebrewWritesReaderCapabilityV1, deviceauthv2.UpgradeSafetyReaderCapabilityV1,
	deviceauthv2.VersionLockProjectionReaderCapabilityV1, protocol.VisibilityCapabilityV1,
}

// projectionMac speaks to the mounted agent routes with the paired Mac's key.
type projectionMac struct {
	f                                *preauthorizedEnrollmentFixture
	router                           chi.Router
	key                              *ecdsa.PrivateKey
	device, keyID, enrol, generation uuid.UUID
}

func (m *projectionMac) send(method, path, token, idempotency string, body []byte) *httptest.ResponseRecorder {
	var content io.Reader
	if body != nil {
		content = bytes.NewReader(body)
	}
	request := httptest.NewRequest(method, path, content)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if idempotency != "" {
		request.Header.Set("Idempotency-Key", idempotency)
	}
	response := httptest.NewRecorder()
	m.router.ServeHTTP(response, request)
	return response
}

func (m *projectionMac) sign(t *testing.T, message []byte) string {
	t.Helper()
	digest := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, m.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	order := m.key.Params().N
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(order), 1)) > 0 {
		s.Sub(order, s)
	}
	return base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

func (m *projectionMac) candidate(t *testing.T, tag string, readers []string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"schemaId": tag, "deviceId": m.device.String(), "keyId": m.keyID.String(), "readerCapabilities": readers})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func (m *projectionMac) session(t *testing.T, name, tag string, readers []string) string {
	t.Helper()
	return m.open(t, name, m.candidate(t, tag, readers))
}

// open offers the exact candidate bytes and proves the device's key.
func (m *projectionMac) open(t *testing.T, name string, body []byte) string {
	t.Helper()
	response := m.send(http.MethodPost, "/agent/v1/authentication/challenges", "", "", body)
	if response.Code != http.StatusOK {
		t.Fatalf("%s challenge status = %d, want 200", name, response.Code)
	}
	var challenge struct {
		InstanceID, DeviceID, KeyID, ChallengeID, Challenge string
		IssuedAt, ExpiresAt                                 uint64
	}
	if err := json.Unmarshal(response.Body.Bytes(), &challenge); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	bodyDigest := base64.RawURLEncoding.EncodeToString(sum[:])
	signed, err := deviceauthv2.BuildSignedBytes(deviceauthv2.SignedEnvelope{
		ProtocolVersion: uint8(deviceauthv2.DeviceAuthenticationV2ProtocolVersion),
		InstanceID:      challenge.InstanceID, ProofKind: "device-session",
		Challenge: challenge.Challenge, ChallengeID: challenge.ChallengeID,
		DeviceID: challenge.DeviceID, KeyID: challenge.KeyID,
		Method: "POST", RegisteredRoute: "/agent/v1/authentication/session",
		IssuedAt: challenge.IssuedAt, ExpiresAt: challenge.ExpiresAt, BodyDigest: bodyDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := json.Marshal(map[string]any{
		"messageType": "proof-submission", "protocolVersion": deviceauthv2.DeviceAuthenticationV2ProtocolVersion,
		"challenge": challenge.Challenge, "challengeId": challenge.ChallengeID, "deviceId": challenge.DeviceID,
		"keyId": challenge.KeyID, "bodyDigest": bodyDigest, "signature": m.sign(t, signed),
	})
	if err != nil {
		t.Fatal(err)
	}
	response = m.send(http.MethodPost, "/agent/v1/authentication/session", "", "group-projection-"+name, proof)
	var issued struct {
		Session struct{ SessionToken string }
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &issued) != nil || issued.Session.SessionToken == "" {
		t.Fatalf("%s session status = %d, want an issued session", name, response.Code)
	}
	return issued.Session.SessionToken
}

func (m *projectionMac) fetch(t *testing.T, token string, want int) []byte {
	t.Helper()
	response := m.send(http.MethodGet, "/agent/v1/policy/effective", token, "", nil)
	if response.Code != want {
		t.Fatalf("effective policy status = %d, want %d", response.Code, want)
	}
	return response.Body.Bytes()
}

// policyTrust is what the Mac pinned at enrolment: the first key, whatever has
// replaced it since.
func (m *projectionMac) policyTrust(t *testing.T) protocol.ActiveEffectivePolicyTrust {
	t.Helper()
	trust := protocol.ActiveEffectivePolicyTrust{DeviceID: m.device.String()}
	var public []byte
	var epoch int64
	if err := m.f.harness.ApplicationPool().QueryRow(t.Context(), `SELECT instance_id::text,epoch,public_key FROM policy_signing_roots ORDER BY epoch LIMIT 1`).Scan(&trust.InstanceID, &epoch, &public); err != nil || epoch <= 0 {
		t.Fatalf("first signing root: %d, %v", epoch, err)
	}
	trust.SigningKeyEpoch = uint64(epoch) // #nosec G115 -- checked positive above.
	trust.PublicKey = base64.RawURLEncoding.EncodeToString(public)
	return trust
}

// projection fetches twice, authenticates the bytes as an agent would and
// checks the records the server kept for that revision.
func (m *projectionMac) projection(t *testing.T, token string, want protocol.VersionLockProjectionV10, lock *versionlock.ManifestRecord) protocol.EffectivePolicyBundleV10 {
	t.Helper()
	ctx, pool := t.Context(), m.f.harness.ApplicationPool()
	raw := m.fetch(t, token, http.StatusOK)
	if !bytes.Equal(raw, m.fetch(t, token, http.StatusOK)) {
		t.Fatal("an unchanged selection was signed again")
	}
	trust := m.policyTrust(t)
	bundle, verified, err := protocol.AuthenticateEffectivePolicyV10(raw, groupProjectionReaders, trust)
	if err != nil || bundle.Payload.VersionLockProjection != want {
		t.Fatalf("projection = %q, %v; want %q", bundle.Payload.VersionLockProjection, err, want)
	}
	assigned := 0
	if lock != nil {
		assigned = 1
		if err := protocol.VerifyVersionLockAssignmentReceiptBindingV10(verified, trust.InstanceID, trust.DeviceID, bundle.EffectiveRevision, lock.Digest, lock.Manifest.Snapshot.ID); err != nil {
			t.Fatalf("assignment %+v does not name the group's manifest: %v", bundle.Payload.VersionLockAssignment, err)
		}
		for _, formula := range lock.Manifest.Formulae {
			for _, bottle := range formula.Bottles {
				if bytes.Contains(raw, []byte(formula.Identity)) || bytes.Contains(raw, []byte(bottle.UpstreamSHA256)) {
					t.Fatal("signed policy exposed manifest or bottle contents")
				}
			}
		}
	}
	var rows, issuances int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM version_lock_assignments WHERE endpoint_id=$1 AND effective_revision=$2 AND signed_assignment=$3),
		(SELECT count(*) FROM policy_reader_issuances WHERE device_id=$1 AND effective_revision=$2 AND tier='projection' AND projection=$4 AND enrolment_id=$5 AND authentication_generation=$6)`,
		m.device, bundle.EffectiveRevision, raw, string(want), m.enrol, m.generation).Scan(&rows, &issuances); err != nil || rows != assigned || issuances != 1 {
		t.Fatalf("revision %d kept %d assignments and %d issuances, want %d and 1: %v", bundle.EffectiveRevision, rows, issuances, assigned, err)
	}
	return bundle
}

func (m *projectionMac) receipt(t *testing.T, bundle protocol.EffectivePolicyBundleV10) []byte {
	t.Helper()
	var fingerprint []byte
	var authority int64
	if err := m.f.harness.ApplicationPool().QueryRow(t.Context(), `SELECT k.key_fingerprint,e.authority_version FROM device_keys k JOIN managed_endpoints e ON e.id=k.device_id WHERE k.id=$1`, m.keyID).Scan(&fingerprint, &authority); err != nil || authority <= 0 {
		t.Fatalf("device authority: %d, %v", authority, err)
	}
	placeholder := append(append(make([]byte, 31), 1), append(make([]byte, 31), 1)...)
	value := protocolversionlock.ApplicationReceiptV1{
		SchemaID: protocolversionlock.ReceiptSchemaIDV1, ProtocolVersion: protocolversionlock.ProtocolVersionV1,
		InstanceID: bundle.InstanceID, DeviceID: bundle.DeviceID, DeviceKeyID: m.keyID.String(),
		DeviceKeyFingerprint:   base64.RawURLEncoding.EncodeToString(fingerprint),
		DeviceAuthorityVersion: uint64(authority), // #nosec G115 -- checked positive above.
		ReceiptID:              uuid.NewString(), EffectiveRevision: bundle.EffectiveRevision,
		ManifestDigest: bundle.Payload.VersionLockAssignment.ManifestDigest,
		Outcome:        protocolversionlock.OutcomeAppliedV1, OccurredAt: "2026-08-30T12:00:00.123Z",
		Signature: protocolversionlock.SignatureV1{
			Purpose: protocolversionlock.ReceiptPurposeV1, Domain: protocolversionlock.ReceiptDomainV1,
			Algorithm: protocolversionlock.ReceiptAlgorithmV1, Value: base64.RawURLEncoding.EncodeToString(placeholder),
		},
	}
	signed, err := protocolversionlock.BuildApplicationReceiptSignedBytesV1(value)
	if err != nil {
		t.Fatal(err)
	}
	value.Signature.Value = m.sign(t, signed)
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (m *projectionMac) acknowledge(t *testing.T, token string, receipt []byte, code int, status string) {
	t.Helper()
	response := m.send(http.MethodPost, "/agent/v1/version-lock/application-receipts", token, "", receipt)
	var body struct{ Status string }
	if response.Code != code || (status != "" && (json.Unmarshal(response.Body.Bytes(), &body) != nil || body.Status != status)) {
		t.Fatalf("receipt = %d %q, want %d %q", response.Code, body.Status, code, status)
	}
}

func seedProjectionGroups(t *testing.T, m *projectionMac, service *versionlock.Service) (first, second uuid.UUID, manifests [2]versionlock.ManifestRecord) {
	t.Helper()
	ctx, pool, owner := t.Context(), m.f.harness.ApplicationPool(), m.f.session.UserID
	brewfile := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO brewfiles(id,name,source,source_digest,created_by_user_id,created_at,updated_at) VALUES($1,'Projection fixture','{}',$2,$3,now(),now())`, brewfile, bytes.Repeat([]byte{0xaa}, sha256.Size), owner); err != nil {
		t.Fatal(err)
	}
	group := func(name string) uuid.UUID {
		t.Helper()
		id, digest := uuid.New(), sha256.Sum256([]byte(name))
		if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,now(),now())`, id, name, owner); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,now())`, id, name, digest[:], owner); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, id, m.device)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	raw, err := os.ReadFile("../versionlock/testdata/manifest-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := versionlock.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	for i := range manifests {
		if i == 1 {
			manifest.ManifestID, manifest.Formulae[0].Version = uuid.NewString(), "9.9.9"
		}
		if manifests[i], err = service.Generate(ctx, versionlock.GenerateInput{BrewfileID: brewfile.String(), ActorID: owner, Manifest: manifest}); err != nil {
			t.Fatal(err)
		}
	}
	return group("Projection group A"), group("Projection group B"), manifests
}

// mountProjectionAgent gives the Mac the production agent routes.
func mountProjectionAgent(t *testing.T, m *projectionMac) (*policy.Service, *versionlock.Service) {
	t.Helper()
	ctx, pool := t.Context(), m.f.harness.ApplicationPool()
	const origin = "https://control.example.test"
	if _, err := m.f.harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin=$1 WHERE singleton`, origin); err != nil {
		t.Fatal(err)
	}
	m.router = chi.NewRouter()
	agent, err := httpapi.NewAgentRoutesConfig(pool, audit.NewPostgresAppender(), testEnrollmentPolicyRecorder(), origin)
	if err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountAgentRoutes(m.router, agent); err != nil {
		t.Fatal(err)
	}
	material := sha256.Sum256([]byte("group projection fixture wrapping material"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	policies, locks := policy.NewService(pool, keys, audit.NewPostgresAppender()), versionlock.NewService(pool)
	if err := httpapi.MountAgentWaveTwoRoutes(m.router, httpapi.AgentWaveTwoRoutesConfig{
		Authority: httpapi.NewAgentSessionAuthorizer(pool), Policy: policies,
		Inventory: httpapi.NewAgentInventoryHTTPService(nil), Compliance: httpapi.NewAgentComplianceHTTPService(nil),
	}); err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountVersionLockReceiptRoutes(m.router, httpapi.VersionLockReceiptRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(pool), Service: locks}); err != nil {
		t.Fatal(err)
	}
	return policies, locks
}

// proveGroupProjection drives the live pair and returns the checks to run once
// the Owner has withdrawn it.
func proveGroupProjection(t *testing.T, m *projectionMac) func() {
	t.Helper()
	ctx, pool := t.Context(), m.f.harness.ApplicationPool()
	policies, locks := mountProjectionAgent(t, m)
	activate := func(expected uint64, ceilings []protocol.VersionCeilingV1) {
		t.Helper()
		open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
		input, err := policy.NewAuthoringInputWithTerms(open, open, &[]string{}, &[]protocol.EffectivePolicyBundleV2PackageReference{}, &[]string{})
		if err == nil && ceilings != nil {
			input, err = input.WithVersionCeilings(ceilings)
		}
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte{'a', byte(expected)}) // #nosec G115 -- a small fixture revision.
		request, err := policy.NewActivationRequest(m.f.session.UserID, m.f.session.ID, expected, digest[:], digest[:], input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := policies.Activate(ctx, request); err != nil {
			t.Fatal(err)
		}
	}
	lock := func(group uuid.UUID, digest *string, expected uint64) {
		t.Helper()
		if change, err := locks.SetGroupLock(ctx, m.f.session, group.String(), digest, expected); err != nil || !change.Changed {
			t.Fatalf("group lock = %+v, %v", change, err)
		}
	}
	first, second, manifests := seedProjectionGroups(t, m, locks)
	activate(0, nil)
	token := m.session(t, "paired", deviceauthv2.ReaderCapabilityCandidateSchemaIDV8, groupProjectionReaders)

	none := m.projection(t, token, protocol.VersionLockProjectionNoneV10, nil)
	lock(first, &manifests[0].Digest, 0)
	assigned := m.projection(t, token, protocol.VersionLockProjectionAssignedV10, &manifests[0])
	if assigned.EffectiveRevision <= none.EffectiveRevision {
		t.Fatal("a new lock reused the revision that said there was none")
	}
	receipt := m.receipt(t, assigned)
	m.acknowledge(t, token, receipt, http.StatusOK, "committed")
	m.acknowledge(t, token, receipt, http.StatusOK, "replayed")

	lock(second, &manifests[0].Digest, 0)
	if same := m.projection(t, token, protocol.VersionLockProjectionAssignedV10, &manifests[0]); same.EffectiveRevision != assigned.EffectiveRevision {
		t.Fatal("two groups on one manifest did not coalesce")
	}
	lock(second, &manifests[1].Digest, 1)
	conflict := m.projection(t, token, protocol.VersionLockProjectionConflictV10, nil)
	lock(first, nil, 1)
	moved := m.projection(t, token, protocol.VersionLockProjectionAssignedV10, &manifests[1])
	lock(second, nil, 2)
	withdrawn := m.projection(t, token, protocol.VersionLockProjectionNoneV10, nil)
	if conflict.EffectiveRevision <= assigned.EffectiveRevision || moved.EffectiveRevision <= conflict.EffectiveRevision || withdrawn.EffectiveRevision <= moved.EffectiveRevision {
		t.Fatal("a changed selection did not take a new revision")
	}

	// This reader cannot carry a ceiling, so it gets no policy that omits one.
	activate(1, []protocol.VersionCeilingV1{{
		Package:        protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: "homebrew/core/git"},
		MaximumVersion: "2.40.1_2",
	}})
	m.fetch(t, token, http.StatusServiceUnavailable)
	// A nil list would carry the ceiling forward; an empty one withdraws it.
	activate(2, []protocol.VersionCeilingV1{})
	// Scripts never travel in a policy, so an approved Run now neither changes
	// this one nor holds it back.
	unscripted := m.projection(t, token, protocol.VersionLockProjectionNoneV10, nil)
	library := managedscript.NewService(pool)
	script, err := library.Create(ctx, m.f.session, managedscript.CreateInput{Name: "Projection fixture", Draft: managedscript.Draft{
		Interpreter: "zsh", ExecutionContext: managedscript.ContextRoot, Body: "true", TimeoutMilliseconds: 10000, OutputBytesPerStream: 4096,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := library.RunNow(ctx, m.f.session, script.ID, []string{m.device.String()}, 1); err != nil {
		t.Fatal(err)
	}
	if same := m.projection(t, token, protocol.VersionLockProjectionNoneV10, nil); same.EffectiveRevision != unscripted.EffectiveRevision {
		t.Fatal("a queued script changed the policy")
	}
	lock(first, &manifests[0].Digest, 2)
	placed := m.projection(t, token, protocol.VersionLockProjectionAssignedV10, &manifests[0])

	// Editing the Brewfile refuses a new lock to the old manifest, but the one
	// in place keeps its revision and survives the next policy change.
	if tag, err := pool.Exec(ctx, `UPDATE brewfiles SET source_digest=$1 WHERE name='Projection fixture'`, bytes.Repeat([]byte{0xbb}, sha256.Size)); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("edit the Brewfile: %v, %v", tag, err)
	}
	if _, err := locks.SetGroupLock(ctx, m.f.session, second.String(), &manifests[0].Digest, 3); !errors.Is(err, versionlock.ErrStaleSource) {
		t.Fatalf("new lock to a stale manifest: %v", err)
	}
	if kept := m.projection(t, token, protocol.VersionLockProjectionAssignedV10, &manifests[0]); kept.EffectiveRevision != placed.EffectiveRevision {
		t.Fatal("a Brewfile edit changed the signed lock")
	}
	activate(3, nil)
	if kept := m.projection(t, token, protocol.VersionLockProjectionAssignedV10, &manifests[0]); kept.EffectiveRevision <= placed.EffectiveRevision {
		t.Fatal("a new baseline did not take a new revision")
	}

	return func() {
		t.Helper()
		// The session itself is still active: only the lost pair refuses it.
		digest, err := base64.RawURLEncoding.DecodeString(token)
		if err != nil {
			t.Fatal("decode session credential")
		}
		sum := sha256.Sum256(digest)
		var active bool
		if err := pool.QueryRow(ctx, `SELECT status='active' FROM device_sessions WHERE token_digest=$1`, sum[:]).Scan(&active); err != nil || !active {
			t.Fatalf("withdrawal ended the session (%v), so this cannot prove the pair check", err)
		}
		m.fetch(t, token, http.StatusUnauthorized)
		m.acknowledge(t, token, receipt, http.StatusUnauthorized, "")
		response := m.send(http.MethodPost, "/agent/v1/authentication/challenges", "", "", m.candidate(t, deviceauthv2.ReaderCapabilityCandidateSchemaIDV8, groupProjectionReaders))
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("unpaired group reader challenge = %d, want 401", response.Code)
		}
		// The same Mac keeps its ordinary policy, which says nothing of a lock.
		ordinary := m.session(t, "ordinary", deviceauthv2.ReaderCapabilityCandidateSchemaIDV5, []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1, protocol.VisibilityCapabilityV1})
		var document struct{ Payload map[string]json.RawMessage }
		if err := json.Unmarshal(m.fetch(t, ordinary, http.StatusOK), &document); err != nil || document.Payload == nil || document.Payload["versionLockAssignment"] != nil || document.Payload["versionLockProjection"] != nil {
			t.Fatalf("ordinary policy after withdrawal carried a lock: %v", err)
		}
	}
}
