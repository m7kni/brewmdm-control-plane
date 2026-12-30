package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyack"
	"github.com/m7kni/brewmdm-control-plane/internal/policyterm"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestInstallCandidateEvidenceLifecycleHTTP(t *testing.T) {
	t.Parallel()
	f := newVersionLockReaderHTTPFixture(t)
	ctx, pool := t.Context(), f.h.ApplicationPool()
	_, credentials := seedReadScopeSession(ctx, t, f.h, authz.Owner)
	evidence := policyterm.NewEvidenceService(pool)
	const origin = "https://control.example.test"
	if err := MountPolicyTermRoutes(f.router, &PolicyTermRoutesConfig{
		Sessions: auth.NewStore(pool), AgentAuthority: NewAgentSessionAuthorizer(pool), Evidence: evidence,
		Activation: policyTermActivationStub{}, Conformance: conformance.NewService(pool, 50), Remediation: ownerOperationServiceStub{},
		Ceilings: versionCeilingsStub{}, CeilingAuthoring: versionCeilingsStub{}, ExpectedOrigin: origin, ResponseBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	token := f.session(t, "candidate-evidence", "", nil)
	post := func(raw []byte) *httptest.ResponseRecorder {
		return postPolicyEvidence(t, f, token, "/api/v1/agent/install-candidate-licence-evidence", raw)
	}
	commit := func(raw []byte) policyterm.EvidenceReceipt {
		t.Helper()
		r := post(raw)
		var got policyterm.EvidenceReceipt
		if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &got) != nil || got.Replayed {
			t.Fatalf("accept candidate evidence = %d %s", r.Code, r.Body.String())
		}
		return got
	}
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	other, otherObservation := uuid.NewString(), uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		VALUES ($1,'Other evidence endpoint','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, other, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := evidence.Report(ctx, other, candidateEvidenceFixture(otherObservation, now.Add(-2*time.Hour))); err != nil {
		t.Fatal(err)
	}
	const samples = 64
	oldest := uuid.NewString()
	commit(candidateEvidenceFixture(oldest, now.Add(-time.Hour)))
	for range samples - 1 {
		commit(candidateEvidenceFixture(uuid.NewString(), now.Add(-time.Minute)))
	}
	latest := uuid.NewString()
	inside := now.Add(time.Second).UTC()
	last := candidateEvidenceFixture(latest, inside)
	saved := commit(last)
	if saved.ObservationID != latest || !saved.CollectedAt.Equal(inside) {
		t.Fatalf("candidate receipt = %+v, want %s at %s", saved, latest, inside)
	}
	future := uuid.NewString()
	if r := post(candidateEvidenceFixture(future, now.Add(24*time.Hour))); r.Code != http.StatusBadRequest {
		t.Errorf("candidate outside the collection window = HTTP %d, want 400", r.Code)
	}
	var replay policyterm.EvidenceReceipt
	if r := post(last); r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &replay) != nil || !replay.Replayed || replay.ObservationID != saved.ObservationID || !replay.CollectedAt.Equal(saved.CollectedAt) {
		t.Fatalf("candidate evidence replay = %d %s", r.Code, r.Body.String())
	}
	if r := post(bytes.Replace(last, []byte(`"MIT"`), []byte(`"BSD-2-Clause"`), 1)); r.Code != http.StatusConflict {
		t.Fatalf("candidate evidence conflict = %d %s", r.Code, r.Body.String())
	}

	var retained, packages int
	var expired, futureStored bool
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM install_candidate_licence_evidence WHERE device_id=$1),
		(SELECT count(*) FROM install_candidate_licence_evidence_packages WHERE device_id=$1),
		EXISTS (SELECT 1 FROM install_candidate_licence_evidence WHERE device_id=$1 AND observation_id=$2),
		EXISTS (SELECT 1 FROM install_candidate_licence_evidence WHERE device_id=$1 AND observation_id=$3)`, f.deviceID, oldest, future).Scan(&retained, &packages, &expired, &futureStored); err != nil {
		t.Fatal(err)
	}
	if retained <= 0 || retained >= samples || packages != retained || expired || futureStored {
		t.Errorf("candidate retention = %d reports, %d packages, oldest present %t, future present %t", retained, packages, expired, futureStored)
	}
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/conformance", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	var page conformance.Page
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil {
		t.Fatalf("conformance read = %d %s", response.Code, response.Body.String())
	}
	if !slices.ContainsFunc(page.CandidateEvidence, func(report conformance.CandidateReport) bool {
		return report.DeviceID == other && report.ObservationID == otherObservation
	}) {
		t.Error("other device's candidate evidence was not on the conformance page")
	}
}

func TestPolicyAcknowledgementEvidenceLifecycleHTTP(t *testing.T) {
	t.Parallel()
	f := newVersionLockReaderHTTPFixture(t)
	ctx, pool := t.Context(), f.h.ApplicationPool()
	if err := MountPolicyAcknowledgementRoutes(f.router, PolicyAcknowledgementRoutesConfig{
		Authority: NewAgentSessionAuthorizer(pool), Service: policyack.NewService(pool),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin='https://control.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	material := sha256.Sum256([]byte("acknowledgement lifecycle fixture"))
	key, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	service := policy.NewService(pool, key, audit.NewPostgresAppender())
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	input, err := policy.NewAuthoringInput(open, open)
	if err != nil {
		t.Fatal(err)
	}
	activation, err := policy.NewActivationRequest(f.owner.UserID, f.owner.ID, 0, material[:], material[:], input)
	if err != nil {
		t.Fatal(err)
	}
	published, err := service.Activate(ctx, activation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policy_delivery_records(endpoint_id,effective_revision,baseline_revision,delivered_at) VALUES ($1,1,$2,clock_timestamp())`, f.deviceID, published.Revision); err != nil {
		t.Fatal(err)
	}
	token := f.session(t, "acknowledgement-evidence", "", nil)
	post := func(id string, revision int, outcome string, want int) policyack.Result {
		t.Helper()
		reason := ""
		if outcome != "applied" {
			reason = `,"reason":"test refusal"`
		}
		raw := fmt.Appendf(nil, `{"schemaId":"urn:brewmdm:protocol:policy-application-acknowledgement:v1","protocolVersion":1,"acknowledgementId":%q,"effectiveRevision":%d,"outcome":%q,"occurredAt":"2026-08-12T10:15:30Z"%s}`, id, revision, outcome, reason)
		r := postPolicyEvidence(t, f, token, "/agent/v1/policy/application-acknowledgements", raw)
		var receipt policyack.Result
		if r.Code != want || json.Unmarshal(r.Body.Bytes(), &receipt) != nil {
			t.Fatalf("policy acknowledgement = %d %s, want %d", r.Code, r.Body.String(), want)
		}
		return receipt
	}
	const samples = 96
	oldest := uuid.NewString()
	original := post(oldest, 1, "applied", http.StatusOK)
	for range samples - 1 {
		id := uuid.NewString()
		post(id, 1, "applied", http.StatusOK)
		post(id, 1, "failed", http.StatusConflict)
		post(uuid.NewString(), 2, "applied", http.StatusConflict)
	}
	latest := uuid.NewString()
	committed := post(latest, 1, "failed", http.StatusOK)
	replayed := post(latest, 1, "failed", http.StatusOK)
	if committed.Status != "committed" || replayed.Status != "replayed" || committed.ReceivedAt.IsZero() || !committed.ReceivedAt.Equal(replayed.ReceivedAt) {
		t.Fatalf("latest outcome receipt = %+v, replay = %+v", committed, replayed)
	}
	var acknowledgements, refusals int
	var expired bool
	var projected string
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM policy_application_acknowledgements WHERE endpoint_id=$1),
		(SELECT count(*) FROM policy_application_acknowledgement_audits WHERE endpoint_id=$1),
		EXISTS (SELECT 1 FROM policy_application_acknowledgements WHERE endpoint_id=$1 AND acknowledgement_id=$2),
		(SELECT application_state FROM policy_application_state_projection WHERE endpoint_id=$1 AND effective_revision=1)`, f.deviceID, oldest).Scan(&acknowledgements, &refusals, &expired, &projected); err != nil {
		t.Fatal(err)
	}
	if acknowledgements <= 0 || acknowledgements >= samples || refusals <= 0 || refusals >= samples || expired || projected != "failed" {
		t.Fatalf("policy acknowledgement retention = %d receipts, %d refusals, oldest present %t, projected %s", acknowledgements, refusals, expired, projected)
	}
	assertProjection := func(state string, receipt policyack.Result) {
		t.Helper()
		var received time.Time
		if err := pool.QueryRow(ctx, `SELECT application_state,received_at FROM policy_application_state_projection WHERE endpoint_id=$1 AND effective_revision=1`, f.deviceID).Scan(&projected, &received); err != nil {
			t.Fatal(err)
		}
		if projected != state || !received.Equal(receipt.ReceivedAt) {
			t.Errorf("policy projection = %s at %s, want %s at %s", projected, received, state, receipt.ReceivedAt)
		}
	}
	assertConflict := func(id, outcome string) {
		t.Helper()
		post(id, 1, outcome, http.StatusConflict)
		var audited bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM policy_application_acknowledgement_audits WHERE endpoint_id=$1 AND acknowledgement_id=$2 AND disposition='conflicting-idempotency-reuse')`, f.deviceID, id).Scan(&audited); err != nil || !audited {
			t.Fatalf("conflict audit for %s = %t, error %v", id, audited, err)
		}
	}
	assertConflict(latest, "applied")
	assertProjection("failed", committed)
	// All reports have the same endpoint timestamp, including the oldest success.
	retry := post(oldest, 1, "applied", http.StatusOK)
	assertProjection("failed", committed)
	if retry.Status != "replayed" || !retry.ReceivedAt.Equal(original.ReceivedAt) {
		t.Errorf("evicted acknowledgement retry = %+v, want original receipt %+v", retry, original)
	}
	assertConflict(oldest, "failed")
	assertProjection("failed", committed)
	later := post(uuid.NewString(), 1, "applied", http.StatusOK)
	if later.Status != "committed" || !later.ReceivedAt.After(committed.ReceivedAt) {
		t.Fatalf("later acknowledgement = %+v, previous receipt %+v", later, committed)
	}
	assertProjection("applied", later)
}

func candidateEvidenceFixture(id string, observed time.Time) []byte {
	return fmt.Appendf(nil, `{"schemaId":"urn:brewmdm:protocol:install-candidate-licence-evidence:v1","protocolVersion":1,"observationId":%q,"collectedAt":%q,"candidate":{"kind":"formula","identity":"example/tools/formula"},"closureComplete":true,"packages":[{"package":{"kind":"formula","identity":"example/tools/formula"},"direct":true,"closureDepth":0,"licenceExpression":"MIT"}]}`, id, observed.UTC().Format(time.RFC3339Nano))
}

func postPolicyEvidence(t *testing.T, f versionLockReaderHTTPFixture, token, path string, raw []byte) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader(raw))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}
