package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrorassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const withdrawalProofTarget = "/api/v1/homebrew-mirror-assignments/endpoints/"
const withdrawalProofEffective = "/agent/v1/homebrew-mirror-assignment/effective"

func TestMirrorWithdrawalProductionRouter(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	pool := proof.harness.ApplicationPool()
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	router := withdrawalProofRouter(t, proof, tokens, nil)
	proof.server = httptest.NewServer(router)
	t.Cleanup(proof.server.Close)
	ctx := t.Context()
	var instanceID, controlID string
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	control := proof.seedSelectedEndpoint(t, 0x63)
	controlDigest := sha256.Sum256(control)
	if err := pool.QueryRow(ctx, `SELECT device_id FROM device_sessions WHERE token_digest=$1`, controlDigest[:]).Scan(&controlID); err != nil {
		t.Fatal(err)
	}
	fixture := mirrorAssignmentProof{instanceID: instanceID, endpointID: proof.endpointID, agentToken: proof.agentToken}
	prior, current, neighbour := fixture.assignment(8, uuid.NewString()), fixture.assignment(9, uuid.NewString()), fixture.assignment(10, uuid.NewString())
	priorKey, currentKey, controlKey := "mirror-publish-prior-01", "mirror-publish-current-01", "mirror-publish-control-01"
	publish := func(target string, raw []byte, key string) {
		t.Helper()
		body := []byte(`{"assignment":` + string(raw) + `,"endpointIds":["` + target + `"]}`)
		withdrawalProofStatus(t, router, withdrawalProofOwnerRequest(ctx, proof, http.MethodPost, "/api/v1/homebrew-mirror-assignments", body, key), http.StatusCreated)
	}
	deviceReport := func(path string, body []byte) {
		t.Helper()
		withdrawalProofStatus(t, router, fixture.agentRequest(http.MethodPost, path, body), http.StatusNoContent)
	}
	publish(proof.endpointID, prior, priorKey)
	deviceReport(withdrawalProofEffective, fixture.effective(prior, "selected", uuid.NewString()))
	publish(proof.endpointID, current, currentKey)
	deviceReport(withdrawalProofEffective, fixture.effective(current, "selected", uuid.NewString()))
	publish(controlID, neighbour, controlKey)

	// Red on the unchanged router: it has no withdrawal route (404), not a
	// transaction that rejects a stale compare (409).
	withdraw := func(target string, raw []byte, key string, want int) *httptest.ResponseRecorder {
		t.Helper()
		return withdrawalProofStatus(t, router, withdrawalProofDelete(ctx, t, proof, target, raw, key), want)
	}
	withdraw(proof.endpointID, prior, "mirror-withdraw-stale-01", http.StatusConflict)
	withdraw(controlID, current, "mirror-withdraw-wrong-01", http.StatusConflict)
	withdraw(uuid.NewString(), current, "mirror-withdraw-missing-01", http.StatusNotFound)
	mismatched := withdrawalProofDelete(ctx, t, proof, proof.endpointID, current, "mirror-withdraw-digest-01")
	mismatched.Header.Set("If-Match", `"`+protocol.AssignmentDigestV1(prior)+`"`)
	withdrawalProofStatus(t, router, mismatched, http.StatusConflict)

	decoded, err := protocol.DecodeHomebrewMirrorAssignmentV1(current)
	if err != nil {
		t.Fatal(err)
	}
	proof.assignmentID, proof.assignmentRev, proof.assignmentHash = decoded.AssignmentID, decoded.AssignmentRevision, protocol.AssignmentDigestV1(current)
	proof.planID, proof.planDigest = decoded.MaterialisationPlanID, decoded.MaterialisationPlanDigest
	if issued := proof.issueCredential(t); issued.StatusCode != http.StatusCreated {
		t.Fatalf("issue fixture materialiser: %d %s", issued.StatusCode, readProofBody(t, issued))
	} else {
		_ = readProofBody(t, issued)
	}
	proof.createAndClaim(t)
	recorded := proof.record(t, false)
	if body := readProofBody(t, recorded); recorded.StatusCode != http.StatusCreated {
		t.Fatalf("verify fixture materialisation: %d %s", recorded.StatusCode, body)
	}
	const operationID = "77777777-7777-4777-8777-777777777777"
	const nextOperation = "88888888-8888-4888-8888-888888888888"
	const nextAttempt = "99999999-9999-4999-8999-999999999999"
	offer := func(operation, attempt, digest string) []byte {
		t.Helper()
		response := proof.offer(t, operation, attempt, digest, "arm64_sonoma")
		body := readProofBody(t, response)
		if response.StatusCode != http.StatusOK {
			t.Fatalf("fixture offer: %d %s", response.StatusCode, body)
		}
		return body
	}
	offered := offer(operationID, proof.attemptID, proof.offerDigest)
	bound := offer(nextOperation, nextAttempt, proofDigest43("D"))
	const withdrawalKey = "mirror-withdraw-exact-01"
	// An admission holds the endpoint while waiting for the offer target.
	// The withdrawal has to observe the committed admission before it decides.
	admin := proof.harness.AdminPool()
	if _, err := admin.Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin=$1 WHERE singleton`, mirrorMaterializationProofOrigin); err != nil {
		t.Fatal(err)
	}
	section := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/wget"}}
	input, err := policy.NewAuthoringInput(section, section)
	if err != nil {
		t.Fatal(err)
	}
	activationDigest := sha256.Sum256([]byte("mirror withdrawal signing fixture"))
	activation, err := policy.NewActivationRequest(proof.ownerUserID, proof.ownerSessionID, 0, activationDigest[:], activationDigest[:], input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proof.policy.Activate(ctx, activation); err != nil {
		t.Fatal(err)
	}
	const grantPath = "/agent/v1/homebrew-mirror-artefact-admission-grants"
	lockCtx, cancelLock := context.WithTimeout(ctx, 20*time.Second)
	defer cancelLock()
	locker, lockerPID := beginMirrorLocker(lockCtx, t, admin,
		`SELECT pg_backend_pid() FROM operation_targets WHERE operation_id=$1 AND endpoint_id=$2 FOR UPDATE`, operationID, proof.endpointID)
	defer func(tx pgx.Tx) { _ = tx.Rollback(context.Background()) }(locker)
	admitted := withdrawalProofAsync(router, withdrawalProofAgentRequest(lockCtx, proof.agentToken, grantPath, offered))
	waitMirrorWithdrawalLock(lockCtx, t, admin.QueryRow, lockerPID, "%FROM operations AS operation%")
	pending := withdrawalProofAsync(router, withdrawalProofDelete(lockCtx, t, proof, proof.endpointID, current, withdrawalKey))
	// Wait on the real endpoint lock, not on a timer or goroutine ordering.
	waitMirrorWithdrawalLock(lockCtx, t, admin.QueryRow, 0, "%SELECT id FROM managed_endpoints WHERE id=%")
	if err := locker.Commit(lockCtx); err != nil {
		t.Fatal(err)
	}
	var grantDigest [32]byte
	select {
	case issued := <-admitted:
		grant, err := protocol.DecodeHomebrewMirrorArtefactAdmissionGrantV1(issued.Body.Bytes())
		if issued.Code != http.StatusOK || err != nil || grant.AssignmentID != proof.assignmentID || grant.DeliveryAttemptID != proof.attemptID {
			t.Fatalf("admit verified fixture: %d (%v)", issued.Code, err)
		}
		grantDigest = sha256.Sum256(issued.Body.Bytes())
	case <-lockCtx.Done():
		t.Fatal("fixture admission did not finish")
	}
	select {
	case blocked := <-pending:
		if blocked.Code != http.StatusConflict || !strings.Contains(blocked.Body.String(), `"mirror-admission-in-flight"`) {
			t.Fatalf("withdrawal during admitted attempt = %d %s", blocked.Code, blocked.Body)
		}
	case <-lockCtx.Done():
		t.Fatal("fixture withdrawal did not finish")
	}
	pins := func(want ...string) {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/api/v1/homebrew-mirror-pins", strings.NewReader(`{"mirrorBaseUrl":"https://mirror.example.test/v2/homebrew/core/wget/blobs/"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(proof.materialiserToken))
		response := withdrawalProofStatus(t, router, request, http.StatusOK)
		var snapshot struct{ Objects map[string][]string }
		if err := json.Unmarshal(response.Body.Bytes(), &snapshot); err != nil || !slices.Equal(snapshot.Objects["sha256:"+proofArtefactSHA], want) {
			t.Fatalf("pin snapshot = %s, want %v (%v)", response.Body, want, err)
		}
	}
	pins("assigned-snapshot", "in-flight-operation")
	var history string
	if err := pool.QueryRow(ctx, `SELECT row_to_json(d)::text FROM mirror_artefact_admission_decisions d WHERE decision='admitted' AND grant_digest=$1`, grantDigest[:]).Scan(&history); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE operation_delivery_attempts SET state='cancelled',terminal_at=clock_timestamp(),terminal_disposition='cancelled' WHERE id=$1;
		UPDATE operation_targets SET state='cancelled',terminal_at=clock_timestamp(),terminal_disposition='cancelled' WHERE operation_id=$2`,
		pgx.QueryExecModeSimpleProtocol, proof.attemptID, operationID); err != nil {
		t.Fatal(err)
	}
	written := withdraw(proof.endpointID, current, withdrawalKey, http.StatusOK)
	var receipt withdrawalProofReceipt
	if err := json.Unmarshal(written.Body.Bytes(), &receipt); err != nil || receipt.ID == "" || receipt.Endpoint != proof.endpointID || receipt.Instance != instanceID ||
		receipt.Previous.ID != proof.assignmentID || receipt.Previous.Revision != proof.assignmentRev || receipt.Previous.Digest != proof.assignmentHash || receipt.At.IsZero() {
		t.Fatalf("withdrawal receipt = %s (%v)", written.Body, err)
	}
	read := func(target string) withdrawalProofRead {
		t.Helper()
		request := withdrawalProofOwnerRequest(ctx, proof, http.MethodGet, withdrawalProofTarget+target, nil, "")
		request.Header.Del("Origin") // Ordinary same-origin GET.
		response := withdrawalProofStatus(t, router, request, http.StatusOK)
		var state withdrawalProofRead
		if err := json.Unmarshal(response.Body.Bytes(), &state); err != nil || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("read back target: %s (%v)", response.Body, err)
		}
		return state
	}
	assertClear := func(observed bool) withdrawalProofRead {
		t.Helper()
		state := read(proof.endpointID)
		if state.Intent != "unassigned" || state.Assignment != nil || state.Withdrawal == nil || *state.Withdrawal != receipt || (state.ClearAt != nil) != observed {
			t.Fatalf("exact withdrawal readback: %+v; want clear observed=%v", state, observed)
		}
		return state
	}
	assertClear(false)
	pins("rollback-window")
	assertUnassigned := func() {
		t.Helper()
		response := withdrawalProofStatus(t, router, fixture.agentRequest(http.MethodGet, withdrawalProofEffective, nil), http.StatusNoContent)
		if response.Body.Len() != 0 || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("agent unassigned fetch = %d %q, headers %v", response.Code, response.Body, response.Header())
		}
	}
	assertUnassigned()
	nextOffer := proof.offer(t, nextOperation, nextAttempt, proofDigest43("D"), "arm64_sonoma")
	if body := readProofBody(t, nextOffer); nextOffer.StatusCode != http.StatusConflict || !bytes.Contains(body, []byte(`"reason":"no-current-assignment"`)) {
		t.Fatalf("offer after withdrawal = %d %s", nextOffer.StatusCode, body)
	}
	for _, path := range []string{"/agent/v1/homebrew-mirror-artefact-admissions", grantPath} {
		response := withdrawalProofStatus(t, router, withdrawalProofAgentRequest(ctx, proof.agentToken, path, bound), http.StatusConflict)
		if !strings.Contains(response.Body.String(), `"verified-mirror-artefact-unavailable"`) || strings.Contains(response.Body.String(), `"signature"`) {
			t.Fatalf("%s after withdrawal = %s", path, response.Body)
		}
	}
	controlFixture := mirrorAssignmentProof{agentToken: control}
	if response := withdrawalProofStatus(t, router, controlFixture.agentRequest(http.MethodGet, withdrawalProofEffective, nil), http.StatusOK); !bytes.Equal(response.Body.Bytes(), neighbour) {
		t.Fatalf("independent endpoint changed: %s", response.Body)
	}
	if state := read(controlID); state.Intent != "assigned" || state.Assignment == nil || state.Assignment.Digest != protocol.AssignmentDigestV1(neighbour) || state.Withdrawal != nil {
		t.Fatalf("control intent changed: %+v", state)
	}
	publish(proof.endpointID, current, currentKey) // A publication receipt is not a new assignment.
	assertUnassigned()
	if replay := withdraw(proof.endpointID, current, withdrawalKey, http.StatusOK); !bytes.Equal(replay.Body.Bytes(), written.Body.Bytes()) {
		t.Fatalf("withdrawal retry did not replay the original result: %s", replay.Body)
	}
	withdraw(proof.endpointID, current, "mirror-withdraw-duplicate-01", http.StatusConflict)
	withdraw(proof.endpointID, prior, withdrawalKey, http.StatusConflict)
	deviceReport(withdrawalProofEffective, fixture.effective(prior, "cleared", uuid.NewString()))
	deviceReport(withdrawalProofEffective, fixture.effective(current, "selected", uuid.NewString()))
	deviceReport("/agent/v1/homebrew-mirror-assignment/receipts", fixture.receipt(current, uuid.NewString()))
	assertClear(false)
	clearID := uuid.NewString()
	clearReport := fixture.effective(current, "cleared", clearID)
	deviceReport(withdrawalProofEffective, clearReport)
	state := assertClear(true)
	var received time.Time
	if err := pool.QueryRow(ctx, `SELECT received_at FROM mirror_assignment_events WHERE event_id=$1`, clearID).Scan(&received); err != nil || !state.ClearAt.Equal(received) || state.ClearAt.Before(receipt.At) {
		t.Fatalf("clear readback time = %v, exact event received %v (%v)", state.ClearAt, received, err)
	}
	deviceReport(withdrawalProofEffective, clearReport)
	deviceReport(withdrawalProofEffective, fixture.effective(current, "selected", uuid.NewString()))
	if !assertClear(true).ClearAt.Equal(received) {
		t.Fatal("late selection or clear replay changed the clear evidence")
	}
	pins("rollback-window")
	assertUnassigned()

	// A later publication alone restores assignment. The next withdrawal
	// would be valid if it beat a competing publication of a higher revision.
	reassigned := fixture.assignment(11, uuid.NewString())
	publish(proof.endpointID, reassigned, "mirror-publish-reassign-01")
	if response := withdrawalProofStatus(t, router, fixture.agentRequest(http.MethodGet, withdrawalProofEffective, nil), http.StatusOK); !bytes.Equal(response.Body.Bytes(), reassigned) {
		t.Fatalf("new publication did not reassign the endpoint: %s", response.Body)
	}
	publishCtx, stopPublish := context.WithTimeout(ctx, 20*time.Second)
	defer stopPublish()
	next := fixture.assignment(12, uuid.NewString())
	locker, lockerPID = beginMirrorLocker(publishCtx, t, admin,
		`SELECT pg_backend_pid() FROM managed_endpoints WHERE id=$1 FOR UPDATE`, proof.endpointID)
	defer func(tx pgx.Tx) { _ = tx.Rollback(context.Background()) }(locker)
	payload := []byte(`{"assignment":` + string(next) + `,"endpointIds":["` + proof.endpointID + `"]}`)
	later := withdrawalProofAsync(router, withdrawalProofOwnerRequest(publishCtx, proof, http.MethodPost, "/api/v1/homebrew-mirror-assignments", payload, "mirror-publish-next-01"))
	waitMirrorWithdrawalLock(publishCtx, t, admin.QueryRow, lockerPID, "%SELECT id FROM managed_endpoints WHERE id=%")
	stale := withdrawalProofAsync(router, withdrawalProofDelete(publishCtx, t, proof, proof.endpointID, reassigned, "mirror-withdraw-race-01"))
	if err := locker.Commit(publishCtx); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		done <-chan *httptest.ResponseRecorder
		want int
	}{{later, http.StatusCreated}, {stale, http.StatusConflict}} {
		select {
		case response := <-step.done:
			if response.Code != step.want {
				t.Fatalf("contended publication or withdrawal: got %d %s, want %d", response.Code, response.Body, step.want)
			}
		case <-publishCtx.Done():
			t.Fatal("contended publication or withdrawal did not finish")
		}
	}
	withdraw(proof.endpointID, current, withdrawalKey, http.StatusOK) // Historical success, not new intent.
	if response := withdrawalProofStatus(t, router, fixture.agentRequest(http.MethodGet, withdrawalProofEffective, nil), http.StatusOK); !bytes.Equal(response.Body.Bytes(), next) {
		t.Fatalf("replayed withdrawal changed the newer assignment: %s", response.Body)
	}
	var preserved string
	var auditedID, auditedActor string
	var targets, publications, refusals int
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT row_to_json(d)::text FROM mirror_artefact_admission_decisions d WHERE decision='admitted'),
		(SELECT subject_id FROM audit_events WHERE event_type='homebrew.mirror-assignment.withdrawn'),
		(SELECT actor_user_id FROM audit_events WHERE event_type='homebrew.mirror-assignment.withdrawn'),
		(SELECT count(*) FROM mirror_assignment_targets WHERE endpoint_id=$1),
		(SELECT count(*) FROM mirror_assignment_publication_receipts),
		(SELECT count(*) FROM mirror_artefact_admission_decisions WHERE endpoint_id=$1 AND reason='no-current-assignment' AND grant_digest IS NULL)`,
		proof.endpointID).Scan(&preserved, &auditedID, &auditedActor, &targets, &publications, &refusals); err != nil {
		t.Fatal(err)
	}
	if preserved != history || auditedID != receipt.ID || auditedActor != proof.ownerUserID || targets != 5 || publications != 5 || refusals != 2 {
		t.Fatalf("withdrawal history: admitted intact=%t audit=%s/%s targets=%d publications=%d refusals=%d", preserved == history, auditedID, auditedActor, targets, publications, refusals)
	}

	// The existing erasure function owns endpoint deletion. A separate exact
	// withdrawal on the control endpoint follows its target; the publication
	// and the already-withdrawn primary endpoint's history remain.
	session, err := auth.NewStore(pool).AuthorizeSession(ctx, proof.ownerToken, proof.ownerCSRF, auth.GeneralSession)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := tokens.Mint(ctx, session, apitoken.MintInput{Name: "Mirror withdrawal fixture", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	agentDelete := withdrawalProofDelete(ctx, t, proof, controlID, neighbour, "mirror-withdraw-control-01")
	for _, name := range []string{"Cookie", "X-CSRF-Token", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode"} {
		agentDelete.Header.Del(name)
	}
	agentDelete.Header.Set("Authorization", "Bearer "+grant.Secret)
	agentWritten := withdrawalProofStatus(t, router, agentDelete, http.StatusOK)
	var agentReceipt withdrawalProofReceipt
	if err := json.Unmarshal(agentWritten.Body.Bytes(), &agentReceipt); err != nil || agentReceipt.Endpoint != controlID {
		t.Fatalf("agent withdrawal receipt = %s (%v)", agentWritten.Body, err)
	}
	var linked bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM api_agent_resource_effects AS effect JOIN api_token_audit_events AS grant_use ON grant_use.id=effect.use_event_id
		WHERE effect.resource_id=$1 AND grant_use.actor_token_id=$2 AND grant_use.actor_user_id=$3
	)`, agentReceipt.ID, grant.Token.ID, proof.ownerUserID).Scan(&linked); err != nil || !linked {
		t.Fatalf("withdrawal was not linked to the issuing Owner and exact credential use: %v", err)
	}
	if _, err := admin.Exec(ctx, `UPDATE managed_endpoints SET status='revoked', revoked_at=clock_timestamp() WHERE id=$1`, controlID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `SELECT erase_revoked_device($1)`, controlID); err != nil {
		t.Fatalf("existing erasure could not remove the withdrawn endpoint: %v", err)
	}
	var erased, retained bool
	if err := pool.QueryRow(ctx, `SELECT
		NOT EXISTS (SELECT 1 FROM mirror_assignment_withdrawals WHERE endpoint_id=$1),
		EXISTS (SELECT 1 FROM mirror_assignment_withdrawals WHERE withdrawal_id=$2)
		AND EXISTS (SELECT 1 FROM mirror_assignments WHERE assignment_revision=10)`, controlID, receipt.ID).Scan(&erased, &retained); err != nil || !erased || !retained {
		t.Fatalf("withdrawal erasure and independent history: erased=%t retained=%t (%v)", erased, retained, err)
	}

	// The same production transaction refuses a browser already admitted by
	// the route when its live session is revoked before the service starts.
	revoker := withdrawalProofRevoker{Store: auth.NewStore(pool), revoke: func() error {
		_, err := pool.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, proof.ownerSessionID)
		return err
	}}
	revoking := withdrawalProofRouter(t, proof, tokens, revoker)
	withdrawalProofStatus(t, revoking, withdrawalProofDelete(ctx, t, proof, proof.endpointID, next, "mirror-withdraw-revoked-01"), http.StatusUnauthorized)
	withdrawalProofStatus(t, router, withdrawalProofOwnerRequest(ctx, proof, http.MethodGet, withdrawalProofTarget+proof.endpointID, nil, ""), http.StatusUnauthorized)
	if got := withdrawalProofStatus(t, router, fixture.agentRequest(http.MethodGet, withdrawalProofEffective, nil), http.StatusOK); !bytes.Equal(got.Body.Bytes(), next) {
		t.Fatal("revoked Owner changed the agent's current assignment")
	}
}

type withdrawalProofReceipt struct {
	ID       string    `json:"withdrawalId"`
	Instance string    `json:"instanceId"`
	Endpoint string    `json:"endpointId"`
	At       time.Time `json:"withdrawnAt"`
	Previous struct {
		ID       string `json:"assignmentId"`
		Revision uint64 `json:"assignmentRevision"`
		Digest   string `json:"assignmentDigest"`
	} `json:"previousAssignment"`
}

type withdrawalProofRead struct {
	Intent     string `json:"intent"`
	Assignment *struct {
		Digest string `json:"assignmentDigest"`
	} `json:"assignment"`
	Withdrawal *withdrawalProofReceipt `json:"withdrawal"`
	ClearAt    *time.Time              `json:"clearReceivedAt"`
}

func withdrawalProofRouter(t *testing.T, proof mirrorMaterializationProof, tokens *apitoken.Service, owner OwnerEnrollmentSessions) http.Handler {
	t.Helper()
	pool := proof.harness.ApplicationPool()
	sessions := auth.NewStore(pool)
	if owner == nil {
		owner = sessions
	}
	authority := NewAgentSessionAuthorizer(pool)
	mirrors := mirrorassignment.NewService(mirrorassignment.NewPostgresRepository(pool))
	materialiser := mirrormaterialization.NewService(mirrormaterialization.NewPostgresRepository(pool, proof.policy))
	router, err := NewRouter(RouterConfig{ReleaseVersion: "withdrawal-fixture", Ready: adeComposeReadiness{}, BrowserSessions: sessions, BrowserOrigin: mirrorMaterializationProofOrigin, DeviceGroupScopes: sessions,
		APITokens:             &APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: mirrorMaterializationProofOrigin},
		OwnerMirrorAssignment: &OwnerMirrorAssignmentRoutesConfig{Sessions: owner, Service: mirrors, ExpectedOrigin: mirrorMaterializationProofOrigin},
		AgentMirrorAssignment: &AgentMirrorAssignmentRoutesConfig{Authority: authority, Service: mirrors},
		MirrorMaterialization: &MirrorMaterializationRoutesConfig{Sessions: sessions, Authority: authority, Service: materialiser, ExpectedOrigin: mirrorMaterializationProofOrigin},
	})
	if err != nil {
		t.Fatalf("compose production router: %v", err)
	}
	deviceOrigin := "https://" + mirrorMaterializationDeviceHost
	h, err := ComposeDeviceHostGate(router, deviceOrigin, deviceOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func withdrawalProofOwnerRequest(ctx context.Context, proof mirrorMaterializationProof, method, path string, raw []byte, key string) *http.Request {
	request := httptest.NewRequestWithContext(ctx, method, path, bytes.NewReader(raw))
	if raw != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	csrf := base64.RawURLEncoding.EncodeToString(proof.ownerCSRF)
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Origin", mirrorMaterializationProofOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(proof.ownerToken), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF cookie is intentionally browser-readable.
	return request
}

func withdrawalProofDelete(ctx context.Context, t *testing.T, proof mirrorMaterializationProof, endpoint string, assignment []byte, key string) *http.Request {
	t.Helper()
	decoded, err := protocol.DecodeHomebrewMirrorAssignmentV1(assignment)
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("%s%s/%s/%d", withdrawalProofTarget, endpoint, decoded.AssignmentID, decoded.AssignmentRevision)
	request := withdrawalProofOwnerRequest(ctx, proof, http.MethodDelete, path, nil, key)
	request.Header.Set("If-Match", `"`+protocol.AssignmentDigestV1(assignment)+`"`)
	return request
}

func withdrawalProofAgentRequest(ctx context.Context, token []byte, path string, body []byte) *http.Request {
	request := (mirrorAssignmentProof{agentToken: token}).agentRequest(http.MethodPost, path, body).WithContext(ctx)
	request.Host = mirrorMaterializationDeviceHost
	return request
}

func withdrawalProofStatus(t *testing.T, router http.Handler, request *http.Request, status int) *httptest.ResponseRecorder {
	t.Helper()
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != status {
		t.Fatalf("%s %s = %d %q, want %d", request.Method, request.URL.Path, response.Code, response.Body, status)
	}
	return response
}

func withdrawalProofAsync(router http.Handler, request *http.Request) <-chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		done <- response
	}()
	return done
}

func waitMirrorWithdrawalLock(ctx context.Context, t *testing.T, queryRow func(context.Context, string, ...any) pgx.Row, blocker int, pattern string) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := queryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname=current_database() AND query LIKE $2
			AND ($1::int=0 AND cardinality(pg_blocking_pids(pid))>0 OR $1=ANY(pg_blocking_pids(pid))))`, blocker, pattern).Scan(&waiting); err != nil {
			t.Fatalf("inspect route lock: %v", err)
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no lock witness for %s", pattern)
		case <-ticker.C:
		}
	}
}

type withdrawalProofRevoker struct {
	*auth.Store
	revoke func() error
}

func (r withdrawalProofRevoker) AuthorizeSession(ctx context.Context, token, csrf []byte, scope authz.SessionScope) (auth.Session, error) {
	session, err := r.Store.AuthorizeSession(ctx, token, csrf, scope)
	if err != nil {
		return auth.Session{}, err
	}
	return session, r.revoke()
}
