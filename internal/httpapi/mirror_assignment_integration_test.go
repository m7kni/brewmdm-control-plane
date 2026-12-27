package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrorassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const mirrorProofOrigin = "https://example.test"

func TestMirrorAssignmentAuthenticatedPublicationAndExactFraming(t *testing.T) {
	t.Parallel()
	proof := newMirrorAssignmentProof(t, nil)
	raw := proof.assignment(7, "dddddddd-dddd-4ddd-8ddd-dddddddddddd")
	proof.publish(t, raw, http.StatusCreated)

	request := proof.agentRequest(http.MethodGet, "/agent/v1/homebrew-mirror-assignment/effective", nil)
	response := httptest.NewRecorder()
	proof.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), raw) {
		t.Fatalf("assignment response = %d %q, want exact published bytes", response.Code, response.Body.Bytes())
	}
	digest := protocol.AssignmentDigestV1(raw)
	if got := response.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding = %q, want absent identity representation", got)
	}
	if got := response.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := response.Header().Get("Cache-Control"); got != "no-store, no-transform" {
		t.Fatalf("Cache-Control = %q", got)
	}
	if got := response.Header().Get("ETag"); got != `"`+digest+`"` || strings.HasPrefix(got, "W/") {
		t.Fatalf("ETag = %q, want strong digest", got)
	}
	wantLocation := "/agent/v1/homebrew-mirror-assignment/revisions/dddddddd-dddd-4ddd-8ddd-dddddddddddd/7"
	if got := response.Header().Get("Content-Location"); got != wantLocation {
		t.Fatalf("Content-Location = %q, want %q", got, wantLocation)
	}
}

// An endpoint with no current assignment is told so with 204, distinct from a
// lost session (401), so it can run formula operations unchanged.
func TestMirrorAssignmentEndpointWithoutAssignmentGetsNoContent(t *testing.T) {
	t.Parallel()
	proof := newMirrorAssignmentProof(t, nil)
	response := httptest.NewRecorder()
	proof.router.ServeHTTP(response, proof.agentRequest(http.MethodGet, "/agent/v1/homebrew-mirror-assignment/effective", nil))
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("unassigned endpoint = %d %q, want empty 204", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	// The session is still checked first: no bearer is still 401.
	unauthenticated := proof.agentRequest(http.MethodGet, "/agent/v1/homebrew-mirror-assignment/effective", nil)
	unauthenticated.Header.Del("Authorization")
	refused := httptest.NewRecorder()
	proof.router.ServeHTTP(refused, unauthenticated)
	if refused.Code != http.StatusUnauthorized {
		t.Fatalf("no bearer = %d, want 401", refused.Code)
	}
	// A lost (revoked) session is 401 too, never the no-assignment 204.
	if _, err := proof.harness.ApplicationPool().Exec(context.Background(), `UPDATE device_sessions SET status='revoked',revoked_at=clock_timestamp() WHERE device_id=$1`, proof.endpointID); err != nil {
		t.Fatalf("revoke device session: %v", err)
	}
	lost := httptest.NewRecorder()
	proof.router.ServeHTTP(lost, proof.agentRequest(http.MethodGet, "/agent/v1/homebrew-mirror-assignment/effective", nil))
	if lost.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session = %d %q, want 401", lost.Code, lost.Body.String())
	}
}

func TestMirrorAssignmentPublicationRequiresAdministrativeAccess(t *testing.T) {
	t.Parallel()
	proof := newMirrorAssignmentProof(t, nil)
	if _, err := proof.harness.ApplicationPool().Exec(context.Background(), `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, proof.ownerUserID); err != nil {
		t.Fatalf("make publication actor Operator: %v", err)
	}
	proof.publish(t, proof.assignment(7, "dddddddd-dddd-4ddd-8ddd-dddddddddddd"), http.StatusUnauthorized)
	var assignments, targets int
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `SELECT (SELECT count(*) FROM mirror_assignments), (SELECT count(*) FROM mirror_assignment_targets)`).Scan(&assignments, &targets); err != nil {
		t.Fatalf("read refused publication effects: %v", err)
	}
	if assignments != 0 || targets != 0 {
		t.Fatalf("refused Operator publication effects = assignments:%d targets:%d, want zero", assignments, targets)
	}
	if _, err := proof.harness.ApplicationPool().Exec(t.Context(), `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, proof.ownerUserID); err != nil {
		t.Fatal(err)
	}
	proof.publish(t, proof.assignment(7, "dddddddd-dddd-4ddd-8ddd-dddddddddddd"), http.StatusCreated)
}

func TestMirrorAssignmentPublicationIsIdempotentAndAudited(t *testing.T) {
	t.Parallel()
	proof := newMirrorAssignmentProof(t, nil)
	assignment := proof.assignment(7, "dddddddd-dddd-4ddd-8ddd-dddddddddddd")
	key := "mirror-publication-proof-0001"
	for attempt := 1; attempt <= 2; attempt++ {
		response := proof.publishResponseWithKey(assignment, key)
		if response.Code != http.StatusCreated {
			t.Fatalf("publication attempt %d = %d %q", attempt, response.Code, response.Body.String())
		}
	}
	different := proof.assignment(8, "ffffffff-ffff-4fff-8fff-ffffffffffff")
	if response := proof.publishResponseWithKey(different, key); response.Code != http.StatusConflict {
		t.Fatalf("different request with reused key = %d %q, want 409", response.Code, response.Body.String())
	}
	var assignments, targets, receipts, audits int
	var actorID, subjectID, idempotencyDigest string
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `
		SELECT
			(SELECT count(*) FROM mirror_assignments),
			(SELECT count(*) FROM mirror_assignment_targets),
			(SELECT count(*) FROM mirror_assignment_publication_receipts),
			(SELECT count(*) FROM audit_events WHERE event_type='homebrew.mirror-assignment.published'),
			(SELECT actor_user_id::text FROM audit_events WHERE event_type='homebrew.mirror-assignment.published'),
			(SELECT subject_id::text FROM audit_events WHERE event_type='homebrew.mirror-assignment.published'),
			(SELECT encode(idempotency_digest, 'hex') FROM mirror_assignment_publication_receipts)`).
		Scan(&assignments, &targets, &receipts, &audits, &actorID, &subjectID, &idempotencyDigest); err != nil {
		t.Fatalf("read publication replay and audit effects: %v", err)
	}
	wantIdempotencyDigest := sha256.Sum256([]byte("brewmdm.mirror-assignment.publish.idempotency/v1\x00" + proof.ownerUserID + "\x00" + key))
	if assignments != 1 || targets != 1 || receipts != 1 || audits != 1 || actorID != proof.ownerUserID || subjectID != "dddddddd-dddd-4ddd-8ddd-dddddddddddd" || idempotencyDigest != fmt.Sprintf("%x", wantIdempotencyDigest) {
		t.Fatalf("publication effects = assignments:%d targets:%d receipts:%d audits:%d actor:%s subject:%s idempotency:%s", assignments, targets, receipts, audits, actorID, subjectID, idempotencyDigest)
	}
}

func TestMirrorAssignmentRevocationAfterAdmissionIsRevalidatedInTransaction(t *testing.T) {
	t.Parallel()
	proof := newMirrorAssignmentProof(t, func(pool *pgxpool.Pool) AgentSessionAuthorizer {
		return &revokingMirrorAssignmentAuthority{authority: NewAgentSessionAuthorizer(pool), pool: pool}
	})
	raw := proof.assignment(7, "dddddddd-dddd-4ddd-8ddd-dddddddddddd")
	proof.publish(t, raw, http.StatusCreated)
	receipt := proof.receipt(raw, "11111111-1111-4111-8111-111111111111")

	response := proof.report(http.MethodPost, "/agent/v1/homebrew-mirror-assignment/receipts", receipt)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("revoked-after-admission status = %d body=%q, want 401", response.Code, response.Body.String())
	}
	proof.assertWatermark(t, 7, "dddddddd-dddd-4ddd-8ddd-dddddddddddd", protocol.AssignmentDigestV1(raw), 0)
}

func TestMirrorAssignmentAuthenticatedIdentityBodyMismatchHasNoEffect(t *testing.T) {
	t.Parallel()
	proof := newMirrorAssignmentProof(t, nil)
	raw := proof.assignment(7, "dddddddd-dddd-4ddd-8ddd-dddddddddddd")
	proof.publish(t, raw, http.StatusCreated)
	receipt := bytes.ReplaceAll(proof.receipt(raw, "11111111-1111-4111-8111-111111111111"), []byte(proof.endpointID), []byte("99999999-9999-4999-8999-999999999999"))

	response := proof.report(http.MethodPost, "/agent/v1/homebrew-mirror-assignment/receipts", receipt)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("identity mismatch status = %d body=%q, want 401", response.Code, response.Body.String())
	}
	proof.assertWatermark(t, 7, "dddddddd-dddd-4ddd-8ddd-dddddddddddd", protocol.AssignmentDigestV1(raw), 0)
}

func TestMirrorAssignmentDurableWatermarkOrdering(t *testing.T) {
	t.Parallel()
	proof := newMirrorAssignmentProof(t, nil)
	lower := proof.assignment(7, "dddddddd-dddd-4ddd-8ddd-dddddddddddd")
	higher := proof.assignment(8, "ffffffff-ffff-4fff-8fff-ffffffffffff")
	proof.publish(t, lower, http.StatusCreated)
	proof.publish(t, higher, http.StatusCreated)
	higherReceipt := proof.receipt(higher, "11111111-1111-4111-8111-111111111111")

	if response := proof.report(http.MethodPost, "/agent/v1/homebrew-mirror-assignment/receipts", higherReceipt); response.Code != http.StatusNoContent {
		t.Fatalf("higher receipt = %d %q", response.Code, response.Body.String())
	}
	if response := proof.report(http.MethodPost, "/agent/v1/homebrew-mirror-assignment/receipts", higherReceipt); response.Code != http.StatusNoContent {
		t.Fatalf("equal-identical retry = %d %q", response.Code, response.Body.String())
	}
	lowerReceipt := proof.receipt(lower, "22222222-2222-4222-8222-222222222222")
	if response := proof.report(http.MethodPost, "/agent/v1/homebrew-mirror-assignment/receipts", lowerReceipt); response.Code != http.StatusNoContent {
		t.Fatalf("lower historical receipt = %d %q", response.Code, response.Body.String())
	}
	proof.assertWatermark(t, 8, "ffffffff-ffff-4fff-8fff-ffffffffffff", protocol.AssignmentDigestV1(higher), 2)

	differentDigest := strings.Repeat("B", 43)
	if _, err := proof.harness.ApplicationPool().Exec(context.Background(), `UPDATE mirror_assignment_endpoint_state SET highest_assignment_digest=$2 WHERE endpoint_id=$1`, proof.endpointID, differentDigest); err != nil {
		t.Fatalf("seed equal-different durable watermark: %v", err)
	}
	differentReceipt := proof.receipt(higher, "33333333-3333-4333-8333-333333333333")
	if response := proof.report(http.MethodPost, "/agent/v1/homebrew-mirror-assignment/receipts", differentReceipt); response.Code != http.StatusConflict {
		t.Fatalf("equal-different receipt = %d %q, want 409", response.Code, response.Body.String())
	}
	proof.assertWatermark(t, 8, "ffffffff-ffff-4fff-8fff-ffffffffffff", differentDigest, 2)
}

func TestMirrorAssignmentSelectedClearedTerminality(t *testing.T) {
	t.Parallel()
	proof := newMirrorAssignmentProof(t, nil)
	raw := proof.assignment(7, "dddddddd-dddd-4ddd-8ddd-dddddddddddd")
	proof.publish(t, raw, http.StatusCreated)
	selected := proof.effective(raw, "selected", "11111111-1111-4111-8111-111111111111")
	cleared := proof.effective(raw, "cleared", "22222222-2222-4222-8222-222222222222")
	delayedSelected := proof.effective(raw, "selected", "33333333-3333-4333-8333-333333333333")

	for _, candidate := range []struct {
		name string
		raw  []byte
		want int
	}{{"selected", selected, http.StatusNoContent}, {"cleared", cleared, http.StatusNoContent}, {"delayed selected", delayedSelected, http.StatusConflict}} {
		response := proof.report(http.MethodPost, "/agent/v1/homebrew-mirror-assignment/effective", candidate.raw)
		if response.Code != candidate.want {
			t.Fatalf("%s = %d %q, want %d", candidate.name, response.Code, response.Body.String(), candidate.want)
		}
	}
	var state string
	var revision int64
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `SELECT effective_state,highest_assignment_revision FROM mirror_assignment_endpoint_state WHERE endpoint_id=$1`, proof.endpointID).Scan(&state, &revision); err != nil {
		t.Fatalf("read terminal state: %v", err)
	}
	if state != "cleared" || revision != 7 {
		t.Fatalf("terminal state = %s revision=%d, want cleared/7", state, revision)
	}
}

func TestMirrorAssignmentConcurrentPublicationInvalidatesPriorSelection(t *testing.T) {
	t.Parallel()
	proof := newMirrorAssignmentProof(t, nil)
	prior := proof.assignment(7, "dddddddd-dddd-4ddd-8ddd-dddddddddddd")
	proof.publish(t, prior, http.StatusCreated)
	if response := proof.report(http.MethodPost, "/agent/v1/homebrew-mirror-assignment/effective", proof.effective(prior, "selected", "11111111-1111-4111-8111-111111111111")); response.Code != http.StatusNoContent {
		t.Fatalf("seed selected report = %d %q", response.Code, response.Body.String())
	}

	paused := &pausingCurrentAssignmentRepository{
		base:    mirrorassignment.NewPostgresRepository(proof.harness.ApplicationPool()),
		reached: make(chan struct{}),
		release: make(chan struct{}),
	}
	proof.router = proof.routerForRepository(t, paused)
	reportDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		reportDone <- proof.report(http.MethodPost, "/agent/v1/homebrew-mirror-assignment/effective", proof.effective(prior, "selected", "22222222-2222-4222-8222-222222222222"))
	}()
	<-paused.reached

	next := proof.assignment(8, "ffffffff-ffff-4fff-8fff-ffffffffffff")
	publishStarted := make(chan struct{})
	publishDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		close(publishStarted)
		publishDone <- proof.publishResponse(next)
	}()
	<-publishStarted
	close(paused.release)

	if response := <-reportDone; response.Code != http.StatusNoContent {
		t.Fatalf("concurrent prior report = %d %q", response.Code, response.Body.String())
	}
	if response := <-publishDone; response.Code != http.StatusCreated {
		t.Fatalf("concurrent publication = %d %q", response.Code, response.Body.String())
	}
	var revision int64
	var state *string
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `SELECT highest_assignment_revision,effective_state FROM mirror_assignment_endpoint_state WHERE endpoint_id=$1`, proof.endpointID).Scan(&revision, &state); err != nil {
		t.Fatalf("read post-publication projection: %v", err)
	}
	if revision != 8 || state != nil {
		t.Fatalf("post-publication projection = revision:%d state:%v, want revision 8 with no selected state", revision, state)
	}
}

func TestMirrorAssignmentConcurrentEventUUIDConflictIsClosed(t *testing.T) {
	t.Parallel()
	proof := newMirrorAssignmentProof(t, nil)
	repository := mirrorassignment.NewPostgresRepository(proof.harness.ApplicationPool())
	eventID := "11111111-1111-4111-8111-111111111111"
	firstInserted := make(chan struct{})
	releaseFirst := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- repository.WithinTransaction(context.Background(), func(tx mirrorassignment.Transaction) error {
			err := tx.RememberEvent(context.Background(), mirrorassignment.StoredEvent{InstanceID: proof.instanceID, EndpointID: proof.endpointID, Kind: "receipt", ID: eventID, Raw: []byte(`{"first":true}`)})
			if err != nil {
				return err
			}
			close(firstInserted)
			<-releaseFirst
			return nil
		})
	}()
	<-firstInserted
	secondStarted := make(chan struct{})
	secondDone := make(chan error, 1)
	go func() {
		close(secondStarted)
		secondDone <- repository.WithinTransaction(context.Background(), func(tx mirrorassignment.Transaction) error {
			return tx.RememberEvent(context.Background(), mirrorassignment.StoredEvent{InstanceID: proof.instanceID, EndpointID: proof.endpointID, Kind: "effective", ID: eventID, Raw: []byte(`{"second":true}`)})
		})
	}()
	<-secondStarted
	close(releaseFirst)
	if err := <-firstDone; err != nil {
		t.Fatalf("first concurrent event: %v", err)
	}
	if err := <-secondDone; !errors.Is(err, mirrorassignment.ErrConflict) {
		t.Fatalf("second concurrent event error = %v, want conflict", err)
	}
}

type mirrorAssignmentProof struct {
	harness     *testdb.Harness
	router      http.Handler
	instanceID  string
	endpointID  string
	ownerUserID string
	ownerToken  []byte
	ownerCSRF   []byte
	agentToken  []byte
}

func newMirrorAssignmentProof(t *testing.T, authorityFactory func(*pgxpool.Pool) AgentSessionAuthorizer) mirrorAssignmentProof {
	t.Helper()
	harness := startMirrorMaterializationHarness(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	var instanceID string
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	ownerID, sessionID := uuid.NewString(), uuid.NewString()
	ownerToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	ownerCSRF := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	tokenDigest := mirrorBrowserDigest("brewmdm.session-token/v1", ownerToken)
	csrfDigest := mirrorBrowserDigest("brewmdm.session-csrf/v1", ownerCSRF)
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person; INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($2,$1,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, pgx.QueryExecModeSimpleProtocol, ownerID, sessionID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatalf("seed owner session: %v", err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	endpointID, keyID, challengeID, deviceSessionID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	agentToken := bytes.Repeat([]byte{0x9d}, 32)
	agentDigest := sha256.Sum256(agentToken)
	publicKey := append([]byte{4}, bytes.Repeat([]byte{1}, 64)...)
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'mirror proof endpoint','test','active',$9,clock_timestamp(),'macos','/opt/homebrew'); INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($2,$1,1,$3,'active',clock_timestamp()); INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at) VALUES($4,$1,$2,$5,$6,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()); INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($7,$1,$2,$4,$8,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, pgx.QueryExecModeSimpleProtocol, endpointID, keyID, publicKey, challengeID, []byte("mirror-challenge"), []byte("mirror-body"), deviceSessionID, agentDigest[:], ownerID); err != nil {
		t.Fatalf("seed agent authority: %v", err)
	}
	repository := mirrorassignment.NewPostgresRepository(pool)
	service := mirrorassignment.NewService(repository)
	authority := AgentSessionAuthorizer(NewAgentSessionAuthorizer(pool))
	if authorityFactory != nil {
		authority = authorityFactory(pool)
	}
	router := chi.NewRouter()
	if err := MountOwnerMirrorAssignmentRoutes(router, OwnerMirrorAssignmentRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: mirrorProofOrigin}); err != nil {
		t.Fatalf("mount owner mirror routes: %v", err)
	}
	if err := MountAgentMirrorAssignmentRoutes(router, AgentMirrorAssignmentRoutesConfig{Authority: authority, Service: service}); err != nil {
		t.Fatalf("mount agent mirror routes: %v", err)
	}
	return mirrorAssignmentProof{harness: harness, router: router, instanceID: instanceID, endpointID: endpointID, ownerUserID: ownerID, ownerToken: ownerToken, ownerCSRF: ownerCSRF, agentToken: agentToken}
}

type pausingCurrentAssignmentRepository struct {
	base    mirrorassignment.Repository
	reached chan struct{}
	release chan struct{}
	once    sync.Once
}

func (repository *pausingCurrentAssignmentRepository) WithinTransaction(ctx context.Context, operation func(mirrorassignment.Transaction) error) error {
	return repository.base.WithinTransaction(ctx, func(tx mirrorassignment.Transaction) error {
		return operation(&pausingCurrentAssignmentTransaction{Transaction: tx, repository: repository})
	})
}

type pausingCurrentAssignmentTransaction struct {
	mirrorassignment.Transaction
	repository *pausingCurrentAssignmentRepository
}

func (tx *pausingCurrentAssignmentTransaction) CurrentAssignment(ctx context.Context, endpointID string) (mirrorassignment.StoredAssignment, error) {
	assignment, err := tx.Transaction.CurrentAssignment(ctx, endpointID)
	if err == nil {
		tx.repository.once.Do(func() {
			close(tx.repository.reached)
			<-tx.repository.release
		})
	}
	return assignment, err
}

func (proof mirrorAssignmentProof) routerForRepository(t *testing.T, repository mirrorassignment.Repository) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	service := mirrorassignment.NewService(repository)
	if err := MountOwnerMirrorAssignmentRoutes(router, OwnerMirrorAssignmentRoutesConfig{Sessions: auth.NewStore(proof.harness.ApplicationPool()), Service: service, ExpectedOrigin: mirrorProofOrigin}); err != nil {
		t.Fatalf("mount owner mirror routes: %v", err)
	}
	if err := MountAgentMirrorAssignmentRoutes(router, AgentMirrorAssignmentRoutesConfig{Authority: NewAgentSessionAuthorizer(proof.harness.ApplicationPool()), Service: service}); err != nil {
		t.Fatalf("mount agent mirror routes: %v", err)
	}
	return router
}

type revokingMirrorAssignmentAuthority struct {
	authority *PostgresAgentSessionAuthorizer
	pool      *pgxpool.Pool
}

func (authority *revokingMirrorAssignmentAuthority) Authorize(ctx context.Context, digest endpoint.SessionTokenDigest) (string, error) {
	endpointID, err := authority.authority.Authorize(ctx, digest)
	if err != nil {
		return "", err
	}
	if _, err := authority.pool.Exec(ctx, `UPDATE device_sessions SET status='revoked',revoked_at=clock_timestamp() WHERE device_id=$1`, endpointID); err != nil {
		return "", err
	}
	return endpointID, nil
}

func (proof mirrorAssignmentProof) assignment(revision uint64, assignmentID string) []byte {
	return []byte(fmt.Sprintf(`{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-assignment:v1","protocolVersion":1,"instanceId":"%s","assignmentId":"%s","assignmentRevision":%d,"materialisationPlanId":"eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee","materialisationPlanDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","configuration":{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-configuration:v1","protocolVersion":1,"apiBaseURL":"https://mirror.example.test/homebrew/api","artifactBaseURL":"https://mirror.example.test/homebrew/v2","packageKind":"formula","artifactDomainNoFallback":true,"publicAPIFallback":"forbidden","publicEgress":"forbidden","sourceBuildFallback":"forbidden"}}`, proof.instanceID, assignmentID, revision))
}

func (proof mirrorAssignmentProof) receipt(assignment []byte, eventID string) []byte {
	decoded, err := protocol.DecodeHomebrewMirrorAssignmentV1(assignment)
	if err != nil {
		panic(err)
	}
	return []byte(fmt.Sprintf(`{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-assignment-receipt:v1","protocolVersion":1,"receiptId":"%s","instanceId":"%s","deviceId":"%s","assignmentId":"%s","assignmentRevision":%d,"materialisationPlanId":"%s","materialisationPlanDigest":"%s","assignmentDigest":"%s","retainedAt":"2026-08-19T12:00:00Z"}`, eventID, proof.instanceID, proof.endpointID, decoded.AssignmentID, decoded.AssignmentRevision, decoded.MaterialisationPlanID, decoded.MaterialisationPlanDigest, protocol.AssignmentDigestV1(assignment)))
}

func (proof mirrorAssignmentProof) effective(assignment []byte, state, eventID string) []byte {
	decoded, err := protocol.DecodeHomebrewMirrorAssignmentV1(assignment)
	if err != nil {
		panic(err)
	}
	return []byte(fmt.Sprintf(`{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-effective-report:v1","protocolVersion":1,"reportId":"%s","instanceId":"%s","deviceId":"%s","effectiveState":"%s","assignmentId":"%s","assignmentRevision":%d,"materialisationPlanId":"%s","materialisationPlanDigest":"%s","assignmentDigest":"%s","transitionedAt":"2026-08-19T12:00:00Z"}`, eventID, proof.instanceID, proof.endpointID, state, decoded.AssignmentID, decoded.AssignmentRevision, decoded.MaterialisationPlanID, decoded.MaterialisationPlanDigest, protocol.AssignmentDigestV1(assignment)))
}

func (proof mirrorAssignmentProof) publish(t *testing.T, assignment []byte, want int) {
	t.Helper()
	response := proof.publishResponse(assignment)
	if response.Code != want {
		t.Fatalf("publish status = %d body=%q, want %d", response.Code, response.Body.String(), want)
	}
}

func (proof mirrorAssignmentProof) publishResponse(assignment []byte) *httptest.ResponseRecorder {
	return proof.publishResponseWithKey(assignment, "mirror-assignment-"+protocol.AssignmentDigestV1(assignment))
}

func (proof mirrorAssignmentProof) publishResponseWithKey(assignment []byte, idempotencyKey string) *httptest.ResponseRecorder {
	body := []byte(`{"assignment":` + string(assignment) + `,"endpointIds":["` + proof.endpointID + `"]}`)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/homebrew-mirror-assignments", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", idempotencyKey)
	request.Header.Set("Origin", mirrorProofOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	csrf := base64.RawURLEncoding.EncodeToString(proof.ownerCSRF)
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(proof.ownerToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF cookie is intentionally browser-readable.
	response := httptest.NewRecorder()
	proof.router.ServeHTTP(response, request)
	return response
}

func (proof mirrorAssignmentProof) agentRequest(method, path string, body []byte) *http.Request {
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(proof.agentToken))
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	return request
}

func (proof mirrorAssignmentProof) report(method, path string, body []byte) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	proof.router.ServeHTTP(response, proof.agentRequest(method, path, body))
	return response
}

func (proof mirrorAssignmentProof) assertWatermark(t *testing.T, wantRevision int64, wantID, wantDigest string, wantEvents int) {
	t.Helper()
	var revision int64
	var assignmentID, digest string
	var events int
	var effectiveAbsent bool
	if err := proof.harness.ApplicationPool().QueryRow(context.Background(), `SELECT highest_assignment_revision,highest_assignment_id::text,highest_assignment_digest,effective_state IS NULL,(SELECT count(*) FROM mirror_assignment_events) FROM mirror_assignment_endpoint_state WHERE endpoint_id=$1`, proof.endpointID).Scan(&revision, &assignmentID, &digest, &effectiveAbsent, &events); err != nil {
		t.Fatalf("read watermark: %v", err)
	}
	if revision != wantRevision || assignmentID != wantID || digest != wantDigest || !effectiveAbsent || events != wantEvents {
		t.Fatalf("watermark = revision=%d id=%s digest=%s effectiveAbsent=%t events=%d", revision, assignmentID, digest, effectiveAbsent, events)
	}
}

func mirrorBrowserDigest(domain string, value []byte) [sha256.Size]byte {
	return sha256.Sum256(append(append([]byte(domain), 0), value...))
}
