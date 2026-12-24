package pkgcatalogue_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	setupPolicyOrigin   = "https://control.example.test"
	setupDeliveryHeader = "BrewMDM-Policy-Delivery-ID"
	setupEffectivePath  = "/agent/v1/policy/effective"
	setupAckPath        = "/agent/v1/policy/application-acknowledgements"
)

func TestSetupProgressEvidenceUnchangedRedelivery(t *testing.T) {
	t.Parallel()
	macPair, err := loadVerifiedSetupMacPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, arm := range []struct {
		name       string
		generation bool
	}{
		{"generation", true},
		{"enrolment", false},
	} {
		t.Run(arm.name, func(t *testing.T) {
			f := newSetupEvidenceFixture(t)
			f.activatePolicy(t)
			router := setupDeliveryRouter(t, f)
			secret := selfServiceFixtureSecret(f.endpointID)
			bearer := base64.RawURLEncoding.EncodeToString(secret[:])
			first := fetchSetupDelivery(f.ctx, t, router, bearer)
			bundle, err := protocol.DecodeEffectivePolicyTransportV2(first.Body.Bytes())
			if err != nil || bundle.DeviceID != f.endpointID.String() || bundle.EffectiveRevision == 0 {
				t.Fatalf("first authenticated fetch did not serve the fixture's signed V2 bundle: %v", err)
			}
			initial, _ := f.read(t, f.enrolment)
			legacyRow := firstSetupDeliveryRow(t, f, bundle.EffectiveRevision)
			verifyUnchangedRedelivery(t, f, router, bearer, first, bundle.EffectiveRevision, initial, legacyRow, arm.generation, macPair)
		})
	}
}

// The generation arm leaves contact unknown; the enrolment arm establishes it
// independently with a signed session, also exercising replacement bearer use.
func verifyUnchangedRedelivery(t *testing.T, f setupEvidenceFixture, router http.Handler, bearer string, first *httptest.ResponseRecorder, revision uint64, before setupprogress.Progress, legacyRow string, generation bool, macPair verifiedSetupMacPair) {
	t.Helper()
	if revision != macPair.transcript.EffectiveRevision {
		t.Fatalf("mounted signer served revision %d, want committed pair revision %d", revision, macPair.transcript.EffectiveRevision)
	}
	previous := first.Header().Get(setupDeliveryHeader)
	oldBody := macPair.posts[0].Body
	applied := requireSetupACK(t, postSetupACK(f.ctx, router, bearer, previous, oldBody), "committed")
	f.wantEvidence(t, "first receipt", nil, &applied)

	lock := f.lockChannel(t)
	if generation {
		f.rotateGeneration(t, lock)
	} else {
		f.replaceEnrolment(t, lock)
	}
	if err := lock.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	after, tasks := f.read(t, f.enrolment)
	if before.Generation == nil || after.Generation == nil || (*before.Generation != *after.Generation) != generation ||
		(before.EnrolmentID == after.EnrolmentID) != generation || tasks[setupprogress.TaskEnrolment].State != setupprogress.StateDone {
		t.Fatal("fixture did not replace exactly one coordinate of the active enrolment")
	}
	f.wantEvidence(t, "retained old receipt", nil, nil)
	// This gate remains base-compatible: both signed fetches succeed without
	// the scoped ledger, but the second has no scoped ID. No new-schema query
	// runs before it.
	second := fetchSetupDelivery(f.ctx, t, router, bearer)
	if !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Fatal("rotating the setup tuple changed the signed policy bytes")
	}
	current := setupDeliveryID(t, second)
	if current == setupDeliveryID(t, first) {
		t.Fatal("new setup scope reused the previous scope's ID")
	}
	f.wantEvidence(t, "new fetch alone", nil, nil)
	checkSetupDeliveryRows(t, f, revision, before, after, previous, current, legacyRow)

	initialBearer := bearer
	var contact *time.Time
	if !generation {
		var at time.Time
		bearer, at = redeliverySignedContact(t, f)
		contact = &at
	}
	checkRepeatedSetupFetches(t, f, router, bearer, current, first.Body.Bytes())
	if replay := requireSetupACK(t, postSetupACK(f.ctx, router, bearer, previous, oldBody), "replayed"); !replay.Equal(applied) {
		t.Fatal("historical replay changed its server receipt time")
	}
	for _, changed := range []string{"", current} {
		requireSetupFailure(t, postSetupACK(f.ctx, router, bearer, changed, oldBody), http.StatusConflict, "policy-acknowledgement-conflict", false)
	}
	late := setupAppliedReceipt(revision)
	requireSetupFailure(t, postSetupACK(f.ctx, router, bearer, previous, late), http.StatusConflict, "policy-delivery-not-current", false)
	_ = requireSetupACK(t, postSetupACK(f.ctx, router, bearer, "", late), "committed") // No UUID was spent by the refusal.
	requireSetupFailure(t, postSetupACK(f.ctx, router, bearer, current, late), http.StatusConflict, "policy-acknowledgement-conflict", false)
	for _, wrong := range []struct {
		id   string
		body []byte
	}{
		{uuid.NewString(), setupAppliedReceipt(revision)},
		{current, setupAppliedReceipt(revision + 1)},
	} {
		requireSetupFailure(t, postSetupACK(f.ctx, router, bearer, wrong.id, wrong.body), http.StatusConflict, "policy-delivery-not-current", false)
	}
	foreignEnrolment := f.mac(t, 8191)
	_, foreign := f.silentMac(t, foreignEnrolment)
	foreignSecret := selfServiceFixtureSecret(foreign)
	foreignBearer := base64.RawURLEncoding.EncodeToString(foreignSecret[:])
	foreignFetch := fetchSetupDelivery(f.ctx, t, router, foreignBearer)
	foreignBundle, err := protocol.DecodeEffectivePolicyTransportV2(foreignFetch.Body.Bytes())
	if err != nil || foreignBundle.EffectiveRevision != revision {
		t.Fatal("foreign endpoint fixture did not receive the same revision number")
	}
	requireSetupFailure(t, postSetupACK(f.ctx, router, foreignBearer, current, setupAppliedReceipt(revision)), http.StatusConflict, "policy-delivery-not-current", false)
	requireSetupFailure(t, postSetupACK(f.ctx, router, "", current, setupAppliedReceipt(revision)), http.StatusUnauthorized, "unauthorized", false)
	if !generation {
		f.exec(t, `UPDATE device_sessions SET status='revoked', revoked_at=clock_timestamp() WHERE token_digest=$1`, f.token)
		requireSetupFailure(t, postSetupACK(f.ctx, router, initialBearer, current, setupAppliedReceipt(revision)), http.StatusUnauthorized, "unauthorized", false)
	}
	for _, outcome := range []string{"refused", "failed"} {
		body := setupDeliveryAckBody(revision, uuid.NewString(), outcome)
		_ = requireSetupACK(t, postSetupACK(f.ctx, router, bearer, current, body), "committed")
	}
	f.wantEvidence(t, "legacy, stale or non-applied outcomes", contact, nil)

	verifySetupDeliveryIngress(t, f, router, bearer, current, revision)
	newBody := macPair.posts[1].Body
	lock = f.lockChannel(t)
	// These two requests must finish before the channel lock is released.
	prompt, cancel := context.WithTimeout(f.ctx, 3*time.Second)
	defer cancel()
	contended := fetchSetupDelivery(prompt, t, router, bearer)
	if len(contended.Header().Values(setupDeliveryHeader)) != 0 || !bytes.Equal(contended.Body.Bytes(), first.Body.Bytes()) {
		t.Fatal("contended fetch changed the signed bytes or published an ID")
	}
	if replay := requireSetupACK(t, postSetupACK(prompt, router, bearer, previous, oldBody), "replayed"); !replay.Equal(applied) {
		t.Fatal("contended historical replay changed its receipt time")
	}
	requireSetupFailure(t, postSetupACK(prompt, router, bearer, current, newBody), http.StatusServiceUnavailable, "unavailable", true)
	if prompt.Err() != nil {
		t.Fatal("a request waited for the contended MDM channel")
	}
	if err := lock.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	checkSetupDeliveryRows(t, f, revision, before, after, previous, current, legacyRow)
	f.wantEvidence(t, "contended receipt did not establish policy", contact, nil)
	fresh := requireSetupACK(t, postSetupACK(f.ctx, router, bearer, current, newBody), "committed")
	if fresh.Equal(macPair.secondOccurredAt) {
		t.Fatal("receipt time copied the client's event clock")
	}
	if replay := requireSetupACK(t, postSetupACK(f.ctx, router, bearer, current, newBody), "replayed"); !replay.Equal(fresh) {
		t.Fatal("lost success response changed the receipt time on retry")
	}
	f.wantEvidence(t, "current applied echo", contact, &fresh)
	var exact bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT received_at=$2 AND policy_delivery_id=$3
		AND setup_enrolment_id IS NULL AND setup_authentication_generation IS NULL
		FROM policy_application_acknowledgements WHERE acknowledgement_id=$1`, macPair.secondAckID, fresh, uuid.MustParse(current)).Scan(&exact); err != nil || !exact {
		t.Fatalf("current receipt did not retain the exact link and server time: %v", err)
	}
	checkSetupDeliveryRows(t, f, revision, before, after, previous, current, legacyRow)

	// Another rotation makes the existing fetch stale before a new report.
	// Holding the new channel also proves that a busy GET cannot mint its ID.
	lock = f.lockChannel(t)
	f.rotateGeneration(t, lock)
	if err := lock.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	requireSetupFailure(t, postSetupACK(f.ctx, router, bearer, current, setupAppliedReceipt(revision)), http.StatusConflict, "policy-delivery-not-current", false)
	lock = f.lockChannel(t)
	last, cancelLast := context.WithTimeout(f.ctx, 3*time.Second)
	defer cancelLast()
	busyNewScope := fetchSetupDelivery(last, t, router, bearer)
	if len(busyNewScope.Header().Values(setupDeliveryHeader)) != 0 || !bytes.Equal(busyNewScope.Body.Bytes(), first.Body.Bytes()) || last.Err() != nil {
		t.Fatal("busy fetch for a new scope did not serve only the unchanged document")
	}
	if err := lock.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	checkSetupDeliveryRows(t, f, revision, before, after, previous, current, legacyRow)
	f.wantEvidence(t, "no policy or contact for third tuple", nil, nil)
	if generation {
		pinSetupDeliveryTranscript(t, f, router, initialBearer, first, second, true)
	}
}

// TestCommittedMacVectorReplaysThroughMountedRoute replays the exact committed
// Mac POST vector (both deliveryId header and raw body bytes) through the
// mounted acknowledgement route against deliveries served by the mounted signer.
func TestCommittedMacVectorReplaysThroughMountedRoute(t *testing.T) {
	t.Parallel()
	// Finish reading the committed pair before the parallel generation test
	// can regenerate the transcript during an explicit export.
	macPair, err := loadVerifiedSetupMacPair()
	if err != nil {
		t.Fatal(err)
	}
	f := newSetupEvidenceFixture(t)
	f.activatePolicy(t)
	router := setupDeliveryRouter(t, f)
	secret := selfServiceFixtureSecret(f.endpointID)
	bearer := base64.RawURLEncoding.EncodeToString(secret[:])

	// The signer allocates random IDs. Map each one in the fixture, then
	// require the mounted GET to serve the ID the Mac actually echoed.
	fetchForPost := func(post setupMacAcknowledgement) *httptest.ResponseRecorder {
		t.Helper()
		issued := fetchSetupDelivery(f.ctx, t, router, bearer)
		f.exec(t, `UPDATE policy_setup_deliveries SET delivery_id=$1 WHERE delivery_id=$2`,
			uuid.MustParse(post.DeliveryID), uuid.MustParse(setupDeliveryID(t, issued)))
		reply := fetchSetupDelivery(f.ctx, t, router, bearer)
		if setupDeliveryID(t, reply) != post.DeliveryID || !bytes.Equal(issued.Body.Bytes(), reply.Body.Bytes()) {
			t.Fatal("mounted response did not serve the Mac delivery ID with unchanged policy bytes")
		}
		return reply
	}
	first := fetchForPost(macPair.posts[0])
	bundle, err := protocol.DecodeEffectivePolicyTransportV2(first.Body.Bytes())
	if err != nil || bundle.EffectiveRevision != macPair.transcript.EffectiveRevision {
		t.Fatalf("mounted signer initial fetch = %v (revision %d), want %d", err, bundle.EffectiveRevision, macPair.transcript.EffectiveRevision)
	}

	applied := requireSetupACK(t, postSetupACK(f.ctx, router, bearer, macPair.posts[0].DeliveryID, macPair.posts[0].Body), "committed")
	f.wantEvidence(t, "committed initial Mac vector post", nil, &applied)

	lock := f.lockChannel(t)
	f.rotateGeneration(t, lock)
	if err := lock.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.wantEvidence(t, "old Mac vector receipt unknown after generation rotation", nil, nil)

	second := fetchForPost(macPair.posts[1])
	if !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Fatal("generation rotation changed the signed policy bytes")
	}

	if replay := requireSetupACK(t, postSetupACK(f.ctx, router, bearer, macPair.posts[0].DeliveryID, macPair.posts[0].Body), "replayed"); !replay.Equal(applied) {
		t.Fatal("historical Mac vector replay changed its server receipt time")
	}
	requireSetupFailure(t, postSetupACK(f.ctx, router, bearer, macPair.posts[0].DeliveryID, setupAppliedReceipt(macPair.transcript.EffectiveRevision)), http.StatusConflict, "policy-delivery-not-current", false)
	requireSetupFailure(t, postSetupACK(f.ctx, router, bearer, macPair.posts[1].DeliveryID, macPair.posts[0].Body), http.StatusConflict, "policy-acknowledgement-conflict", false)

	f.wantEvidence(t, "unchanged fetch and historical Mac replay", nil, nil)
	fresh := requireSetupACK(t, postSetupACK(f.ctx, router, bearer, macPair.posts[1].DeliveryID, macPair.posts[1].Body), "committed")
	if fresh.Equal(macPair.secondOccurredAt) {
		t.Fatal("receipt time copied the Mac vector event clock")
	}
	f.wantEvidence(t, "committed redelivery Mac vector post", nil, &fresh)
	var exact bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT received_at=$2 AND policy_delivery_id=$3
		AND setup_enrolment_id IS NULL AND setup_authentication_generation IS NULL
		FROM policy_application_acknowledgements WHERE acknowledgement_id=$1`, macPair.secondAckID, fresh, uuid.MustParse(macPair.posts[1].DeliveryID)).Scan(&exact); err != nil || !exact {
		t.Fatalf("Mac vector receipt did not retain exact link and server time: %v", err)
	}
	pinSetupDeliveryTranscript(t, f, router, bearer, first, second, false)
}

func setupDeliveryID(t *testing.T, reply *httptest.ResponseRecorder) string {
	t.Helper()
	fields := reply.Header().Values(setupDeliveryHeader)
	if len(fields) != 1 {
		t.Fatalf("authenticated unchanged redelivery has %d scoped fields, want one", len(fields))
	}
	id, err := uuid.Parse(fields[0])
	if err != nil || id == uuid.Nil || id.Version() != 4 || id.String() != fields[0] {
		t.Fatal("successful fetch did not issue a canonical random v4 ID")
	}
	return fields[0]
}

func firstSetupDeliveryRow(t *testing.T, f setupEvidenceFixture, revision uint64) string {
	t.Helper()
	var row string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT d.xmin::text || to_jsonb(d)::text || to_jsonb(h)::text
		|| b.signing_epoch::text FROM policy_delivery_records d JOIN policy_device_heads h ON h.device_id=d.endpoint_id
		JOIN policy_effective_bundles b ON b.device_id=d.endpoint_id AND b.effective_revision=d.effective_revision
		WHERE d.endpoint_id=$1 AND d.effective_revision=$2`, f.endpointID, revision).Scan(&row); err != nil {
		t.Fatal(err)
	}
	return row
}

func checkSetupDeliveryRows(t *testing.T, f setupEvidenceFixture, revision uint64, before, after setupprogress.Progress, previous, current, legacyRow string) {
	t.Helper()
	var count, matches int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*), count(*) FILTER (WHERE
		(delivery_id=$3 AND enrolment_id=$4 AND authentication_generation=$5)
		OR (delivery_id=$6 AND enrolment_id=$7 AND authentication_generation=$8))
		FROM policy_setup_deliveries WHERE endpoint_id=$1 AND effective_revision=$2`,
		f.endpointID, revision, uuid.MustParse(previous), uuid.MustParse(before.EnrolmentID), uuid.MustParse(*before.Generation),
		uuid.MustParse(current), uuid.MustParse(after.EnrolmentID), uuid.MustParse(*after.Generation)).Scan(&count, &matches); err != nil || count != 2 || matches != 2 {
		t.Fatalf("scoped deliveries count=%d, exact matches=%d, err=%v", count, matches, err)
	}
	if firstSetupDeliveryRow(t, f, revision) != legacyRow {
		t.Fatal("redelivery changed the first delivery, head or signing epoch")
	}
}

func redeliverySignedContact(t *testing.T, f setupEvidenceFixture) (string, time.Time) {
	t.Helper()
	var keyID uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM device_keys WHERE device_id=$1`, f.endpointID).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE device_keys SET public_key=$2 WHERE id=$1`, keyID, public)
	issue := device.NewAuthenticationChallengeService(f.h.ApplicationPool(), nil)
	challenge, err := issue.Issue(f.ctx, device.AuthenticationChallengeRequest{
		UnsignedBody: fmt.Appendf(nil, `{"deviceId":%q,"keyId":%q}`, f.endpointID.String(), keyID.String()),
	})
	if err != nil {
		t.Fatal(err)
	}
	request, proof := signedSetupContact(t, key, challenge)
	service := device.NewAuthenticationSessionService(f.h.ApplicationPool(), audit.NewPostgresAppender(), nil)
	result, err := service.Complete(f.ctx, request, proof)
	if err != nil || result.CredentialState != endpoint.CredentialIssued {
		t.Fatalf("signed current contact did not issue a session: %v", err)
	}
	return result.SessionToken, result.Receipt.IssuedAt.Truncate(time.Microsecond)
}

func setupDeliveryAckBody(revision uint64, id, outcome string) []byte {
	reason := ""
	if outcome != "applied" {
		reason = `,"reason":"fixture reason"`
	}
	return fmt.Appendf(nil, `{"schemaId":"urn:brewmdm:protocol:policy-application-acknowledgement:v1","protocolVersion":1,"acknowledgementId":%q,"effectiveRevision":%d,"outcome":%q%s,"occurredAt":"2026-08-12T10:15:30Z"}`,
		id, revision, outcome, reason)
}

func setupDeliveryRouter(t *testing.T, f setupEvidenceFixture) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	authority := httpapi.NewAgentSessionAuthorizer(f.h.ApplicationPool())
	if err := httpapi.MountAgentWaveTwoRoutes(router, httpapi.AgentWaveTwoRoutesConfig{
		Authority: authority, Policy: f.policy, Inventory: httpapi.NewAgentInventoryHTTPService(nil), Compliance: httpapi.NewAgentComplianceHTTPService(nil),
	}); err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountPolicyAcknowledgementRoutes(router, httpapi.PolicyAcknowledgementRoutesConfig{Authority: authority, Service: f.ack}); err != nil {
		t.Fatal(err)
	}
	gate, err := httpapi.ComposeDeviceHostGate(router, setupPolicyOrigin, setupPolicyOrigin)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := httpapi.ComposeBodyReadDeadline(gate, httpapi.DefaultBodyReadLimits())
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func fetchSetupDelivery(ctx context.Context, t *testing.T, router http.Handler, bearer string) *httptest.ResponseRecorder {
	t.Helper()
	response := requestSetupDelivery(ctx, router, bearer)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("effective policy status=%d, want no-store 200", response.Code)
	}
	return response
}

func requestSetupDelivery(ctx context.Context, router http.Handler, bearer string) *httptest.ResponseRecorder {
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, setupPolicyOrigin+setupEffectivePath, nil)
	request.Header.Set("Authorization", "Bearer "+bearer)
	// An unsolicited GET field, even malformed, must not influence issuance.
	request.Header.Set(setupDeliveryHeader, "not an ID")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func checkRepeatedSetupFetches(t *testing.T, f setupEvidenceFixture, router http.Handler, bearer, id string, signed []byte) {
	t.Helper()
	start := make(chan struct{})
	const fetches = 3
	responses := make(chan *httptest.ResponseRecorder, fetches)
	for range fetches {
		go func() {
			<-start
			responses <- requestSetupDelivery(f.ctx, router, bearer)
		}()
	}
	close(start)
	for range fetches {
		reply := <-responses
		if reply.Code != http.StatusOK || setupDeliveryID(t, reply) != id || !bytes.Equal(reply.Body.Bytes(), signed) {
			t.Fatal("parallel authenticated refetch did not reuse the exact delivery")
		}
	}
}

func postSetupACK(ctx context.Context, router http.Handler, bearer, id string, body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, setupPolicyOrigin+setupAckPath, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	if id != "" {
		request.Header.Set(setupDeliveryHeader, id)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func requireSetupACK(t *testing.T, response *httptest.ResponseRecorder, status string) time.Time {
	t.Helper()
	var receipt struct {
		Status     string    `json:"status"`
		ReceivedAt time.Time `json:"receivedAt"`
	}
	decode := json.NewDecoder(response.Body)
	decode.DisallowUnknownFields()
	if err := decode.Decode(&receipt); err != nil || response.Code != http.StatusOK || receipt.Status != status || receipt.ReceivedAt.IsZero() ||
		response.Header().Get("Cache-Control") != "no-store" || len(response.Header().Values(setupDeliveryHeader)) != 0 {
		t.Fatalf("acknowledgement status=%d receipt=%q err=%v, want no-store 200 %s", response.Code, receipt.Status, err, status)
	}
	return receipt.ReceivedAt
}

func requireSetupFailure(t *testing.T, response *httptest.ResponseRecorder, status int, code string, retryable bool) {
	t.Helper()
	var failure struct {
		Error     string `json:"error"`
		Cause     string `json:"cause"`
		RequestID string `json:"requestId"`
		Retryable *bool  `json:"retryable"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &failure); response.Code != status || err != nil || failure.Error != code || failure.Cause == "" ||
		failure.RequestID == "" || failure.Retryable == nil || *failure.Retryable != retryable ||
		response.Header().Get("Cache-Control") != "no-store" || len(response.Header().Values(setupDeliveryHeader)) != 0 {
		t.Fatalf("failure response status=%d code=%q err=%v, want no-store %d %s (retryable %t)", response.Code, failure.Error, err, status, code, retryable)
	}
}

func verifySetupDeliveryIngress(t *testing.T, f setupEvidenceFixture, router http.Handler, bearer, current string, revision uint64) {
	t.Helper()
	body := setupAppliedReceipt(revision)
	initial := "POST " + setupAckPath + " HTTP/1.1\r\nHost: control.example.test\r\nContent-Type: application/json\r\nAuthorization: Bearer " + bearer + "\r\n"
	length := fmt.Sprintf("Content-Length: %d\r\n", len(body))
	for _, test := range []struct{ name, headers, body string }{
		{"empty", length + setupDeliveryHeader + ":\r\n", string(body)},
		{"duplicate", length + setupDeliveryHeader + ": " + current + "\r\n" + setupDeliveryHeader + ": " + current + "\r\n", string(body)},
		{"mixed case duplicate", length + setupDeliveryHeader + ": " + current + "\r\n" + strings.ToLower(setupDeliveryHeader) + ": " + current + "\r\n", string(body)},
		{"combined", length + setupDeliveryHeader + ": " + current + ", " + current + "\r\n", string(body)},
		{"uppercase", length + setupDeliveryHeader + ": AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA\r\n", string(body)},
		{"nil UUID", length + setupDeliveryHeader + ": " + uuid.Nil.String() + "\r\n", string(body)},
		{"non-chunked declaration", length + "Trailer: Other, " + setupDeliveryHeader + "\r\n", string(body)},
		{"declared trailer", "Transfer-Encoding: chunked\r\nTrailer: " + setupDeliveryHeader + "\r\n", fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(body), body)},
		{"undeclared trailer", "Transfer-Encoding: chunked\r\n", fmt.Sprintf("%x\r\n%s\r\n0\r\n%s: %s\r\n\r\n", len(body), body, setupDeliveryHeader, current)},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(initial + test.headers + "\r\n" + test.body)))
			if err != nil {
				t.Fatalf("fixture did not reach HTTP ingress: %v", err)
			}
			// net/http keeps this request's address to publish trailers at EOF.
			// Attach the fixture context without replacing that request pointer.
			*req = *req.WithContext(f.ctx)
			reply := httptest.NewRecorder()
			router.ServeHTTP(reply, req)
			requireSetupFailure(t, reply, http.StatusBadRequest, "invalid-request", false)
		})
	}
	// The same UUID remains free once framed correctly, on the legacy path.
	_ = requireSetupACK(t, postSetupACK(f.ctx, router, bearer, "", body), "committed")
}
