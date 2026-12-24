package endpoint_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// A refused proof leaves a real security event without acknowledging recovery.
func seedErasureSecurityEvidence(t *testing.T, fixture *preauthorizedEnrollmentFixture, receipt endpoint.EnrollmentReceipt, coordinate preparedLifecycleCoordinate) func() func([]byte) {
	t.Helper()
	ctx, pool := t.Context(), fixture.harness.ApplicationPool()
	challenge, err := device.NewAuthenticationChallengeService(pool, nil).Issue(ctx, device.AuthenticationChallengeRequest{
		UnsignedBody: []byte(`{"deviceId":"` + receipt.DeviceID + `","keyId":"` + receipt.KeyID + `"}`),
	})
	if err != nil {
		t.Fatal("issue synthetic device challenge")
	}
	_, err = device.NewAuthenticationSessionService(pool, audit.NewPostgresAppender(), nil).Complete(ctx, device.AuthenticationSessionRequest{
		DeviceID: receipt.DeviceID, KeyID: receipt.KeyID, ChallengeID: challenge.ChallengeID,
		IdempotencyDigest: fixedDigest(0xbb), UnsignedBody: []byte(`{"messageType":"proof-submission"}`),
	}, portalProofVerifierFunc(func(context.Context, endpoint.ProofExpectation) error { return endpoint.ErrProofRejected }))
	if !errors.Is(err, device.ErrDeviceAuthenticationUnavailable) {
		t.Fatal("synthetic device proof was not refused")
	}
	readAudit := func() string {
		t.Helper()
		var row string
		if err := pool.QueryRow(ctx, `SELECT to_jsonb(e)::text FROM audit_events e
			WHERE event_type='device.authentication.anomaly' AND subject_id=$1
			AND data->>'keyId'=$2 AND data->>'challengeId'=$3 AND data->>'anomalyClass'='session-proof-verification-failed'`,
			receipt.DeviceID, receipt.KeyID, challenge.ChallengeID).Scan(&row); err != nil {
			t.Fatal("missing security event for the original key and challenge")
		}
		return row
	}
	before := readAudit()
	return func() func([]byte) {
		t.Helper()
		var fingerprint []byte
		err := pool.QueryRow(ctx, `SELECT u.key_fingerprint FROM preauthorized_enrollment_authorization_uses u
			WHERE u.authorization_id=$1 AND u.device_id=$2 AND u.key_id=$3 AND u.state='consumed'
			AND u.endpoint_id IS NULL AND u.recovery_closed_at IS NOT NULL`, coordinate.authorization.ID, receipt.DeviceID, receipt.KeyID).Scan(&fingerprint)
		if err != nil || !bytes.Equal(fingerprint, coordinate.fingerprint) || readAudit() != before {
			t.Fatal("erasure changed closed single-use evidence or the original security event")
		}
		values := []string{receipt.KeyID, challenge.ChallengeID}
		for _, raw := range [][]byte{coordinate.publicKey, fingerprint} {
			values = append(values, hex.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw), base64.RawStdEncoding.EncodeToString(raw))
		}
		return func(body []byte) {
			t.Helper()
			for _, value := range values {
				if bytes.Contains(body, []byte(value)) {
					t.Fatal("post-erasure read disclosed retained enrolment or authentication evidence")
				}
			}
		}
	}
}

// Seed historical command data using the protocol's snapshot and request hashes.
// The retired endpoint can no longer be selected for a new command.
func insertErasureSharedCommand(t *testing.T, fixture *preauthorizedEnrollmentFixture, actor string, receipt endpoint.EnrollmentReceipt, fingerprint []byte, other string) (string, []string) {
	t.Helper()
	ctx, pool := t.Context(), fixture.harness.ApplicationPool()
	ids := []string{receipt.DeviceID, other}
	slices.Sort(ids)
	snapshot := protocol.OperationTargetSnapshotV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationTargetSnapshotV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}}
	for _, id := range ids {
		binding := protocol.TargetBindingV1{EndpointID: id, DeviceKeyID: uuid.NewString(), DeviceKeyFingerprint: base64.RawURLEncoding.EncodeToString(fixedDigest(0xe3)), AuthorityVersion: 1}
		if id == receipt.DeviceID {
			binding.DeviceKeyID = receipt.KeyID
			binding.DeviceKeyFingerprint = base64.RawURLEncoding.EncodeToString(fingerprint)
			if receipt.DeviceAuthorityVersion <= 0 {
				t.Fatal("missing enrolment authority version")
			}
			binding.AuthorityVersion = uint64(receipt.DeviceAuthorityVersion) // #nosec G115 -- positive above.
		}
		snapshot.Targets = append(snapshot.Targets, protocol.OperationTargetSnapshotEntryV1{TargetBinding: binding,
			PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: 1, AuthenticatedEnvelopeDigest: base64.RawURLEncoding.EncodeToString(fixedDigest(0xe4))}})
	}
	snapshotDigest, err := protocol.HashOperationV1(snapshot)
	if err != nil {
		t.Fatal("hash shared command snapshot")
	}
	request := protocol.CommandRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.CommandRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     uuid.NewString(), Subcommand: "list", Flags: []string{}, TargetSnapshotDigest: protocol.EncodeOperationDigestV1(snapshotDigest),
		Creator: protocol.OperationRequestCreatorV1{Kind: "console-user", UserID: &actor}, CreatedAt: 1700000000,
	}
	digest, err := protocol.HashOperationV1(request)
	if err != nil {
		t.Fatal("hash shared command request")
	}
	if _, err := pool.Exec(ctx, `WITH invocation AS (
		INSERT INTO command_invocations(id,actor_user_id,subcommand,target_snapshot_json,request_digest,request_json,created_at)
		VALUES ($1,$2,'list',$3,$4,$5,to_timestamp($6)) RETURNING id)
		INSERT INTO command_targets(invocation_id,endpoint_id,state)
		SELECT id,endpoint_text::uuid,'failed' FROM invocation CROSS JOIN unnest($7::text[]) AS targets(endpoint_text)`, request.OperationID, actor, snapshot, digest[:], request, float64(request.CreatedAt), ids); err != nil {
		t.Fatal("seed historical shared command")
	}
	return request.OperationID, ids
}

func seedErasureSharedCommand(t *testing.T, fixture *preauthorizedEnrollmentFixture, actor string, receipt endpoint.EnrollmentReceipt, fingerprint []byte, other string, get func() *httptest.ResponseRecorder) func(bool) {
	t.Helper()
	ctx, pool := t.Context(), fixture.harness.ApplicationPool()
	id, ids := insertErasureSharedCommand(t, fixture, actor, receipt, fingerprint, other)
	stored := func() string {
		t.Helper()
		var row string
		if err := pool.QueryRow(ctx, `SELECT to_jsonb(i)::text FROM command_invocations i WHERE id=$1`, id).Scan(&row); err != nil {
			t.Fatal("shared command history missing")
		}
		return row
	}
	before := stored()
	return func(erased bool) {
		t.Helper()
		got := get()
		var page struct {
			Items []command.CommandInvocation `json:"items"`
		}
		if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].ID != id {
			t.Errorf("GET shared command history: HTTP %d or missing invocation (erased=%t)", got.Code, erased)
			return
		}
		want := ids
		if erased {
			want = []string{other}
		}
		if !slices.Equal(page.Items[0].TargetEndpointIDs, want) || (erased && bytes.Contains(got.Body.Bytes(), []byte(receipt.DeviceID))) {
			t.Fatalf("shared command did not list exactly the surviving targets (erased=%t)", erased)
		}
		if stored() != before {
			t.Fatal("stored shared command snapshot, request or digest changed")
		}
	}
}

func TestCommandListKeepsOneSnapshotDuringDeviceErasure(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	pool := fixture.harness.ApplicationPool()
	owner, _ := seedFirstOIDCHTTPActor(t, fixture, "owner")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		generation, now, err := auth.LockLiveIdentityProviderSessionTx(ctx, tx, owner.userID, owner.sessionID, owner.identityID)
		if err != nil {
			return err
		}
		return auth.RecordIdentityProviderStepUpTx(ctx, tx, owner.userID, owner.sessionID, owner.identityID, generation, now)
	}); err != nil {
		t.Fatalf("record synthetic step-up: %v", err)
	}

	const name = "Synthetic retired command target"
	target, survivor := uuid.NewString(), uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints
		(id,name,platform,homebrew_prefix,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,revoked_at)
		VALUES ($1,$4,'macos','/opt/homebrew','test','revoked',$3,statement_timestamp(),statement_timestamp()),
		       ($2,'Synthetic survivor','macos','/opt/homebrew','test','active',$3,statement_timestamp(),NULL)`, target, survivor, owner.userID, name); err != nil {
		t.Fatalf("seed synthetic command targets: %v", err)
	}
	id, both := insertErasureSharedCommand(t, fixture, owner.userID.String(), endpoint.EnrollmentReceipt{
		DeviceID: target, KeyID: uuid.NewString(), DeviceAuthorityVersion: 1,
	}, fixedDigest(0xe3), survivor)
	if _, err := pool.Exec(ctx, `WITH targets AS (
		UPDATE command_targets SET state='succeeded', current_delivery_attempt_id=gen_random_uuid()
		WHERE invocation_id=$1 RETURNING invocation_id,endpoint_id,current_delivery_attempt_id
	), attempts AS (
		INSERT INTO command_delivery_attempts(id,invocation_id,endpoint_id,offer_digest,offer_json,state,lease_expires_at,offered_at)
		SELECT current_delivery_attempt_id,invocation_id,endpoint_id,$2,'{}','completed',statement_timestamp(),statement_timestamp()
		FROM targets RETURNING id,invocation_id,endpoint_id,offer_digest
	)
	INSERT INTO command_results(invocation_id,endpoint_id,delivery_attempt_id,offer_digest,journal_digest,exit_status,
		target_state,output_manifest_json,output_manifest_digest,output_truncated,result_digest,result_json,receipt_json,completed_at)
	SELECT invocation_id,endpoint_id,id,offer_digest,$2,0,'succeeded','{}','fixture-manifest',false,$2,'{}','{}',statement_timestamp()
	FROM attempts`, id, fixedDigest(0xe5)); err != nil {
		t.Fatalf("seed completed command results: %v", err)
	}

	// Commit real erasure on a separate connection after the list reads its
	// targets, but before it sends the result query. No timing or SQL changes.
	appender := audit.NewPostgresAppender()
	eraser := device.NewErasureService(pool, appender)
	config := pool.Config()
	var attempted bool
	var eraseErr error
	config.ConnConfig.Tracer = beforeCommandResults(func(ctx context.Context) {
		if !attempted {
			attempted = true
			_, eraseErr = eraser.Erase(ctx, device.ErasureRequest{
				UserID: owner.userID.String(), SessionID: owner.sessionID.String(), DeviceID: target, ConfirmDeviceName: name,
			})
		}
	})
	readPool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer readPool.Close()
	router := chi.NewRouter()
	if err := httpapi.MountOwnerCommandRoutes(router, httpapi.OwnerCommandRoutesConfig{
		Sessions: auth.NewStore(pool), Service: command.NewStore(readPool, appender), ExpectedOrigin: erasureHTTPTestOrigin, RequestBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}

	list := func() command.CommandInvocation {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/commands", nil)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		csrf := base64.RawURLEncoding.EncodeToString(owner.csrf)
		req.Header.Set("X-CSRF-Token", csrf)
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(owner.token), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		got := httptest.NewRecorder()
		router.ServeHTTP(got, req)
		var page struct {
			Items []command.CommandInvocation `json:"items"`
		}
		if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].ID != id {
			t.Fatalf("GET command list: HTTP %d or missing historical invocation", got.Code)
		}
		return page.Items[0]
	}
	check := func(phase string, invocation command.CommandInvocation, want []string) {
		t.Helper()
		var results []string
		for _, result := range invocation.Results {
			if result.TargetState != "succeeded" || result.CompletedAt.IsZero() {
				t.Errorf("%s command result lost completion evidence", phase)
			}
			results = append(results, result.EndpointID)
		}
		if !slices.Equal(invocation.TargetEndpointIDs, want) || !slices.Equal(results, want) {
			t.Errorf("%s command list targets = %v, results = %v; want both %v", phase, invocation.TargetEndpointIDs, results, want)
		}
	}
	inFlight := list()
	if !attempted || eraseErr != nil {
		t.Fatalf("erasure did not commit between target and result reads: attempted=%t err=%v", attempted, eraseErr)
	}
	check("in-flight", inFlight, both)
	check("fresh", list(), []string{survivor})
}

type beforeCommandResults func(context.Context)

func (before beforeCommandResults) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "FROM command_results result") {
		before(ctx)
	}
	return ctx
}

func (beforeCommandResults) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
