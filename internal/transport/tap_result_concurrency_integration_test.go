package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/tap"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Regression: catches a terminal-result race that lets an unequal journal become canonical.
func TestTapResultConcurrentTerminalRequestsChooseOneCanonicalReceipt(t *testing.T) {
	harness := startTapTransportSchema(t)
	ctx := context.Background()

	token := bytes.Repeat([]byte{9}, 32)
	ownerID, ownerSessionID := seedTapTransportOwner(ctx, t, harness)
	endpointID, keyID, sessionID := seedTapTransportEndpoint(ctx, t, harness, ownerID, token)
	policyDigest := seedTapTransportPolicy(ctx, t, harness, endpointID, ownerID)
	auditRecorder, err := tap.NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	setupStore := tap.NewStore(harness.ApplicationPool(), auditRecorder, 1)
	created, err := setupStore.Create(ctx, tap.CreateInput{
		OwnerUserID: ownerID, SessionID: ownerSessionID,
		IdempotencyDigest: tapTransportDigest("create-idempotency"), RequestFingerprint: tapTransportDigest("create-fingerprint"),
		TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git", TargetEndpointIDs: []string{endpointID},
	})
	if err != nil {
		t.Fatalf("create tap operation: %v", err)
	}
	binding := tap.DeviceBinding{EndpointID: endpointID, KeyID: keyID, SessionID: sessionID}
	offer, err := setupStore.NextOffer(ctx, binding)
	if err != nil {
		t.Fatalf("offer tap operation: %v", err)
	}
	ack := protocol.OperationAcknowledgementRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: tapTransportEncodedDigest("journal"), AcknowledgedAt: 1}
	if _, err := setupStore.Acknowledge(ctx, binding, ack); err != nil {
		t.Fatalf("acknowledge tap operation: %v", err)
	}
	postDigest := tapTransportEncodedDigest("post-state")
	start := protocol.OperationStartRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: ack.JournalDigest, PolicyIdentity: offer.PolicyIdentity, PreStateDigest: tapTransportEncodedDigest("pre-state"), RequestedAt: 2}
	if _, err := setupStore.Start(ctx, binding, start); err != nil {
		t.Fatalf("start tap operation: %v", err)
	}
	reportDigest := tapTransportDigest("containment-report")
	planBytes, err := protocol.BuildHomebrewDependencyPlanBytesV3(protocol.HomebrewPolicyOperationV1TapAdd, protocol.HomebrewDependencyPlanTargetV1{Kind: protocol.HomebrewDependencyPlanTargetKindV1Tap, Identity: "owner/tools"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	planDigest := sha256.Sum256(planBytes)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_containment_reports(device_id,execution_id,request_digest,operation,target_kind,target_identity,effective_revision,authenticated_envelope_digest,plan_digest,pre_state_digest,post_state_digest,outcome,compliance_status,accepted_at)
		VALUES($1,$2,$3,'tap-add','tap','owner/tools',1,$4,$5,$6,$7,'executed-contained','compliant',clock_timestamp())`, endpointID, created.ID, reportDigest, tapTransportEncodedDigestBytes(policyDigest), tapTransportEncodedDigestBytes(planDigest[:]), start.PreStateDigest, postDigest); err != nil {
		t.Fatalf("seed containment report: %v", err)
	}
	manifest := protocol.OperationOutputManifestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, Disposition: "not-captured", ChunkDigests: []string{}, AggregateDigest: protocol.EncodeOperationDigestV1(sha256.Sum256(nil))}
	canonical := protocol.OperationResultV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: created.ID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: ack.JournalDigest, PostStateDigest: &postDigest, ContainmentReportDigest: tapTransportEncodedDigestBytes(reportDigest), OutputManifest: manifest, CompletedAt: uint64(time.Now().Unix())} // #nosec G115 -- test wall clock is positive.
	unequal := canonical
	unequal.JournalDigest = tapTransportEncodedDigest("unequal-journal")

	type outcome struct {
		status int
		err    error
	}
	const canonicalRequests = 4
	outcomes := make([]outcome, canonicalRequests+1)
	var contenders sync.WaitGroup
	contenders.Add(len(outcomes))
	for index := range outcomes {
		pool := tapTransportPool(t, harness.ApplicationPool())
		server := tapTransportServer(t, pool)
		t.Cleanup(server.Close)
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		t.Cleanup(client.CloseIdleConnections)
		input := canonical
		if index == canonicalRequests {
			input = unequal
		}
		go func(index int, client *http.Client, baseURL string, input protocol.OperationResultV1) {
			defer contenders.Done()
			outcomes[index] = tapTransportPost(client, baseURL, token, input)
		}(index, client, server.URL, input)
	}
	contenders.Wait()
	for index, outcome := range outcomes {
		if outcome.err != nil {
			t.Fatalf("contender %d request: %v", index, outcome.err)
		}
	}
	for index, outcome := range outcomes[:canonicalRequests] {
		if outcome.status != http.StatusOK {
			t.Fatalf("canonical contender %d status=%d, want 200", index, outcome.status)
		}
	}
	if unequalOutcome := outcomes[canonicalRequests]; unequalOutcome.status != http.StatusConflict {
		t.Fatalf("unequal contender status=%d, want 409", unequalOutcome.status)
	}

	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM tap_operation_result_receipts WHERE operation_id=$1 AND endpoint_id=$2`, created.ID, endpointID).Scan(&count); err != nil {
		t.Fatalf("read terminal receipt: %v", err)
	}
	if count != 1 {
		t.Fatalf("stored receipt count = %d, want 1", count)
	}
	var storedJournal []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT journal_digest FROM tap_operation_result_receipts WHERE operation_id=$1 AND endpoint_id=$2`, created.ID, endpointID).Scan(&storedJournal); err != nil {
		t.Fatalf("read stored canonical journal: %v", err)
	}
	canonicalJournal, err := base64.RawURLEncoding.DecodeString(canonical.JournalDigest)
	if err != nil || !bytes.Equal(storedJournal, canonicalJournal) {
		t.Fatalf("stored journal=%x, want canonical=%x (decode error=%v)", storedJournal, canonicalJournal, err)
	}
}

func tapTransportServer(t *testing.T, pool *pgxpool.Pool) *httptest.Server {
	t.Helper()
	auditRecorder, err := tap.NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	commands := unavailableService()
	commands.result = func(context.Context, command.DeviceBinding, protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error) {
		return protocol.OperationResultReceiptV1{}, command.ErrNotFound
	}
	if err := Mount(router, Config{Resolver: NewPostgresAuthorityResolver(pool), Service: commands, Taps: tap.NewStore(pool, auditRecorder, 1), TrustDevice: func(context.Context, string) {}}); err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(router)
}

func tapTransportPost(client *http.Client, baseURL string, token []byte, result protocol.OperationResultV1) (outcome struct {
	status int
	err    error
}) {
	raw, err := json.Marshal(result)
	if err != nil {
		outcome.err = err
		return outcome
	}
	request, err := http.NewRequest(http.MethodPost, baseURL+"/agent/v1/operations/"+result.OperationID+"/results", bytes.NewReader(raw))
	if err != nil {
		outcome.err = err
		return outcome
	}
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		outcome.err = err
		return outcome
	}
	defer func() { _ = response.Body.Close() }()
	_, outcome.err = io.Copy(io.Discard, response.Body)
	outcome.status = response.StatusCode
	return outcome
}

func tapTransportPool(t *testing.T, source *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig(source.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	config.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// startTapTransportSchema returns a harness holding tapTransportSchemaSource
// on its own clone of the binary's template. A test that calls Reset applies
// the same source itself and stays on testdb.Start.
func startTapTransportSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	return testdb.StartWithSchema(t, tapTransportSchemaSource(t))
}

func tapTransportSchemaSource(t *testing.T) appschema.Source {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		content, err := os.ReadFile("../../db/schema/" + entry.Name()) // #nosec G304 -- test-owned schema directory.
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content, Mode: fs.FileMode(0o600)}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func seedTapTransportOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) (string, string) {
	t.Helper()
	var userID, sessionID string
	err := harness.ApplicationPool().QueryRow(ctx, `WITH person AS (INSERT INTO users(state) VALUES ('active') RETURNING id),
		user_record AS (
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id AS id) INSERT INTO sessions(user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) SELECT id,'general',$1,$2,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour' FROM user_record RETURNING user_id::text,id::text`, tapTransportDigest("owner-token"), tapTransportDigest("owner-csrf")).Scan(&userID, &sessionID)
	if err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return userID, sessionID
}

func seedTapTransportEndpoint(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string, token []byte) (string, string, string) {
	t.Helper()
	endpointID, keyID, challengeID, sessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	digest := sha256.Sum256(token)
	_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew'); INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($4,$1,1,$5,'active',clock_timestamp()); INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at) VALUES($6,$1,$4,$7,$8,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()); INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($9,$1,$4,$6,$10,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, pgx.QueryExecModeSimpleProtocol, endpointID, endpointID.String(), ownerID, keyID, []byte("tap-device-public-key"), challengeID, tapTransportDigest("challenge"), tapTransportDigest("body"), sessionID, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return endpointID.String(), keyID.String(), sessionID.String()
}

func seedTapTransportPolicy(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID, ownerID string) []byte {
	t.Helper()
	publicKey, envelope := make([]byte, 65), tapTransportDigest("policy-envelope")
	publicKey[0] = 4
	_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at) SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton; INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES($6,1,$7,clock_timestamp(),1,$8,$9); INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest) VALUES($10,1,1,1,clock_timestamp(),$11,$12,$13,$14); UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`, pgx.QueryExecModeSimpleProtocol, publicKey, tapTransportDigest("root"), make([]byte, 12), make([]byte, 32), make([]byte, 16), uuid.New(), ownerID, []byte("policy"), tapTransportDigest("baseline"), endpointID, tapTransportDigest("effective"), envelope, []byte("transport"), tapTransportDigest("transport"))
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func tapTransportDigest(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}
func tapTransportEncodedDigest(value string) string {
	return tapTransportEncodedDigestBytes(tapTransportDigest(value))
}
func tapTransportEncodedDigestBytes(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}
