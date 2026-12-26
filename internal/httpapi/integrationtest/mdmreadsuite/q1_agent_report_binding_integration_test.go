package mdmreadsuite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/brewconfiguration"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/dependencyedge"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestQ1CommandRoutesRejectAttemptOfferJournalAndManifestMismatches(t *testing.T) {
	t.Parallel()
	harness := startQ1SchemaHarness(t)
	ctx := context.Background()
	endpointID, token := q1SeedAgent(ctx, t, harness, "active")
	operationID, currentAttemptID, oldAttemptID, offerDigest := q1SeedCommandAttempt(ctx, t, harness, endpointID)
	router := chi.NewRouter()
	store := command.NewStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	if err := httpapi.MountAgentCommandRoutes(router, httpapi.AgentCommandRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(harness.ApplicationPool()), Resolver: store, Reporter: store, IngressBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	summary := []byte(`{"protocolVersion":1,"schemaId":"urn:brewmdm:protocol:operation-output-summary:v1","stderrCategories":["failure-network"],"stdoutCategories":["warning"],"termination":"exited-nonzero"}`)
	summaryDigest := sha256.Sum256(summary)
	encodedSummary := protocol.EncodeOperationDigestV1(summaryDigest)
	journal := q1Digest("journal")
	manifest := protocol.OperationOutputManifestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, Disposition: "captured", ChunkDigests: []string{encodedSummary}, AggregateDigest: encodedSummary, RedactedBytes: uint64(len(summary))}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE command_delivery_attempts SET journal_digest=$2 WHERE id=$1`, currentAttemptID, q1DigestBytes("journal")); err != nil {
		t.Fatal(err)
	}
	q1RequireStatus(t, router, token, "/api/v1/agent/commands", protocol.OperationOutputChunkV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputChunkV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: operationID, DeliveryAttemptID: currentAttemptID, OfferDigest: offerDigest, Ordinal: 0, PayloadDigest: encodedSummary, Payload: base64.RawURLEncoding.EncodeToString(summary)}, http.StatusOK)
	wrongManifestDigest := q1Digest("wrong-manifest")
	for _, test := range []struct {
		name string
		body any
	}{
		{"output-current-attempt", protocol.OperationOutputChunkV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputChunkV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: operationID, DeliveryAttemptID: oldAttemptID, OfferDigest: offerDigest, Ordinal: 0, PayloadDigest: encodedSummary, Payload: base64.RawURLEncoding.EncodeToString(summary)}},
		{"output-offer", protocol.OperationOutputChunkV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputChunkV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: operationID, DeliveryAttemptID: currentAttemptID, OfferDigest: q1Digest("wrong-offer"), Ordinal: 0, PayloadDigest: encodedSummary, Payload: base64.RawURLEncoding.EncodeToString(summary)}},
		{"result-journal", protocol.CommandResultV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.CommandResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: operationID, DeliveryAttemptID: currentAttemptID, OfferDigest: offerDigest, JournalDigest: q1Digest("other-journal"), ExitStatus: 0, OutputManifest: manifest, CompletedAt: 1}},
		{"result-manifest", protocol.CommandResultV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.CommandResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: operationID, DeliveryAttemptID: currentAttemptID, OfferDigest: offerDigest, JournalDigest: journal, ExitStatus: 0, OutputManifest: protocol.OperationOutputManifestV1{OperationBaseV1: manifest.OperationBaseV1, Disposition: "captured", ChunkDigests: []string{wrongManifestDigest}, AggregateDigest: wrongManifestDigest, RedactedBytes: 1}, CompletedAt: 1}},
		{"failure-current-attempt", protocol.OperationFailureRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: operationID, DeliveryAttemptID: oldAttemptID, OfferDigest: offerDigest, JournalDigest: journal, Stage: "prelaunch", FailureReason: "policy-changed", FailedAt: 1}},
		{"failure-offer", protocol.OperationFailureRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: operationID, DeliveryAttemptID: currentAttemptID, OfferDigest: q1Digest("wrong-offer-failure"), JournalDigest: journal, Stage: "prelaunch", FailureReason: "policy-changed", FailedAt: 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			q1RequireStatus(t, router, token, "/api/v1/agent/commands", test.body, http.StatusBadRequest)
		})
	}
}

func TestQ1BrewConfigurationAndCustomAttributeBindingsRejectUnselectedAndRetypedValues(t *testing.T) {
	t.Parallel()
	harness := startQ1SchemaHarness(t)
	ctx := context.Background()
	endpointID, token := q1SeedAgent(ctx, t, harness, "active")
	brew := brewconfiguration.NewService(harness.ApplicationPool())
	custom := customattribute.NewService(harness.ApplicationPool())
	creator := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, creator); err != nil {
		t.Fatal(err)
	}
	configuration := protocol.BrewConfigurationV1{HashRevision: protocol.BrewConfigurationV1HashRevision, Revision: 7, IssuedAt: "2026-08-14T10:00:00Z", Settings: []protocol.BrewConfigurationSettingV1{}}
	rawConfiguration, err := protocol.EncodeBrewConfigurationV1(configuration)
	if err != nil {
		t.Fatal(err)
	}
	configurationDigest := sha256.Sum256(rawConfiguration)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO brew_configuration_sets(id,revision,canonical_document,document_digest,created_by_user_id,created_at) VALUES($1,7,$2,$3,$4,clock_timestamp())`, uuid.New(), rawConfiguration, configurationDigest[:], creator); err != nil {
		t.Fatal(err)
	}
	definition := protocol.CustomAttributeDefinitionsV1{HashRevision: "brewmdm.custom-attribute-definitions/v1", Revision: 1, IssuedAt: "2026-08-14T10:00:00Z", Definitions: []protocol.CustomAttributeDefinitionV1{{DefinitionID: "018f3f66-2bd9-7b70-8000-000000000001", Name: "Owner", ValueType: "string"}}}
	rawDefinitions, err := json.Marshal(definition)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO custom_attribute_definition_sets(id,revision,canonical_document,created_by_user_id,created_at) VALUES($1,1,$2,$3,clock_timestamp())`, uuid.New(), rawDefinitions, creator); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	authority := httpapi.NewAgentSessionAuthorizer(harness.ApplicationPool())
	if err := httpapi.MountAgentBrewConfigurationRoutes(router, httpapi.AgentBrewConfigurationRoutesConfig{Authority: authority, Resolver: brew, Reporter: brew}); err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountAgentCustomAttributeRoutes(router, httpapi.AgentCustomAttributeRoutesConfig{Authority: authority, Resolver: custom, Reporter: custom}); err != nil {
		t.Fatal(err)
	}
	unselected := sha256.Sum256([]byte("unselected"))
	q1RequireRawStatus(t, router, token, "/agent/v1/brew-configuration/acknowledgements", []byte(`{"revision":8,"digest":"`+hex.EncodeToString(unselected[:])+`"}`), http.StatusBadRequest)
	q1RequireRawStatus(t, router, token, "/api/v1/agent/custom-attributes", []byte(`{"hashRevision":"brewmdm.custom-attribute-values/v1","collectedAt":"2026-08-14T10:01:00Z","values":[{"definitionId":"018f3f66-2bd9-7b70-8000-000000000002","valueType":"string","value":"unknown"}]}`), http.StatusBadRequest)
	q1RequireRawStatus(t, router, token, "/api/v1/agent/custom-attributes", []byte(`{"hashRevision":"brewmdm.custom-attribute-values/v1","collectedAt":"2026-08-14T10:01:00Z","values":[{"definitionId":"018f3f66-2bd9-7b70-8000-000000000001","valueType":"integer","value":7}]}`), http.StatusBadRequest)
	_ = endpointID
}

func TestQ1DependencyEdgeRoutesRejectInactiveAndOlderObservations(t *testing.T) {
	t.Parallel()
	harness := startQ1SchemaHarness(t)
	ctx := context.Background()
	activeID, activeToken := q1SeedAgent(ctx, t, harness, "active")
	_, inactiveToken := q1SeedAgent(ctx, t, harness, "revoked")
	router := chi.NewRouter()
	if err := httpapi.MountDependencyEdgeRoutes(router, httpapi.DependencyEdgeRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(harness.ApplicationPool()), Reporter: dependencyedge.NewService(harness.ApplicationPool())}); err != nil {
		t.Fatal(err)
	}
	q1RequireRawStatus(t, router, inactiveToken, "/api/v1/agent/dependency-edges", q1DependencyDocument("2026-08-14T10:00:00Z"), http.StatusUnauthorized)
	start := make(chan struct{})
	statuses := make(chan int, 2)
	var reports sync.WaitGroup
	for _, collectedAt := range []string{"2026-08-14T11:00:00Z", "2026-08-14T10:00:00Z"} {
		reports.Add(1)
		go func(collectedAt string) {
			defer reports.Done()
			<-start
			statuses <- q1PostStatus(router, activeToken, "/api/v1/agent/dependency-edges", q1DependencyDocument(collectedAt))
		}(collectedAt)
	}
	close(start)
	reports.Wait()
	close(statuses)
	for status := range statuses {
		if status != http.StatusOK {
			t.Fatalf("competing report status=%d, want 200", status)
		}
	}
	var current time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT collected_at FROM device_homebrew_dependency_edge_heads WHERE device_id=$1`, activeID).Scan(&current); err != nil || !current.Equal(time.Date(2026, 8, 14, 11, 0, 0, 0, time.UTC)) {
		t.Fatalf("current head=%v err=%v", current, err)
	}
}

var (
	q1SchemaOnce   sync.Once
	q1SchemaSource appschema.Source
	q1SchemaErr    error
)

// startQ1SchemaHarness returns a harness holding the current schema, built
// with Build, on its own clone of the binary's template.
func startQ1SchemaHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	q1SchemaOnce.Do(func() {
		entries, err := os.ReadDir("../../../../db/schema")
		if err != nil {
			q1SchemaErr = err
			return
		}
		files := fstest.MapFS{}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
				continue
			}
			raw, err := os.ReadFile("../../../../db/schema/" + entry.Name())
			if err != nil {
				q1SchemaErr = err
				return
			}
			files[entry.Name()] = &fstest.MapFile{Data: raw, Mode: fs.FileMode(0o600)}
		}
		q1SchemaSource, q1SchemaErr = appschema.Build(files)
	})
	if q1SchemaErr != nil {
		t.Fatal(q1SchemaErr)
	}
	return testdb.StartWithSchema(t, q1SchemaSource)
}

func q1SeedAgent(ctx context.Context, t *testing.T, harness *testdb.Harness, status string) (string, []byte) {
	t.Helper()
	endpointID, keyID, challengeID, sessionID, ownerID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	tokenSeed := sha256.Sum256(endpointID[:])
	token := tokenSeed[:]
	digest := sha256.Sum256(token)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test',$3,$4,clock_timestamp(),'macos','/opt/homebrew'); INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($5,$1,1,$6,'active',clock_timestamp()); INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at) VALUES($7,$1,$5,$8,$9,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()); INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($10,$1,$5,$7,$11,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, pgx.QueryExecModeSimpleProtocol, endpointID, endpointID.String(), status, ownerID, keyID, []byte("q1-key"), challengeID, q1DigestBytes("challenge"), q1DigestBytes("body"), sessionID, digest[:]); err != nil {
		t.Fatal(err)
	}
	return endpointID.String(), token
}

func q1SeedCommandAttempt(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointID string) (string, string, string, string) {
	t.Helper()
	actor, operation, current, old := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	offer := sha256.Sum256([]byte("offer"))
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person; INSERT INTO command_invocations(id,actor_user_id,subcommand,target_snapshot_json,request_digest,request_json) VALUES($2,$1,'list','{}',$3,'{}'); INSERT INTO command_targets(invocation_id,endpoint_id,state,current_delivery_attempt_id) VALUES($2,$4,'offered',$5); INSERT INTO command_delivery_attempts(id,invocation_id,endpoint_id,offer_digest,offer_json,state,lease_expires_at,offered_at) VALUES($5,$2,$4,$3,'{}','offered',clock_timestamp()+interval '1 hour',clock_timestamp()),($6,$2,$4,$3,'{}','offered',clock_timestamp()+interval '1 hour',clock_timestamp())`, pgx.QueryExecModeSimpleProtocol, actor, operation, offer[:], endpointID, current, old); err != nil {
		t.Fatal(err)
	}
	return operation.String(), current.String(), old.String(), protocol.EncodeOperationDigestV1(offer)
}

func q1RequireStatus(t *testing.T, router http.Handler, token []byte, path string, body any, want int) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	q1RequireRawStatus(t, router, token, path, raw, want)
}

func q1RequireRawStatus(t *testing.T, router http.Handler, token []byte, path string, raw []byte, want int) {
	t.Helper()
	if status := q1PostStatus(router, token, path, raw); status != want {
		t.Fatalf("POST %s status=%d, want %d", path, status, want)
	}
}

func q1PostStatus(router http.Handler, token []byte, path string, raw []byte) int {
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response.Code
}

func q1Digest(value string) string {
	return protocol.EncodeOperationDigestV1(sha256.Sum256([]byte(value)))
}

func q1DigestBytes(value string) []byte { sum := sha256.Sum256([]byte(value)); return sum[:] }

func q1DependencyDocument(collectedAt string) []byte {
	return []byte(`{"hashRevision":"brewmdm.homebrew-dependency-edges/v1","collectedAt":"` + collectedAt + `","packages":[]}`)
}
