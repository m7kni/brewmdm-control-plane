package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

func TestMountedPreauthorizedClaimTransactionFailureExport(t *testing.T) {
	const operation = "endpoint.enrollment.claim.initiate-preauthorized"
	const undefinedColumn = "42703"
	harness := startLedgerSchemaHarness(t)
	pool := harness.ApplicationPool()
	lookupKey, capability := bytes.Repeat([]byte{5}, sha256.Size), bytes.Repeat([]byte{3}, sha256.Size)
	// One stored token gets the claim past its lookup and into the admission
	// transaction. Its foreign keys are not under test, so this session of the
	// test's own clone skips them.
	if err := store.WithTx(t.Context(), harness.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `SET LOCAL session_replication_role=replica`); err != nil {
			return err
		}
		if _, err := tx.Exec(t.Context(), `INSERT INTO preauthorized_enrollment_authorizations
			(id,mint_batch_id,instance_id,lookup_key_version,lookup_mac,minted_by_user_id,minted_by_session_id,maximum_uses,endpoint_update_variant,target_group_id,expires_at,created_at)
			VALUES (gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),1,$1,gen_random_uuid(),gen_random_uuid(),1,'test',gen_random_uuid(),clock_timestamp()+interval '1 hour',clock_timestamp())`,
			endpoint.PreauthorizedEnrollmentLookupMAC(lookupKey, 1, capability)); err != nil {
			return err
		}
		// Only the locking read inside the transaction selects this column.
		_, err := tx.Exec(t.Context(), `ALTER TABLE preauthorized_enrollment_authorizations RENAME COLUMN managed_delivery_id TO synthetic_unavailable_column`)
		return err
	}); err != nil {
		t.Fatalf("could not inject the admission failure: %v", err)
	}
	// Prove the application sees the injected database failure, not a missing
	// token or an error during transaction setup.
	var pgErr *pgconn.PgError
	if _, err := pool.Exec(t.Context(), `SELECT managed_delivery_id FROM preauthorized_enrollment_authorizations`); !errors.As(err, &pgErr) || pgErr.Code != undefinedColumn {
		t.Fatal("admission read did not return the injected database failure")
	}
	capture := obstest.NewCapture(t)
	service, err := endpoint.NewPreauthorizedEnrollmentPrepareService(pool, 1, lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	config := agentRouteConfig(agentClaimsStub{})
	config.PreauthorizedClaims = service
	base := chi.NewRouter()
	if err := MountAgentRoutes(base, config); err != nil {
		t.Fatal(err)
	}
	logger := obs.NewLogger(slog.LevelInfo)
	gateway, err := obs.NewGatewayWithProviders(logger, obs.Resource{
		ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo,
	}, capture.Meters, capture.Provider)
	if err != nil {
		t.Fatal(err)
	}
	router, err := ObserveHTTPRoutes(base, DeviceHostGateObservability{Logger: logger, Observe: gateway})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	message := map[string]any{
		"messageType": "preauthorized-claim-initiation", "protocolVersion": 2, "endpointUpdateVariant": "test",
		"proposedDeviceName": "synthetic-claim-mac", "publicKey": base64.RawURLEncoding.EncodeToString(publicKey),
		"preAuthorization": base64.RawURLEncoding.EncodeToString(capability),
	}
	raw, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/enrollment/claims", bytes.NewReader(raw)).WithContext(t.Context())
	request.RemoteAddr = ""
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Cache-Control") != "no-store" ||
		response.Body.String() != `{"error":"enrollment-reconciliation-unavailable"}`+"\n" {
		t.Fatal("expected the unchanged 503, no-store response")
	}

	spans := capture.Traces.GetSpans()
	if len(spans) != 1 || spans[0].SpanKind != trace.SpanKindServer || !spans[0].SpanContext.IsValid() || spans[0].Status.Code != codes.Error {
		t.Fatal("expected one exported server error span")
	}
	span := spans[0]
	attrs := attribute.NewSet(span.Attributes...)
	want := map[attribute.Key]string{
		"store.transaction.domain": "application", "store.transaction.phase": "operation",
		"store.transaction.operation": operation, "store.transaction.error.type": "unavailable",
	}
	for key, expected := range want {
		if got, _ := attrs.Value(key); got.AsString() != expected {
			t.Errorf("server span lacks %s=%s", key, expected)
		}
	}
	requestID := response.Header().Get(requestIDHeader)
	if requestID == "" {
		t.Fatal("response has no server-minted request ID")
	}
	want["event.kind"] = "store.transaction.failed"
	want["error.type"] = "unavailable"
	want["error.stage"] = "transaction"
	want["http.request.id"] = requestID
	failures := 0
	for _, record := range capture.Logs {
		if record.Body().AsString() != "brewmdm.store.transaction.failed" {
			continue
		}
		failures++
		if record.TraceID() != span.SpanContext.TraceID() || record.SpanID() != span.SpanContext.SpanID() {
			t.Error("transaction log does not carry the native server trace and span IDs")
		}
		fields := make(map[attribute.Key]string)
		record.WalkAttributes(func(kv attribute.KeyValue) bool { fields[kv.Key] = kv.Value.AsString(); return true })
		if len(fields) != len(want) {
			t.Error("transaction log does not match the closed attribute set")
		}
		for key, expected := range want {
			if fields[key] != expected {
				t.Errorf("transaction log has missing or mismatched %s", key)
			}
		}
	}
	if failures != 1 {
		t.Errorf("exported transaction failure logs = %d, want one", failures)
	}
	exported := capture.ExportedFields(t)
	for _, marker := range []string{"lookup_mac", "preauthorized_enrollment_authorizations", "synthetic_unavailable_column", undefinedColumn} {
		if bytes.Contains(exported, []byte(marker)) {
			t.Error("synthetic database detail reached telemetry")
		}
	}
	for _, key := range []string{"preAuthorization", "publicKey", "proposedDeviceName"} {
		value, ok := message[key].(string)
		if !ok || value == "" {
			t.Fatalf("synthetic request has no %s marker", key)
		}
		if bytes.Contains(exported, []byte(value)) {
			t.Error("synthetic request detail reached telemetry")
		}
	}
}

func TestPreauthorizedAgentStatusMatrix(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantBody   string
	}{
		{name: "forbidden", err: endpoint.ErrPreauthorizedEnrollmentForbidden, wantStatus: http.StatusForbidden, wantBody: "preauthorized-claim-refused"},
		{name: "unavailable", err: endpoint.ErrPreauthorizedEnrollmentUnavailable, wantStatus: http.StatusServiceUnavailable, wantBody: "enrollment-reconciliation-unavailable"},
		{name: "unknown", err: errors.New("unknown"), wantStatus: http.StatusServiceUnavailable, wantBody: "enrollment-reconciliation-unavailable"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			status, body := preauthorizedAgentStatus(test.err)
			encoded, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			if status != test.wantStatus || !bytes.Contains(encoded, []byte(test.wantBody)) {
				t.Fatalf("status/body=%d/%s want=%d/%q", status, encoded, test.wantStatus, test.wantBody)
			}
		})
	}
}
