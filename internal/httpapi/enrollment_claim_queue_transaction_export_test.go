package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

func TestMountedEnrollmentClaimQueueTransactionFailureExport(t *testing.T) {
	const (
		path         = "/api/v1/device-enrollment/claims"
		search       = "synthetic-queue-search-value"
		missingTable = "42P01"
		operation    = "endpoint.enrollment.claim.list"
	)
	ctx := t.Context()
	harness := startLedgerSchemaHarness(t)
	owner, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	pool := harness.ApplicationPool()
	service := NewEnrollmentClaimQueueService(pool, 2)
	// Use a different predicate for the healthy control so the failing SELECT
	// cannot reuse an already prepared statement.
	control := EnrollmentClaimQueueQuery{Search: search, Filters: map[string]string{"state": "proof-verified"}}
	if _, err := service.ListEnrollmentClaimsQuery(ctx, owner, control); err != nil {
		t.Fatal("healthy queue query did not succeed with the synthetic owner")
	}
	// Rename only in this disposable clone. Authority and transaction setup
	// stay available, but the queue SELECT fails inside the transaction.
	if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE device_enrollment_claims RENAME TO synthetic_unavailable_claims`); err != nil {
		t.Fatal("could not inject the queue relation failure")
	}
	var pgErr *pgconn.PgError
	if _, err := pool.Exec(ctx, `SELECT id FROM device_enrollment_claims LIMIT 0`); !errors.As(err, &pgErr) || pgErr.Code != missingTable {
		t.Fatal("application pool did not see the injected PostgreSQL failure")
	}

	capture := obstest.NewCapture(t)
	logger := obs.NewLogger(slog.LevelInfo)
	gateway, err := obs.NewGatewayWithProviders(logger, obs.Resource{
		ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo,
	}, capture.Meters, capture.Provider)
	if err != nil {
		t.Fatal("could not configure the in-memory HTTP observations")
	}
	base := chi.NewRouter()
	if err := MountEnrollmentClaimQueueRoutes(base, EnrollmentClaimQueueRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return owner, nil
		}),
		Reads: service, ExpectedOrigin: ownerEnrollmentTestOrigin, CursorUTF8Bytes: 64, ResponseBytes: 4096,
	}); err != nil {
		t.Fatal("could not mount the enrolment claim queue")
	}
	router, err := ObserveHTTPRoutes(base, DeviceHostGateObservability{Logger: logger, Observe: gateway})
	if err != nil {
		t.Fatal("could not observe the enrolment claim queue")
	}
	sessionToken, csrfToken := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)
	request := ownerEnrollmentRequest(http.MethodGet, path+"?search="+search, "", sessionToken, csrfToken).WithContext(ctx)
	request.Header.Del("Content-Type")
	request.RemoteAddr = ""
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	requestID := response.Header().Get(requestIDHeader)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Cache-Control") != "no-store" || requestID == "" {
		t.Fatal("expected an unavailable, no-store refusal with a server request ID")
	}
	wantBody, err := json.Marshal(map[string]any{
		"error": "unavailable", "cause": "A required service is unavailable.", "retryable": true, "requestId": requestID,
	})
	if err != nil || !bytes.Equal(response.Body.Bytes(), append(wantBody, '\n')) {
		t.Fatal("refusal did not match the value-free unavailable response")
	}

	spans := capture.Traces.GetSpans()
	if len(spans) != 1 || spans[0].SpanKind != trace.SpanKindServer || !spans[0].SpanContext.IsValid() || spans[0].Status.Code != codes.Error {
		t.Fatal("expected one correlated server error span")
	}
	span := spans[0]
	want := map[attribute.Key]string{
		"store.transaction.domain": "application", "store.transaction.phase": "operation",
		"store.transaction.operation": operation, "store.transaction.error.type": "unavailable",
	}
	attrs := attribute.NewSet(span.Attributes...)
	for key, expected := range want {
		if got, _ := attrs.Value(key); got.AsString() != expected {
			t.Errorf("server span lacks expected %s", key)
		}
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
			t.Error("failure event did not retain the native server trace and span IDs")
		}
		fields := make(map[attribute.Key]string)
		record.WalkAttributes(func(kv attribute.KeyValue) bool {
			fields[kv.Key] = kv.Value.AsString()
			return true
		})
		if len(fields) != len(want) {
			t.Error("failure event did not match the closed attribute set")
		}
		for key, expected := range want {
			if fields[key] != expected {
				t.Errorf("failure event lacks expected %s", key)
			}
		}
	}
	if failures != 1 {
		t.Error("expected exactly one transaction failure event")
	}
	obstest.AssertNoLeaks(t, capture.ExportedFields(t), []byte("SELECT id, key_fingerprint"), []byte("device_enrollment_claims"),
		[]byte("synthetic_unavailable_claims"), []byte(missingTable), []byte(search), []byte(owner.ID), []byte(owner.UserID), sessionToken, csrfToken)
}
