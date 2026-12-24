package httpapi

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

func TestMountedAgentPreapprovalTransactionFailureExport(t *testing.T) {
	const path = "/agent/v1/enrollment/complete"
	const operation = "endpoint.enrollment.claim.verify-preapproval"
	harness := startOwnerEnrollmentHarness(t)
	// Force the claim lookup to fail inside the transaction, not at pool
	// acquisition or proof admission. The rename is isolated to this test's clone.
	if _, err := harness.AdminPool().Exec(t.Context(), `ALTER TABLE device_enrollment_claims RENAME TO synthetic_unavailable_claims`); err != nil {
		t.Fatalf("inject claim lookup failure: %v", err)
	}
	config, err := NewAgentRoutesConfig(harness.ApplicationPool(), audit.NewPostgresAppender(), agentEnrollmentPolicyRecorder{}, "https://control.example.test")
	if err != nil {
		t.Fatal(err)
	}
	base := chi.NewRouter()
	if err := MountAgentRoutes(base, config); err != nil {
		t.Fatal(err)
	}
	capture := obstest.NewCapture(t)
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
	request := agentClaimRequest(agentProofSubmissionBody())
	request.RemoteAddr = ""
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response = %d, Cache-Control = %q; want 503, no-store", response.Code, response.Header().Get("Cache-Control"))
	}

	spans := capture.Traces.GetSpans()
	if len(spans) != 1 || spans[0].SpanKind != trace.SpanKindServer || !spans[0].SpanContext.IsValid() || spans[0].Status.Code != codes.Error {
		t.Fatal("expected one exported server error span with valid context")
	}
	span := spans[0]
	attrs := attribute.NewSet(span.Attributes...)
	route, _ := attrs.Value("http.route")
	status, _ := attrs.Value("http.response.status_code")
	if route.AsString() != path || status.AsInt64() != http.StatusServiceUnavailable {
		t.Fatal("server span does not describe the completed preapproval request")
	}
	if got, _ := attrs.Value("store.transaction.operation"); got.AsString() != operation {
		t.Errorf("server span transaction operation = %q, want %q", got.AsString(), operation)
	}
	want := map[attribute.Key]string{
		"event.kind":                   "store.transaction.failed",
		"store.transaction.domain":     "application",
		"store.transaction.phase":      "operation",
		"store.transaction.operation":  operation,
		"store.transaction.error.type": "unavailable",
		"error.type":                   "unavailable",
		"error.stage":                  "transaction",
		"http.request.id":              response.Header().Get(requestIDHeader),
	}
	if want["http.request.id"] == "" {
		t.Fatal("response has no server-minted request ID")
	}
	failures := 0
	for _, record := range capture.Logs {
		if record.Body().AsString() != "brewmdm.store.transaction.failed" {
			continue
		}
		failures++
		if record.TraceID() != span.SpanContext.TraceID() || record.SpanID() != span.SpanContext.SpanID() {
			t.Error("transaction log does not correlate to the completed server span")
		}
		fields := make(map[attribute.Key]string)
		record.WalkAttributes(func(kv attribute.KeyValue) bool {
			fields[kv.Key] = kv.Value.AsString()
			return true
		})
		for key, value := range want {
			if fields[key] != value {
				t.Errorf("transaction log lacks %s=%s", key, value)
			}
		}
		for key := range fields {
			if _, ok := want[key]; !ok {
				t.Error("transaction log has an unexpected attribute")
			}
		}
	}
	if failures != 1 {
		t.Errorf("exported transaction failure logs = %d, want one", failures)
	}
	exported := capture.ExportedFields(t)
	for _, marker := range []string{"device_enrollment_claims", "synthetic_unavailable_claims", "reserved_device_id", "bodyDigest", agentClaimID, agentDeviceID, agentKeyID, agentChallengeID, agentSecret} {
		if bytes.Contains(exported, []byte(marker)) || bytes.Contains(response.Body.Bytes(), []byte(marker)) {
			t.Error("synthetic private detail reached telemetry or the response")
		}
	}
}
