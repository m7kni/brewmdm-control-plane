package httpapi

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

func TestMountedConformanceTransactionFailureExport(t *testing.T) {
	const path = "/api/v1/conformance"
	const origin = "https://control.example.test"
	const faultText = "synthetic-sql-marker synthetic-argument-marker synthetic-driver-marker synthetic-identifier-marker"
	fixtureSession := auth.Session{
		ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession,
	}

	// Refuse acquisition before a connection can be opened. Even if the hook
	// stops being called, the fixture must never open a socket or use a database.
	// pgx looks up home defaults and reads PostgreSQL environment settings before
	// the connection hooks can run. Keep both inputs local to this fixture.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("APPDATA", home)     // pgx's Windows PostgreSQL defaults
	t.Setenv("USERPROFILE", home) // Windows home fallback
	for _, key := range []string{
		"PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "PGPASSFILE", "PGAPPNAME", "PGCONNECT_TIMEOUT",
		"PGSSLMODE", "PGSSLKEY", "PGSSLCERT", "PGSSLSNI", "PGSSLROOTCERT", "PGSSLPASSWORD", "PGSSLNEGOTIATION",
		"PGTARGETSESSIONATTRS", "PGSERVICE", "PGSERVICEFILE", "PGTZ", "PGOPTIONS", "PGMINPROTOCOLVERSION",
		"PGMAXPROTOCOLVERSION", "PGCHANNELBINDING", "PGREQUIREAUTH",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("PGSSLCERTMODE", "disable") // pgx rejects an explicitly empty mode.
	cfg, err := pgxpool.ParseConfig("postgres://unused@127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal("could not parse synthetic pool configuration")
	}
	cfg.MinConns, cfg.MinIdleConns = 0, 0
	cfg.BeforeConnect = func(context.Context, *pgx.ConnConfig) error { return errors.New(faultText) }
	cfg.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		t.Error("synthetic acquire reached the dial boundary")
		return nil, errors.New("fixture does not dial")
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal("could not construct synthetic pool")
	}
	t.Cleanup(pool.Close)

	capture := obstest.NewCapture(t)
	logger := obs.NewLogger(slog.LevelInfo)
	gateway, err := obs.NewGatewayWithProviders(logger, obs.Resource{
		ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo,
	}, capture.Meters, capture.Provider)
	if err != nil {
		t.Fatal(err)
	}
	base := chi.NewRouter()
	if err := MountPolicyTermRoutes(base, &PolicyTermRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: fixtureSession}, AgentAuthority: policyTermAgentAuthorityStub{},
		Evidence: policyTermEvidenceStub{}, Activation: policyTermActivationStub{},
		Conformance: conformance.NewService(pool, 1), Remediation: ownerOperationServiceStub{},
		Ceilings: versionCeilingsStub{}, CeilingAuthoring: versionCeilingsStub{},
		ExpectedOrigin: origin, ResponseBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	router, err := ObserveHTTPRoutes(base, DeviceHostGateObservability{Logger: logger, Observe: gateway})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.RemoteAddr = ""
	addOwnerWaveTwoCredentials(request)
	request.Header.Set("Origin", origin)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("response status = %d, want 503", response.Code)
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
		t.Fatal("server span does not describe the completed conformance request")
	}
	if generic, _ := attrs.Value("error.type"); generic.AsString() != "unexpected" {
		t.Error("request completion must keep its generic HTTP error classification")
	}

	want := map[attribute.Key]string{
		"store.transaction.domain":     "application",
		"store.transaction.phase":      "acquire",
		"store.transaction.operation":  "conformance.list",
		"store.transaction.error.type": "unavailable",
	}
	for key, expected := range want {
		if got, _ := attrs.Value(key); got.AsString() != expected {
			t.Errorf("completed server span lacks %s=%s", key, expected)
		}
	}
	logs := 0
	for _, record := range capture.Logs {
		if record.Body().AsString() != "brewmdm.store.transaction.failed" {
			continue
		}
		logs++
		if record.TraceID() != span.SpanContext.TraceID() || record.SpanID() != span.SpanContext.SpanID() {
			t.Error("transaction log does not correlate to the completed server span")
		}
		fields := make(map[attribute.Key]string)
		record.WalkAttributes(func(kv attribute.KeyValue) bool { fields[kv.Key] = kv.Value.AsString(); return true })
		for key, expected := range want {
			if fields[key] != expected {
				t.Errorf("transaction log lacks %s=%s", key, expected)
			}
		}
		if fields["error.type"] != "unavailable" {
			t.Error("transaction log lost its existing error classification")
		}
		if requestID := response.Header().Get(requestIDHeader); requestID == "" || fields["http.request.id"] != requestID {
			t.Error("transaction log lost the server-minted request correlation")
		}
	}
	if logs != 1 {
		t.Errorf("exported transaction failure logs = %d, want one", logs)
	}

	exported := capture.ExportedFields(t)
	for _, marker := range append(strings.Fields(faultText), fixtureSession.ID, fixtureSession.UserID) {
		if bytes.Contains(exported, []byte(marker)) || bytes.Contains(response.Body.Bytes(), []byte(marker)) {
			t.Error("synthetic private detail reached telemetry or the response")
		}
	}
}
