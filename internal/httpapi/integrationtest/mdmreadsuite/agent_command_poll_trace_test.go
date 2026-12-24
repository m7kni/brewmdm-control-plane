package mdmreadsuite

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric/noop"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestAgentCommandPollTraceDistinguishesIdleAndFailures(t *testing.T) {
	t.Parallel()
	harness := startQ1SchemaHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, token := q1SeedAgent(ctx, t, harness, "active")
	_, revokedToken := q1SeedAgent(ctx, t, harness, "revoked")

	recorder := tracetest.NewSpanRecorder()
	traces := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = traces.Shutdown(context.Background()) })
	meters := noop.NewMeterProvider()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	const version = "poll-trace-test"
	gateway, err := obs.NewGatewayWithProviders(logger, obs.Resource{
		ReleaseVersion: version, DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo,
	}, meters, traces)
	if err != nil {
		t.Fatal(err)
	}
	openPool := func(t *testing.T, configure func(*pgxpool.Config)) *pgxpool.Pool {
		t.Helper()
		cfg := harness.ApplicationPool().Config()
		if configure != nil {
			configure(cfg)
		}
		pool, closePool, err := obs.OpenDatabasePool(ctx, cfg, obs.DatabaseApplication, traces, meters)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(closePool)
		return pool
	}
	pool := openPool(t, nil)
	for _, test := range []struct {
		name       string
		token      []byte
		configure  func(*pgxpool.Config)
		status     int
		spanCode   codes.Code
		phase      string
		offerQuery bool
	}{
		{name: "idle", token: token, status: http.StatusNoContent, spanCode: codes.Unset, offerQuery: true},
		{name: "revoked endpoint", token: revokedToken, status: http.StatusUnauthorized, spanCode: codes.Unset},
		{name: "database query failure", token: token, configure: func(cfg *pgxpool.Config) {
			// Isolate the resolver's connection from application tables, not the authority's.
			cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog"
		}, status: http.StatusServiceUnavailable, spanCode: codes.Error, phase: "operation", offerQuery: true},
		{name: "database transport failure", token: token, configure: func(cfg *pgxpool.Config) {
			cfg.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("synthetic database dial failure")
			}
		}, status: http.StatusServiceUnavailable, spanCode: codes.Error, phase: "acquire"},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolverPool := pool
			if test.configure != nil {
				resolverPool = openPool(t, test.configure)
			}
			commands := command.NewStore(resolverPool, audit.NewPostgresAppender())
			handler, err := httpapi.NewRouter(httpapi.RouterConfig{
				ReleaseVersion: version, Ready: mdmRouterReadiness{}, Logger: logger, Observe: gateway,
				AgentCommands: &httpapi.AgentCommandRoutesConfig{
					Authority: httpapi.NewAgentSessionAuthorizer(pool), Resolver: commands, Reporter: commands,
					IngressBytes: protocol.OperationCommandIngressBytes,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			const path = "/api/v1/agent/commands"
			request := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
			request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(test.token))
			response := httptest.NewRecorder()
			before := len(recorder.Ended())
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("HTTP status = %d, want %d", response.Code, test.status)
			}
			var server, query sdktrace.ReadOnlySpan
			for _, span := range recorder.Ended()[before:] {
				switch {
				case span.SpanKind() == trace.SpanKindServer:
					server = span
				case span.Name() == "command.Store.NextCommandOffer":
					query = span
				}
			}
			if server == nil || server.Name() != "GET "+path {
				t.Fatal("missing command poll server span")
			}
			if server.Status().Code != test.spanCode {
				t.Errorf("server span status = %+v for HTTP %d, want %v", server.Status(), response.Code, test.spanCode)
			}
			var status int64
			var phase, errorType string
			for _, attr := range server.Attributes() {
				switch attr.Key {
				case "http.response.status_code":
					status = attr.Value.AsInt64()
				case "store.transaction.phase":
					phase = attr.Value.AsString()
				case "error.type":
					errorType = attr.Value.AsString()
				}
			}
			if status != int64(test.status) || phase != test.phase {
				t.Errorf("server span HTTP status/transaction phase = %d/%q, want %d/%q", status, phase, test.status, test.phase)
			}
			if test.status == http.StatusNoContent && errorType != "" {
				t.Errorf("idle server span carries error.type %q", errorType)
			}
			if (query != nil) != test.offerQuery {
				t.Fatalf("offer query span present = %t, want %t", query != nil, test.offerQuery)
			}
			if query != nil && (query.Status().Code != test.spanCode || query.Parent().SpanID() != server.SpanContext().SpanID()) {
				t.Errorf("offer query status = %+v, want %v and the poll server span as parent", query.Status(), test.spanCode)
			}
		})
	}
}
