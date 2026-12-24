package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type startupLogExporter struct{ records []sdklog.Record }

func (e *startupLogExporter) Export(_ context.Context, records []sdklog.Record) error {
	for _, record := range records {
		e.records = append(e.records, record.Clone())
	}
	return nil
}
func (*startupLogExporter) Shutdown(context.Context) error   { return nil }
func (*startupLogExporter) ForceFlush(context.Context) error { return nil }

func TestStartupSupervisorPreservesPoolCauseAndExportsNoInnerText(t *testing.T) {
	const seed = "synthetic-private-inner-pgx-f691"
	ctx := context.Background()
	_, closePool, poolErr := openPool(ctx, "postgres://user:"+seed+"@host/db?pool_max_conns=invalid", obs.DatabaseApplication)
	if closePool != nil {
		t.Fatal("failed pool construction returned a cleanup callback")
	}
	var parseErr *pgconn.ParseConfigError
	if poolErr == nil || !errors.As(poolErr, &parseErr) {
		t.Fatal("real pgx parser cause was discarded")
	}
	err := superviseServices(ctx, newBlockingHTTPServer(), controlledService{err: poolErr}, controlledService{stopped: make(chan struct{})}, controlledService{stopped: make(chan struct{})})
	if !errors.Is(err, poolErr) {
		t.Fatal("supervisor discarded its inner error identity")
	}
	for _, environment := range []config.Environment{config.EnvironmentProduction, config.EnvironmentTest} {
		var output bytes.Buffer
		newStartupFailureLogger(environment)(&output, err)
		var event map[string]any
		if decodeErr := json.Unmarshal(output.Bytes(), &event); decodeErr != nil {
			t.Fatal(decodeErr)
		}
		if event["error.cause"] != "pool.authority-invalid" {
			t.Fatal("startup log lost the inner closed pool cause")
		}
		obstest.AssertNoLeaks(t, output.Bytes(), []byte(seed))
	}
	oldTrace, oldMeter, oldLog := otel.GetTracerProvider(), otel.GetMeterProvider(), otel.GetLoggerProvider()
	traces := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(traces))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	logs := new(startupLogExporter)
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(logs)))
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	otel.SetLoggerProvider(lp)
	defer func() {
		_ = tp.Shutdown(ctx)
		_ = mp.Shutdown(ctx)
		_ = lp.Shutdown(ctx)
		otel.SetTracerProvider(oldTrace)
		otel.SetMeterProvider(oldMeter)
		otel.SetLoggerProvider(oldLog)
	}()
	recordStartupFailure(obs.WithLogger(ctx, obs.NewLogger(slog.LevelInfo)), err)
	spans := traces.GetSpans()
	if len(spans) != 1 || len(logs.records) != 1 {
		t.Fatalf("runtime signals spans=%d logs=%d", len(spans), len(logs.records))
	}
	var exported bytes.Buffer
	for _, span := range spans {
		for _, attr := range span.Attributes {
			exported.WriteString(string(attr.Key))
			exported.WriteString(attr.Value.AsString())
		}
	}
	for _, record := range logs.records {
		exported.WriteString(record.Body().AsString())
		record.WalkAttributes(func(attr attribute.KeyValue) bool {
			exported.WriteString(string(attr.Key))
			exported.WriteString(attr.Value.AsString())
			return true
		})
	}
	var metrics metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &metrics); err != nil {
		t.Fatal(err)
	}
	counted := false
	for _, scope := range metrics.ScopeMetrics {
		for _, metric := range scope.Metrics {
			if metric.Name == "brewmdm.refusals" {
				if sum, ok := metric.Data.(metricdata.Sum[int64]); ok {
					for _, point := range sum.DataPoints {
						for _, attr := range point.Attributes.ToSlice() {
							exported.WriteString(attr.Value.AsString())
							if attr.Key == "cause" && attr.Value.AsString() == "pool.authority-invalid" && point.Value == 1 {
								counted = true
							}
						}
					}
				}
			}
		}
	}
	if !counted {
		t.Fatal("inner pool refusal not counted")
	}
	obstest.AssertNoLeaks(t, exported.Bytes(), []byte(seed))
}

func requireStartupRuntimeLog(t *testing.T, err error, threshold slog.Level, severity otellog.Severity, message string, fields map[string]string) {
	t.Helper()
	exporter := new(startupLogExporter)
	provider := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(exporter)))
	previous := otel.GetLoggerProvider()
	otel.SetLoggerProvider(provider)
	t.Cleanup(func() {
		otel.SetLoggerProvider(previous)
		_ = provider.Shutdown(context.Background())
	})
	recordStartupFailure(obs.WithLogger(t.Context(), obs.NewLogger(threshold)), err)
	if len(exporter.records) != 1 {
		t.Fatalf("expected one startup log at %s threshold, got %d", threshold, len(exporter.records))
	}
	record := exporter.records[0]
	if body := record.Body(); body.Type() != attribute.STRING || body.AsString() != message || record.Severity() != severity {
		t.Error("startup diagnostic had an unexpected body or severity")
	}
	// Check every exported field before converting any values. Extra fields,
	// including bytes and nested values, are not part of the diagnostic.
	record.WalkAttributes(func(attr attribute.KeyValue) bool {
		key := string(attr.Key)
		want, ok := fields[key]
		if !ok || attr.Value.Type() != attribute.STRING || attr.Value.AsString() != want {
			t.Error("startup diagnostic had an unexpected attribute, type or value")
		}
		delete(fields, key)
		return true
	})
	if len(fields) != 0 {
		t.Error("startup diagnostic omitted expected attributes")
	}
}

func TestOIDCStartupBindingMismatchRefusesAndReportsClosedCause(t *testing.T) {
	harness, idp := startLedgerSchemaHarness(t), newFixtureIdentityProvider(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	values := oidcOnlyEnvironment(idp.server.URL)
	if first, err := startOIDCOnly(ctx, t, harness, values, idp.server.Client()); err != nil || first.handler == nil {
		t.Fatalf("initial startup did not compose a router: %v", err)
	}
	readBinding := func() (connection, selector string) {
		t.Helper()
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
			(SELECT row_to_json(c)::text FROM oidc_connections c WHERE state = 'active'),
			(SELECT row_to_json(s)::text FROM oidc_emergency_selectors s)`).Scan(&connection, &selector); err != nil {
			t.Fatal("could not read the complete binding and emergency selector")
		}
		return connection, selector
	}
	connection, selector := readBinding()
	const changedClient = "synthetic-changed-client"
	values[config.OIDCClientIDKey] = changedClient
	restarted, err := startOIDCOnly(ctx, t, harness, values, &http.Client{Transport: unreachableProvider{}})
	if !errors.Is(err, oidc.ErrStartupBindingMismatch) || restarted.handler != nil {
		t.Fatal("changed client did not refuse startup before composing a router")
	}
	if afterConnection, afterSelector := readBinding(); afterConnection != connection || afterSelector != selector {
		t.Fatal("refused startup changed the stored binding or emergency selector")
	}

	requireStartupRuntimeLog(t, err, slog.LevelError, otellog.SeverityError, "brewmdm.refusal", map[string]string{
		"event.kind": "refusal", "brewmdm.surface": "startup", "brewmdm.step": "oidc-binding",
		"error.type": "oidc.binding-mismatch", "error.subsystem": "oidc-binding",
	})

	for _, environment := range []config.Environment{config.EnvironmentProduction, config.EnvironmentTest} {
		var output bytes.Buffer
		// Even an enclosing error containing a configured value must not get
		// the verbose CLI treatment.
		newStartupFailureLogger(environment)(&output, fmt.Errorf("configured client %s: %w", changedClient, err))
		var event map[string]any
		if decodeErr := json.Unmarshal(output.Bytes(), &event); decodeErr != nil {
			t.Fatal("expected one startup CLI log")
		}
		// Only the timestamp and the fixed string fields are allowed.
		stamp, _ := event["time"].(string)
		if _, parseErr := time.Parse(time.RFC3339Nano, stamp); parseErr != nil || len(event) != 6 ||
			event["level"] != "ERROR" || event["msg"] != "brewmdmd startup failed" || event["error.type"] != "unavailable" ||
			event["error.cause"] != "oidc.binding-mismatch" || event["error.subsystem"] != "oidc-binding" {
			t.Errorf("%s CLI log did not match the closed OIDC binding diagnostic", environment)
		}
	}
}

func TestStartupRuntimeDiagnosticsKeepFallbackPlainAndRetiredKeyNameOnly(t *testing.T) {
	const marker = "synthetic-private-startup-input"
	const retiredKey = "BREWMDM_DEV_AUTH_ENABLED"
	_, _, retired := loadServingConfiguration(environmentLookup(map[string]string{retiredKey: marker}))
	if retired == nil {
		t.Fatal("retired key did not refuse startup")
	}
	t.Run("fallback", func(t *testing.T) {
		err := newStartupFailure(startupSubsystem(marker), errors.New(marker))
		requireStartupRuntimeLog(t, err, slog.LevelError, otellog.SeverityError, "brewmdmd runtime failed", map[string]string{
			"error.type": "unavailable", "error.subsystem": "runtime",
		})
	})
	t.Run("retired key", func(t *testing.T) {
		requireStartupRuntimeLog(t, retired, slog.LevelWarn, otellog.SeverityWarn, "brewmdm.refusal", map[string]string{
			"event.kind": "refusal", "brewmdm.surface": "startup", "brewmdm.step": "configuration",
			"error.type": "config.enablement-required", "config.key": retiredKey,
		})
	})
}

func TestMountedSummaryMatchesRealRouterWithoutAssetValues(t *testing.T) {
	const asset = "https://synthetic-private-asset.invalid"
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for _, state := range []string{"mdm-disabled", "profile-unconfigured", "mounted"} {
		t.Run(state, func(t *testing.T) {
			process := config.Config{ReleaseVersion: "fixture"}
			var routes *httpapi.MDMRoutesConfig
			if state != "mdm-disabled" {
				process.MDM = &config.MDMConfig{AssetOrigin: asset}
				routes = &httpapi.MDMRoutesConfig{SCEP: handler, CheckIn: handler, Connect: handler}
				if state == "mounted" {
					routes.ADE = handler
				}
			}
			router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: process.ReleaseVersion, Ready: readyStub{}, MDM: routes})
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "https://control.example.test/mdm/v1/ade/enroll", nil))
			if state == "mounted" && response.Code != http.StatusNoContent || state != "mounted" && response.Code != http.StatusNotFound {
				t.Fatalf("ADE real mount status=%d", response.Code)
			}
			var output bytes.Buffer
			recordMountedSurfaces(obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&output, nil))), process, routes)
			var event map[string]any
			if err := json.Unmarshal(output.Bytes(), &event); err != nil {
				t.Fatal("summary was absent or repeated")
			}
			if event["mdm.ade"] != state {
				t.Fatal("summary disagrees with mounted ADE route")
			}
			obstest.AssertNoLeaks(t, output.Bytes(), []byte(asset))
		})
	}
}
