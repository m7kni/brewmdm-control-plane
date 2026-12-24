package config_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type delegatedLogExporter struct{ records []sdklog.Record }

func (e *delegatedLogExporter) Export(_ context.Context, records []sdklog.Record) error {
	for _, record := range records {
		e.records = append(e.records, record.Clone())
	}
	return nil
}
func (*delegatedLogExporter) Shutdown(context.Context) error   { return nil }
func (*delegatedLogExporter) ForceFlush(context.Context) error { return nil }

// A leaf must classify where it validates. A component-level substitute can be
// private-safe but still points the operator to the wrong setting. These real
// Load branches also cross the recorder's closed-key admission and SDK outputs.
func TestDelegatedConfigurationFailuresPreserveLeafKeysAndRules(t *testing.T) {
	const seed = "synthetic-private-delegated-configuration-f8a169"
	ctx := context.Background()
	originalSHA := capture.BuildSourceSHA
	t.Cleanup(func() { capture.BuildSourceSHA = originalSHA })
	oldTrace, oldMeter, oldLog := otel.GetTracerProvider(), otel.GetMeterProvider(), otel.GetLoggerProvider()
	traces := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(traces))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	logs := new(delegatedLogExporter)
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(logs)))
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	otel.SetLoggerProvider(lp)
	t.Cleanup(func() {
		_ = tp.Shutdown(ctx)
		_ = mp.Shutdown(ctx)
		_ = lp.Shutdown(ctx)
		otel.SetTracerProvider(oldTrace)
		otel.SetMeterProvider(oldMeter)
		otel.SetLoggerProvider(oldLog)
	})
	recorderContext := obs.WithLogger(ctx, obs.NewLogger(slog.LevelInfo))
	tests := []struct {
		name, key, value, cause string
		capture                 bool
		prepare                 func(map[string]string)
	}{
		{name: "capture-target", key: "BREWMDM_MDM_CAPTURE_ENROLMENT_ID", value: seed, cause: "config.canonical-uuid", capture: true},
		{name: "capture-missing-window", key: "BREWMDM_MDM_CAPTURE_UNTIL", cause: "config.capture-active-window", capture: true, prepare: func(v map[string]string) {
			delete(v, "BREWMDM_MDM_CAPTURE_UNTIL")
			v["BREWMDM_MDM_CAPTURE_ENROLMENT_ID"] = "11111111-2222-4333-8444-555555555555"
		}},
		{name: "capture-expired-window", key: "BREWMDM_MDM_CAPTURE_UNTIL", value: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), cause: "config.capture-active-window", capture: true, prepare: func(v map[string]string) {
			v["BREWMDM_MDM_CAPTURE_ENROLMENT_ID"] = "11111111-2222-4333-8444-555555555555"
		}},
		{name: "capture-timestamp", key: "BREWMDM_MDM_CAPTURE_UNTIL", value: seed, cause: "config.capture-rfc3339", capture: true},
		{name: "capture-window-limit", key: "BREWMDM_MDM_CAPTURE_UNTIL", value: time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339), cause: "config.capture-max-window", capture: true},
		{name: "capture-build-source", key: "BuildSourceSHA", value: seed, cause: "config.build-source-sha", capture: true, prepare: func(_ map[string]string) { capture.BuildSourceSHA = seed }},
		{name: "capture-directory-path", key: "BREWMDM_MDM_CAPTURE_DIR", value: seed, cause: "config.canonical-path", capture: true},
		{name: "capture-private-directory", key: "BREWMDM_MDM_CAPTURE_DIR", cause: "config.capture-private-directory", capture: true, prepare: func(v map[string]string) { v["BREWMDM_MDM_CAPTURE_DIR"] = filepath.Join(t.TempDir(), seed) }},
	}
	originalDiagnostics := map[string]string{ //nolint:gosec // Exact pre-existing diagnostic strings, never credential values.
		"capture-target":            "MDM capture target must be a canonical enrolment UUID",
		"capture-missing-window":    "MDM capture target requires an active bounded window",
		"capture-expired-window":    "MDM capture target requires an active bounded window",
		"capture-timestamp":         "BREWMDM_MDM_CAPTURE_UNTIL must be RFC3339",
		"capture-window-limit":      "BREWMDM_MDM_CAPTURE_UNTIL exceeds the 60-minute window",
		"capture-build-source":      "MDM capture requires a full build source SHA",
		"capture-directory-path":    "BREWMDM_MDM_CAPTURE_DIR must be an absolute existing private directory",
		"capture-private-directory": "BREWMDM_MDM_CAPTURE_DIR must be an absolute existing private directory",
	}
	counts := map[string]int64{}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			capture.BuildSourceSHA = strings.Repeat("a", 40)
			values := validConfiguration()
			if tc.capture {
				values["BREWMDM_PUBLIC_ORIGIN"] = "https://localhost"
				for key, value := range map[string]string{ //nolint:gosec // Fixed non-production references only.
					"BREWMDM_MDM_ENABLED": "true", "BREWMDM_MDM_TOPIC": "com.apple.mgmt.test.instance", "BREWMDM_MDM_PUSH_SECRET_REFERENCE": "secret://mdm/push/current", "BREWMDM_MDM_PUSH_SECRET_VERSION": "version/1", "BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE": "secret://mdm/scep-ca/current", "BREWMDM_MDM_SCEP_CA_SECRET_VERSION": "version/1", "BREWMDM_MDM_ASSET_ORIGIN": "https://assets.example.test", "BREWMDM_MDM_CAPTURE_UNTIL": time.Now().Add(30 * time.Minute).UTC().Format(time.RFC3339), "BREWMDM_MDM_CAPTURE_DIR": t.TempDir(),
				} {
					values[key] = value
				}
			}
			if tc.key != "BuildSourceSHA" {
				values[tc.key] = tc.value
			}
			if tc.prepare != nil {
				tc.prepare(values)
			}
			load := config.Load
			if tc.capture {
				load = config.LoadAsLabBuild
			}
			_, err := load(mapLookup(values))
			if err == nil {
				t.Fatal("invalid delegated configuration accepted")
			}
			key, rule, ok := config.FailureDetails(errors.Join(errors.New("outer startup boundary"), err))
			if !ok || string(key) != tc.key || string(rule) != tc.cause {
				t.Fatalf("precise delegated failure key=%q rule=%q typed=%t", key, rule, ok)
			}
			if err.Error() != originalDiagnostics[tc.name] {
				t.Fatal("existing leaf diagnostic text changed")
			}
			// The parent retains the actual typed leaf and its original error object.
			var failure *capture.ConfigurationError
			if !errors.As(err, &failure) || !errors.Is(err, failure.Unwrap()) || failure.Error() != failure.Unwrap().Error() {
				t.Fatal("capture error chain changed")
			}
			// Compare the existing leaf diagnostic, not a newly invented replacement.
			_, leaf := capture.LoadSettings(mapLookup(values), time.Now())
			if leaf == nil || leaf.Error() != err.Error() {
				t.Fatal("parent mapping changed the existing leaf Error text")
			}
			beforeSpans, beforeLogs := len(traces.GetSpans()), len(logs.records)
			if !obs.RecordConfigurationRefusal(recorderContext, key, rule) {
				t.Fatal("real delegated cause rejected by recorder")
			}
			spans := traces.GetSpans()
			if len(spans) != beforeSpans+1 || len(logs.records) != beforeLogs+1 {
				t.Fatal("delegated refusal did not emit span and log")
			}
			var exported bytes.Buffer
			writeAttrs := func(attrs []attribute.KeyValue) {
				for _, attr := range attrs {
					exported.WriteString(string(attr.Key))
					exported.WriteString(attr.Value.String())
				}
			}
			span := spans[len(spans)-1]
			exported.WriteString(span.Name)
			exported.WriteString(span.Status.Description)
			writeAttrs(span.Resource.Attributes())
			for _, event := range span.Events {
				exported.WriteString(event.Name)
				writeAttrs(event.Attributes)
			}
			for _, link := range span.Links {
				writeAttrs(link.Attributes)
			}
			spanCause := ""
			for _, attr := range span.Attributes {
				exported.WriteString(attr.Value.String())
				if attr.Key == "error.type" {
					spanCause = attr.Value.AsString()
				}
			}
			fields := map[string]string{}
			record := logs.records[len(logs.records)-1]
			exported.WriteString(record.Body().String())
			exported.WriteString(record.SeverityText())
			writeAttrs(record.Resource().Attributes())
			record.WalkAttributes(func(attr attribute.KeyValue) bool {
				fields[string(attr.Key)] = attr.Value.AsString()
				exported.WriteString(attr.Value.String())
				return true
			})
			if spanCause != tc.cause || fields["error.type"] != tc.cause || fields["config.key"] != tc.key {
				t.Fatal("exported refusal lost precise leaf metadata")
			}
			counts[tc.cause]++
			var metrics metricdata.ResourceMetrics
			if err := reader.Collect(ctx, &metrics); err != nil {
				t.Fatal(err)
			}
			counted := false
			writeAttrs(metrics.Resource.Attributes())
			for _, scope := range metrics.ScopeMetrics {
				for _, metric := range scope.Metrics {
					if metric.Name == "brewmdm.refusals" {
						if sum, ok := metric.Data.(metricdata.Sum[int64]); ok {
							for _, point := range sum.DataPoints {
								if point.Attributes.Len() != 3 {
									t.Error("config key entered metric labels")
								}
								for _, attr := range point.Attributes.ToSlice() {
									exported.WriteString(attr.Value.String())
									if attr.Key == "cause" && attr.Value.AsString() == tc.cause && point.Value == counts[tc.cause] {
										counted = true
									}
								}
							}
						}
					}
				}
			}
			if !counted {
				t.Fatal("precise delegated refusal not counted")
			}
			obstest.AssertNoLeaks(t, exported.Bytes(), []byte(seed))
		})
	}
}
