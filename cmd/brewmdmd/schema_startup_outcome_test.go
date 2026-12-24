package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/internal/schema"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type schemaUntrustedTextError struct{}

func (schemaUntrustedTextError) Error() string {
	panic("schema classification must not read arbitrary error text")
}

func TestSchemaStartupOutcomesAreClosedAndPrivate(t *testing.T) {
	const seed = "synthetic-private-schema-error-material-697c3"
	ctx := context.Background()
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
	t.Cleanup(func() {
		_ = tp.Shutdown(ctx)
		_ = mp.Shutdown(ctx)
		_ = lp.Shutdown(ctx)
		otel.SetTracerProvider(oldTrace)
		otel.SetMeterProvider(oldMeter)
		otel.SetLoggerProvider(oldLog)
	})
	postgres := func(code string) error {
		return &pgconn.PgError{Code: code, Message: seed, Detail: seed, Where: seed, InternalQuery: seed, SchemaName: seed, TableName: seed}
	}
	cases := []struct {
		name           string
		inner          error
		cause, outcome string
	}{
		{"lock-unavailable", postgres("55P03"), "schema.lock-unavailable", "55P03"},
		{"query-cancelled", postgres("57014"), "schema.query-cancelled", "57014"},
		{"deadline", fmt.Errorf("%s: %w", seed, context.DeadlineExceeded), "schema.deadline", "context deadline exceeded"},
		{"incompatible", fmt.Errorf("%s: %w", seed, schema.ErrSchemaMismatch), "schema.incompatible", "the database schema or migration history does not match this release. Use a compatible image and keep the database intact"},
		{"advanced", fmt.Errorf("%s: %w", seed, schema.ErrSchemaAdvanced), "schema.advanced", "another server advanced the schema while this server waited. Restart this image to plan from the committed migration"},
		{"disk-full", postgres("53100"), "schema.disk-full", "PostgreSQL ran out of disk space. Free space and restart the server"},
		{"unknown-sqlstate", postgres("23505"), "schema.apply-unavailable", ""},
		{"malicious-sqlstate", postgres("55P03" + seed), "schema.apply-unavailable", ""},
		{"forged-error-text", errors.New(seed + "55P03 57014 53100 context deadline exceeded " + schema.ErrSchemaMismatch.Error()), "schema.apply-unavailable", ""},
		{"unreadable-error-text", schemaUntrustedTextError{}, "schema.apply-unavailable", ""},
	}
	actions := map[string]string{
		"schema.lock-unavailable":  "Check for another upgrade or a long transaction holding a lock. Once it finishes, restart the same image.",
		"schema.query-cancelled":   "Check the PostgreSQL log for the cancellation reason and review the statement timeout before restarting the same image.",
		"schema.deadline":          "Check the last committed schema digest and the whole migration time budget before restarting the same image.",
		"schema.apply-unavailable": "Check database connectivity, the PostgreSQL log and the migration prerequisites for this image. Keep the database intact.",
	}
	counts := map[string]int64{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := schemaStartupFailure(tc.inner)
			if !errors.Is(err, tc.inner) {
				t.Fatal("schema error identity discarded")
			}
			if err.Error() != "schema application unavailable" {
				t.Fatal("schema boundary diagnostic changed")
			}
			var exported bytes.Buffer
			for _, environment := range []config.Environment{config.EnvironmentProduction, config.EnvironmentTest} {
				var output bytes.Buffer
				newStartupFailureLogger(environment)(&output, err)
				var event map[string]any
				if err := json.Unmarshal(output.Bytes(), &event); err != nil {
					t.Fatal(err)
				}
				if event["error.cause"] != tc.cause {
					t.Fatal("CLI lost the typed closed schema cause")
				}
				if tc.outcome == "" {
					if _, present := event["error.outcome"]; present {
						t.Fatal("unknown schema error acquired a budget outcome")
					}
				} else if event["error.outcome"] != tc.outcome {
					t.Fatal("CLI lost the fixed budget outcome token")
				}
				if want, ok := actions[tc.cause]; ok && event["error.action"] != want {
					t.Errorf("%s needs an operator action, got %v", tc.cause, event["error.action"])
				}
				exported.Write(output.Bytes())
			}
			beforeSpans, beforeLogs := len(traces.GetSpans()), len(logs.records)
			recordStartupFailure(obs.WithLogger(ctx, obs.NewLogger(slog.LevelInfo)), err)
			spans := traces.GetSpans()
			if len(spans) != beforeSpans+1 || len(logs.records) != beforeLogs+1 {
				t.Fatal("schema refusal span/log missing")
			}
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
			writeAttrs(span.Attributes)
			spanCause := ""
			for _, attr := range span.Attributes {
				if attr.Key == "error.type" {
					spanCause = attr.Value.AsString()
				}
			}
			record := logs.records[len(logs.records)-1]
			exported.WriteString(record.Body().String())
			writeAttrs(record.Resource().Attributes())
			logCause, logAction := "", ""
			record.WalkAttributes(func(attr attribute.KeyValue) bool {
				writeAttrs([]attribute.KeyValue{attr})
				if attr.Key == "error.type" {
					logCause = attr.Value.AsString()
				}
				if attr.Key == "error.action" {
					logAction = attr.Value.AsString()
				}
				return true
			})
			if spanCause != tc.cause || logCause != tc.cause {
				t.Fatal("runtime schema rule differs from typed outcome")
			}
			want, ok := actions[tc.cause]
			if !ok {
				want = tc.outcome
			}
			if logAction != want {
				t.Errorf("%s needs a daemon log action, got %q", tc.cause, logAction)
			}
			counts[tc.cause]++
			var metrics metricdata.ResourceMetrics
			if err := reader.Collect(ctx, &metrics); err != nil {
				t.Fatal(err)
			}
			writeAttrs(metrics.Resource.Attributes())
			counted := false
			for _, scope := range metrics.ScopeMetrics {
				for _, metric := range scope.Metrics {
					if metric.Name == "brewmdm.refusals" {
						if sum, ok := metric.Data.(metricdata.Sum[int64]); ok {
							for _, point := range sum.DataPoints {
								if point.Attributes.Len() != 3 {
									t.Error("schema detail entered metric labels")
								}
								writeAttrs(point.Attributes.ToSlice())
								for _, attr := range point.Attributes.ToSlice() {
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
				t.Fatal("typed schema refusal not counted")
			}
			obstest.AssertNoLeaks(t, exported.Bytes(), []byte(seed))
		})
	}
}

// An operator whose upgrade stops on migration 293 needs the event names. They
// reach the local log and nothing else from the database error does.
func TestStartupLogNamesAuditEventTypesThatStopAnUpgrade(t *testing.T) {
	const seed = "synthetic private schema error material"
	for name, tc := range map[string]struct {
		inner pgconn.PgError
		want  []any
	}{
		"unlisted names":   {pgconn.PgError{Code: "23503", ConstraintName: "audit_events_event_type_fkey", Detail: "example.thing.changed, example.thing.retired"}, []any{"example.thing.changed", "example.thing.retired"}},
		"malformed name":   {pgconn.PgError{Code: "23503", ConstraintName: "audit_events_event_type_fkey", Detail: "example.thing.changed, " + seed}, []any{"example.thing.changed", "(malformed name)"}},
		"other constraint": {pgconn.PgError{Code: "23503", ConstraintName: "example_fkey", Detail: "example.thing.changed"}, nil},
		"other failure":    {pgconn.PgError{Code: "23514", ConstraintName: "audit_events_event_type_fkey", Detail: "example.thing.changed"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			tc.inner.Message, tc.inner.Hint = seed, seed
			for _, environment := range []config.Environment{config.EnvironmentProduction, config.EnvironmentTest} {
				var output bytes.Buffer
				newStartupFailureLogger(environment)(&output, schemaStartupFailure(fmt.Errorf("apply migration 293: %w", &tc.inner)))
				var event map[string]any
				if err := json.Unmarshal(output.Bytes(), &event); err != nil {
					t.Fatal(err)
				}
				if got, _ := event["error.audit_event_types"].([]any); !slices.Equal(got, tc.want) {
					t.Errorf("%s log names %v, want %v", environment, got, tc.want)
				}
				obstest.AssertNoLeaks(t, output.Bytes(), []byte(seed))
			}
		})
	}
}

// The administrator sees the closed startup log, never the raw database error.
func TestStartupLogExplainsRetiredEnrolmentRows(t *testing.T) {
	const private = "synthetic retained data"
	for _, tc := range []struct {
		code, constraint string
		explain          bool
	}{
		{"55000", "retired_signed_prepare_empty", true},
		{"55000", "other", false},
		{"23514", "retired_signed_prepare_empty", false},
	} {
		inner := &pgconn.PgError{Code: tc.code, ConstraintName: tc.constraint, Message: private, Detail: private, Hint: private}
		var output bytes.Buffer
		newStartupFailureLogger(config.EnvironmentProduction)(&output, schemaStartupFailure(fmt.Errorf("apply migration 317: %w", inner)))
		var event map[string]any
		if err := json.Unmarshal(output.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		outcome, _ := event["error.outcome"].(string)
		if tc.explain {
			for _, fragment := range []string{"migration 316", "brewmdm_schema_migrations", "back up", "review"} {
				if !strings.Contains(outcome, fragment) {
					t.Errorf("missing %q in upgrade instructions %q", fragment, outcome)
				}
			}
		} else if outcome != "" {
			t.Errorf("unrelated refusal gave instructions %q", outcome)
		}
		obstest.AssertNoLeaks(t, output.Bytes(), []byte(private))
	}
}
