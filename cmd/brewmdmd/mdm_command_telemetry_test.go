package main

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	logspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracespb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

// The collector is a process-edge fixture; the command uses real SDK exporters.
//
// The failing collector is a separate server, not a mode of the counting one.
// Trace draining has its own export context. Keep refused batches on a
// separate endpoint even after the command returns, so a late attempt can
// never land in a later command's count.
func commandTelemetryCollector(t *testing.T, captures ...func(string, []byte)) (func() (int, uint64), func(bool), func() int) {
	t.Helper()
	var mu sync.Mutex
	spans := 0
	expectedLogs := 0
	var observations uint64
	refused := make(map[[sha256.Size]byte]bool)
	collector := func(refuse bool) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var reader io.Reader = r.Body
			if r.Header.Get("Content-Encoding") == "gzip" {
				compressed, err := gzip.NewReader(r.Body)
				if err != nil {
					t.Error("invalid collector compression")
					w.WriteHeader(400)
					return
				}
				defer func() {
					if err := compressed.Close(); err != nil {
						t.Error(err)
					}
				}()
				reader = compressed
			}
			raw, err := io.ReadAll(io.LimitReader(reader, 4<<20))
			if err != nil {
				t.Error("collector read failed")
				return
			}
			for _, secret := range []string{"private-", "constructed-private-", "constructed-current-cursor", "consumer_key", "consumer_secret", "access_token", "access_secret", "constructed-token.json"} {
				if strings.Contains(string(raw), secret) {
					t.Error("private command data exported")
				}
			}
			for _, capture := range captures {
				capture(r.URL.Path, raw)
			}
			mu.Lock()
			defer mu.Unlock()
			if refuse && r.URL.Path != "/v1/logs" {
				// A second attempt at the same batch could be mid-upload
				// when the shutdown context cancels the HTTP request.
				batch := sha256.Sum256(raw)
				if refused[batch] {
					t.Error("refusing collector received a repeated batch during shutdown")
				}
				refused[batch] = true
				// Keep a real retryable refusal, but put its next attempt
				// beyond the 10 s export budget. The SDK cancels in backoff
				// with no partial HTTP body for the collector to inspect.
				w.Header().Set("Retry-After", "30")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			switch r.URL.Path {
			case "/v1/logs":
				var request logspb.ExportLogsServiceRequest
				if proto.Unmarshal(raw, &request) != nil {
					t.Error("invalid log export")
					return
				}
				for _, resource := range request.ResourceLogs {
					for _, scope := range resource.ScopeLogs {
						for _, record := range scope.LogRecords {
							if record.Body.GetStringValue() == "OTLP trace startup export unavailable" {
								closedCause, closedSubsystem := false, false
								for _, attr := range record.Attributes {
									if attr.Key == "error.type" && attr.Value.GetStringValue() == "unavailable" {
										closedCause = true
									}
									if attr.Key == "error.subsystem" && attr.Value.GetStringValue() == "otlp-traces" {
										closedSubsystem = true
									}
								}
								if !closedCause || !closedSubsystem {
									t.Error("startup diagnostic missing closed fields")
								}
								expectedLogs++
							}
						}
					}
				}
			case "/v1/traces":
				var request tracespb.ExportTraceServiceRequest
				if proto.Unmarshal(raw, &request) != nil {
					t.Error("invalid trace export")
					return
				}
				for _, resource := range request.ResourceSpans {
					for _, scope := range resource.ScopeSpans {
						if scope.Scope.GetName() != "brewmdm/outbound" {
							continue
						}
						for _, span := range scope.Spans {
							if span.Kind != tracepb.Span_SPAN_KIND_CLIENT {
								t.Error("command outbound span not client")
							}
							spans++
						}
					}
				}
			case "/v1/metrics":
				var request metricspb.ExportMetricsServiceRequest
				if proto.Unmarshal(raw, &request) != nil {
					t.Error("invalid metric export")
					return
				}
				for _, resource := range request.ResourceMetrics {
					for _, scope := range resource.ScopeMetrics {
						for _, metric := range scope.Metrics {
							if metric.Name == "http.client.request.duration" {
								for _, point := range metric.GetHistogram().GetDataPoints() {
									observations += point.Count
								}
							}
						}
					}
				}
			}
		})
	}
	server := httptest.NewServer(collector(false))
	t.Cleanup(server.Close)
	refusing := httptest.NewServer(collector(true))
	t.Cleanup(refusing.Close)
	target := func(url string) {
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", url)
		for _, signal := range []string{"TRACES", "METRICS", "LOGS"} {
			t.Setenv("OTEL_EXPORTER_OTLP_"+signal+"_ENDPOINT", url+"/v1/"+strings.ToLower(signal))
		}
	}
	target(server.URL)
	// OTEL_EXPORTER_OTLP_TIMEOUT bounds each HTTP export attempt, and the SDK
	// retries an attempt that times out. A bound below the collector's latency
	// under gate load re-sends spans the collector has already counted. Use the
	// SDK default; the command's 10 s shutdown context still bounds every export.
	t.Setenv("OTEL_EXPORTER_OTLP_TIMEOUT", "10000")
	fail := func(value bool) {
		if value {
			target(refusing.URL)
		} else {
			target(server.URL)
		}
	}
	return func() (int, uint64) { mu.Lock(); defer mu.Unlock(); return spans, observations }, fail, func() int { mu.Lock(); defer mu.Unlock(); return expectedLogs }
}

func TestADECommandTelemetryInitializationFailureIsClosed(t *testing.T) {
	_, finish, err := startADECommandTelemetry(context.Background(), config.Config{})
	if err == nil || err.Error() != "ADE operator telemetry unavailable" || finish != nil {
		t.Fatal("telemetry construction failure not closed")
	}
}
