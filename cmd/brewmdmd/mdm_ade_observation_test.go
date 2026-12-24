package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	logspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracespb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

type adeSignalCapture struct {
	t            *testing.T
	mu           sync.Mutex
	spans        []*tracepb.Span
	cursorLogs   int
	cursorCounts int64
	deniedLogs   int
	deniedCounts int64
}

func TestADEOperatorConfigurationFailureIsClosed(t *testing.T) {
	t.Setenv("BREWMDM_DATABASE_URL", "")
	args := []string{"mdm-ade", "sync-devices"}
	var output, logged bytes.Buffer
	err := run(t.Context(), args, &output)
	if !errors.Is(err, errADEConfiguration) || output.Len() != 0 || !logADEOperatorFailure(&logged, args, err) {
		t.Fatal("configuration failure did not take closed operator boundary")
	}
	var event map[string]any
	if json.Unmarshal(logged.Bytes(), &event) != nil || event["msg"] != "brewmdmd operator-command failed" || event["error.type"] != "configuration-unavailable" || event["error.subsystem"] != "ade" {
		t.Fatal("configuration failure misclassified as daemon startup")
	}
	logged.Reset()
	seed := []byte("private-unclassified-command-error-123")
	logADEOperatorFailure(&logged, args, errors.New(string(seed)))
	obstest.AssertNoLeaks(t, logged.Bytes(), seed)
	if logADEOperatorFailure(&logged, nil, err) || logADEOperatorFailure(&logged, []string{"other"}, err) {
		t.Fatal("ADE boundary captured another command")
	}
}

// Self-exec reaches the actual main/exit/stderr boundary, not a test-side
// reimplementation of main's final-error selection. The child fails config
// before opening dependencies; the environment gate exists only in this test.
func TestADEOperatorMainProcess(t *testing.T) {
	if os.Getenv("BREWMDM_TEST_ADE_MAIN_PROCESS") == "1" {
		os.Args = []string{"brewmdmd", "mdm-ade", "sync-devices"}
		main()
		t.Fatal("main returned instead of exiting on operator failure")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// #nosec G204 -- trusted current test executable, fixed test-only argv; no shell or user input.
	command := exec.CommandContext(ctx, executable, "-test.run=^TestADEOperatorMainProcess$", "-test.timeout=10s")
	command.Env = append(os.Environ(),
		"BREWMDM_TEST_ADE_MAIN_PROCESS=1",
		"BREWMDM_DATABASE_URL=",
		"BREWMDM_DEPLOYMENT_ENVIRONMENT=development",
	)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err = command.Run()
	var exited *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exited) || exited.ExitCode() != 1 {
		t.Fatal("actual main did not exit with bounded operator-failure status 1")
	}
	if stdout.Len() != 0 {
		t.Fatal("failed operator process emitted success output")
	}
	var event map[string]any
	decoder := json.NewDecoder(&stderr)
	if decoder.Decode(&event) != nil || event["msg"] != "brewmdmd operator-command failed" || event["error.type"] != "configuration-unavailable" || event["error.subsystem"] != "ade" {
		t.Fatal("actual main did not select the closed ADE stderr diagnostic")
	}
	if _, disclosed := event["error.cause"]; disclosed {
		t.Fatal("actual main disclosed the raw error through the development startup logger")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		t.Fatal("actual main emitted additional non-closed diagnostics")
	}
}

func newADESignalCapture(t *testing.T) *adeSignalCapture { return &adeSignalCapture{t: t} }
func adeAttr(attrs []*commonpb.KeyValue, key string) *commonpb.AnyValue {
	for _, attr := range attrs {
		if attr.Key == key {
			return attr.Value
		}
	}
	return nil
}
func (c *adeSignalCapture) capture(path string, raw []byte) {
	// This is the actual serialized SDK export, not opaque SDK struct JSON.
	obstest.AssertNoLeaks(c.t, raw, []byte("constructed-current-cursor"), []byte("constructed-private-session"), []byte("constructed-private-consumer"), []byte("constructed-private-secret"), []byte("constructed-private-access"), []byte("constructed-private-access-secret"), []byte("PRIVATE-ADE-SERIAL-123"), []byte("private-device-model-321"), []byte("private-upstream-body-123"))
	c.mu.Lock()
	defer c.mu.Unlock()
	switch path {
	case "/v1/traces":
		var r tracespb.ExportTraceServiceRequest
		if proto.Unmarshal(raw, &r) != nil {
			c.t.Error("invalid SDK spans")
			return
		}
		for _, resource := range r.ResourceSpans {
			for _, scope := range resource.ScopeSpans {
				c.spans = append(c.spans, scope.Spans...)
			}
		}
	case "/v1/logs":
		var r logspb.ExportLogsServiceRequest
		if proto.Unmarshal(raw, &r) != nil {
			c.t.Error("invalid SDK logs")
			return
		}
		for _, resource := range r.ResourceLogs {
			for _, scope := range resource.ScopeLogs {
				for _, record := range scope.LogRecords {
					if record.Body.GetStringValue() == "brewmdm.ade.refusal" && adeAttr(record.Attributes, "error.type").GetStringValue() == "ACCESS_DENIED" {
						if adeAttr(record.Attributes, "brewmdm.step").GetStringValue() != "sync-devices" || adeAttr(record.Attributes, "http.response.status_code").GetIntValue() != 403 || len(record.TraceId) == 0 || len(record.SpanId) == 0 {
							c.t.Error("denied log lost bounded operation/status/correlation")
						}
						c.deniedLogs++
					}
					if record.Body.GetStringValue() == "brewmdm.ade.refusal" && adeAttr(record.Attributes, "error.type").GetStringValue() == "INVALID_CURSOR" {
						if adeAttr(record.Attributes, "brewmdm.step").GetStringValue() != "sync-devices" || adeAttr(record.Attributes, "http.response.status_code").GetIntValue() != 400 || len(record.TraceId) == 0 || len(record.SpanId) == 0 {
							c.t.Error("ADE refusal log lost bounded operation/status/correlation")
						}
						c.cursorLogs++
					}
				}
			}
		}
	case "/v1/metrics":
		var r metricspb.ExportMetricsServiceRequest
		if proto.Unmarshal(raw, &r) != nil {
			c.t.Error("invalid SDK metrics")
			return
		}
		for _, resource := range r.ResourceMetrics {
			for _, scope := range resource.ScopeMetrics {
				for _, m := range scope.Metrics {
					if m.Name != "brewmdm.ade.failures" {
						continue
					}
					for _, p := range m.GetSum().GetDataPoints() {
						if adeAttr(p.Attributes, "cause").GetStringValue() == "ACCESS_DENIED" && adeAttr(p.Attributes, "step").GetStringValue() == "sync-devices" && adeAttr(p.Attributes, "http.response.status_code").GetIntValue() == 403 {
							c.deniedCounts += p.GetAsInt()
						}
						if adeAttr(p.Attributes, "cause").GetStringValue() == "INVALID_CURSOR" && adeAttr(p.Attributes, "step").GetStringValue() == "sync-devices" && adeAttr(p.Attributes, "http.response.status_code").GetIntValue() == 400 {
							c.cursorCounts += p.GetAsInt()
						}
						for _, attr := range p.Attributes {
							if attr.Key != "cause" && attr.Key != "step" && attr.Key != "http.response.status_code" {
								c.t.Error("unbounded ADE counter dimension")
							}
						}
					}
				}
			}
		}
	}
}
func (c *adeSignalCapture) assertDenied(t *testing.T) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deniedLogs != 1 || c.deniedCounts != 1 {
		t.Fatal("denied provider error did not export exactly once on log/counter")
	}
	found := false
	for _, span := range c.spans {
		if span.Name != "brewmdm.step.ade.sync-devices" || adeAttr(span.Attributes, "error.type").GetStringValue() != "ACCESS_DENIED" {
			continue
		}
		if span.Status.GetCode() != tracepb.Status_STATUS_CODE_ERROR || adeAttr(span.Attributes, "http.response.status_code").GetIntValue() != 403 {
			t.Error("denied span lost closed cause/status")
		}
		found = true
	}
	if !found {
		t.Fatal("denied sync missing real error span")
	}
}
func (c *adeSignalCapture) assertCursorRefusalAndSync(t *testing.T) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cursorLogs != 1 || c.cursorCounts != 1 {
		t.Fatalf("ADE refusal must export exactly one log and counter: logs=%d counts=%d", c.cursorLogs, c.cursorCounts)
	}
	databaseChildren := 0
	for _, span := range c.spans {
		if span.Kind != tracepb.Span_SPAN_KIND_CLIENT || adeAttr(span.Attributes, "db.system.name").GetStringValue() != "postgresql" {
			continue
		}
		for _, parent := range c.spans {
			if (parent.Name == "brewmdm.step.ade.sync" || parent.Name == "brewmdm.step.ade.fetch-devices" || parent.Name == "brewmdm.step.ade.sync-devices") && bytes.Equal(parent.SpanId, span.ParentSpanId) && bytes.Equal(parent.TraceId, span.TraceId) {
				if adeAttr(span.Attributes, "db.pool.role").GetStringValue() != "application" {
					t.Error("ADE query lost application role")
				}
				if span.Name != adeAttr(span.Attributes, "db.query.summary").GetStringValue() {
					t.Error("ADE query name differs from closed summary")
				}
				switch adeAttr(span.Attributes, "db.operation.name").GetStringValue() {
				case "SELECT", "INSERT", "UPDATE", "DELETE", "unknown":
				default:
					t.Error("ADE query operation not closed")
				}
				for _, attr := range span.Attributes {
					switch attr.Key {
					case "db.system.name", "db.pool.role", "db.query.summary", "db.operation.name", "error.type":
					default:
						t.Error("ADE query exported nonclosed attribute")
					}
				}
				if span.Name != "unknown" {
					databaseChildren++
				}
			}
		}
	}
	if databaseChildren == 0 {
		t.Fatal("ADE run/page missing real named DB CLIENT child spans")
	}
	runs, pages, refusals := 0, 0, 0
	for _, span := range c.spans {
		if span.Name == "brewmdm.step.ade.sync" {
			runs++
			continue
		}
		if span.Name != "brewmdm.step.ade.fetch-devices" && span.Name != "brewmdm.step.ade.sync-devices" {
			continue
		}
		pages++
		parent := false
		for _, run := range c.spans {
			if run.Name == "brewmdm.step.ade.sync" && bytes.Equal(run.SpanId, span.ParentSpanId) && bytes.Equal(run.TraceId, span.TraceId) {
				parent = true
			}
		}
		if !parent {
			t.Error("ADE page is not a child of its real sync run")
		}
		if adeAttr(span.Attributes, "error.type").GetStringValue() == "INVALID_CURSOR" {
			refusals++
			if span.Status.GetCode() != tracepb.Status_STATUS_CODE_ERROR || adeAttr(span.Attributes, "http.response.status_code").GetIntValue() != 400 {
				t.Error("ADE refusal span lost status/code")
			}
		}
	}
	if runs != 3 || pages != 4 || refusals != 1 {
		t.Fatalf("actual sync/page/refusal span coverage missing: runs=%d pages=%d refusals=%d", runs, pages, refusals)
	}
}
