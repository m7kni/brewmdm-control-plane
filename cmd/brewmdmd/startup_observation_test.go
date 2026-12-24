package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	logspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracespb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// Invoke the real daemon entry point in a fresh process: no parent provider can
// accidentally rescue a pre-provider log. main must retain exit status 1.
func TestStartupDaemonSubprocessChild(t *testing.T) {
	if os.Getenv("BREWMDM_STARTUP_TEST_CHILD") != "1" {
		return
	}
	os.Args = []string{"brewmdmd"}
	main()
	t.Fatal("invalid configuration continued startup")
}

func startupAttribute(attributes []*commonpb.KeyValue, key string) string {
	for _, attribute := range attributes {
		if attribute.Key == key {
			return attribute.Value.GetStringValue()
		}
	}
	return ""
}

func TestServingTelemetryEnvironmentKeepsProductionPosture(t *testing.T) {
	const labelKey = "BREWMDM_TELEMETRY_ENVIRONMENT"
	for _, tc := range []struct{ venue, label, want string }{
		{"preprod", "preprod", "preprod"},
		{"production", "production", "production"},
		{"production-default", "", "production"},
	} {
		t.Run(tc.venue, func(t *testing.T) {
			values := servingEnvironment("https://identity.example.test")
			values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "production"
			values["BREWMDM_LOG_LEVEL"] = "info"
			values["BREWMDM_TRACE_SAMPLE_RATIO"] = "1"
			// Let serving config validate the verified-TLS authority, but stop at
			// pool parsing, after telemetry starts and before any database dial.
			const authority = "postgres://fixture@localhost/fixture?sslmode=verify-full&pool_max_conns=not-a-number"
			values["BREWMDM_DATABASE_URL"] = authority
			if tc.label != "" {
				values[labelKey] = tc.label
			}
			process, _, err := loadServingConfiguration(environmentLookup(values))
			if err != nil {
				t.Fatal(err)
			}
			if process.Environment != config.EnvironmentProduction {
				t.Fatal("serving posture is not production")
			}
			values["BREWMDM_DATABASE_URL"] = "postgres://fixture@localhost/fixture?sslmode=disable"
			_, _, err = loadServingConfiguration(environmentLookup(values))
			if key, cause, ok := config.FailureDetails(err); !ok || key != "BREWMDM_DATABASE_URL" || cause != obs.CauseConfigDatabaseTLS {
				t.Fatal("production accepted an unverified database authority")
			}
			values["BREWMDM_DATABASE_URL"] = authority
			for key, value := range values {
				t.Setenv(key, value)
			}
			if tc.label == "" {
				t.Setenv(labelKey, "") // Restore the parent value at subtest cleanup.
				if err := os.Unsetenv(labelKey); err != nil {
					t.Fatal(err)
				}
			}
			const serviceName = "brewmdm-control-plane-production"
			t.Setenv("HOME", t.TempDir())
			t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "")
			t.Setenv("OTEL_SERVICE_NAME", serviceName)

			var mu sync.Mutex
			seen := map[string]bool{}
			commandTelemetryCollector(t, func(path string, raw []byte) {
				check := func(attrs []*commonpb.KeyValue) {
					if service := startupAttribute(attrs, "service.name"); service != serviceName {
						t.Errorf("%s did not carry the control-plane service name", path)
					}
					if label := startupAttribute(attrs, "deployment.environment.name"); label != tc.want {
						t.Errorf("%s deployment.environment.name = %q, want %q", path, label, tc.want)
					}
					mu.Lock()
					seen[path] = true
					mu.Unlock()
				}
				switch path {
				case "/v1/logs":
					var payload logspb.ExportLogsServiceRequest
					if err := proto.Unmarshal(raw, &payload); err != nil {
						t.Error(err)
						return
					}
					for _, res := range payload.ResourceLogs {
						check(res.GetResource().GetAttributes())
					}
				case "/v1/metrics":
					var payload metricspb.ExportMetricsServiceRequest
					if err := proto.Unmarshal(raw, &payload); err != nil {
						t.Error(err)
						return
					}
					for _, res := range payload.ResourceMetrics {
						check(res.GetResource().GetAttributes())
					}
				case "/v1/traces":
					var payload tracespb.ExportTraceServiceRequest
					if err := proto.Unmarshal(raw, &payload); err != nil {
						t.Error(err)
						return
					}
					for _, res := range payload.ResourceSpans {
						check(res.GetResource().GetAttributes())
					}
				}
			})
			if step, cause := startupClosedCause(runServer(t.Context())); step != obs.StepPool || cause != obs.CausePoolParse {
				t.Fatalf("expected startup to stop before opening the pool, got %q %q", step, cause)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, path := range []string{"/v1/logs", "/v1/metrics", "/v1/traces"} {
				if !seen[path] {
					t.Errorf("missing %s resource", path)
				}
			}
		})
	}
}

func TestStartupConfigurationDaemonExportsClosedCauses(t *testing.T) {
	const seed = "synthetic-private-startup-material-76bdfe"
	cases := []struct{ name, key, value, cause string }{
		{"database-scheme", "BREWMDM_DATABASE_URL", "https://user:" + seed + "@private.invalid/db", "config.database-scheme"},
		{"database-identity", "BREWMDM_DATABASE_URL", "postgres:///" + seed + "?sslmode=verify-full", "config.database-identity"},
		{"database-tls", "BREWMDM_DATABASE_URL", "postgres://user:" + seed + "@private.invalid/db?sslmode=disable", "config.database-verified-tls"},
		{"invalid-environment", "BREWMDM_DEPLOYMENT_ENVIRONMENT", seed, "config.choice"},
		{"invalid-release", "BREWMDM_RELEASE_VERSION", seed + "\n", "config.exact-value"},
	}
	seenIdentities := map[string]bool{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var exported []byte
			var logs, spans, metrics bool
			identities := map[string]bool{}
			collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var reader io.Reader = r.Body
				if r.Header.Get("Content-Encoding") == "gzip" {
					zipped, err := gzip.NewReader(r.Body)
					if err != nil {
						t.Error(err)
						return
					}
					defer func() { _ = zipped.Close() }()
					reader = zipped
				}
				data, err := io.ReadAll(io.LimitReader(reader, 8<<20))
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				defer mu.Unlock()
				checkResource := func(attrs []*commonpb.KeyValue) {
					if len(attrs) != 6 {
						t.Error("bootstrap resource escaped its six closed attributes")
					}
					schemaVersion := false
					for _, attr := range attrs {
						if attr.Key == "brewmdm.schema.version" && attr.Value.GetIntValue() == 1 {
							schemaVersion = true
						}
					}
					if !schemaVersion {
						t.Error("bootstrap schema version must be integer one")
					}
					if startupAttribute(attrs, "service.name") != "brewmdm-control-plane-bootstrap" || startupAttribute(attrs, "service.version") != "unknown" || startupAttribute(attrs, "deployment.environment.name") != "unknown" || startupAttribute(attrs, "runtime.name") != "go" {
						t.Error("incorrect diagnostic identity")
					}
					id := startupAttribute(attrs, "service.instance.id")
					parsed, err := uuid.Parse(id)
					if err != nil || parsed.Version() != 4 {
						t.Error("missing private runtime UUID")
					}
					identities[id] = true
				}
				var message proto.Message
				switch r.URL.Path {
				case "/v1/logs":
					request := &logspb.ExportLogsServiceRequest{}
					message = request
					if err := proto.Unmarshal(data, request); err != nil {
						t.Error(err)
						return
					}
					for _, resource := range request.ResourceLogs {
						checkResource(resource.Resource.Attributes)
						for _, scope := range resource.ScopeLogs {
							for _, record := range scope.LogRecords {
								if startupAttribute(record.Attributes, "error.type") == tc.cause && startupAttribute(record.Attributes, "config.key") == tc.key {
									logs = true
									if record.TraceId == nil || record.SpanId == nil {
										t.Error("configuration log lacks step correlation")
									}
								}
							}
						}
					}
				case "/v1/traces":
					request := &tracespb.ExportTraceServiceRequest{}
					message = request
					if err := proto.Unmarshal(data, request); err != nil {
						t.Error(err)
						return
					}
					for _, resource := range request.ResourceSpans {
						checkResource(resource.Resource.Attributes)
						for _, scope := range resource.ScopeSpans {
							for _, span := range scope.Spans {
								if startupAttribute(span.Attributes, "error.type") == tc.cause && span.Status.Code == tracepb.Status_STATUS_CODE_ERROR {
									spans = true
								}
							}
						}
					}
				case "/v1/metrics":
					request := &metricspb.ExportMetricsServiceRequest{}
					message = request
					if err := proto.Unmarshal(data, request); err != nil {
						t.Error(err)
						return
					}
					for _, resource := range request.ResourceMetrics {
						checkResource(resource.Resource.Attributes)
						for _, scope := range resource.ScopeMetrics {
							for _, metric := range scope.Metrics {
								if metric.Name == "brewmdm.refusals" {
									for _, point := range metric.GetSum().DataPoints {
										if startupAttribute(point.Attributes, "cause") == tc.cause && point.GetAsInt() > 0 {
											metrics = true
										}
										if len(point.Attributes) != 3 {
											t.Error("refusal metric gained identity/key labels")
										}
									}
								}
							}
						}
					}
				default:
					t.Error("unexpected collector path")
					return
				}
				serialized, err := protojson.Marshal(message)
				if err != nil {
					t.Error(err)
					return
				}
				exported = append(exported, serialized...)
				w.Header().Set("Content-Type", "application/x-protobuf")
			}))
			defer collector.Close()
			// Start with the current serving inputs so the one intentionally bad
			// key reaches its own validation, not the retired-input check.
			values := servingEnvironment("https://identity.example.test")
			values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "production"
			values[tc.key] = tc.value
			values["OTEL_EXPORTER_OTLP_ENDPOINT"] = collector.URL
			values["OTEL_RESOURCE_ATTRIBUTES"] = "private.key=" + seed
			values["OTEL_SERVICE_NAME"] = seed
			values["BREWMDM_STARTUP_TEST_CHILD"] = "1"
			environment := []string{}
			for _, value := range os.Environ() {
				if !strings.HasPrefix(value, "BREWMDM_") && !strings.HasPrefix(value, "OTEL_") {
					environment = append(environment, value)
				}
			}
			for key, value := range values {
				environment = append(environment, key+"="+value)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			child := exec.CommandContext(ctx, executable, "-test.run=^TestStartupDaemonSubprocessChild$") // #nosec G204 -- current test executable only, fixed child selector.
			child.Env = environment
			var stdout, stderr bytes.Buffer
			child.Stdout = &stdout
			child.Stderr = &stderr
			err = child.Run()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Fatalf("daemon exit: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			obstest.AssertNoLeaks(t, append(append(exported, stdout.Bytes()...), stderr.Bytes()...), []byte(seed), []byte(tc.value))
			if stdout.Len() != 0 || stderr.Len() != 0 {
				t.Error("invalid daemon configuration wrote a fallback transport")
			}
			if !logs || !spans || !metrics || len(identities) != 1 {
				t.Fatalf("configuration delivery logs=%t spans=%t metrics=%t identities=%d", logs, spans, metrics, len(identities))
			}
			for id := range identities {
				if seenIdentities[id] {
					t.Error("runtime identity reused across daemon processes")
				}
				seenIdentities[id] = true
			}
		})
	}
}
