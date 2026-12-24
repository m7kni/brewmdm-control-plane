package obs

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	metricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

func telemetryAttributes(attributes []*commonpb.KeyValue) map[string]*commonpb.AnyValue {
	values := make(map[string]*commonpb.AnyValue, len(attributes))
	for _, a := range attributes {
		values[a.Key] = a.Value
	}
	return values
}

func assertTelemetryResource(t *testing.T, resource *resourcepb.Resource, service string) string {
	t.Helper()
	values := telemetryAttributes(resource.GetAttributes())
	for key, want := range map[string]string{
		"service.name": service, "service.version": "test-version",
		"deployment.environment.name": "test", "runtime.name": "go",
	} {
		if value, ok := values[key].GetValue().(*commonpb.AnyValue_StringValue); !ok || value.StringValue != want {
			t.Fatalf("resource %s missing, wrong type or wrong value", key)
		}
	}
	if value, ok := values["brewmdm.schema.version"].GetValue().(*commonpb.AnyValue_IntValue); !ok || value.IntValue != 1 {
		t.Fatal("resource schema version must be integer 1")
	}
	id := values["service.instance.id"].GetStringValue()
	parsed, err := uuid.Parse(id)
	if err != nil || parsed.Version() != 4 || parsed.Variant() != uuid.RFC4122 || id != parsed.String() {
		t.Fatal("resource instance must be a canonical random UUIDv4")
	}
	if len(values) != 6 {
		t.Fatal("unexpected resource attributes")
	}
	return id
}

func TestTelemetryRejectsUnsafeResourceConfigurationBeforeExporters(t *testing.T) {
	for _, candidate := range []struct {
		name, attributes, service string
		config                    Resource
	}{
		{name: "unknown secret key", attributes: "token=synthetic-sensitive"},
		{name: "host identity", attributes: "host.name=synthetic-host"},
		{name: "instance override", attributes: "service.instance.id=5fa1e617-2fbe-42e4-a510-e82e2fc9e583"},
		{name: "malformed pair", attributes: "synthetic-sensitive"},
		{name: "bad escape", attributes: "service.name=%synthetic-sensitive"},
		{name: "duplicate", attributes: "service.name=brewmdm-control-plane,service.name=brewmdm-control-plane"},
		{name: "arbitrary service", service: "synthetic-sensitive"},
		{name: "wrong environment alias", service: "brewmdm-control-plane-production"},
		{name: "invalid shadowed service", attributes: "service.name=synthetic-sensitive", service: "brewmdm-control-plane-test"},
		{name: "version conflict", attributes: "service.version=synthetic-sensitive"},
		{name: "environment conflict", attributes: "deployment.environment.name=production"},
		{name: "assertion matches posture but not label", attributes: "deployment.environment.name=production", config: Resource{ReleaseVersion: "test-version", DeploymentEnvironment: EnvironmentProduction, TelemetryEnvironment: EnvironmentPreprod, RuntimeName: RuntimeGo}},
		{name: "runtime conflict", attributes: "runtime.name=synthetic-sensitive"},
		{name: "schema type", attributes: "brewmdm.schema.version=1.0"},
		{name: "empty supported value", attributes: "service.version="},
		{name: "invalid app environment", config: Resource{ReleaseVersion: "test-version", DeploymentEnvironment: "invalid", RuntimeName: RuntimeGo}},
		{name: "invalid app runtime", config: Resource{ReleaseVersion: "test-version", DeploymentEnvironment: EnvironmentTest, RuntimeName: "invalid"}},
		{name: "unknown service discriminator", config: Resource{Service: Service(255), ReleaseVersion: "test-version", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo}},
		{name: "assets name on control plane", service: "brewmdm-mdm-assets-test"},
		{name: "control plane name on assets", service: "brewmdm-control-plane-test", config: Resource{Service: ServiceMDMAssets, ReleaseVersion: "test-version", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo}},
		{name: "assets wrong environment alias", service: "brewmdm-mdm-assets-production", config: Resource{Service: ServiceMDMAssets, ReleaseVersion: "test-version", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo}},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			t.Setenv("OTEL_RESOURCE_ATTRIBUTES", candidate.attributes)
			t.Setenv("OTEL_SERVICE_NAME", candidate.service)
			// A deliberately malformed exporter setting distinguishes resource
			// validation before constructors from a later exporter refusal.
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://[invalid")
			config := candidate.config
			if config.ReleaseVersion == "" {
				config = Resource{ReleaseVersion: "test-version", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo}
			}
			var diagnostics bytes.Buffer
			telemetry, err := newTelemetry(config, slog.New(slog.NewTextHandler(&diagnostics, nil)))
			if err == nil {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				_ = telemetry.Shutdown(ctx)
				t.Fatal("unsafe resource configuration was accepted")
			}
			if err.Error() != "invalid observability resource configuration" || errors.Unwrap(err) != nil {
				t.Fatal("resource refusal must have a fixed message and no input-bearing cause")
			}
			if strings.Contains(diagnostics.String(), "synthetic-sensitive") {
				t.Fatal("resource input escaped into diagnostics")
			}
		})
	}
}

func TestTelemetryInstanceIdentityAndResourceNameFallbacks(t *testing.T) {
	var mu sync.Mutex
	var captured []*resourcepb.Resource
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/metrics" {
			return
		}
		reader, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(reader)
		if closeErr := reader.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var request metricspb.ExportMetricsServiceRequest
		if err := proto.Unmarshal(body, &request); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, resource := range request.ResourceMetrics {
			captured = append(captured, resource.Resource)
		}
	}))
	defer server.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", server.URL)
	t.Setenv("OTEL_SERVICE_NAME", "")
	var priorID string
	for _, candidate := range []struct {
		attributes, service string
		identity            Service
	}{
		{"", "brewmdm-control-plane", ServiceControlPlane},
		{"service.name=brewmdm-control-plane-test", "brewmdm-control-plane-test", ServiceControlPlane},
		{"", "brewmdm-mdm-assets", ServiceMDMAssets},
		{"service.name=brewmdm-mdm-assets-test", "brewmdm-mdm-assets-test", ServiceMDMAssets},
	} {
		t.Setenv("OTEL_RESOURCE_ATTRIBUTES", candidate.attributes)
		telemetry, err := newTelemetry(Resource{Service: candidate.identity, ReleaseVersion: "test-version", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = telemetry.Shutdown(ctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		if len(captured) == 0 {
			mu.Unlock()
			t.Fatal("runtime metrics did not export on shutdown")
		}
		resources := captured
		captured = nil
		mu.Unlock()
		var currentID string
		for _, resource := range resources {
			id := assertTelemetryResource(t, resource, candidate.service)
			if currentID != "" && currentID != id {
				t.Fatal("one runtime emitted multiple instance identities")
			}
			currentID = id
		}
		if currentID == priorID {
			t.Fatal("separate runtimes reused an instance identity")
		}
		priorID = currentID
	}
}
