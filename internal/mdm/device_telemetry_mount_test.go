package mdm_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/trace"
)

type deviceTelemetryReadiness struct{}

func (deviceTelemetryReadiness) Ready(context.Context) error { return nil }

func TestDeviceTelemetryProductionMount(t *testing.T) {
	discovery, err := mdm.NewDiscoveryHandler(mdm.DiscoveryConfig{EnrollmentURL: "https://mdm.example.test/enrol", AnchorCertsURL: "https://mdm.example.test/anchors"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		path, route, surface, cause string
		status                      int
	}{
		{"/mdm/v1/scep?operation=private-operation-secret", "/mdm/v1/scep", "mdm-scep", "scep-authority-unavailable", 503},
		{"/MDMServiceConfig?challenge=private-challenge-secret", "/MDMServiceConfig", "mdm-service-config", "service-config-path-not-found", 404},
	} {
		t.Run(f.surface, func(t *testing.T) {
			exports := obstest.NewCapture(t)
			logger := obs.NewLogger(slog.LevelInfo)
			gateway, err := obs.NewGateway(logger, obs.Resource{ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo})
			if err != nil {
				t.Fatal(err)
			}
			unused := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unrelated route reached") })
			router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: deviceTelemetryReadiness{}, Logger: logger, Observe: gateway, MDM: &httpapi.MDMRoutesConfig{CheckIn: unused, Connect: unused, Discovery: discovery, SCEP: enrol.SCEPAuthority{}}})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodGet, f.path, nil)
			request.Header.Set("Mdm-Signature", "private-signature-secret")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != f.status {
				t.Fatalf("mounted status=%d", response.Code)
			}
			child := exports.Refusal(t, f.surface, f.cause, f.status)
			servers := 0
			for _, span := range exports.Traces.GetSpans() {
				if span.SpanKind == trace.SpanKindServer {
					servers++
					attrs := attribute.NewSet(span.Attributes...)
					if got, _ := attrs.Value("http.route"); got.AsString() != f.route {
						t.Fatal("mounted route not recorded")
					}
					if child.Parent.SpanID() != span.SpanContext.SpanID() || !span.StartTime.Before(child.StartTime) || span.EndTime.Before(child.EndTime) {
						t.Fatal("mounted server does not enclose refusal child")
					}
				}
			}
			if servers != 1 {
				t.Fatalf("mounted server spans=%d", servers)
			}
			duration := false
			for _, scope := range exports.Metrics(t).ScopeMetrics {
				for _, metric := range scope.Metrics {
					if metric.Name == "http.server.request.duration" {
						for _, point := range metric.Data.(metricdata.Histogram[float64]).DataPoints {
							duration = point.Count == 1 && point.Sum > 0
						}
					}
				}
			}
			if !duration {
				t.Fatal("mounted duration histogram missing")
			}
			obstest.AssertNoLeaks(t, exports.ExportedFields(t), []byte("private-operation-secret"), []byte("private-challenge-secret"), []byte("private-signature-secret"))
		})
	}
}
