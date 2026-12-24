package main

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetdelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	logspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracespb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

type assetRepositoryFunc func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (declarative.Asset, error)

func (f assetRepositoryFunc) Asset(ctx context.Context, id uuid.UUID, der []byte, digest [sha256.Size]byte) (declarative.Asset, error) {
	return f(ctx, id, der, digest)
}

type profileRepositoryFunc func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (profiledelivery.Profile, error)

func (f profileRepositoryFunc) Profile(ctx context.Context, id uuid.UUID, der []byte, digest [sha256.Size]byte) (profiledelivery.Profile, error) {
	return f(ctx, id, der, digest)
}

func fixtureContentCertificate(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "private-device-serial"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestAssetMountedBoundaryTelemetry(t *testing.T) {
	der := fixtureContentCertificate(t)
	certificate := base64.StdEncoding.EncodeToString(der)
	const servedAsset = "private-successful-asset-body"
	for _, f := range []struct {
		name, cause string
		status      int
		modify      func(*http.Request)
		repository  assetdelivery.Repository
	}{
		{name: "certificate", cause: "asset-request-invalid", status: 400, modify: func(r *http.Request) { r.Header.Set("X-Forwarded-Tls-Client-Cert", "private-certificate-secret") }},
		{name: "header", cause: "asset-request-invalid", status: 400, modify: func(r *http.Request) { r.Header["Private_Invalid_Header"] = []string{"private-header-secret"} }},
		{name: "path", cause: "asset-request-invalid", status: 400, modify: func(r *http.Request) { r.URL.Path = "/mdm/v1/assets/private-path-secret" }},
		{name: "unmatched", status: 400, modify: func(r *http.Request) { r.URL.Path = "/private-path-secret" }},
		{name: "query", cause: "asset-request-invalid", status: 400, modify: func(r *http.Request) { r.URL.RawQuery = "challenge=private-query-secret" }},
		{name: "unclassified", cause: "refused-unclassified", status: 400, repository: assetRepositoryFunc(func(ctx context.Context, _ uuid.UUID, _ []byte, _ [sha256.Size]byte) (declarative.Asset, error) {
			if !trace.SpanFromContext(ctx).IsRecording() {
				t.Error("repository has no active request/step span")
			}
			_, child := otel.Tracer("asset-store-fixture").Start(ctx, "asset.store")
			time.Sleep(10 * time.Millisecond) // bounded process-edge latency fixture
			child.End()
			return declarative.Asset{}, assetdelivery.ErrRefused
		})},
		{name: "repository missing", cause: "asset-delivery-unavailable", status: 503},
		{name: "repository unavailable", cause: "asset-delivery-unavailable", status: 503, repository: assetRepositoryFunc(func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (declarative.Asset, error) {
			return declarative.Asset{}, assetdelivery.ErrUnavailable
		})},
		{name: "triple", cause: "asset-delivery-unavailable", status: 503, repository: assetRepositoryFunc(func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (declarative.Asset, error) {
			return declarative.Asset{ContentType: "text/plain", Bytes: []byte("private-asset-body"), Length: 1}, nil
		})},
		{name: "authorised fetch", status: 200, repository: assetRepositoryFunc(func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (declarative.Asset, error) {
			return declarative.Asset{ContentType: "text/plain", Bytes: []byte(servedAsset), Length: int64(len(servedAsset))}, nil
		})},
	} {
		t.Run(f.name, func(t *testing.T) {
			exports := obstest.NewCapture(t)
			logger := obs.NewLogger(slog.LevelInfo)
			resource := obs.Resource{Service: obs.ServiceMDMAssets, ReleaseVersion: "test-release", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo}
			gateway, err := obs.NewGateway(logger, resource)
			if err != nil {
				t.Fatal(err)
			}
			telemetry, err := assetdelivery.NewTelemetry(logger, "test-release", exports.Meters, exports.Provider)
			if err != nil {
				t.Fatal(err)
			}
			handler := trustedMDMContentHandler{gateway: gateway, logger: logger, authority: "assets.example.test", assets: assetdelivery.NewHandlerWithTelemetry(f.repository, telemetry), profiles: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("asset request reached profiles") })}
			r := httptest.NewRequest(http.MethodGet, "https://assets.example.test/mdm/v1/assets/98b23ed2-3133-4a79-82db-09620922c53b", nil)
			r.Header.Set("X-Forwarded-Tls-Client-Cert", certificate)
			r.Header.Set("Mdm-Signature", "private-signature-secret")
			r.Header.Set("X-Device-UDID", "private-udid-secret")
			r.Header.Set("X-Device-IMEI", "private-imei-secret")
			if f.modify != nil {
				f.modify(r)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, r)
			if response.Code != f.status || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Fatal("asset response status or privacy headers changed")
			}
			var child tracetest.SpanStub
			if f.status == http.StatusOK {
				if response.Body.String() != servedAsset || response.Header().Get("Content-Type") != "text/plain" {
					t.Fatal("authorised response did not contain the exact asset")
				}
			} else {
				if response.Body.Len() != 0 || response.Header().Get("Content-Length") != "0" || response.Header().Get("Content-Type") != "" {
					t.Fatal("asset refusal wire changed")
				}
				if f.cause != "" {
					child = exports.Refusal(t, "mdm-asset", f.cause, f.status)
				}
			}
			wantRoute := "/mdm/v1/assets/{declarationId}"
			if f.name == "unmatched" {
				wantRoute = ""
				if len(exports.Traces.GetSpans()) != 1 {
					t.Fatal("unmatched request started content work")
				}
			}
			var servers int
			var storeDuration time.Duration
			for _, span := range exports.Traces.GetSpans() {
				if span.Name == "asset.store" {
					if span.Parent.SpanID() != child.SpanContext.SpanID() || child.StartTime.After(span.StartTime) || child.EndTime.Before(span.EndTime) {
						t.Fatal("store child not enclosed by active request step")
					}
					storeDuration = span.EndTime.Sub(span.StartTime)
				}
			}
			if f.name == "unclassified" && storeDuration < 10*time.Millisecond {
				t.Fatal("store span did not observe actual latency")
			}
			for _, span := range exports.Traces.GetSpans() {
				if span.SpanKind == trace.SpanKindServer {
					servers++
					if f.cause != "" && (child.Parent.SpanID() != span.SpanContext.SpanID() || !span.StartTime.Before(child.StartTime) || span.EndTime.Before(child.EndTime)) {
						t.Fatal("server span does not enclose refusal work")
					}
					attrs := attribute.NewSet(span.Attributes...)
					if route, _ := attrs.Value("http.route"); route.AsString() != wantRoute {
						t.Fatal("server route must be the closed asset template or unmatched")
					}
				}
			}
			if servers != 1 {
				t.Fatalf("real server spans = %d", servers)
			}
			duration := false
			for _, scope := range exports.Metrics(t).ScopeMetrics {
				for _, m := range scope.Metrics {
					if m.Name == "http.server.request.duration" {
						for _, point := range m.Data.(metricdata.Histogram[float64]).DataPoints {
							duration = point.Count == 1 && point.Sum > 0 && point.Sum >= storeDuration.Seconds()
						}
					}
				}
			}
			if !duration {
				t.Fatal("real duration histogram missing")
			}
			obstest.AssertNoLeaks(t, exports.ExportedFields(t), der, []byte(certificate), []byte("98b23ed2-3133-4a79-82db-09620922c53b"), []byte("private-device-serial"), []byte("private-certificate-secret"), []byte("private-header-secret"), []byte("private-path-secret"), []byte("private-query-secret"), []byte("private-signature-secret"), []byte("private-udid-secret"), []byte("private-imei-secret"), []byte("private-asset-body"), []byte(servedAsset))
		})
	}
}

func TestAssetProfileMountedServerTelemetry(t *testing.T) {
	previous := otel.GetTextMapPropagator()
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	t.Cleanup(func() { otel.SetTextMapPropagator(previous) })
	exports := obstest.NewCapture(t)
	logger := obs.NewLogger(slog.LevelInfo)
	gateway, err := obs.NewGateway(logger, obs.Resource{Service: obs.ServiceMDMAssets, ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo})
	if err != nil {
		t.Fatal(err)
	}
	handler := trustedMDMContentHandler{gateway: gateway, logger: logger, authority: "assets.example.test", profiles: profiledelivery.NewHandler(nil), assets: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("profile reached asset fallback") })}
	request := httptest.NewRequest(http.MethodGet, "https://assets.example.test/mdm/v1/profiles/private-profile-path-secret?challenge=private-profile-challenge", nil)
	request.Header.Set("Traceparent", "00-11223344556677889900aabbccddeeff-0011223344556677-01")
	request.Header.Set("Tracestate", "fixture=private-profile-trace-state")
	request.Header.Set("Baggage", "fixture=private-profile-baggage")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || response.Body.Len() != 0 {
		t.Fatal("profile refusal wire changed")
	}
	spans := exports.Traces.GetSpans()
	if len(spans) != 1 || spans[0].SpanKind != trace.SpanKindServer {
		t.Fatal("profile mount omitted real server span")
	}
	if spans[0].Parent.IsValid() || spans[0].SpanContext.TraceState().Len() != 0 {
		t.Fatal("profile span retained caller-controlled trace context")
	}
	attrs := attribute.NewSet(spans[0].Attributes...)
	if route, _ := attrs.Value("http.route"); route.AsString() != "/mdm/v1/profiles/{token}" {
		t.Fatal("profile mount not normalized")
	}
	obstest.AssertNoLeaks(t, exports.ExportedFields(t), []byte("private-profile-path-secret"), []byte("private-profile-challenge"), []byte("private-profile-trace-state"), []byte("private-profile-baggage"))
}

func TestContentSignaturePresenceTelemetry(t *testing.T) {
	der := fixtureContentCertificate(t)
	certificate := base64.StdEncoding.EncodeToString(der)
	const (
		fixtureID     = "98b23ed2-3133-4a79-82db-09620922c53b"
		unassignedID  = "ff3d9519-fe56-46e0-96ae-189b64bd024f"
		fakeSignature = `synthetic-injected-field="not-a-signature"`
		field         = "brewmdm.mdm.signature_header_present"
		body          = "synthetic-content"
	)
	for _, route := range []struct{ name, prefix, template string }{
		{"DDM data", "/mdm/v1/assets/", "/mdm/v1/assets/{declarationId}"},
		{"legacy ProfileURL", "/mdm/v1/profiles/", "/mdm/v1/profiles/{token}"},
	} {
		t.Run(route.name, func(t *testing.T) {
			for _, tc := range []struct {
				name, id, signature          string
				hasSignature, hasCertificate bool
				status                       int
			}{
				{"absent", fixtureID, "", false, true, http.StatusOK},
				{"present", fixtureID, fakeSignature, true, true, http.StatusOK},
				{"empty", fixtureID, "", true, true, http.StatusOK},
				{"missing certificate", fixtureID, fakeSignature, true, false, http.StatusBadRequest},
				{"unassigned", unassignedID, fakeSignature, true, true, http.StatusBadRequest},
			} {
				t.Run(tc.name, func(t *testing.T) {
					exports := obstest.NewCapture(t)
					logger := obs.NewLogger(slog.LevelInfo)
					gateway, err := obs.NewGateway(logger, obs.Resource{Service: obs.ServiceMDMAssets, ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo})
					if err != nil {
						t.Fatal(err)
					}
					telemetry, err := assetdelivery.NewTelemetry(logger, "test", exports.Meters, exports.Provider)
					if err != nil {
						t.Fatal(err)
					}
					handler := trustedMDMContentHandler{
						gateway: gateway, logger: logger, authority: "assets.example.test",
						assets: assetdelivery.NewHandlerWithTelemetry(assetRepositoryFunc(func(_ context.Context, id uuid.UUID, _ []byte, _ [sha256.Size]byte) (declarative.Asset, error) {
							if id.String() != fixtureID {
								return declarative.Asset{}, assetdelivery.ErrRefused
							}
							return declarative.Asset{ContentType: "text/plain", Bytes: []byte(body), Length: int64(len(body))}, nil
						}), telemetry),
						profiles: profiledelivery.NewHandler(profileRepositoryFunc(func(_ context.Context, id uuid.UUID, _ []byte, _ [sha256.Size]byte) (profiledelivery.Profile, error) {
							if id.String() != fixtureID {
								return profiledelivery.Profile{}, profiledelivery.ErrRefused
							}
							return profiledelivery.Profile{Bytes: []byte(body), Length: int64(len(body)), SHA256: sha256.Sum256([]byte(body))}, nil
						})),
					}
					request := httptest.NewRequest(http.MethodGet, "https://assets.example.test"+route.prefix+tc.id, nil)
					if tc.hasCertificate {
						request.Header.Set("X-Forwarded-Tls-Client-Cert", certificate)
					}
					if tc.hasSignature {
						request.Header.Set("mDm-sIgNaTuRe", tc.signature)
					}
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, request)
					if response.Code != tc.status || (tc.status == http.StatusOK && response.Body.String() != body) || (tc.status != http.StatusOK && response.Body.Len() != 0) {
						t.Fatalf("unexpected response: status = %d, length = %d", response.Code, response.Body.Len())
					}
					obstest.AssertNoLeaks(t, exports.ExportedFields(t), der, []byte(certificate), []byte("private-device-serial"), []byte(tc.id), []byte(fakeSignature), []byte("synthetic-injected-field"), []byte(body))
					var completed int
					for _, record := range exports.Logs {
						fields := map[string]any{}
						record.WalkAttributes(func(kv attribute.KeyValue) bool { fields[string(kv.Key)] = kv.Value.AsInterface(); return true })
						value, found := fields[field]
						if record.Body().AsString() != "brewmdm.request.completed" {
							if found {
								t.Fatal("signature presence was emitted outside request completion")
							}
							continue
						}
						completed++
						if fields["http.route"] != route.template {
							t.Fatal("request completion omitted the closed route template")
						}
						if tc.status == http.StatusOK {
							if present, ok := value.(bool); !ok || present != tc.hasSignature {
								t.Fatalf("request completion did not record signature presence as %t", tc.hasSignature)
							}
						} else if found {
							t.Fatal("signature presence was emitted for a refused request")
						}
					}
					if completed != 1 {
						t.Fatalf("request completions = %d, want one", completed)
					}
				})
			}
		})
	}
}

func TestAssetSharedBootstrapExportsAllSignals(t *testing.T) {
	oldTrace, oldMeter, oldLog := otel.GetTracerProvider(), otel.GetMeterProvider(), otel.GetLoggerProvider()
	t.Cleanup(func() {
		otel.SetTracerProvider(oldTrace)
		otel.SetMeterProvider(oldMeter)
		otel.SetLoggerProvider(oldLog)
	})
	var mu sync.Mutex
	signals := map[string][]*resourcepb.Resource{}
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reader io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			defer func() { _ = gz.Close() }()
			reader = gz
		}
		raw, err := io.ReadAll(reader)
		if err != nil {
			t.Error(err)
			return
		}
		var resources []*resourcepb.Resource
		switch r.URL.Path {
		case "/v1/logs":
			var p logspb.ExportLogsServiceRequest
			if err := proto.Unmarshal(raw, &p); err != nil {
				t.Error(err)
			}
			for _, item := range p.ResourceLogs {
				resources = append(resources, item.Resource)
			}
		case "/v1/metrics":
			var p metricspb.ExportMetricsServiceRequest
			if err := proto.Unmarshal(raw, &p); err != nil {
				t.Error(err)
			}
			for _, item := range p.ResourceMetrics {
				resources = append(resources, item.Resource)
			}
		case "/v1/traces":
			var p tracespb.ExportTraceServiceRequest
			if err := proto.Unmarshal(raw, &p); err != nil {
				t.Error(err)
			}
			for _, item := range p.ResourceSpans {
				resources = append(resources, item.Resource)
			}
		default:
			t.Error("unexpected collector path")
		}
		mu.Lock()
		signals[r.URL.Path] = append(signals[r.URL.Path], resources...)
		mu.Unlock()
	}))
	defer collector.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)
	for _, signal := range []string{"LOGS", "METRICS", "TRACES"} {
		path := map[string]string{"LOGS": "/v1/logs", "METRICS": "/v1/metrics", "TRACES": "/v1/traces"}[signal]
		t.Setenv("OTEL_EXPORTER_OTLP_"+signal+"_ENDPOINT", collector.URL+path)
		t.Setenv("OTEL_EXPORTER_OTLP_"+signal+"_HEADERS", "")
	}
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "")
	t.Setenv("OTEL_SERVICE_NAME", "")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "")
	logger := obs.NewLogger(slog.LevelInfo)
	telemetry, err := newServiceTelemetry(context.Background(), logger, "test", "test-release")
	if err != nil {
		t.Fatal(err)
	}
	ctx, span := telemetry.TracerProvider.Tracer("bootstrap-fixture").Start(context.Background(), "bootstrap.request")
	counter, err := telemetry.MeterProvider.Meter("bootstrap-fixture").Int64Counter("fixture.requests")
	if err != nil {
		t.Fatal(err)
	}
	counter.Add(ctx, 1)
	logger.WarnContext(ctx, "bootstrap.fixture")
	span.End()
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := telemetry.Shutdown(shutdown); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	var instance string
	for _, signal := range []string{"/v1/logs", "/v1/metrics", "/v1/traces"} {
		if len(signals[signal]) == 0 {
			t.Fatalf("shared bootstrap did not export %s", signal)
		}
		for _, res := range signals[signal] {
			fields := map[string]string{}
			for _, a := range res.Attributes {
				fields[a.Key] = a.Value.GetStringValue()
				if a.Key == "brewmdm.schema.version" && a.Value.GetIntValue() != 1 {
					t.Fatal("shared schema resource changed")
				}
			}
			if fields["service.name"] != "brewmdm-mdm-assets" || fields["service.version"] != "test-release" || fields["deployment.environment.name"] != "test" || fields["runtime.name"] != "go" {
				t.Fatal("asset service resource changed")
			}
			id, err := uuid.Parse(fields["service.instance.id"])
			if err != nil || id.Version() != 4 {
				t.Fatal("shared runtime instance UUID missing")
			}
			if instance != "" && instance != id.String() {
				t.Fatal("signals disagree on runtime instance")
			}
			instance = id.String()
			if len(res.Attributes) != 6 {
				t.Fatal("asset resource key set differs from shared bootstrap")
			}
		}
	}
}
