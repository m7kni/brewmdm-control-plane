package assetdelivery

import (
	"bytes"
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
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type repositoryFunc func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (declarative.Asset, error)

func (function repositoryFunc) Asset(ctx context.Context, id uuid.UUID, der []byte, digest [sha256.Size]byte) (declarative.Asset, error) {
	return function(ctx, id, der, digest)
}

func TestAssetHandlerRefusalShape(t *testing.T) {
	certificate := testForwardedCertificate(t)
	handler := NewHandler(repositoryFunc(func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (declarative.Asset, error) {
		return declarative.Asset{}, ErrRefused
	}))
	for name, modify := range map[string]func(*http.Request){
		"missing certificate": func(request *http.Request) { request.Header.Del(certificateHeader) },
		"alias header":        func(request *http.Request) { request.Header["X_Forwarded_Tls_Client_Cert"] = []string{certificate} },
		"query":               func(request *http.Request) { request.URL.RawQuery = "x=1" },
		"HEAD":                func(request *http.Request) { request.Method = http.MethodHead },
		"body":                func(request *http.Request) { request.Body = io.NopCloser(bytes.NewBufferString("x")) },
	} {
		t.Run(name, func(t *testing.T) {
			request := assetRequest(certificate)
			modify(request)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || response.Body.Len() != 0 || response.Header().Get("Content-Length") != "0" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "" {
				t.Fatalf("refusal = status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.Bytes())
			}
		})
	}
}

func TestAssetHandlerRejectsAliasHeaderNames(t *testing.T) {
	request := assetRequest(testForwardedCertificate(t))
	request.Header["X_Forwarded_Tls_Client_Cert"] = []string{"alias"}
	assertAssetRefusal(t, NewHandler(refusingRepository()), request)
}

func TestAssetHandlerRequiresExactlyOneCanonicalHeader(t *testing.T) {
	certificate := testForwardedCertificate(t)
	for _, values := range [][]string{nil, {""}, {certificate, certificate}} {
		request := assetRequest(certificate)
		request.Header[certificateHeader] = values
		assertAssetRefusal(t, NewHandler(refusingRepository()), request)
	}
}

func TestAssetHandlerRejectsOversizedAndMalformedCertificateValue(t *testing.T) {
	for _, value := range []string{
		strings.Repeat("A", maximumCertificatePEM+1),
		"not-base64!",
		base64.StdEncoding.EncodeToString([]byte("not a DER certificate")),
	} {
		request := assetRequest(testForwardedCertificate(t))
		request.Header.Set(certificateHeader, value)
		assertAssetRefusal(t, NewHandler(refusingRepository()), request)
	}
}

func TestAssetHandlerNeverAuthenticatesFromInfoHeader(t *testing.T) {
	called := false
	handler := NewHandler(repositoryFunc(func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (declarative.Asset, error) {
		called = true
		return declarative.Asset{}, nil
	}))
	request := assetRequest(testForwardedCertificate(t))
	request.Header.Del(certificateHeader)
	request.Header.Set("X-Forwarded-Tls-Client-Cert-Info", "caller supplied")
	assertAssetRefusal(t, handler, request)
	if called {
		t.Fatal("repository was called from the certificate info header")
	}
}

func TestAssetHandlerRejectsNonCanonicalPath(t *testing.T) {
	certificate := testForwardedCertificate(t)
	for _, path := range []string{
		"/mdm/v1/assets/11111111-1111-4111-8111-111111111111/",
		"/mdm/v1/assets/11111111-1111-4111-8111-111111111111/extra",
		"/mdm/v1/assets/{11111111-1111-4111-8111-111111111111}",
		"/mdm/v1/assets/AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
		"/other/11111111-1111-4111-8111-111111111111",
	} {
		request := assetRequest(certificate)
		request.URL.Path = path
		assertAssetRefusal(t, NewHandler(refusingRepository()), request)
	}
}

func TestAssetHandlerNeverEmits401Or403Or404(t *testing.T) {
	certificate := testForwardedCertificate(t)
	for _, repository := range []Repository{
		refusingRepository(),
		repositoryFunc(func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (declarative.Asset, error) {
			return declarative.Asset{}, ErrUnavailable
		}),
	} {
		response := httptest.NewRecorder()
		NewHandler(repository).ServeHTTP(response, assetRequest(certificate))
		if response.Code == http.StatusUnauthorized || response.Code == http.StatusForbidden || response.Code == http.StatusNotFound {
			t.Fatalf("handler emitted forbidden status %d", response.Code)
		}
	}
}

func refusingRepository() Repository {
	return repositoryFunc(func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (declarative.Asset, error) {
		return declarative.Asset{}, ErrRefused
	})
}

func assertAssetRefusal(t *testing.T, handler http.Handler, request *http.Request) {
	t.Helper()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || response.Body.Len() != 0 || response.Header().Get("Content-Length") != "0" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "" {
		t.Fatalf("refusal = status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.Bytes())
	}
}

func TestAssetHandlerSuccessSetsStoredTripleShape(t *testing.T) {
	certificate := testForwardedCertificate(t)
	body := []byte("asset bytes")
	handler := NewHandler(repositoryFunc(func(_ context.Context, _ uuid.UUID, _ []byte, _ [sha256.Size]byte) (declarative.Asset, error) {
		return declarative.Asset{ContentType: "text/plain", Bytes: body, Length: int64(len(body))}, nil
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, assetRequest(certificate))
	if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), body) || response.Header().Get("Content-Type") != "text/plain" || response.Header().Get("Content-Length") != "11" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("success = status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.Bytes())
	}
}

func TestAssetHandlerUnavailableIs503(t *testing.T) {
	certificate := testForwardedCertificate(t)
	handler := NewHandler(repositoryFunc(func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (declarative.Asset, error) {
		return declarative.Asset{}, ErrUnavailable
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, assetRequest(certificate))
	if response.Code != http.StatusServiceUnavailable || response.Body.Len() != 0 || response.Header().Get("Content-Length") != "0" || response.Header().Get("Content-Type") != "" {
		t.Fatalf("unavailable = status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.Bytes())
	}
}

func TestAssetHandlerDoesNotLeakIdentifiersToTelemetry(t *testing.T) {
	certificate := testForwardedCertificate(t)
	declarationID := "11111111-1111-4111-8111-111111111111"
	der, err := base64.StdEncoding.DecodeString(certificate)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	secrets := []string{certificate, declarationID, base64.StdEncoding.EncodeToString(digest[:])}
	var logs strings.Builder
	reader := metric.NewManualReader()
	meterProvider := metric.NewMeterProvider(metric.WithReader(reader))
	spanRecorder := tracetest.NewSpanRecorder()
	traceProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spanRecorder))
	telemetry, err := NewTelemetry(slog.New(slog.NewJSONHandler(&logs, nil)), "test-release", meterProvider, traceProvider)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandlerWithTelemetry(repositoryFunc(func(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (declarative.Asset, error) {
		return declarative.Asset{ContentType: "text/plain", Bytes: []byte("asset"), Length: 5}, nil
	}), telemetry)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, assetRequest(certificate))
	var metrics metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &metrics); err != nil {
		t.Fatal(err)
	}
	observed := logs.String()
	for _, scope := range metrics.ScopeMetrics {
		for _, item := range scope.Metrics {
			if item.Name != "brewmdm.mdm.asset.requests" || item.Unit != "{request}" {
				t.Fatal("asset request metric name/unit contract changed")
			}
			observed += item.Name
			observed += item.Data.(metricdata.Sum[int64]).DataPoints[0].Attributes.Encoded(attribute.DefaultEncoder())
		}
	}
	for _, span := range spanRecorder.Ended() {
		observed += span.Name()
		for _, item := range span.Attributes() {
			observed += string(item.Key) + item.Value.String()
		}
	}
	for _, secret := range secrets {
		if strings.Contains(observed, secret) {
			t.Fatalf("telemetry leaked request-derived identifier %q in %s", secret, observed)
		}
	}
	if !strings.Contains(observed, "200") || !strings.Contains(observed, "brewmdm-mdm-assets") || !strings.Contains(observed, "test-release") {
		t.Fatalf("telemetry omitted closed outcome or service identity: %s", observed)
	}
}

func assetRequest(certificate string) *http.Request {
	request := httptest.NewRequest(http.MethodGet, "https://assets.example.test/mdm/v1/assets/11111111-1111-4111-8111-111111111111", nil)
	request.Header.Set(certificateHeader, certificate)
	return request
}

func testForwardedCertificate(t *testing.T) string {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "asset-test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "asset-test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}
