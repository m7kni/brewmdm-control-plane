package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deliveryurl"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

const (
	hostedTestDelivery  = "7b0f2a52-6a0c-4f52-9d1e-0c5a6f4b1d2e"
	hostedTestExpires   = "1796045400"
	hostedTestSignature = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	hostedTestPath      = "/mdm/v1/package-catalogue/" + hostedTestDelivery + "/" + hostedTestExpires + "/" + hostedTestSignature
)

type hostedRouteService struct {
	MDMPackageCatalogueService
	manifest, body []byte
	err            error
	calls          int
	closed         int
}

type closeCounter struct {
	*bytes.Reader
	closed *int
}

func (c closeCounter) Close() error { *c.closed++; return nil }

func (s *hostedRouteService) check(delivery uuid.UUID, access deliveryurl.Access) error {
	s.calls++
	if delivery.String() != hostedTestDelivery || access.Expires() != hostedTestExpires || access.Signature() != hostedTestSignature {
		return errors.New("the service got another delivery or access")
	}
	return s.err
}

func (s *hostedRouteService) HostedManifest(_ context.Context, delivery uuid.UUID, access deliveryurl.Access) ([]byte, error) {
	if err := s.check(delivery, access); err != nil {
		return nil, err
	}
	return s.manifest, nil
}

func (s *hostedRouteService) OpenHostedPackage(_ context.Context, delivery uuid.UUID, access deliveryurl.Access) (pkgcatalogue.HostedPackage, error) {
	if err := s.check(delivery, access); err != nil {
		return pkgcatalogue.HostedPackage{}, err
	}
	return pkgcatalogue.HostedPackage{Body: closeCounter{bytes.NewReader(s.body), &s.closed}, Size: int64(len(s.body)), SHA256: sha256.Sum256(s.body)}, nil
}

func hostedRouter(t *testing.T, service MDMHostedPackageService) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountMDMHostedPackageRoutes(router, service); err != nil {
		t.Fatal(err)
	}
	return router
}

func hostedDo(handler http.Handler, method, target string, headers map[string]string, body io.Reader) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "https://packages.example.test"+target, body)
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestBrowserCatalogueMountKeepsHostedPackageRoutesDark(t *testing.T) {
	t.Parallel()
	service := &hostedRouteService{}
	router := chi.NewRouter()
	if err := MountMDMPackageCatalogueRoutes(router, MDMPackageCatalogueRoutesConfig{Sessions: &catalogueRouteSessions{}, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	for _, resource := range []string{"/manifest.plist", "/package.pkg"} {
		response := hostedDo(router, http.MethodGet, hostedTestPath+resource, nil, nil)
		if response.Code != http.StatusNotFound || service.calls != 0 {
			t.Fatalf("the browser catalogue exposed %s: status %d, service calls %d", resource, response.Code, service.calls)
		}
	}
}

func TestHostedPackageRoutesServeOnlyOnPrivateOrigin(t *testing.T) {
	t.Parallel()
	base := composeFullManifestRouter(t, fullManifestRouterConfig(t))
	service := &hostedRouteService{manifest: []byte("<plist/>"), body: []byte("verified package")}
	handler, err := ComposePrivateHostedPackageRoutes(base, "https://packages.example.test", service)
	if err != nil {
		t.Fatal(err)
	}
	for resource, want := range map[string][]byte{"/manifest.plist": service.manifest, "/package.pkg": service.body} {
		target := hostedTestPath + resource
		response := hostedDo(handler, http.MethodGet, target, nil, nil)
		if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), want) {
			t.Errorf("private origin %s: status = %d or unexpected body", resource, response.Code)
		}
		request := httptest.NewRequest(http.MethodGet, "https://devices.example.test"+target, nil)
		request.Header.Set("X-Forwarded-Host", "packages.example.test")
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound || response.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("public device origin %s: status = %d; want uncacheable 404", resource, response.Code)
		}
	}
	if service.calls != 2 {
		t.Errorf("hosted service calls = %d; want only the two private requests", service.calls)
	}
	openAPI := hostedDo(handler, http.MethodGet, "/api/v1/openapi.json", nil, nil)
	if openAPI.Code != http.StatusOK || bytes.Contains(openAPI.Body.Bytes(), []byte("/mdm/v1/package-catalogue/")) {
		t.Fatalf("production OpenAPI status %d; want 200 with no hosted package paths", openAPI.Code)
	}
}

// AC2: a Mac with no session fetches the manifest and the exact bytes, whole, by
// range and as an unchanged retry, never cached and never as a page.
func TestHostedPackageRoutesServeTheExactBytesAndRanges(t *testing.T) {
	t.Parallel()
	body := bytes.Repeat([]byte("signed package bytes "), 64)
	digest := sha256.Sum256(body)
	service := &hostedRouteService{manifest: []byte("<plist/>"), body: body}
	router := hostedRouter(t, service)

	manifest := hostedDo(router, http.MethodGet, hostedTestPath+"/manifest.plist", nil, nil)
	if manifest.Code != http.StatusOK || manifest.Body.String() != "<plist/>" || manifest.Header().Get("Content-Type") != "application/xml; charset=utf-8" {
		t.Fatalf("manifest = %d %q %v", manifest.Code, manifest.Body, manifest.Header())
	}
	whole := hostedDo(router, http.MethodGet, hostedTestPath+"/package.pkg", nil, nil)
	if whole.Code != http.StatusOK || !bytes.Equal(whole.Body.Bytes(), body) || whole.Header().Get("Content-Type") != "application/octet-stream" || whole.Header().Get("Accept-Ranges") != "bytes" {
		t.Fatalf("package = %d (%d bytes) %v", whole.Code, whole.Body.Len(), whole.Header())
	}
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	if whole.Header().Get("ETag") != etag {
		t.Fatalf("ETag = %s, want %s", whole.Header().Get("ETag"), etag)
	}
	for _, response := range []*httptest.ResponseRecorder{manifest, whole} {
		for header, want := range map[string]string{"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"} {
			if got := response.Header().Get(header); got != want {
				t.Errorf("%s = %q, want %q", header, got, want)
			}
		}
	}
	part := hostedDo(router, http.MethodGet, hostedTestPath+"/package.pkg", map[string]string{"Range": "bytes=10-29", "If-Range": etag}, nil)
	if part.Code != http.StatusPartialContent || !bytes.Equal(part.Body.Bytes(), body[10:30]) {
		t.Fatalf("range = %d %q", part.Code, part.Body)
	}
	if tail := hostedDo(router, http.MethodGet, hostedTestPath+"/package.pkg", map[string]string{"Range": "bytes=1000-"}, nil); tail.Code != http.StatusPartialContent || !bytes.Equal(tail.Body.Bytes(), body[1000:]) {
		t.Fatalf("resumed range = %d (%d bytes)", tail.Code, tail.Body.Len())
	}
	if beyond := hostedDo(router, http.MethodGet, hostedTestPath+"/package.pkg", map[string]string{"Range": "bytes=999999-"}, nil); beyond.Code != http.StatusRequestedRangeNotSatisfiable || beyond.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("a range past the end = %d; want uncacheable 416", beyond.Code)
	}
	// A resume that names other bytes gets the whole package, never a splice.
	if other := hostedDo(router, http.MethodGet, hostedTestPath+"/package.pkg", map[string]string{"Range": "bytes=10-29", "If-Range": `"other"`}, nil); other.Code != http.StatusOK || !bytes.Equal(other.Body.Bytes(), body) {
		t.Fatalf("a resume of other bytes = %d (%d bytes)", other.Code, other.Body.Len())
	}
	// Each range was authorised on its own and each opened object was closed.
	if service.calls != 6 || service.closed != 5 {
		t.Fatalf("service calls = %d, objects closed = %d; want 6 and 5", service.calls, service.closed)
	}
}

// AC2: every refusal reads alike and is never cached; a malformed URL never
// reaches the service; a dependency fault may be retried.
func TestHostedPackageRoutesRefuseAlike(t *testing.T) {
	t.Parallel()
	for _, resource := range []string{"/manifest.plist", "/package.pkg"} {
		refusing := &hostedRouteService{err: pkgcatalogue.ErrNotFound}
		refused := hostedDo(hostedRouter(t, refusing), http.MethodGet, hostedTestPath+resource, nil, nil)
		if refused.Code != http.StatusNotFound || refusing.calls != 1 || refused.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s refused = %d (calls %d) %v", resource, refused.Code, refusing.calls, refused.Header())
		}
		service := &hostedRouteService{manifest: []byte("m"), body: []byte("p")}
		router := hostedRouter(t, service)
		prefix := "/mdm/v1/package-catalogue/"
		for name, target := range map[string]string{
			"query":               hostedTestPath + resource + "?x=1",
			"empty query":         hostedTestPath + resource + "?",
			"upper-case delivery": prefix + strings.ToUpper(hostedTestDelivery) + "/" + hostedTestExpires + "/" + hostedTestSignature + resource,
			"padded expiry":       prefix + hostedTestDelivery + "/0" + hostedTestExpires + "/" + hostedTestSignature + resource,
			"short signature":     prefix + hostedTestDelivery + "/" + hostedTestExpires + "/" + hostedTestSignature[1:] + resource,
			"encoded signature":   prefix + hostedTestDelivery + "/" + hostedTestExpires + "/%41" + hostedTestSignature[1:] + resource,
			"no signature":        prefix + hostedTestDelivery + "/manifest",
		} {
			response := hostedDo(router, http.MethodGet, target, nil, nil)
			if response.Code != http.StatusNotFound || service.calls != 0 {
				t.Errorf("%s %s = %d (calls %d), want 404 and no call", resource, name, response.Code, service.calls)
			}
			if name != "no signature" && response.Body.String() != refused.Body.String() {
				t.Errorf("%s %s reads %q, a refusal reads %q", resource, name, response.Body, refused.Body)
			}
		}
		if response := hostedDo(router, http.MethodGet, hostedTestPath+resource, nil, strings.NewReader("body")); response.Code != http.StatusNotFound || service.calls != 0 {
			t.Errorf("%s with a body = %d (calls %d), want 404 and no call", resource, response.Code, service.calls)
		}
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead} {
			if response := hostedDo(router, method, hostedTestPath+resource, nil, nil); response.Code != http.StatusMethodNotAllowed || service.calls != 0 {
				t.Errorf("%s %s = %d (calls %d), want 405 and no call", method, resource, response.Code, service.calls)
			}
		}
		for _, fault := range []error{pkgcatalogue.ErrObjectUnavailable, errors.New("custody unavailable")} {
			response := hostedDo(hostedRouter(t, &hostedRouteService{err: fault}), http.MethodGet, hostedTestPath+resource, nil, nil)
			if response.Code != http.StatusServiceUnavailable || response.Header().Get("Cache-Control") != "no-store" || strings.Contains(response.Body.String(), "custody") {
				t.Errorf("%s fault %v = %d %q", resource, fault, response.Code, response.Body)
			}
		}
	}
}
