package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

const serviceCATestIssuer = "8a3c9d4e-1f2b-4c5d-9e6f-7a8b9c0d1e2f"

type serviceCAPublicationFake struct {
	err error
	ids []string
}

func (*serviceCAPublicationFake) ServeACME(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

func (*serviceCAPublicationFake) ServeSCEP(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

func (f *serviceCAPublicationFake) IssuerCertificate(_ context.Context, id string) ([]byte, error) {
	f.ids = append(f.ids, id)
	return []byte("issuer-der"), f.err
}

func (f *serviceCAPublicationFake) CRL(_ context.Context, id string) ([]byte, error) {
	f.ids = append(f.ids, id)
	return []byte("crl-der"), f.err
}

// The distribution points serve DER with the RFC 2585 media types, cacheable
// for a short while, and a missing or failed issuer as an uncached failure.
func TestServiceCAPublicationServesDistributionPoints(t *testing.T) {
	fake := &serviceCAPublicationFake{}
	router := chi.NewRouter()
	mountServiceCAPublication(router, fake)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		r := httptest.NewRequest(method, servicecert.ServiceSCEPPath, nil)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusNoContent || !deviceHostRouteAllowed(r) {
			t.Fatalf("service SCEP %s did not reach the service CA", method)
		}
	}
	for path, want := range map[string][2]string{
		servicecert.ServiceCAIssuerPathPrefix + serviceCATestIssuer + servicecert.ServiceCACRLSuffix:         {"application/pkix-crl", "crl-der"},
		servicecert.ServiceCAIssuerPathPrefix + serviceCATestIssuer + servicecert.ServiceCACertificateSuffix: {"application/pkix-cert", "issuer-der"},
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != want[0] || response.Body.String() != want[1] ||
			response.Header().Get("Cache-Control") != serviceCAPublicationCache || response.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("GET %s = %d %q %q", path, response.Code, response.Header().Get("Content-Type"), response.Body.String())
		}
	}
	if len(fake.ids) != 2 || fake.ids[0] != serviceCATestIssuer || fake.ids[1] != serviceCATestIssuer {
		t.Fatalf("issuer ids = %v", fake.ids)
	}
	crl := servicecert.ServiceCAIssuerPathPrefix + serviceCATestIssuer + servicecert.ServiceCACRLSuffix
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, crl+"?x=1", nil))
	if response.Code != http.StatusNotFound || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("query = %d %q", response.Code, response.Header().Get("Cache-Control"))
	}
	for err, status := range map[error]int{servicecert.ErrNotFound: http.StatusNotFound, servicecert.ErrUnavailable: http.StatusServiceUnavailable, errors.New("other"): http.StatusServiceUnavailable} {
		fake.err = err
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, crl, nil))
		if response.Code != status || response.Header().Get("Cache-Control") != "no-store" || strings.Contains(response.Body.String(), "der") {
			t.Fatalf("%v = %d %q %q", err, response.Code, response.Header().Get("Cache-Control"), response.Body.String())
		}
	}
}

// The device host admits exactly one issuing CA's CRL or certificate by
// canonical id, with no query; any other shape stays closed.
func TestDeviceHostGateAdmitsOnlyCanonicalServiceCAPaths(t *testing.T) {
	prefix := servicecert.ServiceCAIssuerPathPrefix
	for path, want := range map[string]bool{
		prefix + serviceCATestIssuer + "/crl":                              true,
		prefix + serviceCATestIssuer + "/certificate":                      true,
		prefix + strings.ToUpper(serviceCATestIssuer) + "/crl":             false,
		prefix + "00000000-0000-0000-0000-000000000000/crl":                false,
		prefix + strings.ReplaceAll(serviceCATestIssuer, "-", "") + "/crl": false,
		prefix + serviceCATestIssuer + "/crl/extra":                        false,
		prefix + serviceCATestIssuer + "/chain":                            false,
		prefix + serviceCATestIssuer:                                       false,
		prefix + "/crl":                                                    false,
		"/mdm/v1/service-ca/crl":                                           false,
	} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		if got := deviceHostRouteAllowed(request); got != want {
			t.Errorf("GET %s allowed = %t, want %t", path, got, want)
		}
	}
	for _, request := range []*http.Request{
		httptest.NewRequest(http.MethodPost, prefix+serviceCATestIssuer+"/crl", nil),
		httptest.NewRequest(http.MethodPost, "/mdm/v1/service-ca/acme/order/"+strings.ToUpper(serviceCATestIssuer)+"/finalize", nil),
		httptest.NewRequest(http.MethodPost, "/mdm/v1/service-ca/acme/order/"+serviceCATestIssuer+"?x=1", nil),
		httptest.NewRequest(http.MethodGet, "/mdm/v1/service-ca/acme/new-order", nil),
		httptest.NewRequest(http.MethodGet, prefix+serviceCATestIssuer+"/crl?x=1", nil),
		httptest.NewRequest(http.MethodGet, prefix+serviceCATestIssuer+"/crl?", nil),
	} {
		if deviceHostRouteAllowed(request) {
			t.Errorf("%s %s admitted", request.Method, request.URL.RequestURI())
		}
	}
}

type serviceCAFake struct {
	err       error
	began     int
	activated [][2]string
	status    servicecert.CAStatus
}

func (f *serviceCAFake) Status(context.Context, auth.Session) (servicecert.CAStatus, error) {
	return f.status, f.err
}

func (f *serviceCAFake) BeginIssuingCA(context.Context, auth.Session) (servicecert.CAStatus, error) {
	f.began++
	return f.status, f.err
}

func (f *serviceCAFake) ActivateIssuingCA(_ context.Context, _ auth.Session, issuer, root []byte) (servicecert.CAStatus, error) {
	f.activated = append(f.activated, [2]string{string(issuer), string(root)})
	return f.status, f.err
}

func mountServiceCA(t *testing.T, ca OwnerServiceCAService) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	if err := MountOwnerServiceCertificateRoutes(router, OwnerServiceCertificateRoutesConfig{Sessions: baselineSessions{}, Service: &serviceCertificateFake{}, ExpectedOrigin: baselineOrigin, Limits: serviceCertificateLimits(t), BuiltInCA: ca}); err != nil {
		t.Fatal(err)
	}
	return router
}

func TestOwnerServiceCARoutes(t *testing.T) {
	fake := &serviceCAFake{status: servicecert.CAStatus{State: servicecert.CAStatePending, Pending: &servicecert.CAPending{ID: serviceCATestIssuer, CSR: "CSR-PEM-PLACEHOLDER"}}}
	router := mountServiceCA(t, fake)

	response := serveBaseline(router, baselineGet("/api/v1/mdm/service-ca"))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"state":"pending"`) || !strings.Contains(response.Body.String(), "CSR-PEM-PLACEHOLDER") {
		t.Fatalf("status = %d %s", response.Code, response.Body.String())
	}

	response = serveBaseline(router, serviceCertificateRequest(http.MethodPost, "/api/v1/mdm/service-ca/issuing-requests", `{}`))
	if response.Code != http.StatusCreated || fake.began != 1 {
		t.Fatalf("begin = %d %s", response.Code, response.Body.String())
	}
	for _, body := range []string{`{"keyBits":4096}`, `[]`, ``, `null`} {
		response = serveBaseline(router, serviceCertificateRequest(http.MethodPost, "/api/v1/mdm/service-ca/issuing-requests", body))
		if response.Code != http.StatusBadRequest {
			t.Fatalf("begin %q = %d", body, response.Code)
		}
	}
	if fake.began != 1 {
		t.Fatalf("refused begin reached the service: %d", fake.began)
	}

	activation := `{"issuerCertificate":"ISSUER-PEM","rootCertificate":"ROOT-PEM"}`
	response = serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-ca/issuing-certificate", activation))
	if response.Code != http.StatusOK || len(fake.activated) != 1 || fake.activated[0] != [2]string{"ISSUER-PEM", "ROOT-PEM"} {
		t.Fatalf("activate = %d %s %v", response.Code, response.Body.String(), fake.activated)
	}
	for _, body := range []string{
		`{"issuerCertificate":"ISSUER-PEM"}`,
		`{"issuerCertificate":"ISSUER-PEM","rootCertificate":"ROOT-PEM","privateKey":"x"}`,
		`{"issuerCertificate":"","rootCertificate":"ROOT-PEM"}`,
		`{"issuerCertificate":null,"rootCertificate":"ROOT-PEM"}`,
	} {
		response = serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-ca/issuing-certificate", body))
		if response.Code != http.StatusBadRequest {
			t.Fatalf("activate %q = %d", body, response.Code)
		}
	}
	response = serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-ca/issuing-certificate", activation, func(request *http.Request) {
		request.Header.Set("Idempotency-Key", "0123456789abcdef0123")
	}))
	if response.Code != http.StatusBadRequest || len(fake.activated) != 1 {
		t.Fatalf("activate with Idempotency-Key = %d", response.Code)
	}

	for err, status := range map[error]int{servicecert.ErrForbidden: http.StatusForbidden, servicecert.ErrNotFound: http.StatusNotFound, servicecert.ErrInvalid: http.StatusBadRequest, servicecert.ErrConflict: http.StatusConflict, servicecert.ErrUnavailable: http.StatusServiceUnavailable} {
		fake.err = err
		response = serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-ca/issuing-certificate", activation))
		if response.Code != status {
			t.Fatalf("activate %v = %d, want %d", err, response.Code, status)
		}
	}
}

// Without a built-in CA the set-up routes are not mounted.
func TestOwnerServiceCARoutesAbsentWithoutBuiltInCA(t *testing.T) {
	router := mountServiceCertificates(t, &serviceCertificateFake{})
	if router.Match(chi.NewRouteContext(), http.MethodGet, "/api/v1/mdm/service-ca") {
		t.Fatal("built-in CA status mounted without a built-in CA")
	}
}
