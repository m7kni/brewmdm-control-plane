package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

// serviceCertificateCanary is the CA challenge every save test submits. It may
// reach the service as input and nowhere else: no response, error or log.
const serviceCertificateCanary = "SCEP-CHALLENGE-CANARY-route-7d21"

type serviceCertificateFake struct {
	err          error
	saved        []servicecert.Input
	slugs        []string
	enrolled     []string
	acknowledged []bool
	revoked      []string
	summary      servicecert.Summary
}

func (f *serviceCertificateFake) List(context.Context, auth.Session) ([]servicecert.Summary, error) {
	if f.err != nil {
		return nil, f.err
	}
	return []servicecert.Summary{f.summary}, nil
}

func (f *serviceCertificateFake) Save(_ context.Context, _ auth.Session, slug string, input servicecert.Input) (servicecert.Summary, error) {
	f.slugs = append(f.slugs, slug)
	f.saved = append(f.saved, servicecert.Input{Settings: input.Settings, Challenge: bytes.Clone(input.Challenge), RecoveryBoundaryAcknowledged: input.RecoveryBoundaryAcknowledged})
	return f.summary, f.err
}

func (f *serviceCertificateFake) Deliver(_ context.Context, _ auth.Session, slug, enrolment string, acknowledged bool) (servicecert.Delivery, error) {
	f.slugs, f.enrolled, f.acknowledged = append(f.slugs, slug), append(f.enrolled, enrolment), append(f.acknowledged, acknowledged)
	return servicecert.Delivery{EnrolmentID: enrolment, State: servicecert.StateInstallPending, Generation: 1, Revision: 1}, f.err
}

func (f *serviceCertificateFake) Revoke(_ context.Context, _ auth.Session, slug, enrolment string) (servicecert.Delivery, error) {
	f.slugs, f.revoked = append(f.slugs, slug), append(f.revoked, enrolment)
	return servicecert.Delivery{EnrolmentID: enrolment, State: servicecert.StateRevoked, Generation: 1, Revision: 1}, f.err
}

func serviceCertificateLimits(t *testing.T) adminapi.ServiceCertificateLimits {
	t.Helper()
	limits, err := adminapi.ServiceCertificateLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	return limits
}

func mountServiceCertificates(t *testing.T, service OwnerServiceCertificateService) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	if err := MountOwnerServiceCertificateRoutes(router, OwnerServiceCertificateRoutesConfig{Sessions: baselineSessions{}, Service: service, ExpectedOrigin: baselineOrigin, Limits: serviceCertificateLimits(t)}); err != nil {
		t.Fatal(err)
	}
	return router
}

func serviceCertificateBody() string {
	return `{"displayName":"Lab network identity","issuerOwner":"Example Lab PKI","caUrl":"https://ca.example.test/scep","challenge":"` + serviceCertificateCanary + `",` +
		`"subject":[{"type":"CN","value":"mac-{{serial_number}}"}],"subjectAltName":{"dnsName":"{{enrolment_id}}.devices.example.test"},` +
		`"keySize":2048,"keyUsage":5,"validityDays":90,"renewalWindowDays":14,"wifi":{"ssid":"ExampleLab","hidden":false,"autoJoin":true},` +
		`"vpn":{"name":"Lab VPN","remoteAddress":"vpn.example.test","remoteIdentifier":"vpn.example.test","localIdentifier":"{{serial_number}}"},` +
		`"soleManagementRoute":true,"recoveryBoundaryAcknowledged":true}`
}

func serviceCertificateRequest(method, path, body string, mutate ...func(*http.Request)) *http.Request {
	request := baselineGet(path)
	request.Method = method
	request.Body = io.NopCloser(strings.NewReader(body))
	request.ContentLength = int64(len(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", baselineOrigin)
	for _, change := range mutate {
		change(request)
	}
	return request
}

func assertNoServiceCertificateCanary(t *testing.T, surface, data string) {
	t.Helper()
	if strings.Contains(data, serviceCertificateCanary) || strings.Contains(data, "SCEP-CHALLENGE-CANARY") {
		t.Errorf("%s carries the challenge", surface)
	}
}

func TestOwnerServiceCertificateSaveIsWriteOnly(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(previous)

	settings := servicecert.Settings{DisplayName: "Lab network identity", CAURL: "https://ca.example.test/scep", KeySize: 2048, KeyUsage: 5, ValidityDays: 90, RenewalWindowDays: 14,
		Subject: []servicecert.SubjectAttribute{{Type: "CN", Value: "mac-{{serial_number}}"}}}
	fake := &serviceCertificateFake{summary: servicecert.Summary{ID: "22222222-2222-4222-8222-222222222222", Slug: "lab-network", Revision: 1, Settings: settings, ChallengeConfigured: true, UpdatedAt: time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC), Deliveries: []servicecert.Delivery{}}}
	router := mountServiceCertificates(t, fake)
	response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", serviceCertificateBody()))
	if response.Code != http.StatusOK || len(fake.saved) != 1 || string(fake.saved[0].Challenge) != serviceCertificateCanary || fake.slugs[0] != "lab-network" ||
		fake.saved[0].WiFi == nil || fake.saved[0].VPN == nil || !fake.saved[0].RecoveryBoundaryAcknowledged || fake.saved[0].Subject[0].Value != "mac-{{serial_number}}" {
		t.Fatalf("save = %d %s %+v", response.Code, response.Body.String(), fake.saved)
	}
	assertNoServiceCertificateCanary(t, "save response", response.Body.String()+strings.Join(response.Header().Values("Content-Disposition"), ""))
	if response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Body.String(), `"challengeConfigured":true`) {
		t.Fatalf("save response = %v %s", response.Header(), response.Body.String())
	}

	// Every refusal answers with the closed failure vocabulary, never input.
	base := serviceCertificateBody()
	for name, body := range map[string]string{
		"unknown key":       strings.Replace(base, `"keySize"`, `"keysize":1,"keySize"`, 1),
		"case variant":      strings.Replace(base, `"challenge"`, `"Challenge"`, 1),
		"null":              strings.Replace(base, `"wifi":{`, `"wifi":null,"x":{`, 1),
		"challenge number":  strings.Replace(base, `"`+serviceCertificateCanary+`"`, `42`, 1),
		"challenge empty":   strings.Replace(base, `"`+serviceCertificateCanary+`"`, `""`, 1),
		"duplicate key":     strings.Replace(base, `"keySize":2048`, `"keySize":2048,"keySize":4096`, 1),
		"wifi extra key":    strings.Replace(base, `"autoJoin":true}`, `"autoJoin":true,"password":"`+serviceCertificateCanary+`"}`, 1),
		"subject not array": strings.Replace(base, `"subject":[{"type":"CN","value":"mac-{{serial_number}}"}]`, `"subject":{}`, 1),
		"trailing":          base + `{}`,
	} {
		before := len(fake.saved)
		response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", body))
		if response.Code != http.StatusBadRequest || len(fake.saved) != before {
			t.Errorf("%s: status %d, service called %d", name, response.Code, len(fake.saved)-before)
		}
		assertNoServiceCertificateCanary(t, name+" response", response.Body.String())
	}
	for name, mutate := range map[string]func(*http.Request){
		"idempotency key": func(r *http.Request) { r.Header.Set("Idempotency-Key", "0123456789abcdef0123") },
		"query":           func(r *http.Request) { r.URL.RawQuery = "challenge=" + serviceCertificateCanary },
		"foreign origin":  func(r *http.Request) { r.Header.Set("Origin", "https://evil.test") },
		"no csrf":         func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"authorization":   func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") },
	} {
		before := len(fake.saved)
		response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", base, mutate))
		if response.Code < 400 || len(fake.saved) != before {
			t.Errorf("%s: status %d", name, response.Code)
		}
		assertNoServiceCertificateCanary(t, name+" response", response.Body.String())
	}
	if response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/Bad_Slug", base)); response.Code != http.StatusBadRequest {
		t.Errorf("bad slug status %d", response.Code)
	}
	oversized := strings.Replace(base, serviceCertificateCanary, strings.Repeat("c", int(serviceCertificateLimits(t).RequestBytes)), 1) // #nosec G115 -- the limits reader bounds requestBytes below MaxInt32.
	if response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", oversized)); response.Code != http.StatusBadRequest {
		t.Errorf("oversized body status %d", response.Code)
	}

	// Service errors map to closed failures that name nothing submitted.
	for err, status := range map[error]int{servicecert.ErrForbidden: http.StatusForbidden, servicecert.ErrInvalid: http.StatusBadRequest, servicecert.ErrLimit: http.StatusConflict, errors.New(serviceCertificateCanary): http.StatusServiceUnavailable} {
		fake.err = err
		response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", base))
		if response.Code != status {
			t.Errorf("%v: status %d, want %d", err, response.Code, status)
		}
		assertNoServiceCertificateCanary(t, "failure response", response.Body.String())
	}
	fake.err = nil

	list := serveBaseline(router, baselineGet("/api/v1/mdm/service-certificates"))
	var document struct {
		Format         string            `json:"format"`
		Configurations []json.RawMessage `json:"configurations"`
	}
	if list.Code != http.StatusOK || json.Unmarshal(list.Body.Bytes(), &document) != nil || document.Format != ServiceCertificatesFormat || len(document.Configurations) != 1 {
		t.Fatalf("list = %d %s", list.Code, list.Body.String())
	}
	assertNoServiceCertificateCanary(t, "list response", list.Body.String())
	assertNoServiceCertificateCanary(t, "logs", logs.String())
}

func TestOwnerServiceCertificateDeliveryRequest(t *testing.T) {
	t.Parallel()
	fake := &serviceCertificateFake{}
	router := mountServiceCertificates(t, fake)
	enrolment := "33333333-3333-4333-8333-333333333333"
	response := serveBaseline(router, serviceCertificateRequest(http.MethodPost, "/api/v1/mdm/service-certificates/lab-network/deliveries", `{"enrolmentId":"`+enrolment+`","recoveryBoundaryAcknowledged":false}`))
	if response.Code != http.StatusAccepted || len(fake.enrolled) != 1 || fake.enrolled[0] != enrolment || !strings.Contains(response.Body.String(), `"state":"install-pending"`) {
		t.Fatalf("deliver = %d %s", response.Code, response.Body.String())
	}
	if len(fake.acknowledged) != 1 || fake.acknowledged[0] {
		t.Fatalf("acknowledgement passed = %v", fake.acknowledged)
	}
	for name, body := range map[string]string{
		"extra key":       `{"enrolmentId":"` + enrolment + `","recoveryBoundaryAcknowledged":false,"x":1}`,
		"missing":         `{}`,
		"number":          `{"enrolmentId":1,"recoveryBoundaryAcknowledged":false}`,
		"ack omitted":     `{"enrolmentId":"` + enrolment + `"}`,
		"ack not boolean": `{"enrolmentId":"` + enrolment + `","recoveryBoundaryAcknowledged":"yes"}`,
	} {
		if response := serveBaseline(router, serviceCertificateRequest(http.MethodPost, "/api/v1/mdm/service-certificates/lab-network/deliveries", body)); response.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, response.Code)
		}
	}
	for err, status := range map[error]int{servicecert.ErrAcknowledgementRequired: http.StatusBadRequest, servicecert.ErrConflict: http.StatusConflict, servicecert.ErrTarget: http.StatusConflict, servicecert.ErrNotFound: http.StatusNotFound, servicecert.ErrForbidden: http.StatusForbidden} {
		fake.err = err
		if response := serveBaseline(router, serviceCertificateRequest(http.MethodPost, "/api/v1/mdm/service-certificates/lab-network/deliveries", `{"enrolmentId":"`+enrolment+`","recoveryBoundaryAcknowledged":false}`)); response.Code != status {
			t.Errorf("%v: status %d, want %d", err, response.Code, status)
		}
	}
	// A device that does not report a templated value is named by a fixed
	// parameter, never by the value or template.
	fake.err = servicecert.ErrTemplateUnresolved
	templateResponse := serveBaseline(router, serviceCertificateRequest(http.MethodPost, "/api/v1/mdm/service-certificates/lab-network/deliveries", `{"enrolmentId":"`+enrolment+`","recoveryBoundaryAcknowledged":false}`))
	if templateResponse.Code != http.StatusBadRequest || !strings.Contains(templateResponse.Body.String(), `"parameter":"deviceTemplateValues"`) || strings.Contains(templateResponse.Body.String(), "serial") {
		t.Errorf("template refusal = %d %s", templateResponse.Code, templateResponse.Body.String())
	}
	// #1601: a user-channel delivery to a Mac with no user channel, or with
	// several, is refused with the fixed reason the console shows.
	for err, parameter := range map[error]string{servicecert.ErrNoUserChannel: "userChannel", servicecert.ErrUserChannelAmbiguous: "userChannelEnrolment"} {
		fake.err = err
		response := serveBaseline(router, serviceCertificateRequest(http.MethodPost, "/api/v1/mdm/service-certificates/lab-network/deliveries", `{"enrolmentId":"`+enrolment+`","recoveryBoundaryAcknowledged":false}`))
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"parameter":"`+parameter+`"`) {
			t.Errorf("%v refusal = %d %s", err, response.Code, response.Body.String())
		}
	}
}

func TestOwnerServiceCertificateMountNeedsLimits(t *testing.T) {
	t.Parallel()
	good := OwnerServiceCertificateRoutesConfig{Sessions: baselineSessions{}, Service: &serviceCertificateFake{}, ExpectedOrigin: baselineOrigin, Limits: serviceCertificateLimits(t)}
	if err := MountOwnerServiceCertificateRoutes(chi.NewRouter(), good); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*OwnerServiceCertificateRoutesConfig){
		"no limits":   func(c *OwnerServiceCertificateRoutesConfig) { c.Limits = adminapi.ServiceCertificateLimits{} },
		"no service":  func(c *OwnerServiceCertificateRoutesConfig) { c.Service = nil },
		"http origin": func(c *OwnerServiceCertificateRoutesConfig) { c.ExpectedOrigin = "http://example.test" },
	} {
		config := good
		mutate(&config)
		if err := MountOwnerServiceCertificateRoutes(chi.NewRouter(), config); err == nil {
			t.Errorf("%s: mount accepted", name)
		}
	}
}

func TestOwnerServiceCertificateRoutesAreDocumentedWithAWriteOnlyChallenge(t *testing.T) {
	t.Parallel()
	router, err := NewRouter(RouterConfig{
		ReleaseVersion:           "test-release",
		Ready:                    ownerBaselineOpenAPIReadiness{},
		OwnerServiceCertificates: &OwnerServiceCertificateRoutesConfig{Sessions: baselineSessions{}, Service: &serviceCertificateFake{}, ExpectedOrigin: baselineOrigin, Limits: serviceCertificateLimits(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	response := serveBaseline(router, baselineGet("/api/v1/openapi.json"))
	var document struct {
		Paths      map[string]map[string]any `json:"paths"`
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &document) != nil {
		t.Fatalf("openapi = %d", response.Code)
	}
	for path, method := range map[string]string{"/api/v1/mdm/service-certificates": "get", "/api/v1/mdm/service-certificates/{slug}": "put", "/api/v1/mdm/service-certificates/{slug}/deliveries": "post"} {
		if document.Paths[path][method] == nil {
			t.Errorf("%s %s undocumented", method, path)
		}
	}
	save := string(document.Components.Schemas["MDMServiceCertificateSaveV1"])
	if !strings.Contains(save, `"challenge"`) || !strings.Contains(save, `"writeOnly":true`) {
		t.Errorf("save schema does not carry a write-only challenge: %s", save)
	}
	if !strings.Contains(save, `"trustAnchors"`) || !strings.Contains(save, `"trustedServerNames"`) {
		t.Errorf("save schema does not document trust: %s", save)
	}
	if !strings.Contains(string(document.Components.Schemas["MDMServiceCertificateDeliveryV1"]), `"acknowledgementRequired"`) {
		t.Error("delivery schema omits acknowledgementRequired")
	}
	for _, name := range []string{"MDMServiceCertificateSummaryV1", "MDMServiceCertificatesV1", "MDMServiceCertificateDeliveryV1"} {
		if strings.Contains(string(document.Components.Schemas[name]), `"challenge"`) {
			t.Errorf("%s exposes a challenge", name)
		}
	}
}

// Trust travels in the save body with exact keys: base64 certificates under
// trustAnchors and accepted server names under the Wi-Fi. Anything else is a
// closed 400 that never reaches the service.
func TestOwnerServiceCertificateSaveCarriesTrust(t *testing.T) {
	t.Parallel()
	fake := &serviceCertificateFake{summary: servicecert.Summary{ID: "22222222-2222-4222-8222-222222222222", Slug: "lab-network", Revision: 1, ChallengeConfigured: true, Deliveries: []servicecert.Delivery{}}}
	router := mountServiceCertificates(t, fake)
	base := strings.Replace(serviceCertificateBody(), `"wifi":{"ssid":"ExampleLab","hidden":false,"autoJoin":true}`,
		`"trustAnchors":["AQID","BAUG"],"wifi":{"ssid":"ExampleLab","hidden":false,"autoJoin":true,"trustedServerNames":["radius.example.test","*.example.test"]}`, 1)
	response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", base))
	if response.Code != http.StatusOK || len(fake.saved) != 1 {
		t.Fatalf("save = %d %s", response.Code, response.Body.String())
	}
	saved := fake.saved[0]
	if len(saved.TrustAnchors) != 2 || !bytes.Equal(saved.TrustAnchors[0], []byte{1, 2, 3}) || !bytes.Equal(saved.TrustAnchors[1], []byte{4, 5, 6}) ||
		saved.WiFi == nil || strings.Join(saved.WiFi.TrustedServerNames, ",") != "radius.example.test,*.example.test" {
		t.Fatalf("saved trust = %+v %+v", saved.TrustAnchors, saved.WiFi)
	}
	for name, body := range map[string]string{
		"anchors not array":      strings.Replace(base, `"trustAnchors":["AQID","BAUG"]`, `"trustAnchors":"AQID"`, 1),
		"anchors null":           strings.Replace(base, `"trustAnchors":["AQID","BAUG"]`, `"trustAnchors":null`, 1),
		"anchor number":          strings.Replace(base, `"trustAnchors":["AQID","BAUG"]`, `"trustAnchors":[1]`, 1),
		"anchor object":          strings.Replace(base, `"trustAnchors":["AQID","BAUG"]`, `"trustAnchors":[{"certificate":"AQID"}]`, 1),
		"anchor empty":           strings.Replace(base, `"trustAnchors":["AQID","BAUG"]`, `"trustAnchors":[""]`, 1),
		"anchor not base64":      strings.Replace(base, `"trustAnchors":["AQID","BAUG"]`, `"trustAnchors":["-----BEGIN CERTIFICATE-----"]`, 1),
		"server names string":    strings.Replace(base, `"trustedServerNames":["radius.example.test","*.example.test"]`, `"trustedServerNames":"radius.example.test"`, 1),
		"server name number":     strings.Replace(base, `"trustedServerNames":["radius.example.test","*.example.test"]`, `"trustedServerNames":[7]`, 1),
		"server name empty":      strings.Replace(base, `"trustedServerNames":["radius.example.test","*.example.test"]`, `"trustedServerNames":[""]`, 1),
		"wifi trust key variant": strings.Replace(base, `"trustedServerNames"`, `"TLSTrustedServerNames"`, 1),
		"anchors in wifi":        strings.Replace(base, `"autoJoin":true,`, `"autoJoin":true,"trustAnchors":["AQID"],`, 1),
	} {
		before := len(fake.saved)
		response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", body))
		if response.Code != http.StatusBadRequest || len(fake.saved) != before {
			t.Errorf("%s: status %d, service called %d", name, response.Code, len(fake.saved)-before)
		}
		assertNoServiceCertificateCanary(t, name+" response", response.Body.String())
	}
}
