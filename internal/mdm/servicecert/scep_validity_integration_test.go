package servicecert_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

func TestBuiltInServiceSCEPRenewsFromTheSignedValidity(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	f := newFixtureWithLimits(t, func(limits *adminapi.ServiceCertificateLimits) {
		// Request a backdate before the fixture chain became valid. The
		// first leaf's renewal window is open even after clipping it.
		limits.ServiceCABackdateSeconds = 10 * 24 * 60 * 60
		limits.RenewalMinimumAgeSeconds = 60 * 60
		limits.RenewalWindowLifetimePercent = 20
	})
	ca := newServiceCA(t, f)
	issuer, _ := activateServiceCA(t, f, ca, time.Now().Add(day))
	mac := f.enrol(t, "capped-service-scep", "macos", "Mac", "macOS")

	router := chi.NewRouter()
	unused := http.NotFoundHandler()
	if err := httpapi.MountMDMRoutes(router, httpapi.MDMRoutesConfig{CheckIn: unused, Connect: unused, SCEP: unused, ServiceCA: ca}); err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountOwnerServiceCertificateRoutes(router, httpapi.OwnerServiceCertificateRoutesConfig{
		Sessions: serviceCertificateTestSessions{f.owner}, Service: f.service, ExpectedOrigin: "https://console.example.test", Limits: f.service.Limits(),
	}); err != nil {
		t.Fatal(err)
	}
	deviceHandler, err := httpapi.ComposeDeviceHostGate(router, "https://devices.example.test", "")
	if err != nil {
		t.Fatal(err)
	}
	read := func() servicecert.Delivery {
		t.Helper()
		return readServiceCertificateDelivery(t, router, mac.String())
	}

	config := settings()
	config.BuiltIn, config.CAURL = true, ""
	config.Subject = []servicecert.SubjectAttribute{{Type: "O", Value: "Fixture lab"}}
	summary, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: config, RecoveryBoundaryAcknowledged: true})
	if err != nil {
		t.Fatal(err)
	}
	issue := func(issuer *x509.Certificate, generation int) (*x509.Certificate, string) {
		t.Helper()
		command, profile := f.deliverProfile(t, mac)
		payload := profile.payload(t, "com.apple.security.scep")["PayloadContent"].(map[string]any)
		token, ok := payload["Challenge"].(string)
		if !ok || token == "" || payload["URL"] != serviceSCEPEndpoint {
			t.Fatal("missing or misdirected built-in SCEP challenge")
		}
		submit := serviceSCEPExchange(t, deviceHandler, issuer)
		submit("unknown", http.StatusForbidden)
		leaf := submit(token, http.StatusOK)
		submit(token, http.StatusForbidden)
		if !leaf.NotBefore.Equal(issuer.NotBefore) {
			t.Errorf("signed start = %s, want active issuer start %s", leaf.NotBefore, issuer.NotBefore)
		}
		if leaf.Subject.CommonName != "" || !leaf.NotAfter.Equal(issuer.NotAfter) || leaf.NotAfter.Sub(leaf.NotBefore) >= time.Duration(config.ValidityDays)*day {
			t.Fatal("fixture leaf has a common name or was not capped at its issuing CA")
		}
		var notBefore, notAfter time.Time
		err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT not_before,not_after FROM mdm_service_ca_issued_certificates
 WHERE serial=$1 AND configuration_id=$2 AND enrolment_id=$3 AND generation=$4 AND revision=$5 AND protocol='scep'`,
			leaf.SerialNumber.Bytes(), summary.ID, mac, generation, summary.Revision).Scan(&notBefore, &notAfter)
		if err != nil || !leaf.NotBefore.Equal(notBefore) || !leaf.NotAfter.Equal(notAfter) {
			t.Fatalf("signed dates not recorded for generation %d: %v", generation, err)
		}
		return leaf, command
	}

	if _, err := f.service.Deliver(f.ctx, f.owner, summary.Slug, mac.String(), false); err != nil {
		t.Fatal(err)
	}
	first, command := issue(issuer, 1)
	if state := read(); state.State != servicecert.StateInstallPending || state.InstalledAt != nil || state.ExpiresAt != nil || !state.OutstandingBuiltIn {
		t.Fatalf("issuance alone inferred installation: %+v", state)
	}
	f.result(t, mac, command, "Acknowledged")
	// Check the live acknowledgement read before the sweep settles it.
	if state := read(); state.ExpiresAt == nil || !state.ExpiresAt.Equal(first.NotAfter) {
		t.Errorf("live acknowledged expiry = %v, want signed not-after %s", state.ExpiresAt, first.NotAfter)
	}
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("renewed before the minimum install age: %d", queued)
	}
	f.age(t, "1 day")
	var hasInventory bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_device_certificates WHERE enrolment_id=$1)`, mac).Scan(&hasInventory); err != nil || hasInventory {
		t.Fatalf("fixture should have no certificate inventory: present=%t err=%v", hasInventory, err)
	}
	wantDue := first.NotAfter.Add(-first.NotAfter.Sub(first.NotBefore) / 5)
	if state := read(); state.State != servicecert.StateRenewalDue || state.RenewalDueAt == nil || !state.RenewalDueAt.Equal(wantDue) {
		t.Errorf("capped leaf did not open renewal at signed lifetime window %s: %+v", wantDue, state)
	}
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("capped leaf without inventory queued %d renewals, want 1", queued)
	}

	// Rotate the issuer so generation two has different dates while the first
	// serial stays outstanding. Until acknowledgement, the first leaf still
	// owns the installed dates; afterwards, only the replacement does.
	replacementIssuer, _ := activateServiceCA(t, f, ca, time.Now().Add(40*day))
	second, renewal := issue(replacementIssuer, 2)
	if state := read(); state.Generation != 2 || state.State != servicecert.StateRenewalPending || state.ExpiresAt == nil || !state.ExpiresAt.Equal(first.NotAfter) {
		t.Fatalf("pending replacement changed installed validity: %+v", state)
	}
	f.result(t, mac, renewal, "Acknowledged")
	var outstanding int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_service_ca_issued_certificates
 WHERE enrolment_id=$1 AND configuration_id=$2 AND revoked_at IS NULL AND not_after>clock_timestamp()`, mac, summary.ID).Scan(&outstanding); err != nil || outstanding != 2 {
		t.Fatalf("outstanding signed leaves = %d, want 2: %v", outstanding, err)
	}
	if state := read(); state.State != servicecert.StateInstalled || state.ExpiresAt == nil || !state.ExpiresAt.Equal(second.NotAfter) {
		t.Fatalf("replacement did not own its signed validity: %+v", state)
	}
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("replacement renewed before the minimum install age: %d", queued)
	}
	f.age(t, "1 day")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("prior leaf's dates incorrectly queued %d renewals", queued)
	}
}

type serviceCertificateTestSessions struct{ owner auth.Session }

func (s serviceCertificateTestSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return s.owner, nil
}

func readServiceCertificateDelivery(t *testing.T, handler http.Handler, enrolment string) servicecert.Delivery {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "https://console.example.test/api/v1/mdm/service-certificates", nil)
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	// AddCookie sends only name and value; the browser's CSRF cookie stays script-readable.
	r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	r.Header.Set("X-CSRF-Token", csrf)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	var reply struct {
		Format         string
		Configurations []servicecert.Summary
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Format != httpapi.ServiceCertificatesFormat {
		t.Fatalf("service certificate readback failed: status=%d", w.Code)
	}
	if len(reply.Configurations) != 1 || len(reply.Configurations[0].Deliveries) != 1 || reply.Configurations[0].Deliveries[0].EnrolmentID != enrolment {
		t.Fatal("readback did not report one delivery for the fixture enrolment")
	}
	return reply.Configurations[0].Deliveries[0]
}
