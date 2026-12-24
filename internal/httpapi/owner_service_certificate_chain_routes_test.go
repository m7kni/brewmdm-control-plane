package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

// BMC-0206.07 AC1: a saved configuration states who operates its external CA.
// A save without the issuer owner is refused before the service; one with it
// reaches the service with the value.
func TestOwnerServiceCertificateSaveNeedsTheIssuerOwner(t *testing.T) {
	t.Parallel()
	withOwner := strings.Replace(serviceCertificateBody(), `"issuerOwner":"Example Lab PKI",`, ``, 1)
	withOwner = strings.Replace(withOwner, `"displayName":"Lab network identity",`, `"displayName":"Lab network identity","issuerOwner":"Example Lab PKI",`, 1)
	without := strings.Replace(withOwner, `"issuerOwner":"Example Lab PKI",`, ``, 1)

	fake := &serviceCertificateFake{}
	router := mountServiceCertificates(t, fake)
	response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", without))
	if response.Code != http.StatusBadRequest || len(fake.saved) != 0 {
		t.Fatalf("save without issuer owner = %d %s, saved %d", response.Code, response.Body.String(), len(fake.saved))
	}
	response = serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", withOwner))
	if response.Code != http.StatusOK || len(fake.saved) != 1 {
		t.Fatalf("save with issuer owner = %d %s", response.Code, response.Body.String())
	}
	stored, err := json.Marshal(fake.saved[0].Settings)
	if err != nil || !strings.Contains(string(stored), `"issuerOwner":"Example Lab PKI"`) {
		t.Fatalf("issuer owner did not reach the service: %s %v", stored, err)
	}
}

// BMC-0206.07 AC1 and AC2: the documented contract states the delivery
// channel, the issuer owner and the issuer-unavailable state with its retry
// time. #1601 widened the channel from the device channel alone to the device
// or the macOS user channel, chosen per configuration and stated per delivery.
func TestOwnerServiceCertificateContractStatesChannelIssuerAndIssuerUnavailability(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}}
	addOwnerServiceCertificateOpenAPI(document, serviceCertificateLimits(t), false)
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Components struct {
			Schemas map[string]struct {
				Required   []string                   `json:"required"`
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	schemas := parsed.Components.Schemas
	required := func(schema, key string) bool {
		for _, name := range schemas[schema].Required {
			if name == key {
				return true
			}
		}
		return false
	}
	if !required("MDMServiceCertificateSaveV1", "issuerOwner") {
		t.Error("save does not require issuerOwner")
	}
	if channel := string(schemas["MDMServiceCertificateSummaryV1"].Properties["channel"]); !required("MDMServiceCertificateSummaryV1", "channel") || !strings.Contains(channel, `"enum":["device","user"]`) {
		t.Errorf("summary channel = %s", channel)
	}
	if channel := string(schemas["MDMServiceCertificateDeliveryV1"].Properties["channel"]); !required("MDMServiceCertificateDeliveryV1", "channel") || !strings.Contains(channel, `"enum":["device","user"]`) {
		t.Errorf("delivery channel = %s", channel)
	}
	delivery := schemas["MDMServiceCertificateDeliveryV1"].Properties
	if !strings.Contains(string(delivery["state"]), `"issuer-unavailable"`) || delivery["nextRetryAt"] == nil {
		t.Errorf("delivery state = %s, nextRetryAt = %s", delivery["state"], delivery["nextRetryAt"])
	}
	if !strings.Contains(string(delivery["state"]), `"revoked"`) || delivery["revokedAt"] == nil {
		t.Errorf("delivery state = %s, revokedAt = %s", delivery["state"], delivery["revokedAt"])
	}
	if _, ok := document["paths"].(map[string]any)["/api/v1/mdm/service-certificates/{slug}/revocations"]; !ok {
		t.Error("revocation route is not documented")
	}
}

// BMC-0206.07 AC2: an Owner records a revocation for one enrolment. The body
// names only the enrolment; a missing installed certificate is a conflict.
func TestOwnerServiceCertificateRevocationRecord(t *testing.T) {
	t.Parallel()
	fake := &serviceCertificateFake{}
	router := mountServiceCertificates(t, fake)
	enrolment := "33333333-3333-4333-8333-333333333333"
	path := "/api/v1/mdm/service-certificates/lab-network/revocations"
	response := serveBaseline(router, serviceCertificateRequest(http.MethodPost, path, `{"enrolmentId":"`+enrolment+`"}`))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"state":"revoked"`) || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("revoke = %d %s", response.Code, response.Body.String())
	}
	for name, body := range map[string]string{
		"extra key": `{"enrolmentId":"` + enrolment + `","reason":"x"}`,
		"missing":   `{}`,
		"number":    `{"enrolmentId":1}`,
		"null":      `{"enrolmentId":null}`,
	} {
		if response := serveBaseline(router, serviceCertificateRequest(http.MethodPost, path, body)); response.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, response.Code)
		}
	}
	if response := serveBaseline(router, serviceCertificateRequest(http.MethodPost, path, `{"enrolmentId":"`+enrolment+`"}`, func(r *http.Request) { r.Header.Set("Idempotency-Key", "0123456789abcdef0123") })); response.Code != http.StatusBadRequest {
		t.Errorf("idempotency key: status %d", response.Code)
	}
	for err, status := range map[error]int{servicecert.ErrNotInstalled: http.StatusConflict, servicecert.ErrNotFound: http.StatusNotFound, servicecert.ErrForbidden: http.StatusForbidden, servicecert.ErrInvalid: http.StatusBadRequest} {
		fake.err = err
		if response := serveBaseline(router, serviceCertificateRequest(http.MethodPost, path, `{"enrolmentId":"`+enrolment+`"}`)); response.Code != status {
			t.Errorf("%v: status %d, want %d", err, response.Code, status)
		}
	}
}

// #1601 AC1: a save may choose the device or the user channel; the choice
// reaches the service, and a channel that is not a string is refused.
func TestOwnerServiceCertificateSaveCarriesTheChannel(t *testing.T) {
	t.Parallel()
	fake := &serviceCertificateFake{}
	router := mountServiceCertificates(t, fake)
	body := serviceCertificateBody()
	user := strings.Replace(body, `"displayName":"Lab network identity",`, `"displayName":"Lab network identity","channel":"user",`, 1)
	if user == body {
		t.Fatal("fixture body has no displayName to anchor the channel")
	}
	response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", user))
	if response.Code != http.StatusOK || len(fake.saved) != 1 || fake.saved[0].Channel != servicecert.ChannelUser {
		t.Fatalf("save with the user channel = %d %s, saved %+v", response.Code, response.Body.String(), fake.saved)
	}
	for name, bad := range map[string]string{
		"number": strings.Replace(user, `"channel":"user"`, `"channel":1`, 1),
		"null":   strings.Replace(user, `"channel":"user"`, `"channel":null`, 1),
	} {
		if response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", bad)); response.Code != http.StatusBadRequest {
			t.Errorf("%s channel: status %d", name, response.Code)
		}
	}
}

// #1599 AC1: a save may choose the ACME issuer with its key options; they
// reach the service, and an ACME object with an unknown key is refused.
func TestOwnerServiceCertificateSaveCarriesACME(t *testing.T) {
	t.Parallel()
	fake := &serviceCertificateFake{}
	router := mountServiceCertificates(t, fake)
	body := serviceCertificateBody()
	acme := strings.Replace(body, `"displayName":"Lab network identity",`, `"displayName":"Lab network identity","issuer":"acme","acme":{"keyType":"ECSECPrimeRandom","hardwareBound":true,"attest":true,"extendedKeyUsage":["1.3.6.1.5.5.7.3.2"]},`, 1)
	if acme == body {
		t.Fatal("fixture body has no displayName to anchor the issuer")
	}
	response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", acme))
	if response.Code != http.StatusOK || len(fake.saved) != 1 || fake.saved[0].Issuer != servicecert.IssuerACME || fake.saved[0].ACME == nil ||
		!fake.saved[0].ACME.HardwareBound || !fake.saved[0].ACME.Attest || len(fake.saved[0].ACME.ExtendedKeyUsage) != 1 {
		t.Fatalf("save with ACME = %d %s, saved %+v", response.Code, response.Body.String(), fake.saved)
	}
	for name, bad := range map[string]string{
		"extra ACME key":     strings.Replace(acme, `"attest":true`, `"attest":true,"secureEnclave":true`, 1),
		"missing attest":     strings.Replace(acme, `,"attest":true`, ``, 1),
		"usage not a string": strings.Replace(acme, `["1.3.6.1.5.5.7.3.2"]`, `[1]`, 1),
		"null ACME":          strings.Replace(acme, `"acme":{"keyType":"ECSECPrimeRandom","hardwareBound":true,"attest":true,"extendedKeyUsage":["1.3.6.1.5.5.7.3.2"]}`, `"acme":null`, 1),
	} {
		if response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", bad)); response.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d", name, response.Code)
		}
	}
}
