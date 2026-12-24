package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

// exchange sends one signed message as the device and returns the reply.
func (device operatorRuntimeDevice) exchange(t *testing.T, runtime mountedOperatorRuntime, message map[string]any) (int, []byte) {
	t.Helper()
	message["UDID"] = device.udid
	body, err := plist.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	send := device.transport(runtime).DoReportResultsAndFetchNext
	if message["MessageType"] != nil {
		send = device.transport(runtime).DoCheckIn
	}
	response, err := send(t.Context(), bytes.NewReader(body))
	if err != nil {
		t.Fatal("mounted device request failed")
	}
	defer func() { _ = response.Body.Close() }()
	return mountedHostResponse(t, response)
}

// renewItself sends a SCEP RenewalReq signed with the device's own identity.
func (device operatorRuntimeDevice) renewItself(t *testing.T, runtime mountedOperatorRuntime) int {
	t.Helper()
	der, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{RawSubject: device.certificate.RawSubject},
	}, device.key)
	if err != nil {
		t.Fatal(err)
	}
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	message, err := scep.NewCSRRequest(request, &scep.PKIMessage{MessageType: scep.RenewalReq, Recipients: []*x509.Certificate{runtime.authority.Certificate}, SignerCert: device.certificate, SignerKey: device.key})
	if err != nil {
		t.Fatal(err)
	}
	response, err := runtime.client.Post(runtime.origin+"/mdm/v1/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(message.Raw))
	if err != nil {
		t.Fatal("mounted SCEP request failed")
	}
	defer func() { _ = response.Body.Close() }()
	status, body := mountedHostResponse(t, response)
	clear(body)
	return status
}

// A device enrolled under the first hierarchy renews after the server restarts
// on another one: the sweep sends it a replacement profile signed by the new
// hierarchy, it gets a certificate from the new issuing CA, and it carries on
// as the same enrolment with that certificate.
func TestMDMIdentityRenewsAcrossAnIssuingHierarchyChange(t *testing.T) {
	t.Cleanup(func() { enrol.BindExternalReserver(nil) })
	ctx := t.Context()
	h, directory, _, certificatePath := hostRenewalFixture(t)
	ca := newIssuingOperatorCA(t)
	operatorReference, issuing := installOperatorHierarchy(t, ca, filepath.Join(directory, "operator"))
	pool := h.ApplicationPool()

	// Serving start one. The identity is issued with two hours to live, so it is
	// inside the renewal window without changing a stored date or a clock.
	bootstrapped := mountOperatorRuntime(t, pool)
	bootstrapped.authority.CertificateLifetime = 2 * time.Hour
	first := enrolOperatorRuntimeDevice(t, bootstrapped, directory, certificatePath, "operator-hierarchy-renewal", []byte{1, 2, 3},
		[]*x509.Certificate{bootstrapped.authority.Certificate, bootstrapped.authority.Root})
	var enrolment string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM mdm_enrolments WHERE device_channel_id=$1 AND enabled`, first.udid).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}

	// Serving start two, under the operator's authority.
	t.Setenv("BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE", operatorReference)
	operator := mountOperatorRuntime(t, pool)
	if !operator.authority.Certificate.Equal(issuing) || operator.authority.Root.Equal(bootstrapped.authority.Root) {
		t.Fatal("the second start did not change the hierarchy")
	}
	chain := []*x509.Certificate{issuing, ca.intermediate, ca.root}
	idle := func(device operatorRuntimeDevice, want int, stage string) {
		t.Helper()
		status, body := device.exchange(t, operator, map[string]any{"Status": "Idle"})
		defer clear(body)
		if status != want || len(body) != 0 {
			t.Fatalf("%s: Connect status=%d bytes=%d, want %d and no command", stage, status, len(body), want)
		}
	}
	idle(first, http.StatusOK, "the earlier identity before the sweep")

	// The device cannot renew by itself across the change, because its signer
	// does not chain to the new root. The replacement profile is the only way.
	if status := first.renewItself(t, operator); status != http.StatusForbidden {
		t.Fatalf("a RenewalReq signed under the earlier hierarchy: status=%d, want 403", status)
	}
	idle(first, http.StatusOK, "the earlier identity after its refused renewal")

	if err := operator.renewal.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	status, body := first.exchange(t, operator, map[string]any{"Status": "Idle"})
	defer clear(body)
	var offer struct {
		CommandUUID string
		Command     struct {
			RequestType string
			Payload     []byte
		}
	}
	if status != http.StatusOK || plist.Unmarshal(body, &offer) != nil || offer.Command.RequestType != "InstallProfile" {
		t.Fatalf("the due identity got no replacement profile: status=%d bytes=%d", status, len(body))
	}
	defer clear(offer.Command.Payload)
	replacement, err := pkcs7.Parse(offer.Command.Payload)
	if err != nil || !enrol.VerifyProfile(enrol.Profile{Signed: offer.Command.Payload, Payload: replacement.Content}, chain, time.Now()) {
		t.Fatal("the replacement profile is not signed by the new hierarchy with its whole chain")
	}
	defer clear(replacement.Content)

	challenge, identityUUID := hostRenewalFixtureProfileIdentity(t, replacement.Content)
	next := first
	next.certificate, next.key = redeemMountedHostChallenge(t, operator.client, operator.origin+"/mdm/v1/scep", chain, challenge, identityUUID)
	if err := next.certificate.CheckSignatureFrom(issuing); err != nil || !next.certificate.NotAfter.After(first.certificate.NotAfter) {
		t.Fatalf("the new certificate is not a longer one from the new issuing CA: %v", err)
	}
	status, body = next.exchange(t, operator, map[string]any{"MessageType": "Authenticate", "Topic": "com.apple.mgmt.fixture"})
	if status != http.StatusOK || len(body) != 0 {
		t.Fatalf("Authenticate with the new certificate: status=%d bytes=%d", status, len(body))
	}
	idle(next, http.StatusOK, "the new identity")
	idle(first, http.StatusBadRequest, "the replaced identity")

	// Still the same enrolment, now held by the new certificate.
	before, after := sha256.Sum256(first.certificate.Raw), sha256.Sum256(next.certificate.Raw)
	var renewed bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments e
 JOIN mdm_certificate_auth_associations a USING(device_channel_id)
 JOIN mdm_identity_renewal_attempts r ON r.enrolment_id=e.id AND r.successor_sha256=a.certificate_sha256
 WHERE e.id=$1::uuid AND e.enabled AND NOT e.checked_out AND r.predecessor_sha256=$2 AND a.certificate_sha256=$3)`, enrolment, before[:], after[:]).Scan(&renewed); err != nil || !renewed {
		t.Fatalf("the renewed certificate does not hold the original enrolment: %v", err)
	}
}
