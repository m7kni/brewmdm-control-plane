package enrolissuer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/scep"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

// realCAImage is step-ca, a SCEP server BrewMDM did not write. The lab proof in
// docs/runbooks/external-ca-proof.sh runs the same image and the same script.
const realCAImage = "docker.io/smallstep/step-ca:0.31.0@sha256:6ff9152b060fda4002b866be24f483d2ec306e73ddcf5be7a6b0dea0c4da296a"

type realCA struct {
	url, chain, challenge string
	root, issuing         *x509.Certificate
}

func startRealCA(t *testing.T) realCA {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	script, err := os.ReadFile("testdata/lab-ca.sh")
	if err != nil {
		t.Fatal(err)
	}
	container, err := testcontainers.Run(ctx, realCAImage,
		testcontainers.WithEntrypoint("/bin/bash", "-c", string(script)),
		testcontainers.WithExposedPorts("8080/tcp"),
		testcontainers.WithTmpfs(map[string]string{"/home/step": "rw,mode=1777,size=16m"}),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/scep/devices?operation=GetCACaps").WithPort("8080/tcp").WithStartupTimeout(2*time.Minute)),
	)
	testcontainers.CleanupContainer(t, container)
	if err != nil {
		t.Fatalf("start the real CA: %v", err)
	}
	read := func(name string) string {
		t.Helper()
		code, output, err := container.Exec(ctx, []string{"cat", "/home/step/" + name}, tcexec.Multiplexed())
		if err != nil || code != 0 {
			t.Fatalf("read %s from the real CA: exit %d, %v", name, code, err)
		}
		content, err := io.ReadAll(output)
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	endpoint, err := container.PortEndpoint(ctx, "8080/tcp", "http")
	if err != nil {
		t.Fatal(err)
	}
	ca := realCA{url: endpoint + "/scep/devices", chain: read("chain.pem"), challenge: read("challenge")}
	rest := []byte(ca.chain)
	for _, target := range []**x509.Certificate{&ca.root, &ca.issuing} {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			t.Fatal("the real CA's chain is not two certificates")
		}
		if *target, err = x509.ParseCertificate(block.Bytes); err != nil {
			t.Fatal(err)
		}
	}
	return ca
}

// fetchOverMutualTLS presents leaf, alone and with the device's key, to a TLS
// server that requires a client certificate from trusted, as the asset origin
// does. It reports whether the server answered.
func fetchOverMutualTLS(t *testing.T, side *deviceSide, leaf *x509.Certificate, trusted ...*x509.Certificate) bool {
	t.Helper()
	pool := x509.NewCertPool()
	for _, certificate := range trusted {
		pool.AddCert(certificate)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	// GetClientCertificate presents the identity whichever authorities the
	// server names, so a refusal is the server's.
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: roots,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: side.key}, nil
		},
	}}}
	defer client.CloseIdleConnections()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer func() { _ = response.Body.Close() }()
	return response.StatusCode == http.StatusOK
}

// The whole path against a certificate authority BrewMDM did not write: a
// refused challenge, a renewal from the built-in CA to the operator's, a new
// enrolment, the TLS client use that asset delivery needs, and a renewal back
// to the built-in CA after deactivation. The devices are synthetic. What Apple's
// profile installer makes of the certificate is the lab proof's to show.
func TestARealCAIssuesAndRenewsEnrolmentIdentities(t *testing.T) {
	ca := startRealCA(t)
	f := newRenewalFixture(t)
	activate := func(challenge string) uuid.UUID {
		t.Helper()
		if _, err := f.service.SaveDraft(f.ctx, f.owner, Input{DisplayName: "Lab device CA", URL: ca.url, Challenge: challenge, CACertificatesPEM: ca.chain}); err != nil {
			t.Fatal(err)
		}
		result, view, err := f.service.Activate(f.ctx, f.owner)
		if err != nil || result != ResultOK || view.State != StateActive {
			t.Fatalf("activation = %q, %+v, %v", result, view, err)
		}
		return uuid.MustParse(view.ID)
	}
	fromTheRealCA := func(certificate *x509.Certificate, issuer uuid.UUID) {
		t.Helper()
		if err := certificate.CheckSignatureFrom(ca.issuing); err != nil {
			t.Fatalf("the real CA did not issue the identity: %v", err)
		}
		if recorded := f.recordedIssuer(t, certificate); recorded != issuer.String() {
			t.Fatalf("the identity is recorded under %s, want %s", recorded, issuer)
		}
	}

	f.side.authority.CertificateLifetime = 30 * day
	renewing := f.enrolDevice(t, "renewing-device")
	f.side.authority.CertificateLifetime = 0

	// The CA itself checks the challenge. The connection test cannot see that,
	// so the refusal shows at the first enrolment, and nothing is recorded.
	activate("not-the-challenge")
	identities := f.scalar(t, `SELECT count(*) FROM mdm_scep_identities`)
	challenge, token := f.profile(t)
	refused(t, f.request(t, scep.PKCSReq, f.side.certificate, token, challenge), http.StatusServiceUnavailable)
	status, err := f.service.Status(f.ctx, f.owner)
	if err != nil || status.Health.LastFailureCause != CodeRejected {
		t.Fatalf("health after a wrong challenge = %+v, %v", status.Health, err)
	}
	if got := f.scalar(t, `SELECT count(*) FROM mdm_scep_identities`); got != identities {
		t.Fatalf("a refused request recorded %d identities", got-identities)
	}

	issuer := activate(ca.challenge)
	fresh := f.enrolDevice(t, "new-device")
	fromTheRealCA(fresh.certificate, issuer)
	fresh.poll(t, http.StatusOK)
	if !fetchOverMutualTLS(t, f.side, fresh.certificate, ca.root, ca.issuing) {
		t.Fatal("a server that trusts the operator's chain refused the identity")
	}
	if fetchOverMutualTLS(t, f.side, fresh.certificate, f.side.authority.Certificate) {
		t.Fatal("a server that trusts only the built-in CA accepted the identity")
	}

	// Built-in to external: the replacement carries the operator CA's challenge.
	f.age(t, renewing, 31*day)
	f.sweep(t)
	content := f.offered(t, renewing)
	challenge, token = scepPayload(t, content)
	if challenge != ca.challenge || !enrol.ExternalToken(token) {
		t.Fatal("the replacement profile is not for the active external issuer")
	}
	successor := f.redeem(t, challenge, token)
	fromTheRealCA(successor, issuer)
	renewing = f.adopt(t, renewing, successor, content)

	// And back, once the issuer is no longer active.
	if _, err := f.service.Deactivate(f.ctx, f.owner); err != nil {
		t.Fatal(err)
	}
	f.age(t, renewing, 32*day)
	f.sweep(t)
	content = f.offered(t, renewing)
	challenge, token = scepPayload(t, content)
	if enrol.ExternalToken(token) {
		t.Fatal("after deactivation the replacement profile is still for the external issuer")
	}
	successor = f.redeem(t, challenge, token)
	if recorded := f.recordedIssuer(t, successor); recorded != "built-in" {
		t.Fatalf("after deactivation the successor is recorded under %s", recorded)
	}
	f.adopt(t, renewing, successor, content)
	fresh.poll(t, http.StatusOK)
}
