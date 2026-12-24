package credentialalarm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type testIssuer struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
}

var testSerial int64

func issue(t *testing.T, parent *testIssuer, name string, notBefore, notAfter time.Time, ca bool, ips ...net.IP) *testIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	testSerial++
	template := &x509.Certificate{SerialNumber: big.NewInt(testSerial), Subject: pkix.Name{CommonName: name}, NotBefore: notBefore, NotAfter: notAfter, IPAddresses: ips}
	if ca {
		template.IsCA, template.BasicConstraintsValid, template.KeyUsage = true, true, x509.KeyUsageCertSign
	} else {
		template.KeyUsage, template.ExtKeyUsage = x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	signer, signerKey := template, key
	if parent != nil {
		signer, signerKey = parent.certificate, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testIssuer{certificate: certificate, key: key}
}

type testChain struct {
	roots        *x509.CertPool
	root         *testIssuer
	intermediate *testIssuer
	leaf         *testIssuer
}

func newTestChain(t *testing.T, now time.Time, intermediateExpiry, leafNotBefore, leafExpiry time.Time) testChain {
	t.Helper()
	root := issue(t, nil, "test root", now.Add(-10*365*24*time.Hour), now.Add(10*365*24*time.Hour), true)
	intermediate := issue(t, root, "test intermediate", now.Add(-2*365*24*time.Hour), intermediateExpiry, true)
	leaf := issue(t, intermediate, "test leaf", leafNotBefore, leafExpiry, false, net.IPv4(127, 0, 0, 1))
	roots := x509.NewCertPool()
	roots.AddCert(root.certificate)
	return testChain{roots: roots, root: root, intermediate: intermediate, leaf: leaf}
}

func (chain testChain) serve(t *testing.T) string {
	t.Helper()
	server := quietServer()
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{
		Certificate: [][]byte{chain.leaf.certificate.Raw, chain.intermediate.certificate.Raw},
		PrivateKey:  chain.leaf.key,
	}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL
}

// quietServer drops the refused-handshake log lines the probe causes.
func quietServer() *httptest.Server {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	return server
}

func probeFor(t *testing.T, roots *x509.CertPool, now time.Time, origins ...string) *OriginProbe {
	t.Helper()
	probe, err := NewOriginProbe(origins...)
	if err != nil {
		t.Fatal(err)
	}
	probe.roots, probe.now = roots, func() time.Time { return now }
	return probe
}

// The probe reports the earliest expiry along the verified chain the origin
// presents, so an intermediate expiring before the leaf is the alarm instant.
func TestOriginProbeReportsTheEarliestExpiryOfTheVerifiedChain(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	leafFirst := newTestChain(t, now, now.Add(300*day), now.Add(-day), now.Add(40*day))
	intermediateFirst := newTestChain(t, now, now.Add(20*day), now.Add(-day), now.Add(90*day))
	for _, tc := range []struct {
		name  string
		chain testChain
		want  time.Time
	}{
		{"leaf expires first", leafFirst, leafFirst.leaf.certificate.NotAfter},
		{"intermediate expires first", intermediateFirst, intermediateFirst.intermediate.certificate.NotAfter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := probeFor(t, tc.chain.roots, now, tc.chain.serve(t)).ChainExpiry(t.Context())
			if err != nil || !got.Equal(tc.want) {
				t.Fatalf("ChainExpiry() = (%s, %v), want %s", got, err, tc.want)
			}
		})
	}
}

// An already expired chain is still observed (it is the chain that must
// alarm), while a chain that never verifies for the host or the trust roots
// is refused rather than observed.
func TestOriginProbeObservesAnExpiredChainButRefusesAnUnverifiedOne(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	expired := newTestChain(t, now, now.Add(300*day), now.Add(-100*day), now.Add(-3*day))
	got, err := probeFor(t, expired.roots, now, expired.serve(t)).ChainExpiry(t.Context())
	if err != nil || !got.Equal(expired.leaf.certificate.NotAfter) {
		t.Fatalf("expired chain ChainExpiry() = (%s, %v), want %s", got, err, expired.leaf.certificate.NotAfter)
	}

	valid := newTestChain(t, now, now.Add(300*day), now.Add(-day), now.Add(40*day))
	stranger := newTestChain(t, now, now.Add(300*day), now.Add(-day), now.Add(40*day))
	if _, err := probeFor(t, stranger.roots, now, valid.serve(t)).ChainExpiry(t.Context()); !errors.Is(err, ErrTLSChainUnverified) {
		t.Fatalf("untrusted root ChainExpiry() error = %v, want ErrTLSChainUnverified", err)
	}

	wrongHost := issue(t, valid.intermediate, "other host", now.Add(-day), now.Add(40*day), false, net.IPv4(192, 0, 2, 1))
	server := quietServer()
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{wrongHost.certificate.Raw, valid.intermediate.certificate.Raw}, PrivateKey: wrongHost.key}}}
	server.StartTLS()
	defer server.Close()
	_, err = probeFor(t, valid.roots, now, server.URL).ChainExpiry(t.Context())
	if !errors.Is(err, ErrTLSChainUnverified) || ClassifyTLSFailure(err) != FailureCauseTLSUnverified {
		t.Fatalf("wrong host ChainExpiry() error = %v (%q), want ErrTLSChainUnverified", err, ClassifyTLSFailure(err))
	}
	if strings.Contains(string(ClassifyTLSFailure(err)), "127.0.0.1") {
		t.Fatal("cause carries the host")
	}
}

// Every origin is observed and the earliest expiry wins: the asset origin's
// chain can expire before the console origin's.
func TestOriginProbeDetectsDeviceCertificateExpiringTonight(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	roots := x509.NewCertPool()
	var origins []string
	for _, lifetime := range []time.Duration{4 * time.Hour, 100 * day, 80 * day} {
		chain := newTestChain(t, now, now.Add(300*day), now.Add(-day), now.Add(lifetime))
		roots.AddCert(chain.root.certificate)
		origins = append(origins, chain.serve(t))
	}
	expiry, err := probeFor(t, roots, now, origins...).ChainExpiry(t.Context())
	if err != nil || !expiry.Equal(now.Add(4*time.Hour)) {
		t.Fatalf("three-origin expiry = %s, %v", expiry, err)
	}
}

func TestOriginProbeTakesTheEarliestAcrossOrigins(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	first := newTestChain(t, now, now.Add(300*day), now.Add(-day), now.Add(80*day))
	second := newTestChain(t, now, now.Add(300*day), now.Add(-day), now.Add(25*day))
	roots := x509.NewCertPool()
	roots.AddCert(first.root.certificate)
	roots.AddCert(second.root.certificate)
	got, err := probeFor(t, roots, now, first.serve(t), second.serve(t)).ChainExpiry(t.Context())
	if err != nil || !got.Equal(second.leaf.certificate.NotAfter) {
		t.Fatalf("ChainExpiry() = (%s, %v), want %s", got, err, second.leaf.certificate.NotAfter)
	}

	// One unreachable origin fails the observation instead of hiding it.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "https://" + listener.Addr().String()
	_ = listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if got, err := probeFor(t, roots, now, first.serve(t), closed).ChainExpiry(ctx); !got.IsZero() || !errors.Is(err, ErrTLSChainUnverified) || ClassifyTLSFailure(err) != FailureCauseNetwork {
		t.Fatalf("unreachable origin = (%s, %v), want no observation and network cause", got, err)
	}
}

func TestNewOriginProbeAcceptsOnlyCanonicalHTTPSOrigins(t *testing.T) {
	for _, origin := range []string{"", "http://console.example.test", "https://", "https://user@console.example.test", "https://console.example.test/path", "https://console.example.test?x=1", "https://console.example.test#f"} {
		if _, err := NewOriginProbe(origin); !errors.Is(err, ErrInvalid) {
			t.Fatalf("NewOriginProbe(%q) error = %v, want ErrInvalid", origin, err)
		}
	}
	if _, err := NewOriginProbe(); !errors.Is(err, ErrInvalid) {
		t.Fatal("no origins accepted")
	}
	probe, err := NewOriginProbe("https://console.example.test", "https://console.example.test:443", "https://assets.example.test:8443")
	if err != nil {
		t.Fatal(err)
	}
	if len(probe.targets) != 2 || probe.targets[0].address != "console.example.test:443" || probe.targets[1].address != "assets.example.test:8443" || probe.targets[1].host != "assets.example.test" {
		t.Fatalf("targets=%+v", probe.targets)
	}
}

// A chain that is not yet valid is not what clients use: it is refused, never
// observed, because only instants already past are tried.
func TestOriginProbeRefusesANotYetValidChain(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	future := newTestChain(t, now, now.Add(300*day), now.Add(5*day), now.Add(90*day))
	if _, err := probeFor(t, future.roots, now, future.serve(t)).ChainExpiry(t.Context()); !errors.Is(err, ErrTLSChainUnverified) {
		t.Fatalf("not-yet-valid chain ChainExpiry() error = %v, want ErrTLSChainUnverified", err)
	}
}

// An intermediate that has already expired under a still-valid leaf is the
// chain's expiry: it is observed as expired, not hidden behind the leaf.
func TestOriginProbeObservesAnExpiredIntermediateUnderAValidLeaf(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	chain := newTestChain(t, now, now.Add(-2*day), now.Add(-30*day), now.Add(60*day))
	got, err := probeFor(t, chain.roots, now, chain.serve(t)).ChainExpiry(t.Context())
	if err != nil || !got.Equal(chain.intermediate.certificate.NotAfter) || !got.Before(now) {
		t.Fatalf("ChainExpiry() = (%s, %v), want the expired intermediate %s", got, err, chain.intermediate.certificate.NotAfter)
	}
}

// An origin that requires a client certificate: the probe sends none. Under
// TLS 1.3 the client side of the handshake completes, with the server's key
// possession proven, so the chain is observed. Under TLS 1.2 the server aborts
// the handshake, and the probe fails closed: nothing is observed.
func TestOriginProbeAndOriginsThatRequireAClientCertificate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	for _, version := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		chain := newTestChain(t, now, now.Add(300*day), now.Add(-day), now.Add(40*day))
		server := quietServer()
		server.TLS = &tls.Config{MinVersion: version, MaxVersion: version, ClientAuth: tls.RequireAnyClientCert, Certificates: []tls.Certificate{{Certificate: [][]byte{chain.leaf.certificate.Raw, chain.intermediate.certificate.Raw}, PrivateKey: chain.leaf.key}}}
		server.StartTLS()
		got, err := probeFor(t, chain.roots, now, server.URL).ChainExpiry(t.Context())
		server.Close()
		if version == tls.VersionTLS13 {
			if err != nil || !got.Equal(chain.leaf.certificate.NotAfter) {
				t.Fatalf("TLS 1.3 mTLS origin ChainExpiry() = (%s, %v), want %s", got, err, chain.leaf.certificate.NotAfter)
			}
			continue
		}
		if !errors.Is(err, ErrTLSChainUnverified) || !got.IsZero() {
			t.Fatalf("TLS 1.2 mTLS origin ChainExpiry() = (%s, %v), want nothing observed and ErrTLSChainUnverified", got, err)
		}
	}
}

// A server presenting a valid public chain without its private key (a
// man-in-the-middle replaying a logged certificate) never proves key
// possession: nothing is observed, under TLS 1.3 and TLS 1.2 alike, so it
// cannot postpone the alarm with a later expiry.
func TestOriginProbeRefusesAChainWithoutProofOfKeyPossession(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	day := 24 * time.Hour
	impostor, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			chain := newTestChain(t, now, now.Add(300*day), now.Add(-day), now.Add(400*day))
			server := quietServer()
			server.TLS = &tls.Config{MinVersion: version, MaxVersion: version, Certificates: []tls.Certificate{{Certificate: [][]byte{chain.leaf.certificate.Raw, chain.intermediate.certificate.Raw}, PrivateKey: impostor}}}
			server.StartTLS()
			defer server.Close()
			got, err := probeFor(t, chain.roots, now, server.URL).ChainExpiry(t.Context())
			if !errors.Is(err, ErrTLSChainUnverified) || !got.IsZero() || ClassifyTLSFailure(err) != FailureCauseTLSUnverified {
				t.Fatalf("mismatched-key origin ChainExpiry() = (%s, %v), cause %q, want nothing observed and tls-unverified", got, err, ClassifyTLSFailure(err))
			}
		})
	}
}
