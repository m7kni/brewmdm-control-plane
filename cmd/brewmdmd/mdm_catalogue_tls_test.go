package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestMDMCatalogueScopedTLS(t *testing.T) {
	const host = "catalogue.fixture.invalid"
	const body = `{"PublicAssetSets":{"macOS":[{"ProductVersion":"27.0.1","Build":"FIXTURE","PostingDate":"2026-09-01","ExpirationDate":"2026-12-01","SupportedDevices":["FIXTURE"]}]}}`
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	now := time.Now()
	validFrom, validUntil := now.Add(-24*time.Hour), now.Add(24*time.Hour)
	intended := newCatalogueTLSCertificate(t, nil, 1, "intended-root", "", validFrom, validUntil, true)
	existing := newCatalogueTLSCertificate(t, nil, 2, "existing-root", "", validFrom, validUntil, true)
	unknown := newCatalogueTLSCertificate(t, nil, 3, "unknown-root", "", validFrom, validUntil, true)
	intendedIssuer := newCatalogueTLSCertificate(t, &intended, 4, "intended-intermediate", "", validFrom, validUntil, true)

	for _, tc := range []struct {
		name, dnsName, errorClass string
		issuer, root              catalogueTLSCertificate
		until                     time.Time
	}{
		{"intended-chain", host, "", intendedIssuer, intended, validUntil},
		{"existing-chain", host, "", existing, existing, validUntil},
		{"unknown-chain", host, "tls-unknown-authority", unknown, unknown, validUntil},
		{"wrong-host", "wrong.fixture.invalid", "tls-hostname", intendedIssuer, intended, validUntil},
		{"expired-leaf", host, "tls-validity", intendedIssuer, intended, now.Add(-time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := newCatalogueTLSCertificate(t, &tc.issuer, 5, "fixture-leaf", tc.dnsName, validFrom, tc.until, false)
			chain := [][]byte{leaf.cert.Raw, tc.issuer.cert.Raw}
			if tc.issuer.cert != tc.root.cert {
				chain = append(chain, tc.root.cert.Raw)
			}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, body)
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{
				Certificate: chain, PrivateKey: leaf.key,
			}}}
			server.StartTLS()
			t.Cleanup(server.Close)
			roots := x509.NewCertPool()
			roots.AddCert(existing.cert)
			base := &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if addr != net.JoinHostPort(host, "443") {
						return nil, errors.New("unexpected TLS fixture destination")
					}
					return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
				},
			}
			t.Cleanup(base.CloseIdleConnections)
			scoped, err := cataloguePollTransport(base, intended.cert)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(scoped.CloseIdleConnections)
			transport := catalogueTransport(func(r *http.Request) (*http.Response, error) {
				r = r.Clone(r.Context())
				r.URL.Host, r.Host = host, host
				return scoped.RoundTrip(r)
			})
			var logs catalogueLogBuffer
			logger := slog.New(slog.NewJSONHandler(&logs, nil))
			var before int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_software_update_catalogue_snapshots`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			catalogueDue(ctx, t, h)
			catalogueConcrete(t, pool, transport, logger).poll(ctx)
			var storedCode *string
			var after int
			if err := pool.QueryRow(ctx, `SELECT last_error_code,(SELECT count(*) FROM mdm_software_update_catalogue_snapshots) FROM mdm_software_update_catalogue_state WHERE singleton`).Scan(&storedCode, &after); err != nil {
				t.Fatal(err)
			}
			if tc.errorClass == "" {
				if storedCode != nil || after != before+1 {
					t.Fatal("catalogue did not accept the intended trust chain and record a snapshot")
				}
				catalogueReadback(ctx, t, h, []byte(body))
				if logs.String() != "" {
					t.Error("successful catalogue poll logged a warning")
				}
			} else {
				if storedCode == nil || *storedCode != "transport" || before != after {
					t.Error("refused connection did not record only a transport failure")
				}
				// Require exactly one warning with only the standard fields and
				// the bounded class. A raw error or extra field must fail here.
				var entry map[string]string
				if err := json.Unmarshal([]byte(logs.String()), &entry); err != nil || len(entry) != 4 || entry["msg"] != "MDM catalogue poll skipped" || entry["level"] != "WARN" || entry["error_class"] != tc.errorClass {
					t.Errorf("expected one bounded catalogue warning of class %s", tc.errorClass)
				}
				if _, err := time.Parse(time.RFC3339Nano, entry["time"]); err != nil {
					t.Error("catalogue warning does not have a normal timestamp")
				}
			}

			// The general client retains its own roots after the dedicated poll.
			if tc.name == "intended-chain" || tc.name == "existing-chain" {
				request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host, nil)
				if err != nil {
					t.Fatal(err)
				}
				client := &http.Client{Transport: base, Timeout: 5 * time.Second}
				response, err := client.Do(request)
				if err == nil {
					_ = response.Body.Close()
				}
				var unknown x509.UnknownAuthorityError
				if tc.name == "intended-chain" && !errors.As(err, &unknown) {
					t.Error("general client did not refuse the dedicated anchor")
				}
				if tc.name == "existing-chain" && err != nil {
					t.Error("general client lost its own trust anchor")
				}
			}
		})
	}
}

type catalogueTLSCertificate struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCatalogueTLSCertificate(t *testing.T, issuer *catalogueTLSCertificate, serial int64, name, dnsName string, from, until time.Time, isCA bool) catalogueTLSCertificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: from, NotAfter: until, BasicConstraintsValid: true, IsCA: isCA,
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
	} else {
		template.DNSNames = []string{dnsName}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	parent, signingKey := template, key
	if issuer != nil {
		parent, signingKey = issuer.cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signingKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return catalogueTLSCertificate{cert, key}
}
