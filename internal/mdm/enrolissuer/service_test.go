package enrolissuer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

const aesCapabilities = "POSTPKIOperation\nAES\nSHA-256\nRenewal\n"

func invalidParameter(err error) string {
	var invalid *InvalidError
	if errors.As(err, &invalid) && errors.Is(err, ErrInvalid) {
		return invalid.Parameter
	}
	return ""
}

// A draft is sealed, value-free to read and inert: saving it reaches no CA and
// changes nothing about where identities come from.
func TestSaveDraftSealsTheConnectionAndChangesNoIssuance(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, aesCapabilities)
	view, err := f.service.SaveDraft(ctx, testOwner, f.input())
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(f.pki.root.Raw)
	earliest := f.pki.root.NotAfter
	if f.pki.issuing.NotAfter.Before(earliest) {
		earliest = f.pki.issuing.NotAfter
	}
	if view.State != StateDraft || view.DisplayName != "Corporate device CA" || view.URLScheme != "http" || view.URLHost != strings.TrimPrefix(f.ca.server.URL, "http://") ||
		view.TrustAnchorSubject != "CN=Operator Root" || view.TrustAnchorSHA256 != hex.EncodeToString(fingerprint[:]) || view.Intermediates != 1 || !view.TrustNotAfter.Equal(earliest) || view.SavedAt.IsZero() || !view.ActivatedAt.IsZero() {
		t.Fatalf("view = %+v", view)
	}
	stored := f.store.draft
	if stored == nil || stored.ID.String() != view.ID {
		t.Fatalf("stored draft = %+v", stored)
	}
	for _, sealed := range []string{testChallenge, "/pki/scep", "devices"} {
		if bytes.Contains(stored.Connection.Ciphertext, []byte(sealed)) {
			t.Fatalf("the stored connection holds %q in clear", sealed)
		}
	}
	if f.ca.total() != 0 {
		t.Fatalf("saving a draft made %d calls to the CA", f.ca.total())
	}
	if _, active, err := f.relay.ActiveExternalIssuer(ctx, nil); err != nil || active {
		t.Fatalf("a draft changed the reservation: active = %t, %v", active, err)
	}
	status, err := f.service.Status(ctx, testOwner)
	if err != nil || status.Draft == nil || status.Draft.ID != view.ID || status.Active != nil || status.Unavailable {
		t.Fatalf("status = %+v, %v", status, err)
	}

	// A blank challenge keeps the stored one; the draft itself is replaced.
	renamed := f.input()
	renamed.DisplayName, renamed.Challenge = "Renamed CA", ""
	second, err := f.service.SaveDraft(ctx, testOwner, renamed)
	if err != nil {
		t.Fatal(err)
	}
	if second.ID == view.ID || second.DisplayName != "Renamed CA" || len(f.store.events) != 2 {
		t.Fatalf("second draft = %+v, events = %v", second, f.store.events)
	}
	connection, err := f.service.open(ctx, *f.store.draft)
	if err != nil || connection.Challenge != testChallenge || connection.URL != f.ca.url() || connection.CAIdentifier != "devices" {
		t.Fatalf("kept connection = %+v, %v", connection, err)
	}

	// The chain download is the uploaded chain, anchor first.
	chain, err := f.service.Chain(ctx, testOwner)
	if err != nil || string(chain) != pemOf(f.pki.root, f.pki.issuing) {
		t.Fatalf("chain = %q, %v", chain, err)
	}

	// Without the authority nothing is read or written.
	if _, err := f.service.SaveDraft(ctx, auth.Session{}, f.input()); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unauthorised save = %v", err)
	}
	if _, err := f.service.Status(ctx, auth.Session{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unauthorised read = %v", err)
	}
	if len(f.store.events) != 2 {
		t.Fatalf("events = %v", f.store.events)
	}
}

func TestSaveDraftNeedsAChallengeOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t, aesCapabilities)
	input := f.input()
	input.Challenge = ""
	if _, err := f.service.SaveDraft(context.Background(), testOwner, input); invalidParameter(err) != "challenge" {
		t.Fatalf("first save without a challenge = %v", err)
	}
	if _, err := f.service.Chain(context.Background(), testOwner); !errors.Is(err, ErrNotFound) {
		t.Fatalf("chain with no issuer = %v", err)
	}
	if _, err := f.service.Test(context.Background(), testOwner); !errors.Is(err, ErrNotFound) {
		t.Fatalf("test with no issuer = %v", err)
	}
}

func TestSaveDraftNamesUnsupportedCAKeyInUploadOrder(t *testing.T) {
	t.Parallel()
	f := newFixture(t, aesCapabilities)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := certify(t, authorityTemplate("Other root"), nil, public, private)
	intermediate := certify(t, authorityTemplate("Other intermediate"), f.pki.root, public, f.pki.rootKey)
	for _, row := range []struct {
		chain, position string
	}{
		{pemOf(root), "Certificate 1"},
		{pemOf(f.pki.root, intermediate), "Certificate 2"},
		{pemOf(intermediate, f.pki.root), "Certificate 1"},
	} {
		input := f.input()
		input.CACertificatesPEM = row.chain
		_, err := f.service.SaveDraft(t.Context(), testOwner, input)
		if invalidParameter(err) != "caCertificatesPem.publicKey" {
			t.Errorf("%s: expected a public key refusal, got %v", row.position, err)
			continue
		}
		for _, text := range []string{row.position, "RSA", "2048", "4096", "ECDSA", "P-256", "P-384", "P-521"} {
			if !strings.Contains(err.Error(), text) {
				t.Errorf("missing %q in %q", text, err)
			}
		}
	}
	if f.store.draft != nil {
		t.Error("saved a draft with an unsupported CA key")
	}
}

func TestSaveDraftRefusesInvalidInput(t *testing.T) {
	t.Parallel()
	f := newFixture(t, aesCapabilities)
	limits := testLimits(t)
	now := time.Now()
	underStranger := certify(t, authorityTemplate("Intermediate of another root"), f.pki.stranger, &f.pki.issuingKey.PublicKey, f.pki.strangerKey)
	expired := authorityTemplate("Expired root")
	expired.NotBefore, expired.NotAfter = now.Add(-48*time.Hour), now.Add(-time.Hour)
	expiredRoot := certify(t, expired, nil, &f.pki.rootKey.PublicKey, f.pki.rootKey)
	leaf := certify(t, &x509.Certificate{Subject: pkix.Name{CommonName: "not a CA"}, KeyUsage: x509.KeyUsageDigitalSignature}, f.pki.root, &f.pki.issuingKey.PublicKey, f.pki.rootKey)
	tooMany := []*x509.Certificate{f.pki.root}
	for range limits.ChainCertificates {
		tooMany = append(tooMany, certify(t, authorityTemplate("Another intermediate"), f.pki.root, &f.pki.issuingKey.PublicKey, f.pki.rootKey))
	}
	address := func(octets [4]byte) string { return "http://" + netip.AddrFrom4(octets).String() + "/scep" }
	for name, row := range map[string]struct {
		change    func(*Input)
		parameter string
	}{
		"no name":                          {func(in *Input) { in.DisplayName = "" }, "displayName"},
		"a padded name":                    {func(in *Input) { in.DisplayName = " CA " }, "displayName"},
		"a name with a line break":         {func(in *Input) { in.DisplayName = "Corporate\nCA" }, "displayName"},
		"a name over the limit":            {func(in *Input) { in.DisplayName = strings.Repeat("n", count(limits.DisplayNameCharacters)+1) }, "displayName"},
		"no URL":                           {func(in *Input) { in.URL = "" }, "url"},
		"a relative URL":                   {func(in *Input) { in.URL = "/certsrv/scep" }, "url"},
		"another scheme":                   {func(in *Input) { in.URL = "ftp://ca.example.test/scep" }, "url"},
		"user information":                 {func(in *Input) { in.URL = "https://operator@ca.example.test/scep" }, "url"},
		"a query":                          {func(in *Input) { in.URL = "http://ca.example.test/scep?operation=GetCACaps" }, "url"},
		"a fragment":                       {func(in *Input) { in.URL = "http://ca.example.test/scep#top" }, "url"},
		"a space":                          {func(in *Input) { in.URL = "http://ca.example.test/sc ep" }, "url"},
		"a URL over the limit":             {func(in *Input) { in.URL = "http://ca.example.test/" + strings.Repeat("p", count(limits.URLBytes)) }, "url"},
		"this server's own origin":         {func(in *Input) { in.URL = "https://MDM.example.test/mdm/v1/scep" }, "url"},
		"a link-local address":             {func(in *Input) { in.URL = address([4]byte{169, 254, 169, 254}) }, "url"},
		"the unspecified address":          {func(in *Input) { in.URL = address([4]byte{}) }, "url"},
		"a multicast address":              {func(in *Input) { in.URL = address([4]byte{224, 0, 0, 1}) }, "url"},
		"an identifier over the limit":     {func(in *Input) { in.CAIdentifier = strings.Repeat("i", count(limits.CAIdentifierBytes)+1) }, "caIdentifier"},
		"an identifier with a control":     {func(in *Input) { in.CAIdentifier = "devices\x00" }, "caIdentifier"},
		"a challenge over the limit":       {func(in *Input) { in.Challenge = strings.Repeat("c", count(limits.ChallengeBytes)+1) }, "challenge"},
		"a challenge with a line break":    {func(in *Input) { in.Challenge = "one\ntwo" }, "challenge"},
		"no chain":                         {func(in *Input) { in.CACertificatesPEM = "" }, "caCertificatesPem"},
		"no root":                          {func(in *Input) { in.CACertificatesPEM = pemOf(f.pki.issuing) }, "caCertificatesPem"},
		"two roots":                        {func(in *Input) { in.CACertificatesPEM = pemOf(f.pki.root, f.pki.stranger) }, "caCertificatesPem"},
		"an expired root":                  {func(in *Input) { in.CACertificatesPEM = pemOf(expiredRoot) }, "caCertificatesPem"},
		"an end-entity certificate":        {func(in *Input) { in.CACertificatesPEM = pemOf(f.pki.root, leaf) }, "caCertificatesPem"},
		"an intermediate of another root":  {func(in *Input) { in.CACertificatesPEM = pemOf(f.pki.root, underStranger) }, "caCertificatesPem"},
		"the same certificate twice":       {func(in *Input) { in.CACertificatesPEM = pemOf(f.pki.root, f.pki.issuing, f.pki.issuing) }, "caCertificatesPem"},
		"more certificates than the limit": {func(in *Input) { in.CACertificatesPEM = pemOf(tooMany...) }, "caCertificatesPem"},
		"text before the chain":            {func(in *Input) { in.CACertificatesPEM = "issued by the PKI team\n" + pemOf(f.pki.root) }, "caCertificatesPem"},
		"text after the chain":             {func(in *Input) { in.CACertificatesPEM = pemOf(f.pki.root) + "trailing" }, "caCertificatesPem"},
		"another kind of PEM block": {func(in *Input) {
			in.CACertificatesPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: f.pki.root.RawSubjectPublicKeyInfo}))
		}, "caCertificatesPem"},
		"a block that is not a certificate": {func(in *Input) {
			in.CACertificatesPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not DER")}))
		}, "caCertificatesPem"},
	} {
		t.Run(name, func(t *testing.T) {
			input := f.input()
			row.change(&input)
			if _, err := f.service.SaveDraft(context.Background(), testOwner, input); invalidParameter(err) != row.parameter {
				t.Fatalf("save = %v, want invalid %s", err, row.parameter)
			}
		})
	}
	if f.store.draft != nil || f.ca.total() != 0 {
		t.Fatalf("a refused save stored a draft or reached the CA (%d calls)", f.ca.total())
	}

	// What an operator's CA really looks like is accepted: a root on its own,
	// a private address, a port and a deep path, over http or https.
	for name, change := range map[string]func(*Input){
		"a root alone": func(in *Input) { in.CACertificatesPEM = pemOf(f.pki.root) },
		"a private address": func(in *Input) {
			in.URL = "http://" + netip.AddrFrom4([4]byte{10, 20, 30, 40}).String() + ":8080/certsrv/scep/pkiclient.exe"
		},
		"https":            func(in *Input) { in.URL = "https://ca.example.test/pki/publicweb/scep/devices/pkiclient.exe" },
		"no CA identifier": func(in *Input) { in.CAIdentifier = "" },
	} {
		t.Run(name, func(t *testing.T) {
			input := f.input()
			change(&input)
			if _, err := f.service.SaveDraft(context.Background(), testOwner, input); err != nil {
				t.Fatalf("save = %v", err)
			}
		})
	}
}

// The connection test reads the CA's capabilities and certificates, asks for
// no certificate, and tells the Owner one code and nothing the CA said.
func TestConnectionTestAnswersAResultCodeOnly(t *testing.T) {
	t.Parallel()
	for name, row := range map[string]struct {
		capabilities string
		mode         string
		want         string
	}{
		"AES and SHA-256":                    {aesCapabilities, "", ResultOK},
		"triple DES and SHA-512 only":        {"POSTPKIOperation\nDES3\nSHA-512\nSHA-1\n", "", ResultOK},
		"the standard capability":            {"SCEPStandard\r\n", "", ResultOK},
		"one certificate instead of a chain": {aesCapabilities, "single-certificate", ResultOK},
		"a web page":                         {"<html><body>" + upstreamDetailCanary + "</body></html>", "", CodeNotSCEP},
		"an empty answer":                    {"", "", CodeNotSCEP},
		"no POST":                            {"AES\nSHA-256\n", "", CodeCapabilities},
		"SHA-1 only":                         {"POSTPKIOperation\nAES\nSHA-1\n", "", CodeCapabilities},
		"single DES only":                    {"POSTPKIOperation\nSHA-256\n", "", CodeCapabilities},
		"certificates that are not":          {aesCapabilities, "not-certificates", CodeNotSCEP},
		"a CA outside the uploaded chain":    {aesCapabilities, "untrusted-ca", CodeCAUntrusted},
		"an error status":                    {aesCapabilities, "status", CodeHTTPStatus},
		"a redirect":                         {aesCapabilities, "redirect", CodeHTTPStatus},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newFixture(t, row.capabilities)
			f.ca.set(row.mode)
			if _, err := f.service.SaveDraft(ctx, testOwner, f.input()); err != nil {
				t.Fatal(err)
			}
			result, err := f.service.Test(ctx, testOwner)
			if err != nil || result != row.want {
				t.Fatalf("test = %q, %v, want %q", result, err, row.want)
			}
			operations, messages := f.ca.seen()
			if f.ca.count("PKIOperation") != 0 || f.ca.count("followed /elsewhere") != 0 {
				t.Fatalf("the test asked for a certificate or followed a redirect: %v", operations)
			}
			if row.want == ResultOK && (len(operations) != 2 || operations[0] != "GetCACaps" || operations[1] != "GetCACert" || messages[1] != "devices") {
				t.Fatalf("operations = %v, messages = %q", operations, messages)
			}
			// A test never activates anything.
			if f.store.active != nil || f.store.draft == nil {
				t.Fatal("the connection test changed the issuer")
			}
		})
	}
}

func serviceWith(t *testing.T, store *memoryStore, limits adminapi.EnrolmentIssuerLimits, allowLoopback bool) *Service {
	t.Helper()
	service, err := newService(Config{Store: store, Custody: fakeCustody{}, Limits: limits}, allowLoopback)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestConnectionTestClassifiesTransportFailures(t *testing.T) {
	t.Parallel()
	pki := newOperatorPKI(t)
	quick := testLimits(t)
	quick.UpstreamTimeoutSeconds = 2
	probe := func(t *testing.T, service *Service, url string) string {
		t.Helper()
		ctx := context.Background()
		if _, err := service.SaveDraft(ctx, testOwner, Input{DisplayName: "CA", URL: url, Challenge: testChallenge, CACertificatesPEM: pemOf(pki.root)}); err != nil {
			t.Fatal(err)
		}
		result, err := service.Test(ctx, testOwner)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}

	t.Run("nothing listening", func(t *testing.T) {
		t.Parallel()
		closed := httptest.NewServer(http.NotFoundHandler())
		url := closed.URL + "/scep"
		closed.Close()
		if result := probe(t, serviceWith(t, newMemoryStore(), quick, true), url); result != CodeConnect {
			t.Fatalf("result = %q", result)
		}
	})
	t.Run("a name that does not resolve", func(t *testing.T) {
		t.Parallel()
		if result := probe(t, serviceWith(t, newMemoryStore(), quick, true), "http://issuer.invalid./scep"); result != CodeDNS {
			t.Fatalf("result = %q", result)
		}
	})
	t.Run("a TLS certificate the server does not trust", func(t *testing.T) {
		t.Parallel()
		server := httptest.NewTLSServer(http.NotFoundHandler())
		t.Cleanup(server.Close)
		if result := probe(t, serviceWith(t, newMemoryStore(), quick, true), server.URL+"/scep"); result != CodeTLS {
			t.Fatalf("result = %q", result)
		}
	})
	t.Run("a CA that does not answer in time", func(t *testing.T) {
		t.Parallel()
		ca := newSyntheticCA(t, pki, aesCapabilities)
		ca.set("slow")
		brief := quick
		brief.UpstreamTimeoutSeconds = 1
		if result := probe(t, serviceWith(t, newMemoryStore(), brief, true), ca.url()); result != CodeTimeout {
			t.Fatalf("result = %q", result)
		}
	})
}

// The guard is on in production: an address on this host is refused when it is
// written in the URL, and refused at the socket when a name resolves to it.
func TestOutboundGuardRefusesThisHost(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pki := newOperatorPKI(t)
	ca := newSyntheticCA(t, pki, aesCapabilities)
	store := newMemoryStore()
	service, err := New(Config{Store: store, Custody: fakeCustody{}, Limits: testLimits(t)})
	if err != nil {
		t.Fatal(err)
	}
	input := Input{DisplayName: "CA", URL: ca.url(), Challenge: testChallenge, CACertificatesPEM: pemOf(pki.root)}
	if _, err := service.SaveDraft(ctx, testOwner, input); invalidParameter(err) != "url" {
		t.Fatalf("a loopback address was saved: %v", err)
	}
	input.URL = "http://localhost" + strings.TrimPrefix(ca.url(), "http://"+netip.AddrFrom4([4]byte{127, 0, 0, 1}).String())
	if _, err := service.SaveDraft(ctx, testOwner, input); err != nil {
		t.Fatal(err)
	}
	result, err := service.Test(ctx, testOwner)
	if err != nil || result != CodeConnect {
		t.Fatalf("test = %q, %v", result, err)
	}
	if ca.total() != 0 {
		t.Fatalf("the guard let %d requests through", ca.total())
	}

	for name, row := range map[string]struct {
		address netip.Addr
		refused bool
	}{
		"IPv4 loopback":        {netip.AddrFrom4([4]byte{127, 0, 0, 1}), true},
		"IPv6 loopback":        {netip.IPv6Loopback(), true},
		"IPv4-mapped loopback": {netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 127, 15: 1}), true},
		"IPv4 unspecified":     {netip.IPv4Unspecified(), true},
		"IPv6 unspecified":     {netip.IPv6Unspecified(), true},
		"IPv4 link-local":      {netip.AddrFrom4([4]byte{169, 254, 169, 254}), true},
		"IPv6 link-local":      {netip.AddrFrom16([16]byte{0: 0xfe, 1: 0x80, 15: 1}), true},
		"IPv4 multicast":       {netip.AddrFrom4([4]byte{224, 0, 0, 251}), true},
		"IPv6 multicast":       {netip.AddrFrom16([16]byte{0: 0xff, 1: 0x02, 15: 1}), true},
		"no address":           {netip.Addr{}, true},
		"a private network":    {netip.AddrFrom4([4]byte{10, 20, 30, 40}), false},
		"another private one":  {netip.AddrFrom4([4]byte{192, 168, 7, 9}), false},
		"a unique local one":   {netip.AddrFrom16([16]byte{0: 0xfd, 15: 9}), false},
		"a public address":     {netip.AddrFrom4([4]byte{192, 0, 2, 10}), false},
	} {
		if got := forbiddenAddress(row.address); got != row.refused {
			t.Errorf("%s: forbidden = %t, want %t", name, got, row.refused)
		}
	}
}

// Activation is the audited change of issuer: it happens only after the CA
// passes the test, and there is never more than one active issuer.
func TestActivationNeedsAPassingTestAndKeepsOneActiveIssuer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, aesCapabilities)
	if _, _, err := f.service.Activate(ctx, testOwner); !errors.Is(err, ErrConflict) {
		t.Fatalf("activation with no draft = %v", err)
	}
	draft, err := f.service.SaveDraft(ctx, testOwner, f.input())
	if err != nil {
		t.Fatal(err)
	}

	// Without the authority the CA is not even contacted.
	if _, _, err := f.service.Activate(ctx, auth.Session{}); !errors.Is(err, ErrForbidden) || f.ca.total() != 0 {
		t.Fatalf("unauthorised activation = %v after %d calls", err, f.ca.total())
	}

	f.ca.set("untrusted-ca")
	result, view, err := f.service.Activate(ctx, testOwner)
	if err != nil || result != CodeCAUntrusted || view.State != StateDraft || view.ID != draft.ID || f.store.active != nil {
		t.Fatalf("failed activation = %q, %+v, %v", result, view, err)
	}
	f.ca.set("")
	result, first, err := f.service.Activate(ctx, testOwner)
	if err != nil || result != ResultOK || first.State != StateActive || first.ID != draft.ID || first.ActivatedAt.IsZero() {
		t.Fatalf("activation = %q, %+v, %v", result, first, err)
	}
	reservation, active, err := f.relay.ActiveExternalIssuer(ctx, nil)
	if err != nil || !active || reservation.IssuerID.String() != first.ID || reservation.CAChallenge != testChallenge {
		t.Fatalf("reservation = %+v, %t, %v", reservation, active, err)
	}
	status, err := f.service.Status(ctx, testOwner)
	if err != nil || status.Draft != nil || status.Active == nil || status.Active.ID != first.ID {
		t.Fatalf("status = %+v, %v", status, err)
	}
	// With no draft the test runs against the active issuer.
	if result, err := f.service.Test(ctx, testOwner); err != nil || result != ResultOK {
		t.Fatalf("test of the active issuer = %q, %v", result, err)
	}

	// A second issuer replaces the first, which is retired, never deleted.
	replacement := f.input()
	replacement.DisplayName, replacement.Challenge = "Replacement CA", ""
	if _, err := f.service.SaveDraft(ctx, testOwner, replacement); err != nil {
		t.Fatal(err)
	}
	result, second, err := f.service.Activate(ctx, testOwner)
	if err != nil || result != ResultOK || second.ID == first.ID || second.State != StateActive {
		t.Fatalf("second activation = %q, %+v, %v", result, second, err)
	}
	if len(f.store.retired) != 1 || f.store.retired[0].ID.String() != first.ID || f.store.active.ID.String() != second.ID || f.store.draft != nil {
		t.Fatalf("retired = %v, active = %v", f.store.retired, f.store.active)
	}
	if last := f.store.events[len(f.store.events)-1]; last != "activated "+second.ID+" after "+first.ID {
		t.Fatalf("last event = %q", last)
	}
	// The blank challenge on the replacement came from the active issuer.
	if reservation, _, _ := f.relay.ActiveExternalIssuer(ctx, nil); reservation.IssuerID.String() != second.ID || reservation.CAChallenge != testChallenge {
		t.Fatalf("reservation after replacement = %+v", reservation)
	}

	retired, err := f.service.Deactivate(ctx, testOwner)
	if err != nil || retired.ID != second.ID || retired.State != StateRetired {
		t.Fatalf("deactivation = %+v, %v", retired, err)
	}
	if _, active, err := f.relay.ActiveExternalIssuer(ctx, nil); err != nil || active {
		t.Fatalf("a retired issuer still takes reservations: %t, %v", active, err)
	}
	if _, err := f.service.Deactivate(ctx, testOwner); !errors.Is(err, ErrConflict) {
		t.Fatalf("second deactivation = %v", err)
	}
	if _, err := f.service.Deactivate(ctx, auth.Session{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unauthorised deactivation = %v", err)
	}
}

func TestDiscardDraftLeavesActiveIssuerUntouchedAndRefusesStaleOrMissingDraft(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, aesCapabilities)
	active := f.activate(t)

	if _, err := f.service.DiscardDraft(ctx, testOwner, uuid.Nil); invalidParameter(err) != "draftId" {
		t.Fatalf("discard with nil id = %v", err)
	}
	if _, err := f.service.DiscardDraft(ctx, testOwner, uuid.New()); !errors.Is(err, ErrConflict) {
		t.Fatalf("discard with no draft = %v", err)
	}

	first, err := f.service.SaveDraft(ctx, testOwner, f.input())
	if err != nil {
		t.Fatal(err)
	}
	replacement := f.input()
	replacement.DisplayName, replacement.Challenge = "Replacement draft CA", ""
	second, err := f.service.SaveDraft(ctx, testOwner, replacement)
	if err != nil {
		t.Fatal(err)
	}

	// Discarding the replaced draft or without authority leaves both the newer
	// draft and the active issuer untouched.
	if _, err := f.service.DiscardDraft(ctx, testOwner, uuid.MustParse(first.ID)); !errors.Is(err, ErrConflict) {
		t.Fatalf("discarding a replaced draft = %v", err)
	}
	if _, err := f.service.DiscardDraft(ctx, auth.Session{}, uuid.MustParse(second.ID)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unauthorised discard = %v", err)
	}
	if f.store.draft == nil || f.store.draft.ID.String() != second.ID || f.store.active == nil || f.store.active.ID.String() != active.ID {
		t.Fatalf("refused discards changed state: draft=%v active=%v", f.store.draft, f.store.active)
	}

	discarded, err := f.service.DiscardDraft(ctx, testOwner, uuid.MustParse(second.ID))
	if err != nil || discarded.ID != second.ID || discarded.State != StateDraft {
		t.Fatalf("discard = %+v, %v", discarded, err)
	}
	if f.store.draft != nil || f.store.active == nil || f.store.active.ID.String() != active.ID {
		t.Fatalf("after discard: draft=%v active=%v", f.store.draft, f.store.active)
	}
	reservation, ok, err := f.relay.ActiveExternalIssuer(ctx, nil)
	if err != nil || !ok || reservation.IssuerID.String() != active.ID {
		t.Fatalf("active reservation after discard = %+v, %t, %v", reservation, ok, err)
	}
	if _, err := f.service.DiscardDraft(ctx, testOwner, uuid.MustParse(second.ID)); !errors.Is(err, ErrConflict) {
		t.Fatalf("second discard = %v", err)
	}
}

func TestStatusReportsACAThatKeepsFailing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, aesCapabilities)
	view := f.activate(t)
	limits := testLimits(t)
	for attempt := uint64(1); attempt <= limits.FailuresBeforeUnavailable; attempt++ {
		status, err := f.service.Status(ctx, testOwner)
		if err != nil || status.Unavailable {
			t.Fatalf("status before failure %d = %+v, %v", attempt, status, err)
		}
		if err := f.store.RecordFailure(ctx, f.store.active.ID, CodeTimeout); err != nil {
			t.Fatal(err)
		}
	}
	status, err := f.service.Status(ctx, testOwner)
	if err != nil || !status.Unavailable || status.Active.ID != view.ID || status.Health.LastFailureCause != CodeTimeout || status.Health.ConsecutiveFailures != limits.FailuresBeforeUnavailable {
		t.Fatalf("status = %+v, %v", status, err)
	}
}

// Every code the CA path can fail with is a refusal cause the device endpoint
// can record, and the stored health cause of an issuer.
func TestEveryFailureCodeHasARefusalCause(t *testing.T) {
	t.Parallel()
	for _, code := range []string{
		CodeDNS, CodeConnect, CodeTLS, CodeTimeout, CodeHTTPStatus, CodeNotSCEP, CodeCapabilities, CodeCAUntrusted,
		CodeRejected, CodePending, CodeBadReply, CodeLeafKey, CodeLeafChain, CodeLeafValidity, CodeLeafShape,
	} {
		if cause, ok := enrol.ExternalUpstreamCause(code); !ok || string(cause) != "scep-upstream-"+code {
			t.Errorf("code %q has cause %q", code, cause)
		}
	}
	if _, ok := enrol.ExternalUpstreamCause(ResultOK); ok {
		t.Error("a passing result has a refusal cause")
	}
}

func TestCapabilitiesAreReadAsKeywords(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]struct {
		capabilities capabilities
		recognised   bool
	}{
		"AES\nPOSTPKIOperation\nSHA-256\n":   {capabilities{aes: true, post: true, sha256: true}, true},
		"aes\r\npostpkioperation\r\nsha-512": {capabilities{aes: true, post: true, sha512: true}, true},
		"SCEPStandard":                       {capabilities{aes: true, post: true, sha256: true}, true},
		"DES3\nRenewal\nGetNextCACert\n":     {capabilities{tripleDES: true}, true},
		"Renewal\nSomethingNew\n":            {capabilities{}, true},
		"SomethingNew\n":                     {capabilities{}, false},
		"":                                   {capabilities{}, false},
		"AES\n\x00binary":                    {capabilities{}, false},
	} {
		got, recognised := parseCapabilities([]byte(body))
		if got != want.capabilities || recognised != want.recognised {
			t.Errorf("parseCapabilities(%q) = %+v, %t", body, got, recognised)
		}
	}
}

// A page cursor is the one the server gave, or it is refused.
func TestRevocationCursorIsStrict(t *testing.T) {
	t.Parallel()
	digest := strings.Repeat("ab", 32)
	cursor, ok := parseRevocationCursor("1800000000000001." + digest)
	if !ok || !cursor.ExpiresAt.Equal(time.UnixMicro(1800000000000001)) || cursor.SHA256[0] != 0xab {
		t.Fatalf("cursor = %+v, %t", cursor, ok)
	}
	for _, value := range []string{"1", "." + digest, "0." + digest, "-1." + digest, "1." + digest[2:], "1." + digest + "00", "x." + digest, "999999999999999999." + digest} {
		if _, ok := parseRevocationCursor(value); ok {
			t.Errorf("%q was accepted", value)
		}
	}
	f := newFixture(t, aesCapabilities)
	var refused *InvalidError
	if _, err := f.service.RevocationsDue(t.Context(), testOwner, "nonsense"); !errors.As(err, &refused) || refused.Parameter != "after" {
		t.Fatalf("a made-up cursor = %v", err)
	}
}
