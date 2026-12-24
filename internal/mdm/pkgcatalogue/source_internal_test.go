package pkgcatalogue

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The production source client refuses to connect to a non-public address
// even when it trusts the server's certificate and the server answers: the
// check is made at connection, so no name, redirect or rebinding reaches it.
func TestSourceClientRefusesNonPublicAddressesAtConnect(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { _, _ = writer.Write([]byte("package")) }))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	trusting := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}

	// Without the address check the same client reaches the server, so the
	// refusal below is the check, not TLS.
	unguarded := &http.Client{Transport: &http.Transport{TLSClientConfig: trusting}}
	response, err := unguarded.Get(server.URL + "/1.2.3/Example.pkg")
	if err != nil {
		t.Fatalf("control fetch: %v", err)
	}
	_ = response.Body.Close()

	guarded, err := newSourceClient(trusting).Get(server.URL + "/1.2.3/Example.pkg")
	if err == nil {
		_ = guarded.Body.Close()
	}
	if !errors.Is(err, errNonPublicAddress) {
		t.Fatalf("guarded fetch from loopback = %v; want the non-public address refusal", err)
	}
}

func TestPublicAddressClassification(t *testing.T) {
	t.Parallel()
	for address, public := range map[string]bool{
		"8.8.8.8": true, "2001:4860:4860::8888": true, "17.253.144.10": true,
		"127.0.0.1": false, "::1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "100.127.255.254": false, "0.0.0.0": false, "::": false,
		"224.0.0.1": false, "fc00::1": false, "fe80::1": false, "255.255.255.255": false,
	} {
		if got := publicAddress(net.ParseIP(address)); got != public {
			t.Errorf("publicAddress(%s) = %t, want %t", address, got, public)
		}
	}
}

// A version at the very end of the path is found, and a version that only
// begins a longer one is not; neither reads past the path.
func TestContainsVersionAtTheEndOfThePath(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		path, version string
		want          bool
	}{
		{"/download/mac/6.2.0", "6.2.0", true},
		{"/Example-1.2.3", "1.2.3", true},
		{"/1.2.3", "1.2.3", true},
		{"/downloads/1.2.3/Example.pkg", "1.2.3", true},
		{"/Example 1.2.3.pkg", "1.2.3", true},
		{"/Example-1.2.3.4", "1.2.3", false},
		{"/Example-1.2.34", "1.2.3", false},
		{"/Example-v11.2.3", "1.2.3", false},
		{"/Example-1.2.3.", "1.2.3", true},
		{"/latest/Example.pkg", "1.2.3", false},
	} {
		if got := containsVersion(test.path, test.version); got != test.want {
			t.Errorf("containsVersion(%q, %q) = %t, want %t", test.path, test.version, got, test.want)
		}
	}
}

// The parser accepts exactly what the source column's CHECK accepts: its
// pattern is the fragment's, word for word, and no URL the pattern refuses
// (an IP literal, an underscore, a percent-encoded or non-ASCII host) is
// asked for or recorded.
func TestSourceURLsAgreeWithTheColumnCheck(t *testing.T) {
	t.Parallel()
	fragment, err := os.ReadFile("../../../db/schema/000000001177_mdm_package_catalogue_revision_sources.sql")
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`source_url COLLATE "C" ~ '([^']+)'`).FindSubmatch(fragment)
	if match == nil || string(match[1]) != sourceURLPattern {
		t.Fatalf("column CHECK pattern = %q, parser pattern = %q", match, sourceURLPattern)
	}
	for raw, want := range map[string]bool{
		"https://vendor.example.test/downloads/1.2.3/Example.pkg":         true,
		"https://vendor.example.test:8443/downloads/1.2.3/Example.pkg":    true,
		"https://xn--bcher-kva.example/1.2.3/Example.pkg":                 true,
		"https://vendor.example.test/downloads/1.2.3/Example%201.2.3.pkg": true,
		"https://[::1]:8443/1.2.3/Example.pkg":                            false,
		"https://[2001:db8::1]/1.2.3/Example.pkg":                         false,
		"https://ven_dor.example.test/1.2.3/Example.pkg":                  false,
		"https://b%C3%BCcher.example/1.2.3/Example.pkg":                   false,
		"https://bücher.example/1.2.3/Example.pkg":                        false,
		"https://vendor.example.test/1.2.3/Example.pkg?x=1":               false,
	} {
		_, got := parseSourceURL(raw, false)
		if got != want {
			t.Errorf("parseSourceURL(%q) = %t, want %t", raw, got, want)
		}
		if got && !sourceURLExpression.MatchString(raw) {
			t.Errorf("parser accepts %q, which the column refuses", raw)
		}
	}
	if _, ok := parseSourceURL("https://[::1]:8443/1.2.3/Example.pkg?token=1", true); ok {
		t.Error("a redirect hop to an IP literal is accepted")
	}
}

// A transfer that falls behind the floor is cancelled, even while a read is
// blocked; one that keeps up is not.
func TestRateFloorCancelsAStalledTransfer(t *testing.T) {
	t.Parallel()
	restore := SetSourceTransferFloorForTest(50*time.Millisecond, 1<<20)
	t.Cleanup(restore)
	stalled, writer := io.Pipe()
	t.Cleanup(func() { _ = writer.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	floor := newRateFloor(stalled, cancel)
	go func() {
		select {
		case <-ctx.Done():
			_ = writer.CloseWithError(ctx.Err())
		case <-time.After(5 * time.Second):
			// Bound the test: a floor that never fires fails below.
			_ = writer.CloseWithError(errors.New("test bound reached"))
		}
	}()
	if _, err := io.ReadAll(floor); err == nil || !floor.tooSlow() {
		t.Fatalf("stalled read = %v, slow %t; want cancelled as too slow", err, floor.tooSlow())
	}
	fastCtx, fastCancel := context.WithCancel(t.Context())
	defer fastCancel()
	fast := newRateFloor(strings.NewReader(strings.Repeat("x", 1<<16)), fastCancel)
	if _, err := io.ReadAll(fast); err != nil || fast.tooSlow() || fastCtx.Err() != nil {
		t.Fatalf("fast read = %v, slow %t", err, fast.tooSlow())
	}
	time.Sleep(100 * time.Millisecond)
	if fast.tooSlow() || fastCtx.Err() != nil {
		t.Fatal("a finished transfer was cancelled afterwards")
	}
}

func TestImportsAreCappedAtTwo(t *testing.T) {
	t.Parallel()
	s := &Service{}
	for slot := range 2 {
		if !s.acquireImport() {
			t.Fatalf("import %d of 2 was refused", slot+1)
		}
	}
	if s.acquireImport() {
		t.Fatal("a third concurrent import was accepted")
	}
	s.releaseImport()
	if !s.acquireImport() {
		t.Fatal("a slot freed by a finished import was not reused")
	}
}
