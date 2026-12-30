package auditstream

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func testSender(t *testing.T, server *httptest.Server, allowPrivate bool) *NetSender {
	t.Helper()
	settings := DefaultSettings()
	settings.RequestTimeout = 3 * time.Second
	settings.AllowPrivateDestinations = allowPrivate
	sender := NewNetSender(settings)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	// The collector stands behind a private address: loopback is never
	// allowed, so the name resolves to a private one and the dial reaches the
	// local test server. The test certificate names example.com.
	sender.tlsConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: "example.com"}
	sender.resolve = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("10.9.8.7")}}, nil
	}
	sender.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	sender.now = func() time.Time { return time.Date(2026, 11, 29, 3, 0, 0, 0, time.UTC) }
	return sender
}

// collectorURL names the test server by a host that resolves to a private
// address (see testSender), keeping its port.
func collectorURL(server *httptest.Server) string {
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	return "https://collector.internal:" + port
}

func codeOf(t *testing.T, err error) FailureCode {
	t.Helper()
	var typed *SendError
	if !errors.As(err, &typed) {
		t.Fatalf("want a SendError, got %v", err)
	}
	return typed.Code
}

var sampleRecords = []Record{
	{ID: "11111111-1111-4111-8111-111111111111", EventType: "user.authenticated", OccurredAt: time.Date(2026, 11, 29, 2, 0, 0, 0, time.UTC), JSON: []byte(`{"id":"one"}`)},
	{ID: "22222222-2222-4222-8222-222222222222", EventType: "export.downloaded", OccurredAt: time.Date(2026, 11, 29, 2, 0, 1, 0, time.UTC), JSON: []byte(`{"id":"two"}`)},
}

func TestHTTPSSenderPostsSignedJSONLines(t *testing.T) {
	var mutex sync.Mutex
	var gotBody, gotType, gotSignature, gotTimestamp, gotFirst, gotLast, gotCount string
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		mutex.Lock()
		gotBody, gotType = string(body), request.Header.Get("Content-Type")
		gotSignature, gotTimestamp = request.Header.Get("X-BrewMDM-Signature"), request.Header.Get("X-BrewMDM-Timestamp")
		gotFirst, gotLast, gotCount = request.Header.Get("X-BrewMDM-First-Event-Id"), request.Header.Get("X-BrewMDM-Last-Event-Id"), request.Header.Get("X-BrewMDM-Event-Count")
		mutex.Unlock()
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	sender := testSender(t, server, true)
	if err := sender.Send(context.Background(), Target{Kind: KindHTTPS, Endpoint: collectorURL(server) + "/ingest"}, []byte("shared-secret"), sampleRecords); err != nil {
		t.Fatal(err)
	}
	mutex.Lock()
	defer mutex.Unlock()
	if gotBody != "{\"id\":\"one\"}\n{\"id\":\"two\"}\n" || gotType != "application/x-ndjson" || gotCount != "2" {
		t.Fatalf("body %q type %q count %q", gotBody, gotType, gotCount)
	}
	if gotFirst != sampleRecords[0].ID || gotLast != sampleRecords[1].ID {
		t.Fatalf("event id headers %q %q", gotFirst, gotLast)
	}
	if want := Signature([]byte("shared-secret"), gotTimestamp, []byte(gotBody)); gotSignature != want || len(want) != 64 {
		t.Fatalf("signature %q, want %q", gotSignature, want)
	}
	if Signature([]byte("other"), gotTimestamp, []byte(gotBody)) == gotSignature {
		t.Fatal("signature must depend on the secret")
	}
}

func TestHTTPSSenderClassifiesFailuresWithoutEchoingTheDestination(t *testing.T) {
	status := http.StatusInternalServerError
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		if status == http.StatusFound {
			writer.Header().Set("Location", "https://elsewhere.example.test/")
		}
		writer.WriteHeader(status)
		_, _ = writer.Write([]byte("SYNTHETIC-DESTINATION-BODY"))
	}))
	defer server.Close()
	sender := testSender(t, server, true)
	target := Target{Kind: KindHTTPS, Endpoint: collectorURL(server)}
	for _, test := range []struct {
		status int
		want   FailureCode
	}{{http.StatusInternalServerError, FailureServerError}, {http.StatusTooManyRequests, FailureServerError}, {http.StatusUnauthorized, FailureRejected}, {http.StatusFound, FailureRejected}, {http.StatusRequestEntityTooLarge, FailureTooLarge}} {
		status = test.status
		err := sender.Send(context.Background(), target, nil, sampleRecords)
		if codeOf(t, err) != test.want || strings.Contains(err.Error(), "SYNTHETIC") {
			t.Errorf("status %d: %v", test.status, err)
		}
	}
	// A certificate the sender does not trust.
	untrusted := NewNetSender(sender.settings, WithResolver(sender.resolve), WithDialer(sender.dial))
	if code := codeOf(t, untrusted.Send(context.Background(), target, nil, sampleRecords)); code != FailureTLS {
		t.Errorf("untrusted certificate: %s", code)
	}
	// Nothing listening.
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := listener.Addr().String()
	_ = listener.Close()
	sender.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, closed)
	}
	if code := codeOf(t, sender.Send(context.Background(), Target{Kind: KindHTTPS, Endpoint: collectorURL(server)}, nil, sampleRecords)); code != FailureUnreachable {
		t.Errorf("closed port: %s", code)
	}
}

func TestSenderRefusesPrivateAndUnsafeDestinationsByDefault(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a refused destination was contacted")
	}))
	defer server.Close()
	sender := testSender(t, server, false)
	for _, endpoint := range []string{server.URL, "https://10.1.2.3/", "https://[::1]/", "https://169.254.169.254/latest"} {
		if code := codeOf(t, sender.Send(context.Background(), Target{Kind: KindHTTPS, Endpoint: endpoint}, nil, sampleRecords)); code != FailureUnsafeDestination {
			t.Errorf("%s: %s", endpoint, code)
		}
	}
	// A name that resolves to a private address is refused after resolution.
	sender.resolve = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("192.168.0.9")}}, nil
	}
	if code := codeOf(t, sender.Send(context.Background(), Target{Kind: KindHTTPS, Endpoint: "https://logs.example.test/"}, nil, sampleRecords)); code != FailureUnsafeDestination {
		t.Errorf("private resolution: %s", code)
	}
	for _, endpoint := range []string{"http://logs.example.test/", "https://user@logs.example.test/", "https://logs.example.test/?token=x"} {
		if code := codeOf(t, sender.Send(context.Background(), Target{Kind: KindHTTPS, Endpoint: endpoint}, nil, sampleRecords)); code != FailureUnsafeDestination {
			t.Errorf("%s: %s", endpoint, code)
		}
	}
	if code := codeOf(t, sender.Send(context.Background(), Target{Kind: KindSyslogTLS, Endpoint: "127.0.0.1:6514"}, nil, sampleRecords)); code != FailureUnsafeDestination {
		t.Errorf("syslog loopback: %s", code)
	}
}

func TestSenderRefusesDummyIPv6EvenAlongsideAPublicAddress(t *testing.T) {
	settings := DefaultSettings()
	settings.AllowPrivateDestinations = true
	sender := NewNetSender(settings, WithResolver(func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("2001:4860:4860::8888")}, {IP: net.ParseIP("100:0:0:1::1")}}, nil
	}), WithDialer(func(context.Context, string, string) (net.Conn, error) {
		t.Error("a collector with a dummy IPv6 address reached the dialer")
		return nil, errors.New("unexpected dial")
	}))
	for _, target := range []Target{
		{Kind: KindHTTPS, Endpoint: "https://logs.example.test/"},
		{Kind: KindSyslogTLS, Endpoint: "logs.example.test:6514"},
	} {
		if code := codeOf(t, sender.Send(t.Context(), target, nil, sampleRecords)); code != FailureUnsafeDestination {
			t.Errorf("%s: %s", target.Kind, code)
		}
	}
}

func TestSyslogSenderWritesOctetCountedRFC5424FramesOverTLS(t *testing.T) {
	certificateServer := httptest.NewTLSServer(http.NotFoundHandler())
	defer certificateServer.Close()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", certificateServer.TLS)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	received := make(chan string, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		reader := bufio.NewReader(connection)
		var frames []string
		for {
			var length int
			if _, err := fmt.Fscanf(reader, "%d ", &length); err != nil {
				break
			}
			message := make([]byte, length)
			if _, err := io.ReadFull(reader, message); err != nil {
				break
			}
			frames = append(frames, string(message))
		}
		received <- strings.Join(frames, "\n")
	}()
	sender := testSender(t, certificateServer, true)
	sender.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
	}
	if err := sender.Send(context.Background(), Target{Kind: KindSyslogTLS, Endpoint: "collector.internal:6514"}, nil, sampleRecords); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		want := "<110>1 2026-11-29T02:00:00Z - brewmdm - user.authenticated - {\"id\":\"one\"}\n<110>1 2026-11-29T02:00:01Z - brewmdm - export.downloaded - {\"id\":\"two\"}"
		if got != want {
			t.Fatalf("frames:\n%s\nwant:\n%s", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("collector received nothing")
	}
	if got := SyslogMessage(Record{EventType: "has space", JSON: []byte("{}")}); !strings.Contains(got, " brewmdm - - - {}") {
		t.Errorf("an unusable MSGID must be NILVALUE: %s", got)
	}
}

func TestEveryRefusedAddressRangeIsRefusedAndPublicAddressesAreNot(t *testing.T) {
	for _, address := range []string{
		"0.0.0.1", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.5.5", "192.0.0.8", "192.0.2.1", "192.168.1.1",
		"198.18.0.1", "198.19.255.255", "198.51.100.7", "203.0.113.9", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "::10.0.0.1", "::8.8.8.8", "64:ff9b::a00:1", "64:ff9b::808:808", "64:ff9b:1::1", "100::1", "2001:db8::1",
		"100:0:0:1::1", "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"2002:a00:1::1", "2002:808:808::1", "fc00::1", "fd12:3456::1", "fe80::1", "fec0::1", "feff::1", "ff02::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1",
		"::ffff:0:192.0.2.1", "::ffff:0:203.0.113.9",
	} {
		if !unsafeIP(net.ParseIP(address)) {
			t.Errorf("%s must be refused", address)
		}
	}
	for _, address := range []string{"8.8.8.8", "93.184.216.34", "198.17.255.255", "198.20.0.0", "2606:4700:4700::1111", "2a00:1450:4009::65", "::ffff:8.8.8.8"} {
		if unsafeIP(net.ParseIP(address)) {
			t.Errorf("%s is public and must be allowed", address)
		}
	}
	for _, address := range []string{"2001:1::1", "2001:4860:4860::8888"} {
		if unsafeIP(net.ParseIP(address)) {
			t.Errorf("%s is public and must be allowed", address)
		}
	}
	if !unsafeIP(nil) {
		t.Error("a missing address must be refused")
	}
}

func TestNeverAllowedAddressesStayRefusedWhenPrivateDestinationsAreAllowed(t *testing.T) {
	for _, address := range []string{
		"0.0.0.1", "127.0.0.1", "127.8.9.10", "169.254.169.254", "169.254.0.1", "100.100.100.200", "192.0.0.192", "192.0.2.1",
		"198.18.0.1", "224.0.0.1", "240.0.0.1", "::", "::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "fe80::1", "fd00:ec2::254", "2002:a00:1::1", "64:ff9b::a00:1", "ff02::1",
		"100:0:0:1::1", "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"::ffff:0:192.0.2.1", "::ffff:0:203.0.113.9",
	} {
		if !refusedAddress(net.ParseIP(address), true) {
			t.Errorf("%s must be refused even with private destinations allowed", address)
		}
	}
	for _, address := range []string{"10.1.2.3", "100.64.0.1", "172.16.5.5", "192.168.1.1", "fd12:3456::1", "::ffff:10.0.0.1"} {
		if !refusedAddress(net.ParseIP(address), false) {
			t.Errorf("%s must be refused by default", address)
		}
		if refusedAddress(net.ParseIP(address), true) {
			t.Errorf("%s is private and must be allowed once an Owner allows it", address)
		}
	}
	if !refusedAddress(nil, true) {
		t.Error("a missing address must be refused")
	}
}

func TestSenderAsksThePrivatePolicyOnEveryAttemptAndRefusesLoopbackWhateverItSays(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusNoContent) }))
	defer server.Close()
	allowed, asked := false, 0
	var policyErr error
	sender := testSender(t, server, false)
	sender.privatePolicy = func(context.Context) (bool, error) {
		asked++
		return allowed, policyErr
	}
	target := Target{Kind: KindHTTPS, Endpoint: collectorURL(server)}
	if code := codeOf(t, sender.Send(context.Background(), target, nil, sampleRecords)); code != FailureUnsafeDestination {
		t.Fatalf("policy off: %s", code)
	}
	allowed = true
	if err := sender.Send(context.Background(), target, nil, sampleRecords); err != nil {
		t.Fatalf("policy on: %v", err)
	}
	policyErr = errors.New("settings unavailable")
	if code := codeOf(t, sender.Send(context.Background(), target, nil, sampleRecords)); code != FailureUnsafeDestination {
		t.Fatalf("policy unreadable must refuse: %s", code)
	}
	policyErr = nil
	for _, endpoint := range []string{server.URL, "https://[::1]/", "https://169.254.169.254/latest"} {
		if code := codeOf(t, sender.Send(context.Background(), Target{Kind: KindHTTPS, Endpoint: endpoint}, nil, sampleRecords)); code != FailureUnsafeDestination {
			t.Errorf("%s with the policy on: %s", endpoint, code)
		}
	}
	if asked != 6 {
		t.Fatalf("policy asked %d times, want once per attempt (6)", asked)
	}
}
