package notification

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWebhookSenderRefusesPrivateResolvedAddressAtConnectionTime(t *testing.T) {
	sender, err := NewWebhookSender(WebhookLimits{MaximumBodyBytes: 1024, Timeout: time.Second}, []string{"example.com"}, func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.Send(context.Background(), Webhook{URL: "https://example.com/event", Key: []byte("synthetic-test-key")}, []byte(`{"event":"operation.failed"}`)); !errors.Is(err, ErrUnsafeDestination) {
		t.Fatalf("Send() error = %v, want unsafe destination", err)
	}
}

func TestWebhookSenderRefusesRedirectAndSignsBody(t *testing.T) {
	requests := 0
	key := []byte("synthetic-test-key")
	body := []byte(`{"event":"operation.failed"}`)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		received, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := time.Parse(time.RFC3339, r.Header.Get("X-BrewMDM-Timestamp")); err != nil {
			t.Errorf("timestamp is not replay-verifiable RFC3339: %q", r.Header.Get("X-BrewMDM-Timestamp"))
		}
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(r.Header.Get("X-BrewMDM-Timestamp")))
		_, _ = mac.Write([]byte("\n"))
		_, _ = mac.Write(received)
		if got := r.Header.Get("X-BrewMDM-Signature"); !hmac.Equal([]byte(got), []byte(hex.EncodeToString(mac.Sum(nil)))) {
			t.Error("signature did not verify")
		}
		w.Header().Set("Location", "https://elsewhere.example.test/redirected")
		w.WriteHeader(http.StatusFound)
	}))
	defer server.Close()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(target.Host)
	var dialed string
	sender, err := NewWebhookSender(WebhookLimits{MaximumBodyBytes: 1024, Timeout: time.Second}, []string{"example.com"}, func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.8")}}, nil
	}, func(_ context.Context, _, address string) (net.Conn, error) {
		dialed = address
		return net.Dial("tcp", target.Host)
	})
	if err != nil {
		t.Fatal(err)
	}
	sender.tlsConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	err = sender.Send(context.Background(), Webhook{URL: "https://example.com:" + port + "/event", Key: key}, body)
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("Send() error = %v, want redirect refusal", err)
	}
	if requests != 1 {
		t.Fatalf("requests = %d, want 1", requests)
	}
	if want := net.JoinHostPort("203.0.113.8", port); dialed != want {
		t.Fatalf("dial address = %q, want pinned resolved address %q", dialed, want)
	}
}

type closeObservingConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (conn *closeObservingConn) Close() error {
	err := conn.Conn.Close()
	conn.once.Do(func() { close(conn.closed) })
	return err
}

func TestWebhookSenderClosesItsConnectionAfterSend(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(target.Host)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	sender, err := NewWebhookSender(WebhookLimits{MaximumBodyBytes: 1024, Timeout: time.Second}, []string{"example.com"}, func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.8")}}, nil
	}, func(ctx context.Context, network, _ string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, target.Host)
		if err != nil {
			return nil, err
		}
		return &closeObservingConn{Conn: conn, closed: closed}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sender.tlsConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	if err := sender.Send(context.Background(), Webhook{URL: "https://example.com:" + port + "/event", Key: []byte("synthetic-test-key")}, []byte(`{"event":"operation.failed"}`)); err != nil {
		t.Fatalf("Send() error = %v", err)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("connection was not closed within one second of Send returning")
	}
}

func TestVerifyWebhookPayloadRejectsReplayOutsideWindow(t *testing.T) {
	key, body := []byte("synthetic-test-key"), []byte(`{"schemaVersion":1}`)
	now := time.Now().UTC().Truncate(time.Second)
	sender, err := NewWebhookSender(WebhookLimits{MaximumBodyBytes: 1024, Timeout: time.Second}, []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := now.Add(-ReplayWindow - time.Second).Format(time.RFC3339)
	if err := VerifyWebhookPayload(now, old, sender.SignatureAt(old, body, key), body, key); !errors.Is(err, ErrReplay) {
		t.Fatalf("VerifyWebhookPayload()=%v, want replay refusal", err)
	}
}

func TestNotificationPayloadPinsPublicWebhookSchemaV2(t *testing.T) {
	record := &EventRecordView{OccurredAt: time.Date(2026, 11, 29, 1, 2, 3, 0, time.UTC), Subject: &Ref{Kind: SubjectOperation, ID: "22222222-2222-4222-8222-222222222222"}, Related: &Ref{Kind: SubjectDevice, ID: "33333333-3333-4333-8333-333333333333"}}
	body, err := webhookPayload("operation.completed", "11111111-1111-4111-8111-111111111111", "https://console.example.test", record, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		SchemaVersion int    `json:"schemaVersion"`
		EventType     string `json:"eventType"`
		EventRecordID string `json:"eventRecordId"`
		OccurredAt    string `json:"occurredAt"`
		Subject       Ref    `json:"subject"`
		Related       Ref    `json:"related"`
		ConsoleURL    string `json:"consoleUrl"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.SchemaVersion != 2 || payload.EventType != "operation.completed" || payload.EventRecordID != "11111111-1111-4111-8111-111111111111" ||
		payload.OccurredAt != "2026-11-29T01:02:03Z" || payload.Subject != *record.Subject || payload.Related != *record.Related ||
		payload.ConsoleURL != "https://console.example.test/settings/notifications?recordId=11111111-1111-4111-8111-111111111111" {
		t.Fatalf("public webhook payload = %#v", payload)
	}
	// The v2 body is what the receiver verifies: the signature covers every field.
	sender := &WebhookSender{}
	key, now := []byte("synthetic-signing-key"), time.Now().UTC()
	stamp := now.Format(time.RFC3339)
	if err := VerifyWebhookPayload(now, stamp, sender.SignatureAt(stamp, body, key), body, key); err != nil {
		t.Fatalf("v2 signature = %v", err)
	}
	tampered := append([]byte(nil), body...)
	tampered[len(tampered)-3] ^= 1
	if err := VerifyWebhookPayload(now, stamp, sender.SignatureAt(stamp, body, key), tampered, key); err == nil {
		t.Fatal("tampered v2 body verified")
	}
}

// The transport error is a closed classification: whatever text the underlying
// failure carries, none of it reaches the result.
func TestClassifyTransportErrorIsClosedAndNeverForwardsText(t *testing.T) {
	const secret = "SYNTHETICSECRETSIG0123456789"
	urlText := "https://prod-00.example.test/workflows/x?api-version=1&sp=%2Ftriggers&sig=" + secret
	for _, test := range []struct {
		name  string
		cause error
		class string
	}{
		{"url error with full url", &url.Error{Op: "Post", URL: urlText, Err: errors.New("boom " + urlText)}, "transport"},
		{"single query parameter", errors.New("failed sig=" + secret), "transport"},
		{"re-encoded url", errors.New("https%3A%2F%2Fprod-00.example.test%2Fx%3Fsig%3D" + secret), "transport"},
		{"dial", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused " + secret)}, "connect"},
		{"dns", &net.DNSError{Err: "no such host " + secret, Name: "prod-00.example.test"}, "dns"},
		{"timeout", &url.Error{Op: "Post", URL: urlText, Err: context.DeadlineExceeded}, "timeout"},
		{"canceled", &url.Error{Op: "Post", URL: urlText, Err: context.Canceled}, "canceled"},
		{"tls", &url.Error{Op: "Post", URL: urlText, Err: x509.UnknownAuthorityError{}}, "tls"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := classifyTransportError(test.cause, "prod-00.example.test")
			want := "deliver notification webhook: " + test.class + " (prod-00.example.test)"
			if err.Error() != want || !errors.Is(err, ErrTransport) {
				t.Fatalf("classifyTransportError() = %q, want %q", err, want)
			}
			if test.class == "timeout" && !errors.Is(err, context.DeadlineExceeded) || test.class == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("%s lost its context identity", test.class)
			}
		})
	}
}
