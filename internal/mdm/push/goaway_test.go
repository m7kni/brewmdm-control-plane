package push

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/micromdm/nanomdm/push"
	"github.com/micromdm/nanomdm/push/nanopush"
	"golang.org/x/net/http2"
)

func TestServerGOAWAYIsRetryAndHTTP2Telemetry(t *testing.T) {
	err := serverGOAWAYError(t)
	if got := classifyProviderError(err); got != OutcomeRetry {
		t.Fatalf("classifyProviderError(server GOAWAY) = %q; want %q (error type %T: %v)", got, OutcomeRetry, err, err)
	}
	//nolint:staticcheck // SA1019: x/net exposes no supported replacement for asserting the typed server GOAWAY error that preserves the retry contract.
	var goAway http2.GoAwayError
	if !errors.As(err, &goAway) {
		t.Fatalf("server GOAWAY did not preserve http2.GoAwayError: %T: %v", err, err)
	}

	var logs bytes.Buffer
	id := uuid.New()
	recordAttempt(obs.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&logs, nil))), Enrolment{ID: id}, OutcomeRetry, err)
	var record map[string]any
	if decodeErr := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &record); decodeErr != nil {
		t.Fatalf("decode telemetry: %v; logs=%q", decodeErr, logs.String())
	}
	if got := record["error.type"]; got != "http2" {
		t.Fatalf("telemetry cause = %q; want http2 (error type %T: %v)", got, err, err)
	}
}

// The whole send path, not only the classifier: nanopush sits between the HTTP/2
// transport and the classifier, and v0.9.0 panics when it sees the typed error.
func TestServerGOAWAYThroughTheDefaultProviderIsRetry(t *testing.T) {
	certificate := fixtureCertificate(t, 98)
	root, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatalf("parse test certificate: %v", err)
	}
	provider, err := closingFactory{}.NewPushProvider(certificate)
	if err != nil {
		t.Fatalf("new provider: %v", err)
	}
	closing, ok := provider.(closingProvider)
	if !ok {
		t.Fatalf("default provider is %T", provider)
	}
	var transport *http.Transport
	switch wrapped := closing.client.Transport.(type) {
	case goAwayTransport:
		transport = wrapped.Transport
	case *http.Transport:
		transport = wrapped
	default:
		t.Fatalf("default provider transport is %T", wrapped)
	}
	serverErrors := make(chan error, 1)
	transport.Proxy = nil
	transport.DialTLSContext = goAwayDialer(certificate, root, serverErrors)
	defer closing.CloseIdleConnections()

	recorder := &recordingOutcomeRecorder{}
	client := NewClientWithRecorder("com.apple.mgmt.instance", &recordingCredentialLoader{}, nil, recorder)
	enrolment := Enrolment{ID: uuid.New(), Enabled: true, Topic: "com.apple.mgmt.instance", PushMagic: "magic", TokenHex: "ab"}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	outcome, sendErr := client.sendVia(ctx, enrolment, func(context.Context) (push.PushProvider, error) { return provider, nil })
	select {
	case serverErr := <-serverErrors:
		if serverErr != nil {
			t.Fatalf("server: %v", serverErr)
		}
	case <-ctx.Done():
		t.Fatalf("the send never reached the server: %v, cause: %v", sendErr, errors.Unwrap(sendErr))
	}
	if outcome != OutcomeRetry {
		t.Fatalf("outcome = %q; want %q (error: %v, cause: %v)", outcome, OutcomeRetry, sendErr, errors.Unwrap(sendErr))
	}
	if isProviderReply(sendErr) {
		t.Fatal("a GOAWAY counted as an APNs reply for the token")
	}
	if len(recorder.outcomes) != 0 {
		t.Fatalf("a GOAWAY recorded incidents: %v", recorder.outcomes)
	}

	var logs bytes.Buffer
	recordAttempt(obs.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&logs, nil))), enrolment, outcome, sendErr)
	var record map[string]any
	if decodeErr := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &record); decodeErr != nil {
		t.Fatalf("decode telemetry: %v; logs=%q", decodeErr, logs.String())
	}
	if record["error.type"] != "http2" || record["error.stage"] != "response" {
		t.Fatalf("telemetry = %v; want error.type http2 at stage response", record)
	}
}

func TestNanopushJSONErrorRemainsAPNSTelemetry(t *testing.T) {
	err := fmt.Errorf("push HTTP status: 503: %w", &nanopush.JSONPushError{Reason: "ServiceUnavailable"})
	if got := classifyProviderError(err); got != OutcomeRetry {
		t.Fatalf("classifyProviderError(nanopush JSON error) = %q; want %q", got, OutcomeRetry)
	}

	var logs bytes.Buffer
	recordAttempt(obs.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&logs, nil))), Enrolment{ID: uuid.New()}, OutcomeRetry, err)
	var record map[string]any
	if decodeErr := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &record); decodeErr != nil {
		t.Fatalf("decode telemetry: %v; logs=%q", decodeErr, logs.String())
	}
	if got := record["error.type"]; got != "apns" {
		t.Fatalf("telemetry cause = %q; want apns", got)
	}
}

func serverGOAWAYError(t *testing.T) error {
	t.Helper()
	certificate := fixtureCertificate(t, 99)
	root, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatalf("parse test certificate: %v", err)
	}
	serverErrors := make(chan error, 1)
	client := &http.Client{Transport: &http.Transport{DialTLSContext: goAwayDialer(certificate, root, serverErrors)}}
	if err := nanopush.ForceHTTP2(client); err != nil {
		t.Fatalf("force HTTP/2: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://push.test/3/device/test", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	response, err := client.Do(request)
	if response != nil {
		_ = response.Body.Close()
	}
	if serverErr := <-serverErrors; serverErr != nil {
		t.Fatalf("server: %v", serverErr)
	}
	if err == nil {
		t.Fatal("client request succeeded after server GOAWAY")
	}
	return err
}

// goAwayDialer connects to an in-memory server that reads one whole request,
// answers it with GOAWAY and closes the connection.
func goAwayDialer(certificate *tls.Certificate, root *x509.Certificate, serverErrors chan<- error) func(context.Context, string, string) (net.Conn, error) {
	roots := x509.NewCertPool()
	roots.AddCert(root)
	clientTLSConfig := &tls.Config{RootCAs: roots, ServerName: "push.test", NextProtos: []string{"h2"}}
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		server, client := net.Pipe()
		go func() {
			serverErr := sendServerGOAWAY(tls.Server(server, &tls.Config{Certificates: []tls.Certificate{*certificate}, NextProtos: []string{"h2"}}))
			_ = server.Close()
			select {
			case serverErrors <- serverErr:
			default:
			}
		}()
		tlsClient := tls.Client(client, clientTLSConfig)
		if err := tlsClient.HandshakeContext(ctx); err != nil {
			_ = client.Close()
			return nil, err
		}
		return tlsClient, nil
	}
}

func sendServerGOAWAY(connection *tls.Conn) error {
	if err := connection.Handshake(); err != nil {
		return err
	}
	reader := bufio.NewReader(connection)
	if _, err := io.ReadFull(reader, make([]byte, len(http2.ClientPreface))); err != nil {
		return err
	}
	framer := http2.NewFramer(connection, reader)
	frame, err := framer.ReadFrame()
	if err != nil {
		return err
	}
	if _, ok := frame.(*http2.SettingsFrame); !ok {
		return &unexpectedHTTP2Frame{frame: frame}
	}
	if err := framer.WriteSettings(); err != nil {
		return err
	}
	if _, err := framer.ReadFrame(); err != nil {
		return err
	}
	for {
		frame, err = framer.ReadFrame()
		if err != nil {
			return err
		}
		// Wait for the end of the request: a client still writing its body could
		// report the closed connection instead of the GOAWAY.
		var ended bool
		switch frame := frame.(type) {
		case *http2.HeadersFrame:
			ended = frame.StreamEnded()
		case *http2.DataFrame:
			ended = frame.StreamEnded()
		}
		if ended {
			go func() {
				for {
					if _, err := framer.ReadFrame(); err != nil {
						return
					}
				}
			}()
			return framer.WriteGoAway(1, http2.ErrCodeNo, nil)
		}
	}
}

type unexpectedHTTP2Frame struct{ frame http2.Frame }

func (err *unexpectedHTTP2Frame) Error() string {
	return "unexpected HTTP/2 frame: " + err.frame.Header().String()
}
