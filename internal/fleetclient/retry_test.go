package fleetclient

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func TestOneWireAttemptHTTP1(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/warm" {
			_, _ = w.Write([]byte("warm"))
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		if attempts.Add(1) == 1 {
			connection, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = connection.Close()
			return
		}
		w.WriteHeader(503)
	}))
	defer server.Close()
	transport := server.Client().Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	client, err := New(server.URL, "fixture-token", transport)
	if err != nil {
		t.Fatal(err)
	}
	// Warm the transport owned by the pre-repair Client. Go retries an apply
	// with Idempotency-Key/GetBody after this reused connection receives EOF.
	response, err := client.http.Get(server.URL + "/warm")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var result any
	if err = client.post(ctx, "apply", map[string]string{"fixture": "exact-body"}, "fixture-idempotency-key", &result); err == nil {
		t.Fatal("failure unexpectedly succeeded")
	}
	if attempts.Load() != 1 {
		t.Fatalf("one explicit operation made %d wire attempts", attempts.Load())
	}
}

func TestOneWireAttemptWhenTLSOffersHTTP2(t *testing.T) {
	var attempts, h1, h2 atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h1.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		attempts.Add(1)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = connection.Close()
	}))
	server.EnableHTTP2 = true
	server.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){"h2": func(_ *http.Server, connection *tls.Conn, _ http.Handler) {
		defer func() { _ = connection.Close() }()
		_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(connection, preface); err != nil {
			return
		}
		if string(preface) != http2.ClientPreface {
			t.Error("unexpected H2 preface")
			return
		}
		h2.Add(1)
		framer := http2.NewFramer(connection, connection)
		if err := framer.WriteSettings(); err != nil {
			return
		}
		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				return
			}
			switch frame := frame.(type) {
			case *http2.SettingsFrame:
				if !frame.IsAck() {
					_ = framer.WriteSettingsAck()
				}
			case *http2.DataFrame:
				if frame.StreamEnded() {
					attempts.Add(1)
					_ = framer.WriteRSTStream(frame.StreamID, http2.ErrCodeRefusedStream)
				}
			case *http2.HeadersFrame:
				if frame.StreamEnded() {
					attempts.Add(1)
					_ = framer.WriteRSTStream(frame.StreamID, http2.ErrCodeRefusedStream)
				}
			}
		}
	}}
	server.StartTLS()
	defer server.Close()
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.ForceAttemptHTTP2 = true
	defer transport.CloseIdleConnections()
	client, err := New(server.URL, "fixture-token", transport)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var result any
	err = client.post(ctx, "plan", map[string]string{"fixture": strings.Repeat("body", 100)}, "", &result)
	if err == nil {
		t.Fatal("failure unexpectedly succeeded")
	}
	if attempts.Load() != 1 {
		t.Fatalf("one explicit operation made %d wire attempts (h1=%d h2=%d)", attempts.Load(), h1.Load(), h2.Load())
	}
	if h2.Load() != 0 || h1.Load() != 1 {
		t.Fatalf("single-attempt policy negotiated h1=%d h2=%d", h1.Load(), h2.Load())
	}
}
