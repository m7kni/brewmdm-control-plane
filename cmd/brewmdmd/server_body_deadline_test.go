package main

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// TestHTTPServerBoundsStalledRequestBody proves the final server assembly
// releases a handler whose request body stalls, after the default base
// allowance. It takes about 30 seconds, so it runs in parallel.
func TestHTTPServerBoundsStalledRequestBody(t *testing.T) {
	t.Parallel()
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	meters := sdkmetric.NewMeterProvider()
	traces := sdktrace.NewTracerProvider()
	t.Cleanup(func() { _ = meters.Shutdown(t.Context()); _ = traces.Shutdown(t.Context()) })
	gateway, err := obs.NewGatewayWithProviders(logger, obs.Resource{ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo}, meters, traces)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		err     error
		elapsed time.Duration
	}
	released := make(chan result, 1)
	router := chi.NewRouter()
	router.Post("/api/v1/auth/sign-in", func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		_, err := io.ReadAll(io.LimitReader(r.Body, 1<<10))
		released <- result{err, time.Since(started)}
		w.WriteHeader(http.StatusBadRequest)
	})
	server, err := newHTTPServer(config.Config{}, "", router, httpapi.DeviceHostGateObservability{Logger: logger, Observe: gateway}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if server.ReadTimeout != 0 || server.WriteTimeout != 0 {
		t.Fatalf("server read/write timeouts = %v/%v, want none: a server-wide ReadTimeout cancels long-polls", server.ReadTimeout, server.WriteTimeout)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	// Declare two bytes, send one, then say nothing more.
	if _, err := io.WriteString(conn, "POST /api/v1/auth/sign-in HTTP/1.1\r\nHost: console.example.test\r\nContent-Length: 2\r\n\r\n{"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-released:
		base := httpapi.DefaultBodyReadLimits().Base
		if !errors.Is(got.err, os.ErrDeadlineExceeded) {
			t.Fatalf("body read error = %v, want a deadline timeout", got.err)
		}
		if got.elapsed < base-5*time.Second || got.elapsed > base+30*time.Second {
			t.Fatalf("stalled body released after %v, want about the %v base allowance", got.elapsed, base)
		}
	case <-time.After(2 * time.Minute):
		t.Fatal("a stalled request body was never released: the body read deadline is not composed into newHTTPServer")
	}
}
