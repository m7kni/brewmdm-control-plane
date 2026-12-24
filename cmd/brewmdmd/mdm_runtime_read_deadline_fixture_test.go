package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkinlimits"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

type runtimeDeadlineObserver struct{}

func (runtimeDeadlineObserver) RequestCompleted(context.Context, obs.RequestEvent) {}

// The enabled production issuer refuses a query before reading any body. Its
// keep-alive drain still belongs to the ORIGINAL operation budget, including
// net/http's finishRequest after the handler returns. No Connection: close,
// Expect or test-server deadline is installed on either request below.
func TestMDMProductionEarlyRefusalKeepAliveDeadlineFixture(t *testing.T) {
	f := newRuntimeADEFixture(t)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: databaseReadiness{pool: f.pool}, Observe: runtimeDeadlineObserver{}, MDM: f.routes})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	defer server.Close()
	address := server.Listener.Addr().String()
	// An ordinary complete refusal must drain/reuse the same HTTP/1.1 socket,
	// not solve the attack by disabling keep-alive for every request.
	normal, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = normal.Close() }()
	if err := normal.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(normal)
	if _, err := fmt.Fprint(normal, "POST /mdm/v1/ade/enroll?profile=caller-selected HTTP/1.1\r\nHost: local.invalid\r\nContent-Length: 1\r\n\r\nx"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusBadRequest || response.Close || len(body) != 0 {
		t.Fatalf("ordinary refusal disabled keep-alive: status=%d close=%t bytes=%d err=%v", response.StatusCode, response.Close, len(body), err)
	}
	if _, err := fmt.Fprint(normal, "GET /healthz HTTP/1.1\r\nHost: local.invalid\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err = http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("ordinary refusal did not reuse socket: %v", err)
	}
	_, err = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || response.Close {
		t.Fatalf("reused socket status=%d close=%t err=%v", response.StatusCode, response.Close, err)
	}
	if err := normal.Close(); err != nil {
		t.Fatal(err)
	}

	stalled, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stalled.Close() }()
	started := time.Now()
	budget := checkinlimits.MaximumOperationDuration()
	if err := stalled.SetReadDeadline(started.Add(budget + 3*time.Second)); err != nil {
		t.Fatal(err)
	}
	// The declared byte is deliberately withheld. The handler rejects the query
	// immediately; the client watchdog must not be what releases server drain.
	if _, err := fmt.Fprint(stalled, "POST /mdm/v1/ade/enroll?profile=caller-selected HTTP/1.1\r\nHost: local.invalid\r\nContent-Length: 1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err = http.ReadResponse(bufio.NewReader(stalled), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("early-refusal keep-alive drain outlived original operation budget: %v", err)
	}
	body, err = io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusBadRequest || !response.Close || len(body) != 0 {
		t.Fatalf("stalled refusal did not terminate without output: status=%d close=%t bytes=%d err=%v", response.StatusCode, response.Close, len(body), err)
	}
	t.Logf("early-refusal drain/teardown completed in %s; ordinary refusal reused its HTTP/1.1 socket", time.Since(started))
}

// Real TCP body-read proof of the original default operation budget, through
// the real production router/logging wrapper. No test-server deadline/middleware
// is installed. The client timeout is merely a watchdog beyond that budget.
func TestMDMProductionNetworkReadDeadlineFixture(t *testing.T) {
	verifier, err := mdmboundary.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	ingress := mdmOperationHandler(checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: checkin.NewPostgresService(nil, nil)}))
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: databaseReadiness{}, Observe: runtimeDeadlineObserver{}, MDM: &httpapi.MDMRoutesConfig{CheckIn: ingress, Connect: http.NotFoundHandler(), SCEP: http.NotFoundHandler()}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	defer server.Close()
	conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	budget := checkinlimits.MaximumOperationDuration()
	if err := conn.SetReadDeadline(time.Now().Add(budget + 3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprint(conn, "PUT /mdm/v1/checkin HTTP/1.1\r\nHost: local.invalid\r\nContent-Length: 1\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPut})
	if err != nil {
		t.Fatalf("production operation timer did not interrupt blocked network body read: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	// net/http cancels the original caller context on the transport read error.
	// Preserve the existing logger's 499-attribution/zero-wire-output guard.
	if err != nil || response.StatusCode != http.StatusOK || len(body) != 0 {
		t.Fatalf("native cancelled-read suppression status=%d bytes=%d err=%v", response.StatusCode, len(body), err)
	}
}
