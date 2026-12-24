package main

import (
	"crypto/rsa"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
)

func TestDeviceWatchChecksTheServedPathAndIssuanceCutoff(t *testing.T) {
	now := time.Now()
	const day = 24 * time.Hour
	// GetCACaps is public and performs no signing or database lookup.
	identity := new(enrol.PostgresIdentityStore)
	authority := &enrol.SCEPAuthority{
		Certificate: &x509.Certificate{NotAfter: now.Add(90 * day)}, Root: new(x509.Certificate), Key: new(rsa.PrivateKey),
		RenewalWindow: 30 * day, Challenges: identity, Revocations: identity,
	}
	handler := &mdmSCEPHandler{authority: authority}
	var mode atomic.Int32
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/mdm/v1/scep?operation=GetCACaps" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Cache-Control") != "no-cache" {
			t.Errorf("unexpected probe %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch mode.Load() {
		case 1:
			w.WriteHeader(http.StatusBadGateway)
		case 2:
			http.Redirect(w, r, "/login", http.StatusFound)
		case 3:
			_, _ = w.Write([]byte("Sign in to continue"))
		default:
			handler.ServeHTTP(w, r)
		}
	}))
	defer edge.Close()
	var health nodes.LocalHealth
	routes := &httpapi.MDMRoutesConfig{SCEP: handler}
	watch := newDeviceWatch(edge.URL, routes, &health, discardLogger()).(*deviceWatch)
	watch.client.Transport = edge.Client().Transport
	watch.check(t.Context(), now.Add(-time.Second))
	if health.DevicePathUnavailable.Load() || health.IssuerRenewalDue.Load() {
		t.Fatal("unexpected initial warning")
	}
	for _, step := range []int32{1, 2, 3, 0} {
		mode.Store(step)
		watch.check(t.Context(), now)
		if health.DevicePathUnavailable.Load() != (step != 0) || !health.IssuerRenewalDue.Load() {
			t.Errorf("incorrect health for edge response %d", step)
		}
	}
	edge.Close()
	watch.check(t.Context(), now.Add(61*day))
	if !health.DevicePathUnavailable.Load() || !health.IssuerRenewalDue.Load() {
		t.Fatal("lost warning after cutoff or disconnection")
	}
	if _, ok := newDeviceWatch(edge.URL, nil, &health, discardLogger()).(idleServiceRunner); !ok {
		t.Fatal("device probe runs with MDM off")
	}
}

func TestDeviceWatchReportsMissingLocalIssuerBeforeProbingTheEdge(t *testing.T) {
	var health nodes.LocalHealth
	runner := newDeviceWatch("https://device.example.test", unavailableMDMDeviceRoutes(), &health, discardLogger())
	if _, idle := runner.(idleServiceRunner); !idle || !health.DevicePathUnavailable.Load() {
		t.Fatal("a healthy sibling behind the edge could hide a missing local issuer")
	}
}
