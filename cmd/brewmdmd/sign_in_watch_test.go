package main

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestSignInWatchObservesDiscoveryAndRecoversWithoutRebinding(t *testing.T) {
	var logs bytes.Buffer
	ctx := obs.WithLogger(t.Context(), slog.New(slog.NewTextHandler(&logs, nil)))
	var refuse atomic.Bool
	provider := &fixtureIdentityProvider{}
	provider.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/.well-known/openid-configuration" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("expected an anonymous discovery read only")
		}
		if refuse.Load() {
			http.Error(w, "private failure", http.StatusServiceUnavailable)
			return
		}
		provider.serve(w, r)
	}))
	defer provider.server.Close()
	h := startLedgerSchemaHarness(t)
	deps := oidcOnlyFixtureDependencies(ctx, t, h, oidcOnlyEnvironment(provider.server.URL), provider.server.Client())
	deps.emailSender = &oidcOnlyMail{}
	services, err := newOIDCOnlyServices(ctx, deps)
	if err != nil {
		t.Fatal(err)
	}
	watch := services.signInWatch
	watch.check(ctx)
	if watch.failed.Load() {
		t.Fatal("valid discovery marked unavailable")
	}
	refuse.Store(true)
	watch.check(ctx)
	watch.check(ctx)
	if !watch.failed.Load() || strings.Count(logs.String(), "Check the sign-in provider") != 1 || strings.Contains(logs.String(), "private failure") || strings.Contains(logs.String(), provider.server.URL) {
		t.Fatalf("discovery failure: %s", logs.String())
	}
	refuse.Store(false)
	watch.check(ctx)
	if watch.failed.Load() || strings.Count(logs.String(), "Sign-in provider discovery recovered") != 1 {
		t.Fatalf("recovery: %s", logs.String())
	}
}
