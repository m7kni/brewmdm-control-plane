package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
)

// Starting a sign-in needs no credential and spends a budget that everyone
// shares. One client must not be able to spend it for the others, whether it
// reaches the server directly or through a trusted proxy.
func TestOneSourceCannotSpendEveryonesSignInBudget(t *testing.T) {
	t.Parallel()
	const proxy, direct = "10.89.0.2:40000", "198.51.100.200:40000"
	for name, client := range map[string]func(address string) (peer, header string){
		"direct":        func(address string) (string, string) { return address + ":40000", "" },
		"trusted proxy": func(address string) (string, string) { return proxy, address },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
			defer cancel()
			harness, idp := startLedgerSchemaHarness(t), newFixtureIdentityProvider(t)
			values := oidcOnlyEnvironment(idp.server.URL)
			values["BREWMDM_TRUSTED_PROXY_CIDRS"] = "10.89.0.0/28"
			values["BREWMDM_CLIENT_ADDRESS_HEADER"] = "Cf-Connecting-Ip"
			seedOrdinaryOIDCOwner(ctx, t, harness, idp)
			inputs, err := config.LoadOIDCStartupTrust(environmentLookup(values))
			if err != nil {
				t.Fatal(err)
			}
			trust, err := oidc.NewStartupTrust(inputs)
			if err != nil {
				t.Fatal(err)
			}
			pool := harness.ApplicationPool()
			if _, err := oidc.PreflightStartupBinding(ctx, pool, trust, idp.server.Client()); err != nil {
				t.Fatal(err)
			}
			if _, err := oidc.ApplyStartupBinding(ctx, pool, trust, audit.NewPostgresAppender()); err != nil {
				t.Fatal(err)
			}
			process, err := startOIDCOnly(ctx, t, harness, values, idp.server.Client())
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := config.Load(environmentLookup(values))
			if err != nil {
				t.Fatal(err)
			}
			server, err := newHTTPServer(loaded, "", process.handler, httpapi.DeviceHostGateObservability{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			start := func(peer, header string) int {
				request := httptest.NewRequestWithContext(ctx, http.MethodGet, firstOwnerOrigin+"/api/v1/auth/oidc/start", nil)
				request.RemoteAddr = peer
				request.Header.Set("Sec-Fetch-Site", "same-origin")
				request.Header.Set("Sec-Fetch-Mode", "navigate")
				request.Header.Set("Sec-Fetch-Dest", "document")
				if header != "" {
					request.Header.Set("Cf-Connecting-Ip", header)
				}
				recorder := httptest.NewRecorder()
				server.Handler.ServeHTTP(recorder, request)
				return recorder.Code
			}
			const attempts = signInStartsPerSource + 20
			peer, header := client("192.0.2.66")
			refused := 0
			for range attempts {
				if start(peer, header) == http.StatusTooManyRequests {
					refused++
				}
			}
			if refused == 0 {
				t.Fatalf("one source made %d sign-in starts and none was refused", attempts)
			}
			if code := start(client("203.0.113.9")); code != http.StatusSeeOther {
				t.Fatalf("another source's sign-in start = %d after one source's %d, want 303", code, attempts)
			}
			// A peer that is no trusted proxy does not get to name its source.
			refused = 0
			for i := range attempts {
				forged := "203.0.113." + string(rune('1'+i%9))
				if start(direct, forged) == http.StatusTooManyRequests {
					refused++
				}
			}
			if refused == 0 {
				t.Fatal("an untrusted peer escaped its budget by naming other sources")
			}
		})
	}
}
