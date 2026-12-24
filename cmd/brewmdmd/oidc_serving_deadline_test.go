package main

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

func TestServingOIDCStepUpProviderDeadlineKeepsSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	poolHarness := startLedgerSchemaHarness(t)
	pool := poolHarness.ApplicationPool()
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}

	// Keep the serving client's deadline; the fixture changes only TLS trust
	// and whether a valid token request gets a response. Never cancel the
	// browser callback to cause the provider exchange to fail.
	providerTimeout := servingProviderClient().Timeout
	if providerTimeout <= 0 {
		t.Fatal("serving provider client has no deadline")
	}
	type refusal struct {
		stall    bool
		reached  chan struct{}
		observed chan bool // True when the client cancelled the stalled request.
	}
	var mode atomic.Pointer[refusal]
	idp := startFixtureIdentityProviderWithTokenRefusal(t, firstOwnerRedirect, "", func(writer http.ResponseWriter, request *http.Request) bool {
		current := mode.Load()
		if current == nil {
			return false // Sign-in uses the ordinary successful exchange.
		}
		close(current.reached)
		if !current.stall {
			http.Error(writer, "synthetic provider refused the exchange", http.StatusServiceUnavailable)
			current.observed <- false
			return true
		}

		// No headers or body until the client gives up. The later timer is
		// only a watchdog: if it fires, the fixture must fail, not count as
		// another successful refusal.
		watchdog := time.NewTimer(providerTimeout + 10*time.Second)
		defer watchdog.Stop()
		select {
		case <-request.Context().Done():
			current.observed <- true
		case <-watchdog.C:
			http.Error(writer, "fixture watchdog fired", http.StatusInternalServerError)
			current.observed <- false
		}
		return true
	})
	idp.server.Client().Timeout = providerTimeout
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	console := startFirstOwnerConsole(ctx, t, poolHarness, idp, servingEnvironment(idp.server.URL), func(routes *httpapi.RouterConfig) {
		routes.APITokens = &httpapi.APITokenRoutesConfig{Sessions: routes.BrowserSessions, Service: tokens, ExpectedOrigin: firstOwnerOrigin}
	})
	owner := console.signIn(oidcOnlySubject)
	const sessionPath = "/api/v1/session"
	const elevationPath = sessionPath + "/step-up"
	if status := console.call(owner, http.MethodPost, elevationPath+"/end", "{}", nil); status != http.StatusOK {
		t.Fatalf("end initial elevation: %d", status)
	}

	type sessionProof struct {
		id, userID string
		freshAt    time.Time
		generation int64
	}
	readProof := func(t *testing.T) sessionProof {
		t.Helper()
		var proof sessionProof
		if err := pool.QueryRow(ctx, `SELECT id::text, user_id::text, fresh_at, proof_generation FROM sessions WHERE revoked_at IS NULL`).Scan(
			&proof.id, &proof.userID, &proof.freshAt, &proof.generation,
		); err != nil {
			t.Fatalf("read live session proof: %v", err)
		}
		return proof
	}
	before := readProof(t)
	const mintPath = "/api/v1/access/api-tokens"
	expires := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	mintBody := `{"name":"deadline fixture","scopes":["fleet-config:export"],"expiresAt":"` + expires.Format(time.RFC3339) + `"}`
	mintRefusal := func(console *firstOwnerConsole) map[string]json.RawMessage {
		t := console.t
		t.Helper()
		mint := console.browserRequest(owner, http.MethodPost, mintPath, mintBody)
		var failure map[string]json.RawMessage
		if mint.Code != http.StatusForbidden || mint.Header().Get("Location") != "" ||
			mint.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(mint.Body.Bytes(), &failure) != nil ||
			string(failure["error"]) != `"step-up-required"` || string(failure["retryable"]) != "false" {
			t.Fatalf("protected mint: status %d, want an uncached, non-retryable 403 step-up-required without a redirect", mint.Code)
		}
		// The correlation ID must match this response's header, not the ID of
		// an earlier request. Compare the rest of the refusal unchanged.
		var requestID string
		if json.Unmarshal(failure["requestId"], &requestID) != nil || requestID == "" || requestID != mint.Header().Get("X-Request-ID") {
			t.Fatal("protected mint refusal did not carry its own request ID")
		}
		delete(failure, "requestId")
		return failure
	}
	baseline := mintRefusal(console)

	for _, test := range []struct {
		name  string
		stall bool
	}{
		{name: "ordinary-refusal"},
		{name: "deadline", stall: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			console := *console
			console.t = t
			probe := &refusal{stall: test.stall, reached: make(chan struct{}), observed: make(chan bool, 1)}
			mode.Store(probe)
			const returnNonce = "return-nonce-0123456789ab"
			begin := console.browserRequest(owner, http.MethodPost, elevationPath+"/identity-provider/start", `{"returnNonce":"`+returnNonce+`"}`)
			var attempt struct {
				AuthorizationURL string `json:"authorizationUrl"`
			}
			cookies := begin.Result().Cookies()
			if begin.Code != http.StatusOK || json.Unmarshal(begin.Body.Bytes(), &attempt) != nil || len(cookies) != 1 {
				t.Fatalf("step-up did not start: %d", begin.Code)
			}
			callback := console.providerCallback(oidcOnlySubject, attempt.AuthorizationURL, cookies[0])
			select {
			case <-probe.reached:
			default:
				t.Fatal("callback did not reach the loopback provider with a valid code and PKCE verifier")
			}
			select {
			case cancelled := <-probe.observed:
				if cancelled != test.stall {
					t.Fatal("fixture watchdog fired before the provider client cancelled the stalled token request")
				}
			case <-ctx.Done():
				t.Fatal("loopback provider did not observe the expected refusal")
			}

			// Only the popup completion is allowed, not a fresh sign-in or a
			// native prompt. Do not print a returned URL or any credentials.
			const completion = "/step-up/complete?nonce=" + returnNonce + "&result=failed"
			locations := callback.Header().Values("Location")
			if callback.Code != http.StatusSeeOther || len(locations) != 1 || locations[0] != completion ||
				callback.Header().Get("Cache-Control") != "no-store" || callback.Body.Len() != 0 {
				t.Fatalf("callback did not return the fixed, uncached popup refusal: status %d", callback.Code)
			}
			cleared := callback.Result().Cookies()
			if len(cleared) != 1 || cleared[0].Name != cookies[0].Name || cleared[0].MaxAge >= 0 || cleared[0].Value != "" {
				t.Fatal("callback did not clear only the step-up attempt cookie")
			}
			if after := readProof(t); after.id != before.id || after.userID != before.userID ||
				after.generation != before.generation || !after.freshAt.Equal(before.freshAt) {
				t.Fatal("provider refusal changed the active session or its proof")
			}
			var view struct {
				Authenticated bool   `json:"authenticated"`
				UserID        string `json:"userId"`
			}
			if status := console.call(owner, http.MethodGet, sessionPath, "", &view); status != http.StatusOK || !view.Authenticated || view.UserID != before.userID {
				t.Fatalf("original browser credentials no longer authenticate the same user: %d", status)
			}
			if refusal := mintRefusal(&console); !maps.EqualFunc(refusal, baseline, func(a, b json.RawMessage) bool {
				return bytes.Equal(a, b)
			}) {
				t.Fatal("protected mint did not keep its ordinary step-up refusal")
			}
			var sessions, grants int
			if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM api_tokens)`).Scan(&sessions, &grants); err != nil || sessions != 1 || grants != 0 {
				t.Fatalf("provider refusal or protected retry left %d sessions and %d API grants: %v", sessions, grants, err)
			}
		})
	}
	for _, path := range []string{elevationPath + "/options", elevationPath + "/verify"} {
		if status := console.call(owner, http.MethodPost, path, "{}", nil); status != http.StatusNotFound {
			t.Errorf("retired native fallback %s returned %d", path, status)
		}
	}
}
