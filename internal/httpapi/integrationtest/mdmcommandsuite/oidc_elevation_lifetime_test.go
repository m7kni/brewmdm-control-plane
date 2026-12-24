package mdmcommandsuite

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOIDCElevationRoutesDoNotExtendTheBrowserSession(t *testing.T) {
	t.Parallel()
	h := startLedgerSchemaHarness(t)
	provider := newOIDCOnlyProvider(t)
	browser := &oidcOnlyBrowser{t: t, console: oidcOnlyConsole(t, h, provider), cookies: map[string]*http.Cookie{}}
	if status := browser.signIn(provider, "break-glass-subject", true); status != http.StatusSeeOther {
		t.Fatalf("synthetic sign-in = %d", status)
	}

	// Start with an open proof window and an idle deadline that ends before it.
	// The background sidebar read should report that deadline, not move it.
	oidcExec(t, h, `UPDATE sessions SET fresh_at = clock_timestamp(), idle_expires_at = clock_timestamp() + interval '1 minute'`)
	type activity struct{ idle, absolute, lastSeen time.Time }
	readActivity := func(t *testing.T) (state activity) {
		t.Helper()
		err := h.ApplicationPool().QueryRow(t.Context(), `SELECT idle_expires_at, absolute_expires_at, last_seen_at FROM sessions`).Scan(&state.idle, &state.absolute, &state.lastSeen)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	for _, route := range []struct {
		name, method, path string
	}{
		{"sidebar status", http.MethodGet, "/api/v1/session/step-up"},
		{"provider start", http.MethodPost, "/api/v1/session/step-up/identity-provider/start"},
		{"End now", http.MethodPost, "/api/v1/session/step-up/end"},
	} {
		t.Run(route.name, func(t *testing.T) {
			before := readActivity(t)
			response := browser.api(route.method, route.path)
			if response.Code != http.StatusOK {
				t.Fatalf("%s returned %d", route.name, response.Code)
			}
			if after := readActivity(t); !after.idle.Equal(before.idle) || !after.absolute.Equal(before.absolute) || !after.lastSeen.Equal(before.lastSeen) {
				t.Errorf("%s changed the session idle deadline, absolute deadline or last activity", route.name)
			}
			if route.method == http.MethodGet && !strings.Contains(response.Body.String(), before.idle.UTC().Format(time.RFC3339Nano)) {
				t.Error("sidebar status did not cap elevated access at the original idle deadline")
			}
			if route.name == "End now" && !strings.Contains(response.Body.String(), `"elevatedUntil":null`) {
				t.Error("End now did not close the elevation window")
			}
		})
	}

	// Normal session activity can still renew its idle deadline.
	before := readActivity(t)
	if response := browser.api(http.MethodPost, "/api/v1/session/refresh"); response.Code != http.StatusOK {
		t.Fatalf("ordinary refresh = %d", response.Code)
	}
	if after := readActivity(t); !after.idle.After(before.idle) || !after.absolute.Equal(before.absolute) {
		t.Fatal("ordinary refresh did not extend only the idle deadline")
	}
}
