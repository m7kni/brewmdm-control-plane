package fleetbrewfilesuite

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

func TestAPITokenMintRejectsAmbiguousBrowserRequest(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(*agentKit, *httpapi.RouterConfig) {})
	const collection = "/api/v1/access/api-tokens"
	expiry := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	mint := fmt.Sprintf(`{"name":"Browser token","scopes":["agent:operations"],"expiresAt":%q}`, expiry)
	revoke := collection + "/" + kit.grant.Token.ID
	before := kit.snapshot("api_tokens", "api_token_scopes", "api_token_audit_events")
	for _, tc := range []struct {
		name, method, path, body string
		withAuthorization        bool
	}{
		{"duplicate scopes", http.MethodPost, collection, fmt.Sprintf(`{"name":"Browser token","scopes":["fleet-config:export"],"scopes":["agent:operations"],"expiresAt":%q}`, expiry), false},
		{"case alias", http.MethodPost, collection, fmt.Sprintf(`{"name":"Browser token","Name":"Other name","scopes":["agent:operations"],"expiresAt":%q}`, expiry), false},
		{"authorisation on mint", http.MethodPost, collection, mint, true},
		{"authorisation on revoke", http.MethodDelete, revoke, "", true},
		{"untyped body on revoke", http.MethodDelete, revoke, "{}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := kit.request(tc.method, tc.path, tc.body, "")
			addBrowserSessionCredentials(r, kit.session, kit.csrf)
			r.Header.Set("Origin", agentKitOrigin)
			r.Header.Set("Sec-Fetch-Mode", "cors")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			if tc.withAuthorization {
				// Presence alone is invalid on these browser mutations.
				r.Header.Set("Authorization", "Bearer placeholder")
			}
			if tc.method == http.MethodDelete {
				r.Header.Del("Content-Type")
			}
			if w := kit.serve(r); w.Code != http.StatusBadRequest {
				t.Errorf("got %d, want 400", w.Code)
			}
		})
	}
	kit.unchanged(before)
	if w := kit.console(http.MethodPost, collection, mint, ""); w.Code != http.StatusCreated {
		t.Errorf("unambiguous browser mint got %d, want 201", w.Code)
	}
	if w := kit.console(http.MethodDelete, revoke, "", ""); w.Code != http.StatusNoContent {
		t.Errorf("unambiguous browser revoke got %d, want 204", w.Code)
	}
}
