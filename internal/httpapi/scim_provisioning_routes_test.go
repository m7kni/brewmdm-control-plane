package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
)

// The mounted SCIM user routes for directory provisioning (#1667 AC2): a
// SCIM-first create binds one roleless actor to the exact subject of the
// active connection, and the reserved emergency subject and a removed
// tombstone are refused with a SCIM uniqueness conflict, never as unavailable.
func TestSCIMRoutesProvisionFirstAndRefuseReservedOrRemovedSubjectsWithAConflict(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startSCIMRouteHarness(t)
	actor, _, _, _ := seedSCIMRouteIdentities(ctx, t, harness)
	service, err := scim.NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	token, err := service.RotateBearer(ctx, actor.session)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountSCIMRoutes(router, &SCIMRoutesConfig{Service: service, Sessions: actor, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := harness.ApplicationPool().QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return n
	}
	userBody := func(subject string) string {
		return `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"` + subject + `","userName":"` + subject + `@example.test","active":true}`
	}

	// SCIM-first: the create precedes any sign-in and binds exactly one actor
	// and one identity in the active namespace, with no console role (#1589).
	users := count(`SELECT count(*) FROM users`)
	created := performSCIMRoute(router, http.MethodPost, "/scim/v2/Users", userBody("directory-first"), "Bearer "+token)
	if created.Code != http.StatusCreated {
		t.Fatalf("SCIM-first create status=%d body=%s", created.Code, created.Body.String())
	}
	var resource struct {
		ID         string `json:"id"`
		ExternalID string `json:"externalId"`
		Active     bool   `json:"active"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &resource); err != nil || resource.ExternalID != "directory-first" || !resource.Active {
		t.Fatalf("SCIM-first resource = %+v, %v", resource, err)
	}
	if count(`SELECT count(*) FROM users`) != users+1 {
		t.Fatal("SCIM-first create did not add exactly one actor")
	}
	if count(`SELECT count(*) FROM scim_identities s JOIN oidc_identities i ON i.id = s.oidc_identity_id JOIN oidc_connections c ON c.id = i.connection_id AND c.state = 'active' JOIN users u ON u.id = s.user_id WHERE s.id = $1::uuid AND i.subject = 'directory-first' AND i.issuer = c.issuer AND NOT EXISTS(SELECT FROM access_assignments WHERE user_id=u.id) AND u.state = 'active'`, resource.ID) != 1 {
		t.Fatal("SCIM-first create is not one roleless actor bound to the exact subject of the active connection")
	}
	if count(`SELECT count(*) FROM sessions s JOIN scim_identities i ON i.user_id = s.user_id WHERE i.id = $1::uuid`, resource.ID) != 0 {
		t.Fatal("SCIM-first create minted a session")
	}
	fetched := performSCIMRoute(router, http.MethodGet, "/scim/v2/Users/"+resource.ID, "", "Bearer "+token)
	if fetched.Code != http.StatusOK || !strings.Contains(fetched.Body.String(), `"externalId":"directory-first"`) {
		t.Fatalf("read back the SCIM-first user: status=%d body=%s", fetched.Code, fetched.Body.String())
	}

	// The reserved emergency subject and a removed tombstone are conflicts.
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO oidc_emergency_selectors (connection_id,subject,claim_name,generation,updated_at) SELECT id,'reserved-subject','emergency',1,clock_timestamp() FROM oidc_connections WHERE state='active'`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH removed AS (INSERT INTO users (state,disabled_at,removed_at) VALUES ('disabled',clock_timestamp(),clock_timestamp()) RETURNING id) INSERT INTO oidc_identities (connection_id,issuer,subject,user_id,state,disabled_at) SELECT c.id,c.issuer,'removed-subject',removed.id,'disabled',clock_timestamp() FROM oidc_connections c, removed WHERE c.state='active'`); err != nil {
		t.Fatal(err)
	}
	before, identities := count(`SELECT count(*) FROM users`), count(`SELECT count(*) FROM scim_identities`)
	for _, subject := range []string{"reserved-subject", "removed-subject"} {
		refused := performSCIMRoute(router, http.MethodPost, "/scim/v2/Users", userBody(subject), "Bearer "+token)
		if refused.Code != http.StatusConflict || !strings.Contains(refused.Body.String(), `"scimType":"uniqueness"`) {
			t.Fatalf("%s: status=%d body=%s, want a SCIM uniqueness conflict", subject, refused.Code, refused.Body.String())
		}
		if strings.Contains(refused.Body.String(), subject) {
			t.Fatalf("%s: the refusal echoes the subject: %s", subject, refused.Body.String())
		}
	}
	if count(`SELECT count(*) FROM users`) != before || count(`SELECT count(*) FROM scim_identities`) != identities {
		t.Fatal("a refused create left a user or SCIM identity behind")
	}
	if count(`SELECT count(*) FROM users WHERE removed_at IS NOT NULL AND state = 'disabled'`) != 1 {
		t.Fatal("a refused create reinstated the tombstone")
	}
}
