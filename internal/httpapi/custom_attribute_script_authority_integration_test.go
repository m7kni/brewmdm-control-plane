package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
)

// Admins and Owners publish attribute scripts; Operators do not. An agent
// credential acts only while the person who issued it holds scripts.manage.
func TestCustomAttributeScriptPublishAuthority(t *testing.T) {
	ctx, h := t.Context(), startAPITokenHarness(t)
	pool := h.ApplicationPool()
	owner, _ := seedReadScopeSession(ctx, t, h, authz.Owner)
	issuer, _ := seedReadScopeSession(ctx, t, h, authz.Owner)
	_, admin := seedReadScopeSession(ctx, t, h, authz.Admin)
	_, operator := seedReadScopeSession(ctx, t, h, authz.Operator)
	// A custom role may manage attributes but can never hold scripts.manage.
	custom, customCredentials := seedReadScopeSession(ctx, t, h, authz.Auditor)
	role := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Attributes only',1,$2,now(),$2,now())`, role, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'custom-attributes.read'),($1,'custom-attributes.manage')`, role); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE access_assignments SET role='custom',custom_role_id=$2 WHERE user_id=$1`, custom.UserID, role); err != nil {
		t.Fatal(err)
	}
	tokens, err := apitoken.NewServiceWithRateLimit(pool, apitoken.DefaultRateLimit)
	if err != nil {
		t.Fatal(err)
	}
	mint := func(session auth.Session) string {
		t.Helper()
		minted, err := tokens.Mint(ctx, session, apitoken.MintInput{Name: "script agent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return minted.Secret
	}
	ownerAgent, demotedAgent := mint(owner), mint(issuer)
	if _, err := pool.Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, issuer.UserID); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), agentAuthorityKey{}, agentAuthority(tokens))))
		})
	})
	if err := MountOwnerCustomAttributeRoutes(router, OwnerCustomAttributeRoutesConfig{Sessions: auth.NewStore(pool), Service: customattribute.NewService(pool), ExpectedOrigin: readScopeOrigin}); err != nil {
		t.Fatal(err)
	}
	definition := uuid.NewString()
	publishAs := func(revision uint64, runAs, body string, authenticate func(*http.Request)) int {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"expectedRevision": revision, "definitions": []customattribute.Definition{{DefinitionID: definition, Name: "Cycle count", ValueType: "integer", Script: &customattribute.Script{RunAs: runAs, Interpreter: "zsh", Body: body}}}})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, readScopeOrigin+"/api/v1/custom-attributes", bytes.NewReader(raw))
		request.Header.Set("Content-Type", "application/json")
		authenticate(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response.Code
	}
	publish := func(revision uint64, body string, authenticate func(*http.Request)) int {
		t.Helper()
		return publishAs(revision, "", body, authenticate)
	}
	browser := func(credentials auth.SessionCredentials) func(*http.Request) {
		return func(r *http.Request) {
			addBrowserSessionCredentials(r, credentials.SessionToken, credentials.CSRFToken)
			r.Header.Set("Origin", readScopeOrigin)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Sec-Fetch-Mode", "cors")
		}
	}
	bearer := func(secret string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+secret) }
	}

	if got := publish(0, "echo 1", browser(operator)); got != http.StatusUnauthorized {
		t.Fatalf("an Operator publishing a script = %d, want 401", got)
	}
	if got := publish(0, "echo 1", browser(customCredentials)); got != http.StatusUnauthorized {
		t.Fatalf("a custom role without scripts.manage publishing a script = %d, want 401", got)
	}
	if got := publish(0, "echo 1", bearer(demotedAgent)); got != http.StatusUnauthorized && got != http.StatusForbidden {
		t.Fatalf("a credential whose issuer lacks scripts.manage = %d, want a refusal", got)
	}
	if got := publish(0, "echo 1", browser(admin)); got != http.StatusCreated {
		t.Fatalf("an Admin publishing a script = %d, want 201", got)
	}
	if got := publish(1, "echo 2", bearer(ownerAgent)); got != http.StatusCreated {
		t.Fatalf("an Owner's credential publishing a script = %d, want 201", got)
	}
	// Choosing only who the script runs as makes it run, or run as another user, so
	// it needs the same authority.
	for name, caller := range map[string]func(*http.Request){"an Operator": browser(operator), "a custom role without scripts.manage": browser(customCredentials)} {
		for _, runAs := range []string{"root", "signed-in-user"} {
			if got := publishAs(2, runAs, "echo 2", caller); got != http.StatusUnauthorized {
				t.Fatalf("%s choosing that a script runs as %s = %d, want 401", name, runAs, got)
			}
		}
	}
	if got := publishAs(2, "root", "echo 2", browser(admin)); got != http.StatusCreated {
		t.Fatalf("an Admin choosing who a script runs as = %d, want 201", got)
	}
	var chosen string
	if err := pool.QueryRow(ctx, `SELECT run_as FROM custom_attribute_scripts WHERE definition_id=$1 AND revision=3`, definition).Scan(&chosen); err != nil || chosen != "root" {
		t.Fatalf("the third revision runs as %q, %v, want root", chosen, err)
	}
	var revisions int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM custom_attribute_scripts WHERE definition_id=$1`, definition).Scan(&revisions); err != nil || revisions != 3 {
		t.Fatalf("stored script revisions = %d, %v, want the three accepted publications", revisions, err)
	}
}
