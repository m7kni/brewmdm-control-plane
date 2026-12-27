package fleetbrewfilesuite

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestAPITokenSelectedIssuance(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, (*agentKit).withGroups)
	const collection = "/api/v1/access/api-tokens"
	group := kit.group("Selected devices")
	expires := time.Now().UTC().Add(30 * time.Minute).Truncate(time.Second)
	body := fmt.Sprintf(`{"name":"Approved runs","expiresAt":%q,"actions":["fleet:read","scripts:read","scripts:run"],"scope":{"kind":"groups","deviceGroupIds":[%q]}}`, expires.Format(time.RFC3339), group)
	type terms struct {
		Actions []string
		Scope   struct {
			Kind           string
			DeviceGroupIDs []string
		}
		ExpiresAt time.Time
	}
	matches := func(got terms) bool {
		slices.Sort(got.Actions)
		return got.Scope.Kind == "groups" && slices.Equal(got.Scope.DeviceGroupIDs, []string{group}) && slices.Equal(got.Actions, []string{"fleet:read", "scripts:read", "scripts:run"})
	}
	type token struct {
		terms
		ID, CreatedByUserID string
		Scopes              []string
	}
	type issued struct {
		Token  token
		Secret string
	}
	decode := func(w *httptest.ResponseRecorder, issuer string) issued {
		t.Helper()
		var result issued
		if w.Code != http.StatusCreated || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Secret == "" {
			t.Fatalf("issue: got %d, want 201 with one-time secret and no-store", w.Code)
		}
		if result.Token.ID == "" || result.Token.CreatedByUserID != issuer || len(result.Token.Scopes) != 0 || !matches(result.Token.terms) {
			t.Fatal("issue changed selected terms, added legacy scopes or lost issuer")
		}
		return result
	}
	for _, role := range []authz.Role{authz.Operator, authz.Auditor} {
		actor := seedAPITokenBrowserSession(kit.ctx, t, kit.h, role)
		if got := kit.tokenBrowserPost(actor, collection, body).Code; got != http.StatusForbidden {
			t.Errorf("%s mint = %d, want 403", role, got)
		}
	}
	admin := seedAPITokenBrowserSession(kit.ctx, t, kit.h, authz.Admin)
	decode(kit.tokenBrowserPost(admin, collection, body), admin.UserID)
	owner := decode(kit.console(http.MethodPost, collection, body, ""), kit.owner.UserID)
	if _, err := kit.pool.Exec(kit.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, kit.owner.ID); err != nil {
		t.Fatal(err)
	}
	stale := kit.console(http.MethodPost, collection, body, "")
	if stale.Code != http.StatusForbidden || !strings.Contains(stale.Body.String(), `"error":"step-up-required"`) {
		t.Errorf("aged browser mint = %d, want step-up-required", stale.Code)
	}
	child := decode(kit.bearer(kit.grant.Secret, http.MethodPost, collection, body, ""), kit.owner.UserID)
	if !child.Token.ExpiresAt.Equal(expires) {
		t.Fatal("child did not preserve the requested expiry")
	}
	rotate := collection + "/" + child.Token.ID + "/rotate"
	before := kit.snapshot("api_tokens", "api_token_scopes", "access_token_limits", "access_token_actions", "access_token_groups")
	for _, call := range []struct{ path, body string }{{collection, body}, {rotate, ""}} {
		if got := kit.bearer(child.Secret, http.MethodPost, call.path, call.body, "").Code; got != http.StatusForbidden {
			t.Errorf("selected credential administration = %d, want 403", got)
		}
	}
	if got := kit.tokenBrowserPost(admin, rotate, "").Code; got != http.StatusForbidden {
		t.Errorf("different issuer rotation = %d, want 403", got)
	}
	kit.unchanged(before)
	if got := kit.bearer(kit.grant.Secret, http.MethodPost, rotate, `{"scope":{"kind":"fleet"}}`, "").Code; got != http.StatusBadRequest {
		t.Errorf("rotation override = %d, want 400", got)
	}
	replacement := decode(kit.bearer(kit.grant.Secret, http.MethodPost, rotate, "", ""), kit.owner.UserID)
	if replacement.Token.ID == child.Token.ID || replacement.Secret == child.Secret || replacement.Token.ExpiresAt.After(kit.grant.Token.ExpiresAt) {
		t.Fatal("rotation reused a credential or exceeded the issuing agent's lifetime")
	}
	list := kit.console(http.MethodGet, collection, "", "")
	audit := kit.console(http.MethodGet, "/api/v1/access/api-token-audit-events", "", "")
	for _, secret := range []string{owner.Secret, child.Secret, replacement.Secret} {
		if strings.Contains(list.Body.String(), secret) || strings.Contains(audit.Body.String(), secret) {
			t.Fatal("credential material returned in metadata")
		}
	}
	var listed struct{ Items []token }
	if list.Code != http.StatusOK || json.Unmarshal(list.Body.Bytes(), &listed) != nil || !slices.ContainsFunc(listed.Items, func(item token) bool {
		return item.ID == replacement.Token.ID && item.ExpiresAt.Equal(replacement.Token.ExpiresAt) && len(item.Scopes) == 0 && matches(item.terms)
	}) {
		t.Fatal("list missing the replacement's selected terms or expiry")
	}
	type event struct {
		terms
		Operation, SubjectTokenID, ActorUserID, ActorTokenID string
	}
	var events struct{ Items []event }
	if audit.Code != http.StatusOK || json.Unmarshal(audit.Body.Bytes(), &events) != nil || !slices.ContainsFunc(events.Items, func(item event) bool {
		return item.Operation == "mint" && item.SubjectTokenID == child.Token.ID && item.ActorUserID == kit.owner.UserID && item.ActorTokenID == kit.grant.Token.ID && item.ExpiresAt.Equal(expires) && matches(item.terms)
	}) {
		t.Fatal("audit missing the agent, issuer, selected terms or expiry")
	}
}

func TestAPITokenSelectedMintRefusals(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, (*agentKit).withGroups)
	group := kit.group("Read devices")
	expires := time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339)
	const actions = `"actions":["fleet:read"]`
	const fleet = `"scope":{"kind":"fleet"}`
	const selected = actions + `,` + fleet
	before := kit.snapshot("api_tokens", "api_token_scopes", "api_token_audit_events", "access_token_limits", "access_token_actions", "access_token_groups")
	for name, fields := range map[string]string{
		"empty legacy array":  selected + `,"scopes":[]`,
		"agent":               selected + `,"scopes":["agent:operations"]`,
		"legacy with scope":   fleet + `,"scopes":["fleet-config:export"]`,
		"legacy with actions": actions + `,"scopes":["agent:operations"]`,
		"grant":               selected + `,"preauthorizationGrant":{"targetGroupId":"` + group + `","endpointUpdateVariant":"test","placement":null,"maximumLifetimeSeconds":600}`,
		"no scope":            actions,
		"no actions":          fleet,
		"empty actions":       fleet + `,"actions":[]`,
		"duplicate field":     selected + `,` + actions,
		"duplicate kind":      actions + `,"scope":{"kind":"groups","kind":"fleet"}`,
		"unknown field":       selected + `,"createdByUserId":"other"`,
		"nested alias":        actions + `,"scope":{"kind":"fleet","deviceGroupIDs":[]}`,
		"fleet with groups":   actions + `,"scope":{"kind":"fleet","deviceGroupIds":[]}`,
		"empty groups":        actions + `,"scope":{"kind":"groups","deviceGroupIds":[]}`,
		"limited policy":      `"actions":["policy:read"],"scope":{"kind":"groups","deviceGroupIds":["` + group + `"]}`,
		"missing script read": fleet + `,"actions":["fleet:read","scripts:run"]`,
		"missing fleet read":  fleet + `,"actions":["packages:read","packages:install"]`,
		"opt-in":              fleet + `,"actions":["agent:device-secrets"]`,
		"configuration":       fleet + `,"actions":["fleet-config:apply"]`,
		"management":          fleet + `,"actions":["scripts:manage"]`,
	} {
		body := fmt.Sprintf(`{"name":"Selected","expiresAt":%q,%s}`, expires, fields)
		if got := kit.console(http.MethodPost, "/api/v1/access/api-tokens", body, "").Code; got != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, got)
		}
	}
	kit.unchanged(before)
	body := fmt.Sprintf(`{"name":"Selected","expiresAt":%q,%s}`, expires, selected)
	w := kit.console(http.MethodPost, "/api/v1/access/api-tokens", body, "")
	var result struct {
		Token struct{ Scope map[string]json.RawMessage }
	}
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &result) != nil || string(result.Token.Scope["kind"]) != `"fleet"` || result.Token.Scope["deviceGroupIds"] != nil {
		t.Fatalf("explicit fleet selection = %d, want 201 without group IDs", w.Code)
	}
}
