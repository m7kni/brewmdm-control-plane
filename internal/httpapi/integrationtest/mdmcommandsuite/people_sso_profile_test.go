package mdmcommandsuite

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPeopleShowsOnlyTheLinkedVerifiedSSOProfile(t *testing.T) {
	t.Parallel()
	h := startLedgerSchemaHarness(t)
	provider := newOIDCOnlyProvider(t)
	console := oidcOnlyConsole(t, h, provider)
	open := func() *oidcOnlyBrowser {
		return &oidcOnlyBrowser{t: t, console: console, cookies: map[string]*http.Cookie{}}
	}
	const path = "/api/v1/access/users"
	owner := open()
	if code := owner.signIn(provider, "break-glass-subject", true); code != http.StatusSeeOther {
		t.Fatalf("Owner sign-in status %d", code)
	}
	ownerID, err := uuid.Parse(owner.session(h, true, true)["userId"].(string))
	if err != nil {
		t.Fatal(err)
	}

	userID, assignmentID := uuid.New(), uuid.New()
	oidcExec(t, h, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
		INSERT INTO access_assignments(id,user_id,role,role_source,limited) SELECT $2,id,'operator','local',false FROM person`, userID, assignmentID)
	oidcExec(t, h, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
		SELECT id, issuer, 'people-subject', $1 FROM oidc_connections WHERE state = 'active'`, userID)

	type person struct {
		ID          uuid.UUID       `json:"id"`
		DisplayName *string         `json:"displayName"`
		Email       *string         `json:"email"`
		SSOProfile  json.RawMessage `json:"ssoProfile"`
		Version     string          `json:"version"`
		Assignments []struct {
			ID           uuid.UUID
			Role, Source string
			Scope        struct{ Kind string }
		} `json:"assignments"`
	}
	people := func() map[uuid.UUID]person {
		t.Helper()
		response := owner.api(http.MethodGet, path)
		var page struct{ Items []person }
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Items) != 2 {
			t.Fatalf("People did not return both people, status %d", response.Code)
		}
		rows := make(map[uuid.UUID]person, len(page.Items))
		for _, row := range page.Items {
			rows[row.ID] = row
		}
		operator := rows[userID]
		if operator.Version == "" || len(operator.Assignments) != 1 {
			t.Fatal("People did not return a version and one assignment for the operator")
		}
		if a := operator.Assignments[0]; a.ID != assignmentID || a.Role != "operator" || a.Source != "local" || a.Scope.Kind != "fleet" {
			t.Fatalf("People changed the operator's local assignment: %+v", a)
		}
		return rows
	}
	const name, email = "Example Provider Profile", "provider-profile@example.test"
	operator := open()
	signIn := func(claims map[string]any) {
		t.Helper()
		if code := operator.signInWithClaims(provider, "people-subject", nil, claims); code != http.StatusSeeOther {
			t.Fatalf("profile sign-in status %d", code)
		}
	}
	checkProfile := func(row person, wantName, wantEmail string) {
		t.Helper()
		var profile struct {
			Name       *string   `json:"name"`
			Email      *string   `json:"email"`
			RecordedAt time.Time `json:"recordedAt"`
		}
		if len(row.SSOProfile) == 0 || json.Unmarshal(row.SSOProfile, &profile) != nil || profile.RecordedAt.IsZero() {
			t.Fatal("missing stored SSO profile in People")
		}
		matches := func(got *string, want string) bool {
			if want == "" {
				return got == nil
			}
			return got != nil && *got == want
		}
		if !matches(profile.Name, wantName) || !matches(profile.Email, wantEmail) || row.DisplayName != nil || row.Email != nil {
			t.Fatal("wrong SSO fields or provider values replaced account authority")
		}
	}

	signIn(map[string]any{"name": name, "email": email, "email_verified": true})
	checkSessionName := func(browser *oidcOnlyBrowser, want any) {
		t.Helper()
		for _, r := range []struct{ method, path string }{
			{http.MethodGet, "/api/v1/session"},
			{http.MethodPost, "/api/v1/session/refresh"},
		} {
			response := browser.api(r.method, r.path)
			var view map[string]any
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &view) != nil || strings.Contains(response.Body.String(), email) {
				t.Fatalf("%s failed to return a signed-in view without the provider email", r.path)
			}
			if r.method == http.MethodPost {
				view, _ = view["session"].(map[string]any)
			}
			if view["authenticated"] != true {
				t.Fatalf("%s did not return a signed-in session", r.path)
			}
			if got, ok := view["displayName"]; !ok || got != want {
				t.Errorf("%s did not project the expected name for this session", r.path)
			}
		}
	}
	checkSessionName(operator, name)
	checkSessionName(owner, nil)
	rows := people()
	checkProfile(rows[userID], name, email)
	if string(rows[ownerID].SSOProfile) != "null" {
		t.Fatal("an unrelated person received the profile")
	}
	for _, reader := range []*oidcOnlyBrowser{open(), operator} {
		denied := reader.api(http.MethodGet, path)
		if denied.Code < 400 || strings.Contains(denied.Body.String(), name) || strings.Contains(denied.Body.String(), email) {
			t.Fatalf("reader without access.read received People data, status %d", denied.Code)
		}
	}
	// Changing the subject on the same identity row cannot make the old
	// ciphertext valid for the new subject. The Owner's own session is unaffected.
	oidcExec(t, h, `UPDATE oidc_identities SET subject = 'replacement-subject' WHERE user_id = $1`, userID)
	checkSessionName(operator, nil)
	if string(people()[userID].SSOProfile) != "null" {
		t.Fatal("a replacement subject inherited the old subject's profile")
	}
	oidcExec(t, h, `UPDATE oidc_identities SET subject = 'people-subject' WHERE user_id = $1`, userID)
	checkProfile(people()[userID], name, email)

	signIn(map[string]any{"name": name, "email": email, "email_verified": "true"})
	checkProfile(people()[userID], name, "")
	oidcExec(t, h, `UPDATE users SET display_name='Directory operator', display_name_source='scim', display_name_updated_at=now() WHERE id=$1`, userID)
	checkSessionName(operator, "Directory operator")
	oidcExec(t, h, `UPDATE users SET display_name=NULL, display_name_source=NULL, display_name_updated_at=NULL WHERE id=$1`, userID)
	signIn(map[string]any{"email": email, "email_verified": true})
	checkProfile(people()[userID], "", email)
	checkSessionName(operator, nil)

	// A real row exists for this identity; email and name are not plaintext
	// columns and the envelope fields contain neither value.
	var snapshotCount int
	if err := h.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FROM oidc_display_snapshots WHERE user_id=$1
		AND position(convert_to($2, 'UTF8') in ciphertext) = 0
		AND position(convert_to($3, 'UTF8') in ciphertext) = 0`, userID, name, email).Scan(&snapshotCount); err != nil || snapshotCount != 1 {
		t.Fatalf("expected a sealed snapshot row, count %d, err %v", snapshotCount, err)
	}
}
