package fleetbrewfilesuite

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auditstream"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
)

const parityTokens = "/api/v1/access/api-tokens" // #nosec G101 -- a route path, not a credential.

// paritySink accepts every audit stream delivery without a network.
type paritySink struct{}

func (paritySink) Send(context.Context, auditstream.Target, []byte, []auditstream.Record) error {
	return nil
}

// parityCipher seals nothing: a syslog destination has no secret.
type parityCipher struct{}

func (parityCipher) Seal(context.Context, string, []byte) (endpointsecret.SealedValue, error) {
	return endpointsecret.SealedValue{}, errors.New("no secret expected")
}

func (parityCipher) Open(context.Context, string, endpointsecret.SealedValue) ([]byte, error) {
	return nil, errors.New("no secret expected")
}

func parityMint(t *testing.T, name string, expires time.Time, scopes ...string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{"name": name, "scopes": scopes, "expiresAt": expires.UTC().Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// A full-access credential issues, lists and revokes tokens as its Owner can
// (ruling R7). What it issues never exceeds it and falls with the same Owner.
func TestAgentCredentialIssuesAndRevokesTokensWithinItsOwnLimits(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(*agentKit, *httpapi.RouterConfig) {})
	type minted struct {
		Token  apitoken.Token `json:"token"`
		Secret string         `json:"secret"`
	}
	soon := time.Now().Add(30 * time.Minute)
	issue := func(scopes ...string) minted {
		t.Helper()
		response := kit.bearer(kit.grant.Secret, http.MethodPost, parityTokens, parityMint(t, "child "+uuid.NewString()[:8], soon, scopes...), "")
		if response.Code != http.StatusCreated {
			t.Fatalf("a credential minting %v: %d %s, want 201", scopes, response.Code, response.Body)
		}
		var out minted
		kit.decode(response, &out)
		if out.Secret == "" || out.Token.CreatedByUserID != kit.owner.UserID {
			t.Fatal("the issued token does not belong to the credential's Owner")
		}
		kit.attributed("POST "+parityTokens, out.Token.ID)
		return out
	}
	child := issue("agent:operations")
	plan := issue("fleet-config:plan")

	// The issue names the credential, not a browser session.
	var named int
	if err := kit.pool.QueryRow(kit.ctx, `SELECT count(*) FROM api_token_audit_events WHERE operation='mint' AND subject_token_id::text=ANY($1) AND actor_kind='api-token' AND actor_token_id=$2`, []string{child.Token.ID, plan.Token.ID}, kit.grant.Token.ID).Scan(&named); err != nil || named != 2 {
		t.Fatalf("mint events naming the credential=%d (%v), want 2", named, err)
	}

	// Nothing it issues outlives it or carries a permission a person gives.
	before := kit.snapshot("api_token_scopes")
	if response := kit.bearer(kit.grant.Secret, http.MethodPost, parityTokens, parityMint(t, "too long", kit.grant.Token.ExpiresAt.Add(time.Minute), "agent:operations"), ""); response.Code != http.StatusBadRequest {
		t.Fatalf("token that outlives its minter: %d, want 400", response.Code)
	}
	for _, addon := range []string{"agent:device-secrets", "agent:enrolment-profiles"} {
		if response := kit.bearer(kit.grant.Secret, http.MethodPost, parityTokens, parityMint(t, "wider", soon, "agent:operations", addon), ""); response.Code != http.StatusForbidden {
			t.Fatalf("credential passing on %s: %d, want 403", addon, response.Code)
		}
	}
	// A scoped token is not a credential of its Owner.
	if response := kit.bearer(plan.Secret, http.MethodPost, parityTokens, parityMint(t, "scoped", soon, "fleet-config:plan"), ""); response.Code != http.StatusForbidden && response.Code != http.StatusUnauthorized {
		t.Fatalf("scoped token minting: %d, want 401 or 403", response.Code)
	}
	kit.unchanged(before)

	// The child works, sees both tokens and is a credential of its own.
	list := kit.bearer(child.Secret, http.MethodGet, parityTokens, "", "")
	if list.Code != http.StatusOK {
		t.Fatalf("issued credential listing tokens: %d", list.Code)
	}
	var page struct{ Items []apitoken.Token }
	kit.decode(list, &page)
	seen := map[string]bool{}
	for _, item := range page.Items {
		seen[item.ID] = true
	}
	if !seen[kit.grant.Token.ID] || !seen[child.Token.ID] || !seen[plan.Token.ID] {
		t.Fatal("a credential's token list leaves out tokens its Owner sees")
	}

	if response := kit.bearer(kit.grant.Secret, http.MethodDelete, parityTokens+"/"+plan.Token.ID, "", ""); response.Code != http.StatusNoContent {
		t.Fatalf("a credential revoking a token: %d %s, want 204", response.Code, response.Body)
	}
	kit.attributed("DELETE "+parityTokens+"/{tokenId}", plan.Token.ID)

	// The child is refused as soon as its issuer loses both Owner and Admin
	// roles or is disabled (issue #89, 07-credential-lifecycle.md).
	for _, loss := range []struct{ apply, restore string }{
		{"UPDATE access_assignments SET role='operator' WHERE user_id=$1", "UPDATE access_assignments SET role='owner' WHERE user_id=$1"},
		{"UPDATE users SET state='disabled' WHERE id=$1", "UPDATE users SET state='active' WHERE id=$1"},
	} {
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, loss.apply, kit.owner.UserID); err != nil {
			t.Fatal(err)
		}
		if response := kit.bearer(child.Secret, http.MethodGet, parityTokens, "", ""); response.Code != http.StatusForbidden && response.Code != http.StatusUnauthorized {
			t.Fatalf("issued credential after %q: %d, want 401 or 403", loss.apply, response.Code)
		}
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, loss.restore, kit.owner.UserID); err != nil {
			t.Fatal(err)
		}
	}
	if response := kit.bearer(child.Secret, http.MethodDelete, parityTokens+"/"+child.Token.ID, "", ""); response.Code != http.StatusNoContent {
		t.Fatalf("a credential revoking itself: %d, want 204", response.Code)
	}
	if response := kit.bearer(child.Secret, http.MethodGet, parityTokens, "", ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("a credential after it revoked itself: %d, want 401", response.Code)
	}
}

// parityRoutes mounts the mirror credentials and the audit stream over their real
// services.
func parityRoutes(kit *agentKit, config *httpapi.RouterConfig) {
	t := kit.t
	t.Helper()
	reports, err := httpapi.NewReportBrowserSessions(kit.sessions, kit.pool)
	if err != nil {
		t.Fatal(err)
	}
	events, err := auditexport.NewService(kit.pool)
	if err != nil {
		t.Fatal(err)
	}
	streams, err := auditstream.NewService(auditstream.Dependencies{Pool: kit.pool, Cipher: parityCipher{}, Audit: audit.NewPostgresAppender(), Sender: paritySink{}, Settings: auditstream.DefaultSettings()})
	if err != nil {
		t.Fatal(err)
	}
	config.MirrorMaterialization = &httpapi.MirrorMaterializationRoutesConfig{Sessions: kit.sessions, Authority: brewAgentAuthority{}, Service: mirrormaterialization.NewService(mirrormaterialization.NewPostgresRepository(kit.pool, nil)), ExpectedOrigin: agentKitOrigin}
	config.AuditExport = &httpapi.AuditExportRoutesConfig{Sessions: reports, Service: events, Stream: streams, ExpectedOrigin: agentKitOrigin}
}

// The other Owner administration that was kept from a credential for no stored
// reason: mirror credentials and the audit stream.
func TestAgentCredentialAdministersWhatItsOwnerAdministers(t *testing.T) {
	t.Parallel()
	const (
		mirror = "/api/v1/homebrew-mirror-materialiser-credentials"
		stream = "/api/v1/audit-events/stream"
	)
	kit := newAgentKit(t, parityRoutes)
	calls := []struct {
		method, path, route, body string
		want                      int
	}{
		{http.MethodPost, mirror, "POST " + mirror, "{}", http.StatusCreated},
		{http.MethodPut, stream, "PUT " + stream, `{"kind":"syslog-tls","endpoint":"syslog.example.test:6514","secret":""}`, http.StatusOK},
		{http.MethodPost, stream + "/pause", "POST " + stream + "/pause", "", http.StatusOK},
		{http.MethodPost, stream + "/resume", "POST " + stream + "/resume", "", http.StatusOK},
		{http.MethodDelete, stream, "DELETE " + stream, "", http.StatusNoContent},
	}
	for _, call := range calls {
		if response := kit.bearer(kit.grant.Secret, call.method, call.path, call.body, ""); response.Code != call.want {
			t.Errorf("%s by the Owner's credential: %d %s, want %d", call.route, response.Code, response.Body, call.want)
			continue
		}
		// The use, and either the domain event or the resource it changed.
		var linked int
		if err := kit.pool.QueryRow(kit.ctx, `SELECT (SELECT count(*) FROM api_agent_domain_events d JOIN audit_events e ON e.id=d.event_id WHERE d.use_event_id=$1 AND e.actor_user_id=$2)+(SELECT count(*) FROM api_agent_resource_effects WHERE use_event_id=$1)`, kit.lastUse(call.route), kit.owner.UserID).Scan(&linked); err != nil || linked == 0 {
			t.Errorf("%s is not attributed to the use of the credential (%v)", call.route, err)
		}
	}
	before := kit.snapshot("mirror_materialiser_credentials", "audit_stream_destinations")
	for _, lost := range kit.lostOwnerGrants() {
		for _, call := range calls {
			if response := kit.bearer(lost.Secret, call.method, call.path, call.body, ""); response.Code != http.StatusForbidden && response.Code != http.StatusUnauthorized {
				t.Errorf("%s after the Owner was lost: %d, want 401 or 403", call.route, response.Code)
			}
		}
	}
	kit.unchanged(before)
}

// Rotation follows the limits of issuing: no longer life than the credential
// that asks, and an opt-in permission only for the credential that holds it.
func TestAgentCredentialRotatesTokensWithinItsOwnLimits(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(*agentKit, *httpapi.RouterConfig) {})
	type rotated struct {
		Token             apitoken.Token `json:"token"`
		Secret            string         `json:"secret"`
		PreviousExpiresAt time.Time      `json:"previousExpiresAt"`
	}
	rotate := func(secret, id string, want int) rotated {
		t.Helper()
		response := kit.bearer(secret, http.MethodPost, parityTokens+"/"+id+"/rotate", "", "")
		if response.Code != want {
			t.Fatalf("rotation by a credential: %d %s, want %d", response.Code, response.Body, want)
		}
		var out rotated
		if want == http.StatusCreated {
			kit.decode(response, &out)
		}
		return out
	}
	plan, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "plan", Scopes: []apitoken.Scope{apitoken.FleetConfigPlan}, ExpiresAt: time.Now().Add(48 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	stranger := kit.mint(seedAPITokenBrowserSession(kit.ctx, t, kit.h, authz.Owner))
	rotate(stranger.Secret, plan.Token.ID, http.StatusForbidden)
	replacement := rotate(kit.grant.Secret, plan.Token.ID, http.StatusCreated)
	if replacement.Secret == "" || replacement.Token.ID == plan.Token.ID || replacement.Token.ExpiresAt.After(kit.grant.Token.ExpiresAt) {
		t.Fatalf("the replacement outlives the credential that asked for it: %s after %s", replacement.Token.ExpiresAt, kit.grant.Token.ExpiresAt)
	}
	kit.attributed("POST "+parityTokens+"/{tokenId}/rotate", replacement.Token.ID)
	var named int
	if err := kit.pool.QueryRow(kit.ctx, `SELECT count(*) FROM api_token_audit_events WHERE operation='rotate' AND subject_token_id=$1 AND actor_kind='api-token' AND actor_token_id=$2`, plan.Token.ID, kit.grant.Token.ID).Scan(&named); err != nil || named != 1 {
		t.Fatalf("rotations naming the credential=%d (%v), want 1", named, err)
	}
	rotate(kit.grant.Secret, plan.Token.ID, http.StatusConflict)

	secrets, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "secrets", Scopes: []apitoken.Scope{apitoken.AgentOperations, apitoken.AgentDeviceSecrets}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	canRotate := func(secret string) bool {
		t.Helper()
		var page struct{ Items []apitoken.Token }
		kit.decode(kit.bearer(secret, http.MethodGet, parityTokens, "", ""), &page)
		for _, item := range page.Items {
			if item.ID == secrets.Token.ID {
				return item.CanRotate
			}
		}
		t.Fatal("the token is not listed")
		return false
	}
	if canRotate(kit.grant.Secret) || !canRotate(secrets.Secret) {
		t.Fatal("canRotate differs from what rotation allows")
	}
	rotate(kit.grant.Secret, secrets.Token.ID, http.StatusForbidden)
	own := rotate(secrets.Secret, secrets.Token.ID, http.StatusCreated)
	if len(own.Token.Scopes) != 2 || own.Token.ExpiresAt.After(secrets.Token.ExpiresAt) {
		t.Fatalf("a credential that rotated itself holds %v until %s, want the same scopes and no longer life than %s", own.Token.Scopes, own.Token.ExpiresAt, secrets.Token.ExpiresAt)
	}
	// The response describes the caller's rights. During the overlap,
	// the previous credential cannot rotate its opt-in successor.
	if own.Token.CanRotate {
		t.Fatal("the old credential was offered rotation of its opt-in successor")
	}
	rotate(secrets.Secret, own.Token.ID, http.StatusForbidden)
	for _, lost := range kit.lostOwnerGrants() {
		if response := kit.bearer(lost.Secret, http.MethodPost, parityTokens+"/"+lost.Token.ID+"/rotate", "", ""); response.Code != http.StatusForbidden && response.Code != http.StatusUnauthorized {
			t.Fatalf("rotation after the Owner was lost: %d, want 401 or 403", response.Code)
		}
	}
}

// What a credential issues never works for longer than the credential.
func TestAgentCredentialMirrorCredentialEndsWithIt(t *testing.T) {
	t.Parallel()
	const mirror = "/api/v1/homebrew-mirror-materialiser-credentials"
	kit := newAgentKit(t, parityRoutes)
	issue := func(response *httptest.ResponseRecorder) (id string, expires time.Time) {
		t.Helper()
		if response.Code != http.StatusCreated {
			t.Fatalf("mirror credential: %d %s, want 201", response.Code, response.Body)
		}
		if err := kit.pool.QueryRow(kit.ctx, `SELECT credential_id::text,expires_at FROM mirror_materialiser_credentials ORDER BY created_at DESC LIMIT 1`).Scan(&id, &expires); err != nil {
			t.Fatal(err)
		}
		return id, expires
	}
	var ends time.Time
	if err := kit.pool.QueryRow(kit.ctx, `SELECT expires_at FROM api_tokens WHERE id=$1`, kit.grant.Token.ID).Scan(&ends); err != nil {
		t.Fatal(err)
	}
	if time.Until(ends) > 23*time.Hour {
		t.Fatalf("the kit's credential ends %s: it must end before a mirror credential's usual day", ends)
	}
	byAgent, capped := issue(kit.bearer(kit.grant.Secret, http.MethodPost, mirror, "{}", ""))
	if !capped.Equal(ends) {
		t.Fatalf("the mirror credential ends %s, want the credential's own end %s", capped, ends)
	}
	byPerson, usual := issue(kit.console(http.MethodPost, mirror, "{}", ""))
	if byPerson == byAgent || time.Until(usual) < 23*time.Hour {
		t.Fatalf("a person's mirror credential ends %s, want about a day", usual)
	}
}

// A credential that is revoked, or whose Owner is demoted, after the route has
// admitted it changes nothing: the service checks it again inside its own
// transaction.
func TestAgentCredentialLostAfterAdmissionChangesNothing(t *testing.T) {
	t.Parallel()
	const stream = "/api/v1/audit-events/stream"
	for _, loss := range []struct{ name, apply string }{
		{"revoked", `UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=NEW.actor_user_id WHERE id=NEW.actor_token_id`},
		{"issuer demoted below Admin", `UPDATE access_assignments SET role='operator' WHERE user_id=NEW.actor_user_id`},
	} {
		t.Run(loss.name, func(t *testing.T) {
			t.Parallel()
			kit := newAgentKit(t, parityRoutes)
			victim, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "victim", Scopes: []apitoken.Scope{apitoken.FleetConfigPlan}, ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			// The last act of admission is to record the use. The authority goes
			// away with it, before the service starts.
			for _, statement := range []string{
				`CREATE FUNCTION fixture_lose_after_admission() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN ` + loss.apply + `; RETURN NEW; END $$`,
				`CREATE TRIGGER fixture_lose_after_admission AFTER INSERT ON api_token_audit_events FOR EACH ROW WHEN (NEW.operation='use') EXECUTE FUNCTION fixture_lose_after_admission()`,
			} {
				if _, err := kit.h.MigrationPool().Exec(kit.ctx, statement); err != nil {
					t.Fatal(err)
				}
			}
			for _, call := range []struct{ method, path, route, body string }{
				{http.MethodPost, parityTokens, "POST " + parityTokens, parityMint(t, "too late", time.Now().Add(30*time.Minute), "agent:operations")},
				{http.MethodDelete, parityTokens + "/" + victim.Token.ID, "DELETE " + parityTokens + "/{tokenId}", ""},
				{http.MethodPut, stream, "PUT " + stream, `{"kind":"syslog-tls","endpoint":"syslog.example.test:6514","secret":""}`},
			} {
				if _, err := kit.h.MigrationPool().Exec(kit.ctx, `UPDATE access_assignments SET role='owner' WHERE user_id=$1`, kit.owner.UserID); err != nil {
					t.Fatal(err)
				}
				kit.grant = kit.mint(kit.owner)
				before := kit.snapshot("audit_stream_destinations", "api_token_scopes")
				if response := kit.bearer(kit.grant.Secret, call.method, call.path, call.body, ""); response.Code != http.StatusForbidden && response.Code != http.StatusUnauthorized {
					t.Errorf("%s: %d %s, want 401 or 403", call.route, response.Code, response.Body)
				}
				kit.lastUse(call.route) // It was admitted, so the refusal is the service's.
				kit.unchanged(before)
			}
			var live bool
			if err := kit.pool.QueryRow(kit.ctx, `SELECT revoked_at IS NULL FROM api_tokens WHERE id=$1`, victim.Token.ID).Scan(&live); err != nil || !live {
				t.Errorf("the token was revoked by a credential that had lost its authority (%v)", err)
			}
		})
	}
}

// A credential that disables a person ends that person's tokens. Each revocation
// names the credential, as the change itself does.
func TestAgentCredentialIsNamedOnTheTokensItsChangeEnds(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		config.AccessLifecycle = &httpapi.AccessLifecycleRoutesConfig{Service: access.NewService(kit.pool, audit.NewPostgresAppender()), Sessions: kit.sessions, ExpectedOrigin: agentKitOrigin}
	})
	disable := func(send func(path string) *httptest.ResponseRecorder) string {
		t.Helper()
		person := seedAPITokenBrowserSession(kit.ctx, t, kit.h, authz.Admin)
		token, err := kit.tokens.Mint(kit.ctx, person, apitoken.MintInput{Name: "theirs", Scopes: []apitoken.Scope{apitoken.FleetConfigPlan}, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		if response := send("/api/v1/access/users/" + person.UserID + "/lifecycle"); response.Code != http.StatusNoContent {
			t.Fatalf("disable a person: %d %s, want 204", response.Code, response.Body)
		}
		var by string
		if err := kit.pool.QueryRow(kit.ctx, `SELECT concat_ws(' ',e.actor_kind,e.actor_user_id,e.actor_token_id) FROM api_token_audit_events e JOIN api_tokens t ON t.id=e.subject_token_id
 WHERE e.operation='revoke' AND t.id=$1 AND t.revoked_at IS NOT NULL AND t.revoked_by_user_id=$2`, token.Token.ID, kit.owner.UserID).Scan(&by); err != nil {
			t.Fatal(err)
		}
		return by
	}
	const body = `{"action":"disable"}`
	if by := disable(func(path string) *httptest.ResponseRecorder {
		return kit.bearer(kit.grant.Secret, http.MethodPost, path, body, "")
	}); by != "api-token "+kit.grant.Token.ID {
		t.Errorf("revocation by a credential names %q", by)
	}
	if by := disable(func(path string) *httptest.ResponseRecorder { return kit.console(http.MethodPost, path, body, "") }); by != "browser-user "+kit.owner.UserID {
		t.Errorf("revocation by a person names %q", by)
	}
}
