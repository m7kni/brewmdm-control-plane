package adeprofile_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
)

const retirementPattern = "/api/v1/mdm/ade-profiles/{recordId}/retirement"

// Observe the actual admission from the token service, without guessing its ID
// from request order or timing in the database. The hook can also revoke a
// credential between the real admission and the retirement transaction.
type retirementAdmission struct {
	*apitoken.Service
	afterAdmit func(apitoken.Actor)
}

func (a retirementAdmission) AdmitAgent(ctx context.Context, secret, operation string) (apitoken.Actor, error) {
	actor, err := a.Service.AdmitAgent(ctx, secret, operation)
	if err == nil && operation == "POST "+retirementPattern {
		a.afterAdmit(actor)
	}
	return actor, err
}

func TestMountedADEProfileRetirementAttribution(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const (
		browser     = "fixture-browser-profile"
		agent       = "fixture-agent-profile"
		other       = "fixture-other-account"
		observed    = "fixture-observed-only"
		configured  = "fixture-configured-profile"
		pending     = "fixture-pending-profile"
		assigned    = "fixture-assigned-profile"
		fault       = "fixture-commit-fault-profile"
		unavailable = "fixture-revoked-profile"
	)
	var uses []apitoken.Actor
	var afterAdmission func(apitoken.Actor)
	c := newUnsyncedConsoleWithRoutes(t, func(c *console, config *httpapi.RouterConfig) {
		pool := c.h.ApplicationPool()
		tokens, err := apitoken.NewService(pool)
		if err != nil {
			t.Fatal(err)
		}
		config.APITokens = &httpapi.APITokenRoutesConfig{Sessions: auth.NewStore(pool), ExpectedOrigin: consoleOrigin,
			Service: retirementAdmission{tokens, func(actor apitoken.Actor) {
				uses = append(uses, actor)
				if afterAdmission != nil {
					afterAdmission(actor)
				}
			}},
		}
	})
	defer func() {
		if c.apple.calls != 0 {
			t.Error("local retirement contacted the provider transport")
		}
	}()
	c.seed(`INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES ($1,$2),($3,$2)`, fixtureServer, fixtureVersion, other)
	seedProfile := func(server, profile string, version *string) {
		t.Helper()
		c.seed(`INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition,defined_credential_version)
VALUES ($1,$2,'macos',27,0,'{"profile_name":"Fixture profile"}',$3)`, server, profile, version)
	}
	// Defined before the current proof of the same account's token. Retirement
	// is about the account and local definition, not the current token version.
	oldVersion := uuid.NewString()
	for _, profile := range []string{browser, agent, configured, pending, assigned, fault, unavailable} {
		seedProfile(fixtureServer, profile, &oldVersion)
	}
	seedProfile(other, agent, &oldVersion)
	seedProfile(other, other, &oldVersion)
	seedProfile(fixtureServer, observed, nil)

	path := func(profile string) string {
		return strings.Replace(retirementPattern, "{recordId}", aderead.RecordID(profile), 1)
	}
	postBrowser := func(profile string) *httptest.ResponseRecorder {
		return c.request(ownerSession, http.MethodPost, path(profile), `{}`)
	}
	requireStatus := func(name string, w *httptest.ResponseRecorder, want int) {
		t.Helper()
		if w.Code != want {
			t.Fatalf("%s: HTTP %d, want %d", name, w.Code, want)
		}
		if want == http.StatusNoContent && (w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store") {
			t.Fatalf("%s: retirement acknowledgement must be empty and no-store", name)
		}
	}
	type retirement struct {
		at, owner, use string
	}
	read := func(server, profile string) retirement {
		t.Helper()
		var got retirement
		// The optional JSON key lets the exact-base comparator check browser
		// state and the refused bearer without relying on the new column.
		err := c.h.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(retired_at::text,''), COALESCE(retired_by::text,''),
COALESCE(to_jsonb(p)->>'retired_by_agent_use_id','') FROM mdm_ade_profiles p WHERE server_id=$1 AND profile_uuid=$2`, server, profile).Scan(&got.at, &got.owner, &got.use)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	assertHidden := func(profile string) {
		t.Helper()
		for _, p := range c.list().Profiles {
			if p.ProfileUUID == profile {
				t.Fatal("unused retired definition remained visible")
			}
		}
	}

	grant := mintRetirementCredential(c, apitoken.AgentOperations)
	readOnly := mintRetirementCredential(c, apitoken.FleetConfigExport)
	c.seed(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '30 minutes' WHERE user_id=$1`, c.owner)
	requireStatus("browser control", postBrowser(browser), http.StatusNoContent)
	firstBrowser := read(fixtureServer, browser)
	if firstBrowser.at == "" || firstBrowser.owner != c.owner.String() || firstBrowser.use != "" {
		t.Fatal("browser retirement did not persist its actor and time without an agent use")
	}
	assertHidden(browser)
	postBearer := func(credential apitoken.Minted, profile, body string, mixed bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, consoleOrigin+path(profile), strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+credential.Secret)
		if mixed {
			r.Header.Set("X-CSRF-Token", "unexpected-browser-state")
		}
		w := httptest.NewRecorder()
		c.router.ServeHTTP(w, r)
		return w
	}
	first := postBearer(grant, agent, `{}`, false)
	if first.Code != http.StatusNoContent {
		if read(fixtureServer, agent) != (retirement{}) || len(uses) != 0 {
			t.Fatal("eligible bearer did not get 204 and reached admission or changed its profile")
		}
		t.Fatalf("browser control got 204 and hid its definition; eligible bearer got HTTP %d, want 204 (not admitted, profile unchanged)", first.Code)
	}
	requireStatus("first bearer retirement", first, http.StatusNoContent)
	if len(uses) != 1 || uses[0].UseID == uuid.Nil {
		t.Fatal("first bearer retirement did not have one real admitted use")
	}
	firstAgent := read(fixtureServer, agent)
	if firstAgent.at == "" || firstAgent.owner != c.owner.String() || firstAgent.use != uses[0].UseID.String() {
		t.Fatal("first retirement was not stored against the exact admitted actor and use")
	}
	assertHidden(agent)

	// Repeat across modes in both directions, and with another bearer use.
	requireStatus("browser after browser", postBrowser(browser), http.StatusNoContent)
	requireStatus("bearer after browser", postBearer(grant, browser, `{}`, false), http.StatusNoContent)
	requireStatus("browser after bearer", postBrowser(agent), http.StatusNoContent)
	requireStatus("bearer after bearer", postBearer(grant, agent, `{}`, false), http.StatusNoContent)
	if len(uses) != 3 || uses[1].UseID == uses[0].UseID || uses[2].UseID == uses[0].UseID || uses[1].UseID == uses[2].UseID {
		t.Fatal("bearer repeats must be separately admitted without replacing the original use")
	}

	c.seed(`INSERT INTO mdm_ade_profile_defaults(server_id,platform,profile_uuid) VALUES ($1,'macos',$2)`, fixtureServer, configured)
	c.seed(`INSERT INTO mdm_ade_profile_changes(id,server_id,kind,profile_uuid,device_count,request_digest,requested_by_user_id,requested_at,outcome)
VALUES ($1,$2,'assign',$3,1,sha256('fixture pending'),$4,clock_timestamp(),'pending')`, uuid.New(), fixtureServer, pending, c.owner)
	observe := func(serial, profile string) {
		t.Helper()
		c.seed(`INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted)
VALUES ($1,$2,jsonb_build_object('profile_uuid',$3::text,'profile_status','assigned'),0,0,false)`, fixtureServer, serial, profile)
	}
	observe("FIXTURE-ASSIGNED", assigned)
	observe("FIXTURE-RETAINED", agent)
	req := consoleRequest(ownerSession, http.MethodPost, path(unavailable), `{}`)
	req.Header.Del("X-CSRF-Token")
	missingCSRF := httptest.NewRecorder()
	c.router.ServeHTTP(missingCSRF, req)
	requireStatus("browser CSRF", missingCSRF, http.StatusUnauthorized)
	requireStatus("mixed bearer", postBearer(grant, unavailable, `{}`, true), http.StatusBadRequest)
	requireStatus("read-only credential", postBearer(readOnly, unavailable, `{}`, false), http.StatusForbidden)
	requireStatus("strict empty body", postBearer(grant, unavailable, `{"unexpected":true}`, false), http.StatusBadRequest)
	for _, profile := range []string{observed, other, "fixture-unknown-profile"} {
		requireStatus("not locally defined", postBearer(grant, profile, `{}`, false), http.StatusNotFound)
	}
	for _, profile := range []string{configured, pending, assigned} {
		requireStatus("retirement blocked", postBearer(grant, profile, `{}`, false), http.StatusConflict)
	}

	_, err := c.h.MigrationPool().Exec(ctx, `CREATE FUNCTION retirement_fixture_commit_fault() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'synthetic retirement commit refusal'; END $$;
CREATE CONSTRAINT TRIGGER retirement_fixture_commit_fault AFTER UPDATE ON mdm_ade_profiles
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.profile_uuid = 'fixture-commit-fault-profile')
EXECUTE FUNCTION retirement_fixture_commit_fault()`)
	if err != nil {
		t.Fatal(err)
	}
	before := len(uses)
	requireStatus("retirement commit refused", postBearer(grant, fault, `{}`, false), http.StatusServiceUnavailable)
	if len(uses) != before+1 {
		t.Fatal("faulted retirement had no admitted use")
	}
	afterAdmission = func(actor apitoken.Actor) {
		c.seed(`UPDATE api_tokens SET revoked_at=clock_timestamp(), revoked_by_user_id=created_by_user_id WHERE id=$1`, actor.TokenID)
	}
	requireStatus("revoked after admission", postBearer(grant, unavailable, `{}`, false), http.StatusForbidden)
	afterAdmission = nil
	requireStatus("revoked before admission", postBearer(grant, unavailable, `{}`, false), http.StatusUnauthorized)
	if len(uses) != before+2 {
		t.Fatal("revocation did not distinguish the admitted and rejected requests")
	}

	for _, profile := range []string{observed, configured, pending, assigned, fault, unavailable} {
		if read(fixtureServer, profile) != (retirement{}) {
			t.Fatal("a refused profile acquired retirement fields")
		}
	}
	if read(other, agent) != (retirement{}) || read(other, other) != (retirement{}) {
		t.Fatal("retirement crossed the registered account boundary")
	}
	if !slices.ContainsFunc(c.list().Profiles, func(p adeprofile.Profile) bool {
		return p.ProfileUUID == agent && p.Retired && p.ObservedDevices == 1 && !p.IsDefault
	}) {
		t.Fatal("later observations did not show the retired profile for historical context")
	}
	if read(fixtureServer, browser) != firstBrowser || read(fixtureServer, agent) != firstAgent {
		t.Fatal("a repeat or refusal changed the first retirement record")
	}
	var exact, linked, domainEvents, resourceEffects int
	err = c.h.ApplicationPool().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM mdm_ade_profiles p JOIN api_token_audit_events u ON u.id=p.retired_by_agent_use_id
  WHERE p.server_id=$1 AND p.profile_uuid=$2 AND u.id=$3 AND p.retired_by=$4 AND u.actor_user_id=p.retired_by
    AND u.actor_token_id=$5 AND u.subject_token_id=$5 AND u.request_operation=$6 AND u.operation='use' AND u.actor_kind='api-token'),
 (SELECT count(*) FROM mdm_ade_profiles WHERE retired_by_agent_use_id IS NOT NULL),
 (SELECT count(*) FROM api_agent_domain_events d JOIN api_token_audit_events u ON u.id=d.use_event_id WHERE u.request_operation=$6),
 (SELECT count(*) FROM api_agent_resource_effects r JOIN api_token_audit_events u ON u.id=r.use_event_id WHERE u.request_operation=$6)`,
		fixtureServer, agent, uses[0].UseID, c.owner, grant.Token.ID, "POST "+retirementPattern).Scan(&exact, &linked, &domainEvents, &resourceEffects)
	if err != nil || exact != 1 || linked != 1 || domainEvents != 0 || resourceEffects != 0 {
		t.Fatalf("retirement attribution: exact %d, total links %d, extra domain events %d, extra resource effects %d (%v)", exact, linked, domainEvents, resourceEffects, err)
	}
	assertRetirementOpenAPI(c)
}

func mintRetirementCredential(c *console, scope apitoken.Scope) apitoken.Minted {
	c.t.Helper()
	c.seed(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE user_id=$1`, c.owner)
	body, err := json.Marshal(map[string]any{"name": "fixture " + string(scope), "scopes": []apitoken.Scope{scope}, "expiresAt": time.Now().UTC().Add(time.Hour).Format(time.RFC3339)})
	if err != nil {
		c.t.Fatal(err)
	}
	w := c.request(ownerSession, http.MethodPost, "/api/v1/access/api-tokens", string(body))
	var grant apitoken.Minted
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &grant) != nil || grant.Secret == "" || grant.Token.ID == "" {
		c.t.Fatalf("fixture credential was not minted: HTTP %d", w.Code)
	}
	return grant
}

func assertRetirementOpenAPI(c *console) {
	c.t.Helper()
	document := decode[struct {
		Operations map[string]string `json:"x-agent-credential-operations"`
		Paths      map[string]map[string]struct {
			Security []map[string][]string `json:"security"`
		} `json:"paths"`
	}](c, c.request(ownerSession, http.MethodGet, "/api/v1/openapi.json", ""), http.StatusOK)
	if document.Operations["POST "+retirementPattern] != "mdm.ade.manage" {
		c.t.Fatal("live OpenAPI omits the mounted retirement capability")
	}
	var browser, bearer bool
	for _, mode := range document.Paths[retirementPattern]["post"].Security {
		_, session := mode["BrowserSessionCookie"]
		_, csrf := mode["BrowserCSRFCookie"]
		_, token := mode["APITokenBearer"]
		browser = browser || session && csrf && len(mode) == 2
		bearer = bearer || token && len(mode) == 1
	}
	if !browser || !bearer {
		c.t.Fatal("live OpenAPI lost separate browser and bearer authentication")
	}
}
