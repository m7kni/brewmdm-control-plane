package thirdpartypatcher_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

const (
	patcherOrigin      = "https://control.example.test"
	patcherIssuer      = "https://issuer.example.test"
	patcherBase        = "/api/v1/settings/third-party-patcher"
	patcherPublication = patcherBase + "/publications"
	patcherOperation   = "POST " + patcherPublication
)

type patcherReady struct{}

func (patcherReady) Ready(context.Context) error { return nil }

func TestMountedPatcherPublicationAttribution(t *testing.T) {
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	ctx := t.Context()
	pool := h.ApplicationPool()
	sessions := auth.NewStore(pool)
	oidcRoutes, connectionID := startupPatcherOIDC(t, h, sessions)
	owner := seedPatcherBrowser(t, h, connectionID, "owner")
	drafter := seedPatcherBrowser(t, h, connectionID, "operator")
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	tokens.EnableReadScopes()
	mint := func(scope apitoken.Scope) apitoken.Minted {
		t.Helper()
		grant, err := tokens.Mint(ctx, owner.Session, apitoken.MintInput{
			Name: "fixture publication", Scopes: []apitoken.Scope{scope}, ExpiresAt: time.Now().UTC().Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("mint fixture grant: %v", err)
		}
		return grant
	}
	grant := mint(apitoken.AgentOperations)
	if _, err := h.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - interval '30 minutes' WHERE id = $1`, owner.Session.ID); err != nil {
		t.Fatal(err)
	}
	service, err := thirdpartypatcher.NewService(pool, nil)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := thirdpartypatcher.LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "patcher-fixture", Ready: patcherReady{}, OIDCSessionAuthority: true,
		BrowserSessions: sessions, OIDC: oidcRoutes,
		APITokens:         &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: patcherOrigin},
		ThirdPartyPatcher: &httpapi.ThirdPartyPatcherRoutesConfig{Sessions: sessions, Service: service, Limits: limits, ExpectedOrigin: patcherOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, body any, browser *auth.OIDCGeneralSessionV1, bearer string, change func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		var reader *bytes.Reader
		if body == nil {
			reader = bytes.NewReader(nil)
		} else {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			reader = bytes.NewReader(raw)
		}
		r := httptest.NewRequest(method, patcherOrigin+path, reader)
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		if browser != nil {
			addPatcherBrowser(r, browser.Credentials)
		}
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		if change != nil {
			change(r)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	catalogue, err := thirdpartypatcher.NewCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	release, ok := catalogue.Release(thirdpartypatcher.DefaultRelease)
	if !ok {
		t.Fatal("missing default release")
	}
	save := func(previous int64, blocked bool) thirdpartypatcher.Revision {
		t.Helper()
		settings := thirdpartypatcher.Preset(release)
		settings.Titles = []thirdpartypatcher.Title{{Label: "firefox", ManagedBy: thirdpartypatcher.ManagedByPatcher, Install: thirdpartypatcher.InstallUpdate}}
		settings.Values["DeadlineDaysHard"] = int64(10 + previous)
		if blocked {
			settings.Values["BlockingProcessAction"] = "kill"
		}
		body := map[string]any{"release": release.Tag, "settings": settings, "expectedRevision": previous}
		path := patcherBase + "/revisions"
		written := decodePatcherHTTP[thirdpartypatcher.Revision](t, request(http.MethodPost, path, body, &drafter, "", nil), http.StatusCreated)
		read := decodePatcherHTTP[thirdpartypatcher.Revision](t, request(http.MethodGet, fmt.Sprintf("%s/%d", path, written.Revision), nil, &owner, "", nil), http.StatusOK)
		if read.Revision != previous+1 || read.SavedBy != drafter.Session.UserID || read.Preview.Rendered == nil || read.Preview.Settings == nil {
			t.Fatal("did not read the exact saved revision and its preview")
		}
		return read
	}
	first, second := save(0, false), save(1, false)
	browserBody, agentBody := patcherPublishBody(first, 0), patcherPublishBody(second, 1)
	browserPub := decodePatcherHTTP[thirdpartypatcher.Publication](t, request(http.MethodPost, patcherPublication, browserBody, &owner, "", nil), http.StatusCreated)
	var browserActor, browserSession uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT published_by_user_id,published_by_session_id FROM third_party_patcher_profile_publications WHERE publication=$1`, browserPub.Publication).
		Scan(&browserActor, &browserSession); err != nil || browserActor.String() != owner.Session.UserID || browserSession.String() != owner.Session.ID {
		t.Fatalf("browser publication lacks its original actor and session: %v", err)
	}
	// The exact-base comparator reaches this assertion after the browser 201,
	// and before it reads any proposed schema. The bearer used to get HTTP 400.
	agentPub := decodePatcherHTTP[thirdpartypatcher.Publication](t, request(http.MethodPost, patcherPublication, agentBody, nil, grant.Secret, nil), http.StatusCreated)
	if first.Preview.Rendered.Digests().Preferences == second.Preview.Rendered.Digests().Preferences {
		t.Fatal("fixture revisions must have distinct preference bytes")
	}
	// Only one request with this token has reached admission so far. Capture
	// its exact ID independently of the publication, before sending refusals.
	var useID uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT (SELECT id FROM api_token_audit_events
WHERE operation='use' AND actor_user_id=$1 AND actor_token_id=$2 AND request_operation=$3)`,
		owner.Session.UserID, grant.Token.ID, patcherOperation).Scan(&useID); err != nil || useID == uuid.Nil {
		t.Fatalf("missing exact Owner credential admission: %v", err)
	}
	assertPublications := func() {
		t.Helper()
		for _, c := range []struct {
			publication thirdpartypatcher.Publication
			revision    thirdpartypatcher.Revision
			number      int64
			session     uuid.NullUUID
			use         uuid.NullUUID
		}{
			{browserPub, first, 1, uuid.NullUUID{UUID: uuid.MustParse(owner.Session.ID), Valid: true}, uuid.NullUUID{}},
			{agentPub, second, 2, uuid.NullUUID{}, uuid.NullUUID{UUID: useID, Valid: true}},
		} {
			want := c.revision.Preview.Rendered.Digests()
			p := c.publication
			if p.Publication != c.number || p.Revision != c.revision.Revision || p.PublishedBy != owner.Session.UserID || p.Release != release.Tag ||
				p.PreferencesSHA256 != want.Preferences || p.NotificationsSHA256 != want.Notifications || p.AccessSHA256 != want.Access {
				t.Fatalf("publication %d does not match its preview and initiating Owner", c.number)
			}
			var session, use uuid.NullUUID
			var actor uuid.UUID
			var revision int64
			var at time.Time
			var prefs, notifications, access []byte
			err := pool.QueryRow(ctx, `SELECT published_by_user_id,published_by_session_id,published_by_agent_use_id,revision,published_at,
preferences_profile,notifications_profile,access_profile FROM third_party_patcher_profile_publications WHERE publication=$1`, c.number).
				Scan(&actor, &session, &use, &revision, &at, &prefs, &notifications, &access)
			if err != nil || actor.String() != owner.Session.UserID || session != c.session || use != c.use || revision != c.revision.Revision || !at.Equal(p.PublishedAt) {
				t.Fatalf("publication %d has wrong stored actor, source or revision: %v", c.number, err)
			}
			preview, err := service.Revision(ctx, owner.Session, c.revision.Revision)
			if err != nil || preview.Preview.Rendered == nil || preview.Preview.Rendered.Digests() != want {
				t.Fatalf("server preview does not match HTTP preview: %v", err)
			}
			storedBytes := map[thirdpartypatcher.Payload][]byte{
				thirdpartypatcher.PayloadPreferences: prefs,
				thirdpartypatcher.PayloadNotifier:    notifications,
				thirdpartypatcher.PayloadAccess:      access,
			}
			for _, profile := range preview.Preview.Rendered.Profiles {
				stored := storedBytes[profile.Payload]
				if !bytes.Equal(stored, profile.Raw) || (stored == nil) != (profile.Raw == nil) {
					t.Fatalf("publication %d changed the %s bytes", c.number, profile.Payload)
				}
			}
		}
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM third_party_patcher_profile_publications`).Scan(&count); err != nil || count != 2 {
			t.Fatalf("publication count = %d, want 2: %v", count, err)
		}
		var secondaryEffects bool
		err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM api_agent_domain_events WHERE use_event_id=$1)
OR EXISTS(SELECT 1 FROM api_agent_resource_effects WHERE use_event_id=$1)`, useID).Scan(&secondaryEffects)
		if err != nil || secondaryEffects {
			t.Fatalf("unexpected generic effect for a publication: %v", err)
		}
	}
	assertPublications()

	third, blocked := save(2, false), save(3, true)
	thirdBody := patcherPublishBody(third, 2)
	changedPreview := patcherPublishBody(third, 2)
	changedPreview["preferencesSha256"] = strings.Repeat("0", 64)
	missing := patcherPublishBody(third, 2)
	missing["revision"] = blocked.Revision + 1
	refuse := func(name string, body any, browser *auth.OIDCGeneralSessionV1, secret string, change func(*http.Request), status int, code string) {
		t.Helper()
		w := request(http.MethodPost, patcherPublication, body, browser, secret, change)
		var failure struct{ Error string }
		if w.Code != status || (code != "" && (json.Unmarshal(w.Body.Bytes(), &failure) != nil || failure.Error != code)) {
			t.Fatalf("%s: HTTP %d/%s, want %d/%s", name, w.Code, failure.Error, status, code)
		}
	}
	refuse("stale expectation", patcherPublishBody(third, 1), nil, grant.Secret, nil, http.StatusConflict, "invalid-state")
	refuse("exact repeat", agentBody, nil, grant.Secret, nil, http.StatusConflict, "invalid-state")
	refuse("current revision", patcherPublishBody(second, 2), nil, grant.Secret, nil, http.StatusConflict, "invalid-state")
	refuse("different preview", changedPreview, nil, grant.Secret, nil, http.StatusConflict, "preview-changed")
	refuse("blocked preview", patcherPublishBody(blocked, 2), nil, grant.Secret, nil, http.StatusUnprocessableEntity, "invalid-settings")
	refuse("missing revision", missing, nil, grant.Secret, nil, http.StatusNotFound, "not-found")
	refuse("mixed actor", thirdBody, &owner, grant.Secret, nil, http.StatusBadRequest, "")
	refuse("no CSRF", thirdBody, &owner, "", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusUnauthorized, "")
	refuse("cross-origin browser", thirdBody, &owner, "", func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }, http.StatusBadRequest, "invalid-request")
	refuse("operator", thirdBody, &drafter, "", nil, http.StatusForbidden, "forbidden")
	refuse("idempotency key", thirdBody, nil, grant.Secret, func(r *http.Request) { r.Header.Set("Idempotency-Key", "fixture-request-key") }, http.StatusBadRequest, "invalid-request")
	// The same real store has accepted the browser drafts above. On the old
	// route the otherwise valid bearer received 400 before the draft save.
	const draftPath = patcherBase + "/revisions"
	draftBody := map[string]any{"release": release.Tag, "settings": third.Preview.Settings, "expectedRevision": blocked.Revision}
	draftResponse := request(http.MethodPost, draftPath, draftBody, nil, grant.Secret, nil)
	if draftResponse.Code != http.StatusCreated {
		t.Fatalf("bearer draft save through the same writer as the browser control: HTTP %d, want 201", draftResponse.Code)
	}
	draft := decodePatcherHTTP[thirdpartypatcher.Revision](t, draftResponse, http.StatusCreated)
	if draft.Revision != blocked.Revision+1 || draft.SavedBy != owner.Session.UserID {
		t.Fatal("bearer draft did not append the next revision as the issuing Owner")
	}
	var exact bool
	if err := pool.QueryRow(ctx, `SELECT browser.saved_by_user_id=$1 AND browser.saved_by_session_id=$2 AND browser.agent_use_id IS NULL
AND agent.saved_by_user_id=$3 AND agent.saved_by_session_id IS NULL AND u.actor_user_id=agent.saved_by_user_id
AND u.actor_token_id=$4 AND u.operation='use' AND u.request_operation=$5
FROM third_party_patcher_profile_revisions browser, third_party_patcher_profile_revisions agent
JOIN api_token_audit_events u ON u.id=agent.agent_use_id
WHERE browser.revision=$6 AND agent.revision=$7`, drafter.Session.UserID, drafter.Session.ID, owner.Session.UserID, grant.Token.ID, "POST "+draftPath, third.Revision, draft.Revision).Scan(&exact); err != nil || !exact {
		t.Fatalf("draft actors do not retain separate browser and exact bearer evidence: %v", err)
	}
	if w := request(http.MethodPost, draftPath, draftBody, nil, grant.Secret, nil); w.Code != http.StatusConflict {
		t.Fatalf("stale bearer draft retry: HTTP %d, want 409", w.Code)
	}
	if w := request(http.MethodPost, draftPath, map[string]any{"expectedRevision": draft.Revision}, nil, grant.Secret, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid bearer draft: HTTP %d, want 400", w.Code)
	}
	var latestRevision int64
	if err := pool.QueryRow(ctx, `SELECT max(revision) FROM third_party_patcher_profile_revisions`).Scan(&latestRevision); err != nil || latestRevision != draft.Revision {
		t.Fatalf("draft refusals changed revisions: %v", err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() WHERE id = $1`, owner.Session.ID); err != nil {
		t.Fatal(err)
	}
	readOnly := mint(apitoken.FleetRead)
	refuse("read-only credential", thirdBody, nil, readOnly.Secret, nil, http.StatusForbidden, "")

	// A deferred constraint trigger fails the publication at COMMIT, not
	// during token admission or the INSERT. It cannot change prior rows.
	if _, err := h.MigrationPool().Exec(ctx, `CREATE FUNCTION refuse_patcher_publication_fixture() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'synthetic publication commit refusal'; END; $$;
CREATE CONSTRAINT TRIGGER refuse_patcher_publication_fixture AFTER INSERT ON third_party_patcher_profile_publications
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse_patcher_publication_fixture()`); err != nil {
		t.Fatal(err)
	}
	refuse("failed commit", thirdBody, nil, grant.Secret, nil, http.StatusServiceUnavailable, "unavailable")
	if _, err := h.MigrationPool().Exec(ctx, `DROP TRIGGER refuse_patcher_publication_fixture ON third_party_patcher_profile_publications; DROP FUNCTION refuse_patcher_publication_fixture()`); err != nil {
		t.Fatal(err)
	}

	// Exercise the transaction recheck with an actually admitted use, then
	// revoke it before the writer begins. Also refuse a different token's use.
	admitted, err := tokens.AdmitAgent(ctx, grant.Secret, patcherOperation)
	if err != nil {
		t.Fatal(err)
	}
	actor := auth.Session{UserID: admitted.MintedByUserID, AgentGrant: &auth.AgentGrant{
		TokenID: uuid.MustParse(admitted.TokenID), UseID: admitted.UseID, Capability: thirdpartypatcher.PublishCapability,
	}}
	alternate := mint(apitoken.AgentOperations)
	mismatch := actor
	mismatchedGrant := *actor.AgentGrant
	mismatchedGrant.TokenID = uuid.MustParse(alternate.Token.ID)
	mismatch.AgentGrant = &mismatchedGrant
	if _, err := service.Publish(ctx, mismatch, third.Revision, 2, third.Preview.Rendered.Digests()); !errors.Is(err, thirdpartypatcher.ErrForbidden) {
		t.Fatalf("mismatched token/use: %v, want forbidden", err)
	}
	mismatchedGrant = *actor.AgentGrant
	mismatchedGrant.Capability = thirdpartypatcher.ReadCapability
	if _, err := service.Publish(ctx, mismatch, third.Revision, 2, third.Preview.Rendered.Digests()); !errors.Is(err, thirdpartypatcher.ErrForbidden) {
		t.Fatalf("wrong admitted capability: %v, want forbidden", err)
	}
	w := request(http.MethodDelete, "/api/v1/access/api-tokens/"+grant.Token.ID, nil, &owner, "", nil)
	if w.Code != http.StatusNoContent {
		t.Fatalf("fixture revocation: HTTP %d", w.Code)
	}
	if _, err := service.Publish(ctx, actor, third.Revision, 2, third.Preview.Rendered.Digests()); !errors.Is(err, thirdpartypatcher.ErrForbidden) {
		t.Fatalf("revoked pre-admitted use: %v, want forbidden", err)
	}
	refuse("revoked bearer", thirdBody, nil, grant.Secret, nil, http.StatusUnauthorized, "")
	assertPublications()

	document := decodePatcherHTTP[struct {
		Operations map[string]string `json:"x-agent-credential-operations"`
	}](t, request(http.MethodGet, "/api/v1/openapi.json", nil, nil, "", nil), http.StatusOK)
	if document.Operations[patcherOperation] != string(thirdpartypatcher.PublishCapability) || document.Operations["POST "+draftPath] != string(thirdpartypatcher.SaveCapability) {
		t.Fatal("served OpenAPI does not distinguish publication authority from draft-save authority")
	}
}

func patcherPublishBody(revision thirdpartypatcher.Revision, expected int64) map[string]any {
	digests := revision.Preview.Rendered.Digests()
	return map[string]any{"revision": revision.Revision, "expectedPublication": expected,
		"preferencesSha256": digests.Preferences, "notificationsSha256": digests.Notifications, "accessSha256": digests.Access}
}

func decodePatcherHTTP[T any](t *testing.T, w *httptest.ResponseRecorder, status int) T {
	t.Helper()
	var decoded T
	if w.Code != status {
		t.Fatalf("HTTP %d, want %d", w.Code, status)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

// patcherDiscovery serves only synthetic discovery in memory. The router does
// not contact a provider or sign in during the publication proof.
type patcherDiscovery struct{}

func (patcherDiscovery) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || r.URL.String() != patcherIssuer+"/.well-known/openid-configuration" {
		return nil, errors.New("unexpected OIDC fixture request")
	}
	const document = `{
		"issuer":"` + patcherIssuer + `",
		"authorization_endpoint":"` + patcherIssuer + `/authorize",
		"token_endpoint":"` + patcherIssuer + `/token",
		"jwks_uri":"` + patcherIssuer + `/keys",
		"response_types_supported":["code"],
		"code_challenge_methods_supported":["S256"],
		"token_endpoint_auth_methods_supported":["client_secret_basic"]
	}`
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(document)), ContentLength: int64(len(document))}, nil
}

// startupPatcherOIDC binds the fixture before any users exist, using the same
// startup and session-store dependencies as the serving composition.
func startupPatcherOIDC(t *testing.T, h *testdb.Harness, sessions *auth.Store) (*oidc.HTTPRoutesConfig, uuid.UUID) {
	t.Helper()
	material := []byte("synthetic-client-secret-material")
	values := map[string]string{ // #nosec G101 -- synthetic fixture environment.
		"BREWMDM_OIDC_ISSUER":                        patcherIssuer,
		"BREWMDM_OIDC_CLIENT_ID":                     "patcher-fixture",
		"BREWMDM_OIDC_REDIRECT_URI":                  patcherOrigin + "/api/v1/auth/oidc/callback",
		"BREWMDM_OIDC_BREAK_GLASS_SUBJECT":           "patcher-fixture-emergency",
		"BREWMDM_OIDC_BREAK_GLASS_CLAIM":             "brewmdm_emergency",
		"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE":       "secret://oidc/console",
		"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR": "version/1",
		"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL":        base64.RawURLEncoding.EncodeToString(material),
		"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE":         "attempt-key://oidc/console/version/1",
		"BREWMDM_OIDC_ATTEMPT_KEY":                   base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'k'}, 32)),
	}
	process, err := config.LoadOIDCStartupTrust(func(name string) (string, bool) { value, ok := values[name]; return value, ok })
	if err != nil {
		t.Fatal(err)
	}
	trust, err := oidc.NewStartupTrust(process)
	if err != nil {
		t.Fatal(err)
	}
	pool, appender := h.ApplicationPool(), audit.NewPostgresAppender()
	client := &http.Client{Transport: patcherDiscovery{}}
	binding, err := oidc.InitializeStartupBinding(t.Context(), pool, trust, client, appender)
	if err != nil {
		t.Fatalf("initialise fixture startup binding: %v", err)
	}
	admission, err := quota.NewOIDCAdmissionController()
	if err != nil {
		t.Fatal(err)
	}
	factory, err := oidc.NewStartupBoundAuthenticationFactory(binding, pool, rand.Reader, client, oidc.NewAuthGeneralSessionMinter(rand.Reader), appender, admission)
	if err != nil {
		t.Fatal(err)
	}
	return &oidc.HTTPRoutesConfig{
		Sessions: sessions, ExpectedOrigin: patcherOrigin, Authentication: factory,
		Configuration: oidc.NewPostgresHTTPConfiguration(pool),
	}, binding.ConnectionID()
}

func seedPatcherBrowser(t *testing.T, h *testdb.Harness, connectionID uuid.UUID, role string) auth.OIDCGeneralSessionV1 {
	t.Helper()
	ctx := t.Context()
	user := uuid.New()
	if _, err := rolefixture.Create(ctx, h.AdminPool(), rolefixture.RoleSpec{UserID: user, Role: role}); err != nil {
		t.Fatal(err)
	}
	var identity uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `INSERT INTO oidc_identities(connection_id,issuer,subject,user_id)
SELECT id,issuer,$2,$3 FROM oidc_connections WHERE id=$1 AND state='active' RETURNING id`, connectionID, "patcher-"+role, user).Scan(&identity); err != nil {
		t.Fatal(err)
	}
	var browser auth.OIDCGeneralSessionV1
	err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		browser, err = auth.MintOIDCGeneralSessionV1(ctx, tx, user, identity, rand.Reader)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return browser
}

func addPatcherBrowser(r *http.Request, credentials auth.SessionCredentials) {
	csrf := base64.RawURLEncoding.EncodeToString(credentials.CSRFToken)
	session := base64.RawURLEncoding.EncodeToString(credentials.SessionToken)
	r.Header.Set("Cookie", "__Host-brewmdm-session="+session+"; __Host-brewmdm-csrf="+csrf)
	r.Header.Set("X-CSRF-Token", csrf)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	if r.Method != http.MethodGet {
		r.Header.Set("Origin", patcherOrigin)
	}
}
