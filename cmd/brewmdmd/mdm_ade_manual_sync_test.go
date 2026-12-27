package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

type manualADEFixtureSource struct {
	lifecycleTokenFixture
	server, generation string
}

func (s manualADEFixtureSource) Coordinates(context.Context) (ade.CredentialCoordinates, error) {
	return ade.CredentialCoordinates{Reference: ade.TokenCustodyReference, Version: s.generation}, nil
}

func (s manualADEFixtureSource) AccountMetadata(_ context.Context, c ade.CredentialCoordinates) (ade.AccountIdentity, time.Time, error) {
	if c.Version != s.generation {
		return ade.AccountIdentity{}, time.Time{}, ade.ErrCustodyUnavailable
	}
	return ade.AccountIdentity{ServerUUID: s.server}, time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC), nil
}

func TestADEManualSyncCooldownAndActorAudit(t *testing.T) {
	h := startLedgerSchemaHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	sessions := auth.NewStore(pool)
	operator := seedAgedConsoleSession(ctx, t, h, time.Hour, 0)
	newOwner := func() (auth.SessionCredentials, string) {
		t.Helper()
		credentials := seedAgedConsoleSession(ctx, t, h, time.Hour, 0)
		session, err := sessions.AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, auth.GeneralSession)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role='owner',current_role_event_id=NULL WHERE user_id=$1`, session.UserID); err != nil {
			t.Fatal(err)
		}
		return credentials, session.UserID
	}
	ownerA, actorA := newOwner()
	ownerB, actorB := newOwner()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	read, err := aderead.NewService(pool, limits, maximumSnapshotItems, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// The transport never opens a socket. Count all exchanges, including OAuth
	// session acquisition, so a refused request cannot start a provider run.
	const (
		event     = "mdm.ade.manual-sync-requested"
		path      = "/api/v1/mdm/ade-device-sync"
		operation = "POST " + path
	)
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	tokens.EnableReadScopes()
	issuer := seedAuditStreamOwnerFreshness(ctx, t, h, "clock_timestamp()")
	mint := func(scope apitoken.Scope) apitoken.Minted {
		t.Helper()
		minted, err := tokens.Mint(ctx, issuer, apitoken.MintInput{
			Name: "synthetic sync fixture", Scopes: []apitoken.Scope{scope}, ExpiresAt: time.Now().UTC().Add(time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		return minted
	}
	agent, narrow := mint(apitoken.AgentOperations), mint(apitoken.FleetRead)
	setIssuerRole := func(ctx context.Context, role string) error {
		_, err := h.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role=$1,current_role_event_id=NULL WHERE user_id=$2`, role, issuer.UserID)
		return err
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '30 minutes' WHERE id=$1`, issuer.ID); err != nil {
		t.Fatal(err)
	}
	linkedAudits := func(ctx context.Context) (count int, err error) {
		err = pool.QueryRow(ctx, `SELECT count(*) FROM audit_events a
JOIN api_agent_domain_events l ON l.event_id=a.id
JOIN api_token_audit_events u ON u.id=l.use_event_id
WHERE a.event_type=$1 AND a.actor_user_id=$2 AND a.subject_id IS NULL AND a.data='{"schemaVersion":1}'
 AND u.operation='use' AND u.actor_kind='api-token' AND u.actor_user_id=a.actor_user_id
 AND u.actor_token_id=$3 AND u.subject_token_id=$3 AND u.request_operation=$4`, event, issuer.UserID, agent.Token.ID, operation).Scan(&count)
		return count, err
	}
	var exchanges, fetches, deltas atomic.Int32
	var betaStatus, syncStatus int
	var betaDocument string
	var catalogue *betaprogramme.PostgresCatalogue
	var committedBeforeExchange, agentExchange, agentLinkedBeforeExchange, demoteIssuer atomic.Bool
	cfg := ade.ClientConfig{
		UserAgent: "BrewMDM manual ADE fixture",
		Now:       func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) },
		Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
			if exchanges.Add(1) == 1 {
				var visible bool
				err := pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM audit_events WHERE event_type=$1)`, event).Scan(&visible)
				committedBeforeExchange.Store(err == nil && visible)
			}
			body := `{"cursor":"synthetic-cursor","fetched_until":"` + time.Now().UTC().Format(time.RFC3339) + `","more_to_follow":false,"devices":[]}`
			switch r.URL.Path {
			case "/session":
				if agentExchange.Load() {
					count, err := linkedAudits(r.Context())
					agentLinkedBeforeExchange.Store(err == nil && count > 0)
				}
				if demoteIssuer.Load() {
					if err := setIssuerRole(r.Context(), "operator"); err != nil {
						return nil, err
					}
				}
				body = `{"auth_session_token":"synthetic-session"}`
			case "/server/devices":
				fetches.Add(1)
			case "/devices/sync":
				deltas.Add(1)
				if syncStatus != 0 {
					return &http.Response{StatusCode: syncStatus, Body: io.NopCloser(strings.NewReader(`{"error":"ACCESS_DENIED"}`))}, nil
				}
			case "/os-beta-enrollment/tokens":
				if r.Method != http.MethodGet || r.Header.Get("X-ADM-Auth-Session") != "synthetic-session" {
					t.Error("beta lookup did not use the authenticated ADE session")
				}
				return &http.Response{StatusCode: betaStatus, Body: io.NopCloser(strings.NewReader(betaDocument))}, nil
			default:
				return nil, errors.New("unexpected synthetic provider request")
			}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		}),
	}
	router := func(server, generation string) http.Handler {
		t.Helper()
		store, err := adesync.NewPostgresStore(pool)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := adesync.NewManualSyncRunner(pool, audit.NewPostgresAppender())
		if err != nil {
			t.Fatal(err)
		}
		manual := newADEManualSync(pool, manualADEFixtureSource{server: server, generation: generation}, store, firstOwnerOrigin, cfg, runner, catalogue)
		handler, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "ade-manual-proof", Ready: readyStub{},
			ADERead:   &httpapi.ADEReadRoutesConfig{Sessions: sessions, Service: read, ManualSync: manual, ExpectedOrigin: firstOwnerOrigin, Limits: limits},
			APITokens: &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: firstOwnerOrigin},
		})
		if err != nil {
			t.Fatal(err)
		}
		return handler
	}
	browserRequest := func(handler http.Handler, credentials auth.SessionCredentials, method, target string, body io.Reader) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, method, firstOwnerOrigin+target, body)
		csrf := base64.RawURLEncoding.EncodeToString(credentials.CSRFToken)
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(credentials.SessionToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		if body != nil {
			r.Header.Set("Origin", firstOwnerOrigin)
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	post := func(handler http.Handler, credentials auth.SessionCredentials) *httptest.ResponseRecorder {
		return browserRequest(handler, credentials, http.MethodPost, path, strings.NewReader("{}"))
	}
	const server = "synthetic-configured-server"
	first, second := router(server, "generation-one"), router(server, "generation-one")
	choiceBody := `{"serialNumber":"SYNTHETICBETA02","policyMode":"disallow","operatingSystem":"macOS","programme":""}`
	if refused := browserRequest(first, operator, http.MethodPost, "/api/v1/mdm/beta-choice", strings.NewReader(choiceBody)); refused.Code != http.StatusForbidden || exchanges.Load() != 0 {
		t.Fatalf("Operator beta choice got HTTP %d; want 403 without provider traffic", refused.Code)
	}
	t.Run("beta-choice", func(t *testing.T) {
		const channel = "beta-choice-channel"
		id := uuid.New()
		seed := func(sql string, args ...any) {
			t.Helper()
			if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
				t.Fatal(err)
			}
		}
		seed(`INSERT INTO mdm_devices(device_channel_id,serial_number,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'SYNTHETICBETA02','macos','Mac','macOS','26.0',gen_random_uuid())`, channel)
		seed(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised,ddm_client_capabilities) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true,'{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.softwareupdate.settings"]}}}')`, id, channel)
		seed(`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'beta-choice-fixture')`, id)
		if err := mdmdb.New(pool).RecordMDMDeviceInformationSupervision(ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{DeviceChannelID: channel, Supervised: pgtype.Bool{Bool: true, Valid: true}}); err != nil {
			t.Fatal(err)
		}
		seedMaintenanceCapabilityReport(ctx, t, h, id)
		for _, mode := range []string{"disallow", "none"} {
			reply := browserRequest(first, ownerA, http.MethodPost, "/api/v1/mdm/beta-choice", strings.NewReader(strings.Replace(choiceBody, "disallow", mode, 1)))
			if reply.Code != http.StatusNoContent || reply.Body.Len() != 0 || exchanges.Load() != 0 {
				t.Fatalf("%s returned HTTP %d; want local empty 204", mode, reply.Code)
			}
			var listed, recorded bool
			if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1 AND manifest::text LIKE '%app.brewmdm.beta.%.activation%'),EXISTS(SELECT 1 FROM audit_events WHERE event_type='mdm.beta-programme.choice-set' AND actor_user_id=$2 AND data->>'policyMode'=$3 AND NOT data ? 'serialNumber')`, id, actorA, mode).Scan(&listed, &recorded); err != nil || listed != (mode == "disallow") || !recorded {
				t.Fatalf("%s manifest=%t audit=%t err=%v", mode, listed, recorded, err)
			}
		}
	})
	if refused := post(first, operator); refused.Code != http.StatusForbidden || exchanges.Load() != 0 {
		t.Fatalf("Operator got HTTP %d and made %d provider exchanges", refused.Code, exchanges.Load())
	}
	start := make(chan struct{})
	type result struct {
		response *httptest.ResponseRecorder
		actor    string
	}
	results := make(chan result, 2)
	go func() { <-start; results <- result{post(first, ownerA), actorA} }()
	go func() { <-start; results <- result{post(second, ownerB), actorB} }()
	close(start)
	a, b := <-results, <-results
	if a.response.Code != http.StatusNoContent {
		a, b = b, a
	}
	if a.response.Code != http.StatusNoContent || b.response.Code != http.StatusTooManyRequests || exchanges.Load() != 2 || fetches.Load() != 1 {
		t.Fatalf("concurrent manual syncs: HTTP %d and %d, provider exchanges %d, full fetches %d; want 204 and 429 with only one run", a.response.Code, b.response.Code, exchanges.Load(), fetches.Load())
	}
	assertLimited := func(w *httptest.ResponseRecorder) {
		t.Helper()
		retry, err := strconv.Atoi(w.Header().Get("Retry-After"))
		if w.Code != http.StatusTooManyRequests || err != nil || retry < 1 || retry > 900 || !strings.Contains(w.Body.String(), `"error":"rate-limited"`) || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("cooldown refusal: HTTP %d, Retry-After %q, body %s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
		}
	}
	assertLimited(b.response)
	assertLimited(post(router(server, "generation-two"), ownerA))
	if exchanges.Load() != 2 {
		t.Fatal("repeat after same-server renewal dispatched to the provider")
	}
	if !committedBeforeExchange.Load() {
		t.Fatal("actor audit was not visible at the first provider exchange")
	}
	var count int
	var actor string
	var safeData bool
	if err := pool.QueryRow(ctx, `SELECT count(*), coalesce(min(actor_user_id::text), ''), coalesce(bool_and(data = '{"schemaVersion":1}'), false) FROM audit_events WHERE event_type=$1`, event).Scan(&count, &actor, &safeData); err != nil {
		t.Fatal(err)
	}
	if count != 1 || actor != a.actor || !safeData {
		t.Fatal("the admitted sync did not write exactly one actor-attributed audit event")
	}
	if accepted := post(router("synthetic-other-server", "generation-three"), ownerB); accepted.Code != http.StatusNoContent || exchanges.Load() != 4 {
		t.Fatalf("another configured server inherited the cooldown: HTTP %d, exchanges %d", accepted.Code, exchanges.Load())
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_ade_manual_sync_cooldowns SET admitted_at=clock_timestamp()-interval '15 minutes' WHERE server_id=$1`, server); err != nil {
		t.Fatal(err)
	}
	if accepted := post(router(server, "generation-one"), ownerA); accepted.Code != http.StatusNoContent || exchanges.Load() != 6 || deltas.Load() != 1 {
		t.Fatalf("elapsed cooldown did not allow a normal incremental sync: HTTP %d, exchanges %d, incremental fetches %d", accepted.Code, exchanges.Load(), deltas.Load())
	}

	bearer := func(handler http.Handler, secret, body string, mixed bool) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, firstOwnerOrigin+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Set("Content-Type", "application/json")
		if mixed {
			r.Header.Set("Origin", firstOwnerOrigin)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	delegated := router("synthetic-agent-server", "generation-four")
	for _, tc := range []struct {
		name, secret, body string
		mixed              bool
		status             int
	}{
		{"invalid bearer", uuid.NewString(), `{}`, false, http.StatusUnauthorized},
		{"wrong scope", narrow.Secret, `{}`, false, http.StatusForbidden},
		{"mixed transport", agent.Secret, `{}`, true, http.StatusBadRequest},
		{"request-selected server", agent.Secret, `{"server":"synthetic-other-server"}`, false, http.StatusBadRequest},
	} {
		if w := bearer(delegated, tc.secret, tc.body, tc.mixed); w.Code != tc.status || exchanges.Load() != 6 {
			t.Errorf("%s: HTTP %d, exchanges %d; want HTTP %d, exchanges 6", tc.name, w.Code, exchanges.Load(), tc.status)
		}
	}
	agentExchange.Store(true)
	if accepted := bearer(delegated, agent.Secret, `{}`, false); accepted.Code != http.StatusNoContent || exchanges.Load() != 8 {
		t.Fatalf("full-access agent sync: HTTP %d, exchanges %d; want 204 and two new exchanges", accepted.Code, exchanges.Load())
	}
	if !agentLinkedBeforeExchange.Load() {
		t.Fatal("the value-free sync audit and exact credential-use link were not committed before the first agent exchange")
	}
	// The same server cooldown applies to both kinds of request.
	assertLimited(bearer(delegated, agent.Secret, `{}`, false))
	assertLimited(post(delegated, ownerA))
	if count, err := linkedAudits(ctx); err != nil || count != 1 || exchanges.Load() != 8 {
		t.Fatalf("after cooldown refusals: linked events %d (%v), exchanges %d; want one linked event and no new exchanges", count, err, exchanges.Load())
	}

	// The existing full credential can still start a sync as Admin. If the
	// issuer then loses administrative access, stop before fetching devices.
	if err := setIssuerRole(ctx, "admin"); err != nil {
		t.Fatal(err)
	}
	demoteIssuer.Store(true)
	interrupted := router("synthetic-interrupted-server", "generation-five")
	if w := bearer(interrupted, agent.Secret, `{}`, false); w.Code != http.StatusUnauthorized || exchanges.Load() != 9 {
		t.Fatalf("issuer demoted during sync: HTTP %d, exchanges %d; want 401 and only the session exchange", w.Code, exchanges.Load())
	}
	if w := bearer(interrupted, agent.Secret, `{}`, false); w.Code != http.StatusForbidden || exchanges.Load() != 9 {
		t.Fatalf("issuer no longer administrative: HTTP %d, exchanges %d; want 403 and no new exchanges", w.Code, exchanges.Load())
	}
	assertLimited(post(interrupted, ownerA))
	if count, err := linkedAudits(ctx); err != nil || count != 2 || exchanges.Load() != 9 {
		t.Fatalf("after interruption and refusal: linked events %d (%v), exchanges %d; want two linked admissions and no new exchanges", count, err, exchanges.Load())
	}
	var completed, interruptedCommitted bool
	if err := pool.QueryRow(ctx, `SELECT
 EXISTS (SELECT 1 FROM mdm_ade_sync_state WHERE server_id='synthetic-agent-server' AND cursor_value='synthetic-cursor'),
 EXISTS (SELECT 1 FROM mdm_ade_sync_state WHERE server_id='synthetic-interrupted-server' AND cursor_value IS NOT NULL)`).Scan(&completed, &interruptedCommitted); err != nil || !completed || interruptedCommitted {
		t.Fatalf("checkpoint after completion/interruption = %t/%t (%v), want true/false", completed, interruptedCommitted, err)
	}

	w := httptest.NewRecorder()
	delegated.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, firstOwnerOrigin+"/api/v1/openapi.json", nil))
	var document struct {
		Operations map[string]string `json:"x-agent-credential-operations"`
		Paths      map[string]map[string]struct {
			Security []map[string][]string `json:"security"`
		} `json:"paths"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &document) != nil {
		t.Fatalf("live OpenAPI: HTTP %d, want a document", w.Code)
	}
	capability, advertised := document.Operations[operation]
	security := document.Paths[path]["post"].Security
	if !advertised || capability != "" || len(security) != 2 {
		t.Fatal("live OpenAPI did not advertise both browser and structural Owner bearer authority")
	}
	if _, ok := security[1]["APITokenBearer"]; !ok {
		t.Fatal("live OpenAPI did not advertise the bearer security scheme")
	}

	t.Run("beta-catalogue-follows-successful-sync", func(t *testing.T) {
		const betaServer = "synthetic-beta-catalogue-server"
		generation := uuid.New()
		var instance string
		if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
			t.Fatal(err)
		}
		keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x42}, brewcrypto.KeyBytes)})
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err = envelope.Prepare(ctx); err != nil {
			t.Fatal(err)
		}
		catalogue, err = betaprogramme.NewPostgresCatalogue(pool, envelope)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := envelope.SealMDMADEToken(ctx, generation.String(), []byte("synthetic ADE envelope"))
		if err != nil {
			t.Fatal(err)
		}
		owner := h.MigrationPool()
		if _, err := owner.Exec(ctx, `INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag)
VALUES($1,$2,$3,$4,$5,$6)`, generation, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(ctx, `INSERT INTO mdm_instance_credentials
(credential_kind,secret_reference,secret_version_locator,server_uuid,server_name,expires_at,account_hint)
VALUES ('ade-token',$1,$2,$3,'Fixture server',clock_timestamp()+interval '1 hour','fixture-account')`, ade.TokenCustodyReference, generation.String(), betaServer); err != nil {
			t.Fatal(err)
		}
		handler := router(betaServer, generation.String())
		binding := betaprogramme.CatalogueBinding{ServerID: betaServer, CredentialRevision: generation}
		checkSetup := func(status string, programmes []aderead.BetaProgramme, privateIDs ...uuid.UUID) {
			t.Helper()
			before := exchanges.Load()
			response := browserRequest(handler, ownerA, http.MethodGet, "/api/v1/mdm/ade/token-status", nil)
			var setup aderead.TokenStatus
			if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
				json.Unmarshal(response.Body.Bytes(), &setup) != nil || setup.BetaCatalogue == nil {
				t.Fatalf("ADE Setup did not return non-cacheable catalogue metadata: HTTP %d", response.Code)
			}
			if setup.BetaCatalogue.Status != status || setup.BetaCatalogue.Programmes == nil ||
				!slices.Equal(setup.BetaCatalogue.Programmes, programmes) ||
				setup.BetaCatalogue.ObservedAt == nil || setup.BetaCatalogue.LastAttemptAt == nil {
				t.Fatalf("ADE Setup did not report %s with the expected programmes and observation times", status)
			}
			if exchanges.Load() != before || bytes.Contains(response.Body.Bytes(), []byte("synthetic-beta-marker")) ||
				bytes.Contains(response.Body.Bytes(), []byte(generation.String())) {
				t.Fatal("reading ADE Setup performed an upstream lookup or exposed private material")
			}
			for _, id := range privateIDs {
				if bytes.Contains(response.Body.Bytes(), []byte(id.String())) {
					t.Fatal("ADE Setup exposed a private programme identifier")
				}
			}
		}
		resetCooldown := func() {
			t.Helper()
			if _, err := owner.Exec(ctx, `UPDATE mdm_ade_manual_sync_cooldowns SET admitted_at=clock_timestamp()-interval '1 day' WHERE server_id=$1`, betaServer); err != nil {
				t.Fatal(err)
			}
		}
		betaStatus, betaDocument = http.StatusOK, `{"betaEnrollmentTokens":[{"os":"macOS","title":"Fixture Pilot","token":"synthetic-beta-marker"}]}`
		if response := post(handler, ownerA); response.Code != http.StatusNoContent || response.Body.Len() != 0 {
			t.Fatalf("manual sync: got HTTP %d, want empty HTTP 204", response.Code)
		}
		snapshot, err := catalogue.Snapshot(ctx, binding)
		if err != nil || snapshot.Outcome != betaprogramme.CatalogueAvailable || len(snapshot.Programmes) != 1 ||
			snapshot.Programmes[0].OS != "macOS" || snapshot.Programmes[0].SeedingPeriod != "Fixture Pilot" {
			t.Fatalf("manual sync did not publish the fixture beta catalogue: outcome %q, err %v", snapshot.Outcome, err)
		}
		first := snapshot.Programmes[0]
		pilot := []aderead.BetaProgramme{{OS: "macOS", Title: "Fixture Pilot"}}
		checkSetup("available", pilot, first.ID)
		before := exchanges.Load()
		assertLimited(post(handler, ownerA))
		if exchanges.Load() != before {
			t.Fatal("cooldown refusal performed a beta lookup")
		}

		resetCooldown()
		betaStatus = http.StatusServiceUnavailable
		if response := post(handler, ownerA); response.Code != http.StatusNoContent || response.Body.Len() != 0 {
			t.Fatalf("beta lookup failure changed successful device sync: HTTP %d", response.Code)
		}
		snapshot, err = catalogue.Snapshot(ctx, binding)
		if err != nil || snapshot.Outcome != betaprogramme.CatalogueFailed || len(snapshot.Programmes) != 1 || snapshot.Programmes[0] != first {
			t.Fatal("failed beta lookup did not retain the last authoritative programme")
		}
		checkSetup("unavailable", pilot, first.ID)

		resetCooldown()
		syncStatus, betaStatus, betaDocument = http.StatusForbidden, http.StatusOK, `{"betaEnrollmentTokens":[]}`
		if response := post(handler, ownerA); response.Code == http.StatusNoContent {
			t.Fatal("failed device sync returned HTTP 204")
		}
		snapshot, err = catalogue.Snapshot(ctx, binding)
		if err != nil || snapshot.Outcome != betaprogramme.CatalogueFailed || len(snapshot.Programmes) != 1 || snapshot.Programmes[0] != first {
			t.Fatal("failed device sync changed beta catalogue state")
		}

		resetCooldown()
		syncStatus, betaStatus, betaDocument = 0, http.StatusOK, `{"betaEnrollmentTokens":[{"os":"macOS","title":"Fixture Pilot","token":"synthetic-beta-marker-rotated"}]}`
		if response := post(handler, ownerA); response.Code != http.StatusNoContent || response.Body.Len() != 0 {
			t.Fatalf("manual sync during token rotation: got HTTP %d, want empty HTTP 204", response.Code)
		}
		snapshot, err = catalogue.Snapshot(ctx, binding)
		if err != nil || snapshot.Outcome != betaprogramme.CatalogueAvailable || len(snapshot.Programmes) != 1 ||
			snapshot.Programmes[0].ID == first.ID || snapshot.Programmes[0].OS != first.OS || snapshot.Programmes[0].SeedingPeriod != first.SeedingPeriod {
			t.Fatal("manual sync did not replace the scoped material after token rotation")
		}
		rotated := snapshot.Programmes[0].ID
		checkSetup("available", pilot, first.ID, rotated)

		resetCooldown()
		betaDocument = `{"betaEnrollmentTokens":[]}`
		if response := post(handler, ownerA); response.Code != http.StatusNoContent {
			t.Fatalf("manual sync with an empty beta catalogue got HTTP %d", response.Code)
		}
		snapshot, err = catalogue.Snapshot(ctx, binding)
		if err != nil || snapshot.Outcome != betaprogramme.CatalogueEmpty || len(snapshot.Programmes) != 0 {
			t.Fatal("authoritative empty beta catalogue did not retire the programme")
		}
		checkSetup("empty", nil, first.ID, rotated)
	})
}
