package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func TestMountedOutboundMailTestAttribution(t *testing.T) {
	ctx := t.Context()
	harness, idp := startLedgerSchemaHarness(t), newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	pool := harness.ApplicationPool()
	const (
		settings   = "/api/v1/settings/outbound-mail"
		path       = settings + "/test"
		operation  = "POST " + path
		event      = "settings.outbound-mail.test-recorded"
		accessPath = "/api/v1/access/api-tokens"
		recipient  = "fixture-mail-test@example.test"
		bounce     = "fixture-mail-bounce@example.test"
		unmatched  = "fixture-mail-unmatched@example.test"
		uncertain  = "fixture-mail-uncertain@example.test"
		from       = "fixture-mail-sender@example.test"
		account    = "1234567890abcdef"
	)
	credential := uuid.NewString()
	var calls, uncertainCalls atomic.Int32
	var duringSend func() error
	original := http.DefaultTransport
	http.DefaultTransport = catalogueTransport(func(request *http.Request) (*http.Response, error) {
		if request.URL.Scheme+"://"+request.URL.Host == idp.server.URL {
			return idp.server.Client().Transport.RoundTrip(request)
		}
		if request.URL.Host != "api.cloudflare.com" {
			return nil, io.ErrUnexpectedEOF
		}
		calls.Add(1)
		defer func() { _ = request.Body.Close() }()
		var message struct {
			From struct{ Address string }
			To   []string
		}
		if request.Method != http.MethodPost || request.Header.Get("Authorization") != "Bearer "+credential ||
			json.NewDecoder(request.Body).Decode(&message) != nil || message.From.Address != from || len(message.To) != 1 {
			return nil, io.ErrUnexpectedEOF
		}
		if duringSend != nil {
			if err := duringSend(); err != nil {
				return nil, err
			}
		}
		status := http.StatusOK
		result := `{"queued":["` + message.To[0] + `"],"message_id":"synthetic-provider-only"}`
		switch message.To[0] {
		case recipient:
		case bounce:
			result = `{"permanent_bounces":["` + bounce + `"]}`
		case unmatched:
			result = `{"queued":["` + recipient + `"],"permanent_bounces":["` + bounce + `"]}`
		case uncertain:
			// A replay would succeed. The existing test sender must not make it.
			if uncertainCalls.Add(1) == 1 {
				status = http.StatusInternalServerError
			}
		default:
			return nil, io.ErrUnexpectedEOF
		}
		body := `{"success":true,"errors":[],"messages":[],"result":` + result + `}`
		if status != http.StatusOK {
			body = `{"success":false,"errors":[],"messages":[]}`
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = original })
	tokens, err := newServingAPITokenService(pool)
	if err != nil {
		t.Fatal(err)
	}
	auditReads, err := auditexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL), func(routes *httpapi.RouterConfig) {
		routes.APITokens = &httpapi.APITokenRoutesConfig{Sessions: routes.BrowserSessions, Service: tokens, ExpectedOrigin: firstOwnerOrigin}
		sessions, err := httpapi.NewReportBrowserSessions(routes.BrowserSessions, pool)
		if err != nil {
			t.Fatal(err)
		}
		routes.AuditExport = &httpapi.AuditExportRoutesConfig{Sessions: sessions, Service: auditReads, ExpectedOrigin: firstOwnerOrigin}
	})
	browser := console.signIn(oidcOnlySubject)
	console.confirmIdentityProvider(browser, oidcOnlySubject)
	saveBody := func(expected int64) string {
		return fmt.Sprintf(`{"expectedRevision":%d,"connection":{"transport":"cloudflare-api","fromAddress":%q,"accountId":%q,"credential":%q}}`, expected, from, account, credential)
	}
	requireView := func(t *testing.T, r *httptest.ResponseRecorder, revision int64, state string) {
		t.Helper()
		var view runtimesettings.OutboundMailView
		if r.Code != http.StatusOK {
			t.Fatalf("mounted mail settings HTTP %d, want 200", r.Code)
		}
		if json.Unmarshal(r.Body.Bytes(), &view) != nil || view.Revision != revision || view.State != state || !view.RestartPending ||
			view.Transport != "cloudflare-api" || view.FromAddress != from || view.AccountID != account || r.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("saved connection did not return the expected masked browser view")
		}
		for _, private := range []string{credential, recipient, bounce, unmatched, uncertain, "synthetic-provider-only"} {
			if strings.Contains(r.Body.String(), private) {
				t.Fatal("mail view disclosed test material")
			}
		}
	}
	requireView(t, console.browserRequest(browser, http.MethodPut, settings, saveBody(0)), 1, "not-tested")
	if status := console.call(browser, http.MethodPost, "/api/v1/session/step-up/end", "{}", nil); status != http.StatusOK {
		t.Fatalf("end the browser's save elevation: HTTP %d", status)
	}
	browserSession, err := base64.RawURLEncoding.DecodeString(browser.session.Value)
	if err != nil {
		t.Fatal("decode the synthetic browser session")
	}
	browserCSRF, err := base64.RawURLEncoding.DecodeString(browser.csrf.Value)
	if err != nil {
		t.Fatal("decode the synthetic browser CSRF")
	}
	browserActor, err := auth.NewStore(pool).AuthorizeSession(ctx, browserSession, browserCSRF, auth.GeneralSession)
	if err != nil {
		t.Fatal("resolve the synthetic browser session")
	}

	issuerID := uuid.NewString()
	if tag, err := pool.Exec(ctx, `WITH person AS (
		INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id
	), fixture_owner AS (
		INSERT INTO access_assignments(user_id,role,role_source,limited)
		SELECT id,'owner','local',false FROM person RETURNING user_id AS id
	) INSERT INTO oidc_identities (connection_id, issuer, subject, user_id, state)
	SELECT c.id, c.issuer, $2, u.id, 'active' FROM oidc_connections c CROSS JOIN fixture_owner u
	WHERE c.state='active'`, issuerID, ordinaryOIDCOwnerSubject); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("assign the synthetic credential issuer to the startup-bound provider")
	}
	issuer := console.signIn(ordinaryOIDCOwnerSubject)
	console.confirmIdentityProvider(issuer, ordinaryOIDCOwnerSubject)
	mint := func(t *testing.T, scope apitoken.Scope) apitoken.Minted {
		t.Helper()
		body := fmt.Sprintf(`{"name":"synthetic mail fixture","scopes":[%q],"expiresAt":%q}`, scope, time.Now().UTC().Add(time.Hour).Format(time.RFC3339))
		r := console.browserRequest(issuer, http.MethodPost, accessPath, body)
		var token apitoken.Minted
		if r.Code != http.StatusCreated || json.Unmarshal(r.Body.Bytes(), &token) != nil || token.Secret == "" ||
			uuid.Validate(token.Token.ID) != nil || token.Token.CreatedByUserID != issuerID {
			t.Fatalf("mint the synthetic credential: HTTP %d, want 201", r.Code)
		}
		return token
	}
	bearerRequest := func(token apitoken.Minted, body string) *http.Request {
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, firstOwnerOrigin+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token.Secret)
		return r
	}
	browserMutation := func(ctx context.Context, actor consoleAccount, method, path, body string) *http.Request {
		r := httptest.NewRequestWithContext(ctx, method, firstOwnerOrigin+path, strings.NewReader(body))
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		r.Header.Set("Origin", firstOwnerOrigin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("X-CSRF-Token", actor.csrf.Value)
		r.AddCookie(actor.csrf)
		r.AddCookie(actor.session)
		return r
	}
	testBody := func(revision int64, to string) string {
		return fmt.Sprintf(`{"expectedRevision":%d,"recipient":%q}`, revision, to)
	}
	requireCalls := func(t *testing.T, want int32) {
		t.Helper()
		if got := calls.Load(); got != want {
			t.Fatalf("synthetic mail exchanges: %d, want %d", got, want)
		}
	}
	requireFact := func(t *testing.T, actor, session string, use uuid.UUID, revision int64, outcome string) uuid.UUID {
		t.Helper()
		var facts []uuid.UUID
		if err := pool.QueryRow(ctx, `SELECT array_agg(a.id) FROM audit_events a LEFT JOIN api_agent_domain_events l ON l.event_id=a.id
	WHERE a.event_type=$1 AND a.actor_user_id=$2 AND a.actor_device_id IS NULL AND a.subject_id IS NULL
	  AND l.use_event_id IS NOT DISTINCT FROM NULLIF($4::uuid,$7::uuid)
	  AND a.data = (jsonb_build_object('schemaVersion',1,'revision',$5::bigint,'outcome',$6::text) ||
	    CASE WHEN $3::text='' THEN '{}'::jsonb ELSE jsonb_build_object('sessionId',$3::text) END)
	  AND NOT EXISTS (SELECT FROM api_agent_resource_effects WHERE use_event_id=l.use_event_id)
	  AND EXISTS (SELECT FROM outbox_events WHERE topic='audit.event-recorded' AND payload=jsonb_build_object('auditEventId',a.id::text))`,
			event, actor, session, use, revision, outcome, uuid.Nil).Scan(&facts); err != nil {
			t.Fatal("read the value-free outbound test audit fact")
		}
		if len(facts) != 1 || facts[0] == uuid.Nil {
			t.Fatalf("exact outbound test audit facts: %d, want 1", len(facts))
		}
		return facts[0]
	}
	requireUse := func(t *testing.T, token apitoken.Minted, previous uuid.UUID) uuid.UUID {
		t.Helper()
		var uses []uuid.UUID
		if err := pool.QueryRow(ctx, `SELECT array_agg(id) FROM api_token_audit_events
	WHERE actor_kind='api-token' AND operation='use' AND actor_user_id=$1 AND actor_token_id=$2 AND subject_token_id=$2
	  AND request_operation=$3 AND scopes=ARRAY['agent:operations'] AND id<>$4`, issuerID, token.Token.ID, operation, previous).Scan(&uses); err != nil || len(uses) != 1 || uses[0] == uuid.Nil {
			t.Fatal("wanted the exact admitted use of the synthetic Owner's credential on the mounted route")
		}
		return uses[0]
	}
	factCount := func(t *testing.T) int {
		t.Helper()
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type=$1`, event).Scan(&count); err != nil {
			t.Fatal("count saved mail test facts")
		}
		return count
	}
	requireNoEffect := func(t *testing.T, use uuid.UUID, before int) {
		t.Helper()
		var linked bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM api_agent_domain_events WHERE use_event_id=$1)
			OR EXISTS(SELECT FROM api_agent_resource_effects WHERE use_event_id=$1)`, use).Scan(&linked); err != nil || linked || factCount(t) != before {
			t.Fatal("unacknowledged test acquired a persisted effect")
		}
	}
	savedState := func(t *testing.T) string {
		t.Helper()
		var view runtimesettings.OutboundMailView
		r := console.browserRequest(browser, http.MethodGet, settings, "")
		if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &view) != nil {
			t.Fatalf("read back mail settings: HTTP %d", r.Code)
		}
		return view.State
	}
	exec := func(t *testing.T, statements ...string) {
		t.Helper()
		for _, statement := range statements {
			if _, err := harness.MigrationPool().Exec(ctx, statement); err != nil {
				t.Fatal("install or remove the synthetic database fault")
			}
		}
	}
	requireFailure := func(t *testing.T, response *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		if response.Code != status {
			t.Fatalf("refused mail test HTTP %d, want %d", response.Code, status)
		}
		if code != "" && strings.TrimSpace(response.Body.String()) != `{"error":"`+code+`"}` {
			t.Fatal("mail test failure did not return its closed error")
		}
	}

	t.Run("browser", func(t *testing.T) {
		before, facts := calls.Load(), factCount(t)
		requireView(t, console.browserRequest(browser, http.MethodPost, path, testBody(1, recipient)), 1, "usable")
		requireView(t, console.browserRequest(browser, http.MethodGet, settings, ""), 1, "usable")
		requireCalls(t, before+1)
		fact := requireFact(t, browserActor.UserID, browserActor.ID, uuid.Nil, 1, "accepted")
		if factCount(t) != facts+1 {
			t.Fatal("one browser submission must record one outcome")
		}
		r := console.browserRequest(browser, http.MethodGet, "/api/v1/audit-events/timeline?eventNames="+event, "")
		var timeline auditexport.TimelinePage
		if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), &timeline) != nil || len(timeline.Items) != 1 ||
			timeline.Items[0].ID != fact.String() || timeline.Items[0].EventType != event || strings.Contains(r.Body.String(), `"data":`) {
			t.Fatalf("the mounted audit timeline did not serve the same named event without its raw data: HTTP %d", r.Code)
		}
	})
	t.Run("bearer", func(t *testing.T) {
		token := mint(t, apitoken.AgentOperations)
		before, facts := calls.Load(), factCount(t)
		requireView(t, console.record(bearerRequest(token, testBody(1, recipient))), 1, "usable")
		requireCalls(t, before+1)
		use := requireUse(t, token, uuid.Nil)
		fact := requireFact(t, issuerID, "", use, 1, "accepted")
		var ledger struct{ Items []apitoken.AuditEvent }
		if status := console.call(issuer, http.MethodGet, "/api/v1/access/api-token-audit-events", "", &ledger); status != http.StatusOK {
			t.Fatalf("read the served API token audit ledger: HTTP %d", status)
		}
		linked := false
		for _, entry := range ledger.Items {
			if entry.ID == use.String() {
				linked = entry.ResourceID == nil && len(entry.DomainEventIDs) == 1 && entry.DomainEventIDs[0] == fact.String()
			}
		}
		if !linked {
			t.Fatal("the served audit ledger did not expose the exact fact for this use")
		}
		// No idempotency key or stored replay: explicitly requesting a second
		// test sends again and keeps the old fact attached to the old use.
		requireView(t, console.record(bearerRequest(token, testBody(1, recipient))), 1, "usable")
		requireView(t, console.browserRequest(browser, http.MethodGet, settings, ""), 1, "usable")
		requireCalls(t, before+2)
		second := requireUse(t, token, use)
		requireFact(t, issuerID, "", second, 1, "accepted")
		requireFact(t, issuerID, "", use, 1, "accepted")
		if factCount(t) != facts+2 {
			t.Fatal("two bearer submissions must record two outcomes")
		}
	})
	t.Run("bearer-read", func(t *testing.T) {
		token, restricted := mint(t, apitoken.AgentOperations), mint(t, apitoken.FleetRead)
		read := func(token apitoken.Minted) *httptest.ResponseRecorder {
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, firstOwnerOrigin+settings, nil)
			r.Header.Set("Authorization", "Bearer "+token.Secret)
			return console.record(r)
		}
		person, agent := console.browserRequest(browser, http.MethodGet, settings, ""), read(token)
		requireView(t, agent, 1, "usable")
		if agent.Body.String() != person.Body.String() {
			t.Fatal("an Owner's credential and a person read different mail settings")
		}
		refused := read(restricted)
		requireFailure(t, refused, http.StatusForbidden, "")
		if strings.Contains(refused.Body.String(), from) || strings.Contains(refused.Body.String(), account) {
			t.Fatal("the refusal disclosed the mail connection")
		}
	})
	t.Run("negative-and-unknown", func(t *testing.T) {
		for _, tc := range []struct{ name, to, outcome string }{
			{"explicit-recipient-bounce", bounce, "not-accepted"},
			{"unmatched-receipt", unmatched, "unknown"},
			{"uncertain-send", uncertain, "unknown"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				token := mint(t, apitoken.AgentOperations)
				before, facts := calls.Load(), factCount(t)
				requireView(t, console.record(bearerRequest(token, testBody(1, tc.to))), 1, "failed")
				requireView(t, console.browserRequest(browser, http.MethodGet, settings, ""), 1, "failed")
				requireCalls(t, before+1)
				requireFact(t, issuerID, "", requireUse(t, token, uuid.Nil), 1, tc.outcome)
				if factCount(t) != facts+1 {
					t.Fatal("one negative or ambiguous submission must record one outcome")
				}
			})
		}
	})
	t.Run("refusals", func(t *testing.T) {
		before, facts, state := calls.Load(), factCount(t), savedState(t)
		token, read := mint(t, apitoken.AgentOperations), mint(t, apitoken.FleetRead)
		mixed := bearerRequest(token, testBody(1, recipient))
		mixed.AddCookie(browser.session)
		withoutCSRF := browserMutation(ctx, browser, http.MethodPost, path, testBody(1, recipient))
		withoutCSRF.Header.Del("X-CSRF-Token")
		keyed := bearerRequest(token, testBody(1, recipient))
		keyed.Header.Set("Idempotency-Key", "synthetic-request-key")
		for _, tc := range []struct {
			name string
			r    *http.Request
			want int
		}{
			{"mixed-presentation", mixed, http.StatusBadRequest},
			{"missing-csrf", withoutCSRF, http.StatusUnauthorized},
			{"read-scope", bearerRequest(read, testBody(1, recipient)), http.StatusForbidden},
			{"unknown-field", browserMutation(ctx, browser, http.MethodPost, path, `{"expectedRevision":1,"recipient":"`+recipient+`","extra":true}`), http.StatusBadRequest},
			{"invalid-recipient", browserMutation(ctx, browser, http.MethodPost, path, testBody(1, "not-an-address")), http.StatusBadRequest},
			{"nonpositive-revision", browserMutation(ctx, browser, http.MethodPost, path, testBody(0, recipient)), http.StatusBadRequest},
			{"stale-revision", browserMutation(ctx, browser, http.MethodPost, path, testBody(2, recipient)), http.StatusConflict},
			{"idempotency-key", keyed, http.StatusBadRequest},
		} {
			t.Run(tc.name, func(t *testing.T) {
				requireFailure(t, console.record(tc.r), tc.want, "")
				requireCalls(t, before)
				if factCount(t) != facts {
					t.Fatal("pre-send refusal recorded an outcome")
				}
			})
		}
		requireView(t, console.browserRequest(browser, http.MethodGet, settings, ""), 1, state)
	})
	t.Run("authority-lost-before-send", func(t *testing.T) {
		token := mint(t, apitoken.AgentOperations)
		before, facts, state := calls.Load(), factCount(t), savedState(t)
		// Expire authority at the end of real admission, leaving an admitted
		// use for the service to reject before it reaches the synthetic sender.
		exec(t, `CREATE FUNCTION fixture_mail_revoke_on_admission() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
		  UPDATE api_tokens SET revoked_at=clock_timestamp(), revoked_by_user_id=NEW.actor_user_id WHERE id=NEW.actor_token_id;
		  RETURN NEW;
		END; $$`, `CREATE TRIGGER fixture_mail_revoke_on_admission AFTER INSERT ON api_token_audit_events FOR EACH ROW
		WHEN (NEW.operation='use' AND NEW.request_operation='POST /api/v1/settings/outbound-mail/test')
		EXECUTE FUNCTION fixture_mail_revoke_on_admission()`)
		t.Cleanup(func() {
			exec(t, `DROP TRIGGER fixture_mail_revoke_on_admission ON api_token_audit_events`, `DROP FUNCTION fixture_mail_revoke_on_admission()`)
		})
		requireFailure(t, console.record(bearerRequest(token, testBody(1, recipient))), http.StatusForbidden, "forbidden")
		requireCalls(t, before)
		requireNoEffect(t, requireUse(t, token, uuid.Nil), facts)
		requireView(t, console.browserRequest(browser, http.MethodGet, settings, ""), 1, state)
	})
	t.Run("authority-lost-during-send", func(t *testing.T) {
		token := mint(t, apitoken.AgentOperations)
		before, facts, state := calls.Load(), factCount(t), savedState(t)
		duringSend = func() error {
			r := browserMutation(ctx, issuer, http.MethodDelete, accessPath+"/"+token.Token.ID, "")
			if console.record(r).Code != http.StatusNoContent {
				return io.ErrUnexpectedEOF
			}
			return nil
		}
		t.Cleanup(func() { duringSend = nil })
		requireFailure(t, console.record(bearerRequest(token, testBody(1, recipient))), http.StatusServiceUnavailable, "unavailable")
		requireCalls(t, before+1)
		requireNoEffect(t, requireUse(t, token, uuid.Nil), facts)
		requireView(t, console.browserRequest(browser, http.MethodGet, settings, ""), 1, state)
		requireFailure(t, console.record(bearerRequest(token, testBody(1, recipient))), http.StatusUnauthorized, "")
		requireCalls(t, before+1)
	})
	for _, fault := range []struct {
		name     string
		up, down []string
	}{
		{"audit-link-failure", []string{`ALTER TABLE api_agent_domain_events ADD CONSTRAINT fixture_mail_test_refuse_link CHECK (false) NOT VALID`},
			[]string{`ALTER TABLE api_agent_domain_events DROP CONSTRAINT fixture_mail_test_refuse_link`}},
		{"commit-failure", []string{`CREATE FUNCTION fixture_mail_test_refuse_commit() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'synthetic mail test commit fault'; END; $$`,
			`CREATE CONSTRAINT TRIGGER fixture_mail_test_refuse_commit AFTER INSERT ON audit_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
			 WHEN (NEW.event_type='settings.outbound-mail.test-recorded') EXECUTE FUNCTION fixture_mail_test_refuse_commit()`},
			[]string{`DROP TRIGGER fixture_mail_test_refuse_commit ON audit_events`, `DROP FUNCTION fixture_mail_test_refuse_commit()`}},
	} {
		t.Run(fault.name, func(t *testing.T) {
			token := mint(t, apitoken.AgentOperations)
			before, facts, state := calls.Load(), factCount(t), savedState(t)
			exec(t, fault.up...)
			t.Cleanup(func() { exec(t, fault.down...) })
			to := recipient
			if state == "usable" {
				to = bounce // The attempted CAS would change the previous marker.
			}
			requireFailure(t, console.record(bearerRequest(token, testBody(1, to))), http.StatusServiceUnavailable, "unavailable")
			requireCalls(t, before+1)
			requireNoEffect(t, requireUse(t, token, uuid.Nil), facts)
			requireView(t, console.browserRequest(browser, http.MethodGet, settings, ""), 1, state)
		})
	}
	t.Run("openapi", func(t *testing.T) {
		var document struct {
			Operations map[string]string `json:"x-agent-credential-operations"`
			Paths      map[string]map[string]struct {
				Security []map[string][]string `json:"security"`
			} `json:"paths"`
		}
		if status := console.call(browser, http.MethodGet, "/api/v1/openapi.json", "", &document); status != http.StatusOK {
			t.Fatalf("served OpenAPI: HTTP %d", status)
		}
		security := document.Paths[path]["post"].Security
		if document.Operations[operation] != "governance.mutate" || len(security) != 2 {
			t.Fatal("served test operation must describe both browser and bearer authority")
		}
		if _, ok := security[1]["APITokenBearer"]; !ok {
			t.Fatal("served mail test does not advertise the admitted bearer mode")
		}
		// An Owner's credential reads what its Owner reads (ruling R7).
		readSecurity := document.Paths[settings]["get"].Security
		if document.Operations[http.MethodGet+" "+settings] != "governance.read" || len(readSecurity) != 2 {
			t.Fatal("served connection read must describe its own browser and bearer authority")
		}
		if _, ok := readSecurity[1]["APITokenBearer"]; !ok {
			t.Fatal("served connection read does not advertise the admitted bearer mode")
		}
		// Migration 245 separately admits attributed connection saves (#3042).
		saveSecurity := document.Paths[settings]["put"].Security
		if document.Operations[http.MethodPut+" "+settings] != "governance.mutate" || len(saveSecurity) != 2 {
			t.Fatal("served connection save must describe its own browser and bearer authority")
		}
		if _, ok := saveSecurity[1]["APITokenBearer"]; !ok {
			t.Fatal("served connection save does not advertise the separately admitted bearer mode")
		}
	})
	t.Run("closed-audit-shape", func(t *testing.T) {
		for _, data := range []string{
			`{"schemaVersion":1,"revision":1,"outcome":"anything-else"}`,
			`{"schemaVersion":1,"revision":1,"outcome":"accepted","response":"synthetic-value"}`,
			`{"schemaVersion":1,"revision":9223372036854775808,"outcome":"unknown"}`,
			`{"schemaVersion":1,"revision":"1","outcome":"unknown"}`,
			`{"schemaVersion":1,"revision":0,"outcome":"unknown"}`,
			`{"schemaVersion":1,"revision":1,"outcome":"not-accepted","sessionId":null}`,
			`{"schemaVersion":1,"revision":1,"outcome":"not-accepted","sessionId":"00000000-0000-0000-0000-000000000000"}`,
		} {
			_, err := pool.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data)
			VALUES ($1,$2,clock_timestamp(),$3::jsonb)`, event, browserActor.UserID, data)
			var check *pgconn.PgError
			if !errors.As(err, &check) || check.Code != "23514" || check.ConstraintName != "audit_events_outbound_mail_test_recorded_check" {
				t.Fatal("the outbound test audit shape did not refuse a disallowed fact")
			}
		}
	})
	t.Run("revision-changed-during-send", func(t *testing.T) {
		token := mint(t, apitoken.AgentOperations)
		before, facts := calls.Load(), factCount(t)
		duringSend = func() error {
			r := browserMutation(ctx, issuer, http.MethodPut, settings, saveBody(1))
			if console.record(r).Code != http.StatusOK {
				return io.ErrUnexpectedEOF
			}
			return nil
		}
		t.Cleanup(func() { duringSend = nil })
		requireFailure(t, console.record(bearerRequest(token, testBody(1, recipient))), http.StatusConflict, "invalid-state")
		requireCalls(t, before+1)
		requireNoEffect(t, requireUse(t, token, uuid.Nil), facts)
		requireView(t, console.browserRequest(browser, http.MethodGet, settings, ""), 2, "not-tested")
	})
}
