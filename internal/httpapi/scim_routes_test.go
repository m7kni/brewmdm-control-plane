package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestSCIMUserPayloadCannotExpressARoleGrant(t *testing.T) {
	t.Parallel()
	request := httptest.NewRequest("POST", "/scim/v2/Users", strings.NewReader(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"subject","userName":"user@example.test","active":true,"roles":[{"value":"owner"}]}`))
	request.Header.Set("Content-Type", "application/scim+json")
	response := httptest.NewRecorder()
	if _, ok := decodeSCIMUser(response, request); ok {
		t.Fatal("SCIM user payload accepted a role-bearing field")
	}
	if response.Code != 400 {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestSCIMCoreSchemaAndSupportedFiltersAreExact(t *testing.T) {
	t.Parallel()
	if !exactSCIMSchemas([]string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "urn:ietf:params:scim:schemas:core:2.0:User") || exactSCIMSchemas(nil, "urn:ietf:params:scim:schemas:core:2.0:User") || exactSCIMSchemas([]string{"urn:ietf:params:scim:schemas:core:2.0:User", "extension"}, "urn:ietf:params:scim:schemas:core:2.0:User") {
		t.Fatal("core schema validation accepted an absent or extended schema set")
	}
	value, ok := exactSCIMEqFilter(`userName eq "person@example.test"`, "userName")
	if !ok || value != "person@example.test" {
		t.Fatalf("supported filter=%q,%t", value, ok)
	}
	for _, unsupported := range []string{`userName eq ""`, `displayName eq "group"`, `userName co "person"`, `userName eq "person" trailing`} {
		if value, ok := exactSCIMEqFilter(unsupported, "userName"); ok {
			t.Fatalf("unsupported filter accepted as %q: %s", value, unsupported)
		}
	}
}

func TestSCIMListPagingBounds(t *testing.T) {
	t.Parallel()
	maxInt := strconv.FormatInt(int64(^uint(0)>>1), 10)
	for _, tc := range []struct {
		name, query  string
		resources    []any
		start, total int
		want         []string
	}{
		{"large count", "?startIndex=2&count=" + maxInt, []any{"a", "b", "c"}, 2, 3, []string{"b", "c"}},
		{"no count", "?startIndex=2", []any{"a", "b", "c"}, 2, 3, []string{"b", "c"}},
		{"outside", "?startIndex=" + maxInt + "&count=" + maxInt, []any{"a"}, int(^uint(0) >> 1), 1, []string{}},
		{"empty", "", []any{}, 1, 0, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			scimRoutes{}.list(response, httptest.NewRequest(http.MethodGet, "/scim/v2/Users"+tc.query, nil), tc.resources)
			var result struct {
				Total     int      `json:"totalResults"`
				Start     int      `json:"startIndex"`
				Count     int      `json:"itemsPerPage"`
				Resources []string `json:"Resources"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusOK || result.Total != tc.total || result.Start != tc.start || result.Count != len(tc.want) || strings.Join(result.Resources, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("unexpected paging response: status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}

type scimRouteSessions struct {
	session     auth.Session
	token, csrf [sha256.Size]byte
}

func (fixture scimRouteSessions) AuthorizeReportRequest(*http.Request, authz.Capability) (auth.Session, error) {
	return fixture.session, nil
}

func setFixtureMapping(ctx context.Context, service *scim.Service, actor auth.Session, group string, role scim.ProvisionedRole) error {
	choice := scim.GroupMappingChoice{Role: role}
	preview, err := service.PreviewGroupMapping(ctx, group, choice)
	if err != nil {
		return err
	}
	return service.SetGroupMapping(ctx, actor, group, choice, preview.Version)
}

func fixtureMappingBody(t *testing.T, service *scim.Service, group string, role scim.ProvisionedRole) string {
	t.Helper()
	preview, err := service.PreviewGroupMapping(t.Context(), group, scim.GroupMappingChoice{Role: role})
	if err != nil {
		t.Fatal(err)
	}
	return `{"role":"` + string(role) + `","scope":{"kind":"fleet"},"expectedVersion":"` + preview.Version + `"}`
}

func TestSCIMBrowserMutationsAreForbiddenWithoutFreshAuthentication(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startSCIMRouteHarness(t)
	owner, _, _, _ := seedSCIMRouteIdentities(ctx, t, harness)
	pool := harness.ApplicationPool()
	service, err := scim.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := NewReportBrowserSessions(auth.NewStore(pool), pool)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://console.example.test"
	router := chi.NewRouter()
	if err := MountSCIMRoutes(router, &SCIMRoutesConfig{Service: service, Sessions: sessions, ExpectedOrigin: origin}); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []struct {
		name, age   string
		rotate, set int
	}{
		{"stale", `clock_timestamp() - interval '2 hours'`, http.StatusForbidden, http.StatusForbidden},
		{"fresh", `clock_timestamp()`, http.StatusCreated, http.StatusNoContent},
	} {
		t.Run(phase.name, func(t *testing.T) {
			if _, err := pool.Exec(ctx, `UPDATE sessions SET fresh_at=`+phase.age+` WHERE id=$1`, owner.session.ID); err != nil {
				t.Fatal(err)
			}
			for _, mutation := range []struct {
				method, path, body string
				want               int
			}{
				{http.MethodPost, "/api/v1/scim/credentials/rotate", "", phase.rotate},
				{http.MethodPut, "/api/v1/scim/group-mappings/fixture-group", fixtureMappingBody(t, service, "fixture-group", scim.RoleAdmin), phase.set},
			} {
				request := httptest.NewRequest(mutation.method, mutation.path, strings.NewReader(mutation.body))
				request.Header.Set("Origin", origin)
				request.Header.Set("Sec-Fetch-Site", "same-origin")
				request.Header.Set("Sec-Fetch-Mode", "cors")
				if mutation.body != "" {
					request.Header.Set("Content-Type", "application/json")
				}
				addBrowserSessionCredentials(request, owner.token[:], owner.csrf[:])
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				// Rotation can return a bearer. Do not include the body in failures.
				if response.Code != mutation.want {
					t.Errorf("%s %s: status=%d, want %d", mutation.method, mutation.path, response.Code, mutation.want)
				}
			}
			if phase.rotate == http.StatusForbidden {
				var credentials, mappings int
				if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM scim_bearer_credentials), (SELECT count(*) FROM scim_group_role_mappings)`).Scan(&credentials, &mappings); err != nil {
					t.Fatal(err)
				}
				if credentials != 0 || mappings != 0 {
					t.Errorf("denied mutations left %d credential and %d mapping rows", credentials, mappings)
				}
			}
		})
	}
}

func seedSCIMRouteSession(ctx context.Context, t *testing.T, harness *testdb.Harness, userID uuid.UUID) scimRouteSessions {
	t.Helper()
	sessionID := uuid.New()
	pool := harness.ApplicationPool()
	token, csrf := sha256.Sum256([]byte("scim-session:"+sessionID.String())), sha256.Sum256([]byte("scim-csrf:"+sessionID.String()))
	tokenDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), token[:]...))
	csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrf[:]...))
	if _, err := pool.Exec(ctx, `INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) SELECT $1,$2,'general',$3,$4,now,now,now+interval '1 hour',now+interval '2 hours' FROM (SELECT clock_timestamp() AS now) clock`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	return scimRouteSessions{session: auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: auth.GeneralSession}, token: token, csrf: csrf}
}

func TestSCIMMappingFailureClasses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startSCIMRouteHarness(t)
	actor, member, _, identity := seedSCIMRouteIdentities(ctx, t, harness)
	service, err := scim.NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	const group = "fixture-group"
	const origin = "https://console.example.test"
	if err := setFixtureMapping(ctx, service, actor.session, group, scim.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ReplaceGroup(ctx, seedSCIMRouteActor(ctx, t, harness), scim.Group{ID: group, DisplayName: "Fixture Group", Members: []string{identity.String()}}); err != nil {
		t.Fatal(err)
	}
	// Exercise the refusal using a fixture whose member is now an Owner.
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='owner',role_source='local',current_role_event_id=NULL WHERE user_id=$1`, member); err != nil {
		t.Fatal(err)
	}
	// The conflict must already exist at preview, independently of any stale version.
	if _, err := service.PreviewGroupMapping(ctx, group, scim.GroupMappingChoice{Role: scim.RoleAuditor}); !errors.Is(err, scim.ErrLastOwner) {
		t.Fatalf("Owner member preview = %v", err)
	}

	router := chi.NewRouter()
	if err := MountSCIMRoutes(router, &SCIMRoutesConfig{Service: service, Sessions: actor, ExpectedOrigin: origin}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, groupID, role, code string
		status                    int
		retryable                 bool
		denyWrite                 bool
	}{
		{"invalid role", group, "owner", "invalid-request", http.StatusBadRequest, false, false},
		{"blank group", "%20", "auditor", "invalid-request", http.StatusBadRequest, false, false},
		{"Owner member", group, "auditor", "invalid-state", http.StatusConflict, false, false},
		{"storage fault", "storage-fault", "auditor", "unavailable", http.StatusServiceUnavailable, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.denyWrite {
				if _, err := harness.MigrationPool().Exec(ctx, `REVOKE INSERT ON scim_group_role_mappings FROM brewmdm_app`); err != nil {
					t.Fatal(err)
				}
			}
			bodyText := `{"role":"` + tc.role + `","scope":{"kind":"fleet"},"expectedVersion":"` + strings.Repeat("0", 64) + `"}`
			if tc.denyWrite {
				bodyText = fixtureMappingBody(t, service, tc.groupID, scim.RoleAuditor)
			}
			request := httptest.NewRequest(http.MethodPut, "/api/v1/scim/group-mappings/"+tc.groupID, strings.NewReader(bodyText))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", origin)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			var body struct {
				Code      string `json:"error"`
				Retryable bool   `json:"retryable"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if response.Code != tc.status || body.Code != tc.code || body.Retryable != tc.retryable {
				t.Fatalf("status=%d code=%s retryable=%t, want %d %s %t", response.Code, body.Code, body.Retryable, tc.status, tc.code, tc.retryable)
			}
		})
	}
}

func TestSCIMMappingSerializesWithNativeDisplayName(t *testing.T) {
	t.Parallel()
	h := startSCIMRouteHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	var requests sync.WaitGroup
	defer func() {
		cancel()
		requests.Wait()
	}()
	pool := h.ApplicationPool()
	owner, member, _, identity := seedSCIMRouteIdentities(ctx, t, h)
	service, err := scim.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	const group = "fixture-group"
	if err := setFixtureMapping(ctx, service, owner.session, group, scim.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ReplaceGroup(ctx, seedSCIMRouteActor(ctx, t, h), scim.Group{ID: group, DisplayName: "Fixture Group", Members: []string{identity.String()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE users SET display_name='Directory Fixture', display_name_source='scim', display_name_updated_at=clock_timestamp() WHERE id=$1`, member); err != nil {
		t.Fatal(err)
	}
	nameAndAudit := func() string {
		t.Helper()
		var state string
		if err := pool.QueryRow(ctx, `SELECT jsonb_build_array(display_name,display_name_source,display_name_updated_at,display_name_updated_by_user_id,(SELECT count(*) FROM audit_events),(SELECT count(*) FROM outbox_events))::text FROM users WHERE id=$1`, member).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := nameAndAudit()
	body := fixtureMappingBody(t, service, group, scim.RoleOperator)

	const origin = "https://console.example.test"
	router := chi.NewRouter()
	sessions := auth.NewStore(pool)
	reportSessions, err := NewReportBrowserSessions(sessions, pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := MountSCIMRoutes(router, &SCIMRoutesConfig{Service: service, Sessions: reportSessions, ExpectedOrigin: origin}); err != nil {
		t.Fatal(err)
	}
	if err := MountAccessLifecycleRoutes(router, &AccessLifecycleRoutesConfig{Service: access.NewService(pool, audit.NewPostgresAppender()), Sessions: sessions, ExpectedOrigin: origin}); err != nil {
		t.Fatal(err)
	}
	put := func(path, body string) <-chan int {
		request := httptest.NewRequestWithContext(ctx, http.MethodPut, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		addBrowserSessionCredentials(request, owner.token[:], owner.csrf[:])
		done := make(chan int, 1)
		requests.Go(func() {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			done <- response.Code
		})
		return done
	}

	// Hold the mapping row so the mapping request pauses before either user row.
	gate, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gate.Rollback(ctx) }()
	if _, err := gate.Exec(ctx, `SELECT external_group_id FROM scim_group_role_mappings WHERE external_group_id=$1 FOR UPDATE`, group); err != nil {
		t.Fatal(err)
	}
	waitBehind := scimRequestWaiter(ctx, t, h)
	mapping := put("/api/v1/scim/group-mappings/"+group, body)
	mappingPID := waitBehind("SCIM mapping", int(gate.Conn().PgConn().PID()), mapping)
	name := put("/api/v1/access/users/"+member.String()+"/display-name", `{"displayName":"Console Fixture"}`)
	waitBehind("native display name", mappingPID, name)
	// The waiting name request must not hold either user or the actor session.
	if _, err := gate.Exec(ctx, `SELECT id FROM users WHERE id=$1 OR id=$2 ORDER BY id FOR UPDATE NOWAIT`, owner.session.UserID, member); err != nil {
		t.Fatalf("user rows were not free before the mapping: %v", err)
	}
	if _, err := gate.Exec(ctx, `SELECT id FROM sessions WHERE id=$1 FOR UPDATE NOWAIT`, owner.session.ID); err != nil {
		t.Fatalf("the actor session was not free before the mapping: %v", err)
	}
	if err := gate.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertStatus := func(operation string, done <-chan int, want int) {
		t.Helper()
		select {
		case status := <-done:
			if status != want {
				t.Errorf("%s returned HTTP %d, want %d", operation, status, want)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	assertStatus("SCIM mapping", mapping, http.StatusNoContent)
	assertStatus("native display name", name, http.StatusConflict)
	if nameAndAudit() != before {
		t.Error("refused name edit changed the SCIM display name, audit or outbox")
	}
	var noOps int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM scim_provisioning_audit_events WHERE operation='mapping.set' AND outcome='no-op' AND subject_id=$1 AND actor_kind='browser-user' AND actor_id=$2`, group, owner.session.UserID).Scan(&noOps); err != nil || noOps != 1 {
		t.Errorf("mapping no-op audit count=%d err=%v, want one event", noOps, err)
	}
}

func scimRequestWaiter(ctx context.Context, t *testing.T, h *testdb.Harness) func(string, int, <-chan int) int {
	return func(operation string, blocker int, done <-chan int) int {
		t.Helper()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			var pid int
			if err := h.AdminPool().QueryRow(ctx, `SELECT COALESCE((SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND $1::integer=ANY(pg_blocking_pids(pid))),0)`, blocker).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			if pid != 0 {
				return pid
			}
			select {
			case status := <-done:
				t.Fatalf("%s returned HTTP %d before queuing behind its predecessor", operation, status)
			case <-tick.C:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
}

func TestSCIMGroupPatchLifecycle(t *testing.T) {
	t.Parallel()
	h := startSCIMRouteHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	var requests sync.WaitGroup
	defer func() { cancel(); requests.Wait() }()
	pool := h.ApplicationPool()
	owner, _, _, _ := seedSCIMRouteIdentities(ctx, t, h)
	service, err := scim.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	token, err := service.RotateBearer(ctx, owner.session)
	if err != nil {
		t.Fatal(err)
	}
	actor, ok := service.VerifyBearer(ctx, token)
	if !ok {
		t.Fatal("fixture bearer not recognised")
	}
	router := chi.NewRouter()
	if err := MountSCIMRoutes(router, &SCIMRoutesConfig{Service: service, Sessions: owner, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	provision := func(subject string) string {
		t.Helper()
		user, err := service.UpsertUser(ctx, actor, scim.User{ExternalID: subject, UserName: subject + "@example.test", Active: true})
		if err != nil {
			t.Fatal(err)
		}
		return user.ID
	}
	first, second := provision("first"), provision("second")
	const group = "fixture-group"
	if err := setFixtureMapping(ctx, service, owner.session, group, scim.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ReplaceGroup(ctx, actor, scim.Group{ID: group, DisplayName: "Fixture Group", Members: []string{first}}); err != nil {
		t.Fatal(err)
	}
	checkAccess := func(want string) {
		t.Helper()
		var ids []string
		if err := pool.QueryRow(ctx, `SELECT ARRAY(SELECT s.id::text FROM scim_identities s JOIN access_assignments a USING(user_id) WHERE a.role_source='scim' AND a.role='operator')`).Scan(&ids); err != nil {
			t.Fatal(err)
		}
		if len(ids) != 1 || ids[0] != want {
			t.Errorf("mapped operators = %v, want only %s", ids, want)
		}
	}
	checkAccess(first)
	patch := func(op, id string) <-chan int {
		body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"` + op + `","path":"members","value":[{"value":"` + id + `"}]}]}`
		request := httptest.NewRequestWithContext(ctx, http.MethodPatch, "/scim/v2/Groups/"+group, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/scim+json")
		request.Header.Set("Authorization", "Bearer "+token)
		done := make(chan int, 1)
		requests.Go(func() {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			done <- response.Code
		})
		return done
	}
	// Queue both requests in a known order before releasing the transaction.
	gate, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gate.Rollback(ctx) }()
	if err := auth.AcquireOwnerInvariantLock(ctx, gate); err != nil {
		t.Fatal(err)
	}
	waitBehind := scimRequestWaiter(ctx, t, h)
	remove := patch("remove", first)
	pid := waitBehind("remove", int(gate.Conn().PgConn().PID()), remove)
	add := patch("add", second)
	waitBehind("add", pid, add)
	if err := gate.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	for _, done := range []<-chan int{remove, add} {
		select {
		case status := <-done:
			if status != http.StatusOK {
				t.Fatalf("group PATCH status = %d", status)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	got, err := service.GetGroup(ctx, group)
	if err != nil {
		t.Fatal(err)
	}
	if got.DisplayName != "Fixture Group" || len(got.Members) != 1 || got.Members[0] != second {
		t.Errorf("unexpected group after PATCH: %+v", got)
	}
	checkAccess(second)
	var events, states int
	if err := pool.QueryRow(ctx, `SELECT count(*),count(DISTINCT details_digest) FROM scim_provisioning_audit_events WHERE operation='group.replace' AND subject_id=$1 AND actor_kind='scim-credential' AND actor_id=$2 AND outcome='changed'`, group, actor.CredentialID).Scan(&events, &states); err != nil || events != 3 || states != 3 {
		t.Errorf("group audit events = %d, distinct states = %d, want creation and two patches, err=%v", events, states, err)
	}
}

func TestSCIMGroupReplacementFailureClasses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, fault string
		status      int
	}{
		{"unknown member", "", http.StatusBadRequest},
		{"inactive member", `UPDATE scim_identities SET active=false, deactivated_at=now()`, http.StatusBadRequest},
		{"membership insert fault", `REVOKE INSERT ON scim_group_memberships FROM brewmdm_app`, http.StatusServiceUnavailable},
		{"user read fault", `REVOKE SELECT ON users FROM brewmdm_app`, http.StatusServiceUnavailable},
		{"role read fault", `REVOKE SELECT ON access_assignments FROM brewmdm_app`, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			harness := startSCIMRouteHarness(t)
			actor, _, _, identity := seedSCIMRouteIdentities(ctx, t, harness)
			service, err := scim.NewService(harness.ApplicationPool())
			if err != nil {
				t.Fatal(err)
			}
			token, err := service.RotateBearer(ctx, actor.session)
			if err != nil {
				t.Fatal(err)
			}
			const group = "fixture-group"
			if err := setFixtureMapping(ctx, service, actor.session, group, scim.RoleOperator); err != nil {
				t.Fatal(err)
			}
			if tc.fault == "" {
				identity = uuid.New()
			} else if _, err := harness.MigrationPool().Exec(ctx, tc.fault); err != nil {
				t.Fatal(err)
			}

			router := chi.NewRouter()
			if err := MountSCIMRoutes(router, &SCIMRoutesConfig{Service: service, Sessions: actor, ExpectedOrigin: "https://console.example.test"}); err != nil {
				t.Fatal(err)
			}
			body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"` + group + `","displayName":"Fixture Group","members":[{"value":"` + identity.String() + `"}]}`
			assertSCIMRouteStatus(t, router, http.MethodPost, "/scim/v2/Groups", body, "Bearer "+token, tc.status)
			if _, err := service.GetGroup(ctx, group); !errors.Is(err, scim.ErrNotFound) {
				t.Fatalf("failed replacement left a group or could not be checked: %v", err)
			}
		})
	}
}

func TestMountedSCIMBearerBoundaryAndUserPathBinding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startSCIMRouteHarness(t)
	actor, userA, userB, identityA := seedSCIMRouteIdentities(ctx, t, harness)
	service, err := scim.NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	firstToken, err := service.RotateBearer(ctx, actor.session)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountSCIMRoutes(router, &SCIMRoutesConfig{Service: service, Sessions: actor, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}

	assertSCIMRouteStatus(t, router, http.MethodGet, "/scim/v2/Users", "", "", http.StatusUnauthorized)
	assertSCIMRouteStatus(t, router, http.MethodGet, "/scim/v2/Users", "", "Bearer malformed", http.StatusUnauthorized)
	assertSCIMRouteStatus(t, router, http.MethodGet, "/scim/v2/Users", "", "Bearer "+firstToken, http.StatusOK)

	// The final base64 digit has unused bits; alternate spellings must not
	// authenticate as the same issued credential. Never print presentations.
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, firstToken[len(firstToken)-1])
	alias := firstToken[:len(firstToken)-1] + string(alphabet[last+1])
	for _, presentation := range []string{alias, firstToken + "=", firstToken[:10] + "\n" + firstToken[10:]} {
		if _, ok := service.VerifyBearer(ctx, presentation); ok {
			t.Error("noncanonical bearer presentation accepted")
		}
	}
	assertSCIMRouteStatus(t, router, http.MethodGet, "/scim/v2/Users", "", "Bearer "+alias, http.StatusUnauthorized)

	if err := setFixtureMapping(ctx, service, actor.session, "fixture-group", scim.RoleOperator); err != nil {
		t.Fatal(err)
	}
	assertSCIMRouteStatus(t, router, http.MethodPost, "/scim/v2/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"fixture-group","displayName":"Fixture Group","members":[]}`, "Bearer "+firstToken, http.StatusCreated)
	for _, resource := range []string{"Users", "Groups"} {
		path := "/scim/v2/" + resource + "?startIndex=2&count=" + strconv.FormatInt(int64(^uint(0)>>1), 10)
		response := performSCIMRoute(router, http.MethodGet, path, "", "Bearer "+firstToken)
		var page struct {
			Total     int               `json:"totalResults"`
			Start     int               `json:"startIndex"`
			Count     int               `json:"itemsPerPage"`
			Resources []json.RawMessage `json:"Resources"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		if response.Code != http.StatusOK || page.Total != 1 || page.Start != 2 || page.Count != 0 || len(page.Resources) != 0 {
			t.Fatalf("%s paging: status=%d body=%s", resource, response.Code, response.Body.String())
		}
	}

	// User A deliberately has a userName equal to user B's OIDC subject. The
	// path resource, not a cross-field list lookup, must own immutable externalId.
	attack := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"subject-b","userName":"changed@example.test","active":true}`
	assertSCIMRouteStatus(t, router, http.MethodPut, "/scim/v2/Users/"+identityA.String(), attack, "Bearer "+firstToken, http.StatusBadRequest)
	var userBState string
	var userBSCIM int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state,(SELECT count(*) FROM scim_identities WHERE user_id=$1) FROM users WHERE id=$1`, userB).Scan(&userBState, &userBSCIM); err != nil {
		t.Fatal(err)
	}
	if userBState != "disabled" || userBSCIM != 0 {
		t.Fatalf("cross-identity PUT changed user B: state=%s scimIdentities=%d", userBState, userBSCIM)
	}
	var userAName, userAExternalID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT user_name,external_id FROM scim_identities WHERE id=$1 AND user_id=$2`, identityA, userA).Scan(&userAName, &userAExternalID); err != nil {
		t.Fatal(err)
	}
	if userAName != "subject-b" || userAExternalID != "subject-a" {
		t.Fatalf("cross-identity PUT changed user A: userName=%s externalId=%s", userAName, userAExternalID)
	}

	filterPath := "/scim/v2/Users?filter=" + url.QueryEscape(`userName eq "subject-a"`)
	response := performSCIMRoute(router, http.MethodGet, filterPath, "", "Bearer "+firstToken)
	if response.Code != http.StatusOK {
		t.Fatalf("filter status=%d body=%s", response.Code, response.Body.String())
	}
	var list struct {
		TotalResults int `json:"totalResults"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &list); err != nil || list.TotalResults != 0 {
		t.Fatalf("userName filter matched externalId: total=%d err=%v body=%s", list.TotalResults, err, response.Body.String())
	}

	valid := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"subject-a","userName":"person-a@example.test","active":true}`
	assertSCIMRouteStatus(t, router, http.MethodPut, "/scim/v2/Users/"+identityA.String(), valid, "Bearer "+firstToken, http.StatusOK)
	firstDigest := scimTestTokenDigest(t, firstToken)
	var credentialID, auditActorID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT c.id::text,a.actor_id::text FROM scim_bearer_credentials c JOIN scim_provisioning_audit_events a ON a.actor_id=c.id WHERE c.token_digest=$1 AND a.operation='user.upsert' ORDER BY a.occurred_at DESC LIMIT 1`, firstDigest[:]).Scan(&credentialID, &auditActorID); err != nil {
		t.Fatal(err)
	}
	if credentialID != auditActorID {
		t.Fatalf("audit actor=%s credential=%s", auditActorID, credentialID)
	}

	secondToken, err := service.RotateBearer(ctx, actor.session)
	if err != nil {
		t.Fatal(err)
	}
	assertSCIMRouteStatus(t, router, http.MethodGet, "/scim/v2/Users", "", "Bearer "+firstToken, http.StatusUnauthorized)
	assertSCIMRouteStatus(t, router, http.MethodGet, "/scim/v2/Users", "", "Bearer "+secondToken, http.StatusOK)
}

// An identity provider that decorates names with invisible or bidirectional
// format characters still provisions: the characters are stripped at ingress on
// every route that writes a name, and the stored and returned name is the clean one.
func TestSCIMUserRoutesStripInvisibleCharactersFromDisplayNamesAndAcceptTheUser(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startSCIMRouteHarness(t)
	actor, userA, userB, identityA := seedSCIMRouteIdentities(ctx, t, harness)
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
	storedName := func() *string {
		t.Helper()
		var name *string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT display_name FROM users WHERE id=$1`, userA).Scan(&name); err != nil {
			t.Fatal(err)
		}
		return name
	}
	put := func(displayName string) *httptest.ResponseRecorder {
		body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"subject-a","userName":"person-a@example.test","displayName":"` + displayName + `","active":true}`
		return performSCIMRoute(router, http.MethodPut, "/scim/v2/Users/"+identityA.String(), body, "Bearer "+token)
	}
	response := put(`Ada\u200b \u202eExample\u2028`)
	var user struct {
		DisplayName *string `json:"displayName"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &user) != nil || user.DisplayName == nil || *user.DisplayName != "Ada Example" {
		t.Fatalf("PUT with decorated name status=%d body=%s, want 200 with the clean name", response.Code, response.Body.String())
	}
	if name := storedName(); name == nil || *name != "Ada Example" {
		t.Fatalf("stored name = %v, want the clean name", name)
	}
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"Grace\u200d\ufeff Hopper"}]}`
	response = performSCIMRoute(router, http.MethodPatch, "/scim/v2/Users/"+identityA.String(), patch, "Bearer "+token)
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &user) != nil || user.DisplayName == nil || *user.DisplayName != "Grace Hopper" {
		t.Fatalf("PATCH with decorated name status=%d body=%s, want 200 with the clean name", response.Code, response.Body.String())
	}
	// A name that is nothing but invisible characters is the absent name, and the
	// user is still accepted.
	response = put(`\u200b\u200e\u2060`)
	if response.Code != http.StatusOK || storedName() != nil {
		t.Fatalf("PUT with a hollow name status=%d stored=%v body=%s, want 200 and no stored name", response.Code, storedName(), response.Body.String())
	}
	// An invisible character next to padding is stripped and the padding trimmed.
	response = put(`\u200f Ada Example \u200f`)
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &user) != nil || user.DisplayName == nil || *user.DisplayName != "Ada Example" {
		t.Fatalf("PUT with a padded decorated name status=%d body=%s, want 200 with the clean name", response.Code, response.Body.String())
	}
	// Other malformed names are still refused and change nothing.
	assertSCIMRouteStatus(t, router, http.MethodPut, "/scim/v2/Users/"+identityA.String(), `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"subject-a","userName":"person-a@example.test","displayName":"Ada\u0000Example","active":true}`, "Bearer "+token, http.StatusBadRequest)
	assertSCIMRouteStatus(t, router, http.MethodPut, "/scim/v2/Users/"+identityA.String(), `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"subject-a","userName":"person-a@example.test","displayName":" Ada","active":true}`, "Bearer "+token, http.StatusBadRequest)

	// POST adopts a user whose externalId has an active OIDC identity but no
	// SCIM identity yet (subject-c), with the same stripping and trimming. The
	// seeded subject-b is locally disabled, which SCIM may not reinstate (#1667).
	userC := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH adopted AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id), assigned AS (INSERT INTO access_assignments(user_id,limited,role) SELECT id,false,'operator' FROM adopted) INSERT INTO oidc_identities (connection_id,issuer,subject,user_id) SELECT c.id,c.issuer,'subject-c',adopted.id FROM oidc_connections c, adopted WHERE c.state='active'`, userC); err != nil {
		t.Fatal(err)
	}
	post := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"subject-c","userName":"person-c@example.test","displayName":"\u200b Grace\u202e Hopper\u2028","active":true}`
	response = performSCIMRoute(router, http.MethodPost, "/scim/v2/Users", post, "Bearer "+token)
	if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &user) != nil || user.DisplayName == nil || *user.DisplayName != "Grace Hopper" {
		t.Fatalf("POST with decorated name status=%d body=%s, want 201 with the clean name", response.Code, response.Body.String())
	}
	var postedName string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT display_name FROM users WHERE id=$1`, userC).Scan(&postedName); err != nil || postedName != "Grace Hopper" {
		t.Fatalf("POST stored name = %q err=%v, want the clean name", postedName, err)
	}
	// The locally disabled subject-b is a conflict and stays disabled.
	refused := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"subject-b","userName":"person-b@example.test","active":true}`
	assertSCIMRouteStatus(t, router, http.MethodPost, "/scim/v2/Users", refused, "Bearer "+token, http.StatusConflict)
	var userBState string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM users WHERE id=$1`, userB).Scan(&userBState); err != nil || userBState != "disabled" {
		t.Fatalf("refused POST left subject-b %q err=%v, want disabled", userBState, err)
	}
}

// PATCH active=true re-submits the stored name through the ingress. A name stored
// before this rule, with an invisible character next to padding, must not block
// reactivation: it is stripped, trimmed and rewritten clean.
func TestSCIMPatchReactivatesAUserWhoseStoredNameHasAnInvisibleCharacterNextToPadding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startSCIMRouteHarness(t)
	actor, userA, _, identityA := seedSCIMRouteIdentities(ctx, t, harness)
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
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE users SET display_name=$2,display_name_source='scim',display_name_updated_at=clock_timestamp(),display_name_updated_by_user_id=NULL WHERE id=$1`, userA, "\u200b Ada Example"); err != nil {
		t.Fatal(err)
	}
	path := "/scim/v2/Users/" + identityA.String()
	patch := func(active string) *httptest.ResponseRecorder {
		return performSCIMRoute(router, http.MethodPatch, path, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":`+active+`}]}`, "Bearer "+token)
	}
	if response := patch("false"); response.Code != http.StatusOK {
		t.Fatalf("PATCH active=false status=%d body=%s", response.Code, response.Body.String())
	}
	response := patch("true")
	var user struct {
		Active      bool    `json:"active"`
		DisplayName *string `json:"displayName"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &user) != nil || !user.Active || user.DisplayName == nil || *user.DisplayName != "Ada Example" {
		t.Fatalf("PATCH active=true status=%d body=%s, want 200, active, with the clean name", response.Code, response.Body.String())
	}
	var state, name string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state,display_name FROM users WHERE id=$1`, userA).Scan(&state, &name); err != nil || state != "active" || name != "Ada Example" {
		t.Fatalf("after reactivation state=%q name=%q err=%v, want active with the clean name", state, name, err)
	}
}

func TestMicrosoftEntraFixtureCompatibilityCorrelatesWithoutDuplicateAndPatchesLifecycle(t *testing.T) {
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

	user, oidc := uuid.New(), uuid.New()
	now := time.Now().UTC()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users (id,state,created_at) VALUES ($1,'active',$2) RETURNING id) INSERT INTO access_assignments(user_id,limited,role) SELECT id,false,'operator' FROM person`, user, now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO oidc_identities (id,connection_id,issuer,subject,user_id,state,created_at) SELECT $1,id,issuer,'entra-oidc-subject',$2,'active',$3 FROM oidc_connections`, oidc, user, now); err != nil {
		t.Fatal(err)
	}
	var beforeUsers, beforeOIDC, beforeSCIM int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM oidc_identities),(SELECT count(*) FROM scim_identities)`).Scan(&beforeUsers, &beforeOIDC, &beforeSCIM); err != nil {
		t.Fatal(err)
	}

	create, err := os.ReadFile("testdata/scim/entra/user-create.json")
	if err != nil {
		t.Fatal(err)
	}
	response := performSCIMRoute(router, http.MethodPost, "/scim/v2/Users", string(create), "Bearer "+token)
	if response.Code != http.StatusCreated {
		t.Fatalf("fixture create status=%d body=%s", response.Code, response.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("fixture create response=%s err=%v", response.Body.String(), err)
	}
	var users, oidcs, scims int
	var issuer, subject string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM users),(SELECT count(*) FROM oidc_identities),(SELECT count(*) FROM scim_identities), (SELECT oidc_issuer FROM scim_identities WHERE id=$1),(SELECT oidc_subject FROM scim_identities WHERE id=$1)`, created.ID).Scan(&users, &oidcs, &scims, &issuer, &subject); err != nil {
		t.Fatal(err)
	}
	if users != beforeUsers || oidcs != beforeOIDC || scims != beforeSCIM+1 || issuer != "https://issuer.example.test" || subject != "entra-oidc-subject" {
		t.Fatalf("account counts users=%d/%d oidc=%d/%d scim=%d/%d correlation=%s/%s", users, beforeUsers, oidcs, beforeOIDC, scims, beforeSCIM+1, issuer, subject)
	}

	lookup := performSCIMRoute(router, http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`externalId eq "entra-oidc-subject"`)+"&startIndex=1&count=1", "", "Bearer "+token)
	if lookup.Code != http.StatusOK || !strings.Contains(lookup.Body.String(), created.ID) {
		t.Fatalf("externalId lookup status=%d body=%s", lookup.Code, lookup.Body.String())
	}
	assertSCIMRouteStatus(t, router, http.MethodGet, "/scim/v2/ServiceProviderConfig", "", "Bearer "+token, http.StatusOK)
	assertSCIMRouteStatus(t, router, http.MethodGet, "/scim/v2/ResourceTypes", "", "Bearer "+token, http.StatusOK)
	assertSCIMRouteStatus(t, router, http.MethodGet, "/scim/v2/Schemas", "", "Bearer "+token, http.StatusOK)
	if err := setFixtureMapping(ctx, service, actor.session, "entra-managed", scim.RoleOperator); err != nil {
		t.Fatal(err)
	}
	assertSCIMRouteStatus(t, router, http.MethodPost, "/scim/v2/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"entra-managed","displayName":"Entra managed","members":[]}`, "Bearer "+token, http.StatusCreated)
	groupPatch, err := os.ReadFile("testdata/scim/entra/group-members-add-patch.json")
	if err != nil {
		t.Fatal(err)
	}
	groupPatch = []byte(strings.ReplaceAll(string(groupPatch), "{{SCIM_USER_ID}}", created.ID))
	groupResponse := performSCIMRoute(router, http.MethodPatch, "/scim/v2/Groups/entra-managed", string(groupPatch), "Bearer "+token)
	if groupResponse.Code != http.StatusOK || !strings.Contains(groupResponse.Body.String(), created.ID) {
		t.Fatalf("fixture group patch status=%d body=%s", groupResponse.Code, groupResponse.Body.String())
	}
	assertSCIMRouteStatus(t, router, http.MethodPatch, "/scim/v2/Groups/entra-managed", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members[value eq \"`+created.ID+`\"]"}]}`, "Bearer "+token, http.StatusOK)
	groupAfterRemoval := performSCIMRoute(router, http.MethodGet, "/scim/v2/Groups/entra-managed", "", "Bearer "+token)
	if groupAfterRemoval.Code != http.StatusOK || strings.Contains(groupAfterRemoval.Body.String(), created.ID) {
		t.Fatalf("group remove status=%d body=%s", groupAfterRemoval.Code, groupAfterRemoval.Body.String())
	}

	patch, err := os.ReadFile("testdata/scim/entra/user-deactivate-patch.json")
	if err != nil {
		t.Fatal(err)
	}
	assertSCIMRouteStatus(t, router, http.MethodPatch, "/scim/v2/Users/"+created.ID, string(patch), "Bearer "+token, http.StatusOK)
	var userState, oidcState string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT u.state,o.state FROM scim_identities s JOIN users u ON u.id=s.user_id JOIN oidc_identities o ON o.id=s.oidc_identity_id WHERE s.id=$1`, created.ID).Scan(&userState, &oidcState); err != nil || userState != "disabled" || oidcState != "disabled" {
		t.Fatalf("deactivation states user=%s oidc=%s err=%v", userState, oidcState, err)
	}
	assertSCIMRouteStatus(t, router, http.MethodPatch, "/scim/v2/Users/"+created.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"externalId","value":"other"}]}`, "Bearer "+token, http.StatusBadRequest)
}

func TestSCIMEntraFixtureBodiesRequireExactContentType(t *testing.T) {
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

	for _, fixture := range []struct {
		name   string
		method string
		path   string
		file   string
	}{
		{name: "user create", method: http.MethodPost, path: "/scim/v2/Users", file: "testdata/scim/entra/user-create.json"},
		{name: "user patch", method: http.MethodPatch, path: "/scim/v2/Users/" + uuid.NewString(), file: "testdata/scim/entra/user-deactivate-patch.json"},
		{name: "group patch", method: http.MethodPatch, path: "/scim/v2/Groups/entra-managed", file: "testdata/scim/entra/group-members-add-patch.json"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			body, readErr := os.ReadFile(fixture.file)
			if readErr != nil {
				t.Fatal(readErr)
			}
			for _, contentType := range []string{"", "application/json"} {
				request := httptest.NewRequest(fixture.method, fixture.path, strings.NewReader(string(body)))
				request.Header.Set("Authorization", "Bearer "+token)
				if contentType != "" {
					request.Header.Set("Content-Type", contentType)
				}
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				if response.Code != http.StatusBadRequest {
					t.Fatalf("Content-Type %q status=%d want=%d body=%s", contentType, response.Code, http.StatusBadRequest, response.Body.String())
				}
			}
		})
	}
}

// startSCIMRouteHarness applies the whole current schema: the SCIM service
// writes typed rows to audit_events, whose constraints later fragments restate.
func startSCIMRouteHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedSCIMRouteIdentities(ctx context.Context, t *testing.T, harness *testdb.Harness) (scimRouteSessions, uuid.UUID, uuid.UUID, uuid.UUID) {
	t.Helper()
	actor, userA, userB, connection, oidcA, oidcB, scimA := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	now := time.Now().UTC()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH people AS (INSERT INTO users (id,state,created_at,disabled_at) VALUES ($1,'active',$4,NULL),($2,'active',$4,NULL),($3,'disabled',$4,$4) RETURNING id) INSERT INTO access_assignments(user_id,limited,role) SELECT id,false,CASE WHEN id=$1 THEN 'owner' ELSE 'operator' END FROM people`, actor, userA, userB, now); err != nil {
		t.Fatal(err)
	}
	discoveryDigest, configDigest := sha256.Sum256([]byte("discovery")), sha256.Sum256([]byte("config"))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO oidc_connections (singleton,id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,jit_enabled,config_revision,config_digest,trust_digest,state,created_at,updated_at) VALUES (true,$1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',$2,'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',false,1,$3,$3,'active',$4,$4)`, connection, discoveryDigest[:], configDigest[:], now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO oidc_identities (id,connection_id,issuer,subject,user_id,state,created_at,disabled_at) VALUES ($1,$3,'https://issuer.example.test','subject-a',$4,'active',$6,NULL),($2,$3,'https://issuer.example.test','subject-b',$5,'disabled',$6,$6)`, oidcA, oidcB, connection, userA, userB, now); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO scim_identities (id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES ($1,'subject-a','subject-b',$2,$3,'https://issuer.example.test','subject-a',true,$4,$4)`, scimA, userA, oidcA, now); err != nil {
		t.Fatal(err)
	}
	return seedSCIMRouteSession(ctx, t, harness, actor), userA, userB, scimA
}

// seedSCIMRouteActor gives a service-level call the active credential row of
// the active connection that every SCIM write re-reads (#1667).
func seedSCIMRouteActor(ctx context.Context, t *testing.T, harness *testdb.Harness) scim.Actor {
	t.Helper()
	credential := uuid.New()
	digest := sha256.Sum256(credential[:])
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at) VALUES ($1,$2,'active',clock_timestamp())`, credential, digest[:]); err != nil {
		t.Fatal(err)
	}
	return scim.Actor{CredentialID: credential.String()}
}

func assertSCIMRouteStatus(t *testing.T, router http.Handler, method, path, body, authorization string, want int) {
	t.Helper()
	response := performSCIMRoute(router, method, path, body, authorization)
	if response.Code != want {
		t.Fatalf("%s %s status=%d want=%d body=%s", method, path, response.Code, want, response.Body.String())
	}
}

func performSCIMRoute(router http.Handler, method, path, body, authorization string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/scim+json")
	}
	if authorization != "" {
		request.Header.Set("Authorization", authorization)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func scimTestTokenDigest(t *testing.T, presentation string) [32]byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(presentation)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(append(append([]byte("brewmdm.scim-bearer/v1"), 0), raw...))
}
