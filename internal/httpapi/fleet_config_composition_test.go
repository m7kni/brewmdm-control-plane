package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocolruntime "github.com/m7kni/brewmdm-protocol/go/protocol"
	"github.com/micromdm/plist"
)

// Exercise RouterConfig, real paired digest credentials, persisted role and
// session authority, and the concrete read-only service over actual local HTTP.
// No manual mount or browser-session stub can hide a missing production mount.
func TestFleetConfigProductionComposition(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	user := uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user)
	type presentation struct {
		id          uuid.UUID
		credentials auth.SessionCredentials
	}
	seed := func(scope authz.SessionScope) presentation {
		t.Helper()
		credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		id := uuid.New()
		token := profileRemovalHTTPDigest("brewmdm.session-token/v1", credentials.SessionToken)
		csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
		exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,$3,$4,$5,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '10 minutes',clock_timestamp()+interval '1 hour')`, id, user, string(scope), token[:], csrf[:])
		if scope == auth.GeneralSession {
			testdb.SignIn(ctx, t, h.ApplicationPool(), id)
		}
		return presentation{id, credentials}
	}
	owner, independent, recovery := seed(auth.GeneralSession), seed(auth.GeneralSession), seed(authz.SessionScope("recovery"))
	brewfileID := uuid.New()
	exec(`INSERT INTO brewfiles(id,name,source,source_digest,authoritative,created_by_user_id,created_at,updated_at) VALUES($1,'Base',$2,$3,false,$4,now(),now())`, brewfileID, []byte("brew \"git\"\n"), make([]byte, 32), user)
	sessions := auth.NewStore(h.ApplicationPool())
	tokens, err := apitoken.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	service, err := fleetconfig.NewService(h.ApplicationPool(), fleetconfig.Limits{MaximumTargets: int(protocolruntime.OperationCommandOperationTargets)})
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://console.example.test"
	git := &movingGitSource{t: t}
	router, err := NewRouter(RouterConfig{ReleaseVersion: "fleet-composition", Ready: fleetHTTPReady{}, BrowserSessions: sessions, BrowserOrigin: origin, FleetConfig: &FleetConfigRoutesConfig{Tokens: tokens, Sessions: sessions, Service: service, ExpectedOrigin: origin, gitTransport: git}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(router)
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 10 * time.Second
	type result struct {
		status int
		header http.Header
		body   []byte
	}
	send := func(method, path string, body []byte, p *presentation, mutate func(*http.Request)) result {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, server.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		if method == http.MethodPost {
			request.Header.Set("Content-Type", "application/json")
		}
		if p != nil {
			addBrowserSessionCredentials(request, p.credentials.SessionToken, p.credentials.CSRFToken)
		}
		if mutate != nil {
			mutate(request)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(response.Body)
		closeErr := response.Body.Close()
		if err != nil || closeErr != nil {
			t.Fatalf("read=%v close=%v", err, closeErr)
		}
		if response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("cacheable response %s %s status=%d body=%s", method, path, response.StatusCode, raw)
		}
		return result{response.StatusCode, response.Header, raw}
	}
	assertStatus := func(r result, status int, code string) {
		t.Helper()
		if r.status != status {
			t.Fatalf("status=%d want=%d body=%s", r.status, status, r.body)
		}
		if code != "" && (!bytes.Contains(r.body, []byte(`"error":"`+code+`"`)) || !bytes.Contains(r.body, []byte(`"requestId":`))) {
			t.Fatalf("missing safe correlated %s: %s", code, r.body)
		}
	}
	documented := send("GET", "/api/v1/openapi.json", nil, nil, nil)
	assertStatus(documented, 200, "")
	var document map[string]any
	if err := json.Unmarshal(documented.body, &document); err != nil {
		t.Fatal(err)
	}
	paths := document["paths"].(map[string]any)
	if _, mounted := paths["/api/v1/fleet-config/apply"]; mounted {
		t.Fatal("apply was documented as mounted")
	}
	for _, operation := range []string{"export", "plan"} {
		post := paths["/api/v1/fleet-config/"+operation].(map[string]any)["post"].(map[string]any)
		if post["x-brewmdm-required-token-scope"] != "fleet-config:"+operation || post["x-brewmdm-browser-capability"] != "fleet-config:"+operation {
			t.Fatal("published fleet scope/capability mismatch")
		}
		wantSecurity := []any{map[string]any{"APITokenBearer": []any{}}, map[string]any{"BrowserSessionCookie": []any{}, "BrowserCSRFCookie": []any{}}}
		if !reflect.DeepEqual(post["security"], wantSecurity) {
			t.Fatal("published fleet authentication alternatives mismatch")
		}
	}
	sessionResult := send("GET", "/api/v1/session", nil, &owner, nil)
	assertStatus(sessionResult, 200, "")
	if err := validateLayerResponse(t, document, "/api/v1/session", "get", "200", sessionResult.body); err != nil {
		t.Fatalf("published session schema rejected real Owner: %v", err)
	}
	var session browserSessionResponse
	if err := json.Unmarshal(sessionResult.body, &session); err != nil {
		t.Fatal(err)
	}
	if !session.Authenticated || session.Role == nil || *session.Role != authz.Owner {
		t.Fatalf("Owner session not authenticated: %s", sessionResult.body)
	}
	// Owner holds apply so a fresh Owner session can mint an apply token; the
	// apply route itself accepts only that scoped bearer, never this session.
	for _, capability := range []authz.Capability{authz.FleetConfigExport, authz.FleetConfigPlan, authz.FleetConfigApply} {
		found := false
		for _, actual := range session.Capabilities {
			if actual == capability {
				found = true
			}
		}
		if !found {
			t.Fatalf("Owner session missing %s", capability)
		}
	}
	fixture, err := os.ReadFile("../../web/e2e/fixtures/owner-device-fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	var generated struct {
		AuthResponses struct {
			Session browserSessionResponse `json:"getSession"`
		} `json:"authResponses"`
	}
	if err = json.Unmarshal(fixture, &generated); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(session.Capabilities, generated.AuthResponses.Session.Capabilities) {
		t.Fatal("generated client fixture differs from persisted Owner projection")
	}
	body := []byte(`{"sourceRevision":"0123456789abcdef0123456789abcdef01234567","scope":{"mode":"complete"}}`)
	exported := send("POST", "/api/v1/fleet-config/export", body, &owner, nil)
	assertStatus(exported, 200, "")
	if err := validateLayerResponse(t, document, "/api/v1/fleet-config/export", "post", "200", exported.body); err != nil {
		t.Fatalf("published export schema rejected real response: %v", err)
	}
	var bundle fleetconfig.ExportResponse
	if err = json.Unmarshal(exported.body, &bundle); err != nil || len(bundle.Files) != 1 {
		t.Fatalf("export=%s err=%v", exported.body, err)
	}
	planBody, err := json.Marshal(fleetconfig.PlanRequest{Root: bundle.Root, Files: bundle.Files})
	if err != nil {
		t.Fatal(err)
	}
	planned := send("POST", "/api/v1/fleet-config/plan", planBody, &owner, nil)
	assertStatus(planned, 200, "")
	if err := validateLayerResponse(t, document, "/api/v1/fleet-config/plan", "post", "200", planned.body); err != nil {
		t.Fatalf("published plan schema rejected real response: %v", err)
	}
	var plan fleetconfig.Plan
	if err = json.Unmarshal(planned.body, &plan); err != nil || len(plan.Entries) != 1 || plan.Entries[0].Action != "noop" || !bytes.Equal(plan.Entries[0].Before, plan.Entries[0].After) || plan.Entries[0].ObservedRevision == nil || *plan.Entries[0].ObservedRevision != 1 {
		t.Fatalf("plan=%s err=%v", planned.body, err)
	}
	const sourceRevision = "0123456789abcdef0123456789abcdef01234567"
	const preprodInstance = "11111111-1111-4111-8111-111111111111"
	const prodInstance = "22222222-2222-4222-8222-222222222222"
	complete := fleetconfig.Scope{Mode: "complete"}
	preprod := fleetExportComparisonFixture(t, sourceRevision, preprodInstance, false, complete)
	prod := fleetExportComparisonFixture(t, sourceRevision, prodInstance, true, complete)
	pairBody := func(left, right string) []byte {
		t.Helper()
		encoded, err := json.Marshal(map[string]string{"preprod": left, "prod": right})
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	compareBody := pairBody(preprod, prod)
	gitBody := []byte(`{"repository":"example/groups","ref":"main","environment":"preprod"}`)
	for _, route := range []struct {
		path string
		body []byte
	}{{"export", body}, {"plan", planBody}, {"plan", gitBody}, {"plan", compareBody}} {
		path := "/api/v1/fleet-config/" + route.path
		for _, tc := range []struct {
			name   string
			p      *presentation
			mutate func(*http.Request)
			status int
			code   string
		}{
			{name: "missing", status: 401, code: "unauthorized"},
			{name: "csrf missing", p: &owner, mutate: func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, status: 401, code: "unauthorized"},
			{name: "csrf mismatch", p: &owner, mutate: func(r *http.Request) { r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43)) }, status: 401, code: "unauthorized"},
			{name: "bad persisted credential", p: &owner, mutate: func(r *http.Request) {
				r.Header.Set("Cookie", "__Host-brewmdm-session="+strings.Repeat("A", 43)+"; __Host-brewmdm-csrf="+r.Header.Get("X-CSRF-Token"))
			}, status: 401, code: "unauthorized"},
			{name: "recovery", p: &recovery, status: 401, code: "unauthorized"},
			{name: "cross origin", p: &owner, mutate: func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }, status: 400, code: "invalid-request"},
			{name: "ambiguous", p: &owner, mutate: func(r *http.Request) { r.Header.Set("Authorization", "Bearer invalid") }, status: 400, code: "ambiguous-authentication"},
		} {
			t.Run(route.path+"/"+tc.name, func(_ *testing.T) { assertStatus(send("POST", path, route.body, tc.p, tc.mutate), tc.status, tc.code) })
		}
		for _, role := range []string{"operator", "auditor"} {
			exec(`UPDATE access_assignments SET role=$2 WHERE user_id=$1`, user, role)
			assertStatus(send("POST", path, route.body, &owner, nil), 403, "forbidden")
		}
		exec(`UPDATE access_assignments SET role='owner' WHERE user_id=$1`, user)
	}
	const planPath = "/api/v1/fleet-config/plan"
	configurationCounts := func() []int64 {
		t.Helper()
		var counts []int64
		err := h.ApplicationPool().QueryRow(ctx, `SELECT ARRAY[
			(SELECT count(*) FROM device_groups), (SELECT count(*) FROM mdm_ade_profiles),
			(SELECT count(*) FROM mdm_profile_assignments), (SELECT count(*) FROM fleet_config_resource_ownership),
			(SELECT count(*) FROM fleet_config_apply_receipts)]`).Scan(&counts)
		if err != nil {
			t.Fatal(err)
		}
		return counts
	}
	beforeComparison := configurationCounts()
	offline := send("POST", planPath, compareBody, &owner, nil)
	assertStatus(offline, 200, "")
	if err := validateLayerResponse(t, document, planPath, "post", "200", offline.body); err != nil {
		t.Fatal(err)
	}
	var comparisonOfExports fleetconfig.ExportComparison
	if err := json.Unmarshal(offline.body, &comparisonOfExports); err != nil {
		t.Fatal(err)
	}
	wantDifferences := []fleetconfig.ExportComparisonRow{
		{Kind: "ADEProfile", Key: fixtureADEKey(), Preprod: "present", Prod: "present", Comparison: "different"},
		{Kind: "DynamicGroup", Key: "macs", Preprod: "present", Prod: "present", Comparison: "same"},
		{Kind: "MDMProfile", Key: "settings-profile", Preprod: "present", Prod: "present", Comparison: "different"},
		{Kind: "StaticGroup", Key: "pilots", Preprod: "not-listed", Prod: "present", Comparison: "prod-only"},
	}
	if comparisonOfExports.SourceRevision != sourceRevision || !reflect.DeepEqual(comparisonOfExports.Resources, wantDifferences) || bytes.Contains(offline.body, []byte("planDigest")) || bytes.Contains(offline.body, []byte("mobileconfig")) || bytes.Contains(offline.body, []byte("architecture")) {
		t.Fatalf("unexpected export comparison: %s", offline.body)
	}
	empty := send("POST", planPath, pairBody(string(exported.body), string(exported.body)), &owner, nil)
	assertStatus(empty, 200, "")
	if !bytes.Contains(empty.body, []byte(`"resources":[]`)) {
		t.Fatalf("non-MDM export produced comparison rows: %s", empty.body)
	}
	// The two unlisted keys are covered, but neither export makes a claim about them.
	leftScope := fleetconfig.Scope{Mode: "partial", Kinds: []string{"StaticGroup", "ADEProfile", "MDMProfile", "DynamicGroup"}, Keys: []string{"unlisted-one", "unlisted-two"}}
	rightScope := fleetconfig.Scope{Mode: "partial", Kinds: []string{"DynamicGroup", "MDMProfile", "ADEProfile", "StaticGroup"}, Keys: []string{"unlisted-two", "unlisted-one"}}
	partialProd := fleetExportComparisonFixture(t, sourceRevision, prodInstance, true, rightScope)
	t.Run("offline_export_scope_equal_reordered", func(t *testing.T) {
		left := fleetExportComparisonFixture(t, sourceRevision, preprodInstance, false, leftScope)
		reply := send("POST", planPath, pairBody(left, partialProd), &owner, nil)
		var got fleetconfig.ExportComparison
		if err := json.Unmarshal(reply.body, &got); reply.status != 200 || err != nil || got.SourceRevision != sourceRevision || !reflect.DeepEqual(got.Resources, wantDifferences) {
			t.Fatalf("reordered equal scopes changed the comparison: status=%d body=%s err=%v", reply.status, reply.body, err)
		}
	})
	for _, tc := range []struct {
		name  string
		left  fleetconfig.Scope
		names []string
	}{
		{"kind", fleetconfig.Scope{Mode: "partial", Kinds: leftScope.Kinds[1:], Keys: leftScope.Keys}, []string{"prod:", "StaticGroup"}},
		{"key", fleetconfig.Scope{Mode: "partial", Kinds: leftScope.Kinds, Keys: []string{"preprod-selection", "unlisted-one"}}, []string{"Preprod:", "preprod-selection", "prod:", "unlisted-two"}},
		{"mode", complete, []string{"Preprod:", "complete", "prod:", "partial"}},
	} {
		t.Run("offline_export_scope_refusal_"+tc.name, func(t *testing.T) {
			left := fleetExportComparisonFixture(t, sourceRevision, preprodInstance, false, tc.left)
			reply := send("POST", planPath, pairBody(left, partialProd), &owner, nil)
			if reply.status != http.StatusBadRequest {
				t.Fatalf("different export scopes must be refused, not compared: status=%d body=%s", reply.status, reply.body)
			}
			if err := validateLayerResponse(t, document, planPath, "post", "400", reply.body); err != nil {
				t.Fatal(err)
			}
			var failure struct {
				Error     string `json:"error"`
				Cause     string `json:"cause"`
				Retryable bool   `json:"retryable"`
			}
			if err := json.Unmarshal(reply.body, &failure); err != nil || failure.Error != "invalid-request" || failure.Retryable {
				t.Fatalf("unexpected scope refusal: %s err=%v", reply.body, err)
			}
			for _, name := range tc.names {
				if !strings.Contains(failure.Cause, name) {
					t.Fatalf("scope refusal did not name %q: %s", name, failure.Cause)
				}
			}
			if strings.Contains(failure.Cause, "pilots") || strings.Contains(failure.Cause, sourceRevision) {
				t.Fatalf("scope refusal exposed a resource row or revision: %s", failure.Cause)
			}
		})
	}
	wrongRevision := fleetExportComparisonFixture(t, strings.Repeat("b", 40), prodInstance, true, complete)
	_, afterDigest, _ := strings.Cut(prod, `"bundleDigest":"`)
	digest, _, _ := strings.Cut(afterDigest, `"`)
	tampered := strings.Replace(prod, digest, strings.Repeat("0", len(digest)), 1)
	for _, invalid := range [][]byte{
		pairBody(preprod, wrongRevision),
		pairBody(preprod, `{"root":null,`+strings.TrimPrefix(prod, "{")), // Duplicate root inside the supplied export.
		pairBody(preprod, tampered),
	} {
		assertStatus(send("POST", planPath, invalid, &owner, nil), 400, "invalid-request")
	}
	if got := configurationCounts(); !reflect.DeepEqual(got, beforeComparison) {
		t.Fatalf("comparison changed configuration or ownership counts: %v -> %v", beforeComparison, got)
	}
	if git.reads.Load() != 0 {
		t.Fatal("denied caller or offline comparison reached GitHub")
	}
	compared := send("POST", planPath, gitBody, &owner, nil)
	assertStatus(compared, 200, "")
	if err := validateLayerResponse(t, document, "/api/v1/fleet-config/plan", "post", "200", compared.body); err != nil {
		t.Fatal(err)
	}
	var comparison fleetconfig.GitComparison
	if err := json.Unmarshal(compared.body, &comparison); err != nil || git.reads.Load() != 4 || comparison.Commit != strings.Repeat("a", 40) || comparison.ObservedAt == "" || len(comparison.Groups) != 1 || bytes.Contains(compared.body, []byte("architecture")) {
		t.Fatalf("unexpected comparison: %s", compared.body)
	}
	group := comparison.Groups[0]
	if group.Key != "macs" || group.Preprod.Path != "base/groups.json" || group.Prod.State != "absent" || group.Action != "create" || group.Prod.Digest == group.Preprod.Digest {
		t.Fatalf("unexpected group: %+v", group)
	}
	// Exhaust the export budget while leaving plan and another persisted
	// session for the same Owner independent.
	for i := 1; i < 60; i++ {
		assertStatus(send("POST", "/api/v1/fleet-config/export", body, &owner, nil), 200, "")
	}
	limited := send("POST", "/api/v1/fleet-config/export", body, &owner, nil)
	assertStatus(limited, 429, "rate-limited")
	retry, err := strconv.Atoi(limited.header.Get("Retry-After"))
	if err != nil || retry < 1 || retry > 60 {
		t.Fatalf("invalid Retry-After %q", limited.header.Get("Retry-After"))
	}
	assertStatus(send("POST", "/api/v1/fleet-config/plan", planBody, &owner, nil), 200, "")
	assertStatus(send("POST", "/api/v1/fleet-config/export", body, &independent, nil), 200, "")
	exec(`UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, independent.id)
	assertStatus(send("POST", "/api/v1/fleet-config/export", body, &independent, nil), 401, "unauthorized")
	// Browser authorization may touch session idle lifetime, but neither endpoint
	// consumes token-use authority or changes author configuration or its revision.
	var revision int64
	var tokenUses int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT configuration_revision,(SELECT count(*) FROM api_token_audit_events) FROM brewfiles WHERE id=$1`, brewfileID).Scan(&revision, &tokenUses); err != nil || revision != 1 || tokenUses != 0 {
		t.Fatalf("revision=%d tokenUses=%d err=%v", revision, tokenUses, err)
	}
	t.Run("portable_git", func(t *testing.T) {
		portable := func(repo, environment string) result {
			t.Helper()
			body, err := json.Marshal(map[string]string{"repository": "example/" + repo, "ref": "main", "environment": environment, "layout": "portable"})
			if err != nil {
				t.Fatal(err)
			}
			return send("POST", planPath, body, &owner, nil)
		}
		before := configurationCounts()
		got := portable("portable", "prod")
		if got.status != http.StatusOK {
			t.Fatalf("portable Git comparison must be served: status=%d", got.status)
		}
		if err := validateLayerResponse(t, document, planPath, "post", "200", got.body); err != nil {
			t.Fatal(err)
		}
		var view struct {
			Commit    string
			Layout    string
			Resources []struct {
				Key, Kind, Action string
				Preprod, Prod     fleetconfig.GitIntent
			}
		}
		if err := json.Unmarshal(got.body, &view); err != nil || view.Layout != "portable" || view.Commit != strings.Repeat("a", 40) || len(view.Resources) != 5 {
			t.Fatalf("unexpected portable result: %s (%v)", got.body, err)
		}
		unmanaged := fleetconfig.GitIntent{State: "unmanaged"}
		common, adeProd, group, assignment, shared := view.Resources[0], view.Resources[1], view.Resources[2], view.Resources[3], view.Resources[4]
		if common.Key != "ade-common" || common.Kind != "ADEDefinition" || common.Action != "create" || common.Preprod.Path != "base/ade-definitions.json" || common.Preprod != common.Prod ||
			adeProd.Key != "ade-prod" || adeProd.Kind != "ADEDefinition" || adeProd.Preprod != unmanaged || adeProd.Prod.Path != "environments/prod/ade-definitions.json" ||
			group.Key != "engineers" || group.Kind != "DynamicGroup" || group.Action != "create" || group.Prod.Path != "base/groups.json" || group.Preprod.Path != "environments/preprod/groups.json" || group.Preprod.Digest == group.Prod.Digest ||
			assignment.Key != "profile-pilot" || assignment.Kind != "ProfileAssignment" || assignment.Action != "unmanaged" || assignment.Preprod.Path != "environments/preprod/profile-assignments.json" || assignment.Prod != unmanaged ||
			shared.Key != "zz-shared" || shared.Preprod != shared.Prod || shared.Prod.Path != "base/groups.json" || bytes.Contains(got.body, []byte("planDigest")) || bytes.Contains(got.body, []byte("architecture")) {
			t.Fatalf("incorrect intended or live comparison: %s", got.body)
		}
		missing := portable("portable", "preprod")
		if missing.status != http.StatusUnprocessableEntity || !bytes.Contains(missing.body, []byte(`profile-pilot`)) || bytes.Contains(missing.body, []byte(`"resources"`)) {
			t.Fatalf("missing library pin must refuse without a partial result: %d %s", missing.status, missing.body)
		}
		for _, tc := range []struct {
			repo   string
			status int
		}{{"portable-missing-file", 503}, {"portable-collision", 400}, {"portable-bad-ade", 400}} {
			refused := portable(tc.repo, "prod")
			if refused.status != tc.status || bytes.Contains(refused.body, []byte(`"resources"`)) {
				t.Fatalf("%s: expected total refusal (%d), got %d %s", tc.repo, tc.status, refused.status, refused.body)
			}
		}
		if after := configurationCounts(); !reflect.DeepEqual(before, after) {
			t.Fatalf("portable comparison changed configuration or ownership: %v -> %v", before, after)
		}
		if git.portableResolutions.Load() != 5 || git.portableReads.Load() != 88 {
			t.Fatalf("want one ref and eighteen pinned reads per comparison, got %d refs and %d reads", git.portableResolutions.Load(), git.portableReads.Load())
		}

		// Bind a local group and exact library revision. These identifiers must
		// never enter Git or the response; only the authored slot is compared.
		groupID, profileID, tokenID, receiptID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
		fixture := func(sql string, args ...any) {
			t.Helper()
			if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
				t.Fatal(err)
			}
		}
		digest := sha256.Sum256([]byte(portableLibraryBytes))
		fixture(`INSERT INTO mdm_profiles(id,profile_uuid,profile_identifier,raw_profile,raw_sha256,payload_types,source)
VALUES($1,$2,'test.example.profile',$3,$4,ARRAY['com.apple.wifi.managed'],'raw_upload')`, profileID, uuid.New(), []byte(portableLibraryBytes), digest[:])
		fixture(`INSERT INTO mdm_profile_library_revisions(profile_id,profile_identifier,revision,reinstall) VALUES($1,'test.example.profile',1,true)`, profileID)
		fixture(`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
VALUES($1,'fixture mapping', $2,$3,now(),now()+interval '1 hour')`, tokenID, make([]byte, 32), user)
		fixture(`INSERT INTO fleet_config_apply_receipts(id,idempotency_digest,request_digest,token_id,token_scope,minted_by_user_id,instance_id,source_revision,plan_digest,bundle_digest,observed_state_digest,applied_at,receipt)
VALUES($1,$2,$2,$3,'fleet-config:apply',$4,$5,$6,$2,$2,$2,now(),$2)`, receiptID, make([]byte, 32), tokenID, user, uuid.New(), sourceRevision)
		fixture(`WITH group_row AS (
INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
VALUES($1,'Static Pilots',1,$2,now(),now()) RETURNING id)
INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
SELECT id,1,'Static Pilots',$3,$2,now() FROM group_row`, groupID, user, make([]byte, 32))
		fixture(`INSERT INTO fleet_config_resource_keys(resource_key,resource_class,resource_id,receipt_id) VALUES('static-pilots','group',$1,$2)`, groupID, receiptID)
		fixture(`INSERT INTO mdm_layer_group_priorities(group_id,priority,priority_revision,assigned_by_user_id,assigned_at) VALUES($1,10,1,$2,now())`, groupID, user)
		boundCounts := configurationCounts()
		bound := portable("portable-bound", "preprod")
		if err := json.Unmarshal(bound.body, &view); bound.status != http.StatusOK || err != nil || len(view.Resources) != 5 || view.Resources[3].Action != "create" ||
			bytes.Contains(bound.body, []byte(groupID.String())) || bytes.Contains(bound.body, []byte(profileID.String())) {
			t.Fatalf("a bound pin without a current claim should show drift without local IDs: %d %s", bound.status, bound.body)
		}
		badPin := portable("portable", "preprod")
		if badPin.status != http.StatusUnprocessableEntity || !bytes.Contains(badPin.body, []byte("library content digest mismatch")) {
			t.Fatalf("different bytes must refuse the same numbered pin: %d %s", badPin.status, badPin.body)
		}
		if after := configurationCounts(); !reflect.DeepEqual(boundCounts, after) {
			t.Fatalf("resolved comparison changed configuration or ownership: %v -> %v", boundCounts, after)
		}
	})
}

func fixtureADEKey() string {
	sum := sha256.Sum256([]byte("fixture-server:fixture-profile"))
	return "imported-adeprofile-" + hex.EncodeToString(sum[:])
}

func fleetExportComparisonFixture(t *testing.T, revision, instance string, production bool, scope fleetconfig.Scope) string {
	t.Helper()
	marshal := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	profile, err := plist.MarshalIndent(map[string]any{"PayloadIdentifier": "test.example.profile"}, "\t")
	if err != nil {
		t.Fatal(err)
	}
	root := fleetconfig.Fleet{APIVersion: fleetconfig.APIVersion, Kind: "Fleet", Instance: instance, SourceRevision: revision, Scope: scope, Resources: []fleetconfig.ResourceRef{}}
	var input fleetconfig.Input
	var files []fleetconfig.TransportFile
	add := func(kind, key string, spec map[string]any) {
		data := marshal(map[string]any{"apiVersion": fleetconfig.APIVersion, "kind": kind, "key": key, "desiredState": "present", "spec": spec})
		path := fleetconfig.ResourceDirectory(kind) + "/" + key + ".json"
		sum := sha256.Sum256(data)
		root.Resources = append(root.Resources, fleetconfig.ResourceRef{Path: path, SHA256: hex.EncodeToString(sum[:])})
		input.Files = append(input.Files, fleetconfig.File{Path: path, Content: data})
		files = append(files, fleetconfig.TransportFile{Path: path, ContentBase64: base64.StdEncoding.EncodeToString(data)})
	}
	add("ADEProfile", fixtureADEKey(), map[string]any{
		"name": "Mac enrolment", "serverId": "fixture-server", "profileUuid": "fixture-profile", "platform": "macos", "osMajor": 15, "osMinor": 0,
		"isMandatory": production, "isSupervised": true, "isMdmRemovable": false, "awaitDeviceConfigured": false, "skipSetupItems": []string{},
	})
	group := map[string]any{"name": "Caf\u00e9 Macs", "rule": json.RawMessage(`{"predicate":{"fact":"architecture","op":"equals","value":"arm64"}}`)}
	if production {
		// The name normalises before comparison, regardless of its source bytes.
		group["name"] = "Cafe\u0301 Macs"
		add("StaticGroup", "pilots", map[string]any{"name": "Pilots", "members": []string{}})
	}
	add("DynamicGroup", "macs", group)
	targets := []map[string]string{{"kind": "DynamicGroup", "key": "macs"}}
	if production {
		targets = append(targets, map[string]string{"kind": "StaticGroup", "key": "pilots"})
	}
	add("MDMProfile", "settings-profile", map[string]any{"name": "Settings profile", "mobileconfig": base64.StdEncoding.EncodeToString(profile), "groups": targets})
	input.Root = fleetconfig.File{Path: "fleet.json", Content: marshal(root)}
	bundle, err := (fleetconfig.Codec{Limits: fleetconfig.Limits{MaximumTargets: int(protocolruntime.OperationCommandOperationTargets)}}).DecodeAndCanonicalize(input)
	if err != nil {
		t.Fatal(err)
	}
	return string(marshal(fleetconfig.ExportResponse{
		APIVersion: fleetconfig.APIVersion, BundleDigest: bundle.BundleDigest,
		Root: fleetconfig.TransportFile{Path: input.Root.Path, ContentBase64: base64.StdEncoding.EncodeToString(input.Root.Content)}, Files: files,
	}))
}

type movingGitSource struct {
	t                   *testing.T
	reads               atomic.Int32
	portableResolutions atomic.Int32
	portableReads       atomic.Int32
	portableRunReads    atomic.Int32
}

func (g *movingGitSource) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != "GET" || r.URL.Scheme != "https" || r.URL.Host != "api.github.com" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		g.t.Error("unexpected source request")
	}
	commit := strings.Repeat("a", 40)
	if strings.HasPrefix(r.URL.Path, "/repos/example/portable") {
		return g.portable(r, commit), nil
	}
	n := g.reads.Add(1)
	var body string
	switch r.URL.RequestURI() {
	case "/repos/example/groups/commits/main":
		body = commit
		if n != 1 {
			body = strings.Repeat("b", 40)
		}
	case "/repos/example/groups/contents/base/groups.json?ref=" + commit:
		body = `[{"apiVersion":"config.brewmdm.io/v2","kind":"DynamicGroup","key":"macs","desiredState":"present","spec":{"name":"Macs","rule":{"predicate":{"fact":"architecture","op":"equals","value":"arm64"}}}}]`
	case "/repos/example/groups/contents/environments/preprod/groups.json?ref=" + commit:
		body = `[]`
	case "/repos/example/groups/contents/environments/prod/groups.json?ref=" + commit:
		body = `[{"apiVersion":"config.brewmdm.io/v2","kind":"DynamicGroup","key":"macs","desiredState":"absent"}]`
	default:
		g.t.Error("read was not pinned to the initial commit")
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
}

const portableLibraryBytes = "fixture library revision"

func (g *movingGitSource) portable(r *http.Request, commit string) *http.Response {
	repo, path, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/repos/example/"), "/")
	reply := func(status int, body string) *http.Response {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}
	}
	if path == "commits/main" && r.URL.RawQuery == "" {
		g.portableResolutions.Add(1)
		// The comparison with a missing file stops at that file.
		if n := g.portableRunReads.Swap(0); n != 0 && n != 18 && n != 16 {
			g.t.Error("portable comparison resolved the ref again before reading all eighteen files")
			return reply(200, strings.Repeat("b", 40))
		}
		return reply(200, commit)
	}
	g.portableReads.Add(1)
	g.portableRunReads.Add(1)
	if r.URL.RawQuery != "ref="+commit {
		g.t.Error("portable read was not pinned to the initial commit")
		return reply(404, "")
	}
	const ade = `[{"apiVersion":"config.brewmdm.io/v2","kind":"ADEDefinition","key":"ade-common","desiredState":"present","spec":{"profileName":"Mac setup","platform":"macos","osMajor":15,"osMinor":0,"isMandatory":true,"isSupervised":true,"isMdmRemovable":false,"awaitDeviceConfigured":false,"skipSetupItems":[]}}]`
	switch path {
	case "contents/base/groups.json":
		return reply(200, `[{"apiVersion":"config.brewmdm.io/v2","kind":"DynamicGroup","key":"zz-shared","desiredState":"present","spec":{"name":"Shared","rule":{"predicate":{"fact":"architecture","op":"equals","value":"arm64"}}}},{"apiVersion":"config.brewmdm.io/v2","kind":"DynamicGroup","key":"engineers","desiredState":"present","spec":{"name":"Engineers","description":"Base only","rule":{"predicate":{"fact":"architecture","op":"equals","value":"arm64"}}}}]`)
	case "contents/environments/preprod/groups.json":
		return reply(200, `[{"apiVersion":"config.brewmdm.io/v2","kind":"DynamicGroup","key":"engineers","desiredState":"present","spec":{"name":"Engineers","rule":{"predicate":{"fact":"architecture","op":"equals","value":"x86_64"}}}}]`)
	case "contents/base/ade-definitions.json":
		return reply(200, ade)
	case "contents/environments/prod/ade-definitions.json":
		if repo == "portable-collision" {
			return reply(200, strings.Replace(ade, "ade-common", "profile-pilot", 1))
		}
		return reply(200, strings.Replace(ade, "ade-common", "ade-prod", 1))
	case "contents/environments/preprod/profile-assignments.json":
		pin := strings.Repeat("c", 64)
		if repo == "portable-bound" {
			digest := sha256.Sum256([]byte(portableLibraryBytes))
			pin = hex.EncodeToString(digest[:])
		}
		return reply(200, `[{"apiVersion":"config.brewmdm.io/v2","kind":"ProfileAssignment","key":"profile-pilot","desiredState":"present","spec":{"groupKey":"static-pilots","payloadIdentifier":"test.example.profile","revision":1,"contentDigest":"`+pin+`"}}]`)
	case "contents/environments/prod/profile-assignments.json":
		if repo == "portable-missing-file" {
			return reply(404, "")
		}
		return reply(200, `[]`)
	case "contents/environments/prod/groups.json", "contents/base/profile-assignments.json":
		return reply(200, `[]`)
	case "contents/environments/preprod/ade-definitions.json":
		if repo == "portable-bad-ade" {
			return reply(200, strings.Replace(ade, `"skipSetupItems":[]`, `"skipSetupItems":["NotASetupPane"]`, 1))
		}
		return reply(200, `[]`)
	// Static groups, settings and platform defaults are optional files.
	case "contents/base/static-groups.json", "contents/environments/preprod/static-groups.json", "contents/environments/prod/static-groups.json",
		"contents/base/settings.json", "contents/environments/preprod/settings.json", "contents/environments/prod/settings.json",
		"contents/base/platform-defaults.json", "contents/environments/preprod/platform-defaults.json", "contents/environments/prod/platform-defaults.json":
		return reply(404, "")
	default:
		g.t.Error("unexpected portable source path")
		return reply(404, "")
	}
}
