package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/packagerollup"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type servingFleetReadProbe struct {
	httpapi.OwnerWaveTwoReads
	calls *atomic.Int64
}

func (probe servingFleetReadProbe) ListDevicesQuery(ctx context.Context, session auth.Session, query ownerread.ListQuery) (ownerread.DevicePage, error) {
	probe.calls.Add(1)
	return probe.OwnerWaveTwoReads.ListDevicesQuery(ctx, session, query)
}

// Use the daemon's token constructor and OIDC router/HTTP assembly. The
// provider, devices, grants and inventory are isolated synthetic fixtures.
func TestServingOIDCReadScopes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	pool, admin := harness.ApplicationPool(), harness.AdminPool()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	limits, err := adminapi.LimitsV1()
	must(err)
	tokens, err := newServingAPITokenService(pool)
	must(err)
	provider := newFixtureIdentityProvider(t)
	provider.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	var calls atomic.Int64
	console := startFirstOwnerConsole(ctx, t, harness, provider, servingEnvironment(provider.server.URL), func(routes *httpapi.RouterConfig) {
		sessions, appender := routes.BrowserSessions, audit.NewPostgresAppender()
		policyReader := policy.NewService(pool, nil, appender)
		routes.APITokens = &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: firstOwnerOrigin}
		routes.OwnerWaveTwo = &httpapi.OwnerWaveTwoRoutesConfig{
			Sessions: sessions, Reads: servingFleetReadProbe{OwnerWaveTwoReads: ownerread.NewService(pool, limits.PageItems, limits.ResponseBytes), calls: &calls},
			Activation: policyReader, Compliance: compliance.NewService(pool, appender), ExpectedOrigin: firstOwnerOrigin,
			CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
		}
		routes.PackageRollups = &httpapi.PackageRollupRoutesConfig{Sessions: sessions, Reads: packagerollup.NewService(pool, limits.PageItems), ExpectedOrigin: firstOwnerOrigin, QueryUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes}
		routes.Advisories = &httpapi.AdvisoryRoutesConfig{Sessions: sessions, Reads: advisory.NewReadService(pool, limits.PageItems), ExpectedOrigin: firstOwnerOrigin, ResponseBytes: limits.ResponseBytes}
		routes.EffectivePolicyExplainer = &httpapi.EffectivePolicyExplainerRoutesConfig{Sessions: sessions, Explainer: policyReader, ExpectedOrigin: firstOwnerOrigin, ResponseBytes: limits.ResponseBytes}
	})
	owner := console.signIn(oidcOnlySubject)
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	if status := console.call(owner, http.MethodPut, "/api/v1/oidc/admission", `{"jitEnabled":true,"expectedRevision":1,"providerAssignmentRestricted":true}`, nil); status != http.StatusOK {
		t.Fatalf("enable JIT in fixture = %d", status)
	}
	userID := func(account consoleAccount) string {
		t.Helper()
		var session struct {
			UserID string `json:"userId"`
		}
		if status := console.call(account, http.MethodGet, "/api/v1/session", "", &session); status != http.StatusOK || uuid.Validate(session.UserID) != nil {
			t.Fatalf("fixture browser session = %d", status)
		}
		return session.UserID
	}
	ownerID := userID(owner)
	const issuerSubject = "fixture-reader"
	issuer := console.signIn(issuerSubject)
	issuerID := userID(issuer)
	// Set up an ordinary Admin, not the fixed emergency Owner, so the same
	// active identity can later lose just the mapped grant.
	if tag, err := admin.Exec(ctx, `UPDATE access_assignments SET role='admin',role_source='local',current_role_event_id=NULL WHERE user_id=$1 AND role='auditor'`, issuerID); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("could not prepare the fixture's ordinary Admin")
	}
	console.confirmIdentityProvider(issuer, issuerSubject)
	mint := func(account consoleAccount, minter string, scope apitoken.Scope) apitoken.Minted {
		t.Helper()
		input := `{"name":"fixture reader","scopes":["` + string(scope) + `"],"expiresAt":"` + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + `"}`
		response := console.browserRequest(account, http.MethodPost, "/api/v1/access/api-tokens", input)
		var minted apitoken.Minted
		if response.Code != http.StatusCreated || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &minted) != nil ||
			minted.Secret == "" || uuid.Validate(minted.Token.ID) != nil || minted.Token.CreatedByUserID != minter || len(minted.Token.Scopes) != 1 || minted.Token.Scopes[0] != scope {
			t.Fatalf("serving mint for %s = %d, want uncached 201 for exactly that scope", scope, response.Code)
		}
		return minted
	}
	fleet := mint(issuer, issuerID, apitoken.FleetRead)
	findings := mint(issuer, issuerID, apitoken.VulnerabilitiesRead)
	effective := mint(issuer, issuerID, apitoken.PolicyRead)
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	agent := mint(owner, ownerID, apitoken.AgentOperations)
	deviceID := seedServingReadScopeData(ctx, t, pool, ownerID)
	get := func(path string, token apitoken.Minted) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, firstOwnerOrigin+path, nil)
		request.Header.Set("Authorization", "Bearer "+token.Secret)
		return console.record(request)
	}
	read := func(path string, token apitoken.Minted) []byte {
		t.Helper()
		response := get(path, token)
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("scoped GET %s = %d, want uncached 200", path, response.Code)
		}
		return response.Body.Bytes()
	}
	const devices = "/api/v1/devices"
	const rollups = "/api/v1/inventory/homebrew/package-rollups"
	const packages = "/api/v1/vulnerabilities/packages"
	const trend = "/api/v1/vulnerabilities/trend"
	const policySuffix = "/effective-policy"
	detail := devices + "/" + deviceID
	deviceKeys := "id platform authorityStatus liveness lastSeenAt createdAt revokedAt retiredAt mdmEnrolment"
	assertFleet := func() {
		t.Helper()
		item := firstServingReadItem(t, read(devices, fleet), "items nextCursor livenessEvaluation")
		assertServingReadKeys(t, item, deviceKeys, "id", `"`+deviceID+`"`)
	}
	assertFleet()
	assertServingReadKeys(t, read(detail, fleet), deviceKeys+" livenessEvaluation runtimeSurfaceStatus facts scriptReadiness", "id", `"`+deviceID+`"`)
	assertServingReadKeys(t, firstServingReadItem(t, read(rollups+"?kind=formula", fleet), "items truncated"),
		"kind identity devicesInstalled outdatedDevices installation asOf dependencyCount dependentCount", "identity", `"homebrew/core/curl"`)
	const packageKeys = "kind identity advisoryId severity severityVaries fixedVersion source affectedDevices packageAdvisories packageAffectedDevices assessmentIncomplete mappingConfidence epssScore epssPercentile knownExploited exploitationAsOf"
	assertFindings := func() {
		t.Helper()
		finding := assertServingReadKeys(t, firstServingReadItem(t, read(packages, findings), "items truncated"), packageKeys,
			"advisoryId", `"FIXTURE-ADVISORY"`)
		if string(finding["assessmentIncomplete"]) != "true" {
			t.Fatal("scoped findings hid a partial provider answer")
		}
	}
	assertFindings()
	assertTrend := func(body []byte) {
		t.Helper()
		page := assertServingReadKeys(t, body, "items", "", "")
		var items []json.RawMessage
		must(json.Unmarshal(page["items"], &items))
		want := []struct{ completeness, reported string }{{`"complete"`, "2"}, {`"missing"`, "0"}, {`"partial"`, "1"}}
		if len(items) != len(want) {
			t.Fatalf("serving advisory trend returned %d points, want %d", len(items), len(want))
		}
		var prior time.Time
		for i, raw := range items {
			point := assertServingReadKeys(t, raw, "occurredAt openFindings completeness", "completeness", want[i].completeness)
			var at time.Time
			if json.Unmarshal(point["occurredAt"], &at) != nil || !at.After(prior) || string(point["openFindings"]) != want[i].reported {
				t.Fatalf("serving advisory trend point %d did not preserve the reported count or chronological order", i)
			}
			prior = at
		}
	}
	assertTrend(read(trend, findings))
	assertTrend(read(trend, agent))
	assertServingReadKeys(t, firstServingReadItem(t, read(packages, agent), "items truncated"), packageKeys+" acceptedDevices", "advisoryId", `"FIXTURE-ADVISORY"`)
	assertReadDenied := func(path string, token apitoken.Minted) {
		t.Helper()
		response := get(path, token)
		if response.Code != http.StatusForbidden {
			t.Fatalf("scoped GET %s with %s = %d, want 403", path, token.Token.Scopes[0], response.Code)
		}
		assertServingReadKeys(t, response.Body.Bytes(), "error cause retryable requestId", "error", `"forbidden"`)
	}
	for _, path := range []string{packages, trend} {
		assertReadDenied(path, fleet)
		assertReadDenied(path, effective)
		for _, suffix := range []string{"?", "?deviceId=" + deviceID} {
			if response := get(path+suffix, findings); response.Code != http.StatusBadRequest {
				t.Fatalf("scoped GET %s with an unexpected query = %d, want 400", path, response.Code)
			}
		}
	}
	assertReadDenied("/api/v1/vulnerabilities", findings)
	explanation := assertServingReadKeys(t, read(detail+policySuffix, effective), "deviceId baselineRevision effectiveRevision lastAcknowledgedAt source entries", "deviceId", `"`+deviceID+`"`)
	assertServingReadKeys(t, explanation["source"], "policyRevision selector", "selector", `"fleet"`)
	var entries []json.RawMessage
	must(json.Unmarshal(explanation["entries"], &entries))
	wantEntries := map[string]string{`"casks.admission"`: `"open"`, `"formulae.admission"`: `"allowlist"`, `"formulae.allowed[0]"`: `"homebrew/core/curl"`}
	for _, raw := range entries {
		entry := assertServingReadKeys(t, raw, "path value source", "", "")
		path := string(entry["path"])
		if want, ok := wantEntries[path]; !ok || string(entry["value"]) != want {
			t.Fatal("scoped policy returned an unexpected leaf or value")
		}
		delete(wantEntries, path)
		assertServingReadKeys(t, entry["source"], "policyRevision selector", "selector", `"fleet"`)
	}
	if len(wantEntries) != 0 {
		t.Fatal("scoped policy omitted a fixture admission leaf")
	}

	var document struct {
		ReadOperations map[string]apitoken.Scope `json:"x-brewmdm-read-scope-operations"`
	}
	wantOperations := map[string]apitoken.Scope{
		"GET " + devices: apitoken.FleetRead, "GET " + devices + "/{deviceId}": apitoken.FleetRead, "GET " + rollups: apitoken.FleetRead,
		"GET " + packages: apitoken.VulnerabilitiesRead, "GET " + trend: apitoken.VulnerabilitiesRead, "GET " + devices + "/{deviceId}" + policySuffix: apitoken.PolicyRead,
	}
	if status := console.call(owner, http.MethodGet, "/api/v1/openapi.json", "", &document); status != http.StatusOK || !maps.Equal(document.ReadOperations, wantOperations) {
		t.Fatalf("serving OpenAPI = %d, read operations = %v; want exactly %v", status, document.ReadOperations, wantOperations)
	}

	rotateFindings := func(account consoleAccount) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, firstOwnerOrigin+"/api/v1/access/api-tokens/"+findings.Token.ID+"/rotate", nil)
		request.Header.Set("Origin", firstOwnerOrigin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("X-CSRF-Token", account.csrf.Value)
		request.AddCookie(account.csrf)
		request.AddCookie(account.session)
		return console.record(request)
	}
	if got := rotateFindings(owner).Code; got != http.StatusForbidden {
		t.Fatalf("serving rotation by a different Owner = %d, want 403", got)
	}
	freshIssuerSession := console.signIn(issuerSubject)
	if w := rotateFindings(freshIssuerSession); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"error":"step-up-required"`) {
		t.Fatalf("serving rotation without confirmation = %d or wrong code, want step-up-required", w.Code)
	}
	console.confirmIdentityProvider(freshIssuerSession, issuerSubject)
	w := rotateFindings(freshIssuerSession)
	var replacement apitoken.Minted
	if w.Code != http.StatusCreated || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &replacement) != nil ||
		replacement.Secret == "" || replacement.Token.ID == findings.Token.ID || !slices.Equal(replacement.Token.Scopes, findings.Token.Scopes) {
		t.Fatalf("serving rotation after confirmation = %d or incorrect replacement", w.Code)
	}
	if got := get(packages, replacement).Code; got != http.StatusOK {
		t.Fatalf("serving read with replacement = %d, want 200", got)
	}
	if got := get(detail+policySuffix, replacement).Code; got != http.StatusForbidden {
		t.Fatalf("serving policy read with findings replacement = %d, want 403", got)
	}

	role := uuid.New()
	tx, err := admin.Begin(ctx)
	must(err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `INSERT INTO custom_roles (id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
VALUES ($1,'Fixture read role',1,$2,clock_timestamp(),$2,clock_timestamp())`, role, ownerID)
	must(err)
	_, err = tx.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id,capability) VALUES ($1,'fleet.read'),($1,'vulnerabilities.read'),($1,'policy.read')`, role)
	must(err)
	_, err = tx.Exec(ctx, `UPDATE access_assignments a SET role='custom',custom_role_id=$2,current_role_event_id=NULL FROM users u WHERE u.id=a.user_id AND u.id=$1 AND u.state='active'`, issuerID, role)
	must(err)
	must(tx.Commit(ctx))
	assertFleet() // Existing reads survive loss of mint authority.
	type useSnapshot struct {
		uses, debit int64
		lastUsed    time.Time
	}
	snapshot := func() useSnapshot {
		t.Helper()
		var s useSnapshot
		must(admin.QueryRow(ctx, `SELECT
    (SELECT count(*) FROM api_token_audit_events WHERE subject_token_id=t.id AND operation='use'),
    t.rate_window_requests,t.last_used_at
FROM api_tokens t
JOIN api_token_scopes s ON s.token_id=t.id AND s.scope='fleet:read'
JOIN users u ON u.id=t.created_by_user_id AND u.state='active'
JOIN access_assignments a ON a.user_id=u.id AND a.role='custom' AND a.custom_role_id=$2
JOIN oidc_identities i ON i.user_id=u.id AND i.state='active'
JOIN oidc_connections c ON c.id=i.connection_id AND c.issuer=i.issuer AND c.state='active' AND c.trust_digest IS NOT NULL
WHERE t.id=$1 AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()`, fleet.Token.ID, role).Scan(&s.uses, &s.debit, &s.lastUsed))
		return s
	}
	before, readsBefore := snapshot(), calls.Load()
	if before.uses != 4 || before.debit < 1 || before.lastUsed.IsZero() || readsBefore != 2 {
		t.Fatal("normal reads did not establish the expected admission and domain-read controls")
	}
	mcp := func(token apitoken.Minted, method string, params map[string]any) servingMCPResult {
		return servingMCPRequest(t, console.record, token, method, params)
	}
	assertMCPList := func(token apitoken.Minted, scope string, want ...string) {
		t.Helper()
		result := mcp(token, "tools/list", nil)
		got := make([]string, 0, len(result.Tools))
		for _, tool := range result.Tools {
			if !strings.Contains(tool.Description, "("+scope+")") {
				t.Fatalf("MCP discovery did not describe the required scope for %s", tool.Name)
			}
			if !tool.Annotations["readOnlyHint"] || tool.InputSchema["additionalProperties"] != false || tool.OutputSchema["type"] != "object" {
				t.Fatal("MCP discovery omitted the closed typed read contract")
			}
			got = append(got, tool.Name)
		}
		slices.Sort(got)
		if result.IsError || !slices.Equal(got, want) {
			t.Fatalf("discoverable MCP tools = %v, want %v", got, want)
		}
	}
	assertMCPList(fleet, "fleet:read", "get_device", "list_devices", "list_package_rollups")
	assertMCPList(findings, "vulnerabilities:read", "list_package_vulnerabilities")
	assertMCPList(effective, "policy:read", "get_effective_policy")
	for _, tc := range []struct {
		name, path string
		token      apitoken.Minted
		args       map[string]any
	}{
		{"list_devices", devices, fleet, nil},
		{"get_device", detail, fleet, map[string]any{"deviceId": deviceID}},
		{"list_package_rollups", rollups + "?kind=formula", fleet, map[string]any{"kind": "formula"}},
		{"list_package_vulnerabilities", packages, findings, nil},
		{"get_effective_policy", detail + policySuffix, effective, map[string]any{"deviceId": deviceID}},
	} {
		params := map[string]any{"name": tc.name}
		if tc.args != nil {
			params["arguments"] = tc.args
		}
		result := mcp(tc.token, "tools/call", params)
		if result.IsError || len(result.Content) != 1 || result.Content[0].Type != "text" || string(result.StructuredContent) != result.Content[0].Text {
			t.Fatalf("%s did not return the scoped object as structured and text content", tc.name)
		}
		var got, want map[string]json.RawMessage
		must(json.Unmarshal(result.StructuredContent, &got))
		must(json.Unmarshal(read(tc.path, tc.token), &want))
		// The fleet service evaluates liveness at request time. Compare its
		// schema, rather than requiring equal timestamps on separate reads.
		if evaluation, present := want["livenessEvaluation"]; present && string(evaluation) != "null" {
			assertServingReadKeys(t, got["livenessEvaluation"], "policyRevision evaluatedAt staleCutoff", "", "")
			delete(got, "livenessEvaluation")
			delete(want, "livenessEvaluation")
		}
		if !maps.EqualFunc(got, want, func(a, b json.RawMessage) bool { return string(a) == string(b) }) {
			t.Fatalf("%s did not match the masked GET", tc.name)
		}
	}
	assertMCPDenied := func(token apitoken.Minted) {
		t.Helper()
		reads := calls.Load()
		result := mcp(token, "tools/call", map[string]any{"name": "list_devices"})
		if !result.IsError || len(result.StructuredContent) != 0 || len(result.Content) != 1 || !strings.Contains(result.Content[0].Text, "fleet:read") || calls.Load() != reads {
			t.Fatal("MCP did not name the missing fleet scope and refuse before reading fleet data")
		}
	}
	assertMCPDenied(effective)
	before, readsBefore = snapshot(), calls.Load()
	if tag, err := admin.Exec(ctx, `DELETE FROM custom_role_capabilities WHERE role_id=$1 AND capability='fleet.read'`, role); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("fixture did not remove precisely the mapped fleet grant")
	}
	refused := get(devices, fleet) // The same unmodified GET, with the same token.
	if refused.Code != http.StatusForbidden {
		t.Fatalf("next scoped GET after mapped grant loss = %d, want 403", refused.Code)
	}
	denial := assertServingReadKeys(t, refused.Body.Bytes(), "error cause retryable requestId", "error", `"forbidden"`)
	if string(denial["cause"]) != `"This session is not permitted to perform this action."` || string(denial["retryable"]) != "false" {
		t.Fatal("lost grant did not return a generic, non-retryable denial")
	}
	assertMCPList(fleet, "fleet:read")
	assertMCPDenied(fleet)
	assertMCPList(findings, "vulnerabilities:read", "list_package_vulnerabilities")
	if after := snapshot(); after.uses != before.uses || after.debit != before.debit || !after.lastUsed.Equal(before.lastUsed) || calls.Load() != readsBefore {
		t.Fatal("lost grant reached the domain read or changed durable token use")
	}
	assertFindings() // The issuer and another mapped grant are still live.
	assertTrend(read(trend, findings))
	if tag, err := admin.Exec(ctx, `DELETE FROM custom_role_capabilities WHERE role_id=$1 AND capability='vulnerabilities.read'`, role); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("fixture did not remove precisely the mapped vulnerabilities grant")
	}
	assertReadDenied(packages, findings)
	assertReadDenied(trend, findings)
	assertTrend(read(trend, agent))
}

type servingMCPResult struct {
	IsError           bool            `json:"isError"`
	StructuredContent json.RawMessage `json:"structuredContent"`
	Content           []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Tools []struct {
		Name         string          `json:"name"`
		Description  string          `json:"description"`
		InputSchema  map[string]any  `json:"inputSchema"`
		OutputSchema map[string]any  `json:"outputSchema"`
		Annotations  map[string]bool `json:"annotations"`
	} `json:"tools"`
}

func servingMCPRequest(t *testing.T, serve func(*http.Request) *httptest.ResponseRecorder, token apitoken.Minted, method string, params map[string]any) servingMCPResult {
	t.Helper()
	message := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method}
	if params != nil {
		message["params"] = params
	}
	body, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, firstOwnerOrigin+"/api/v1/mcp", strings.NewReader(string(body)))
	request.Header.Set("Authorization", "Bearer "+token.Secret)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	request.Header.Set("MCP-Protocol-Version", "2025-11-25")
	response := serve(request)
	var messageReply struct {
		ID      int               `json:"id"`
		JSONRPC string            `json:"jsonrpc"`
		Result  *servingMCPResult `json:"result"`
	}
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &messageReply) != nil || messageReply.ID != 1 || messageReply.JSONRPC != "2.0" || messageReply.Result == nil {
		t.Fatalf("MCP %s = %d, want an uncached JSON-RPC result", method, response.Code)
	}
	return *messageReply.Result
}

func assertServingReadKeys(t *testing.T, raw []byte, keys, key, value string) map[string]json.RawMessage {
	t.Helper()
	var object map[string]json.RawMessage
	want := strings.Fields(keys)
	if json.Unmarshal(raw, &object) != nil || len(object) != len(want) {
		t.Fatalf("scoped response does not have exactly the expected keys: %s", keys)
	}
	for _, field := range want {
		if _, ok := object[field]; !ok {
			t.Fatalf("scoped response is missing %s", field)
		}
	}
	if key != "" && string(object[key]) != value {
		t.Fatalf("scoped response did not return the fixture value for %s", key)
	}
	return object
}

func firstServingReadItem(t *testing.T, raw []byte, keys string) []byte {
	t.Helper()
	page := assertServingReadKeys(t, raw, keys, "", "")
	var items []json.RawMessage
	if json.Unmarshal(page["items"], &items) != nil || len(items) != 1 {
		t.Fatal("scoped page did not return the single seeded item")
	}
	return items[0]
}

func seedServingReadScopeData(ctx context.Context, t *testing.T, pool *pgxpool.Pool, ownerID string) string {
	t.Helper()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	device, observation, refresh := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO managed_endpoints (id,name,placement,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,platform,homebrew_prefix,created_at,last_seen_at)
VALUES ($1,'Fixture device name','fixture placement','test','active',$2,1,'macos','/opt/homebrew',clock_timestamp(),clock_timestamp())`, device, ownerID)
	exec(`INSERT INTO homebrew_inventory_package_rollups (kind,tap_key,token,devices_installed,outdated_devices,as_of)
VALUES ('formula','homebrew/core','curl',1,1,clock_timestamp())`)
	exec(`INSERT INTO homebrew_inventory_package_installation_rollups (kind,tap_key,token,installation) VALUES ('formula','homebrew/core','curl','explicit')`)
	evidence := "sha256:" + strings.Repeat("a", 64)
	exec(`INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES ($1,$2,'gzip',1,clock_timestamp())`, device, evidence)
	exec(`INSERT INTO homebrew_inventory_observations (device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
VALUES ($1,$2,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp(),'test','test','fixture-hash',$3,true,'baseline')`, device, observation, evidence)
	// Historical samples need not retain their per-device rows. Keep the
	// partial answer newest so the existing package fixture stays current.
	exec(`INSERT INTO advisory_refreshes (id,provider,provider_state,inventory_as_of,provider_as_of,completed_at,
    agent_subjects,agent_observed,agent_assessed,agent_reported,agent_complete,
    mac_subjects,mac_observed,mac_assessed,mac_reported,mac_complete)
SELECT key,'osv','available',at,at,at,1,agent_observed,agent_assessed,agent_reported,agent_complete,
       mac_subjects,mac_subjects,mac_subjects,mac_subjects,true
FROM (VALUES
    ($1::uuid,clock_timestamp()-interval '2 minutes',1,1,1,true,1),
    ($2::uuid,clock_timestamp()-interval '1 minute',0,0,0,false,0),
    ($3::uuid,clock_timestamp(),1,0,1,false,0)
) AS sample(key,at,agent_observed,agent_assessed,agent_reported,agent_complete,mac_subjects)`, uuid.New(), uuid.New(), refresh)
	exec(`INSERT INTO advisory_package_assessments (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version)
VALUES ($1,$2,$3,'formula','homebrew/core','curl','8.10.1','provider-unavailable','OSS-Fuzz','curl','curated','fixture','v1')`, refresh, device, observation)
	exec(`INSERT INTO advisory_findings (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,fixed_version,source,mapping_confidence)
VALUES ($1,$2,$3,'formula','homebrew/core','curl','8.10.1','FIXTURE-ADVISORY','HIGH','[]'::jsonb,'8.10.2','osv.dev','curated')`, refresh, device, observation)
	// The explanation only reads the selected canonical baseline; it never
	// unwraps, signs or delivers. Seed metadata, not usable signing material.
	allowedTaps := []string{"homebrew/core"}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2",
		Formulae:       protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/curl"}},
		Casks:          protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}, AllowedTaps: &allowedTaps,
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	exec(`INSERT INTO policy_signing_roots (epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton`, make([]byte, 65), make([]byte, 32), make([]byte, 12), make([]byte, 32), make([]byte, 16))
	exec(`INSERT INTO policy_baselines (id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
VALUES ($1,1,$2,clock_timestamp(),1,$3,$4)`, uuid.New(), ownerID, canonical, digest[:])
	exec(`UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`)
	return device.String()
}
