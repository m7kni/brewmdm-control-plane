package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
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

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/packagerollup"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentrecord"
)

const readScopeOrigin = "https://console.example.test"

// readScopeTable is the independent expectation: the allowed GETs and the scope
// each accepts. It is deliberately not derived from the code under test.
var readScopeTable = map[string]apitoken.Scope{
	"GET /api/v1/devices":                             apitoken.FleetRead,
	"GET /api/v1/devices/{deviceId}":                  apitoken.FleetRead,
	"GET /api/v1/inventory/homebrew/package-rollups":  apitoken.FleetRead,
	"GET /api/v1/vulnerabilities/packages":            apitoken.VulnerabilitiesRead,
	"GET /api/v1/vulnerabilities/trend":               apitoken.VulnerabilitiesRead,
	"GET /api/v1/devices/{deviceId}/effective-policy": apitoken.PolicyRead,
}

type countingReads struct {
	OwnerWaveTwoReads
	calls *atomic.Int64
}

func (reads countingReads) ListDevicesQuery(ctx context.Context, session auth.Session, query ownerread.ListQuery) (ownerread.DevicePage, error) {
	reads.calls.Add(1)
	return reads.OwnerWaveTwoReads.ListDevicesQuery(ctx, session, query)
}

func (reads countingReads) Device(ctx context.Context, session auth.Session, id string) (ownerread.Device, error) {
	reads.calls.Add(1)
	return reads.OwnerWaveTwoReads.Device(ctx, session, id)
}

type readScopeFixture struct {
	t      *testing.T
	ctx    context.Context
	h      *testdb.Harness
	owner  auth.Session
	creds  auth.SessionCredentials
	tokens *apitoken.Service
	router http.Handler
	device string
	reads  *atomic.Int64
}

// newReadScopeRouter composes the production router over real PostgreSQL-backed
// services and real browser sessions, so the mint route runs its fresh-session
// and capability checks against the database.
func newReadScopeRouter(t *testing.T, h *testdb.Harness, tokens *apitoken.Service, pageItems uint64) (http.Handler, *atomic.Int64) {
	t.Helper()
	pool := h.ApplicationPool()
	sessions := auth.NewStore(pool)
	calls := new(atomic.Int64)
	stub := ownerWaveTwoServiceStub{}
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "read-scope-test", Ready: fleetHTTPReady{}, BrowserSessions: sessions, BrowserOrigin: readScopeOrigin,
		DeviceGroupScopes: sessions,
		APITokens:         &APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: readScopeOrigin},
		OwnerWaveTwo: &OwnerWaveTwoRoutesConfig{
			Sessions: sessions, Reads: countingReads{OwnerWaveTwoReads: ownerread.NewService(pool, pageItems, 1<<20), calls: calls}, Activation: stub, Compliance: stub,
			ExpectedOrigin: readScopeOrigin, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20,
		},
		PackageRollups:           &PackageRollupRoutesConfig{Sessions: sessions, Reads: packagerollup.NewService(pool, pageItems), ExpectedOrigin: readScopeOrigin, QueryUTF8Bytes: 1024, ResponseBytes: 1 << 20},
		Advisories:               &AdvisoryRoutesConfig{Sessions: sessions, Reads: advisory.NewReadService(pool, pageItems), ExpectedOrigin: readScopeOrigin, ResponseBytes: 1 << 20},
		EffectivePolicyExplainer: &EffectivePolicyExplainerRoutesConfig{Sessions: sessions, Explainer: policy.NewService(pool, nil, nil), ExpectedOrigin: readScopeOrigin, ResponseBytes: 1 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}
	return router, calls
}

func newReadScopeFixture(t *testing.T, role authz.Role, enable bool, rate apitoken.RateLimit, pageItems uint64) *readScopeFixture {
	t.Helper()
	ctx := context.Background()
	h := startAPITokenHarness(t)
	owner, creds := seedReadScopeSession(ctx, t, h, role)
	tokens, err := apitoken.NewServiceWithRateLimit(h.ApplicationPool(), rate)
	if err != nil {
		t.Fatal(err)
	}
	if enable {
		tokens.EnableReadScopes()
	}
	router, calls := newReadScopeRouter(t, h, tokens, pageItems)
	return &readScopeFixture{t: t, ctx: ctx, h: h, owner: owner, creds: creds, tokens: tokens, router: router, reads: calls}
}

// seedReadScopeSession signs in a user with a fresh general
// session, and returns the cookies a browser would present for it.
func seedReadScopeSession(ctx context.Context, t *testing.T, h *testdb.Harness, role authz.Role) (auth.Session, auth.SessionCredentials) {
	t.Helper()
	user, sessionID := uuid.New(), uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, string(role))
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '10 minutes',clock_timestamp()+interval '1 hour')`, sessionID, user, token[:], csrf[:])
	testdb.SignIn(ctx, t, h.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID.String(), UserID: user.String(), Scope: authz.GeneralSession}, credentials
}

func seedReadScopeDevice(ctx context.Context, t *testing.T, h *testdb.Harness, approverID, name string, createdAt time.Time) string {
	t.Helper()
	return seedReadScopeDeviceWithClaim(ctx, t, h, approverID, name, "macos", "/opt/homebrew", "consumed", createdAt)
}

func seedReadScopeDeviceWithClaim(ctx context.Context, t *testing.T, h *testdb.Harness, approverID, name, platform, prefix, claimStatus string, createdAt time.Time) string {
	t.Helper()
	claimID, deviceID, keyID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO device_enrollment_claims (id, reserved_device_id, reserved_key_id, secret_digest, locator_digest, public_key, key_fingerprint, proposed_name, proposed_placement, endpoint_update_variant, device_identity_custody, proposed_device_authority_version, status, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'withheld-placement-marker', 'test', $9, 1, $10, $11, 'infinity'::timestamptz)`,
		claimID, deviceID, keyID, []byte("secret-"+claimID), []byte("locator-"+claimID), []byte("public-"+claimID), []byte("fingerprint-"+claimID), name, enrollmentrecord.DeviceEnrollmentRecordV1DeviceIdentityCustody, claimStatus, createdAt); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints (id, name, placement, endpoint_update_variant, status, enrollment_approving_owner_user_id, authority_version, created_at, last_seen_at, platform, homebrew_prefix) VALUES ($1, $2, 'withheld-placement-marker', 'test', 'active', $3, 1, $4, $4, $5, $6)`, deviceID, name, approverID, createdAt, platform, prefix); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at) VALUES ($1, $2, 1, $3, 'active', $4)`, keyID, deviceID, []byte("key-"+keyID), createdAt); err != nil {
		t.Fatal(err)
	}
	return deviceID
}

func (f *readScopeFixture) seed() {
	f.t.Helper()
	f.device = seedReadScopeDevice(f.ctx, f.t, f.h, f.owner.UserID, "withheld-name-marker", time.Now().Add(-2*time.Hour))
	at := time.Date(2026, time.October, 25, 2, 0, 0, 0, time.UTC)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO homebrew_inventory_package_rollups (kind, tap_key, token, devices_installed, outdated_devices, as_of) VALUES ('formula', 'homebrew/core', 'wget', 3, 1, $1)`, at); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO homebrew_inventory_package_installation_rollups (kind, tap_key, token, installation) VALUES ('formula', 'homebrew/core', 'wget', 'explicit')`); err != nil {
		f.t.Fatal(err)
	}
}

func (f *readScopeFixture) browserRequest(method, path string, body []byte) *http.Request {
	request := httptest.NewRequest(method, "https://console.example.test"+path, bytes.NewReader(body))
	addBrowserSessionCredentials(request, f.creds.SessionToken, f.creds.CSRFToken)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", readScopeOrigin)
	}
	return request
}

func (f *readScopeFixture) serve(request *http.Request) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

func (f *readScopeFixture) mintVia(router http.Handler, scopes []string, wantStatus int) string {
	f.t.Helper()
	raw, _ := json.Marshal(map[string]any{"name": "read scope", "scopes": scopes, "expiresAt": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, f.browserRequest(http.MethodPost, "/api/v1/access/api-tokens", raw))
	if response.Code != wantStatus {
		f.t.Fatalf("mint %v = %d %s, want %d", scopes, response.Code, response.Body.String(), wantStatus)
	}
	if wantStatus != http.StatusCreated {
		return ""
	}
	var minted struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &minted); err != nil || minted.Secret == "" {
		f.t.Fatalf("mint body %s: %v", response.Body.String(), err)
	}
	return minted.Secret
}

func (f *readScopeFixture) mint(scopes ...string) string {
	f.t.Helper()
	return f.mintVia(f.router, scopes, http.StatusCreated)
}

func bearerRequest(method, path, secret string) *http.Request {
	request := httptest.NewRequest(method, "https://console.example.test"+path, nil)
	if secret != "" {
		request.Header.Set("Authorization", "Bearer "+secret)
	}
	return request
}

func (f *readScopeFixture) get(path, secret string) *httptest.ResponseRecorder {
	return f.serve(bearerRequest(http.MethodGet, path, secret))
}

func objectKeys(t *testing.T, raw []byte) []string {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatalf("not an object: %s", raw)
	}
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func assertKeys(t *testing.T, what string, raw []byte, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := objectKeys(t, raw); !slices.Equal(got, want) {
		t.Fatalf("%s keys = %v, want %v", what, got, want)
	}
}

func firstItem(t *testing.T, body []byte) []byte {
	t.Helper()
	var page struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(body, &page); err != nil || len(page.Items) == 0 {
		t.Fatalf("no items in %s (%v)", body, err)
	}
	return page.Items[0]
}

func (f *readScopeFixture) apiTokenRowCount() int {
	f.t.Helper()
	var count int
	if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT count(*) FROM api_tokens`).Scan(&count); err != nil {
		f.t.Fatal(err)
	}
	return count
}

func TestReadScopedTokenReadsFleetAndIsRefusedElsewhere(t *testing.T) {
	t.Parallel()
	assertFullCompositionReadRoutes(t)
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 50)
	f.seed()
	fleet, vulnerabilities, policyToken := f.mint("fleet:read"), f.mint("vulnerabilities:read"), f.mint("policy:read")
	secrets := map[apitoken.Scope]string{apitoken.FleetRead: fleet, apitoken.VulnerabilitiesRead: vulnerabilities, apitoken.PolicyRead: policyToken}

	// Each scope reads substantive data with exactly the contracted keys.
	list := f.get("/api/v1/devices", fleet)
	if list.Code != http.StatusOK || list.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("device list = %d %s", list.Code, list.Body.String())
	}
	assertKeys(t, "device page", list.Body.Bytes(), "items", "nextCursor", "livenessEvaluation")
	item := firstItem(t, list.Body.Bytes())
	assertKeys(t, "device list item", item, "id", "platform", "authorityStatus", "liveness", "lastSeenAt", "createdAt", "revokedAt", "retiredAt", "mdmEnrolment")
	for _, withheld := range []string{"withheld-name-marker", "withheld-placement-marker"} {
		if strings.Contains(list.Body.String(), withheld) {
			t.Fatalf("scoped device list leaked %q: %s", withheld, list.Body.String())
		}
	}
	detail := f.get("/api/v1/devices/"+f.device, fleet)
	if detail.Code != http.StatusOK {
		t.Fatalf("device detail = %d %s", detail.Code, detail.Body.String())
	}
	assertKeys(t, "device detail", detail.Body.Bytes(), "id", "platform", "authorityStatus", "liveness", "lastSeenAt", "createdAt", "revokedAt", "retiredAt", "mdmEnrolment", "livenessEvaluation", "runtimeSurfaceStatus", "facts", "scriptReadiness")
	if strings.Contains(detail.Body.String(), "withheld-") {
		t.Fatalf("scoped device detail leaked a withheld field: %s", detail.Body.String())
	}
	rollups := f.get("/api/v1/inventory/homebrew/package-rollups?kind=formula&outdated=true", fleet)
	if rollups.Code != http.StatusOK {
		t.Fatalf("rollups = %d %s", rollups.Code, rollups.Body.String())
	}
	assertKeys(t, "rollup page", rollups.Body.Bytes(), "items", "truncated")
	assertKeys(t, "rollup item", firstItem(t, rollups.Body.Bytes()), "kind", "identity", "devicesInstalled", "outdatedDevices", "installation", "asOf", "dependencyCount", "dependentCount")
	findings := f.get("/api/v1/vulnerabilities/packages", vulnerabilities)
	if findings.Code != http.StatusOK {
		t.Fatalf("findings = %d %s", findings.Code, findings.Body.String())
	}
	assertKeys(t, "finding page", findings.Body.Bytes(), "items", "truncated")
	// No device or baseline exists for this id, so the real explainer answers
	// not found: the admitted identity passed its own capability recheck.
	if explained := f.get("/api/v1/devices/"+uuid.NewString()+"/effective-policy", policyToken); explained.Code != http.StatusNotFound {
		t.Fatalf("effective policy = %d %s, want 404 from the real explainer", explained.Code, explained.Body.String())
	}

	// The complete mounted agent-credential bearer inventory: each one-scope
	// token is refused with 403 on every route except its own table entries.
	var inventory []string
	if err := chi.Walk(f.router.(chi.Router), func(method, pattern string, handler http.Handler, _ ...func(http.Handler) http.Handler) error {
		if _, ok := handler.(registeredAgentOperation); ok {
			inventory = append(inventory, method+" "+pattern)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for route := range readScopeTable {
		if !slices.Contains(inventory, route) {
			t.Fatalf("table route %s is not mounted as a bearer route; inventory %v", route, inventory)
		}
	}
	if len(inventory) <= len(readScopeTable) {
		t.Fatalf("inventory %v has no routes beyond the table", inventory)
	}
	for _, route := range inventory {
		method, pattern, _ := strings.Cut(route, " ")
		path := pattern
		for strings.Contains(path, "{") {
			start, end := strings.Index(path, "{"), strings.Index(path, "}")
			path = path[:start] + f.device + path[end+1:]
		}
		if route == "GET /api/v1/inventory/homebrew/package-rollups" {
			path += "?kind=formula"
		}
		for scope, secret := range secrets {
			code := f.serve(bearerRequest(method, path, secret)).Code
			if readScopeTable[route] == scope {
				if code == http.StatusForbidden || code == http.StatusUnauthorized {
					t.Fatalf("%s with %s = %d, want admitted", route, scope, code)
				}
				continue
			}
			if code != http.StatusForbidden {
				t.Fatalf("%s with %s = %d, want generic 403", route, scope, code)
			}
		}
	}
	forbidden := f.get("/api/v1/vulnerabilities", fleet)
	if forbidden.Code != http.StatusForbidden || strings.Contains(forbidden.Body.String(), "fleet") || strings.Contains(forbidden.Body.String(), "scope") {
		t.Fatalf("wrong-scope refusal = %d %s, want a generic 403", forbidden.Code, forbidden.Body.String())
	}

	// Wrong method, mixed framing and malformed headers keep their refusals.
	if code := f.serve(bearerRequest(http.MethodPost, "/api/v1/devices", fleet)).Code; code != http.StatusMethodNotAllowed {
		t.Fatalf("POST with a read token = %d, want 405", code)
	}
	mixed := bearerRequest(http.MethodGet, "/api/v1/devices", fleet)
	addBrowserSessionCredentials(mixed, f.creds.SessionToken, f.creds.CSRFToken)
	if code := f.serve(mixed).Code; code != http.StatusBadRequest {
		t.Fatalf("bearer with browser framing = %d, want 400", code)
	}
	doubled := bearerRequest(http.MethodGet, "/api/v1/devices", fleet)
	doubled.Header.Add("Authorization", "Bearer "+fleet)
	if code := f.serve(doubled).Code; code != http.StatusUnauthorized {
		t.Fatalf("duplicate Authorization = %d, want 401", code)
	}
	if code := f.get("/api/v1/devices", "bmdm_"+strings.Repeat("A", 43)).Code; code != http.StatusUnauthorized {
		t.Fatalf("unknown token = %d, want 401", code)
	}
	// Browser-only and secret routes accept no read token.
	if code := f.serve(bearerRequest(http.MethodPost, "/api/v1/access/api-tokens", fleet)).Code; code == http.StatusCreated || code == http.StatusOK {
		t.Fatalf("a bearer minted a token: %d", code)
	}

	// The closed query grammar refuses withheld facts, generically and before a read.
	before := f.reads.Load()
	for _, path := range []string{
		"/api/v1/devices?placement=withheld-placement-marker", "/api/v1/devices?search=withheld", "/api/v1/devices?sort=name&direction=asc",
		"/api/v1/devices?direction=asc", "/api/v1/devices?sort=createdAt", "/api/v1/devices?ring=canary", "/api/v1/devices?license=MIT",
		"/api/v1/devices?status=active&status=revoked", "/api/v1/devices?cursor=not-a-scoped-cursor", "/api/v1/devices?retired=false",
		"/api/v1/devices/" + f.device + "?cursor=scoped1.x", "/api/v1/devices/not-a-uuid",
	} {
		response := f.get(path, fleet)
		if response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), "withheld") || strings.Contains(response.Body.String(), "placement") {
			t.Fatalf("GET %s = %d %s, want a generic 400", path, response.Code, response.Body.String())
		}
	}
	if f.reads.Load() != before {
		t.Fatal("a refused scoped query reached a domain read")
	}
	for _, path := range []string{
		"/api/v1/inventory/homebrew/package-rollups", "/api/v1/inventory/homebrew/package-rollups?kind=formula&kind=cask",
		"/api/v1/inventory/homebrew/package-rollups?kind=formula&license=MIT", "/api/v1/inventory/homebrew/package-rollups?kind=formula&license=",
		"/api/v1/inventory/homebrew/package-rollups?kind=formula&licenseUnknown=true", "/api/v1/inventory/homebrew/package-rollups?kind=formula&licenseUnknown=",
		"/api/v1/inventory/homebrew/package-rollups?kind=formula&outdated=false", "/api/v1/inventory/homebrew/package-rollups?kind=other",
		"/api/v1/inventory/homebrew/package-rollups?kind=formula&search=",
	} {
		if response := f.get(path, fleet); response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), "license") {
			t.Fatalf("GET %s = %d %s, want a generic 400", path, response.Code, response.Body.String())
		}
	}
	if response := f.get("/api/v1/vulnerabilities/packages?x=1", vulnerabilities); response.Code != http.StatusBadRequest {
		t.Fatalf("vulnerability query = %d, want 400", response.Code)
	}
	if response := f.get("/api/v1/devices/"+f.device+"/effective-policy?x=1", policyToken); response.Code != http.StatusBadRequest {
		t.Fatalf("policy query = %d, want 400", response.Code)
	}
	for _, path := range []string{"/api/v1/devices?sort=createdAt&direction=desc", "/api/v1/devices?status=active&liveness=never-seen", "/api/v1/devices?retired=true"} {
		if response := f.get(path, fleet); response.Code != http.StatusOK {
			t.Fatalf("allowed query %s = %d %s", path, response.Code, response.Body.String())
		}
	}

	// A legacy Owner agent credential keeps the browser projection on the same routes.
	agent := f.mintVia(f.router, []string{"agent:operations"}, http.StatusCreated)
	if legacy := f.get("/api/v1/devices", agent); legacy.Code != http.StatusOK || !strings.Contains(legacy.Body.String(), "withheld-name-marker") {
		t.Fatalf("legacy agent credential = %d %s", legacy.Code, legacy.Body.String())
	}
	if code := f.get("/api/v1/devices", "").Code; code == http.StatusOK {
		t.Fatal("a request with no credential read the fleet")
	}
}

func TestMountedAdvisoryTrendCombinesEvidenceForBrowserAndReadScope(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 50)
	f.seed()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.ApplicationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	observation := uuid.New()
	exec(`INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at)
		VALUES ($1,decode('ff','hex'),'gzip',1,now())`, f.device)
	exec(`INSERT INTO homebrew_inventory_observations (device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
		VALUES ($1,$2,now(),now(),now(),now(),'test','test','fixture',decode('ff','hex'),true,'baseline')`, f.device, observation)
	exec(`INSERT INTO device_homebrew_inventory_heads (device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at)
		VALUES ($1,$2,$2,now(),'fixture','[]',now())`, f.device, observation)
	exec(`INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
		VALUES ($1,'formula','homebrew/core','curl',$2,now(),'{"installed":[{"version":"1.0"},{"version":"1.1"}]}')`, f.device, observation)
	enrolment, command, queue := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_devices (device_channel_id,platform,model_family,authentication_generation) VALUES ('fixture-mac','macos','Mac',gen_random_uuid())`)
	exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
		VALUES ($1,'fixture-mac','fixture-mac','device','fixture','fixture','a0',true,1)`, enrolment)
	exec(`INSERT INTO mdm_commands (id,command_uuid,request_type,raw_payload,expires_at)
		VALUES ($1,$2,'InstalledApplicationList','fixture',now()+interval '1 hour')`, command, command.String())
	exec(`INSERT INTO mdm_enrolment_queue (id,enrolment_id,command_id,queue_position,state) VALUES ($1,$2,$3,1,'acknowledged')`, queue, enrolment, command)
	exec(`INSERT INTO mdm_command_results (queue_id,enrolment_id,command_id,status,raw_payload) VALUES ($1,$2,$3,'Acknowledged','fixture')`, queue, enrolment, command)
	exec(`INSERT INTO mdm_inventory_facts (enrolment_id,command_id,request_type,path,value,observed_at) VALUES
		($1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/0/Identifier','"org.mozilla.firefox"',now()),
		($1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/0/ShortVersion','"1.0"',now())`, enrolment, command)

	answer := &findingAnswer{id: "CVE-2099-1100"}
	service := advisory.NewService(f.h.ApplicationPool(), answer, answer)
	refresh := func() {
		t.Helper()
		if _, err := service.Refresh(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	refresh() // Two agent versions and one Mac app: two distinct findings.
	answer.partial = true
	refresh()
	exec(`UPDATE managed_endpoints SET status='revoked',revoked_at=now() WHERE id=$1`, f.device)
	exec(`DELETE FROM mdm_inventory_facts WHERE enrolment_id=$1`, enrolment)
	refresh()
	// The refresh headers survive even when the finding projections don't.
	exec(`DELETE FROM advisory_findings`)

	const path = "/api/v1/vulnerabilities/trend"
	for _, call := range []struct {
		name     string
		response *httptest.ResponseRecorder
	}{
		{"browser", f.serve(f.browserRequest(http.MethodGet, path, nil))},
		{"scoped", f.get(path, f.mint("vulnerabilities:read"))},
	} {
		t.Run(call.name, func(t *testing.T) {
			if call.response.Code != http.StatusOK || call.response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("trend response = %d", call.response.Code)
			}
			var wire struct{ Items []json.RawMessage }
			if err := json.Unmarshal(call.response.Body.Bytes(), &wire); err != nil || len(wire.Items) != 3 {
				t.Fatalf("trend response = %s, %v", call.response.Body, err)
			}
			for i, want := range []struct {
				completeness string
				reported     uint64
			}{{"complete", 2}, {"partial", 2}, {"missing", 0}} {
				assertKeys(t, "trend point", wire.Items[i], "occurredAt", "openFindings", "completeness")
				var point advisory.FindingTrendPoint
				if err := json.Unmarshal(wire.Items[i], &point); err != nil || point.Completeness != want.completeness || point.OpenFindings != want.reported {
					t.Fatalf("trend point %d = %s, %v; want %s with %d reported", i, wire.Items[i], err, want.completeness, want.reported)
				}
			}
		})
	}
}

func TestMountedScopedBrowserDeviceListIntersectsTagAndWarranty(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Operator, false, apitoken.DefaultRateLimit, 50)
	owner, _ := seedReadScopeSession(f.ctx, t, f.h, authz.Owner)
	now := time.Now()
	inside := seedReadScopeDevice(f.ctx, t, f.h, owner.UserID, "Inside match", now)
	outside := seedReadScopeDevice(f.ctx, t, f.h, owner.UserID, "Outside match", now)
	later := seedReadScopeDevice(f.ctx, t, f.h, owner.UserID, "Inside later warranty", now)

	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	exec := func(step, sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(f.ctx, sql, args...); err != nil {
			t.Fatalf("seed %s: %v", step, err)
		}
	}
	const tag = "loan-pool"
	for id, days := range map[string]int{inside: 10, outside: 10, later: 90} {
		exec("device details", `INSERT INTO device_details(device_id,tags,warranty_end,updated_by_user_id,updated_at)
			VALUES($1,$2::text[],(clock_timestamp() AT TIME ZONE 'UTC')::date + $3::int,$4,$5)`,
			id, []string{tag}, days, owner.UserID, now)
	}
	group := uuid.NewString()
	exec("group", `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'Loan devices',1,$2,$3,$3)`, group, owner.UserID, now)
	exec("group revision", `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		VALUES($1,1,'Loan devices',$2,$3,$4)`, group, make([]byte, 32), owner.UserID, now)
	exec("memberships", `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2),($1,1,$3)`, group, inside, later)
	exec("scope", `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=$3 WHERE user_id=$1`, f.owner.UserID, owner.UserID, now)
	exec("scope group", `INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, f.owner.UserID, group)
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}

	assertDevices := func(tag string, want ...string) {
		t.Helper()
		path := "/api/v1/devices?warrantyEndsWithinDays=30&tag=" + tag
		response := f.serve(f.browserRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, response.Code)
		}
		var page struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
			NextCursor *string `json:"nextCursor"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
			t.Fatalf("GET %s did not return a device page: %v", path, err)
		}
		ids := make([]string, 0, len(page.Items))
		for _, item := range page.Items {
			ids = append(ids, item.ID)
		}
		if !slices.Equal(ids, want) || page.NextCursor != nil {
			t.Fatalf("GET %s: device IDs differ or page is incomplete (got %d items, want %d)", path, len(ids), len(want))
		}
	}
	// The equally matching outside device and the in-scope late warranty are absent.
	assertDevices(tag, inside)
	// The same warranty window admits nothing if the tag instead matches no device.
	assertDevices("other-tag")
}

func TestReadScopedTokenCursorIsBoundToTheScopedView(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 1)
	f.seed()
	second := seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "second", time.Now().Add(-time.Hour))
	fleet := f.mint("fleet:read")
	const path = "/api/v1/devices?sort=createdAt&direction=asc"
	assertPage := func(response *httptest.ResponseRecorder, id string, wantNext bool) *string {
		t.Helper()
		var page struct {
			Items      []struct{ ID string } `json:"items"`
			NextCursor *string               `json:"nextCursor"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || response.Code != http.StatusOK || len(page.Items) != 1 || page.Items[0].ID != id || (page.NextCursor != nil) != wantNext {
			t.Fatalf("page for %s, with next=%t: got %d %s", id, wantNext, response.Code, response.Body.String())
		}
		return page.NextCursor
	}
	scopedNext := *assertPage(f.get(path, fleet), f.device, true)
	if !strings.HasPrefix(scopedNext, "scoped1.") {
		t.Fatal("scoped route did not issue its cursor framing")
	}
	assertPage(f.get(path+"&cursor="+scopedNext, fleet), second, false)
	browserGet := func(path string) *httptest.ResponseRecorder {
		return f.serve(f.browserRequest(http.MethodGet, path, nil))
	}
	browserNext := *assertPage(browserGet(path), f.device, true)
	assertPage(browserGet(path+"&cursor="+browserNext), second, false)
	// A cursor as issued by one route cannot continue in the other route.
	if response := browserGet(path + "&cursor=" + scopedNext); response.Code != http.StatusBadRequest {
		t.Fatalf("scoped cursor in browser route = %d, want 400", response.Code)
	}
	if response := f.get(path+"&cursor="+browserNext, fleet); response.Code != http.StatusBadRequest {
		t.Fatalf("browser cursor in scoped route = %d, want 400", response.Code)
	}
	bare := strings.TrimPrefix(scopedNext, "scoped1.")
	if response := f.get(path+"&cursor="+bare, fleet); response.Code != http.StatusBadRequest {
		t.Fatalf("unprefixed scoped cursor = %d, want 400", response.Code)
	}

	// At the domain seam, freshly issued cursors are opaque. The same query
	// must not continue in another authorised view, regardless of HTTP framing.
	actor, err := f.tokens.AdmitRead(f.ctx, fleet, apitoken.FleetRead, "GET /api/v1/devices")
	if err != nil {
		t.Fatal(err)
	}
	read := auth.Session{UserID: actor.MintedByUserID, ReadGrant: &auth.ReadGrant{
		TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Scope: string(actor.Scope), Capability: authz.FleetRead,
	}}
	reads := ownerread.NewService(f.h.ApplicationPool(), 1, 1<<20)
	query := ownerread.ListQuery{Sort: "createdAt", Direction: "asc"}
	for _, views := range []struct {
		name          string
		issuer, other auth.Session
	}{
		{"browser cursor in scoped view", f.owner, read},
		{"scoped cursor in browser view", read, f.owner},
	} {
		t.Run(views.name, func(t *testing.T) {
			first, err := reads.ListDevicesQuery(f.ctx, views.issuer, query)
			if err != nil || first.NextCursor == nil {
				t.Fatalf("issue domain cursor: next=%t, err=%v", first.NextCursor != nil, err)
			}
			continued := query
			continued.Cursor = *first.NextCursor
			if _, err := reads.ListDevicesQuery(f.ctx, views.other, continued); !errors.Is(err, ownerread.ErrInvalidInput) {
				t.Fatalf("verify domain cursor in a different view: %v, want ErrInvalidInput", err)
			}
		})
	}
}

func TestReadScopeMintRefusals(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Admin, true, apitoken.DefaultRateLimit, 50)
	// An Admin with fresh access.mutate may mint each read scope.
	f.mint("fleet:read", "vulnerabilities:read", "policy:read")
	before := f.apiTokenRowCount()
	for _, scopes := range [][]string{
		{}, {"fleet:read", "fleet:read"}, {"devices:read"}, {"catalogue-requests:read"}, {"fleet:read", "fleet-config:export"},
		{"fleet:read", "agent:operations"}, {"fleet:read", "vulnerabilities:read", "policy:read", "fleet:read"},
	} {
		f.mintVia(f.router, scopes, http.StatusBadRequest)
	}
	// A stale session cannot mint, even with the capability.
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE sessions SET fresh_at = fresh_at - interval '2 hours' WHERE id=$1`, f.owner.ID); err != nil {
		t.Fatal(err)
	}
	f.mintVia(f.router, []string{"fleet:read"}, http.StatusForbidden)
	if after := f.apiTokenRowCount(); after != before {
		t.Fatalf("refused mints left %d rows, want %d", after-before, 0)
	}
	// A bearer cannot mint.
	request := httptest.NewRequest(http.MethodPost, "https://console.example.test/api/v1/access/api-tokens", strings.NewReader(`{}`))
	request.Header.Set("Authorization", "Bearer bmdm_"+strings.Repeat("A", 43))
	request.Header.Set("Content-Type", "application/json")
	if code := f.serve(request).Code; code == http.StatusCreated {
		t.Fatal("a bearer minted a token")
	}
	// A read-capable minter without access.mutate cannot mint.
	auditor := newReadScopeFixture(t, authz.Auditor, true, apitoken.DefaultRateLimit, 50)
	auditor.mintVia(auditor.router, []string{"fleet:read"}, http.StatusForbidden)
	if auditor.apiTokenRowCount() != 0 {
		t.Fatal("an auditor session minted a read token")
	}
}

func TestReadScopedTokenRechecksMinterOnNextUse(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Admin, true, apitoken.DefaultRateLimit, 50)
	f.seed()
	fleet, vulnerabilities, policyToken := f.mint("fleet:read"), f.mint("vulnerabilities:read"), f.mint("policy:read")
	warm := func() {
		t.Helper()
		for path, secret := range map[string]string{"/api/v1/devices": fleet, "/api/v1/vulnerabilities/packages": vulnerabilities, "/api/v1/devices/" + f.device + "/effective-policy": policyToken} {
			if code := f.get(path, secret).Code; code == http.StatusForbidden || code == http.StatusUnauthorized {
				t.Fatalf("GET %s = %d, want admitted", path, code)
			}
		}
	}
	warm()
	// Demotion that keeps the mapped reads does not invalidate a live token:
	// access.mutate governs minting, not reading.
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	warm()
	// An inactive minter is refused on the next use with the generic 403, and
	// the refusal reads nothing.
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE users SET state='disabled', disabled_at=clock_timestamp() WHERE id=$1`, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	before := f.reads.Load()
	if response := f.get("/api/v1/devices", fleet); response.Code != http.StatusForbidden || f.reads.Load() != before {
		t.Fatalf("inactive minter = %d, reads %d->%d", response.Code, before, f.reads.Load())
	}
	for path, secret := range map[string]string{"/api/v1/vulnerabilities/packages": vulnerabilities, "/api/v1/devices/" + f.device + "/effective-policy": policyToken} {
		if code := f.get(path, secret).Code; code != http.StatusForbidden {
			t.Fatalf("GET %s for an inactive minter = %d, want 403", path, code)
		}
	}
	// A lifecycle revocation is 401, with the token row marked revoked.
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE users SET state='active', disabled_at=NULL WHERE id=$1`, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	warm()
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE api_tokens SET revoked_at=clock_timestamp(), revoked_by_user_id=created_by_user_id`); err != nil {
		t.Fatal(err)
	}
	if code := f.get("/api/v1/devices", fleet).Code; code != http.StatusUnauthorized {
		t.Fatalf("revoked token = %d, want 401", code)
	}
}

func TestReadScopedTokenSharesDurableBudget(t *testing.T) {
	t.Parallel()
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.RateLimit{Requests: 2, Window: time.Minute}, 50)
	f.seed()
	first, other, wrong := f.mint("fleet:read"), f.mint("fleet:read"), f.mint("policy:read")
	// A second server instance over the same database, with its own limiter state.
	second, err := apitoken.NewServiceWithRateLimit(f.h.ApplicationPool(), apitoken.RateLimit{Requests: 2, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	secondRouter, secondReads := newReadScopeRouter(t, f.h, second.EnableReadScopes(), 50)
	serveSecond := func(path, secret string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		secondRouter.ServeHTTP(response, bearerRequest(http.MethodGet, path, secret))
		return response
	}
	if code := f.get("/api/v1/devices", first).Code; code != http.StatusOK {
		t.Fatalf("first use = %d", code)
	}
	if code := f.get("/api/v1/inventory/homebrew/package-rollups?kind=formula", first).Code; code != http.StatusOK {
		t.Fatalf("second use = %d", code)
	}
	reads := secondReads.Load()
	limited := serveSecond("/api/v1/devices/"+f.device, first)
	retry := limited.Header().Get("Retry-After")
	seconds := 0
	for _, digit := range retry {
		if digit < '0' || digit > '9' {
			t.Fatalf("Retry-After %q is not an integer", retry)
		}
		seconds = seconds*10 + int(digit-'0')
	}
	if limited.Code != http.StatusTooManyRequests || seconds < 1 {
		t.Fatalf("exhausted token on the second server = %d Retry-After %q", limited.Code, retry)
	}
	mcpCall := httptest.NewRequest(http.MethodPost, readScopeOrigin+"/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_devices"}}`))
	mcpCall.Header.Set("Content-Type", "application/json")
	mcpCall.Header.Set("Accept", "application/json, text/event-stream")
	mcpCall.Header.Set("Authorization", "Bearer "+first)
	mcpLimited := httptest.NewRecorder()
	secondRouter.ServeHTTP(mcpLimited, mcpCall)
	if retry, err := strconv.Atoi(mcpLimited.Header().Get("Retry-After")); mcpLimited.Code != http.StatusTooManyRequests || err != nil || retry < 1 {
		t.Fatalf("MCP bypassed the exhausted read budget: %d", mcpLimited.Code)
	}
	if secondReads.Load() != reads {
		t.Fatal("a rate-limited request reached a domain read")
	}
	if code := serveSecond("/api/v1/devices", other).Code; code != http.StatusOK {
		t.Fatalf("another token = %d, want 200", code)
	}
	// A wrong scope spends no durable budget and writes no use event.
	var usesBefore int
	if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT count(*) FROM api_token_audit_events WHERE operation='use'`).Scan(&usesBefore); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if code := f.get("/api/v1/devices", wrong).Code; code != http.StatusForbidden {
			t.Fatalf("wrong scope = %d, want 403", code)
		}
	}
	var usesAfter, debited int
	if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT count(*) FROM api_token_audit_events WHERE operation='use'`).Scan(&usesAfter); err != nil {
		t.Fatal(err)
	}
	if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT count(*) FROM api_tokens t JOIN api_token_scopes s ON s.token_id=t.id WHERE s.scope='policy:read' AND t.rate_window_requests>0`).Scan(&debited); err != nil {
		t.Fatal(err)
	}
	if usesAfter != usesBefore || debited != 0 {
		t.Fatalf("wrong-scope refusals wrote %d uses and debited %d tokens", usesAfter-usesBefore, debited)
	}
	// Advancing the persisted window restores the exhausted token.
	if _, err := f.h.AdminPool().Exec(f.ctx, `UPDATE api_tokens SET rate_window_started_at = rate_window_started_at - interval '2 minutes' WHERE rate_window_started_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	if code := serveSecond("/api/v1/devices", first).Code; code != http.StatusOK {
		t.Fatalf("token after the window advanced = %d, want 200", code)
	}
}

func TestReadScopedTokenRoutesMatchOpenAPI(t *testing.T) {
	t.Parallel()
	assertFullCompositionReadRoutes(t)
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 50)
	f.seed()
	secret := f.mint("fleet:read")
	document := func(router http.Handler) (map[string]any, string) {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://console.example.test/api/v1/openapi.json", nil))
		if response.Code != http.StatusOK {
			t.Fatalf("openapi = %d", response.Code)
		}
		var parsed map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &parsed); err != nil {
			t.Fatal(err)
		}
		return parsed, response.Body.String()
	}
	enabled, _ := document(f.router)
	mcp, _ := enabled["paths"].(map[string]any)["/api/v1/mcp"].(map[string]any)
	post, _ := mcp["post"].(map[string]any)
	if security, _ := json.Marshal(post["security"]); len(mcp) != 1 || string(security) != `[{"APITokenBearer":[]}]` {
		t.Fatal("served MCP must document a single bearer-only POST")
	}
	mcpPost := func(token, body string) *http.Request {
		request := bearerRequest(http.MethodPost, "/api/v1/mcp", token)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/json, text/event-stream")
		request.Body = http.NoBody
		if body != "" {
			request.Body = io.NopCloser(strings.NewReader(body))
		}
		return request
	}
	const list = `{"jsonrpc":"2.0","method":"tools/list","id":"list"}`
	if got := f.serve(mcpPost("", list)); got.Code != http.StatusUnauthorized {
		t.Fatalf("MCP without a bearer = %d", got.Code)
	}
	if got := f.serve(mcpPost(f.mint("agent:operations"), list)); got.Code != http.StatusForbidden {
		t.Fatalf("MCP with an Owner-agent credential = %d", got.Code)
	}
	browserFramed := mcpPost(secret, list)
	browserFramed.Header.Set("Origin", readScopeOrigin)
	if got := f.serve(browserFramed); got.Code != http.StatusForbidden {
		t.Fatalf("MCP with a browser Origin = %d", got.Code)
	}
	const init = `{"jsonrpc":"2.0","method":"initialize","id":1,"params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture-client","version":"1"}}}`
	if got := f.serve(mcpPost(secret, init)); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"protocolVersion":"2025-11-25"`) || got.Header().Get("MCP-Session-Id") != "" {
		t.Fatalf("MCP initialize = %d, want a stateless answer with the negotiated version", got.Code)
	}
	const ready = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	if got := f.serve(mcpPost(secret, ready)); got.Code != http.StatusAccepted || got.Body.Len() != 0 {
		t.Fatalf("MCP initialized notification = %d, want empty 202", got.Code)
	}
	if code := f.get("/api/v1/mcp", secret).Code; code != http.StatusMethodNotAllowed {
		t.Fatalf("MCP GET = %d, want 405 without SSE", code)
	}
	const callWithExtra = `{"jsonrpc":"2.0","method":"tools/call","id":2,"params":{"name":"list_devices","arguments":{"placement":"fixture"}}}`
	before := f.reads.Load()
	if got := f.serve(mcpPost(secret, callWithExtra)); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"isError":true`) || f.reads.Load() != before {
		t.Fatal("MCP accepted a field outside the masked argument contract")
	}
	marked := map[string]string{}
	for path, item := range enabled["paths"].(map[string]any) {
		for method, raw := range item.(map[string]any) {
			operation, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			scope, has := operation["x-brewmdm-required-token-scope"].(string)
			if !has {
				continue
			}
			route := strings.ToUpper(method) + " " + path
			marked[route] = scope
			security, _ := json.Marshal(operation["security"])
			if !strings.Contains(string(security), "APITokenBearer") || !strings.Contains(string(security), "SessionCookie") {
				t.Fatalf("%s security = %s, want browser and bearer alternatives", route, security)
			}
			responses := operation["responses"].(map[string]any)
			headers, _ := json.Marshal(responses["429"])
			if !strings.Contains(string(headers), "Retry-After") || !strings.Contains(string(headers), "integer") {
				t.Fatalf("%s 429 = %s, want an integer Retry-After", route, headers)
			}
			if ref, _ := json.Marshal(operation["x-brewmdm-token-scope-response"]); !strings.Contains(string(ref), "#/components/schemas/Scoped") {
				t.Fatalf("%s has no scoped response projection: %s", route, ref)
			}
		}
	}
	if len(marked) != len(readScopeTable) {
		t.Fatalf("OpenAPI marks %v, want exactly %v", marked, readScopeTable)
	}
	for route, scope := range readScopeTable {
		if marked[route] != string(scope) {
			t.Fatalf("OpenAPI scope for %s = %q, want %q", route, marked[route], scope)
		}
	}
	// The marked routes are exactly the mounted routes that admit a read scope,
	// and each is exercised: a token with the table's scope is admitted there.
	mounted := map[string]string{}
	if err := chi.Walk(f.router.(chi.Router), func(method, pattern string, handler http.Handler, _ ...func(http.Handler) http.Handler) error {
		if op, ok := handler.(registeredReadScopeOperation); ok {
			mounted[method+" "+pattern] = string(op.readScope())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(mounted) != len(marked) {
		t.Fatalf("mounted read routes %v, OpenAPI %v", mounted, marked)
	}
	for route, scope := range mounted {
		if marked[route] != scope {
			t.Fatalf("mounted %s=%s but OpenAPI says %q", route, scope, marked[route])
		}
	}
	if code := f.get("/api/v1/devices", secret).Code; code != http.StatusOK {
		t.Fatalf("exercised read route = %d", code)
	}
	// Selected actions share three spellings with legacy scopes. Check the
	// actual scope properties, not unrelated action names in the document.
	checkScopes := func(doc map[string]any, want bool) {
		t.Helper()
		schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
		post := doc["paths"].(map[string]any)["/api/v1/access/api-tokens"].(map[string]any)["post"].(map[string]any)
		mint := post["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
		items := schemas["APITokenActionsV1"].(map[string]any)["items"].(map[string]any)
		actions := items["enum"].([]any)
		if len(actions) != 7 {
			t.Fatalf("unexpected selected actions: %v", actions)
		}
		for _, action := range []string{"fleet:read", "policy:read", "vulnerabilities:read", "scripts:read", "scripts:run", "packages:read", "packages:install"} {
			if !slices.Contains(actions, any(action)) {
				t.Errorf("selected token discovery lacks %s", action)
			}
		}
		for name, schema := range map[string]any{"mint": mint, "token": schemas["APITokenV1"], "audit": schemas["APITokenAuditEventV1"]} {
			properties := schema.(map[string]any)["properties"].(map[string]any)
			if properties["actions"].(map[string]any)["$ref"] != "#/components/schemas/APITokenActionsV1" || properties["scope"] == nil || properties["expiresAt"] == nil {
				t.Errorf("%s lacks selected terms or expiry", name)
			}
			scopes, _ := json.Marshal(properties["scopes"])
			for _, scope := range []string{"fleet:read", "vulnerabilities:read", "policy:read"} {
				if strings.Contains(string(scopes), scope) != want {
					t.Fatalf("%s scopes = %s, want %s present: %t", name, scopes, scope, want)
				}
			}
		}
	}
	checkScopes(enabled, true)

	// Default off: no legacy read marker or scope, and the credential is
	// refused, including on an existing Owner-agent route.
	off := newReadScopeFixtureOnHarness(t, f, false)
	disabled, text := document(off.router)
	checkScopes(disabled, false)
	for _, needle := range []string{"x-brewmdm-required-token-scope", "x-brewmdm-read-scope-operations", "x-brewmdm-token-scope-response", "ScopedDevicePageV1"} {
		if strings.Contains(text, needle) {
			t.Fatalf("default-off document contains %q", needle)
		}
	}
	if _, present := disabled["paths"].(map[string]any)["/api/v1/mcp"]; present {
		t.Fatal("default-off OpenAPI lists MCP")
	}
	if got := off.serve(mcpPost(secret, list)); got.Code != http.StatusNotFound {
		t.Fatalf("default-off MCP = %d, want 404", got.Code)
	}
	for _, path := range []string{"/api/v1/devices", "/api/v1/devices/" + f.device, "/api/v1/vulnerabilities", "/api/v1/vulnerabilities/packages", "/api/v1/policy"} {
		if code := off.get(path, secret).Code; code != http.StatusForbidden {
			t.Fatalf("default-off read token on %s = %d, want 403", path, code)
		}
	}
	off.mintVia(off.router, []string{"fleet:read"}, http.StatusBadRequest)
}

func newReadScopeFixtureOnHarness(t *testing.T, base *readScopeFixture, enable bool) *readScopeFixture {
	t.Helper()
	tokens, err := apitoken.NewService(base.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	if enable {
		tokens.EnableReadScopes()
	}
	router, calls := newReadScopeRouter(t, base.h, tokens, 50)
	return &readScopeFixture{t: t, ctx: base.ctx, h: base.h, owner: base.owner, creds: base.creds, tokens: tokens, router: router, device: base.device, reads: calls}
}
