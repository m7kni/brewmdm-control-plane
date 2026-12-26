package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// appleLocationFixture is a stateful stand-in for Apple's Apps and Books
// service: one location, whose claim only a POST changes.
type appleLocationFixture struct {
	t       *testing.T
	library string
	name    string
	config  []byte
	expiry  time.Time
	claim   *appsbooks.MdmInfo
	tokens  map[string]bool
	calls   int
	claims  int
	// failReadBack answers 500 to the first read after the claim.
	failReadBack bool
	failAssets   bool
	assetVersion string
	onConfigRead func()
}

func (a *appleLocationFixture) RoundTrip(request *http.Request) (*http.Response, error) {
	a.calls++
	answer := func(status int, value any) (*http.Response, error) {
		raw, ok := value.([]byte)
		if !ok {
			var err error
			if raw, err = json.Marshal(value); err != nil {
				a.t.Error(err)
			}
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	}
	if request.URL.Host != "vpp.itunes.apple.com" {
		a.t.Errorf("unexpected host %s", request.URL.Host)
	}
	if request.URL.Path == "/mdm/v2/service/config" {
		return answer(http.StatusOK, a.config)
	}
	if presented := strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "); !a.tokens[presented] {
		return answer(http.StatusUnauthorized, map[string]any{"errorNumber": 9625, "errorMessage": presented})
	}
	body := map[string]any{"uId": a.library, "locationName": a.name, "tokenExpirationDate": a.expiry.Format(time.RFC3339)}
	switch request.URL.Path {
	case "/mdm/v2/client/config":
		if request.Method == http.MethodPost {
			var posted struct {
				MdmInfo *appsbooks.MdmInfo `json:"mdmInfo"`
			}
			if err := json.NewDecoder(request.Body).Decode(&posted); err != nil || a.claim != nil {
				a.t.Errorf("an unexpected claim was posted: %v", err)
			}
			a.claim, a.claims = posted.MdmInfo, a.claims+1
		} else if a.failReadBack && a.claims > 0 {
			a.failReadBack = false
			return answer(http.StatusInternalServerError, map[string]any{})
		} else if a.onConfigRead != nil {
			a.onConfigRead()
		}
	case "/mdm/v2/assets":
		if a.failAssets {
			return answer(http.StatusServiceUnavailable, map[string]any{})
		}
		version := a.assetVersion
		if version == "" {
			version = "fixture-assets"
		}
		for key, value := range map[string]any{"currentPageIndex": 0, "totalPages": 1, "size": 1, "versionId": version, "unlimitedAssets": []any{map[string]any{"adamId": "321654", "pricingParam": "STDQ", "productType": "App", "deviceAssignable": true, "supportedPlatforms": []string{"iOS"}}}} {
			body[key] = value
		}
	default:
		a.t.Errorf("unexpected Apple path %s", request.URL.Path)
	}
	body["mdmInfo"] = a.claim
	return answer(http.StatusOK, body)
}

// Registration end to end through the application router, with the real
// service, sessions, database and instance key and a fixture Apple service.
// The captures are the replies the console's own journey test replays.
func TestAppsBooksLocationSetupThroughApplicationRouter(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// One browser session per role: its token and CSRF bytes are its marker.
	actor := func(marker byte, role string) uuid.UUID {
		t.Helper()
		user, sid := uuid.New(), uuid.New()
		token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{marker}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
		csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{marker + 1}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
		exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
		exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, token[:], csrf[:])
		testdb.SignIn(ctx, t, h.MigrationPool(), sid)
		return sid
	}
	const owner, admin, auditor = byte(0x41), byte(0x51), byte(0x61)
	ownerSession := actor(owner, "owner")
	actor(admin, "admin")
	actor(auditor, "auditor")
	// A custom role holding only policy.read: it has no fleet.read.
	const policyOnly = byte(0x71)
	policyOnlySession := actor(policyOnly, "auditor")
	var policyOnlyUser uuid.UUID
	if err := h.MigrationPool().QueryRow(ctx, `SELECT user_id FROM sessions WHERE id=$1`, policyOnlySession).Scan(&policyOnlyUser); err != nil {
		t.Fatal(err)
	}
	policyRole := uuid.New()
	exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
VALUES($1,'Fixture Policy Reader',1,$2,now(),$2,now())`, policyRole, policyOnlyUser)
	exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, policyRole, authz.PolicyRead)
	exec(`UPDATE access_assignments SET role='custom',custom_role_id=$2 WHERE user_id=$1`, policyOnlyUser, policyRole)

	var instance uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x61}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := brewcrypto.NewInstanceDEKManager(instance.String(), brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := envelope.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile(filepath.Join("..", "mdm", "appsbooks", "testdata", "service-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	config = bytes.Replace(config, []byte(`"clientConfig":`), []byte(`"getAssets":"https://vpp.itunes.apple.com/mdm/v2/assets","clientConfig":`), 1)
	const library = "fixture-library"
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	tokenOf := func(marker string) string {
		return base64.StdEncoding.EncodeToString([]byte(`{"token":"` + marker + `","expDate":"` + expiry.Add(time.Hour).Format(time.RFC3339) + `"}`))
	}
	const marker, otherMarker, rejectedMarker = "location-fixture-private", "location-fixture-second", "location-fixture-rejected"
	token, other, rejected := tokenOf(marker), tokenOf(otherMarker), tokenOf(rejectedMarker)
	apple := &appleLocationFixture{t: t, library: library, name: "Fixture Campus", config: config, expiry: expiry, tokens: map[string]bool{token: true, other: true}}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	setup, err := appsbooks.NewOwnerSetup(appsbooks.CustodyConfig{Enabled: true, Pool: h.ApplicationPool(), InstanceID: instance, Envelope: envelope}, apple, limits.PageItems)
	if err != nil {
		t.Fatal(err)
	}
	catalogue, err := appsbooks.NewCatalogueService(h.ApplicationPool(), limits)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(h.ApplicationPool())
	alarms, err := credentialalarm.NewReadService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	router, err := NewRouter(RouterConfig{ReleaseVersion: "apps-location-proof", Ready: adeComposeReadiness{}, BrowserSessions: sessions, BrowserOrigin: appsCatalogueTestOrigin, Logger: logger,
		CredentialAlarms: &CredentialAlarmRoutesConfig{Sessions: sessions, Service: alarms, ExpectedOrigin: appsCatalogueTestOrigin, Limits: limits},
		AppsCatalogue:    &AppsCatalogueRoutesConfig{Sessions: sessions, Service: catalogue, Registration: setup, RegistrationLogger: logger, ExpectedOrigin: appsCatalogueTestOrigin, Limits: limits}})
	if err != nil {
		t.Fatal(err)
	}
	var replies bytes.Buffer
	send := func(as byte, method, path, body string, edits ...func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		if body == "" {
			request = httptest.NewRequest(method, path, nil)
		}
		request.Header = mdmDeviceRouteRequest(method, path).Header
		csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{as + 1}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
		request.Header.Del("Cookie")
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{as}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.Header.Set("X-CSRF-Token", csrf)
		if method == http.MethodPost {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", appsCatalogueTestOrigin)
		}
		for _, edit := range edits {
			edit(request)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		replies.Write(response.Body.Bytes())
		return response
	}
	const locations = appsCataloguePath + "/locations"
	register := func(as byte, uid, value string, recoverIncomplete bool) *httptest.ResponseRecorder {
		t.Helper()
		return send(as, http.MethodPost, locations, fmt.Sprintf(`{"expectedLibraryUid":%q,"contentToken":%q,"confirmExclusiveLocation":true,"recoverIncomplete":%t}`, uid, value, recoverIncomplete))
	}
	preview := func(as byte, value string) *httptest.ResponseRecorder {
		t.Helper()
		return send(as, http.MethodPost, locations, fmt.Sprintf(`{"preview":true,"contentToken":%q}`, value))
	}
	refused := func(label string, response *httptest.ResponseRecorder, status int, code, cause string) {
		t.Helper()
		var failure struct {
			Error string `json:"error"`
			Cause string `json:"cause"`
		}
		if response.Code != status || json.Unmarshal(response.Body.Bytes(), &failure) != nil || failure.Error != code || !strings.Contains(failure.Cause, cause) {
			t.Fatalf("%s = %d %s; want %d %s", label, response.Code, response.Body, status, code)
		}
	}
	specResponse := send(owner, http.MethodGet, "/api/v1/openapi.json", "")
	var document map[string]any
	if specResponse.Code != http.StatusOK || json.Unmarshal(specResponse.Body.Bytes(), &document) != nil {
		t.Fatal("invalid application OpenAPI")
	}
	capture := func(name, method, path string, response *httptest.ResponseRecorder) {
		t.Helper()
		wire := response.Body.Bytes()
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s = %d %s", name, response.Code, wire)
		}
		if err := validateLayerResponse(t, document, path, strings.ToLower(method), strconv.Itoa(response.Code), wire); err != nil {
			t.Fatalf("%s violates the published schema: %v", name, err)
		}
		if dir := os.Getenv("APPS_CATALOGUE_CAPTURE_DIR"); dir != "" {
			if !filepath.IsAbs(dir) {
				t.Fatal("capture directory must be absolute")
			}
			// #nosec G703 -- opt-in absolute capture directory from the test environment; fixed capture names.
			if err := os.WriteFile(filepath.Join(dir, name), wire, 0600); err != nil {
				t.Fatal(err)
			}
		}
		assertLocationCapture(t, name, wire)
	}
	readAs := func(as byte) *httptest.ResponseRecorder {
		t.Helper()
		return send(as, http.MethodGet, locations, "")
	}

	capture("locations-none.json", http.MethodGet, locations, readAs(owner))
	// A restricted session reads the state and cannot change it: nothing
	// reaches Apple and nothing is recorded.
	for label, as := range map[string]byte{"admin": admin, "auditor": auditor} {
		if response := readAs(as); response.Code != http.StatusOK {
			t.Fatalf("%s read = %d %s", label, response.Code, response.Body)
		}
		refused(label+" preview", preview(as, token), http.StatusForbidden, "forbidden", "")
		for _, recoverIncomplete := range []bool{false, true} {
			refused(label, register(as, library, token, recoverIncomplete), http.StatusForbidden, "forbidden", "")
		}
	}
	// Reading locations needs fleet.read: a role without it is refused.
	refused("policy-only read", readAs(policyOnly), http.StatusForbidden, "forbidden", "")
	// The token upload keeps the step-up.
	exec(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, ownerSession)
	refused("aged proof", register(owner, library, token, false), http.StatusForbidden, "step-up-required", "")
	refused("aged proof preview", preview(owner, token), http.StatusForbidden, "step-up-required", "")
	exec(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, ownerSession)
	if apple.calls != 0 {
		t.Fatalf("a refused registration made %d Apple calls", apple.calls)
	}
	t.Run("derives_identity_before_sealing", func(t *testing.T) {
		response := preview(owner, token)
		var got struct {
			LibraryUID   string    `json:"libraryUid"`
			LocationName string    `json:"locationName"`
			ExpiresAt    time.Time `json:"expiresAt"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &got) != nil ||
			got.LibraryUID != library || got.LocationName != "Fixture Campus" || !got.ExpiresAt.Equal(apple.expiry) {
			t.Fatalf("token preview = HTTP %d, want Apple library, location name and expiry", response.Code)
		}
		if response.Header().Get("Cache-Control") != "no-store" || apple.claims != 0 {
			t.Fatal("preview was cacheable or claimed the location")
		}
		if err := validateLayerResponse(t, document, locations, "post", "200", response.Body.Bytes()); err != nil {
			t.Fatalf("preview violates the published schema: %v", err)
		}
	})
	t.Run("apple_refusal_is_safe", func(t *testing.T) {
		calls := apple.calls
		response := preview(owner, rejected)
		if apple.calls != calls+1 {
			t.Errorf("token preview did not consult Apple's client config")
		}
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "Apple did not accept this content token") || apple.claims != 0 {
			t.Fatalf("Apple refusal = HTTP %d, want a clear token rejection and no claim", response.Code)
		}
		if err := validateLayerResponse(t, document, locations, "post", "400", response.Body.Bytes()); err != nil {
			t.Fatalf("Apple refusal violates the published schema: %v", err)
		}
	})
	// Another management service's claim, and a token for another library.
	apple.claim = &appsbooks.MdmInfo{ID: "another-service", Name: "Another service", Metadata: "fixture"}
	refused("foreign claim", register(owner, library, token, false), http.StatusConflict, "invalid-state", "another management service has claimed")
	refused("foreign claim preview", preview(owner, token), http.StatusConflict, "invalid-state", "another management service has claimed")
	apple.claim = nil
	refused("another library", register(owner, "another-library", token, false), http.StatusConflict, "invalid-state", "another management service has claimed")
	refused("malformed token", register(owner, library, "not-a-token", false), http.StatusBadRequest, "invalid-request", "")
	refused("rejected token registration", send(owner, http.MethodPost, locations, fmt.Sprintf(`{"contentToken":%q,"confirmExclusiveLocation":true}`, rejected)), http.StatusBadRequest, "apps-books-token-rejected", "Apple did not accept this content token")
	if apple.claims != 0 {
		t.Fatalf("a refused registration posted %d claims", apple.claims)
	}
	capture("locations-none.json", http.MethodGet, locations, readAs(owner))

	apple.failReadBack = true
	refused("uncertain claim", register(owner, library, token, false), http.StatusServiceUnavailable, "apps-books-registration-incomplete", "")
	capture("locations-incomplete.json", http.MethodGet, locations, readAs(owner))
	refused("second token", register(owner, library, other, false), http.StatusConflict, "invalid-state", "recorded registration")
	// Registration can derive the identifier with no expectedLibraryUid at all.
	capture("location-receipt.json", http.MethodPost, locations, send(owner, http.MethodPost, locations, fmt.Sprintf(`{"contentToken":%q,"displayName":"Fixture Library Display","confirmExclusiveLocation":true}`, token)))
	if apple.claims != 1 {
		t.Fatalf("registration posted %d claims, want one", apple.claims)
	}
	capture("locations-registered.json", http.MethodGet, locations, readAs(owner))
	capture("locations-registered.json", http.MethodGet, locations, readAs(auditor))
	refused("replacement of an active token", register(owner, library, other, false), http.StatusConflict, "invalid-state", "recorded registration")
	var read appsbooks.CatalogueRead
	response := send(auditor, http.MethodGet, appsCataloguePath, "")
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &struct {
		Status *string `json:"status"`
	}{&read.Status}) != nil || read.Status != "registered" {
		t.Fatalf("catalogue after registration = %d %s", response.Code, response.Body)
	}

	// Recorded states the console explains. The custody records are immutable to
	// the application, so the fixture ages one as the schema owner.
	state := func(want string) {
		t.Helper()
		var out appsbooks.LocationsRead
		if response := readAs(owner); response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &out) != nil || len(out.Locations) != 1 || out.Locations[0].State != want {
			t.Fatalf("location = %d %s, want %s", response.Code, response.Body, want)
		}
	}
	exec(`ALTER TABLE mdm_apps_books_custody_records DISABLE TRIGGER mdm_apps_books_custody_records_immutable`)
	exec(`UPDATE mdm_apps_books_custody_records SET expires_at=clock_timestamp()-interval '1 minute' WHERE kind='runtime-token'`)
	exec(`ALTER TABLE mdm_apps_books_custody_records ENABLE TRIGGER mdm_apps_books_custody_records_immutable`)
	state(appsbooks.LocationExpired)

	var locationID, actorID, oldVersion uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT unit_id,credential_version FROM mdm_apps_books_custody_heads`).Scan(&locationID, &oldVersion); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT user_id FROM sessions WHERE id=$1`, ownerSession).Scan(&actorID); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at)
SELECT $1,'apps-and-books-token',expires_at,'expired',clock_timestamp() FROM mdm_apps_books_custody_records WHERE id=$2`, uuid.New(), oldVersion)
	readAlarm := func(want bool) {
		t.Helper()
		response := send(owner, http.MethodGet, credentialAlarmsPath, "")
		var out credentialalarm.ActiveRead
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &out) != nil {
			t.Fatalf("alarm read = %d %s", response.Code, response.Body)
		}
		found := len(out.Alarms) == 1 && out.Alarms[0].Kind == credentialalarm.KindAppsBooksToken && out.Alarms[0].Window == credentialalarm.WindowExpired
		if (want && !found) || (!want && len(out.Alarms) != 0) {
			t.Fatalf("current alarms = %+v, want expired Apps and Books alarm: %t", out.Alarms, want)
		}
	}
	readAlarm(true)
	groupID, assignmentID, jobID := uuid.New(), uuid.New(), uuid.New()
	if err := pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
VALUES ($1,'Fixture deployment group',1,$2,now(),now())`, groupID, actorID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
VALUES ($1,1,'Fixture deployment group',decode(repeat('00',32),'hex'),$2,now())`, groupID, actorID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at)
VALUES ($1,$2,'321654','STDQ',$3,$4,clock_timestamp())`, assignmentID, locationID, groupID, actorID)
	exec(`INSERT INTO mdm_apps_books_jobs(id,unit_id,event_id,operation,state,accepted_at,completed_at)
VALUES ($1,$2,'fixture-association','ASSOCIATE','complete',clock_timestamp(),clock_timestamp())`, jobID, locationID)
	exec(`INSERT INTO mdm_apps_books_assignments(unit_id,adam_id,pricing_param,serial_number,assigned,confirmed_by_job_id,confirmed_at)
VALUES ($1,'321654','STDQ','FIXTURE-SERIAL',true,$2,clock_timestamp())`, locationID, jobID)

	const renewedMarker = "location-fixture-renewed"
	newInputExpiry := expiry.Add(180 * 24 * time.Hour)
	newProviderExpiry := newInputExpiry.Add(-time.Hour)
	newToken := base64.StdEncoding.EncodeToString([]byte(`{"token":"` + renewedMarker + `","expDate":"` + newInputExpiry.Format(time.RFC3339) + `"}`))
	apple.expiry, apple.tokens[newToken] = newProviderExpiry, true
	delete(apple.tokens, token) // The expired credential no longer works at the provider either.
	renew := func(as byte, edits ...func(*http.Request)) *httptest.ResponseRecorder {
		return send(as, http.MethodPost, locations+"/"+locationID.String()+"/renew", fmt.Sprintf(`{"contentToken":%q}`, newToken), edits...)
	}
	apple.library = "fixture-wrong-location"
	refused("renew with another location's token", renew(owner), http.StatusConflict, "invalid-state", "different Apps and Books location")
	apple.library = library
	claim := apple.claim
	apple.claim = &appsbooks.MdmInfo{ID: "another-service", Name: "Another service", Metadata: "fixture"}
	refused("renew without this server's existing claim", renew(owner), http.StatusConflict, "invalid-state", "existing claim")
	apple.claim = claim
	priorCalls := apple.calls
	refused("renew as admin", renew(admin), http.StatusForbidden, "forbidden", "")
	refused("renew without CSRF", renew(owner, func(req *http.Request) { req.Header.Del("X-CSRF-Token") }), http.StatusUnauthorized, "unauthorized", "")
	refused("renew across origins", renew(owner, func(req *http.Request) { req.Header.Set("Origin", "https://other.example.test") }), http.StatusBadRequest, "invalid-request", "")
	refused("renew with a bearer", renew(owner, func(req *http.Request) { req.Header.Set("Authorization", "Bearer inert-agent-fixture") }), http.StatusBadRequest, "invalid-request", "")
	exec(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, ownerSession)
	refused("renew with an aged proof", renew(owner), http.StatusForbidden, "step-up-required", "")
	if apple.calls != priorCalls {
		t.Fatal("failed authority reached the provider")
	}
	exec(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, ownerSession)
	apple.onConfigRead = func() {
		exec(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, ownerSession)
	}
	refused("proof aged during verification", renew(owner), http.StatusForbidden, "step-up-required", "")
	apple.onConfigRead = nil
	exec(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, ownerSession)
	state(appsbooks.LocationExpired)
	readAlarm(true)

	// Apple accepts the replacement but the immediate Get Assets read fails.
	// Keep the old observation until the already-running reconciler retries it.
	apple.failAssets = true
	response = renew(owner)
	var renewed appsbooks.LocationRegistration
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &renewed) != nil || renewed.UnitID != locationID.String() || renewed.LibraryUID != library || renewed.AssetRefresh != "pending" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("renewal receipt = %d %s", response.Code, response.Body)
	}
	if err := validateLayerResponse(t, document, locations+"/{unitId}/renew", "post", "200", response.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
	state(appsbooks.LocationRegistered)
	readAlarm(false)
	checkCatalogue := func(version, outcome string) {
		t.Helper()
		response := send(auditor, http.MethodGet, appsCataloguePath, "")
		var result appsbooks.CatalogueRead
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || len(result.Libraries) != 1 || result.Libraries[0].UnitID != locationID.String() {
			t.Fatalf("catalogue read = %d %s", response.Code, response.Body)
		}
		asset := result.Libraries[0].Asset
		if asset.Snapshot == nil || asset.Snapshot.Source.VersionID != version || asset.LatestAttempt == nil || asset.LatestAttempt.Outcome != outcome {
			t.Fatalf("catalogue asset = %+v, want %s/%s", asset, version, outcome)
		}
	}
	checkCatalogue("fixture-assets", "unavailable")
	apple.failAssets, apple.assetVersion = false, "fixture-assets-after-renewal"
	if err := setup.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	checkCatalogue(apple.assetVersion, "recorded")
	if apple.claims != 1 {
		t.Fatalf("renewal rewrote the Apple claim: %d claim writes", apple.claims)
	}
	var preserved bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT
 EXISTS (SELECT 1 FROM mdm_apps_books_group_assignments WHERE id=$1 AND unit_id=$2 AND group_id=$3 AND removed_at IS NULL)
 AND EXISTS (SELECT 1 FROM mdm_apps_books_jobs WHERE id=$4 AND unit_id=$2 AND state='complete')
 AND EXISTS (SELECT 1 FROM mdm_apps_books_assignments WHERE unit_id=$2 AND assigned AND confirmed_by_job_id=$4)
 AND EXISTS (SELECT 1 FROM mdm_apps_books_custody_records WHERE id=$5)
 AND EXISTS (SELECT 1 FROM mdm_apps_books_custody_heads h JOIN mdm_apps_books_custody_records r ON r.id=h.credential_version
  JOIN mdm_apps_books_custody_events e ON e.version_id=r.id AND e.unit_id=h.unit_id
  WHERE h.unit_id=$2 AND h.credential_version<>$5 AND r.expires_at=$6 AND e.kind='activated' AND e.actor_id=$7)`,
		assignmentID, locationID, groupID, jobID, oldVersion, newProviderExpiry, actorID).Scan(&preserved); err != nil || !preserved {
		t.Fatalf("renewal did not preserve assignment and ledger history and record the actor and provider expiry: %v", err)
	}

	exec(`UPDATE mdm_apps_books_custody_heads SET quarantined=true`)
	state(appsbooks.LocationQuarantined)
	// Quarantined custody is a conflict whose cause must not blame the token.
	refused("quarantined custody", register(owner, library, newToken, false), http.StatusConflict, "invalid-state", "withdrawn from use")
	refused("quarantined renewal", renew(owner), http.StatusConflict, "invalid-state", "withdrawn from use")

	// The token is in no reply, no log line and no row of any table.
	var needles []string
	for _, secret := range []string{token, other, rejected, newToken, marker, otherMarker, rejectedMarker, renewedMarker} {
		needles = append(needles, secret, hex.EncodeToString([]byte(secret)), base64.StdEncoding.EncodeToString([]byte(secret)))
	}
	if logs.Len() == 0 || !strings.Contains(logs.String(), locations) {
		t.Fatal("the request log was not captured")
	}
	tables, err := h.MigrationPool().Query(ctx, `SELECT format('%I.%I',schemaname,tablename) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema')`)
	if err != nil {
		t.Fatal(err)
	}
	names, err := pgx.CollectRows(tables, pgx.RowTo[string])
	if err != nil || len(names) == 0 {
		t.Fatalf("no tables to scan: %v", err)
	}
	for _, needle := range needles {
		if strings.Contains(replies.String(), needle) || strings.Contains(logs.String(), needle) {
			t.Fatal("a token reached a reply or a log line")
		}
		for _, name := range names {
			var found bool
			if err := h.MigrationPool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+name+` AS r WHERE strpos(r::text,$1)>0)`, needle).Scan(&found); err != nil { // #nosec G202 -- catalogue names, quoted by format.
				t.Fatal(err)
			}
			if found {
				t.Fatalf("a token reached %s", name)
			}
		}
	}
	var rows int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_apps_books_custody_events)+(SELECT count(*) FROM mdm_apps_books_registration_dispatches)`).Scan(&rows); err != nil || rows < 3 {
		t.Fatalf("the scan had no registration evidence to read: %d rows, %v", rows, err)
	}

	t.Run("display_name_bounds", func(t *testing.T) {
		// The boundary fixture takes six JSON bytes per character in writeRead.
		// The oversized fixture has the same rune count but one more UTF-8 byte.
		label := strings.Repeat("<", 1024)
		over := label[:len(label)-1] + "é"
		post := func(value, name string) *httptest.ResponseRecorder {
			t.Helper()
			input := map[string]any{"contentToken": value, "confirmExclusiveLocation": true}
			if name != "" {
				input["displayName"] = name
			}
			body, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			return send(owner, http.MethodPost, locations, string(body))
		}
		stateRows := func() int64 {
			t.Helper()
			var count int64
			if err := h.MigrationPool().QueryRow(ctx, `SELECT
				(SELECT count(*) FROM mdm_apps_books_registration_intents)+
				(SELECT count(*) FROM mdm_apps_books_registration_dispatches)+
				(SELECT count(*) FROM mdm_apps_books_units)+
				(SELECT count(*) FROM mdm_apps_books_custody_heads)+
				(SELECT count(*) FROM mdm_apps_books_custody_records)+
				(SELECT count(*) FROM mdm_apps_books_custody_events)+
				(SELECT count(*) FROM mdm_apps_books_catalogue_asset_observations)`).Scan(&count); err != nil {
				t.Fatal(err)
			}
			return count
		}
		for _, source := range []string{"custom", "apple-default"} {
			apple.library, apple.claim = "fixture-bound-"+source, nil
			value := tokenOf(apple.library)
			apple.tokens[value] = true
			apple.name = label
			name, accepted := over, label
			if source == "apple-default" {
				apple.name, name, accepted = over, " \n ", ""
				response := preview(owner, value)
				var got appsbooks.LocationPreview
				if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &got) != nil || got.LocationName != over {
					t.Errorf("preview did not return the original Apple name: HTTP %d", response.Code)
				}
			}
			before, claims := stateRows(), apple.claims
			response := post(value, name)
			var failure struct {
				Error string `json:"error"`
			}
			if response.Code != http.StatusBadRequest || json.Unmarshal(response.Body.Bytes(), &failure) != nil || failure.Error != "invalid-request" {
				t.Errorf("oversized %s label: HTTP %d, want 400 invalid-request", source, response.Code)
			}
			if stateRows() != before || apple.claims != claims {
				t.Errorf("oversized %s label changed registration, custody, catalogue or Apple claim state", source)
				continue
			}
			apple.name = label
			if source == "custom" {
				// An Owner can override a long Apple default with a valid name.
				apple.name = over
			}
			if response := post(value, accepted); response.Code != http.StatusOK {
				t.Errorf("in-bound %s label: HTTP %d, want 200", source, response.Code)
			}
		}
		if t.Failed() {
			return
		}

		// The two boundary labels above went through registration. Fill the
		// remainder of the page without repeating the provider and custody work.
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_apps_books_units SET mdm_info=jsonb_set(mdm_info,'{displayName}',to_jsonb($1::text)) WHERE library_uid=$2`, label, library); err != nil {
			t.Fatal(err)
		}
		if _, err := h.MigrationPool().Exec(ctx, `WITH units AS (
			INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info)
			SELECT gen_random_uuid(),lpad(n::text,$2,'f'),jsonb_build_object('displayName',$1::text)
			FROM generate_series(1,$3::int) n RETURNING id
		) INSERT INTO mdm_apps_books_custody_heads(unit_id,quarantined) SELECT id,true FROM units`, label, appsbooks.LibraryUIDMaxLength, limits.PageItems-3); err != nil {
			t.Fatal(err)
		}
		calls := apple.calls
		response := readAs(owner)
		var out appsbooks.LocationsRead
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &out) != nil || uint64(len(out.Locations)) != limits.PageItems {
			t.Fatalf("full location list: HTTP %d, got %d items, want %d", response.Code, len(out.Locations), limits.PageItems)
		}
		for _, row := range out.Locations {
			if row.DisplayName != label {
				t.Fatal("the full list did not preserve a boundary label")
			}
		}
		if apple.calls != calls || uint64(len(response.Body.Bytes())) > limits.ResponseBytes {
			t.Fatal("the full list called Apple or exceeded its response budget")
		}
	})
}

// assertLocationCapture compares a reply with its committed capture, after
// checking the values that differ per run.
func assertLocationCapture(t *testing.T, name string, wire []byte) {
	t.Helper()
	expectedWire, err := os.ReadFile(filepath.Join("testdata", "apps-catalogue", name)) // #nosec G304 -- names are closed capture cases in this test.
	if err != nil {
		t.Fatal(err)
	}
	var actual, expected map[string]any
	if json.Unmarshal(wire, &actual) != nil || json.Unmarshal(expectedWire, &expected) != nil {
		t.Fatalf("invalid %s", name)
	}
	var normalise func(got, want map[string]any)
	normalise = func(got, want map[string]any) {
		for _, key := range []string{"asOf", "expiresAt"} {
			if value, ok := got[key].(string); ok {
				if _, err := time.Parse(time.RFC3339Nano, value); err != nil || want[key] == nil {
					t.Fatalf("%s %s = %q", name, key, value)
				}
				got[key] = want[key]
			}
		}
		if value, ok := got["unitId"].(string); ok {
			if _, err := uuid.Parse(value); err != nil {
				t.Fatal(err)
			}
			got["unitId"] = want["unitId"]
		}
		items, _ := got["locations"].([]any)
		wantItems, _ := want["locations"].([]any)
		for i := range min(len(items), len(wantItems)) {
			normalise(items[i].(map[string]any), wantItems[i].(map[string]any))
		}
	}
	normalise(actual, expected)
	if !reflect.DeepEqual(actual, expected) {
		t.Fatalf("%s changed: %s", name, wire)
	}
}
