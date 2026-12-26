package fleetbrewfilesuite

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/accessread"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalytics"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalyticsexport"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/export"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/lifecycledeadline"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenance"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenancewindow"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/packagerollup"
	"github.com/m7kni/brewmdm-control-plane/internal/policyassignmentstate"
	"github.com/m7kni/brewmdm-control-plane/internal/policyread"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/sbom"
	"github.com/m7kni/brewmdm-control-plane/internal/sbom/validation"
	"github.com/m7kni/brewmdm-control-plane/internal/store/externaldevicemetadatadb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestOIDCOwnerAgentCredentialIssuance(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAPITokenHarness(t)
	pool := h.ApplicationPool()
	ownerID := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, ownerID); err != nil {
		t.Fatal(err)
	}
	identityID := testdb.EnsureIdentity(ctx, t, pool, ownerID)
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	oidc, err := auth.MintOIDCGeneralSessionV1(ctx, tx, ownerID, identityID, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	service, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://console.example.test"
	router := chi.NewRouter()
	if err := httpapi.MountAPITokenRoutes(router, httpapi.APITokenRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: origin}); err != nil {
		t.Fatal(err)
	}
	mint := func(name string, scope apitoken.Scope, want int) {
		t.Helper()
		body, err := json.Marshal(map[string]any{"name": name, "scopes": []apitoken.Scope{scope}, "expiresAt": time.Now().UTC().Add(time.Hour).Format(time.RFC3339)})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, origin+"/api/v1/access/api-tokens", strings.NewReader(string(body)))
		csrf := base64.RawURLEncoding.EncodeToString(oidc.Credentials.CSRFToken)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("X-CSRF-Token", csrf)
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(oidc.Credentials.SessionToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		// #nosec G124 -- the browser reads the double-submit CSRF cookie. Secure and SameSite remain set.
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, SameSite: http.SameSiteStrictMode})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != want {
			t.Errorf("%s: mint status %d, want %d", name, response.Code, want)
			return
		}
		var issued apitoken.Minted
		if want == http.StatusCreated {
			if err := json.NewDecoder(response.Body).Decode(&issued); err != nil || issued.Secret == "" || issued.Token.Name != name {
				t.Fatal("mint response missing credential")
			}
			if scope != apitoken.AgentOperations {
				return
			}
			if _, err := service.AdmitAgent(ctx, issued.Secret, "GET /api/v1/access/api-tokens"); err != nil {
				t.Fatalf("issued credential could not be admitted: %v", err)
			}
		}
	}
	mint("fresh-oidc", apitoken.AgentOperations, http.StatusCreated)
	mint("oidc-scoped", apitoken.FleetConfigExport, http.StatusCreated)
	agent := oidc.Session
	agent.AgentGrant = &auth.AgentGrant{TokenID: uuid.New()}
	if _, err := service.Mint(ctx, agent, apitoken.MintInput{Name: "delegated-mint", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().UTC().Add(time.Hour)}); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("delegated mint: got %v, want forbidden", err)
	}
	secondOwner := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	if _, err := service.Mint(ctx, secondOwner, apitoken.MintInput{Name: "second-scoped", Scopes: []apitoken.Scope{apitoken.FleetConfigExport}, ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatalf("second Owner scoped mint: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, oidc.Session.ID); err != nil {
		t.Fatal(err)
	}
	mint("stale-oidc", apitoken.AgentOperations, http.StatusForbidden)
	if _, err := pool.Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, oidc.Session.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, identityID); err != nil {
		t.Fatal(err)
	}
	mint("disabled-oidc", apitoken.AgentOperations, http.StatusUnauthorized)
}

func TestAgentGrantReadRenameAuditAndRevocation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startAPITokenHarness(t)
	pool := h.ApplicationPool()
	owner := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	operator := seedAPITokenBrowserSession(ctx, t, h, authz.Operator)
	tokens, err := apitoken.NewServiceWithRateLimit(pool, apitoken.RateLimit{Requests: 200, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	input := apitoken.MintInput{Name: "fixture agent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)}
	// Issue #89 (07-credential-lifecycle.md): Owners and Admins may issue
	// agent credentials; Operators and other roles remain refused.
	if _, err := tokens.Mint(ctx, operator, input); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("operator mint: %v", err)
	}
	staleOwner := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	if _, err := pool.Exec(ctx, "UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1", staleOwner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tokens.Mint(ctx, staleOwner, input); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("stale Owner mint: got %v, want forbidden", err)
	}
	scoped, err := tokens.Mint(ctx, owner, apitoken.MintInput{Name: "export", Scopes: []apitoken.Scope{apitoken.FleetConfigExport}, ExpiresAt: input.ExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://console.example.test"
	sessions := auth.NewStore(pool)
	declarations := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), false)
	reportSessions, err := httpapi.NewReportBrowserSessions(sessions, pool)
	if err != nil {
		t.Fatal(err)
	}
	generator, err := report.NewPostgreSQLGenerator(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	catalogueService, err := catalogue.NewPostgresBrowserService(pool, catalogue.BrowserServiceLimits{PageItems: 50})
	if err != nil {
		t.Fatal(err)
	}
	availability, err := catalogue.NewAvailabilityService(pool)
	if err != nil {
		t.Fatal(err)
	}
	auditReader, err := auditexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	quotaStatus, err := quota.NewPostgresAdmissionQuotaStatusReader(pool)
	if err != nil {
		t.Fatal(err)
	}
	quotaHTTP, err := quota.NewHTTPHandler(quota.HTTPConfig{Sessions: sessions, OwnerAuthorizer: quota.NewPostgresOwnerAuthorizer(pool), Status: quotaStatus, ExpectedOrigin: origin})
	if err != nil {
		t.Fatal(err)
	}
	maintenanceHTTP, err := maintenance.NewHTTPHandler(maintenance.HTTPConfig{Sessions: sessions, Health: maintenance.NewHealthService(pool), ExpectedOrigin: origin})
	if err != nil {
		t.Fatal(err)
	}
	runtimePolicy := retention.NewRuntimePolicyService(pool, nil)
	if err := runtimePolicy.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	keys, err := sbom.NewProductionAttestationWrappingKeyProvider(uuid.NewString(), sbom.AttestationWrappingKeyNamespace+"fixture", key)
	if err != nil {
		t.Fatal(err)
	}
	sbomService, err := sbom.NewService(pool, keys, agentFixtureSBOMValidator{})
	if err != nil {
		t.Fatal(err)
	}
	if err := sbomService.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	analyticsExport, err := commandanalyticsexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	exports, err := export.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	enrollmentKey := make([]byte, 32)
	if _, err := rand.Read(enrollmentKey); err != nil {
		t.Fatal(err)
	}
	preauth, err := endpoint.NewPreauthorizedEnrollmentService(pool, audit.NewPostgresAppender(), 1, enrollmentKey)
	if err != nil {
		t.Fatal(err)
	}
	inactive, err := enrolmentlife.NewInactiveRetirement(enrolmentlife.InactiveConfig{Pool: pool, Bounds: enrolmentlife.InactiveBounds{MinimumDays: 1, MaximumDays: 365}, PageItems: 50, Audit: audit.NewPostgresAppender(), Retirer: agentFixtureNeverRetire{t}})
	if err != nil {
		t.Fatal(err)
	}
	versionLockVisibility := versionlock.NewVisibilityService(pool, 50)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "agent-test", Ready: fleetHTTPReady{}, BrowserOrigin: origin, BrowserSessions: sessions,
		Exports:                 &export.HTTPConfig{Sessions: reportSessions, Service: exports, ExpectedOrigin: origin},
		PreauthorizedEnrollment: &httpapi.PreauthorizedEnrollmentRoutesConfig{Sessions: sessions, Service: preauth, ExpectedOrigin: origin},
		EnrollmentClaimQueue:    &httpapi.EnrollmentClaimQueueRoutesConfig{Sessions: sessions, Reads: httpapi.NewEnrollmentClaimQueueService(pool, 50), ExpectedOrigin: origin, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20},
		MDMInactiveRetirement:   &httpapi.MDMInactiveRetirementRoutesConfig{Sessions: sessions, Service: inactive, ExpectedOrigin: origin},
		ExternalDeviceMetadata:  &httpapi.ExternalDeviceMetadataRoutesConfig{Sessions: sessions, Service: externaldevicemetadatadb.NewReadService(pool), ExpectedOrigin: origin, ResponseBytes: 1 << 20},
		CommandAnalyticsReads:   &httpapi.CommandAnalyticsReadRoutesConfig{Sessions: reportSessions, Reads: commandanalytics.NewStore(pool), FleetLimit: 50},
		CommandAnalyticsExport:  &httpapi.CommandAnalyticsExportRoutesConfig{Sessions: reportSessions, Service: analyticsExport, ExpectedOrigin: origin},
		SBOM:                    &httpapi.SBOMRoutesConfig{Sessions: reportSessions, Service: sbomService, ExpectedOrigin: origin},
		Retention:               &retention.RuntimePolicyHTTPConfig{Sessions: agentFixtureRetentionSessions{sessions}, Policy: runtimePolicy, ExpectedOrigin: origin},
		Reports:                 &report.HTTPConfig{Sessions: reportSessions, Generator: generator, GeneratedAt: func(*http.Request) (time.Time, error) { return time.Now().UTC(), nil }, ExpectedOrigin: origin, Limits: report.Limits{MaximumWindowSeconds: 86400, DefaultWindowSeconds: 3600, MaximumRowsPerReport: 100, MaximumExportBytes: 1048576, ScheduleCadenceMinimumSeconds: 60, DefaultScheduleCadenceSeconds: 3600, MaximumRecipientsPerSchedule: 5}},
		VersionLocks:            &httpapi.VersionLockRoutesConfig{Sessions: sessions, Reads: versionLockVisibility, CompareManifests: versionLockVisibility.CompareManifests, ExpectedOrigin: origin, ResponseBytes: 1 << 20},
		Catalogue:               &httpapi.CatalogueBrowserRoutesConfig{Sessions: sessions, Service: catalogueService, Availability: availability, ExpectedOrigin: origin, JustificationUTF8Bytes: 1024, RejectionReasonUTF8Bytes: 1024, CursorUTF8Bytes: 4096, AvailabilityPageItems: 50},
		AuditExport:             &httpapi.AuditExportRoutesConfig{Sessions: reportSessions, Service: auditReader, ExpectedOrigin: origin},
		WaveFiveReads:           &httpapi.WaveFiveReadRoutesConfig{Sessions: sessions, ExpectedOrigin: origin, Policy: policyread.NewService(pool, 50, 1<<20), Access: accessread.NewService(pool, 50), CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20},
		PackageRollups:          &httpapi.PackageRollupRoutesConfig{Sessions: sessions, ExpectedOrigin: origin, Reads: packagerollup.NewService(pool, 50), QueryUTF8Bytes: 4096, ResponseBytes: 1 << 20},
		LicenseRollups:          &httpapi.LicenseRollupRoutesConfig{Sessions: sessions, ExpectedOrigin: origin, Reads: packagerollup.NewService(pool, 50), ResponseBytes: 1 << 20},
		LifecycleDeadlines:      &httpapi.LifecycleDeadlineRoutesConfig{Sessions: sessions, ExpectedOrigin: origin, Reads: lifecycledeadline.NewService(pool, 50), ResponseBytes: 1 << 20},
		Quota:                   quotaHTTP, Maintenance: maintenanceHTTP,
		PolicyAssignmentState: &httpapi.PolicyAssignmentStateRoutesConfig{Sessions: sessions, Reader: policyassignmentstate.NewService(pool), ExpectedOrigin: origin, ResponseBytes: 1 << 20},
		OwnerEndpointUpdate:   &httpapi.OwnerEndpointUpdateRoutesConfig{Sessions: sessions, Service: update.NewService(pool, audit.NewPostgresAppender(), nil, nil), ExpectedOrigin: origin, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20},
		Onboarding:            &httpapi.OnboardingRoutesConfig{Sessions: sessions, ExpectedOrigin: origin, Service: onboarding.NewService(pool, audit.NewPostgresAppender())},
		Brewfiles:             &httpapi.BrewfileRoutesConfig{Sessions: sessions, Service: brewfile.NewService(pool, nil, audit.NewPostgresAppender()), ExpectedOrigin: origin},
		MaintenanceWindows:    &httpapi.MaintenanceWindowRoutesConfig{Sessions: sessions, Service: maintenancewindow.NewService(pool), ExpectedOrigin: origin},
		MDMDestructive:        &httpapi.MDMDestructiveRoutesConfig{Sessions: sessions, Service: destructive.NewService(pool, audit.NewPostgresAppender(), nil), ExpectedOrigin: origin},
		APITokens:             &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: origin},
		OwnerDashboard:        &httpapi.OwnerDashboardRoutesConfig{Sessions: sessions, Reads: ownerread.NewService(pool, 50, 1<<20), ExpectedOrigin: origin, ResponseBytes: 1 << 20},
		MDMDeclarations:       &httpapi.MDMDeclarationRoutesConfig{Sessions: sessions, Authority: declarations, Service: declarations, ExpectedOrigin: origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	specResponse := httptest.NewRecorder()
	router.ServeHTTP(specResponse, httptest.NewRequest("GET", "/api/v1/openapi.json", nil))
	var spec struct {
		Paths map[string]map[string]struct {
			Security   []map[string][]string
			Parameters []struct {
				Name     string
				Required bool
			}
		}
	}
	if err := json.NewDecoder(specResponse.Body).Decode(&spec); err != nil {
		t.Fatal(err)
	}
	dashboard := spec.Paths["/api/v1/dashboard"]["get"]
	hasBearer := false
	for _, mode := range dashboard.Security {
		if _, ok := mode["APITokenBearer"]; ok {
			hasBearer = true
		}
	}
	if !hasBearer {
		t.Fatal("dashboard OpenAPI omits agent bearer")
	}
	for _, p := range dashboard.Parameters {
		if p.Name == "X-CSRF-Token" && p.Required {
			t.Fatal("dashboard OpenAPI requires browser CSRF for agent")
		}
	}
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	if _, err := pool.Exec(ctx, "UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1", owner.ID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	console := func(method, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		var payload io.Reader
		if body != "" {
			payload = strings.NewReader(body)
		}
		r := httptest.NewRequest(method, path, payload)
		addBrowserSessionCredentials(r, credentials.SessionToken, credentials.CSRFToken)
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("console %s: HTTP %d, cache control %q", method, w.Code, w.Header().Get("Cache-Control"))
		}
		return w
	}
	var grant apitoken.Minted
	mintBody, err := json.Marshal(map[string]any{"name": input.Name, "scopes": input.Scopes, "expiresAt": input.ExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	const managementPath = "/api/v1/access/api-tokens"
	if err := json.NewDecoder(console("POST", managementPath, string(mintBody), 201).Body).Decode(&grant); err != nil || grant.Secret == "" || grant.Token.ID == "" {
		t.Fatal("missing one-time credential")
	}
	t.Run("immutable manifest comparison is a browser read only", func(t *testing.T) {
		proveVersionLockComparison(ctx, t, pool, router, origin, owner, credentials, grant)
	})
	id := uuid.New()
	_, err = h.MigrationPool().Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'activation','com.apple.activation.simple',$2)`, id, "fixture."+id.String())
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body, secret string, mix bool, want int, keys ...string) *httptest.ResponseRecorder {
		t.Helper()
		var payload io.Reader
		if body != "" {
			payload = strings.NewReader(body)
		}
		r := httptest.NewRequest(method, path, payload)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if len(keys) == 1 {
			r.Header.Set("Idempotency-Key", keys[0])
		}
		r.Header.Set("Authorization", "Bearer "+secret)
		if mix {
			r.Header.Set("Cookie", "__Host-brewmdm-session=fixture")
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, w.Code, want)
		}
		return w
	}
	var listing struct{ Items []apitoken.Token }
	if err := json.NewDecoder(call("GET", managementPath, "", grant.Secret, false, 200).Body).Decode(&listing); err != nil {
		t.Fatal(err)
	}
	// A credential can revoke any token its Owner can, so it lists them all.
	listed := map[string]bool{}
	for _, item := range listing.Items {
		listed[item.ID] = true
	}
	if !listed[grant.Token.ID] || !listed[scoped.Token.ID] {
		t.Error("agent token listing must contain every token its Owner sees")
	}
	read := "/api/v1/dashboard"
	write := "/api/v1/mdm/declarations/" + id.String() + "/display-name"
	call("GET", read, "", scoped.Secret, false, 403)
	call("GET", read, "", grant.Secret, true, 400)
	call("GET", read, "", grant.Secret, false, 200)
	call("GET", "/api/v1/brewfiles", "", grant.Secret, false, 200)
	call("GET", "/api/v1/maintenance-windows", "", grant.Secret, false, 200)
	for _, path := range []string{"/api/v1/onboarding", "/api/v1/admission/quotas", "/api/v1/maintenance/health", "/api/v1/endpoint-update/releases", "/api/v1/policy-assignment-state?endpointId=" + id.String(), "/api/v1/audit-events/exports", "/api/v1/audit-events/timeline", "/api/v1/audit-events/export-event-types", "/api/v1/version-locks", "/api/v1/version-locks/assignments", "/api/v1/version-locks/drift", "/api/v1/version-locks/group-locks", "/api/v1/catalogue", "/api/v1/catalogue/requests", "/api/v1/access/users", "/api/v1/policy/revisions", "/api/v1/reports", "/api/v1/inventory/homebrew/licence-rollups", "/api/v1/inventory/homebrew/lifecycle-deadlines", "/api/v1/inventory/homebrew/package-rollups?kind=formula"} {
		call("GET", path, "", grant.Secret, false, 200)
	}
	call("GET", "/api/v1/audit-events/exports/"+uuid.NewString(), "", grant.Secret, false, 404)
	for _, path := range []string{"/api/v1/external-device-metadata/providers", "/api/v1/command-analytics/fleet", "/api/v1/retention/policy", "/api/v1/retention/preview", "/api/v1/sbom-verifier-metadata"} {
		call("GET", path, "", grant.Secret, false, 200)
	}
	call("GET", "/api/v1/command-analytics/devices/"+id.String(), "", grant.Secret, false, 404)
	sbomResponse := call("POST", "/api/v1/sbom-artifacts", `{"scope":{"type":"fleet"},"format":"cyclonedx-1.7-json"}`, grant.Secret, false, 201)
	artifactID := sbomResponse.Header().Get("X-BrewMDM-SBOM-Artifact-ID")
	downloaded := call("GET", "/api/v1/sbom-artifacts/"+artifactID, "", grant.Secret, false, 200)
	if downloaded.Body.String() != sbomResponse.Body.String() {
		t.Fatal("downloaded SBOM differs from the created artifact")
	}
	exported := call("POST", "/api/v1/audit-events/export", `{"scope":{},"format":"json"}`, grant.Secret, false, 201)
	auditID := exported.Header().Get("X-BrewMDM-Audit-Artifact-ID")
	call("GET", "/api/v1/audit-events/exports/"+auditID, "", grant.Secret, false, 200)
	commandExport := call("POST", "/api/v1/command-analytics/exports", `{"scope":{"deviceIds":["`+id.String()+`"]},"format":"json"}`, grant.Secret, false, 201)
	windowResponse := call("POST", "/api/v1/maintenance-windows", `{"name":"Fixture window","kind":"weekly","timeBasis":"device-local","weekdays":32,"startMinute":1020,"endMinute":1380,"scope":{"fleetWide":true,"groupIds":[]}}`, grant.Secret, false, 201)
	var created struct{ Window maintenancewindow.Record }
	if err := json.NewDecoder(windowResponse.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"enabled":false}`, `{"enabled":true}`} {
		call("PUT", "/api/v1/maintenance-windows/"+created.Window.ID, body, grant.Secret, false, 200)
	}
	for resource, count := range map[string]int{artifactID: 2, auditID: 1, commandExport.Header().Get("X-BrewMDM-Command-Analytics-Artifact-ID"): 1, created.Window.ID: 3} {
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_agent_resource_effects r JOIN api_token_audit_events e ON r.use_event_id=e.id WHERE r.resource_id=$1 AND e.actor_token_id=$2 AND e.actor_user_id=$3`, resource, grant.Token.ID, owner.UserID).Scan(&n); err != nil || n != count {
			t.Fatalf("resource receipt count=%d, want %d, error=%v", n, count, err)
		}
	}
	for _, path := range []string{"/api/v1/device-enrollment/claims", "/api/v1/device-enrollment/preauthorizations", "/api/v1/mdm/inactive-retirement/settings", "/api/v1/mdm/inactive-retirement/candidates"} {
		call("GET", path, "", grant.Secret, false, 200)
	}
	providerID := uuid.New()
	ref := "secret://external-device-metadata/" + providerID.String()
	if err := externaldevicemetadatadb.New(pool).EnsureProviderConfiguration(ctx, externaldevicemetadata.ProviderConfiguration{ID: providerID, ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph, TenantID: uuid.New(), ClientID: uuid.New(), SecretReference: ref, SecretVersion: 1, Enabled: true, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	providerRoot := "/api/v1/external-device-metadata/providers"
	for _, path := range []string{providerRoot, providerRoot + "/" + providerID.String() + "/devices", providerRoot + "/" + providerID.String() + "/uncorrelated/endpoints"} {
		if strings.Contains(call("GET", path, "", grant.Secret, false, 200).Body.String(), ref) {
			t.Fatal("inventory disclosed provider secret reference")
		}
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1,'fixture','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, id, owner.UserID); err != nil {
		t.Fatal(err)
	}
	metadataPath := "/api/v1/devices/" + id.String() + "/external-device-metadata?providerConfigurationId=" + providerID.String()
	call("GET", metadataPath, "", grant.Secret, false, 200)
	t.Run("device metadata survives provider failure but not a newer unmatched snapshot", func(t *testing.T) {
		var fixtureTime time.Time
		if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&fixtureTime); err != nil {
			t.Fatalf("read database clock: %v", err)
		}
		retrievedAt := fixtureTime.Add(-3 * time.Minute)
		checkInAt := retrievedAt.Add(-15 * time.Minute)
		snapshotID, syncRunID, recordID := uuid.New(), uuid.New(), uuid.New()
		sourceDigest := sha256.Sum256([]byte("intune snapshot fixture"))
		const externalDeviceID = "managed-fixture"
		complianceState := "noncompliant"
		store := externaldevicemetadatadb.New(pool)
		if err := store.PublishSnapshot(ctx, externaldevicemetadata.Snapshot{
			ProviderConfigurationID: providerID, ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
			ID: snapshotID, SyncRunID: syncRunID, RetrievedAt: retrievedAt, SourceDigest: sourceDigest[:],
			Records: []externaldevicemetadata.ExternalDeviceRecord{{
				ID: recordID, ProviderConfigurationID: providerID, ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
				ExternalDeviceID: externalDeviceID, SnapshotID: snapshotID, SyncRunID: syncRunID, RetrievedAt: retrievedAt,
				ComplianceState: &complianceState, LastCheckInAt: &checkInAt, GroupMembershipState: externaldevicemetadata.GroupMembershipNotCollected,
			}},
			Correlations: []externaldevicemetadata.CorrelationResult{{
				ID: uuid.New(), ProviderConfigurationID: providerID, SnapshotID: snapshotID, ExternalRecordID: recordID,
				ExternalDeviceID: externalDeviceID, EndpointID: id, Status: externaldevicemetadata.CorrelationVerified,
				Confidence: externaldevicemetadata.ConfidenceVerified, EvaluatedAt: retrievedAt,
			}},
		}); err != nil {
			t.Fatalf("publish fixture snapshot: %v", err)
		}
		var publishedAt time.Time
		if err := pool.QueryRow(ctx, `SELECT published_at FROM external_device_metadata_snapshots WHERE id = $1`, snapshotID).Scan(&publishedAt); err != nil {
			t.Fatalf("read committed publication time: %v", err)
		}
		if publishedAt.Equal(retrievedAt) || publishedAt.Equal(checkInAt) {
			t.Fatal("fixture must distinguish publication from retrieval and check-in")
		}
		const failure = "external-device-metadata-sync-failed"
		if err := store.RecordSyncFailure(ctx, providerID, uuid.New(), retrievedAt.Add(time.Minute), retrievedAt.Add(2*time.Minute), failure); err != nil {
			t.Fatalf("record fixture failure: %v", err)
		}
		var response struct {
			External *struct {
				ObservedAt  time.Time `json:"observedAt"`
				PublishedAt time.Time `json:"publishedAt"`
				Record      struct {
					ComplianceState string    `json:"complianceState"`
					LastCheckInAt   time.Time `json:"lastCheckInAt"`
				} `json:"record"`
			} `json:"external"`
			Provider struct {
				State        string `json:"state"`
				FailureClass string `json:"failureClass"`
			} `json:"provider"`
		}
		if err := json.NewDecoder(console("GET", metadataPath, "", 200).Body).Decode(&response); err != nil {
			t.Fatal(err)
		}
		if response.External == nil {
			t.Fatal("missing correlated external facts")
		}
		if !response.External.PublishedAt.Equal(publishedAt) || !response.External.ObservedAt.Equal(retrievedAt) || !response.External.Record.LastCheckInAt.Equal(checkInAt) {
			t.Fatalf("external times = publication %s, retrieval %s, check-in %s; want %s, %s, %s",
				response.External.PublishedAt, response.External.ObservedAt, response.External.Record.LastCheckInAt, publishedAt, retrievedAt, checkInAt)
		}
		if response.External.Record.ComplianceState != complianceState || response.Provider.State != string(externaldevicemetadata.ProviderFailed) || response.Provider.FailureClass != failure {
			t.Fatal("expected the retained compliance state alongside the latest provider failure")
		}

		nextDigest := sha256.Sum256([]byte("intune fixture without matched device"))
		if err := store.PublishSnapshot(ctx, externaldevicemetadata.Snapshot{
			ProviderConfigurationID: providerID, ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph,
			ID: uuid.New(), SyncRunID: uuid.New(), RetrievedAt: fixtureTime, SourceDigest: nextDigest[:],
			Records: []externaldevicemetadata.ExternalDeviceRecord{}, Correlations: []externaldevicemetadata.CorrelationResult{},
		}); err != nil {
			t.Fatalf("publish fixture without matched device: %v", err)
		}
		var unmatched externaldevicemetadata.DeviceMetadataView
		if err := json.NewDecoder(console("GET", metadataPath, "", 200).Body).Decode(&unmatched); err != nil {
			t.Fatal(err)
		}
		if unmatched.External != nil || unmatched.Correlation != nil || unmatched.Provider.State != externaldevicemetadata.ProviderCurrent {
			t.Fatal("a successful import without a match must not fall back to earlier device metadata")
		}
	})
	call("GET", "/api/v1/command-analytics/devices/"+id.String(), "", grant.Secret, false, 200)
	exportKey := uuid.NewString()
	var job export.Job
	for i := 0; i < 2; i++ {
		var result export.Job
		if err := json.NewDecoder(call("POST", "/api/v1/exports", `{"model":"policy-revisions"}`, grant.Secret, false, 201, exportKey).Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		if result.ID == "" || (i == 1 && result.ID != job.ID) {
			t.Fatal("export replay did not return original job")
		}
		job = result
	}
	for _, suffix := range []string{"", "/" + job.ID + "/json", "/" + job.ID + "/csv"} {
		call("GET", "/api/v1/exports"+suffix, "", grant.Secret, false, 200)
	}
	seedAgentCataloguePolicy(ctx, t, h, owner.UserID)
	for _, transition := range []struct {
		decision, body string
		status         int
	}{{"withdraw", "{}", 204}, {"reject", `{"rejectionReason":"Fixture"}`, 200}, {"approve", "{}", 200}} {
		var req struct{ RequestID string }
		if err := json.NewDecoder(call("POST", "/api/v1/catalogue/requests", `{"kind":"formula","identity":"homebrew/core/jq","justification":"fixture"}`, grant.Secret, false, 201, uuid.NewString()).Body).Decode(&req); err != nil || req.RequestID == "" {
			t.Fatal("missing catalogue request ID")
		}
		call("POST", "/api/v1/catalogue/requests/"+req.RequestID+"/"+transition.decision, transition.body, grant.Secret, false, transition.status, uuid.NewString())
	}
	var active, proposed int
	if err := pool.QueryRow(ctx, `SELECT current_baseline_revision, (SELECT count(*) FROM catalogue_request_policy_proposals) FROM policy_state WHERE singleton`).Scan(&active, &proposed); err != nil || active != 1 || proposed != 1 {
		t.Fatalf("catalogue approval: active=%d proposals=%d err=%v", active, proposed, err)
	}
	draftCreate := `{"name":"Inventory draft","source":"brew \"jq\"","authoritative":false}`
	var draft brewfile.Set
	if err := json.NewDecoder(call("POST", "/api/v1/brewfiles", draftCreate, grant.Secret, false, 201).Body).Decode(&draft); err != nil {
		t.Fatal(err)
	}
	draftEdit := `{"name":"Updated draft","source":"brew \"jq\"","authoritative":false,"expectedConfigurationRevision":1}`
	call("PUT", "/api/v1/brewfiles/"+draft.ID, draftEdit, grant.Secret, false, 200)
	var events int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM brewfiles b JOIN api_agent_brewfile_creations c ON c.brewfile_id=b.id JOIN api_token_audit_events creation ON creation.id=c.use_event_id JOIN audit_events a ON a.subject_id=b.id AND a.event_type='brewfile.source-revised' JOIN api_agent_domain_events d ON d.event_id=a.id JOIN api_token_audit_events edit ON edit.id=d.use_event_id WHERE b.id=$1 AND b.compiled_policy_revision IS NULL AND creation.actor_token_id=$2 AND edit.actor_token_id=$2 AND edit.actor_user_id=$3 AND a.data->>'agentCredentialId'=$4`, draft.ID, grant.Token.ID, owner.UserID, grant.Token.ID).Scan(&events); err != nil || events != 1 {
		t.Fatalf("draft creation and edit audit link count=%d, err=%v", events, err)
	}
	// A credential may send these commands, but never with browser framing.
	for _, pair := range []struct{ command, confirmation string }{{"EraseDevice", "ERASE"}, {"DeviceLock", "LOCK"}, {"ClearPasscode", "CLEAR PASSCODE"}} {
		body, _ := json.Marshal(map[string]string{"command": pair.command, "confirmation": pair.confirmation + " " + id.String()})
		r := httptest.NewRequest("POST", "/api/v1/mdm/enrolments/"+id.String()+"/destructive-commands", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+grant.Secret)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", uuid.NewString())
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s with bearer and browser framing: status %d, want 400", pair.command, w.Code)
		}
	}
	var destructiveUses, commands int
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM api_token_audit_events WHERE operation='use' AND actor_token_id=$1 AND request_operation='POST /api/v1/mdm/enrolments/{enrolmentId}/destructive-commands'),
		(SELECT count(*) FROM mdm_commands)`, grant.Token.ID).Scan(&destructiveUses, &commands); err != nil || destructiveUses != 0 || commands != 0 {
		t.Fatalf("mixed destructive requests: admitted uses=%d queued commands=%d, want neither: %v", destructiveUses, commands, err)
	}
	call("PUT", write, `{"displayName":"Fixture name"}`, grant.Secret, false, 200)
	var name string
	if err := pool.QueryRow(ctx, `SELECT display_name FROM mdm_declarations WHERE id=$1`, id).Scan(&name); err != nil || name != "Fixture name" {
		t.Fatalf("rename persistence: %v", err)
	}
	call("PUT", write, `{"displayName":""}`, grant.Secret, false, 200)
	var linked int
	err = pool.QueryRow(ctx, `SELECT count(*) FROM api_agent_domain_events d JOIN api_token_audit_events e ON e.id=d.use_event_id JOIN audit_events a ON a.id=d.event_id WHERE a.subject_id=$1 AND a.actor_user_id=$2 AND e.actor_user_id=$2 AND e.actor_token_id=$3 AND e.request_operation='PUT /api/v1/mdm/declarations/{declarationId}/display-name'`, id, owner.UserID, grant.Token.ID).Scan(&linked)
	if err != nil || linked != 2 {
		t.Fatalf("attributed rename audit rows=%d error=%v", linked, err)
	}
	var ledger struct{ Items []apitoken.AuditEvent }
	if err := json.NewDecoder(call("GET", "/api/v1/access/api-token-audit-events", "", grant.Secret, false, 200).Body).Decode(&ledger); err != nil {
		t.Fatal(err)
	}
	var mutations int
	var others bool
	for _, event := range ledger.Items {
		others = others || event.SubjectTokenID == scoped.Token.ID
		if event.RequestOperation != nil && *event.RequestOperation == "PUT /api/v1/mdm/declarations/{declarationId}/display-name" && event.ActorTokenID != nil && *event.ActorTokenID == grant.Token.ID && event.ActorUserID != nil && *event.ActorUserID == owner.UserID && len(event.DomainEventIDs) == 1 {
			mutations++
		}
	}
	if mutations != 2 {
		t.Fatalf("expected two attributed mutations, got %d", mutations)
	}
	if !others {
		t.Fatal("the credential's audit list left out a token its Owner sees")
	}
	admitted, err := tokens.AdmitAgent(ctx, grant.Secret, "GET /api/v1/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	console("DELETE", managementPath+"/"+grant.Token.ID, "", 204)
	call("GET", read, "", grant.Secret, false, 401)
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	stale := auth.Session{UserID: owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(grant.Token.ID), UseID: admitted.UseID, Capability: authz.FleetRead}}
	if err := auth.RequireAgentGrant(ctx, tx, stale, authz.FleetRead, true); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("revoked between admission and transaction: %v", err)
	}
	// Issue #89 (07-credential-lifecycle.md): Owner -> Admin preserves agent
	// credentials with Admin's rights; losing both roles (Operator) or
	// disablement ends use.
	for _, state := range []string{"disabled", "operator"} {
		user := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
		g, err := tokens.Mint(ctx, user, input)
		if err != nil {
			t.Fatal(err)
		}
		sql := "UPDATE users SET state='disabled' WHERE id=$1"
		if state == "operator" {
			sql = "UPDATE access_assignments SET role='operator' WHERE user_id=$1"
		}
		if _, err := h.MigrationPool().Exec(ctx, sql, user.UserID); err != nil {
			t.Fatal(err)
		}
		call("GET", read, "", g.Secret, false, 403)
	}
}

type agentFixtureRetentionSessions struct{ store *auth.Store }

func (s agentFixtureRetentionSessions) AuthorizeRuntimePolicySession(ctx context.Context, token, csrf []byte) (retention.RuntimePolicyBrowserSession, error) {
	actor, err := s.store.AuthorizeSession(ctx, token, csrf, auth.GeneralSession)
	return retention.RuntimePolicyBrowserSession{ID: actor.ID, UserID: actor.UserID}, err
}

type agentFixtureSBOMValidator struct{}

func (agentFixtureSBOMValidator) Validate(_ context.Context, format sbom.Format, document []byte) error {
	if format != sbom.CycloneDX17JSON {
		return sbom.ErrInvalidInput
	}
	return validation.ValidateCycloneDX(document)
}

type agentFixtureNeverRetire struct{ t *testing.T }

func (f agentFixtureNeverRetire) Retire(context.Context, enrolmentlife.RetirementRequest) (enrolmentlife.RetirementReceipt, error) {
	f.t.Fatal("an inventory read attempted to retire an endpoint")
	return enrolmentlife.RetirementReceipt{}, nil
}

func seedAgentCataloguePolicy(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string) {
	t.Helper()
	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	rootDigest := sha256.Sum256(publicKey)
	if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO policy_signing_roots (epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version, nonce, ciphertext, tag, state, created_at)
VALUES (1, $1, $2, $3, 1, $4, $5, $6, 'active', clock_timestamp())`, instanceID, publicKey, rootDigest[:], make([]byte, 12), make([]byte, 32), make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	payload := protocol.EffectivePolicyPayloadV2{SchemaRevision: "brewmdm.effective-policy/v2", Formulae: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/git"}}, Casks: protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO policy_baselines (id, revision, activated_by_owner_user_id, activated_at, signing_epoch, canonical_payload, canonical_payload_digest)
VALUES ($1, 1, $2, clock_timestamp(), 1, $3, $4)`, uuid.NewString(), ownerID, canonical, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE policy_state SET current_baseline_revision=1 WHERE singleton`); err != nil {
		t.Fatal(err)
	}
}
