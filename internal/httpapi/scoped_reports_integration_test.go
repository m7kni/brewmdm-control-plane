package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	"github.com/m7kni/brewmdm-control-plane/internal/export"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	reportlimits "github.com/m7kni/brewmdm-protocol/go/report"
)

// TestScopedReportsExportsAndGlobalBoundariesThroughHTTP proves AC1, AC2 and AC3
// end-to-end through the compiled route authority boundary, device-group scope
// boundary, ReportBrowserSessions and real PostgreSQL-backed services.
func TestScopedReportsExportsAndGlobalBoundariesThroughHTTP(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAPITokenHarness(t)
	pool := h.ApplicationPool()
	now := time.Now().UTC().Truncate(time.Second)

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("exec %q: %v", sql, err)
		}
	}
	exec(`INSERT INTO retention_runtime_policy (singleton, raw_evidence_retention_days, history_retention_days, maintenance_cadence_seconds, maintenance_batch_size, revision, updated_at)
		VALUES (true, 7, 30, 60, 100, 1, $1) ON CONFLICT (singleton) DO NOTHING`, now)

	owner, ownerCreds := seedReadScopeSession(ctx, t, h, authz.Owner)
	limited, limitedCreds := seedReadScopeSession(ctx, t, h, authz.Auditor)
	_, unrestrictedCreds := seedReadScopeSession(ctx, t, h, authz.Auditor)

	ownerUUID := uuid.MustParse(owner.UserID)
	macOverlap := uuid.MustParse(seedReadScopeDevice(ctx, t, h, owner.UserID, "Overlap Mac", now.Add(-10*time.Minute)))
	macOnlyA := uuid.MustParse(seedReadScopeDevice(ctx, t, h, owner.UserID, "Group A Mac", now.Add(-10*time.Minute)))
	macHidden := uuid.MustParse(seedReadScopeDevice(ctx, t, h, owner.UserID, "Hidden Mac", now.Add(-10*time.Minute)))

	seedGroup := func(id uuid.UUID, name string, members []uuid.UUID) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		digest := sha256.Sum256([]byte(id.String() + name))
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups (id, name, description, current_revision, created_by_user_id, created_at, updated_at)
			VALUES ($1, $2, '', 1, $3, $4, $4)`, id, name, ownerUUID, now); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions (group_id, revision, name_snapshot, description_snapshot, membership_digest, created_by_user_id, created_at)
			VALUES ($1, 1, $2, '', $3, $4, $5)`, id, name, digest[:], ownerUUID, now); err != nil {
			t.Fatal(err)
		}
		for _, m := range members {
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans (group_id, added_revision, endpoint_id) VALUES ($1, 1, $2)`, id, m); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	groupA, groupB, groupC := uuid.New(), uuid.New(), uuid.New()
	seedGroup(groupA, "Team A", []uuid.UUID{macOverlap, macOnlyA})
	seedGroup(groupB, "Team B", []uuid.UUID{macOverlap})
	seedGroup(groupC, "Team C", []uuid.UUID{macHidden})

	if err := rolefixture.SetScope(ctx, pool, rolefixture.ScopeSpec{
		UserID:      uuid.MustParse(limited.UserID),
		Limited:     true,
		SetByUserID: uuid.NullUUID{UUID: ownerUUID, Valid: true},
		SetAt:       now,
		GroupIDs:    []uuid.UUID{groupA, groupB},
	}); err != nil {
		t.Fatal(err)
	}

	// Seed inventory, rollups and one advisory refresh for all three Macs.
	refreshID := uuid.New()
	exec(`INSERT INTO advisory_refreshes (id, provider, provider_state, inventory_as_of, provider_as_of, completed_at, transition_retention_protected, agent_subjects, agent_observed, agent_assessed, agent_reported, agent_complete, mac_subjects, mac_observed, mac_assessed, mac_reported, mac_complete)
		VALUES ($1, 'osv', 'available', $2, $2, $2, true, 3, 3, 3, 3, true, 0, 0, 0, 0, true)`, refreshID, now.Add(-2*time.Minute))
	for _, entry := range []struct {
		device uuid.UUID
		advID  string
	}{
		{macOverlap, "GHSA-aaaa-1111-2222"},
		{macOnlyA, "GHSA-aaaa-1111-2222"},
		{macHidden, "GHSA-zzzz-9999-8888"},
	} {
		obsID := uuid.New()
		digest := sha256.Sum256([]byte(entry.device.String() + "git"))
		exec(`INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at) VALUES ($1, $2, 'gzip', 1, $3)`, entry.device, digest[:], now.Add(-5*time.Minute))
		exec(`INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome)
			VALUES ($1, $2, $3, $3, $3, $3, 'test', '4.6.0', $4, $5, true, 'baseline')`, entry.device, obsID, now.Add(-5*time.Minute), "hash-"+entry.device.String(), digest[:])
		exec(`INSERT INTO device_homebrew_inventory_heads (device_id, observation_id, history_observation_id, collected_at, accepted_at, content_hash, catalogue_metadata)
			VALUES ($1, $2, $2, $3, $3, $4, '[]'::jsonb)`, entry.device, obsID, now.Add(-5*time.Minute), "hash-"+entry.device.String())
		exec(`INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, license, facts)
			VALUES ($1, 'formula', 'homebrew/core', 'git', $2, $3, 'MIT', '{"linkedVersion":"1.0","installedVersion":"1.0","outdated":false,"installed":[{"installedOnRequest":true}]}'::jsonb)`, entry.device, obsID, now.Add(-5*time.Minute))
		exec(`INSERT INTO advisory_package_assessments (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, assessment_state, upstream_ecosystem, upstream_name, mapping_confidence, mapping_provenance, mapping_catalogue_version)
			VALUES ($1, $2, $3, 'formula', 'homebrew/core', 'git', '1.0', 'findings', 'Homebrew', 'git', 'curated', 'fixture', 'v1')`, refreshID, entry.device, obsID)
		exec(`INSERT INTO advisory_findings (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, advisory_id, severity, affected_range, fixed_version, source, mapping_confidence)
			VALUES ($1, $2, $3, 'formula', 'homebrew/core', 'git', '1.0', $4, 'high', '[{"events":[{"introduced":"0"}]}]'::jsonb, '2.0', 'osv.dev', 'curated')`, refreshID, entry.device, obsID, entry.advID)
		exec(`INSERT INTO advisory_finding_transitions (refresh_id, device_id, kind, tap_key, token, advisory_id, transition_kind, installed_versions, occurred_at, severity, first_detection_known)
			VALUES ($1, $2, 'formula', 'homebrew/core', 'git', $3, 'detected', '["1.0"]'::jsonb, $4, 'high', true)`, refreshID, entry.device, entry.advID, now.Add(-2*time.Minute))
	}
	exec(`INSERT INTO homebrew_inventory_package_rollups (kind, tap_key, token, devices_installed, outdated_devices, as_of)
		VALUES ('formula', 'homebrew/core', 'git', 3, 0, $1)`, now.Add(-2*time.Minute))
	exec(`INSERT INTO homebrew_inventory_package_installation_rollups (kind, tap_key, token, installation)
		VALUES ('formula', 'homebrew/core', 'git', 'explicit')`)

	// Build a router with the REAL routeAuthorityBoundary + deviceGroupScopeBoundary + ReportBrowserSessions.
	authStore := auth.NewStore(pool)
	reportSessions, err := NewReportBrowserSessions(authStore, pool)
	if err != nil {
		t.Fatal(err)
	}
	limits := report.Limits{
		MaximumWindowSeconds:          reportlimits.ReportV1MaximumWindowSeconds,
		DefaultWindowSeconds:          reportlimits.ReportV1DefaultWindowSeconds,
		MaximumRowsPerReport:          50,
		MaximumExportBytes:            64 << 10,
		ScheduleCadenceMinimumSeconds: reportlimits.ReportV1ScheduleCadenceMinimumSeconds,
		DefaultScheduleCadenceSeconds: reportlimits.ReportV1DefaultScheduleCadenceSeconds,
		MaximumRecipientsPerSchedule:  reportlimits.ReportV1MaximumRecipientsPerSchedule,
	}
	reportGen, err := report.NewPostgreSQLGenerator(pool, 50)
	if err != nil {
		t.Fatal(err)
	}
	scheduleSvc, err := report.NewScheduleService(pool, limits, s1cEmailAvailability{})
	if err != nil {
		t.Fatal(err)
	}
	exportSvc, err := export.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	advisorySvc := advisory.NewReadService(pool, 50)
	conformanceSvc := conformance.NewService(pool, 50)

	router := chi.NewRouter()
	var registry routeAuthorityRegistry
	router.Use(routeAuthorityBoundary(router, &registry))
	router.Use(deviceGroupScopeBoundary(authStore))
	if err := report.MountHTTPRoutes(router, report.HTTPConfig{
		Sessions:       reportSessions,
		Generator:      reportGen,
		Limits:         limits,
		Schedules:      scheduleSvc,
		ExpectedOrigin: readScopeOrigin,
		GeneratedAt:    func(*http.Request) (time.Time, error) { return now, nil },
	}); err != nil {
		t.Fatal(err)
	}
	if err := export.MountHTTPRoutes(router, export.HTTPConfig{
		WrapOperation:  func(h http.HandlerFunc) http.Handler { return agentOperation{authz.FleetRead, h} },
		Sessions:       reportSessions,
		Service:        exportSvc,
		ExpectedOrigin: readScopeOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	if err := MountAdvisoryRoutes(router, AdvisoryRoutesConfig{
		Sessions:       authStore,
		Reads:          advisorySvc,
		ExpectedOrigin: readScopeOrigin,
		ResponseBytes:  1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	terms := policyTermRoutes{
		config:  PolicyTermRoutesConfig{Conformance: conformanceSvc, ExpectedOrigin: readScopeOrigin, ResponseBytes: 1 << 20},
		browser: ownerEnrollmentRoutes{sessions: authStore, expectedOrigin: readScopeOrigin},
	}
	router.Method(http.MethodGet, "/api/v1/conformance", agentOperation{authz.ConformanceRead, terms.listConformance})
	// Mount representative AC3 global endpoints (report recipients, fleet audit, connections, notifications, outbound mail).
	okStub := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	for _, globalRoute := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/report-recipients"},
		{http.MethodGet, "/api/v1/audit-events/timeline"},
		{http.MethodGet, "/api/v1/audit-events/exports"},
		{http.MethodGet, "/api/v1/oidc/connection"},
		{http.MethodGet, "/api/v1/settings/outbound-mail"},
		{http.MethodGet, "/api/v1/notifications/sinks"},
	} {
		router.Method(globalRoute.method, globalRoute.path, okStub)
	}
	// Compile authority using the real production manifest entries for mounted routes.
	subset := make(map[string]routeAuthority)
	registered, err := inspectMountedRoutes(router)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range registered {
		decl, ok := routeAuthorityManifest[r.key]
		if !ok {
			t.Fatalf("route %s missing from routeAuthorityManifest", r.key)
		}
		// Keep manifest readScope/agent declarations when the mounted handler provides them;
		// strip only unmounted token wrappers on bare stub/browser test routes.
		if _, hasReadScope := r.leaf.(registeredReadScopeOperation); !hasReadScope {
			decl.readScope = ""
		}
		if _, hasAgentOp := r.leaf.(registeredAgentOperation); !hasAgentOp {
			decl.agentCapability = ""
			decl.agentStructural = false
			decl.agentGrant = ""
			if len(decl.capabilities) > 1 && decl.personOnly == "" {
				decl.personOnly = "browser-only test"
			}
		}
		subset[r.key] = decl
	}
	compiled, err := compileRouteAuthority(router, subset)
	if err != nil {
		t.Fatalf("compileRouteAuthority: %v", err)
	}
	registry = compiled

	call := func(method, path string, creds auth.SessionCredentials, body, idempotencyKey string) *httptest.ResponseRecorder {
		t.Helper()
		var reader *strings.Reader
		if body != "" {
			reader = strings.NewReader(body)
		} else {
			reader = strings.NewReader("")
		}
		req := httptest.NewRequestWithContext(ctx, method, readScopeOrigin+path, reader)
		addBrowserSessionCredentials(req, creds.SessionToken, creds.CSRFToken)
		req.Header.Set("Origin", readScopeOrigin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if idempotencyKey != "" {
			req.Header.Set("Idempotency-Key", idempotencyKey)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// AC1 + AC2: Report metadata and report JSON/CSV.
	metaLimited := call(http.MethodGet, "/api/v1/reports", limitedCreds, "", "")
	if metaLimited.Code != http.StatusOK {
		t.Fatalf("GET /reports (limited) = %d %s", metaLimited.Code, metaLimited.Body.String())
	}
	var limitedMeta report.Metadata
	if err := json.Unmarshal(metaLimited.Body.Bytes(), &limitedMeta); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(limitedMeta.Types, report.PatchCompliance) {
		t.Fatalf("limited metadata exposed patch-compliance: %v", limitedMeta.Types)
	}

	q := url.Values{"start": {now.Add(-time.Hour).Format(time.RFC3339)}, "end": {now.Add(time.Hour).Format(time.RFC3339)}}
	patchLimited := call(http.MethodGet, "/api/v1/reports/patch-compliance?"+q.Encode(), limitedCreds, "", "")
	if patchLimited.Code != http.StatusForbidden {
		t.Fatalf("GET /reports/patch-compliance (limited) = %d, want 403", patchLimited.Code)
	}
	patchUnrestricted := call(http.MethodGet, "/api/v1/reports/patch-compliance?"+q.Encode(), unrestrictedCreds, "", "")
	if patchUnrestricted.Code != http.StatusOK {
		t.Fatalf("GET /reports/patch-compliance (unrestricted) = %d, want 200", patchUnrestricted.Code)
	}

	variantsJSON := call(http.MethodGet, "/api/v1/reports/endpoint-update-variants?"+q.Encode(), limitedCreds, "", "")
	variantsCSV := call(http.MethodGet, "/api/v1/reports/endpoint-update-variants?"+q.Encode()+"&format=csv", limitedCreds, "", "")
	if variantsJSON.Code != http.StatusOK || variantsCSV.Code != http.StatusOK {
		t.Fatalf("limited variants json=%d csv=%d", variantsJSON.Code, variantsCSV.Code)
	}
	var doc report.Document
	if err := json.Unmarshal(variantsJSON.Body.Bytes(), &doc); err != nil || len(doc.Rows) != 2 {
		t.Fatalf("limited variants json rows = %d, err=%v", len(doc.Rows), err)
	}
	csvRows, err := csv.NewReader(bytes.NewReader(variantsCSV.Body.Bytes())).ReadAll()
	if err != nil || len(csvRows)-1 != 2 {
		t.Fatalf("limited variants csv rows = %d, err=%v", len(csvRows)-1, err)
	}
	if strings.Contains(variantsJSON.Body.String(), macHidden.String()) || strings.Contains(variantsCSV.Body.String(), macHidden.String()) {
		t.Fatal("limited variants leaked hidden Mac")
	}
	for _, id := range []uuid.UUID{macOverlap, macOnlyA} {
		if strings.Count(variantsJSON.Body.String(), id.String()) != 1 || strings.Count(variantsCSV.Body.String(), id.String()) != 1 {
			t.Fatalf("expected exactly one row for %s in JSON and CSV", id)
		}
	}

	// AC1 + AC2: Vulnerabilities & Conformance through HTTP.
	for _, path := range []string{"/api/v1/vulnerabilities", "/api/v1/vulnerabilities/packages", "/api/v1/vulnerabilities/changes?state=detected", "/api/v1/conformance"} {
		w := call(http.MethodGet, path, limitedCreds, "", "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s (limited) = %d %s", path, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), macHidden.String()) || strings.Contains(w.Body.String(), "GHSA-zzzz-9999-8888") {
			t.Fatalf("GET %s (limited) leaked hidden data: %s", path, w.Body.String())
		}
	}
	if w := call(http.MethodGet, "/api/v1/vulnerabilities/trend", limitedCreds, "", ""); w.Code != http.StatusForbidden {
		t.Fatalf("GET /vulnerabilities/trend (limited) = %d, want 403", w.Code)
	}
	if w := call(http.MethodGet, "/api/v1/vulnerabilities/trend", unrestrictedCreds, "", ""); w.Code != http.StatusOK {
		t.Fatalf("GET /vulnerabilities/trend (unrestricted) = %d, want 200", w.Code)
	}

	// AC1 + AC2: Exports — filterable models succeed without duplicates, global models return 403,
	// broader Owner snapshot returns 403, and a group move invalidates a previously downloadable snapshot!
	for _, forbiddenModel := range []string{"licences", "policy-revisions"} {
		w := call(http.MethodPost, "/api/v1/exports", limitedCreds, `{"model":"`+forbiddenModel+`"}`, "scoped-refuse-"+forbiddenModel+"-01")
		if w.Code != http.StatusForbidden {
			t.Fatalf("POST /exports (%s, limited) = %d %s, want 403", forbiddenModel, w.Code, w.Body.String())
		}
	}

	// Owner creates a broader fleet-wide devices export (3 Macs including macHidden).
	ownerExportResp := call(http.MethodPost, "/api/v1/exports", ownerCreds, `{"model":"devices"}`, "owner-broad-devices-export-01")
	if ownerExportResp.Code != http.StatusCreated {
		t.Fatalf("owner POST /exports devices = %d %s", ownerExportResp.Code, ownerExportResp.Body.String())
	}
	var ownerJob export.Job
	if err := json.Unmarshal(ownerExportResp.Body.Bytes(), &ownerJob); err != nil || ownerJob.RowCount != 3 {
		t.Fatalf("owner devices export job = %+v, err=%v", ownerJob, err)
	}
	// Limited Auditor must be refused download of Owner's broader snapshot!
	for _, format := range []string{"json", "csv"} {
		w := call(http.MethodGet, "/api/v1/exports/"+ownerJob.ID+"/"+format, limitedCreds, "", "")
		if w.Code != http.StatusForbidden {
			t.Fatalf("limited download of broader owner export (%s) = %d, want 403", format, w.Code)
		}
	}

	// Limited Auditor creates a scoped devices export and a scoped package-rollups export (2 Macs, zero duplicates).
	limitedExportResp := call(http.MethodPost, "/api/v1/exports", limitedCreds, `{"model":"devices"}`, "limited-scoped-devices-01")
	if limitedExportResp.Code != http.StatusCreated {
		t.Fatalf("limited POST /exports devices = %d %s", limitedExportResp.Code, limitedExportResp.Body.String())
	}
	var limitedJob export.Job
	if err := json.Unmarshal(limitedExportResp.Body.Bytes(), &limitedJob); err != nil || limitedJob.RowCount != 2 {
		t.Fatalf("limited devices export job = %+v, want rowCount=2", limitedJob)
	}
	rollupResp := call(http.MethodPost, "/api/v1/exports", limitedCreds, `{"model":"package-rollups"}`, "limited-scoped-rollups-01")
	if rollupResp.Code != http.StatusCreated {
		t.Fatalf("limited POST /exports package-rollups = %d %s", rollupResp.Code, rollupResp.Body.String())
	}
	var rollupJob export.Job
	if err := json.Unmarshal(rollupResp.Body.Bytes(), &rollupJob); err != nil || rollupJob.RowCount != 1 {
		t.Fatalf("limited package-rollups job = %+v, want rowCount=1", rollupJob)
	}
	rollupDL := call(http.MethodGet, "/api/v1/exports/"+rollupJob.ID+"/json", limitedCreds, "", "")
	var rollupDoc struct {
		Rows []struct {
			Token            string `json:"token"`
			DevicesInstalled int    `json:"devicesInstalled"`
		} `json:"rows"`
	}
	if rollupDL.Code != http.StatusOK || json.Unmarshal(rollupDL.Body.Bytes(), &rollupDoc) != nil || len(rollupDoc.Rows) != 1 || rollupDoc.Rows[0].DevicesInstalled != 2 {
		t.Fatalf("limited package-rollups download = %d %s, want devicesInstalled=2", rollupDL.Code, rollupDL.Body.String())
	}

	// Limited Auditor lists exports: sees their 2 scoped jobs, NOT Owner's broader job!
	listLimited := call(http.MethodGet, "/api/v1/exports", limitedCreds, "", "")
	if listLimited.Code != http.StatusOK {
		t.Fatalf("GET /exports (limited) = %d", listLimited.Code)
	}
	if strings.Contains(listLimited.Body.String(), ownerJob.ID) || !strings.Contains(listLimited.Body.String(), limitedJob.ID) {
		t.Fatalf("GET /exports (limited) leaked owner job or missed scoped job: %s", listLimited.Body.String())
	}

	// Revocation does not remove the last inventory from the fleet rollup.
	// It must not allow a scoped reader to recover the hidden contribution.
	exec(`UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, macHidden)
	unrestricted := call(http.MethodPost, "/api/v1/exports", ownerCreds, `{"model":"package-rollups"}`, "owner-rollup-after-revocation")
	var fleetRollup export.Job
	if unrestricted.Code != http.StatusCreated || json.Unmarshal(unrestricted.Body.Bytes(), &fleetRollup) != nil || fleetRollup.RowCount != 1 {
		t.Fatalf("fleet rollup after revocation = %d, rows %d", unrestricted.Code, fleetRollup.RowCount)
	}
	rollupPath := "/api/v1/exports/" + fleetRollup.ID + "/"
	full := call(http.MethodGet, rollupPath+"json", ownerCreds, "", "")
	if full.Code != http.StatusOK || json.Unmarshal(full.Body.Bytes(), &rollupDoc) != nil || len(rollupDoc.Rows) != 1 || rollupDoc.Rows[0].DevicesInstalled != 3 {
		t.Fatalf("fleet rollup lost a contributor: status %d", full.Code)
	}
	for _, format := range []string{"json", "csv"} {
		if got := call(http.MethodGet, rollupPath+format, limitedCreds, "", ""); got.Code != http.StatusForbidden {
			t.Errorf("fleet rollup with a revoked contributor: %s = %d, want 403", format, got.Code)
		}
	}
	if got := call(http.MethodGet, "/api/v1/exports", limitedCreds, "", ""); got.Code != http.StatusOK || strings.Contains(got.Body.String(), fleetRollup.ID) {
		t.Errorf("history admitted a fleet rollup with a revoked contributor: status %d", got.Code)
	}

	// Hidden newer jobs must not crowd the reader's jobs out of history.
	exec(`WITH newer AS (
		INSERT INTO materialized_export_jobs (id,created_by_user_id,idempotency_digest,model,source_at,row_count,created_at,expires_at)
		SELECT gen_random_uuid(),$1,decode(lpad(to_hex(n),64,'0'),'hex'),'devices',now(),1,clock_timestamp(),now()+interval '1 day'
		FROM generate_series(1,100) n RETURNING id
	) INSERT INTO materialized_export_devices (export_id, device_id) SELECT id,$2 FROM newer`, ownerUUID, macHidden)
	history := call(http.MethodGet, "/api/v1/exports", limitedCreds, "", "")
	if history.Code != http.StatusOK || !strings.Contains(history.Body.String(), limitedJob.ID) || !strings.Contains(history.Body.String(), rollupJob.ID) {
		t.Errorf("hidden jobs displaced visible exports: status %d", history.Code)
	}

	// A compliance job with a partial device index cannot prove all rows
	// are still authorised, as with snapshots created before MDM-only tracking.
	compliance := call(http.MethodPost, "/api/v1/exports", limitedCreds, `{"model":"compliance-posture-devices"}`, "limited-compliance-01")
	var complianceJob export.Job
	if compliance.Code != http.StatusCreated || json.Unmarshal(compliance.Body.Bytes(), &complianceJob) != nil || complianceJob.RowCount != 2 {
		t.Fatalf("limited compliance export = %d %s", compliance.Code, compliance.Body.String())
	}
	compliancePath := "/api/v1/exports/" + complianceJob.ID + "/json"
	if w := call(http.MethodGet, compliancePath, limitedCreds, "", ""); w.Code != http.StatusOK {
		t.Fatalf("complete compliance snapshot = %d", w.Code)
	}
	exec(`DELETE FROM materialized_export_devices WHERE export_id=$1 AND device_id=$2`, complianceJob.ID, macOnlyA)
	if w := call(http.MethodGet, compliancePath, limitedCreds, "", ""); w.Code != http.StatusForbidden {
		t.Fatalf("partial compliance snapshot = %d, want 403", w.Code)
	}

	// Download works before the group move.
	beforeMove := call(http.MethodGet, "/api/v1/exports/"+limitedJob.ID+"/json", limitedCreds, "", "")
	if beforeMove.Code != http.StatusOK || strings.Contains(beforeMove.Body.String(), macHidden.String()) {
		t.Fatalf("limited download before move = %d %s", beforeMove.Code, beforeMove.Body.String())
	}

	// AC2: Move macOnlyA out of Group A (publish revision 2 with only macOverlap), then request saved downloads again!
	revDigest := sha256.Sum256([]byte("group-a-rev-2"))
	moveTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := moveTx.Exec(ctx, `INSERT INTO device_group_revisions (group_id, revision, previous_revision, name_snapshot, description_snapshot, membership_digest, created_by_user_id, created_at)
		VALUES ($1, 2, 1, 'Team A', '', $2, $3, $4)`, groupA, revDigest[:], ownerUUID, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := moveTx.Exec(ctx, `SELECT public.end_device_group_memberships($1, 2, $2::uuid[], ARRAY[]::uuid[])`, groupA, []uuid.UUID{macOverlap}); err != nil {
		t.Fatal(err)
	}
	if _, err := moveTx.Exec(ctx, `UPDATE device_groups SET current_revision = 2 WHERE id = $1`, groupA); err != nil {
		t.Fatal(err)
	}
	if err := moveTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{limitedJob.ID, rollupJob.ID} {
		for _, format := range []string{"json", "csv"} {
			w := call(http.MethodGet, "/api/v1/exports/"+id+"/"+format, limitedCreds, "", "")
			if w.Code != http.StatusForbidden {
				t.Fatalf("saved download %s/%s after group move = %d, want 403", id, format, w.Code)
			}
		}
	}
	// Unrestricted Auditor still downloads the saved artifact cleanly.
	if w := call(http.MethodGet, "/api/v1/exports/"+limitedJob.ID+"/json", unrestrictedCreds, "", ""); w.Code != http.StatusOK {
		t.Fatalf("unrestricted download = %d, want 200", w.Code)
	}

	// The auditor has lost the endpoint, but now has the verified enrolment
	// in a permitted group. Compliance represents this pair as one enrolment.
	enrolment := uuid.New()
	channel := "scoped-export-" + enrolment.String()
	exec(`INSERT INTO mdm_devices (device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
		VALUES ($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)
		VALUES ($1,$2,$2,'device','com.example.test','magic','aa',true,1,true)`, enrolment, channel)
	exec(`INSERT INTO mdm_agent_device_correlations (id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
		VALUES (gen_random_uuid(),$1,$2,'verified','verified','{}',decode(repeat('ab',32),'hex'),clock_timestamp())`, channel, macOnlyA)
	exec(`INSERT INTO device_group_enrolment_membership_spans (group_id,added_revision,enrolment_id) VALUES ($1,1,$2)`, groupB, enrolment)
	correlated := call(http.MethodPost, "/api/v1/exports", limitedCreds, `{"model":"compliance-posture-devices"}`, "limited-correlated-01")
	var linked export.Job
	if correlated.Code != http.StatusCreated || json.Unmarshal(correlated.Body.Bytes(), &linked) != nil || linked.RowCount != 2 {
		t.Fatalf("correlated compliance export = %d, rows %d", correlated.Code, linked.RowCount)
	}
	linkedPath := "/api/v1/exports/" + linked.ID + "/json"
	if w := call(http.MethodGet, linkedPath, limitedCreds, "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), enrolment.String()) {
		t.Errorf("correlated enrolment download = %d, want 200 with enrolment", w.Code)
	}
	if w := call(http.MethodGet, "/api/v1/exports", limitedCreds, "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), linked.ID) {
		t.Error("history omitted the correlated enrolment export")
	}
	if w := call(http.MethodGet, "/api/v1/exports/"+limitedJob.ID+"/json", limitedCreds, "", ""); w.Code != http.StatusForbidden {
		t.Errorf("enrolment access widened the old endpoint export: %d", w.Code)
	}

	// AC3: Report recipients, schedules, external delivery, fleet audit and connections stay global (403 for limited caller!).
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/report-recipients", ""},
		{http.MethodGet, "/api/v1/report-schedules", ""},
		{http.MethodGet, "/api/v1/report-schedules/next-run?scheduleKind=weekly&localTime=09:00&localWeekday=1&timeZone=Europe/London", ""},
		{http.MethodPost, "/api/v1/report-schedules", `{"types":["software-inventory"],"windowSeconds":3600,"cadenceSeconds":3600,"recipientEmailIdentityIds":[]}`},
		{http.MethodGet, "/api/v1/audit-events/timeline", ""},
		{http.MethodGet, "/api/v1/audit-events/exports", ""},
		{http.MethodGet, "/api/v1/oidc/connection", ""},
		{http.MethodGet, "/api/v1/settings/outbound-mail", ""},
		{http.MethodGet, "/api/v1/notifications/sinks", ""},
	} {
		w := call(tc.method, tc.path, limitedCreds, tc.body, "ac3-global-check-0001")
		if w.Code != http.StatusForbidden {
			t.Fatalf("AC3 %s %s (limited) = %d %s, want 403", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
	// Unrestricted Auditor reaches global read routes cleanly.
	for _, path := range []string{"/api/v1/report-recipients", "/api/v1/report-schedules", "/api/v1/audit-events/timeline", "/api/v1/oidc/connection"} {
		if w := call(http.MethodGet, path, unrestrictedCreds, "", ""); w.Code != http.StatusOK {
			t.Fatalf("AC3 GET %s (unrestricted) = %d, want 200", path, w.Code)
		}
	}
}
