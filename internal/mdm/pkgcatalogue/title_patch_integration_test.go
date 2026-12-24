package pkgcatalogue_test

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	reportlimits "github.com/m7kni/brewmdm-protocol/go/report"
)

type titlePatchReportSession struct{ session auth.Session }

func (s titlePatchReportSession) AuthorizeReportRequest(_ *http.Request, capability authz.Capability) (auth.Session, error) {
	if capability != authz.ReportsRead {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	return s.session, nil
}

func titlePatchRouter(t *testing.T, f deliveryFixture, generator report.OnDemandGenerator, now func() time.Time) *chi.Mux {
	t.Helper()
	router := chi.NewRouter()
	if err := report.MountHTTPRoutes(router, report.HTTPConfig{
		Sessions: titlePatchReportSession{session: f.auditor}, Generator: generator,
		Limits: report.Limits{
			MaximumWindowSeconds:          reportlimits.ReportV1MaximumWindowSeconds,
			DefaultWindowSeconds:          reportlimits.ReportV1DefaultWindowSeconds,
			MaximumRowsPerReport:          reportlimits.ReportV1MaximumRowsPerReport,
			MaximumExportBytes:            reportlimits.ReportV1MaximumExportBytes,
			ScheduleCadenceMinimumSeconds: reportlimits.ReportV1ScheduleCadenceMinimumSeconds,
			DefaultScheduleCadenceSeconds: reportlimits.ReportV1DefaultScheduleCadenceSeconds,
			MaximumRecipientsPerSchedule:  reportlimits.ReportV1MaximumRecipientsPerSchedule,
		},
		GeneratedAt: func(*http.Request) (time.Time, error) { return now(), nil }, ExpectedOrigin: "https://console.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	return router
}

// Project only the fixture's active rows. This connection-local view neither
// changes the shared claims table nor exercises a real activation transition.
func reviewedClaimPool(t *testing.T, f deliveryFixture, reserved bool) *pgxpool.Pool {
	t.Helper()
	projection := `SELECT id,enrolment_id,item_id,authentication_generation,epoch,publication,patcher_label,install_mode,expected_target_version,
 claimed_at,released_at,stop_requested_at,installer_delivery_id,'4.1.0-160'::text AS catalogue_release,`
	if reserved {
		projection += `'reserved'::text AS state`
	} else {
		projection += `state`
	}
	cfg := f.h.ApplicationPool().Config()
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `CREATE TEMP VIEW third_party_patcher_enrolment_title_claims AS `+projection+`
 FROM public.third_party_patcher_enrolment_title_claims WHERE state='active'`)
		return err
	}
	pool, err := pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestTitlePatchReportIncludesPatcherClaimWithoutTreatingItAsInventory(t *testing.T) {
	t.Parallel()
	f := newDeliveryFixture(t)
	e := f.mac(t, 8191)
	epoch := uuid.New()
	f.exec(t, `UPDATE mdm_package_catalogue_items SET delivery_route='patcher',patcher_label='example-tool' WHERE id=$1`, f.item)
	f.exec(t, `INSERT INTO third_party_patcher_profile_revisions(revision,catalogue_release,settings,saved_by_user_id,saved_by_session_id,saved_at)
 VALUES(1,'4.0','{}',$1,$2,now())`, f.owner.UserID, f.owner.ID)
	f.exec(t, `INSERT INTO third_party_patcher_profile_publications(publication,revision,catalogue_release,preferences_profile,published_by_user_id,published_by_session_id,published_at)
 VALUES(1,1,'4.0','x',$1,$2,now())`, f.owner.UserID, f.owner.ID)
	generator, err := report.NewPostgreSQLGenerator(f.h.ApplicationPool(), 10)
	if err != nil {
		t.Fatal(err)
	}
	router := titlePatchRouter(t, f, generator, func() time.Time { return time.Now().UTC() })
	request := func(format string) *httptest.ResponseRecorder {
		t.Helper()
		now := time.Now().UTC()
		query := url.Values{"start": {now.Add(-time.Hour).Format(time.RFC3339Nano)}, "end": {now.Format(time.RFC3339Nano)}, "format": {format}, "titleId": {f.item.String()}}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequestWithContext(f.ctx, http.MethodGet, "/api/v1/reports/title-patch?"+query.Encode(), nil))
		if response.Code != http.StatusOK {
			t.Fatalf("title report %s: status %d, %s", format, response.Code, response.Body.String())
		}
		return response
	}
	readRows := func() []report.Row {
		t.Helper()
		var doc report.Document
		if err := json.Unmarshal(request("json").Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc.Rows
	}
	read := func() (report.Row, report.Row) {
		t.Helper()
		rows := readRows()
		if len(rows) != 2 || rows[1]["enrolmentId"] != e.String() {
			t.Fatalf("expected one App Auto-Patch title detail: %+v", rows)
		}
		return rows[0], rows[1]
	}
	if rows := readRows(); len(rows) != 1 || rows[0]["assignedTargets"] != float64(0) {
		t.Fatalf("a patcher route and publication without a claim must not imply rollout: %+v", rows)
	}
	f.exec(t, `INSERT INTO third_party_patcher_enrolment_title_claims(id,enrolment_id,item_id,authentication_generation,epoch,publication,catalogue_release,patcher_label,install_mode,expected_target_version,state,claimed_at)
 SELECT gen_random_uuid(),e.id,$2,d.authentication_generation,$3,1,'4.0','example-tool','update','1.3.0','active',now()
 FROM mdm_enrolments e JOIN mdm_devices d USING (device_channel_id) WHERE e.id=$1`, e, f.item, epoch)
	summary, detail := read()
	if detail["patcherClaimState"] != "active" || detail["patcherProgress"] != "unknown" || detail["patcherObservedAt"] != nil || detail["inventoryState"] != "unknown" || detail["desiredPosition"] != "unknown" || detail["confirmedInstalledAt"] != nil || summary["eligibleMacs"] != float64(1) {
		t.Fatalf("claim without independent inventory: summary=%+v detail=%+v", summary, detail)
	}
	records, err := csv.NewReader(request("csv").Body).ReadAll()
	if err != nil || len(records) != 3 {
		t.Fatalf("expected title and claim in CSV: %q (%v)", records, err)
	}
	column := slices.Index(records[0], "patcherProgress")
	if column < 0 || records[2][column] != "unknown" {
		t.Fatalf("CSV must preserve unknown progress: %q", records)
	}
	observe := func(body map[string]any) {
		t.Helper()
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
		f.answerStandingInventory(t, e, body)
	}
	observe(apps())
	summary, detail = read()
	if detail["inventoryState"] != "absent" || detail["desiredPosition"] != "not-applicable" || summary["eligibleMacs"] != float64(0) {
		t.Fatalf("update-only absence is not an eligible target: summary=%+v detail=%+v", summary, detail)
	}
	observe(apps(tool("1.3.0")))
	// An already compliant Mac can have fresh inventory that predates the
	// claim. Shift the fixture receipt clocks without changing their order.
	f.exec(t, `UPDATE mdm_catalogue_inventory_receipts SET received_at=received_at-(
 (SELECT max(received_at) FROM mdm_catalogue_inventory_receipts WHERE enrolment_id=$1)
 -(SELECT claimed_at FROM third_party_patcher_enrolment_title_claims WHERE epoch=$2)+interval '1 second')
 WHERE enrolment_id=$1`, e, epoch)
	summary, detail = read()
	if detail["inventoryState"] != "reported" || detail["installedVersion"] != "1.3.0" || detail["observedAt"] == nil ||
		detail["desiredPosition"] != "matches" || summary["desiredMatches"] != float64(1) {
		t.Fatalf("pre-claim inventory must still show the matching version: summary=%+v detail=%+v", summary, detail)
	}
	if detail["confirmedInstalledAt"] != nil || detail["patcherProgress"] != "unknown" {
		t.Fatalf("pre-claim inventory cannot confirm an install under the current claim: %+v", detail)
	}
	observe(apps(tool("1.3.0")))
	summary, detail = read()
	if detail["confirmedInstalledAt"] == nil || detail["confirmedInstalledAt"] != detail["observedAt"] || detail["patcherProgress"] != "unknown" || summary["pinnedMatches"] != float64(0) {
		t.Fatalf("independent matching inventory is not a native pin or patcher progress: summary=%+v detail=%+v", summary, detail)
	}
	// Reviewed claims start as reservations. Project this one row through
	// the real report without changing the shared legacy constraints.
	legacyRouter := router
	for _, state := range []string{"reserved", "active"} {
		pool := reviewedClaimPool(t, f, state == "reserved")
		projected, err := report.NewPostgreSQLGenerator(pool, 10)
		if err != nil {
			t.Fatal(err)
		}
		router = titlePatchRouter(t, f, projected, func() time.Time { return time.Now().UTC() })
		summary, detail = read()
		if detail["patcherClaimState"] != state || detail["installedVersion"] != "1.3.0" || detail["patcherProgress"] != "unknown" || detail["patcherObservedAt"] != nil || detail["confirmedInstalledAt"] != nil {
			t.Fatalf("inventory after reservation cannot establish post-activation confirmation: %+v", detail)
		}
		if state == "reserved" && (detail["desiredVersion"] != nil || detail["desiredPosition"] != "not-applicable" || summary["eligibleMacs"] != float64(0) || summary["assignedTargets"] != float64(1)) {
			t.Fatalf("reservation counted as applied or released: %+v %+v", summary, detail)
		}
	}
	router = legacyRouter
	observe(apps(tool("1.4.0")))
	summary, detail = read()
	if detail["desiredPosition"] != "newer" || detail["installedVersion"] != "1.4.0" || detail["patcherProgress"] != "unknown" || summary["newerThanDesired"] != float64(1) {
		t.Fatalf("newer build is independent of progress: summary=%+v detail=%+v", summary, detail)
	}
	f.ageStandingInventory(t, e, 7*24*time.Hour)
	_, detail = read()
	if detail["inventoryState"] != "stale" || detail["desiredPosition"] != "unknown" || detail["confirmedInstalledAt"] != nil {
		t.Fatalf("stale inventory cannot confirm installation: %+v", detail)
	}
	// The rollout authority is synthetic. Exercise the mounted scope and
	// receipt routes rather than planting a progress string in the database.
	_, mac := f.silentMac(t, e)
	agent := f.appReportingRouter(t, reportingOrigin)
	grant := pkgcatalogue.PatcherReportingGrant{ItemID: f.item, Epoch: uuid.New(), BundleIdentifier: toolItem.TargetBundleIdentifier,
		Release: "4.0", Label: "example-tool", TargetVersion: "1.3.0"}
	f.service.SetPatcherReportingAuthority(func(_ context.Context, _ pgx.Tx, enrolment, generation uuid.UUID) ([]pkgcatalogue.PatcherReportingGrant, error) {
		if enrolment == e && generation != uuid.Nil && grant.Epoch != uuid.Nil {
			return []pkgcatalogue.PatcherReportingGrant{grant}, nil
		}
		return nil, nil
	})
	scope := getAppScopes(t, agent, mac, 1)[0]
	sendAppReporting(t, agent, mac, reportingPatcher, reportingClientReceipt(t, scope, f.reportingSecond(t, scope.ScopeID), "failed"), http.StatusNoContent)
	if _, row := read(); row["patcherProgress"] != "unknown" || row["patcherObservedAt"] != nil {
		t.Fatalf("another rollout epoch leaked into the claim: %+v", row)
	}
	grant.Epoch = epoch
	scope = getAppScopes(t, agent, mac, 1)[0]
	sampled := f.reportingSecond(t, scope.ScopeID)
	raw := reportingClientReceipt(t, scope, sampled, "staged")
	sendAppReporting(t, agent, mac, reportingPatcher, raw, http.StatusNoContent)
	// Even an injected authority cannot turn a reservation into a grant
	// or accept a late receipt against the previously issued scope.
	held := f
	held.service, err = pkgcatalogue.NewService(reviewedClaimPool(t, f, true))
	if err != nil {
		t.Fatal(err)
	}
	held.service.SetPatcherReportingAuthority(func(context.Context, pgx.Tx, uuid.UUID, uuid.UUID) ([]pkgcatalogue.PatcherReportingGrant, error) {
		return []pkgcatalogue.PatcherReportingGrant{grant}, nil
	})
	heldAgent := held.appReportingRouter(t, reportingOrigin)
	getAppScopes(t, heldAgent, mac, 0)
	sendAppReporting(t, heldAgent, mac, reportingPatcher, raw, http.StatusConflict)
	_, detail = read()
	wantTime := time.Unix(int64(sampled), 0).UTC().Format(time.RFC3339Nano) // #nosec G115 -- sampled is the fixture's current Unix second.
	if detail["patcherProgress"] != "staged" || detail["patcherObservedAt"] != wantTime || detail["inventoryState"] != "stale" || detail["confirmedInstalledAt"] != nil {
		t.Fatalf("fresh staged progress must not refresh stale inventory: %+v", detail)
	}
	records, err = csv.NewReader(request("csv").Body).ReadAll()
	if err != nil || len(records) != 3 || records[2][column] != "staged" {
		t.Fatalf("CSV must show the same stage as JSON: %q (%v)", records, err)
	}
	f.exec(t, `UPDATE mdm_app_reporting SET observed_at=observed_at-interval '2 hours' WHERE scope_id=$1`, scope.ScopeID)
	if _, row := read(); row["patcherProgress"] != "unknown" || row["patcherObservedAt"] != nil {
		t.Fatalf("fresh poll cannot revive stale progress: %+v", row)
	}
	f.exec(t, `UPDATE mdm_app_reporting SET observed_at=sampled_at WHERE scope_id=$1`, scope.ScopeID)
	f.exec(t, `UPDATE third_party_patcher_enrolment_title_claims SET state='stopping',stop_requested_at=now() WHERE epoch=$1`, epoch)
	grant.Epoch = uuid.Nil
	sendAppReporting(t, agent, mac, reportingPatcher, raw, http.StatusConflict)
	_, detail = read()
	if detail["patcherClaimState"] != "withdrawal-pending" || detail["patcherProgress"] != "unknown" || detail["patcherObservedAt"] != nil || detail["desiredPosition"] != "not-applicable" || detail["installedVersion"] != "1.4.0" {
		t.Fatalf("stopping claim must not erase inventory: %+v", detail)
	}
	f.exec(t, `UPDATE third_party_patcher_enrolment_title_claims SET state='released',released_at=now(),release_reason='profile-superseded' WHERE epoch=$1`, epoch)
	summary, detail = read()
	if detail["patcherClaimState"] != "withdrawn" || detail["patcherProgress"] != "unknown" || detail["confirmedInstalledAt"] != nil || summary["assignedTargets"] != float64(0) || summary["eligibleMacs"] != float64(0) {
		t.Fatalf("withdrawn claims are history, not eligible or installed: summary=%+v detail=%+v", summary, detail)
	}
	f.exec(t, `UPDATE mdm_package_catalogue_items SET delivery_route='command',patcher_label=NULL WHERE id=$1`, f.item)
	assignment := assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	_, detail = read()
	if detail["assignmentPolicy"] != "fixed" || detail["patcherClaimState"] != nil {
		t.Fatalf("native successor must replace same-generation claim history: %+v", detail)
	}
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
		t.Fatal(err)
	}
	_, detail = read()
	if detail["patcherClaimState"] != "withdrawn" {
		t.Fatalf("withdrawn claim must remain history without a successor: %+v", detail)
	}
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid()
 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e)
	if rows := readRows(); len(rows) != 1 {
		t.Fatalf("earlier authentication generation must not carry over the claim: %+v", rows)
	}
}

func TestTitlePatchReportShowsNativeDispatchClock(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	mac, _ := f.queuedInstall(t)
	generator, err := report.NewPostgreSQLGenerator(f.h.ApplicationPool(), 10)
	if err != nil {
		t.Fatal(err)
	}
	router := titlePatchRouter(t, f, generator, func() time.Time { return time.Now().UTC() })
	read := func(format string) *httptest.ResponseRecorder {
		t.Helper()
		now := time.Now().UTC()
		query := url.Values{"start": {now.Add(-time.Hour).Format(time.RFC3339Nano)}, "end": {now.Format(time.RFC3339Nano)}, "format": {format}}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequestWithContext(f.ctx, http.MethodGet, "/api/v1/reports/title-patch?"+query.Encode(), nil))
		if response.Code != http.StatusOK {
			t.Fatalf("title report %s: status %d, want 200", format, response.Code)
		}
		return response
	}
	readJSON := func() report.Row {
		t.Helper()
		var doc report.Document
		if err := json.Unmarshal(read("json").Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Rows) != 2 || doc.Rows[1]["kind"] != "assigned-mac" || doc.Rows[1]["enrolmentId"] != mac.String() {
			t.Fatalf("want the assigned Mac's title detail: %+v", doc.Rows)
		}
		return doc.Rows[1]
	}
	readCSV := func() [][]string {
		t.Helper()
		records, err := csv.NewReader(read("csv").Body).ReadAll()
		if err != nil || len(records) != 3 {
			t.Fatalf("title report CSV: %q, %v", records, err)
		}
		return records
	}

	queued := readJSON()
	queuedCSV := readCSV()
	if queued["commandState"] != "queued" || queued["lastDispatchedAt"] != nil || queued["confirmedInstalledAt"] != nil {
		t.Fatalf("a queued install has neither dispatch nor confirmation: %+v", queued)
	}
	installUUID, _ := f.sent(t, mac)
	var stored time.Time
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT q.sent_at FROM mdm_enrolment_queue q
 JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.command_uuid=$2 AND q.state='in_flight'`, mac, installUUID).Scan(&stored); err != nil {
		t.Fatalf("synthetic poll did not record the install dispatch: %v", err)
	}
	wantDispatch := stored.UTC().Format(time.RFC3339Nano)
	sent := readJSON()
	if sent["lastDispatchedAt"] != wantDispatch {
		t.Fatalf("after successful install poll, report lastDispatchedAt = %v, want stored sent_at %s", sent["lastDispatchedAt"], wantDispatch)
	}
	if sent["commandState"] != "sent" || sent["acknowledgedAt"] != nil || sent["confirmedInstalledAt"] != nil {
		t.Fatalf("a dispatched install has neither acknowledgement nor confirmation: %+v", sent)
	}
	if _, exists := queued["lastDispatchedAt"]; !exists {
		t.Fatal("queued JSON must carry an explicit null dispatch clock")
	}
	column := slices.Index(queuedCSV[0], "lastDispatchedAt")
	if column < 0 || queuedCSV[2][column] != "" {
		t.Fatalf("a queued install must leave the CSV dispatch cell empty: %q", queuedCSV)
	}

	f.answer(t, mac, installUUID, nil)
	answered := readJSON()
	if answered["commandState"] != "answered" || answered["acknowledgementState"] != "acknowledged" || answered["acknowledgedAt"] == nil ||
		answered["acknowledgedAt"] == wantDispatch || answered["lastDispatchedAt"] != wantDispatch || answered["confirmedInstalledAt"] != nil {
		t.Fatalf("acknowledgement must retain the exact dispatch and not confirm installation: %+v", answered)
	}
	answeredCSV := readCSV()
	if !slices.Equal(answeredCSV[0], queuedCSV[0]) || answeredCSV[2][column] != stored.UTC().Format("2006-01-02 15:04:05.999999999") {
		t.Fatalf("answered CSV must export the same exact dispatch: %q", answeredCSV)
	}

	f.answerStandingInventory(t, mac, apps(tool("1.2.3")))
	confirmed := readJSON()
	if confirmed["desiredPosition"] != "matches" || confirmed["confirmedInstalledAt"] == nil ||
		confirmed["confirmedInstalledAt"] != confirmed["observedAt"] || confirmed["lastDispatchedAt"] != wantDispatch {
		t.Fatalf("only fresh matching inventory should confirm installation without replacing dispatch: %+v", confirmed)
	}

	f.seedManagedAppDeclaration(t, mac, "example.title.owner", `{"BundleID":"COM.EXAMPLE.TOOL","InstallBehavior":{"Install":"Required"}}`)
	if target := f.target(t, mac); target.IneligibleReason == nil || *target.IneligibleReason != pkgcatalogue.IneligibleUpdateOwner {
		t.Fatalf("expected a competing managed app in assignment status: %+v", target)
	}
	var blocked report.Document
	if err := json.Unmarshal(read("json").Body.Bytes(), &blocked); err != nil || len(blocked.Rows) != 2 {
		t.Fatalf("read conflicting assignment: %+v, %v", blocked.Rows, err)
	}
	summary, detail := blocked.Rows[0], blocked.Rows[1]
	if summary["eligibleMacs"] != float64(0) || summary["pinnedMatches"] != float64(0) || detail["assignmentState"] != pkgcatalogue.StateConflict ||
		detail["ineligibleReason"] != pkgcatalogue.IneligibleUpdateOwner || detail["confirmedInstalledAt"] != nil || detail["desiredPosition"] != "not-applicable" ||
		detail["installedVersion"] != "1.2.3" || detail["observedAt"] != confirmed["observedAt"] || detail["acknowledgedAt"] != answered["acknowledgedAt"] {
		t.Fatalf("managed app ownership must exclude the native match but retain inventory and acknowledgement: %+v", blocked.Rows)
	}
	f.exec(t, `DELETE FROM mdm_declaration_assignments WHERE enrolment_id=$1 AND declaration_id=(SELECT id FROM mdm_declarations WHERE identifier='example.title.owner')`, mac)

	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	f.ageStandingInventory(t, mac, limits.InventoryFreshness+time.Minute)
	if stale := readJSON(); stale["inventoryState"] != "stale" || stale["desiredPosition"] != "unknown" ||
		stale["confirmedInstalledAt"] != nil || stale["lastDispatchedAt"] != wantDispatch {
		t.Fatalf("stale inventory cannot confirm installation or erase dispatch: %+v", stale)
	}

	f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid()
 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, mac)
	if current := readJSON(); current["lastDispatchedAt"] != nil || current["commandState"] != nil || current["confirmedInstalledAt"] != nil {
		t.Fatalf("an earlier generation cannot supply dispatch or confirmation: %+v", current)
	}
}

func TestTitlePatchReportUsesCurrentAuthenticatedInventoryAndOneRowPerTarget(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	second := f.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Version, p.ShortVersion, p.BundleVersion = "1.2.4", "1.2.4", "124"
	})
	f.promote(t, second)
	mac := f.mac(t, 8191)
	assign(t, f, "enrolment", mac, pkgcatalogue.PolicyFixed, f.first.ID)
	assign(t, f, "group", f.group(t, mac), pkgcatalogue.PolicyFixed, f.first.ID)
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, mac.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, mac, apps(tool("1.2.3")))
	generator, err := report.NewPostgreSQLGenerator(f.h.ApplicationPool(), 10)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	read := func() []report.Row {
		t.Helper()
		doc, err := generator.Generate(f.ctx, report.Inputs{Type: "title-patch", Window: report.Window{Start: now.Add(-time.Hour), End: now}, GeneratedAt: now})
		if err != nil {
			t.Fatal(err)
		}
		if len(doc.Rows) != 2 || doc.Rows[0]["kind"] != "title" || doc.Rows[1]["kind"] != "assigned-mac" || doc.Rows[1]["enrolmentId"] != mac.String() {
			t.Fatalf("want one title and one Mac despite overlapping assignments: %+v", doc.Rows)
		}
		return doc.Rows
	}
	rows := read()
	if rows[0]["latestAdmittedVersion"] != "1.2.4" || rows[0]["upstreamVersion"] != nil || rows[0]["upstreamPublishedAt"] != nil || rows[0]["firstAdmittedAt"] == nil {
		t.Fatalf("catalogue admission must not masquerade as upstream publication: %+v", rows[0])
	}
	if rows[0]["eligibleMacs"] != 1 || rows[0]["pinnedMatches"] != 1 || rows[0]["olderThanCatalogue"] != 1 {
		t.Fatalf("the same Mac meets its pin but trails the latest admission: %+v", rows[0])
	}
	if rows[1]["assignmentPolicy"] != "fixed" || rows[1]["desiredRevisionId"] != f.first.ID || rows[1]["desiredPosition"] != "matches" || rows[1]["cataloguePosition"] != "older" || rows[1]["inventoryState"] != "reported" || rows[1]["observedAt"] == nil {
		t.Fatalf("pinned but behind catalogue: %+v", rows[1])
	}
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	f.ageStandingInventory(t, mac, limits.InventoryFreshness+time.Minute)
	rows = read()
	if rows[0]["pinnedMatches"] != 0 || rows[0]["unknownInventory"] != 1 || rows[1]["inventoryState"] != "stale" || rows[1]["desiredPosition"] != "unknown" || rows[1]["cataloguePosition"] != "unknown" || rows[1]["confirmedInstalledAt"] != nil {
		t.Fatalf("stale inventory must not count as confirmed: %+v", rows[1])
	}
}
