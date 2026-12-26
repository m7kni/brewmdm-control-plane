package pkgcatalogue_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/micromdm/plist"
)

const policyConsoleOrigin = "https://catalogue-console.example.test"

type policyConnectVerifier struct{ certificate *x509.Certificate }

func (v policyConnectVerifier) VerifyRequest(*http.Request, []byte) (*x509.Certificate, error) {
	return v.certificate, nil
}

// Mount the real console and MDM paths. Only CMS verification is replaced:
// Connect still resolves the enrolment and authenticates the seeded binding.
func (f deliveryFixture) cataloguePolicyRouter(t *testing.T, e uuid.UUID) (http.Handler, string) {
	t.Helper()
	cert, channel := f.standingSigner(t, e)
	pool := f.h.ApplicationPool()
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "fixture", Ready: appReportingReady{},
		MDM: &httpapi.MDMRoutesConfig{CheckIn: http.NotFoundHandler(), SCEP: http.NotFoundHandler(),
			Connect: command.NewHandler(command.HandlerConfig{Verifier: policyConnectVerifier{cert}, Service: f.queue})},
		MDMPackageCatalogue: &httpapi.MDMPackageCatalogueRoutesConfig{ExpectedOrigin: policyConsoleOrigin, Sessions: auth.NewStore(pool), Service: f.service},
		AgentAppReporting:   &httpapi.AgentAppReportingRoutesConfig{Service: f.service, Authority: httpapi.NewAgentSessionAuthorizer(pool)},
	})
	if err != nil {
		t.Fatal(err)
	}
	gated, err := httpapi.ComposeDeviceHostGate(router, reportingOrigin, reportingOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return gated, channel
}

func (f deliveryFixture) catalogueCall(t *testing.T, router http.Handler, sessionID string) func(string, string, string, int, any) {
	t.Helper()
	return f.catalogueCallAt(t, router, sessionID, "/api/v1/mdm/package-catalogue/items/"+f.item.String())
}

func (f deliveryFixture) catalogueCallAt(t *testing.T, router http.Handler, sessionID, basePath string) func(string, string, string, int, any) {
	t.Helper()
	token, csrf := sha256.Sum256([]byte("session:"+sessionID)), sha256.Sum256([]byte("csrf:"+sessionID))
	tokenDigest, csrfDigest := auth.SessionCredentialDigests(token[:], csrf[:])
	f.exec(t, `UPDATE sessions SET token_digest=$2,csrf_digest=$3,
 idle_expires_at=clock_timestamp()+interval '1 hour',absolute_expires_at=clock_timestamp()+interval '1 hour' WHERE id=$1`, sessionID, tokenDigest[:], csrfDigest[:])
	csrfValue := base64.RawURLEncoding.EncodeToString(csrf[:])
	return func(method, path, body string, want int, out any) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, policyConsoleOrigin+basePath+path, strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(token[:]), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrfValue, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.Header.Set("X-CSRF-Token", csrfValue)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		if method != http.MethodGet {
			req.Header.Set("Origin", policyConsoleOrigin)
			req.Header.Set("Content-Type", "application/json")
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("%s %s = %d %s; want %d", method, req.URL.Path, res.Code, res.Body, want)
		}
		if out != nil {
			if err := json.Unmarshal(res.Body.Bytes(), out); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}
		}
	}
}

func (f deliveryFixture) cataloguePolicyCalls(t *testing.T, router http.Handler) (func(pkgcatalogue.AssignmentInput), func() pkgcatalogue.ReconcileResult, func(uuid.UUID) pkgcatalogue.TargetStatus) {
	t.Helper()
	call := f.catalogueCall(t, router, f.owner.ID)
	return func(input pkgcatalogue.AssignmentInput) {
			t.Helper()
			call(http.MethodPost, "/assignments", string(appReportJSON(t, input)), http.StatusCreated, nil)
		}, func() pkgcatalogue.ReconcileResult {
			t.Helper()
			var out pkgcatalogue.ReconcileResult
			call(http.MethodPost, "/reconciliation", "{}", http.StatusOK, &out)
			return out
		}, func(enrolment uuid.UUID) pkgcatalogue.TargetStatus {
			t.Helper()
			var out pkgcatalogue.AssignmentStatus
			call(http.MethodGet, "/assignment-status", "", http.StatusOK, &out)
			for _, row := range out.Targets {
				if row.EnrolmentID == enrolment.String() {
					return row
				}
			}
			t.Fatalf("status has no enrolment %s: %+v", enrolment, out)
			return pkgcatalogue.TargetStatus{}
		}
}

type policyCommand struct {
	CommandUUID string
	Command     struct{ RequestType, ManifestURL string }
}

func cataloguePolicyConnect(t *testing.T, router http.Handler, channel string, result map[string]any) policyCommand {
	t.Helper()
	result["UDID"] = channel
	raw, err := plist.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, reportingOrigin+mdmboundary.ConnectPath, bytes.NewReader(raw))
	res := httptest.NewRecorder()
	router.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("Connect = %d", res.Code)
	}
	var out policyCommand
	if res.Body.Len() != 0 {
		if err := plist.Unmarshal(res.Body.Bytes(), &out); err != nil || out.CommandUUID == "" || out.Command.RequestType == "" {
			t.Fatalf("Connect returned malformed command: %v", err)
		}
	}
	return out
}

func cataloguePolicyIdle(t *testing.T, router http.Handler, channel string) policyCommand {
	t.Helper()
	return cataloguePolicyConnect(t, router, channel, map[string]any{"Status": "Idle"})
}

func TestNativeCatalogueDeadlineSurvivesPromotion(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	_, mac := f.silentMac(t, e)
	router, channel := f.cataloguePolicyRouter(t, e)
	assignPolicy, reconcile, target := f.cataloguePolicyCalls(t, router)
	assignPolicy(pkgcatalogue.AssignmentInput{
		TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved,
		Mode: pkgcatalogue.ModeUpdateOnly, ReleaseDelayDays: 1, DeadlineDays: 3,
	})
	f.promote(t, f.first)
	observe := func(body map[string]any) {
		t.Helper()
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
		f.answerStandingInventory(t, e, body)
	}
	agePromotion := func(rev string) {
		t.Helper()
		f.exec(t, `UPDATE mdm_package_catalogue_promotions SET promoted_at=clock_timestamp()-interval '2 days' WHERE revision_id=$1`, uuid.MustParse(rev))
	}
	read := func(state string, overdue bool) pkgcatalogue.TargetStatus {
		t.Helper()
		got := target(e)
		if got.State != state || got.Overdue != overdue {
			t.Fatalf("target = %+v, want %s with overdue=%v", got, state, overdue)
		}
		return got
	}
	observe(apps(tool("1.0")))
	reconcile()
	if waiting := read(pkgcatalogue.StateWaitingRelease, false); waiting.DeadlineAt != nil || waiting.ReleaseReadyAt == nil {
		t.Fatalf("release delay started a deadline too early: %+v", waiting)
	}
	agePromotion(f.first.ID)
	reconcile()
	initial := read(pkgcatalogue.StateWaitingProcessEvidence, false).DeadlineAt
	if initial == nil || f.deliveries(t, e) != 0 {
		t.Fatalf("pending deadline = %v; no process evidence must not dispatch early", initial)
	}
	if reply := cataloguePolicyIdle(t, router, channel); reply.CommandUUID != "" {
		t.Fatalf("idle poll sent %q before deadline without process evidence", reply.Command.RequestType)
	}

	second := f.admitApproved(t, func(p *flatpkgtest.Package) { p.Version, p.ShortVersion = "2.0", "2.0" })
	f.promote(t, second)
	worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	waiting := read(pkgcatalogue.StateWaitingRelease, false)
	if waiting.DeadlineAt == nil || !waiting.DeadlineAt.Equal(*initial) || waiting.Desired == nil || waiting.Desired.RevisionID != second.ID {
		t.Fatalf("later release changed the pending deadline or used earlier bytes: %+v, initial %v", waiting, initial)
	}

	// Simulate elapsed server time by shifting only the stored clock. The
	// second promotion is still inside its release delay.
	var due time.Time
	if err := f.h.MigrationPool().QueryRow(f.ctx, `UPDATE mdm_package_catalogue_update_deadlines
 SET started_at=started_at-interval '4 days', due_at=due_at-interval '4 days' WHERE enrolment_id=$1 RETURNING due_at`, e).Scan(&due); err != nil {
		t.Fatal(err)
	}
	if got := reconcile(); got.Queued != 0 || len(got.Failures) != 0 {
		t.Fatalf("overdue bypassed release delay: %+v", got)
	}
	if got := read(pkgcatalogue.StateWaitingRelease, true); got.DeadlineAt == nil || !got.DeadlineAt.Equal(due) {
		t.Fatalf("overdue release changed the deadline: %+v", got)
	}
	third := f.admitApproved(t, func(p *flatpkgtest.Package) { p.Version, p.ShortVersion = "3.0", "3.0" })
	f.promote(t, third)
	if got := read(pkgcatalogue.StateWaitingRelease, true); got.DeadlineAt == nil || !got.DeadlineAt.Equal(due) || got.Desired == nil || got.Desired.RevisionID != third.ID {
		t.Fatalf("a promotion during overdue remediation changed the deadline or target: %+v", got)
	}
	agePromotion(third.ID)
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	f.ageStandingInventory(t, e, limits.InventoryFreshness+time.Minute)
	if got := reconcile(); got.Queued != 0 || got.InventoryRequested != 1 || len(got.Failures) != 0 {
		t.Fatalf("stale inventory bypassed evidence or did not request a fresh list: %+v", got)
	}
	read(pkgcatalogue.StateAwaitingInventory, true)
	f.answerStandingInventory(t, e, apps(tool("1.0")))
	scope := getAppScopes(t, router, mac, 1)[0]
	at := f.reportingSecond(t, scope.ScopeID)
	sendAppReporting(t, router, mac, reportingPending, reportingClientReceipt(t, scope, at, "running"), http.StatusNoContent)
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	queued := read(pkgcatalogue.StateQueued, true).LatestAttempt
	if queued == nil || queued.RevisionID != third.ID || queued.DispatchedAt != nil || queued.DispatchReason != "" {
		t.Fatalf("queue did not retain the selected bytes or reported a premature send: %+v", queued)
	}
	install := cataloguePolicyIdle(t, router, channel)
	if install.Command.RequestType != "InstallEnterpriseApplication" || install.Command.ManifestURL == "" {
		t.Fatalf("overdue update did not get a native install command: %s", install.Command.RequestType)
	}
	f.fetched(t, install.Command.ManifestURL, third)
	dispatched := read(pkgcatalogue.StateQueued, true)
	sent := dispatched.LatestAttempt
	if sent == nil || sent.DispatchedAt == nil || sent.DispatchReason != "deadline-reached" || sent.Delivery.Acknowledgement.At != nil {
		t.Fatalf("send was not distinct from queue or acknowledgement: %+v", sent)
	}
	if process := dispatched.AppReporting; process == nil || process.Fact == nil || *process.Fact != "running" || process.ObservedAt == nil {
		t.Fatalf("overdue dispatch changed the separate running observation: %+v", process)
	}
	cataloguePolicyConnect(t, router, channel, map[string]any{"Status": "Acknowledged", "CommandUUID": install.CommandUUID})
	ack := read(pkgcatalogue.StateAcknowledged, true)
	if ack.VerifiedBy != nil || ack.Observation.Version == nil || *ack.Observation.Version != "1.0" {
		t.Fatalf("acknowledgement replaced installed-app evidence: %+v", ack)
	}
	f.answerStandingInventory(t, e, apps(tool(third.TargetVersion)))
	if got := read(pkgcatalogue.StateVerified, false); got.DeadlineAt != nil || got.Observation.Version == nil || *got.Observation.Version != third.TargetVersion {
		t.Fatalf("only independent version evidence should fulfil the deadline: %+v", got)
	}
	if got := reconcile(); got.Queued != 0 || len(got.Failures) != 0 || f.deliveries(t, e) != 1 {
		t.Fatalf("fulfilled update queued again or failed: %+v", got)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_update_deadlines WHERE enrolment_id=$1`, e); n != 0 {
		t.Fatalf("fulfilled update kept %d deadline rows", n)
	}
}

func TestNativeCatalogueUpdateOnlySkipsConfirmedAbsence(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	required, update := f.mac(t, 8191), f.mac(t, 8191)
	router, channel := f.cataloguePolicyRouter(t, required)
	assignPolicy, _, target := f.cataloguePolicyCalls(t, router)
	for mode, e := range map[string]uuid.UUID{pkgcatalogue.ModeRequired: required, pkgcatalogue.ModeUpdateOnly: update} {
		assignPolicy(pkgcatalogue.AssignmentInput{TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID, Mode: mode})
	}
	for _, e := range []uuid.UUID{required, update} {
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
		f.answerStandingInventory(t, e, apps())
	}
	worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := target(update); got.State != pkgcatalogue.StateNotInstalledUpdateOnly || got.Observation.State != "absent" || f.deliveries(t, update) != 0 {
		t.Fatalf("update-only did not skip the absent title: %+v", got)
	}
	if got := target(required); got.State != pkgcatalogue.StateQueued || got.LatestAttempt == nil || got.LatestAttempt.Reason != "install" || f.deliveries(t, required) != 1 {
		t.Fatalf("required did not queue the missing title: %+v", got)
	}
	if sent := cataloguePolicyIdle(t, router, channel); sent.Command.RequestType != "InstallEnterpriseApplication" {
		t.Fatalf("required absence did not get a native install: %q", sent.Command.RequestType)
	}
}

func TestNativeCatalogueUpdateOnlyRechecksPresenceOnSend(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	if _, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{
		TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID,
		Mode: pkgcatalogue.ModeUpdateOnly,
	}); err != nil {
		t.Fatal(err)
	}
	inv := inventory.NewService(f.h.ApplicationPool())
	if _, err := inv.Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, e, apps(tool("1.0")))
	// This query is already ahead of the attempted install in the queue.
	if _, err := inv.Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	if got := f.reconcile(t); got.Queued != 1 || len(got.Failures) != 0 {
		t.Fatalf("manual policy reconciliation did not queue the observed older app: %+v", got)
	}
	f.answerStandingInventory(t, e, apps()) // The user removed the app since the cited list.
	f.notSent(t, e, "a newer native list found the update-only app absent")
	if attempt := f.target(t, e).LatestAttempt; attempt == nil || attempt.DispatchedAt != nil {
		t.Fatalf("superseded update-only attempt was reported sent: %+v", attempt)
	}
}

func TestNativeCatalogueDoesNotDispatchSupersededTimedRelease(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	_, mac := f.silentMac(t, e)
	router, channel := f.cataloguePolicyRouter(t, e)
	assignPolicy, reconcile, target := f.cataloguePolicyCalls(t, router)
	assignPolicy(pkgcatalogue.AssignmentInput{
		TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved,
		Mode: pkgcatalogue.ModeUpdateOnly, ReleaseDelayDays: 1, DeadlineDays: 2,
	})
	agePromotion := func(revision pkgcatalogue.Revision) {
		t.Helper()
		f.exec(t, `UPDATE mdm_package_catalogue_promotions SET promoted_at=promoted_at-interval '2 days' WHERE revision_id=$1`, uuid.MustParse(revision.ID))
	}
	observeOld := func() {
		t.Helper()
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
		f.answerStandingInventory(t, e, apps(tool("1.0")))
	}
	closed := func() {
		t.Helper()
		scope := getAppScopes(t, router, mac, 1)[0]
		sample := f.reportingSecond(t, scope.ScopeID)
		sendAppReporting(t, router, mac, reportingPending, reportingClientReceipt(t, scope, sample, "not-running"), http.StatusNoContent)
	}
	f.promote(t, f.first)
	agePromotion(f.first)
	observeOld()
	closed()
	if got := reconcile(); got.Queued != 1 || len(got.Failures) != 0 {
		t.Fatalf("did not queue the first eligible release: %+v", got)
	}
	due := target(e).DeadlineAt
	if due == nil {
		t.Fatal("queued update lacks its deadline")
	}
	second := f.admitApproved(t, func(p *flatpkgtest.Package) { p.Version, p.ShortVersion = "2.0", "2.0" })
	f.promote(t, second)
	closed() // A fresh sample for the new selection cannot release the old bytes.
	if reply := cataloguePolicyIdle(t, router, channel); reply.CommandUUID != "" {
		t.Fatalf("sent %q after a newer release took precedence but was still delayed", reply.Command.RequestType)
	}
	observeOld() // The newly parked command makes earlier inventory too old for a new attempt.
	waiting := target(e)
	if waiting.State != pkgcatalogue.StateWaitingRelease || waiting.Desired == nil || waiting.Desired.RevisionID != second.ID ||
		waiting.LatestAttempt == nil || waiting.LatestAttempt.DispatchedAt != nil || waiting.DeadlineAt == nil || !waiting.DeadlineAt.Equal(*due) {
		t.Fatalf("superseding the queued release lost the deadline or reported a send: %+v", waiting)
	}
	agePromotion(second)
	if got := reconcile(); got.Queued != 1 || len(got.Failures) != 0 {
		t.Fatalf("did not queue the newly eligible release: %+v", got)
	}
	install := cataloguePolicyIdle(t, router, channel)
	if install.Command.RequestType != "InstallEnterpriseApplication" || install.Command.ManifestURL == "" {
		t.Fatalf("new eligible release was not sent as native install: %q", install.Command.RequestType)
	}
	f.fetched(t, install.Command.ManifestURL, second)
}

func TestNativeCatalogueRechecksRunningAppAtDispatch(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	_, mac := f.silentMac(t, e)
	router, channel := f.cataloguePolicyRouter(t, e)
	assignPolicy, reconcile, target := f.cataloguePolicyCalls(t, router)
	assignPolicy(pkgcatalogue.AssignmentInput{
		TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFixed, RevisionID: f.first.ID,
		Mode: pkgcatalogue.ModeRequired, DeadlineDays: 2,
	})
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, e, apps(tool("1.0")))
	scope := getAppScopes(t, router, mac, 1)[0]
	now := f.reportingSecond(t, scope.ScopeID)
	report := func(at uint64, state string) {
		t.Helper()
		sendAppReporting(t, router, mac, reportingPending, reportingClientReceipt(t, scope, at, state), 204)
	}
	report(now-5, "running")
	reconcile()
	wait := target(e)
	if wait.State != "waiting-for-app-to-close" || wait.DeadlineAt == nil || f.deliveries(t, e) != 0 {
		t.Fatalf("running title should wait with a deadline: %+v", wait)
	}
	if notice := getAppScopes(t, router, mac, 1)[0]; notice.ScopeID != scope.ScopeID || notice.Title != toolItem.DisplayName || notice.DeadlineAt != wait.DeadlineAt.Unix() {
		t.Fatalf("pending update notice missing or scope changed: %+v", notice)
	}
	report(now-4, "not-running")
	f.exec(t, `UPDATE mdm_app_reporting SET issued_at=issued_at-interval '1 hour',sampled_at=sampled_at-interval '1 hour',observed_at=observed_at-interval '1 hour' WHERE scope_id=$1`, scope.ScopeID)
	if got := reconcile(); got.Queued != 0 || target(e).State != pkgcatalogue.StateWaitingProcessEvidence {
		t.Fatalf("stale closed observation allowed an update: %+v", got)
	}
	if reply := cataloguePolicyIdle(t, router, channel); reply.CommandUUID != "" {
		t.Fatalf("reconnect with stale evidence sent %q", reply.Command.RequestType)
	}
	report(now-3, "not-running")
	if got := reconcile(); got.Queued != 1 {
		t.Fatalf("fresh closed observation did not admit update: %+v", got)
	}
	// An ordered, newer detector failure is not a report that the app closed.
	unknown := map[string]any{"schemaId": "urn:brewmdm:protocol:pending-app-receipt:v1", "protocolVersion": 1,
		"scopeId": scope.ScopeID, "bundleIdentifier": scope.BundleIdentifier, "sampledAt": now - 2,
		"evidence": map[string]any{"result": "unknown"}}
	sendAppReporting(t, router, mac, reportingPending, appReportJSON(t, unknown), http.StatusNoContent)
	if reply := cataloguePolicyIdle(t, router, channel); reply.CommandUUID != "" || target(e).State != pkgcatalogue.StateWaitingProcessEvidence {
		t.Fatalf("detector failure released the queued update or hid the process hold: %q", reply.Command.RequestType)
	}
	report(now-1, "running")
	if reply := cataloguePolicyIdle(t, router, channel); reply.CommandUUID != "" {
		t.Fatalf("sent after reopen: %q", reply.Command.RequestType)
	}
	if got := target(e); got.LatestAttempt == nil || got.LatestAttempt.DispatchedAt != nil || got.State != "waiting-for-app-to-close" {
		t.Fatalf("reopened app should hold the queued command: %+v", got)
	}
	// An accepted push cannot be repeated for a held install alone, but
	// its campaign must survive so it can wake the Mac when work is ready.
	pool := f.h.ApplicationPool()
	databaseTime := func() time.Time {
		t.Helper()
		var at time.Time
		if err := pool.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	assertRewake := func(acceptedAt, at time.Time, want command.RewakeState, wantType string) {
		t.Helper()
		tx, err := pool.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		var id uuid.UUID
		if err := tx.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE id=$1 FOR NO KEY UPDATE`, e).Scan(&id); err != nil {
			t.Fatal(err)
		}
		decision, err := command.ReadRewakeState(f.ctx, tx, id, acceptedAt, at)
		if err != nil || decision.State != want {
			t.Fatalf("rewake with catalogue process hold: state=%q, want %q: %v", decision.State, want, err)
		}
		if wantType == "" {
			if decision.ReadyQueueID != uuid.Nil {
				t.Fatalf("%s rewake points at a ready command", want)
			}
			return
		}
		var requestType string
		if err := tx.QueryRow(f.ctx, `SELECT c.request_type FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.id=$1 AND q.enrolment_id=$2`, decision.ReadyQueueID, e).Scan(&requestType); err != nil || requestType != wantType {
			t.Fatalf("rewake leads with %q, want %q: %v", requestType, wantType, err)
		}
	}
	acceptedBeforeInventory := databaseTime()
	assertRewake(acceptedBeforeInventory, acceptedBeforeInventory, command.RewakeWaiting, "")
	assertRewake(acceptedBeforeInventory, *wait.DeadlineAt, command.RewakeReady, "InstallEnterpriseApplication")
	// A deferred install must not block independent inventory on a subsequent
	// poll or wake campaign, but the original campaign does not cover it.
	if _, err := inventory.NewService(pool).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	afterInventory := databaseTime()
	assertRewake(acceptedBeforeInventory, afterInventory, command.RewakeWaiting, "")
	assertRewake(afterInventory, afterInventory, command.RewakeReady, "InstalledApplicationList")
	f.answerStandingInventory(t, e, apps(tool("1.0")))
	report(now, "not-running")
	assertRewake(acceptedBeforeInventory, databaseTime(), command.RewakeReady, "InstallEnterpriseApplication")
	install := cataloguePolicyIdle(t, router, channel)
	sent := target(e).LatestAttempt
	if install.Command.RequestType != "InstallEnterpriseApplication" || sent == nil || sent.DispatchedAt == nil || sent.DispatchReason != "app-not-running" {
		t.Fatalf("missing early dispatch evidence: %+v", sent)
	}
	// Requeueing the same command must not erase the historical send. A
	// report that has aged out cannot release the NotNow retry on reconnect.
	f.exec(t, `UPDATE mdm_app_reporting SET issued_at=issued_at-interval '1 hour',sampled_at=sampled_at-interval '1 hour',observed_at=observed_at-interval '1 hour' WHERE scope_id=$1`, scope.ScopeID)
	if reply := cataloguePolicyConnect(t, router, channel, map[string]any{"Status": "NotNow", "CommandUUID": install.CommandUUID}); reply.CommandUUID != "" {
		t.Fatalf("NotNow did not end the Connect session: %s", reply.Command.RequestType)
	}
	if reply := cataloguePolicyIdle(t, router, channel); reply.CommandUUID != "" {
		t.Fatalf("stale evidence released a NotNow retry on reconnect: %s", reply.Command.RequestType)
	}
	deferred := target(e)
	if deferred.State != pkgcatalogue.StateWaitingProcessEvidence || deferred.LatestAttempt == nil || deferred.LatestAttempt.DispatchedAt == nil ||
		!deferred.LatestAttempt.DispatchedAt.Equal(*sent.DispatchedAt) || deferred.LatestAttempt.DispatchReason != sent.DispatchReason ||
		deferred.LatestAttempt.Delivery.Acknowledgement.At != nil || deferred.VerifiedBy != nil {
		t.Fatalf("NotNow lost the send, claimed installation or hid the current hold: %+v", deferred)
	}
}
