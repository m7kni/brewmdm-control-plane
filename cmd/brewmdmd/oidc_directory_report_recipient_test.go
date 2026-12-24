package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	reportlimits "github.com/m7kni/brewmdm-protocol/go/report"
)

func TestDirectoryEmailRecipientSavedScheduleDispatches(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	pool := harness.ApplicationPool()
	const (
		verifiedSubject  = "verified-report-subject"
		directorySubject = "directory-report-subject"
		falseSubject     = "unverified-report-subject"
		noAddressSubject = "no-email-report-subject"
		verifiedAddress  = "VerifiedMailbox@example.test"
		claimAddress     = "DirectoryMailbox@EXAMPLE.TEST"
		canonicalAddress = "DirectoryMailbox@example.test"
		falseAddress     = "ExplicitFalseMailbox@example.test"
		loginHint        = "LoginHint@example.test"
		replacement      = "ReplacementMailbox@example.test"
		verifiedLabel    = "V***@example.test"
		directoryLabel   = "D***@example.test"
		replacementLabel = "R***@example.test"
	)
	idp, replaceClaims := directoryReportProvider(t, map[string]map[string]any{
		oidcOnlySubject:  {oidcOnlyClaim: true},
		verifiedSubject:  {"email": verifiedAddress, "email_verified": true, "preferred_username": loginHint},
		directorySubject: {"email": claimAddress, "preferred_username": loginHint}, // The verification key is genuinely absent.
		falseSubject:     {"email": falseAddress, "email_verified": false, "preferred_username": loginHint},
		noAddressSubject: {"preferred_username": loginHint},
	})
	process, worker, limits := startDirectoryReportFixture(ctx, t, harness, idp)
	console := &firstOwnerConsole{t: t, idp: idp, handler: process.handler}
	owner := console.signIn(oidcOnlySubject)

	signInAssigned := func(subject string, id uuid.UUID) {
		t.Helper()
		account := console.signIn(subject)
		var view struct {
			Authenticated bool      `json:"authenticated"`
			UserID        uuid.UUID `json:"userId"`
			Role          string    `json:"role"`
		}
		if got := console.call(account, http.MethodGet, "/api/v1/session", "", &view); got != http.StatusOK || !view.Authenticated || view.UserID != id || view.Role != "operator" {
			t.Fatalf("%s: sign-in did not preserve the assigned operator, session status %d", subject, got)
		}
	}
	var directoryUser uuid.UUID
	for _, subject := range []string{verifiedSubject, directorySubject, falseSubject, noAddressSubject} {
		id := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1, 'operator', 'active')`, id); err != nil {
			t.Fatal(err)
		}
		tag, err := pool.Exec(ctx, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id, state)
SELECT id, issuer, $1, $2, 'active' FROM oidc_connections WHERE state = 'active' AND trust_digest IS NOT NULL`, subject, id)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("assign fixture operator in the startup binding: %v", err)
		}
		signInAssigned(subject, id)
		if subject == directorySubject {
			directoryUser = id
		}
	}

	assertMasked := func(surface, body string) {
		t.Helper()
		for _, value := range []string{verifiedAddress, claimAddress, canonicalAddress, falseAddress, loginHint, replacement, `"email_verified"`, `"preferred_username"`} {
			if strings.Contains(body, value) {
				t.Fatalf("%s exposed a fixture address or raw provider claim", surface)
			}
		}
	}
	picker := func() map[string]string {
		t.Helper()
		res := console.browserRequest(owner, http.MethodGet, "/api/v1/report-recipients", "")
		var page report.RecipientList
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &page) != nil || page.Items == nil || page.NextCursor != nil {
			t.Fatalf("authorised report recipient picker: invalid single page, status %d", res.Code)
		}
		assertMasked("recipient picker", res.Body.String())
		items := make(map[string]string, len(page.Items))
		for _, item := range page.Items {
			id, err := uuid.Parse(item.EmailIdentityID)
			if err != nil || id == uuid.Nil || id.String() != item.EmailIdentityID || items[item.Label] != "" {
				t.Fatal("recipient picker returned a non-opaque ID or duplicate fixture label")
			}
			items[item.Label] = item.EmailIdentityID
		}
		return items
	}
	items := picker()
	if items[verifiedLabel] == "" {
		t.Fatal("true-verified operator control is missing from the authorised report picker")
	}
	contactID := items[directoryLabel]
	if contactID == "" {
		t.Fatal("missing matching directory recipient in the authorised report picker after successful sign-in and a visible true-verified control")
	}
	if contactID == items[verifiedLabel] || len(items) != 2 {
		t.Fatal("recipient picker did not return only the two distinct permitted contacts; false and missing-address sign-ins must not supply options")
	}

	writeSchedule := func(key, id string) *httptest.ResponseRecorder {
		t.Helper()
		input := report.ScheduleInput{Types: []report.Type{report.CompliancePosture}, WindowSeconds: limits.DefaultWindowSeconds,
			CadenceSeconds: limits.DefaultScheduleCadenceSeconds, RecipientEmailIdentityIDs: []string{id}}
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, firstOwnerOrigin+"/api/v1/report-schedules", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", firstOwnerOrigin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("X-CSRF-Token", owner.csrf.Value)
		req.Header.Set("Idempotency-Key", key)
		req.AddCookie(owner.csrf)
		req.AddCookie(owner.session)
		res := console.record(req)
		assertMasked("schedule write", res.Body.String())
		return res
	}
	saveDue := func(key string) report.ScheduleView {
		t.Helper()
		// Only the authoring service sees this clock. The saved first occurrence
		// is due at real database time; no schedule or recipient row is patched.
		admin := harness.AdminPool()
		if _, err := admin.Exec(ctx, `INSERT INTO fixture_clock.wall_time
SELECT pg_catalog.clock_timestamp() - make_interval(secs => $1::double precision)`, float64(limits.DefaultScheduleCadenceSeconds)); err != nil {
			t.Fatal(err)
		}
		res := writeSchedule(key, contactID)
		if _, err := admin.Exec(ctx, `DELETE FROM fixture_clock.wall_time`); err != nil {
			t.Fatal(err)
		}
		var saved report.ScheduleView
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &saved) != nil || uuid.Validate(saved.ID) != nil ||
			saved.NextDueAt.IsZero() || saved.LastDigest != nil || !slices.Equal(saved.Recipients, []report.ScheduleRecipient{{EmailIdentityID: contactID, Delivery: "available"}}) {
			t.Fatalf("save the selected opaque recipient, status %d", res.Code)
		}
		return saved
	}
	readSchedule := func(id string) report.ScheduleView {
		t.Helper()
		res := console.browserRequest(owner, http.MethodGet, "/api/v1/report-schedules", "")
		var list report.ScheduleList
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &list) != nil || !list.Available || list.NextCursor != nil {
			t.Fatalf("read the authorised schedules, status %d", res.Code)
		}
		assertMasked("schedule list", res.Body.String())
		for _, item := range list.Items {
			if item.ID == id {
				return item
			}
		}
		t.Fatal("saved schedule was not returned")
		return report.ScheduleView{}
	}
	prepare := func(saved report.ScheduleView) outbox.Delivery {
		t.Helper()
		return prepareDirectoryReportOccurrence(ctx, t, pool, worker, saved, contactID)
	}
	dispatch := func(delivery outbox.Delivery) {
		t.Helper()
		if err := process.services.reportDelivery.Dispatch(ctx, delivery); err != nil {
			t.Fatalf("dispatch the committed report reference: %v", err)
		}
	}

	saved := saveDue("directory-report-first-occurrence")
	delivery := prepare(saved)
	dispatch(delivery)
	dispatch(delivery)
	if sent := process.mail.messages; len(sent) != 1 || !slices.Equal(sent[0].To, []string{canonicalAddress}) || sent[0].Headers["X-BrewMDM-Correlation"] != delivery.ReportDigestID {
		t.Fatal("the saved occurrence did not deliver exactly once to its canonical directory address")
	}
	settled := readSchedule(saved.ID)
	if !slices.Equal(settled.Recipients, saved.Recipients) {
		t.Fatal("delivery changed the saved recipient selection")
	}
	assertDirectoryReportOutcome(t, settled.LastDigest, report.ScheduleDigest{DueAt: saved.NextDueAt, Sent: 1})

	frozen := saveDue("directory-report-frozen-occurrence")
	frozenDelivery := prepare(frozen)
	replaceClaims(directorySubject, map[string]any{"email": replacement, "preferred_username": loginHint})
	signInAssigned(directorySubject, directoryUser)
	changed := picker()
	if changed[directoryLabel] != "" || changed[replacementLabel] == "" || changed[replacementLabel] == contactID {
		t.Fatal("the eligible replacement must have a fresh ID and must not leave the old option selectable")
	}
	if res := writeSchedule("directory-report-stale-recipient", contactID); res.Code != http.StatusBadRequest {
		t.Fatalf("write with retained stale recipient ID = %d, want 400", res.Code)
	}
	dispatch(frozenDelivery)
	dispatch(frozenDelivery)
	stale := readSchedule(frozen.ID)
	if len(process.mail.messages) != 1 || !slices.Equal(stale.Recipients, []report.ScheduleRecipient{{EmailIdentityID: contactID, Delivery: "unavailable"}}) {
		t.Fatal("the frozen occurrence rerouted to the eligible replacement")
	}
	assertDirectoryReportOutcome(t, stale.LastDigest, report.ScheduleDigest{DueAt: frozen.NextDueAt, Suppressed: 1})

	var auditData string
	if err := pool.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(data), '[]'::jsonb)::text FROM audit_events`).Scan(&auditData); err != nil {
		t.Fatal(err)
	}
	assertMasked("audit payloads", auditData)
}

func assertDirectoryReportOutcome(t *testing.T, got *report.ScheduleDigest, want report.ScheduleDigest) {
	t.Helper()
	if got == nil || !got.DueAt.Equal(want.DueAt) {
		t.Fatal("the saved schedule did not record an outcome for the exact occurrence")
	}
	want.DueAt = got.DueAt // The DB and HTTP timestamp decoders may choose different UTC locations.
	if *got != want {
		t.Fatalf("occurrence outcome = %+v, want %+v", *got, want)
	}
}

// Reuse the shared discovery, signed-token and PKCE fixture. Lock its handler
// so later observations for the same subject can replace claims under -race.
func directoryReportProvider(t *testing.T, claims map[string]map[string]any) (*fixtureIdentityProvider, func(string, map[string]any)) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &fixtureIdentityProvider{key: key, redirectURI: firstOwnerRedirect, claims: claims}
	var mu sync.Mutex
	idp.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		idp.serve(w, r)
	}))
	idp.server.StartTLS()
	t.Cleanup(idp.server.Close)
	return idp, func(subject string, observed map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		idp.claims[subject] = observed
	}
}

func startDirectoryReportFixture(ctx context.Context, t *testing.T, harness *testdb.Harness, idp *fixtureIdentityProvider) (oidcOnlyProcess, report.DueWorker, report.Limits) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pool := harness.ApplicationPool()
	_, err := harness.AdminPool().Exec(ctx, `
CREATE SCHEMA fixture_clock;
CREATE TABLE fixture_clock.wall_time (instant timestamptz NOT NULL);
CREATE FUNCTION fixture_clock.clock_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE
AS 'SELECT COALESCE((SELECT instant FROM fixture_clock.wall_time), pg_catalog.clock_timestamp())';
GRANT USAGE ON SCHEMA fixture_clock TO brewmdm_app;
GRANT SELECT ON fixture_clock.wall_time TO brewmdm_app;`)
	must(err)
	scheduleConfig := pool.Config().Copy()
	scheduleConfig.ConnConfig.RuntimeParams["search_path"] = "fixture_clock, pg_catalog, public"
	schedulePool, err := pgxpool.NewWithConfig(ctx, scheduleConfig)
	must(err)
	t.Cleanup(schedulePool.Close)

	adminLimits, err := adminapi.LimitsV1()
	must(err)
	limits := report.Limits{
		MaximumWindowSeconds:          reportlimits.ReportV1MaximumWindowSeconds,
		DefaultWindowSeconds:          reportlimits.ReportV1DefaultWindowSeconds,
		MaximumRowsPerReport:          reportlimits.ReportV1MaximumRowsPerReport,
		MaximumExportBytes:            reportlimits.ReportV1MaximumExportBytes,
		ScheduleCadenceMinimumSeconds: reportlimits.ReportV1ScheduleCadenceMinimumSeconds,
		DefaultScheduleCadenceSeconds: reportlimits.ReportV1DefaultScheduleCadenceSeconds,
		MaximumRecipientsPerSchedule:  reportlimits.ReportV1MaximumRecipientsPerSchedule,
	}
	generator, err := report.NewPostgreSQLGenerator(pool, int(reportlimits.ReportV1MaximumRowsPerReport))
	must(err)
	process, err := startOIDCOnly(ctx, t, harness, oidcOnlyEnvironment(idp.server.URL), idp.server.Client(), func(routes *httpapi.RouterConfig, deps oidcOnlyDependencies) {
		sessions, err := httpapi.NewReportBrowserSessions(routes.BrowserSessions, pool)
		must(err)
		schedules, err := report.NewScheduleService(schedulePool, limits, reportEmailAvailability{enabled: deps.emailConfig.Enabled})
		must(err)
		recipients, err := report.NewRecipientDirectory(pool, deps.identities, int(adminLimits.PageItems)) // #nosec G115 -- the admin page bound is a small protocol constant.
		must(err)
		routes.Reports = &report.HTTPConfig{
			Sessions: sessions, Generator: generator, Limits: limits, GeneratedAt: databaseReportTime(pool),
			Schedules: schedules, Recipients: recipients, ExpectedOrigin: deps.process.PublicOrigin,
		}
	})
	must(err)
	worker := report.DueWorker{
		Pool: pool, Schedules: report.NewPostgreSQLScheduleStore(pool), Generator: generator, Outbox: report.NewPostgreSQLDigestOutboxWriter(),
	}
	return process, worker, limits
}

func prepareDirectoryReportOccurrence(ctx context.Context, t *testing.T, pool *pgxpool.Pool, worker report.DueWorker, saved report.ScheduleView, contactID string) outbox.Delivery {
	t.Helper()
	now, err := databaseTime(ctx, pool)
	if err != nil || saved.NextDueAt.After(now) {
		t.Fatalf("saved first occurrence is not due at database time: %v", err)
	}
	if worked, err := worker.RunNextDue(ctx, now); err != nil || !worked {
		t.Fatalf("run saved report occurrence: worked=%t, err=%v", worked, err)
	}
	if worked, err := worker.RunNextDue(ctx, now); err != nil || worked {
		t.Fatalf("the same occurrence remained due after enqueue: worked=%t, err=%v", worked, err)
	}
	var digestIDs, recipientIDs, eventIDs []string
	var referenceOnly bool
	err = pool.QueryRow(ctx, `
SELECT ARRAY(SELECT id::text FROM report_digests WHERE schedule_id=d.schedule_id),
       ARRAY(SELECT email_identity_id::text FROM report_digest_recipients WHERE report_digest_id=d.id),
       ARRAY(SELECT id::text FROM outbox_events WHERE topic=$3 AND payload->>'reportDigestId'=d.id::text),
       (SELECT bool_and(payload=jsonb_build_object('reportDigestId', d.id::text))
        FROM outbox_events WHERE topic=$3 AND payload->>'reportDigestId'=d.id::text)
FROM report_digests d WHERE d.schedule_id=$1 AND d.due_at=$2`, saved.ID, saved.NextDueAt, string(outbox.TopicReportDigestReady)).Scan(&digestIDs, &recipientIDs, &eventIDs, &referenceOnly)
	if err != nil || len(digestIDs) != 1 || len(eventIDs) != 1 || !referenceOnly || !slices.Equal(recipientIDs, []string{contactID}) {
		t.Fatalf("occurrence must freeze the selected recipient and commit one reference-only intent: %v", err)
	}
	return outbox.Delivery{ID: eventIDs[0], Topic: outbox.TopicReportDigestReady, ReportDigestID: digestIDs[0]}
}
