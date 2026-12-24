package pkgcatalogue_test

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
)

func TestTitlePatchBreakdownMatchesExportsAndDigest(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	pending, _ := f.queuedInstall(t)
	latest := f.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Version, p.ShortVersion, p.BundleVersion = "1.2.4", "1.2.4", "124"
	})
	f.promote(t, latest)
	seed := func(version string) (uuid.UUID, pkgcatalogue.Assignment) {
		t.Helper()
		mac := f.mac(t, 8191)
		assignment := assign(t, f, "enrolment", mac, pkgcatalogue.PolicyFixed, f.first.ID)
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, mac.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
		payload := apps()
		if version != "" {
			payload = apps(tool(version))
		}
		f.answerStandingInventory(t, mac, payload)
		return mac, assignment
	}
	pinned, direct := seed("1.2.3")
	older, _ := seed("1.2.2")
	newer, _ := seed("1.2.5")
	absent, _ := seed("")
	incomparable, _ := seed("beta")
	stale, _ := seed("1.2.3")
	unavailable := f.mac(t, 1)
	assign(t, f, "enrolment", unavailable, pkgcatalogue.PolicyFixed, f.first.ID)
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	f.ageStandingInventory(t, stale, limits.InventoryFreshness+time.Minute)

	generator, err := report.NewPostgreSQLGenerator(f.h.ApplicationPool(), 20)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	window := report.Window{Start: now.Add(-time.Hour), End: now}
	router := titlePatchRouter(t, f, generator, func() time.Time { return now })
	read := func(format string) *httptest.ResponseRecorder {
		t.Helper()
		query := url.Values{"start": {window.Start.Format(time.RFC3339Nano)}, "end": {window.End.Format(time.RFC3339Nano)}, "format": {format}}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequestWithContext(f.ctx, http.MethodGet, "/api/v1/reports/title-patch?"+query.Encode(), nil))
		if response.Code != http.StatusOK {
			t.Fatalf("title report %s: status %d, want 200", format, response.Code)
		}
		return response
	}
	readJSON := func() report.Document {
		t.Helper()
		var doc report.Document
		if err := json.Unmarshal(read("json").Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Rows) != 9 || doc.Rows[0]["titleId"] != f.item.String() || !doc.Window.Start.Equal(window.Start) || !doc.Window.End.Equal(window.End) {
			t.Fatalf("unexpected title cohort or window: %+v", doc)
		}
		return doc
	}

	doc := readJSON()
	if got := doc.Rows[0]["desiredMatches"]; got != float64(1) {
		t.Fatalf("title breakdown desiredMatches = %v, want 1", got)
	}
	counts := map[string]int{
		"assignedTargets": 8, "eligibleMacs": 7, "pinnedMatches": 1,
		"desiredMatches": 1, "olderThanDesired": 1, "newerThanDesired": 1,
		"requiredMissing": 1, "incomparableToDesired": 1, "unknownDesiredPosition": 2,
		"olderThanCatalogue": 2, "unknownInventory": 2, "pendingDeliveries": 1,
	}
	for key, want := range counts {
		if got := doc.Rows[0][key]; got != float64(want) {
			t.Fatalf("title breakdown %s = %v, want %d", key, got, want)
		}
	}
	wantPosition := map[string]string{
		pinned.String(): "matches", older.String(): "older", newer.String(): "newer", absent.String(): "required-missing",
		incomparable.String(): "incomparable", stale.String(): "unknown", pending.String(): "unknown", unavailable.String(): "not-applicable",
	}
	for _, row := range doc.Rows[1:] {
		id, _ := row["enrolmentId"].(string)
		if want, ok := wantPosition[id]; !ok || row["desiredPosition"] != want {
			t.Fatalf("unexpected Mac or position: %+v", row)
		}
		delete(wantPosition, id)
		if row["deliveryPending"] != (id == pending.String()) || (row["confirmedInstalledAt"] != nil) != (id == pinned.String()) {
			t.Fatalf("delivery progress must not confirm an install: %+v", row)
		}
		if id == pinned.String() && (row["cataloguePosition"] != "older" || row["observationSource"] != "authenticated-installed-application-list") {
			t.Fatalf("Mac meets its pin but trails the local catalogue: %+v", row)
		}
		if id == stale.String() && (row["inventoryState"] != "stale" || row["installedVersion"] != "1.2.3") {
			t.Fatalf("last reported version must remain visible as stale: %+v", row)
		}
	}
	if len(wantPosition) != 0 {
		t.Fatalf("missing assigned Macs: %+v", wantPosition)
	}

	// A group assignment takes over the same native requirement without
	// adding a row or losing the authenticated observation.
	assign(t, f, "group", f.group(t, pinned), pkgcatalogue.PolicyFixed, f.first.ID)
	if overlap := readJSON(); !reflect.DeepEqual(doc.Rows, overlap.Rows) {
		t.Fatalf("overlapping native coverage changed the report: %+v", overlap.Rows)
	}
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(direct.ID)); err != nil {
		t.Fatal(err)
	}
	if after := readJSON(); !reflect.DeepEqual(doc.Rows, after.Rows) {
		t.Fatalf("handing coverage to the group changed the report: %+v", after.Rows)
	}

	csvRows, err := csv.NewReader(read("csv").Body).ReadAll()
	if err != nil || len(csvRows) != len(doc.Rows)+1 {
		t.Fatalf("title report CSV row count = %d, err = %v", len(csvRows), err)
	}
	for key, want := range counts {
		column := slices.Index(csvRows[0], key)
		if column < 0 || csvRows[1][column] != strconv.Itoa(want) {
			t.Fatalf("CSV lost title count %s = %d", key, want)
		}
	}

	// Inject a due occurrence at the schedule-store boundary. Production
	// storage cannot select title-patch yet. Exercise the real worker and
	// generator, collecting the intent at the outbox boundary without mail.
	fixture := &titlePatchDigestFixture{due: report.DueSchedule{DueAt: window.End, Schedule: report.Schedule{
		ID: uuid.NewString(), Types: []report.Type{report.TitlePatch}, TitleID: f.item.String(), Window: window, RecipientEmailIdentityIDs: []string{uuid.NewString()},
	}}}
	worker := report.DueWorker{Pool: f.h.ApplicationPool(), Schedules: fixture, Generator: generator, Outbox: fixture}
	if prepared, err := worker.RunNextDue(f.ctx, now); err != nil || !prepared {
		t.Fatalf("prepare title patch digest: %t, %v", prepared, err)
	}
	body, err := json.Marshal(fixture.intent.Documents)
	if err != nil {
		t.Fatal(err)
	}
	var documents []report.Document
	if err := json.Unmarshal(body, &documents); err != nil || len(documents) != 1 || !reflect.DeepEqual(documents[0], doc) {
		t.Fatalf("digest and HTTP report disagree: %s, %v", body, err)
	}
}

func TestTitlePatchExactTitleReadAndDigest(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	mac := f.mac(t, 8191)
	assign(t, f, "enrolment", mac, pkgcatalogue.PolicyFixed, f.first.ID)
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, mac.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, mac, apps(tool("1.2.3")))
	other := toolItem
	other.InstallerIdentifier = "com.example.other.pkg"
	other.TargetBundleIdentifier = "com.example.other"
	otherTitle, created, err := f.service.CreateItem(f.ctx, f.owner, other)
	if err != nil || !created {
		t.Fatalf("create second title: created=%t, err=%v", created, err)
	}
	// One title plus one Mac fits one page. The whole catalogue does not.
	generator, err := report.NewPostgreSQLGenerator(f.h.ApplicationPool(), 2)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	window := report.Window{Start: now.Add(-time.Hour), End: now}
	router := titlePatchRouter(t, f, generator, func() time.Time { return now })
	read := func(kind, format, scope string) *httptest.ResponseRecorder {
		t.Helper()
		query := url.Values{"start": {window.Start.Format(time.RFC3339Nano)}, "end": {window.End.Format(time.RFC3339Nano)}, "format": {format}}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequestWithContext(f.ctx, http.MethodGet, "/api/v1/reports/"+kind+"?"+query.Encode()+scope, nil))
		return response
	}
	// The whole catalogue answers in pages, and its CSV has every row (#4808).
	seen := map[string]int{}
	for cursor := ""; ; {
		page := read("title-patch", "json", cursor)
		var part struct {
			Rows       []report.Row `json:"rows"`
			NextCursor string       `json:"nextCursor"`
		}
		if err := json.Unmarshal(page.Body.Bytes(), &part); page.Code != http.StatusOK || err != nil || len(part.Rows) == 0 || len(part.Rows) > 2 {
			t.Fatalf("unscoped title page = %d with %d rows, err=%v", page.Code, len(part.Rows), err)
		}
		for _, item := range part.Rows {
			seen[item["kind"].(string)]++
		}
		if part.NextCursor == "" {
			break
		}
		cursor = "&cursor=" + part.NextCursor
	}
	if seen["title"] != 2 || seen["assigned-mac"] != 1 {
		t.Fatalf("unscoped title pages = %v", seen)
	}
	if got := read("title-patch", "csv", ""); got.Code != http.StatusOK || strings.Count(got.Body.String(), "\n") != 1+seen["title"]+seen["assigned-mac"]+seen["brew-package"]+seen["ios-app"]+seen["ios-app-device"] {
		t.Fatalf("unscoped title CSV = %d", got.Code)
	}
	scope := "&titleId=" + f.item.String()
	result := read("title-patch", "json", scope)
	if result.Code != http.StatusOK {
		t.Fatalf("exact title report status = %d, want 200", result.Code)
	}
	var doc report.Document
	if err := json.Unmarshal(result.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Rows) != 2 || doc.Rows[0]["titleId"] != f.item.String() || doc.Rows[0]["eligibleMacs"] != float64(1) ||
		doc.Rows[0]["pinnedMatches"] != float64(1) || doc.Rows[1]["titleId"] != f.item.String() || doc.Rows[1]["enrolmentId"] != mac.String() ||
		doc.Rows[1]["observationSource"] != "authenticated-installed-application-list" || doc.Rows[1]["confirmedInstalledAt"] == nil {
		t.Fatalf("exact title report lost its cohort or evidence: %+v", doc.Rows)
	}
	csvResponse := read("title-patch", "csv", scope)
	csvRows, err := csv.NewReader(csvResponse.Body).ReadAll()
	if csvResponse.Code != http.StatusOK || err != nil || len(csvRows) != 3 {
		t.Fatalf("exact title CSV: status=%d rows=%d err=%v", csvResponse.Code, len(csvRows), err)
	}
	confirmedAt, err := time.Parse(time.RFC3339Nano, doc.Rows[1]["confirmedInstalledAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	// Spreadsheets read UTC dates without a zone.
	confirmed := confirmedAt.UTC().Format("2006-01-02 15:04:05.999999999")
	for index, row := range []map[string]string{
		{"titleId": f.item.String(), "eligibleMacs": "1", "pinnedMatches": "1"},
		{"titleId": f.item.String(), "enrolmentId": mac.String(), "confirmedInstalledAt": confirmed},
	} {
		for key, want := range row {
			column := slices.Index(csvRows[0], key)
			if column < 0 || want == "" || csvRows[index+1][column] != want {
				t.Fatalf("CSV lost scoped evidence %s = %q", key, want)
			}
		}
	}
	for _, check := range []struct {
		kind, scope string
		status      int
	}{
		{"title-patch", "&titleId=", http.StatusBadRequest},
		{"title-patch", "&titleId=not-a-title", http.StatusBadRequest},
		{"title-patch", "&titleId=00000000-0000-0000-0000-000000000000", http.StatusBadRequest},
		{"title-patch", scope + "&titleId=" + otherTitle.ID, http.StatusBadRequest},
		{"title-patch", "&titleId=" + uuid.NewString(), http.StatusNotFound},
		{"patch-compliance", scope, http.StatusBadRequest},
	} {
		if got := read(check.kind, "json", check.scope); got.Code != check.status {
			t.Fatalf("invalid or unknown title scope %q: %d, want %d", check.scope, got.Code, check.status)
		}
	}

	fixture := &titlePatchDigestFixture{due: report.DueSchedule{DueAt: window.End, Schedule: report.Schedule{
		ID: uuid.NewString(), Types: []report.Type{report.TitlePatch}, Window: window, RecipientEmailIdentityIDs: []string{uuid.NewString()},
	}}}
	worker := report.DueWorker{Pool: f.h.ApplicationPool(), Schedules: fixture, Generator: generator, Outbox: fixture}
	if prepared, err := worker.RunNextDue(f.ctx, now); prepared || !errors.Is(err, report.ErrInvalidInput) || len(fixture.intent.Documents) != 0 {
		t.Fatalf("unscoped due title must not enqueue: prepared=%t err=%v", prepared, err)
	}
	fixture.due.Schedule.TitleID = f.item.String()
	if prepared, err := worker.RunNextDue(f.ctx, now); err != nil || !prepared {
		t.Fatalf("prepare exact title digest: prepared=%t err=%v", prepared, err)
	}
	body, err := json.Marshal(fixture.intent.Documents)
	if err != nil {
		t.Fatal(err)
	}
	var documents []report.Document
	if err := json.Unmarshal(body, &documents); err != nil || len(documents) != 1 || !reflect.DeepEqual(documents[0], doc) {
		t.Fatalf("exact title digest and HTTP report disagree: %s, %v", body, err)
	}
}

type titlePatchDigestFixture struct {
	due    report.DueSchedule
	intent report.DigestIntent
}

func (f *titlePatchDigestFixture) NextDue(context.Context, time.Time) (report.DueSchedule, bool, error) {
	return f.due, true, nil
}

func (f *titlePatchDigestFixture) MarkEnqueued(context.Context, pgx.Tx, string, time.Time, int64) error {
	return nil
}

func (f *titlePatchDigestFixture) EnqueueReportDigest(_ context.Context, _ pgx.Tx, intent report.DigestIntent) error {
	f.intent = intent
	return nil
}
