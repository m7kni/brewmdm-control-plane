package pkgcatalogue_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
)

// A title that App Auto-Patch is to update waits on its rollout, so the title
// patch report names a Mac that could not install it, before any claim exists.
// A later attempt that succeeds takes the failure away.
func TestTitlePatchReportShowsAFailedRollout(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.silentMac(t, e)
	titles := patcherPreferences(t, titleProfileUUID, map[string]any{"OptionalLabels": []any{"example"}})
	seedLabelledConsent(t, f.deliveryFixture, e, []byte(ignoreAllProfile(t)), []byte(titles), false, "example", "example")
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.applyIgnoreAll(t, e)
	f.tick(t)

	var item uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT id FROM mdm_package_catalogue_items WHERE delivery_route='patcher'`).Scan(&item); err != nil {
		t.Fatal(err)
	}
	generator, err := report.NewPostgreSQLGenerator(f.h.ApplicationPool(), 10)
	if err != nil {
		t.Fatal(err)
	}
	router := titlePatchRouter(t, f.deliveryFixture, generator, func() time.Time { return time.Now().UTC() })
	read := func() []report.Row {
		t.Helper()
		now := time.Now().UTC()
		query := url.Values{"start": {now.Add(-time.Hour).Format(time.RFC3339Nano)}, "end": {now.Format(time.RFC3339Nano)}, "format": {"json"}, "titleId": {item.String()}}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequestWithContext(f.ctx, http.MethodGet, "/api/v1/reports/title-patch?"+query.Encode(), nil))
		var document report.Document
		if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil || response.Code != http.StatusOK || len(document.Rows) == 0 {
			t.Fatalf("title report HTTP %d %s, %v", response.Code, response.Body, err)
		}
		return document.Rows[1:]
	}
	if rows := read(); len(rows) != 0 {
		t.Fatalf("rows before any answer = %v", rows)
	}
	files, _ := f.sent(t, e)
	f.refuses(t, e, files)
	f.tick(t)

	rows := read()
	if len(rows) != 1 {
		t.Fatalf("rows after the refusal = %v, want the Mac that could not install", rows)
	}
	row := rows[0]
	at, _ := row["patcherFailedAt"].(string)
	answered, err := time.Parse(time.RFC3339Nano, at)
	if row["enrolmentId"] != e.String() || row["patcherClaimState"] != "not-started" || row["desiredPosition"] != "not-applicable" ||
		row["patcherFailureReason"] != "definitions-install-failed" || err != nil || time.Since(answered).Abs() > time.Hour {
		t.Fatalf("row after the refusal = %v", row)
	}
	if got := row["patcherFailureDetail"]; got != "NSOSStatusErrorDomain -67050" {
		t.Fatalf("failure detail = %v", got)
	}

	f.freshInventory(t, e, apps())
	f.tick(t)
	files, _ = f.sent(t, e)
	f.answered(t, e, files, "Acknowledged")
	f.report(t, token, definitionFixtureReading())
	f.tick(t)
	if rows := read(); len(rows) != 0 {
		t.Fatalf("rows after a later attempt succeeded = %v", rows)
	}
}
