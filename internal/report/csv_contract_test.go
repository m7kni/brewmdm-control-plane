package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

func TestReportCSVColumns(t *testing.T) {
	raw, err := os.ReadFile("csv_columns.json")
	if err != nil {
		t.Fatal(err)
	}
	var columns map[Type][]string
	if err := json.Unmarshal(raw, &columns); err != nil {
		t.Fatal(err)
	}
	for _, kind := range Types {
		t.Run(string(kind), func(t *testing.T) {
			want := slices.DeleteFunc(columns[kind], func(key string) bool { return strings.HasPrefix(key, "patcher") })
			if len(want) < 2 || want[0] != "kind" {
				t.Fatal("missing column definition")
			}
			for _, rows := range [][]Row{nil, {{"kind": "sample", want[1]: "text"}}} {
				output, err := documentCSV(Document{Type: kind, Rows: rows})
				if err != nil {
					t.Fatal(err)
				}
				records, err := csv.NewReader(bytes.NewReader(output)).ReadAll()
				if err != nil || len(records) != len(rows)+1 || !slices.Equal(records[0], want) {
					t.Errorf("expected stable console columns %v, got %s (%v)", want, output, err)
				}
			}
		})
	}
}

func TestReportCSVSpreadsheetValues(t *testing.T) {
	const at = "2026-04-05T00:01:02.123456+01:00"
	const utc = "2026-04-04 23:01:02.123456"
	for _, tc := range []struct {
		kind Type
		row  Row
		want map[string]string
	}{
		{CompliancePosture, Row{"kind": "trend", "at": at, "reportCount": 0}, map[string]string{"at": utc, "reportCount": "0", "rule": ""}},
		{PatchCompliance, Row{"kind": "package", "newerVersions": []string{}, "daysSinceNewerVersion": nil}, map[string]string{"newerVersions": "", "daysSinceNewerVersion": ""}},
		{TitlePatch, Row{"kind": "assigned-mac", "assignmentPolicy": "patcher", "patcherClaimState": "active", "patcherFailedAt": at, "patcherFailureReason": nil}, map[string]string{"patcherFailedAt": utc, "patcherFailureReason": ""}},
		{CustomAttributes, Row{"kind": "custom-attribute", "valueType": "date-time", "value": at}, map[string]string{"value": utc}},
		{CustomAttributes, Row{"kind": "custom-attribute", "valueType": "string", "value": at}, map[string]string{"value": at}},
		{CustomAttributes, Row{"kind": "custom-attribute", "valueType": "integer", "value": json.Number("-42")}, map[string]string{"value": "-42"}},
		{OperationOutcomes, Row{"kind": "package-outcome", "rate": 0.25}, map[string]string{"rate": "0.25"}},
	} {
		output, err := documentCSV(Document{Type: tc.kind, Rows: []Row{tc.row}})
		if err != nil {
			t.Fatal(err)
		}
		records, err := csv.NewReader(bytes.NewReader(output)).ReadAll()
		if err != nil || len(records) != 2 {
			t.Fatalf("missing CSV row: %v", err)
		}
		for key, want := range tc.want {
			if i := slices.Index(records[0], key); i < 0 || records[1][i] != want {
				t.Errorf("%s expected %s = %q in %s", tc.kind, key, want, output)
			}
		}
	}
}

func TestReportCSVAll5000Devices(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startReportSchema(t)
	at := time.Date(2026, 1, 20, 12, 0, 0, 0, time.UTC)
	const count = 5000
	seedFleetDevices(func(stmt string, args ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, stmt, args...); err != nil {
			t.Fatal(err)
		}
	}, uuid.New(), count, at)
	limits := scheduleTestLimits()
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), int(limits.MaximumRowsPerReport)) // #nosec G115 -- a small protocol bound.
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountHTTPRoutes(router, HTTPConfig{Sessions: benchmarkReportSession{}, Generator: generator, Limits: limits, ExpectedOrigin: "https://console.test", GeneratedAt: func(*http.Request) (time.Time, error) { return at, nil }}); err != nil {
		t.Fatal(err)
	}
	query := url.Values{"start": {at.Add(-time.Hour).Format(time.RFC3339)}, "end": {at.Format(time.RFC3339)}}
	get := func(format string) *httptest.ResponseRecorder {
		t.Helper()
		query.Set("format", format)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/reports/endpoint-update-variants?"+query.Encode(), nil))
		if response.Code != http.StatusOK {
			t.Fatalf("%s: HTTP %d", format, response.Code)
		}
		return response
	}
	response := get("csv")
	if response.Header().Get("Content-Length") != strconv.Itoa(response.Body.Len()) {
		t.Fatal("incomplete CSV response")
	}
	records, err := csv.NewReader(response.Body).ReadAll()
	if err != nil || len(records) != count+1 {
		t.Fatalf("CSV rows including header = %d, %v", len(records), err)
	}
	seen := map[string]bool{}
	for {
		var page struct {
			Rows       []map[string]string
			NextCursor string
		}
		if err := json.Unmarshal(get("json").Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		if len(page.Rows) == 0 {
			t.Fatal("empty device page")
		}
		for _, row := range page.Rows {
			if seen[row["deviceName"]] || len(seen) >= count {
				t.Fatal("duplicate or extra device")
			}
			seen[row["deviceName"]] = true
			if !slices.Equal(records[len(seen)], []string{row["kind"], row["deviceID"], row["deviceName"], row["endpointUpdateVariant"]}) {
				t.Fatalf("CSV row %d differs from the API in console column order", len(seen))
			}
		}
		if page.NextCursor == "" {
			break
		}
		query.Set("cursor", page.NextCursor)
	}
	for i := 1; i <= count; i++ {
		if !seen[fmt.Sprint("fleet-mac-", i)] {
			t.Fatalf("missing device %d", i)
		}
	}
}

func TestReportWindowLimitIncludesFractions(t *testing.T) {
	t.Parallel()
	harness := startReportSchema(t)
	limits := scheduleTestLimits()
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), int(limits.MaximumRowsPerReport)) // #nosec G115 -- a small protocol bound.
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	at := time.Date(2026, time.January, 20, 12, 0, 0, 0, time.UTC)
	seedFleetDevices(func(stmt string, args ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(t.Context(), stmt, args...); err != nil {
			t.Fatal(err)
		}
	}, uuid.New(), 1, at)
	if err := MountHTTPRoutes(router, HTTPConfig{Sessions: benchmarkReportSession{}, Generator: generator, Limits: limits, ExpectedOrigin: "https://console.test", GeneratedAt: func(*http.Request) (time.Time, error) { return at, nil }}); err != nil {
		t.Fatal(err)
	}
	duration, ok := checkedSecondsDuration(limits.MaximumWindowSeconds)
	if !ok {
		t.Fatal("invalid window limit")
	}
	for _, format := range []string{"json", "csv"} {
		for _, tc := range []struct {
			span time.Duration
			want int
		}{{duration, http.StatusOK}, {duration + time.Microsecond, http.StatusBadRequest}} {
			query := url.Values{"start": {at.Add(-tc.span).Format(time.RFC3339Nano)}, "end": {at.Format(time.RFC3339Nano)}, "format": {format}}
			rr := httptest.NewRecorder()
			router.ServeHTTP(rr, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/reports/endpoint-update-variants?"+query.Encode(), nil))
			if rr.Code != tc.want {
				t.Errorf("%s window %s returned HTTP %d, want %d", format, tc.span, rr.Code, tc.want)
			}
		}
	}
}
